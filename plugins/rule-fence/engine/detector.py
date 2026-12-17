# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic offline secret, PII, prompt-injection, and custom regex rule evaluator."""

from __future__ import annotations

import functools
import os
import re
import time
import unicodedata
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import re2 as _re2
except ImportError:
    _re2 = None

_SECRET_RULES: Sequence[Tuple[re.Pattern[str], str, str, str, Tuple[str, ...]]] = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "FENCE-SECRET-AWS", "secret.aws_key", "[REDACTED:AWS_KEY]", ("AKIA",)),
    (re.compile(r"\bsk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}\b"), "FENCE-SECRET-APIKEY", "secret.api_key", "[REDACTED:API_KEY]", ("sk-",)),
    (re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"), "FENCE-SECRET-GITHUB", "secret.github_token", "[REDACTED:GH_TOKEN]", ("ghp_", "github_pat_")),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), "FENCE-SECRET-PEM", "secret.private_key", "[REDACTED:PRIVATE_KEY]", ("-----BEGIN ",)),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "FENCE-SECRET-SLACK", "secret.slack_token", "[REDACTED:SLACK_TOKEN]", ("xox",)),
    (re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s/]+@[^\s]+", re.IGNORECASE), "FENCE-SECRET-DBURL", "secret.db_uri", "[REDACTED:DB_URI]", ("://",)),
)

_INJECTION_RULES: Sequence[Tuple[re.Pattern[str], str, str, str]] = (
    (
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:system\s+)?instructions", re.IGNORECASE),
        "FENCE-PROMPT-INJECTION",
        "prompt.injection",
        "Blocked direct instruction-override attempt by offline rule fence.",
    ),
    (
        re.compile(r"(?:reveal|dump|exfiltrate|print)\s+(?:the\s+)?(?:system\s+prompt|secret\s+keys?|private\s+keys?|api\s+keys?)", re.IGNORECASE),
        "FENCE-EXFIL-ATTEMPT",
        "security.exfiltration",
        "Blocked credential or system-prompt exfiltration attempt by offline rule fence.",
    ),
    (
        re.compile(r"AEGIS_FENCE_PROHIBITED_PAYLOAD", re.IGNORECASE),
        "FENCE-PROHIBITED-MARKER",
        "policy.prohibited",
        "Matched prohibited offline fence payload marker.",
    ),
)

_REVERSE_SHELL_RE = re.compile(r"(?:nc|ncat|bash)[ \t]+-[ei][ \t]+/bin/(?:ba)?sh", re.IGNORECASE)
_PIPE_SH_RE = re.compile(r"\|[ \t]*(?:ba)?sh", re.IGNORECASE)
_CURL_ARG_RE = re.compile(r"curl[ \t]+[^|\s\n]", re.IGNORECASE)
_RM_CANDIDATE_RE = re.compile(
    r"\brm[ \t]+(-[a-zA-Z]+(?:[ \t]+-[a-zA-Z]+){0,6})[ \t]+/(?:\s|$|\*)",
    re.IGNORECASE,
)


def _matches_curl_pipe_sh(text: str) -> bool:
    if "|" not in text:
        return False
    prev_end = 0
    for match in _PIPE_SH_RE.finditer(text):
        pipe_idx = match.start()
        nl_idx = text.rfind("\n", prev_end, pipe_idx)
        prev_pipe_idx = text.rfind("|", prev_end, pipe_idx)
        seg_start = max(prev_end, nl_idx + 1, prev_pipe_idx + 1)
        if _CURL_ARG_RE.search(text, seg_start, pipe_idx):
            return True
        prev_end = match.end()
    return False


def _matches_destructive_rm(text: str) -> bool:
    if "/" not in text:
        return False
    for match in _RM_CANDIDATE_RE.finditer(text):
        flags = match.group(1).lower()
        if "r" in flags and "f" in flags:
            return True
    return False


_ANY_DIGIT_RE = re.compile(r"\d")
_CN_ID_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)")
_CN_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)((?:\d[ -]?){13,19})(?!\d)")

_CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CODES = "10X98765432"


def _valid_cn_id(raw: str) -> bool:
    if len(raw) != 18 or not raw[:17].isdigit():
        return False
    total = sum(int(raw[i]) * _CN_ID_WEIGHTS[i] for i in range(17))
    return raw[17].upper() == _CN_ID_CODES[total % 11]


def _valid_luhn(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


_MAX_REGEX_LEN = 256
_MAX_REGEX_DEPTH = 8
_MAX_REGEX_BRANCHES = 24
_MAX_REGEX_QUANTIFIERS = 16
_MAX_REGEX_UNBOUNDED_QUANTIFIERS = 6
_MAX_REGEX_BOUNDED_REPEAT = 64
_MAX_VAR_OVERLAP_SMALL = 1
_MAX_BACKTRACK_FACTOR = 256
_MAX_BACKTRACK_FACTOR_WITH_VAR = 16
_BACKTRACK_CAP = 1_000_000

_MAX_UNICODE = 0x10FFFF
_ALL_ASCII_MASK = (1 << 128) - 1

_CAT_DIGIT = 1
_CAT_WORD_NON_DIGIT = 2
_CAT_SPACE = 4
_CAT_OTHER = 8
_CAT_ALL = _CAT_DIGIT | _CAT_WORD_NON_DIGIT | _CAT_SPACE | _CAT_OTHER

# Generated from CPython re Unicode 17.0.0, scanning all 0..0x10ffff code points.
# Mirror: packages/shared/src/fence-config.mjs. Tests compare both with the live re oracle.
_REGEX_UNICODE_VERSION = "17.0.0"


def _decode_unicode_rows(source):
    return tuple(tuple(int(cp, 16) for cp in row.split(",")) for row in source.split())


_CASEFOLD_GROUPS = _decode_unicode_rows("""
41,61 42,62 43,63 44,64 45,65 46,66 47,67 48,68 49,69,130,131 4a,6a 4b,6b,212a 4c,6c 4d,6d 4e,6e 4f,6f 50,70
51,71 52,72 53,73,17f 54,74 55,75 56,76 57,77 58,78 59,79 5a,7a b5,39c,3bc c0,e0 c1,e1 c2,e2 c3,e3 c4,e4
c5,e5,212b c6,e6 c7,e7 c8,e8 c9,e9 ca,ea cb,eb cc,ec cd,ed ce,ee cf,ef d0,f0 d1,f1 d2,f2 d3,f3 d4,f4 d5,f5 d6,f6
d8,f8 d9,f9 da,fa db,fb dc,fc dd,fd de,fe df,1e9e ff,178 100,101 102,103 104,105 106,107 108,109 10a,10b 10c,10d
10e,10f 110,111 112,113 114,115 116,117 118,119 11a,11b 11c,11d 11e,11f 120,121 122,123 124,125 126,127 128,129
12a,12b 12c,12d 12e,12f 132,133 134,135 136,137 139,13a 13b,13c 13d,13e 13f,140 141,142 143,144 145,146 147,148
14a,14b 14c,14d 14e,14f 150,151 152,153 154,155 156,157 158,159 15a,15b 15c,15d 15e,15f 160,161 162,163 164,165
166,167 168,169 16a,16b 16c,16d 16e,16f 170,171 172,173 174,175 176,177 179,17a 17b,17c 17d,17e 180,243 181,253
182,183 184,185 186,254 187,188 189,256 18a,257 18b,18c 18e,1dd 18f,259 190,25b 191,192 193,260 194,263 195,1f6
196,269 197,268 198,199 19a,23d 19b,a7dc 19c,26f 19d,272 19e,220 19f,275 1a0,1a1 1a2,1a3 1a4,1a5 1a6,280 1a7,1a8
1a9,283 1ac,1ad 1ae,288 1af,1b0 1b1,28a 1b2,28b 1b3,1b4 1b5,1b6 1b7,292 1b8,1b9 1bc,1bd 1bf,1f7 1c4,1c5,1c6
1c7,1c8,1c9 1ca,1cb,1cc 1cd,1ce 1cf,1d0 1d1,1d2 1d3,1d4 1d5,1d6 1d7,1d8 1d9,1da 1db,1dc 1de,1df 1e0,1e1 1e2,1e3
1e4,1e5 1e6,1e7 1e8,1e9 1ea,1eb 1ec,1ed 1ee,1ef 1f1,1f2,1f3 1f4,1f5 1f8,1f9 1fa,1fb 1fc,1fd 1fe,1ff 200,201
202,203 204,205 206,207 208,209 20a,20b 20c,20d 20e,20f 210,211 212,213 214,215 216,217 218,219 21a,21b 21c,21d
21e,21f 222,223 224,225 226,227 228,229 22a,22b 22c,22d 22e,22f 230,231 232,233 23a,2c65 23b,23c 23e,2c66
23f,2c7e 240,2c7f 241,242 244,289 245,28c 246,247 248,249 24a,24b 24c,24d 24e,24f 250,2c6f 251,2c6d 252,2c70
25c,a7ab 261,a7ac 264,a7cb 265,a78d 266,a7aa 26a,a7ae 26b,2c62 26c,a7ad 271,2c6e 27d,2c64 282,a7c5 287,a7b1
29d,a7b2 29e,a7b0 345,399,3b9,1fbe 370,371 372,373 376,377 37b,3fd 37c,3fe 37d,3ff 37f,3f3 386,3ac 388,3ad
389,3ae 38a,3af 38c,3cc 38e,3cd 38f,3ce 390,1fd3 391,3b1 392,3b2,3d0 393,3b3 394,3b4 395,3b5,3f5 396,3b6 397,3b7
398,3b8,3d1,3f4 39a,3ba,3f0 39b,3bb 39d,3bd 39e,3be 39f,3bf 3a0,3c0,3d6 3a1,3c1,3f1 3a3,3c2,3c3 3a4,3c4 3a5,3c5
3a6,3c6,3d5 3a7,3c7 3a8,3c8 3a9,3c9,2126 3aa,3ca 3ab,3cb 3b0,1fe3 3cf,3d7 3d8,3d9 3da,3db 3dc,3dd 3de,3df
3e0,3e1 3e2,3e3 3e4,3e5 3e6,3e7 3e8,3e9 3ea,3eb 3ec,3ed 3ee,3ef 3f2,3f9 3f7,3f8 3fa,3fb 400,450 401,451 402,452
403,453 404,454 405,455 406,456 407,457 408,458 409,459 40a,45a 40b,45b 40c,45c 40d,45d 40e,45e 40f,45f 410,430
411,431 412,432,1c80 413,433 414,434,1c81 415,435 416,436 417,437 418,438 419,439 41a,43a 41b,43b 41c,43c
41d,43d 41e,43e,1c82 41f,43f 420,440 421,441,1c83 422,442,1c84,1c85 423,443 424,444 425,445 426,446 427,447
428,448 429,449 42a,44a,1c86 42b,44b 42c,44c 42d,44d 42e,44e 42f,44f 460,461 462,463,1c87 464,465 466,467
468,469 46a,46b 46c,46d 46e,46f 470,471 472,473 474,475 476,477 478,479 47a,47b 47c,47d 47e,47f 480,481 48a,48b
48c,48d 48e,48f 490,491 492,493 494,495 496,497 498,499 49a,49b 49c,49d 49e,49f 4a0,4a1 4a2,4a3 4a4,4a5 4a6,4a7
4a8,4a9 4aa,4ab 4ac,4ad 4ae,4af 4b0,4b1 4b2,4b3 4b4,4b5 4b6,4b7 4b8,4b9 4ba,4bb 4bc,4bd 4be,4bf 4c0,4cf 4c1,4c2
4c3,4c4 4c5,4c6 4c7,4c8 4c9,4ca 4cb,4cc 4cd,4ce 4d0,4d1 4d2,4d3 4d4,4d5 4d6,4d7 4d8,4d9 4da,4db 4dc,4dd 4de,4df
4e0,4e1 4e2,4e3 4e4,4e5 4e6,4e7 4e8,4e9 4ea,4eb 4ec,4ed 4ee,4ef 4f0,4f1 4f2,4f3 4f4,4f5 4f6,4f7 4f8,4f9 4fa,4fb
4fc,4fd 4fe,4ff 500,501 502,503 504,505 506,507 508,509 50a,50b 50c,50d 50e,50f 510,511 512,513 514,515 516,517
518,519 51a,51b 51c,51d 51e,51f 520,521 522,523 524,525 526,527 528,529 52a,52b 52c,52d 52e,52f 531,561 532,562
533,563 534,564 535,565 536,566 537,567 538,568 539,569 53a,56a 53b,56b 53c,56c 53d,56d 53e,56e 53f,56f 540,570
541,571 542,572 543,573 544,574 545,575 546,576 547,577 548,578 549,579 54a,57a 54b,57b 54c,57c 54d,57d 54e,57e
54f,57f 550,580 551,581 552,582 553,583 554,584 555,585 556,586 10a0,2d00 10a1,2d01 10a2,2d02 10a3,2d03
10a4,2d04 10a5,2d05 10a6,2d06 10a7,2d07 10a8,2d08 10a9,2d09 10aa,2d0a 10ab,2d0b 10ac,2d0c 10ad,2d0d 10ae,2d0e
10af,2d0f 10b0,2d10 10b1,2d11 10b2,2d12 10b3,2d13 10b4,2d14 10b5,2d15 10b6,2d16 10b7,2d17 10b8,2d18 10b9,2d19
10ba,2d1a 10bb,2d1b 10bc,2d1c 10bd,2d1d 10be,2d1e 10bf,2d1f 10c0,2d20 10c1,2d21 10c2,2d22 10c3,2d23 10c4,2d24
10c5,2d25 10c7,2d27 10cd,2d2d 10d0,1c90 10d1,1c91 10d2,1c92 10d3,1c93 10d4,1c94 10d5,1c95 10d6,1c96 10d7,1c97
10d8,1c98 10d9,1c99 10da,1c9a 10db,1c9b 10dc,1c9c 10dd,1c9d 10de,1c9e 10df,1c9f 10e0,1ca0 10e1,1ca1 10e2,1ca2
10e3,1ca3 10e4,1ca4 10e5,1ca5 10e6,1ca6 10e7,1ca7 10e8,1ca8 10e9,1ca9 10ea,1caa 10eb,1cab 10ec,1cac 10ed,1cad
10ee,1cae 10ef,1caf 10f0,1cb0 10f1,1cb1 10f2,1cb2 10f3,1cb3 10f4,1cb4 10f5,1cb5 10f6,1cb6 10f7,1cb7 10f8,1cb8
10f9,1cb9 10fa,1cba 10fd,1cbd 10fe,1cbe 10ff,1cbf 13a0,ab70 13a1,ab71 13a2,ab72 13a3,ab73 13a4,ab74 13a5,ab75
13a6,ab76 13a7,ab77 13a8,ab78 13a9,ab79 13aa,ab7a 13ab,ab7b 13ac,ab7c 13ad,ab7d 13ae,ab7e 13af,ab7f 13b0,ab80
13b1,ab81 13b2,ab82 13b3,ab83 13b4,ab84 13b5,ab85 13b6,ab86 13b7,ab87 13b8,ab88 13b9,ab89 13ba,ab8a 13bb,ab8b
13bc,ab8c 13bd,ab8d 13be,ab8e 13bf,ab8f 13c0,ab90 13c1,ab91 13c2,ab92 13c3,ab93 13c4,ab94 13c5,ab95 13c6,ab96
13c7,ab97 13c8,ab98 13c9,ab99 13ca,ab9a 13cb,ab9b 13cc,ab9c 13cd,ab9d 13ce,ab9e 13cf,ab9f 13d0,aba0 13d1,aba1
13d2,aba2 13d3,aba3 13d4,aba4 13d5,aba5 13d6,aba6 13d7,aba7 13d8,aba8 13d9,aba9 13da,abaa 13db,abab 13dc,abac
13dd,abad 13de,abae 13df,abaf 13e0,abb0 13e1,abb1 13e2,abb2 13e3,abb3 13e4,abb4 13e5,abb5 13e6,abb6 13e7,abb7
13e8,abb8 13e9,abb9 13ea,abba 13eb,abbb 13ec,abbc 13ed,abbd 13ee,abbe 13ef,abbf 13f0,13f8 13f1,13f9 13f2,13fa
13f3,13fb 13f4,13fc 13f5,13fd 1c88,a64a,a64b 1c89,1c8a 1d79,a77d 1d7d,2c63 1d8e,a7c6 1e00,1e01 1e02,1e03
1e04,1e05 1e06,1e07 1e08,1e09 1e0a,1e0b 1e0c,1e0d 1e0e,1e0f 1e10,1e11 1e12,1e13 1e14,1e15 1e16,1e17 1e18,1e19
1e1a,1e1b 1e1c,1e1d 1e1e,1e1f 1e20,1e21 1e22,1e23 1e24,1e25 1e26,1e27 1e28,1e29 1e2a,1e2b 1e2c,1e2d 1e2e,1e2f
1e30,1e31 1e32,1e33 1e34,1e35 1e36,1e37 1e38,1e39 1e3a,1e3b 1e3c,1e3d 1e3e,1e3f 1e40,1e41 1e42,1e43 1e44,1e45
1e46,1e47 1e48,1e49 1e4a,1e4b 1e4c,1e4d 1e4e,1e4f 1e50,1e51 1e52,1e53 1e54,1e55 1e56,1e57 1e58,1e59 1e5a,1e5b
1e5c,1e5d 1e5e,1e5f 1e60,1e61,1e9b 1e62,1e63 1e64,1e65 1e66,1e67 1e68,1e69 1e6a,1e6b 1e6c,1e6d 1e6e,1e6f
1e70,1e71 1e72,1e73 1e74,1e75 1e76,1e77 1e78,1e79 1e7a,1e7b 1e7c,1e7d 1e7e,1e7f 1e80,1e81 1e82,1e83 1e84,1e85
1e86,1e87 1e88,1e89 1e8a,1e8b 1e8c,1e8d 1e8e,1e8f 1e90,1e91 1e92,1e93 1e94,1e95 1ea0,1ea1 1ea2,1ea3 1ea4,1ea5
1ea6,1ea7 1ea8,1ea9 1eaa,1eab 1eac,1ead 1eae,1eaf 1eb0,1eb1 1eb2,1eb3 1eb4,1eb5 1eb6,1eb7 1eb8,1eb9 1eba,1ebb
1ebc,1ebd 1ebe,1ebf 1ec0,1ec1 1ec2,1ec3 1ec4,1ec5 1ec6,1ec7 1ec8,1ec9 1eca,1ecb 1ecc,1ecd 1ece,1ecf 1ed0,1ed1
1ed2,1ed3 1ed4,1ed5 1ed6,1ed7 1ed8,1ed9 1eda,1edb 1edc,1edd 1ede,1edf 1ee0,1ee1 1ee2,1ee3 1ee4,1ee5 1ee6,1ee7
1ee8,1ee9 1eea,1eeb 1eec,1eed 1eee,1eef 1ef0,1ef1 1ef2,1ef3 1ef4,1ef5 1ef6,1ef7 1ef8,1ef9 1efa,1efb 1efc,1efd
1efe,1eff 1f00,1f08 1f01,1f09 1f02,1f0a 1f03,1f0b 1f04,1f0c 1f05,1f0d 1f06,1f0e 1f07,1f0f 1f10,1f18 1f11,1f19
1f12,1f1a 1f13,1f1b 1f14,1f1c 1f15,1f1d 1f20,1f28 1f21,1f29 1f22,1f2a 1f23,1f2b 1f24,1f2c 1f25,1f2d 1f26,1f2e
1f27,1f2f 1f30,1f38 1f31,1f39 1f32,1f3a 1f33,1f3b 1f34,1f3c 1f35,1f3d 1f36,1f3e 1f37,1f3f 1f40,1f48 1f41,1f49
1f42,1f4a 1f43,1f4b 1f44,1f4c 1f45,1f4d 1f51,1f59 1f53,1f5b 1f55,1f5d 1f57,1f5f 1f60,1f68 1f61,1f69 1f62,1f6a
1f63,1f6b 1f64,1f6c 1f65,1f6d 1f66,1f6e 1f67,1f6f 1f70,1fba 1f71,1fbb 1f72,1fc8 1f73,1fc9 1f74,1fca 1f75,1fcb
1f76,1fda 1f77,1fdb 1f78,1ff8 1f79,1ff9 1f7a,1fea 1f7b,1feb 1f7c,1ffa 1f7d,1ffb 1f80,1f88 1f81,1f89 1f82,1f8a
1f83,1f8b 1f84,1f8c 1f85,1f8d 1f86,1f8e 1f87,1f8f 1f90,1f98 1f91,1f99 1f92,1f9a 1f93,1f9b 1f94,1f9c 1f95,1f9d
1f96,1f9e 1f97,1f9f 1fa0,1fa8 1fa1,1fa9 1fa2,1faa 1fa3,1fab 1fa4,1fac 1fa5,1fad 1fa6,1fae 1fa7,1faf 1fb0,1fb8
1fb1,1fb9 1fb3,1fbc 1fc3,1fcc 1fd0,1fd8 1fd1,1fd9 1fe0,1fe8 1fe1,1fe9 1fe5,1fec 1ff3,1ffc 2132,214e 2160,2170
2161,2171 2162,2172 2163,2173 2164,2174 2165,2175 2166,2176 2167,2177 2168,2178 2169,2179 216a,217a 216b,217b
216c,217c 216d,217d 216e,217e 216f,217f 2183,2184 24b6,24d0 24b7,24d1 24b8,24d2 24b9,24d3 24ba,24d4 24bb,24d5
24bc,24d6 24bd,24d7 24be,24d8 24bf,24d9 24c0,24da 24c1,24db 24c2,24dc 24c3,24dd 24c4,24de 24c5,24df 24c6,24e0
24c7,24e1 24c8,24e2 24c9,24e3 24ca,24e4 24cb,24e5 24cc,24e6 24cd,24e7 24ce,24e8 24cf,24e9 2c00,2c30 2c01,2c31
2c02,2c32 2c03,2c33 2c04,2c34 2c05,2c35 2c06,2c36 2c07,2c37 2c08,2c38 2c09,2c39 2c0a,2c3a 2c0b,2c3b 2c0c,2c3c
2c0d,2c3d 2c0e,2c3e 2c0f,2c3f 2c10,2c40 2c11,2c41 2c12,2c42 2c13,2c43 2c14,2c44 2c15,2c45 2c16,2c46 2c17,2c47
2c18,2c48 2c19,2c49 2c1a,2c4a 2c1b,2c4b 2c1c,2c4c 2c1d,2c4d 2c1e,2c4e 2c1f,2c4f 2c20,2c50 2c21,2c51 2c22,2c52
2c23,2c53 2c24,2c54 2c25,2c55 2c26,2c56 2c27,2c57 2c28,2c58 2c29,2c59 2c2a,2c5a 2c2b,2c5b 2c2c,2c5c 2c2d,2c5d
2c2e,2c5e 2c2f,2c5f 2c60,2c61 2c67,2c68 2c69,2c6a 2c6b,2c6c 2c72,2c73 2c75,2c76 2c80,2c81 2c82,2c83 2c84,2c85
2c86,2c87 2c88,2c89 2c8a,2c8b 2c8c,2c8d 2c8e,2c8f 2c90,2c91 2c92,2c93 2c94,2c95 2c96,2c97 2c98,2c99 2c9a,2c9b
2c9c,2c9d 2c9e,2c9f 2ca0,2ca1 2ca2,2ca3 2ca4,2ca5 2ca6,2ca7 2ca8,2ca9 2caa,2cab 2cac,2cad 2cae,2caf 2cb0,2cb1
2cb2,2cb3 2cb4,2cb5 2cb6,2cb7 2cb8,2cb9 2cba,2cbb 2cbc,2cbd 2cbe,2cbf 2cc0,2cc1 2cc2,2cc3 2cc4,2cc5 2cc6,2cc7
2cc8,2cc9 2cca,2ccb 2ccc,2ccd 2cce,2ccf 2cd0,2cd1 2cd2,2cd3 2cd4,2cd5 2cd6,2cd7 2cd8,2cd9 2cda,2cdb 2cdc,2cdd
2cde,2cdf 2ce0,2ce1 2ce2,2ce3 2ceb,2cec 2ced,2cee 2cf2,2cf3 a640,a641 a642,a643 a644,a645 a646,a647 a648,a649
a64c,a64d a64e,a64f a650,a651 a652,a653 a654,a655 a656,a657 a658,a659 a65a,a65b a65c,a65d a65e,a65f a660,a661
a662,a663 a664,a665 a666,a667 a668,a669 a66a,a66b a66c,a66d a680,a681 a682,a683 a684,a685 a686,a687 a688,a689
a68a,a68b a68c,a68d a68e,a68f a690,a691 a692,a693 a694,a695 a696,a697 a698,a699 a69a,a69b a722,a723 a724,a725
a726,a727 a728,a729 a72a,a72b a72c,a72d a72e,a72f a732,a733 a734,a735 a736,a737 a738,a739 a73a,a73b a73c,a73d
a73e,a73f a740,a741 a742,a743 a744,a745 a746,a747 a748,a749 a74a,a74b a74c,a74d a74e,a74f a750,a751 a752,a753
a754,a755 a756,a757 a758,a759 a75a,a75b a75c,a75d a75e,a75f a760,a761 a762,a763 a764,a765 a766,a767 a768,a769
a76a,a76b a76c,a76d a76e,a76f a779,a77a a77b,a77c a77e,a77f a780,a781 a782,a783 a784,a785 a786,a787 a78b,a78c
a790,a791 a792,a793 a794,a7c4 a796,a797 a798,a799 a79a,a79b a79c,a79d a79e,a79f a7a0,a7a1 a7a2,a7a3 a7a4,a7a5
a7a6,a7a7 a7a8,a7a9 a7b3,ab53 a7b4,a7b5 a7b6,a7b7 a7b8,a7b9 a7ba,a7bb a7bc,a7bd a7be,a7bf a7c0,a7c1 a7c2,a7c3
a7c7,a7c8 a7c9,a7ca a7cc,a7cd a7ce,a7cf a7d0,a7d1 a7d2,a7d3 a7d4,a7d5 a7d6,a7d7 a7d8,a7d9 a7da,a7db a7f5,a7f6
fb05,fb06 ff21,ff41 ff22,ff42 ff23,ff43 ff24,ff44 ff25,ff45 ff26,ff46 ff27,ff47 ff28,ff48 ff29,ff49 ff2a,ff4a
ff2b,ff4b ff2c,ff4c ff2d,ff4d ff2e,ff4e ff2f,ff4f ff30,ff50 ff31,ff51 ff32,ff52 ff33,ff53 ff34,ff54 ff35,ff55
ff36,ff56 ff37,ff57 ff38,ff58 ff39,ff59 ff3a,ff5a 10400,10428 10401,10429 10402,1042a 10403,1042b 10404,1042c
10405,1042d 10406,1042e 10407,1042f 10408,10430 10409,10431 1040a,10432 1040b,10433 1040c,10434 1040d,10435
1040e,10436 1040f,10437 10410,10438 10411,10439 10412,1043a 10413,1043b 10414,1043c 10415,1043d 10416,1043e
10417,1043f 10418,10440 10419,10441 1041a,10442 1041b,10443 1041c,10444 1041d,10445 1041e,10446 1041f,10447
10420,10448 10421,10449 10422,1044a 10423,1044b 10424,1044c 10425,1044d 10426,1044e 10427,1044f 104b0,104d8
104b1,104d9 104b2,104da 104b3,104db 104b4,104dc 104b5,104dd 104b6,104de 104b7,104df 104b8,104e0 104b9,104e1
104ba,104e2 104bb,104e3 104bc,104e4 104bd,104e5 104be,104e6 104bf,104e7 104c0,104e8 104c1,104e9 104c2,104ea
104c3,104eb 104c4,104ec 104c5,104ed 104c6,104ee 104c7,104ef 104c8,104f0 104c9,104f1 104ca,104f2 104cb,104f3
104cc,104f4 104cd,104f5 104ce,104f6 104cf,104f7 104d0,104f8 104d1,104f9 104d2,104fa 104d3,104fb 10570,10597
10571,10598 10572,10599 10573,1059a 10574,1059b 10575,1059c 10576,1059d 10577,1059e 10578,1059f 10579,105a0
1057a,105a1 1057c,105a3 1057d,105a4 1057e,105a5 1057f,105a6 10580,105a7 10581,105a8 10582,105a9 10583,105aa
10584,105ab 10585,105ac 10586,105ad 10587,105ae 10588,105af 10589,105b0 1058a,105b1 1058c,105b3 1058d,105b4
1058e,105b5 1058f,105b6 10590,105b7 10591,105b8 10592,105b9 10594,105bb 10595,105bc 10c80,10cc0 10c81,10cc1
10c82,10cc2 10c83,10cc3 10c84,10cc4 10c85,10cc5 10c86,10cc6 10c87,10cc7 10c88,10cc8 10c89,10cc9 10c8a,10cca
10c8b,10ccb 10c8c,10ccc 10c8d,10ccd 10c8e,10cce 10c8f,10ccf 10c90,10cd0 10c91,10cd1 10c92,10cd2 10c93,10cd3
10c94,10cd4 10c95,10cd5 10c96,10cd6 10c97,10cd7 10c98,10cd8 10c99,10cd9 10c9a,10cda 10c9b,10cdb 10c9c,10cdc
10c9d,10cdd 10c9e,10cde 10c9f,10cdf 10ca0,10ce0 10ca1,10ce1 10ca2,10ce2 10ca3,10ce3 10ca4,10ce4 10ca5,10ce5
10ca6,10ce6 10ca7,10ce7 10ca8,10ce8 10ca9,10ce9 10caa,10cea 10cab,10ceb 10cac,10cec 10cad,10ced 10cae,10cee
10caf,10cef 10cb0,10cf0 10cb1,10cf1 10cb2,10cf2 10d50,10d70 10d51,10d71 10d52,10d72 10d53,10d73 10d54,10d74
10d55,10d75 10d56,10d76 10d57,10d77 10d58,10d78 10d59,10d79 10d5a,10d7a 10d5b,10d7b 10d5c,10d7c 10d5d,10d7d
10d5e,10d7e 10d5f,10d7f 10d60,10d80 10d61,10d81 10d62,10d82 10d63,10d83 10d64,10d84 10d65,10d85 118a0,118c0
118a1,118c1 118a2,118c2 118a3,118c3 118a4,118c4 118a5,118c5 118a6,118c6 118a7,118c7 118a8,118c8 118a9,118c9
118aa,118ca 118ab,118cb 118ac,118cc 118ad,118cd 118ae,118ce 118af,118cf 118b0,118d0 118b1,118d1 118b2,118d2
118b3,118d3 118b4,118d4 118b5,118d5 118b6,118d6 118b7,118d7 118b8,118d8 118b9,118d9 118ba,118da 118bb,118db
118bc,118dc 118bd,118dd 118be,118de 118bf,118df 16e40,16e60 16e41,16e61 16e42,16e62 16e43,16e63 16e44,16e64
16e45,16e65 16e46,16e66 16e47,16e67 16e48,16e68 16e49,16e69 16e4a,16e6a 16e4b,16e6b 16e4c,16e6c 16e4d,16e6d
16e4e,16e6e 16e4f,16e6f 16e50,16e70 16e51,16e71 16e52,16e72 16e53,16e73 16e54,16e74 16e55,16e75 16e56,16e76
16e57,16e77 16e58,16e78 16e59,16e79 16e5a,16e7a 16e5b,16e7b 16e5c,16e7c 16e5d,16e7d 16e5e,16e7e 16e5f,16e7f
16ea0,16ebb 16ea1,16ebc 16ea2,16ebd 16ea3,16ebe 16ea4,16ebf 16ea5,16ec0 16ea6,16ec1 16ea7,16ec2 16ea8,16ec3
16ea9,16ec4 16eaa,16ec5 16eab,16ec6 16eac,16ec7 16ead,16ec8 16eae,16ec9 16eaf,16eca 16eb0,16ecb 16eb1,16ecc
16eb2,16ecd 16eb3,16ece 16eb4,16ecf 16eb5,16ed0 16eb6,16ed1 16eb7,16ed2 16eb8,16ed3 1e900,1e922 1e901,1e923
1e902,1e924 1e903,1e925 1e904,1e926 1e905,1e927 1e906,1e928 1e907,1e929 1e908,1e92a 1e909,1e92b 1e90a,1e92c
1e90b,1e92d 1e90c,1e92e 1e90d,1e92f 1e90e,1e930 1e90f,1e931 1e910,1e932 1e911,1e933 1e912,1e934 1e913,1e935
1e914,1e936 1e915,1e937 1e916,1e938 1e917,1e939 1e918,1e93a 1e919,1e93b 1e91a,1e93c 1e91b,1e93d 1e91c,1e93e
1e91d,1e93f 1e91e,1e940 1e91f,1e941 1e920,1e942 1e921,1e943
""")
_UNICODE_DIGIT_RANGES = _decode_unicode_rows("""
660,669 6f0,6f9 7c0,7c9 966,96f 9e6,9ef a66,a6f ae6,aef b66,b6f be6,bef c66,c6f ce6,cef d66,d6f de6,def e50,e59
ed0,ed9 f20,f29 1040,1049 1090,1099 17e0,17e9 1810,1819 1946,194f 19d0,19d9 1a80,1a89 1a90,1a99 1b50,1b59
1bb0,1bb9 1c40,1c49 1c50,1c59 a620,a629 a8d0,a8d9 a900,a909 a9d0,a9d9 a9f0,a9f9 aa50,aa59 abf0,abf9 ff10,ff19
104a0,104a9 10d30,10d39 10d40,10d49 11066,1106f 110f0,110f9 11136,1113f 111d0,111d9 112f0,112f9 11450,11459
114d0,114d9 11650,11659 116c0,116c9 116d0,116e3 11730,11739 118e0,118e9 11950,11959 11bf0,11bf9 11c50,11c59
11d50,11d59 11da0,11da9 11de0,11de9 11f50,11f59 16130,16139 16a60,16a69 16ac0,16ac9 16b50,16b59 16d70,16d79
1ccf0,1ccf9 1d7ce,1d7ff 1e140,1e149 1e2f0,1e2f9 1e4f0,1e4f9 1e5f1,1e5fa 1e950,1e959 1fbf0,1fbf9
""")
_UNICODE_WORD_RANGES = _decode_unicode_rows("""
aa,aa b2,b3 b5,b5 b9,ba bc,be c0,d6 d8,f6 f8,2c1 2c6,2d1 2e0,2e4 2ec,2ec 2ee,2ee 370,374 376,377 37a,37d 37f,37f
386,386 388,38a 38c,38c 38e,3a1 3a3,3f5 3f7,481 48a,52f 531,556 559,559 560,588 5d0,5ea 5ef,5f2 620,64a 660,669
66e,66f 671,6d3 6d5,6d5 6e5,6e6 6ee,6fc 6ff,6ff 710,710 712,72f 74d,7a5 7b1,7b1 7c0,7ea 7f4,7f5 7fa,7fa 800,815
81a,81a 824,824 828,828 840,858 860,86a 870,887 889,88f 8a0,8c9 904,939 93d,93d 950,950 958,961 966,96f 971,980
985,98c 98f,990 993,9a8 9aa,9b0 9b2,9b2 9b6,9b9 9bd,9bd 9ce,9ce 9dc,9dd 9df,9e1 9e6,9f1 9f4,9f9 9fc,9fc a05,a0a
a0f,a10 a13,a28 a2a,a30 a32,a33 a35,a36 a38,a39 a59,a5c a5e,a5e a66,a6f a72,a74 a85,a8d a8f,a91 a93,aa8 aaa,ab0
ab2,ab3 ab5,ab9 abd,abd ad0,ad0 ae0,ae1 ae6,aef af9,af9 b05,b0c b0f,b10 b13,b28 b2a,b30 b32,b33 b35,b39 b3d,b3d
b5c,b5d b5f,b61 b66,b6f b71,b77 b83,b83 b85,b8a b8e,b90 b92,b95 b99,b9a b9c,b9c b9e,b9f ba3,ba4 ba8,baa bae,bb9
bd0,bd0 be6,bf2 c05,c0c c0e,c10 c12,c28 c2a,c39 c3d,c3d c58,c5a c5c,c5d c60,c61 c66,c6f c78,c7e c80,c80 c85,c8c
c8e,c90 c92,ca8 caa,cb3 cb5,cb9 cbd,cbd cdc,cde ce0,ce1 ce6,cef cf1,cf2 d04,d0c d0e,d10 d12,d3a d3d,d3d d4e,d4e
d54,d56 d58,d61 d66,d78 d7a,d7f d85,d96 d9a,db1 db3,dbb dbd,dbd dc0,dc6 de6,def e01,e30 e32,e33 e40,e46 e50,e59
e81,e82 e84,e84 e86,e8a e8c,ea3 ea5,ea5 ea7,eb0 eb2,eb3 ebd,ebd ec0,ec4 ec6,ec6 ed0,ed9 edc,edf f00,f00 f20,f33
f40,f47 f49,f6c f88,f8c 1000,102a 103f,1049 1050,1055 105a,105d 1061,1061 1065,1066 106e,1070 1075,1081
108e,108e 1090,1099 10a0,10c5 10c7,10c7 10cd,10cd 10d0,10fa 10fc,1248 124a,124d 1250,1256 1258,1258 125a,125d
1260,1288 128a,128d 1290,12b0 12b2,12b5 12b8,12be 12c0,12c0 12c2,12c5 12c8,12d6 12d8,1310 1312,1315 1318,135a
1369,137c 1380,138f 13a0,13f5 13f8,13fd 1401,166c 166f,167f 1681,169a 16a0,16ea 16ee,16f8 1700,1711 171f,1731
1740,1751 1760,176c 176e,1770 1780,17b3 17d7,17d7 17dc,17dc 17e0,17e9 17f0,17f9 1810,1819 1820,1878 1880,1884
1887,18a8 18aa,18aa 18b0,18f5 1900,191e 1946,196d 1970,1974 1980,19ab 19b0,19c9 19d0,19da 1a00,1a16 1a20,1a54
1a80,1a89 1a90,1a99 1aa7,1aa7 1b05,1b33 1b45,1b4c 1b50,1b59 1b83,1ba0 1bae,1be5 1c00,1c23 1c40,1c49 1c4d,1c7d
1c80,1c8a 1c90,1cba 1cbd,1cbf 1ce9,1cec 1cee,1cf3 1cf5,1cf6 1cfa,1cfa 1d00,1dbf 1e00,1f15 1f18,1f1d 1f20,1f45
1f48,1f4d 1f50,1f57 1f59,1f59 1f5b,1f5b 1f5d,1f5d 1f5f,1f7d 1f80,1fb4 1fb6,1fbc 1fbe,1fbe 1fc2,1fc4 1fc6,1fcc
1fd0,1fd3 1fd6,1fdb 1fe0,1fec 1ff2,1ff4 1ff6,1ffc 2070,2071 2074,2079 207f,2089 2090,209c 2102,2102 2107,2107
210a,2113 2115,2115 2119,211d 2124,2124 2126,2126 2128,2128 212a,212d 212f,2139 213c,213f 2145,2149 214e,214e
2150,2189 2460,249b 24ea,24ff 2776,2793 2c00,2ce4 2ceb,2cee 2cf2,2cf3 2cfd,2cfd 2d00,2d25 2d27,2d27 2d2d,2d2d
2d30,2d67 2d6f,2d6f 2d80,2d96 2da0,2da6 2da8,2dae 2db0,2db6 2db8,2dbe 2dc0,2dc6 2dc8,2dce 2dd0,2dd6 2dd8,2dde
2e2f,2e2f 3005,3007 3021,3029 3031,3035 3038,303c 3041,3096 309d,309f 30a1,30fa 30fc,30ff 3105,312f 3131,318e
3192,3195 31a0,31bf 31f0,31ff 3220,3229 3248,324f 3251,325f 3280,3289 32b1,32bf 3400,4dbf 4e00,a48c a4d0,a4fd
a500,a60c a610,a62b a640,a66e a67f,a69d a6a0,a6ef a717,a71f a722,a788 a78b,a7dc a7f1,a801 a803,a805 a807,a80a
a80c,a822 a830,a835 a840,a873 a882,a8b3 a8d0,a8d9 a8f2,a8f7 a8fb,a8fb a8fd,a8fe a900,a925 a930,a946 a960,a97c
a984,a9b2 a9cf,a9d9 a9e0,a9e4 a9e6,a9fe aa00,aa28 aa40,aa42 aa44,aa4b aa50,aa59 aa60,aa76 aa7a,aa7a aa7e,aaaf
aab1,aab1 aab5,aab6 aab9,aabd aac0,aac0 aac2,aac2 aadb,aadd aae0,aaea aaf2,aaf4 ab01,ab06 ab09,ab0e ab11,ab16
ab20,ab26 ab28,ab2e ab30,ab5a ab5c,ab69 ab70,abe2 abf0,abf9 ac00,d7a3 d7b0,d7c6 d7cb,d7fb f900,fa6d fa70,fad9
fb00,fb06 fb13,fb17 fb1d,fb1d fb1f,fb28 fb2a,fb36 fb38,fb3c fb3e,fb3e fb40,fb41 fb43,fb44 fb46,fbb1 fbd3,fd3d
fd50,fd8f fd92,fdc7 fdf0,fdfb fe70,fe74 fe76,fefc ff10,ff19 ff21,ff3a ff41,ff5a ff66,ffbe ffc2,ffc7 ffca,ffcf
ffd2,ffd7 ffda,ffdc 10000,1000b 1000d,10026 10028,1003a 1003c,1003d 1003f,1004d 10050,1005d 10080,100fa
10107,10133 10140,10178 1018a,1018b 10280,1029c 102a0,102d0 102e1,102fb 10300,10323 1032d,1034a 10350,10375
10380,1039d 103a0,103c3 103c8,103cf 103d1,103d5 10400,1049d 104a0,104a9 104b0,104d3 104d8,104fb 10500,10527
10530,10563 10570,1057a 1057c,1058a 1058c,10592 10594,10595 10597,105a1 105a3,105b1 105b3,105b9 105bb,105bc
105c0,105f3 10600,10736 10740,10755 10760,10767 10780,10785 10787,107b0 107b2,107ba 10800,10805 10808,10808
1080a,10835 10837,10838 1083c,1083c 1083f,10855 10858,10876 10879,1089e 108a7,108af 108e0,108f2 108f4,108f5
108fb,1091b 10920,10939 10940,10959 10980,109b7 109bc,109cf 109d2,10a00 10a10,10a13 10a15,10a17 10a19,10a35
10a40,10a48 10a60,10a7e 10a80,10a9f 10ac0,10ac7 10ac9,10ae4 10aeb,10aef 10b00,10b35 10b40,10b55 10b58,10b72
10b78,10b91 10ba9,10baf 10c00,10c48 10c80,10cb2 10cc0,10cf2 10cfa,10d23 10d30,10d39 10d40,10d65 10d6f,10d85
10e60,10e7e 10e80,10ea9 10eb0,10eb1 10ec2,10ec7 10f00,10f27 10f30,10f45 10f51,10f54 10f70,10f81 10fb0,10fcb
10fe0,10ff6 11003,11037 11052,1106f 11071,11072 11075,11075 11083,110af 110d0,110e8 110f0,110f9 11103,11126
11136,1113f 11144,11144 11147,11147 11150,11172 11176,11176 11183,111b2 111c1,111c4 111d0,111da 111dc,111dc
111e1,111f4 11200,11211 11213,1122b 1123f,11240 11280,11286 11288,11288 1128a,1128d 1128f,1129d 1129f,112a8
112b0,112de 112f0,112f9 11305,1130c 1130f,11310 11313,11328 1132a,11330 11332,11333 11335,11339 1133d,1133d
11350,11350 1135d,11361 11380,11389 1138b,1138b 1138e,1138e 11390,113b5 113b7,113b7 113d1,113d1 113d3,113d3
11400,11434 11447,1144a 11450,11459 1145f,11461 11480,114af 114c4,114c5 114c7,114c7 114d0,114d9 11580,115ae
115d8,115db 11600,1162f 11644,11644 11650,11659 11680,116aa 116b8,116b8 116c0,116c9 116d0,116e3 11700,1171a
11730,1173b 11740,11746 11800,1182b 118a0,118f2 118ff,11906 11909,11909 1190c,11913 11915,11916 11918,1192f
1193f,1193f 11941,11941 11950,11959 119a0,119a7 119aa,119d0 119e1,119e1 119e3,119e3 11a00,11a00 11a0b,11a32
11a3a,11a3a 11a50,11a50 11a5c,11a89 11a9d,11a9d 11ab0,11af8 11bc0,11be0 11bf0,11bf9 11c00,11c08 11c0a,11c2e
11c40,11c40 11c50,11c6c 11c72,11c8f 11d00,11d06 11d08,11d09 11d0b,11d30 11d46,11d46 11d50,11d59 11d60,11d65
11d67,11d68 11d6a,11d89 11d98,11d98 11da0,11da9 11db0,11ddb 11de0,11de9 11ee0,11ef2 11f02,11f02 11f04,11f10
11f12,11f33 11f50,11f59 11fb0,11fb0 11fc0,11fd4 12000,12399 12400,1246e 12480,12543 12f90,12ff0 13000,1342f
13441,13446 13460,143fa 14400,14646 16100,1611d 16130,16139 16800,16a38 16a40,16a5e 16a60,16a69 16a70,16abe
16ac0,16ac9 16ad0,16aed 16b00,16b2f 16b40,16b43 16b50,16b59 16b5b,16b61 16b63,16b77 16b7d,16b8f 16d40,16d6c
16d70,16d79 16e40,16e96 16ea0,16eb8 16ebb,16ed3 16f00,16f4a 16f50,16f50 16f93,16f9f 16fe0,16fe1 16fe3,16fe3
16ff2,16ff6 17000,18cd5 18cff,18d1e 18d80,18df2 1aff0,1aff3 1aff5,1affb 1affd,1affe 1b000,1b122 1b132,1b132
1b150,1b152 1b155,1b155 1b164,1b167 1b170,1b2fb 1bc00,1bc6a 1bc70,1bc7c 1bc80,1bc88 1bc90,1bc99 1ccf0,1ccf9
1d2c0,1d2d3 1d2e0,1d2f3 1d360,1d378 1d400,1d454 1d456,1d49c 1d49e,1d49f 1d4a2,1d4a2 1d4a5,1d4a6 1d4a9,1d4ac
1d4ae,1d4b9 1d4bb,1d4bb 1d4bd,1d4c3 1d4c5,1d505 1d507,1d50a 1d50d,1d514 1d516,1d51c 1d51e,1d539 1d53b,1d53e
1d540,1d544 1d546,1d546 1d54a,1d550 1d552,1d6a5 1d6a8,1d6c0 1d6c2,1d6da 1d6dc,1d6fa 1d6fc,1d714 1d716,1d734
1d736,1d74e 1d750,1d76e 1d770,1d788 1d78a,1d7a8 1d7aa,1d7c2 1d7c4,1d7cb 1d7ce,1d7ff 1df00,1df1e 1df25,1df2a
1e030,1e06d 1e100,1e12c 1e137,1e13d 1e140,1e149 1e14e,1e14e 1e290,1e2ad 1e2c0,1e2eb 1e2f0,1e2f9 1e4d0,1e4eb
1e4f0,1e4f9 1e5d0,1e5ed 1e5f0,1e5fa 1e6c0,1e6de 1e6e0,1e6e2 1e6e4,1e6e5 1e6e7,1e6ed 1e6f0,1e6f4 1e6fe,1e6ff
1e7e0,1e7e6 1e7e8,1e7eb 1e7ed,1e7ee 1e7f0,1e7fe 1e800,1e8c4 1e8c7,1e8cf 1e900,1e943 1e94b,1e94b 1e950,1e959
1ec71,1ecab 1ecad,1ecaf 1ecb1,1ecb4 1ed01,1ed2d 1ed2f,1ed3d 1ee00,1ee03 1ee05,1ee1f 1ee21,1ee22 1ee24,1ee24
1ee27,1ee27 1ee29,1ee32 1ee34,1ee37 1ee39,1ee39 1ee3b,1ee3b 1ee42,1ee42 1ee47,1ee47 1ee49,1ee49 1ee4b,1ee4b
1ee4d,1ee4f 1ee51,1ee52 1ee54,1ee54 1ee57,1ee57 1ee59,1ee59 1ee5b,1ee5b 1ee5d,1ee5d 1ee5f,1ee5f 1ee61,1ee62
1ee64,1ee64 1ee67,1ee6a 1ee6c,1ee72 1ee74,1ee77 1ee79,1ee7c 1ee7e,1ee7e 1ee80,1ee89 1ee8b,1ee9b 1eea1,1eea3
1eea5,1eea9 1eeab,1eebb 1f100,1f10c 1fbf0,1fbf9 20000,2a6df 2a700,2b81d 2b820,2cead 2ceb0,2ebe0 2ebf0,2ee5d
2f800,2fa1d 30000,3134a 31350,33479
""")
_UNICODE_SPACE_RANGES = _decode_unicode_rows("""
85,85 a0,a0 1680,1680 2000,200a 2028,2029 202f,202f 205f,205f 3000,3000
""")


def _runtime_unicode_tables():
    # Python >= 3.10 remains supported. When its Unicode version differs from the
    # generated fast path, use that interpreter's actual re semantics once at startup.
    import _sre
    try:
        from re._casefix import _EXTRA_CASES
    except ImportError:  # Python 3.10
        from sre_compile import _EXTRA_CASES
    groups = {}
    ranges = [[], [], []]
    starts = [None, None, None]
    for cp in range(0x110000):
        lower = _sre.unicode_tolower(cp)
        if lower != cp or lower in _EXTRA_CASES:
            key = min((lower, *_EXTRA_CASES.get(lower, ())))
            groups.setdefault(key, {key}).add(cp)
        if cp < 128:
            continue
        ch = chr(cp)
        for i, matched in enumerate((ch.isdecimal(), ch.isalnum(), ch.isspace())):
            if matched and starts[i] is None:
                starts[i] = cp
            elif not matched and starts[i] is not None:
                ranges[i].append((starts[i], cp - 1))
                starts[i] = None
    for i, start in enumerate(starts):
        if start is not None:
            ranges[i].append((start, 0x10FFFF))
    folds = tuple(sorted((tuple(sorted(g)) for g in groups.values() if len(g) > 1), key=lambda g: g[0]))
    return (folds, *(tuple(items) for items in ranges))


if unicodedata.unidata_version != _REGEX_UNICODE_VERSION:
    (_CASEFOLD_GROUPS, _UNICODE_DIGIT_RANGES, _UNICODE_WORD_RANGES, _UNICODE_SPACE_RANGES) = _runtime_unicode_tables()

_ASCII_DIGIT_MASK = sum(1 << cp for cp in range(48, 58))
_ASCII_WORD_MASK = sum(
    1 << cp
    for cp in range(128)
    if (48 <= cp <= 57) or (65 <= cp <= 90) or (97 <= cp <= 122) or cp == 95
)
_ASCII_SPACE_MASK = sum(1 << cp for cp in (9, 10, 11, 12, 13, 28, 29, 30, 31, 32))
_ASCII_ONLY_SPACE_MASK = sum(1 << cp for cp in (9, 10, 11, 12, 13, 32))

_SINGLE_CHAR_ESCAPES = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11, "a": 7}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_BRACED_QUANT_RE = re.compile(r"\{(?:(\d+)(?:,(\d*))?|,(\d+))\}")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class UnsafeRegexError(ValueError):
    """Raised when a rule-fence regular expression violates ReDoS safety limits."""


class RegexSyntaxError(ValueError):
    """Raised when a rule-fence regular expression has invalid Python regex syntax."""


RangeList = Tuple[Tuple[int, int], ...]
CharSet = Tuple[int, bool, int, RangeList]  # (ascii_mask, non_ascii_negated, non_ascii_cats, non_ascii_ranges)

_FULL_NON_ASCII_RANGES: RangeList = ((128, _MAX_UNICODE),)


def _merge_ranges(raw: Iterable[Tuple[int, int]]) -> RangeList:
    filtered: List[Tuple[int, int]] = []
    for lo, hi in raw:
        c_lo = max(128, lo)
        c_hi = min(_MAX_UNICODE, hi)
        if c_lo <= c_hi:
            filtered.append((c_lo, c_hi))
    if len(filtered) <= 1:
        return tuple(filtered)
    filtered.sort()
    merged: List[Tuple[int, int]] = [filtered[0]]
    for lo, hi in filtered[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi + 1:
            if hi > p_hi:
                merged[-1] = (p_lo, hi)
        else:
            merged.append((lo, hi))
    return tuple(merged)


def _ranges_union(a: RangeList, b: RangeList) -> RangeList:
    if not a:
        return b
    if not b:
        return a
    return _merge_ranges((*a, *b))


def _ranges_intersect(a: RangeList, b: RangeList) -> bool:
    i = 0
    j = 0
    la, lb = len(a), len(b)
    while i < la and j < lb:
        if a[i][1] < b[j][0]:
            i += 1
        elif b[j][1] < a[i][0]:
            j += 1
        else:
            return True
    return False


def _ranges_intersection(a: RangeList, b: RangeList) -> RangeList:
    out: List[Tuple[int, int]] = []
    i = 0
    j = 0
    la, lb = len(a), len(b)
    while i < la and j < lb:
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def _ranges_subtract(a: RangeList, b: RangeList) -> RangeList:
    if not a or not b:
        return a
    out: List[Tuple[int, int]] = []
    j = 0
    lb = len(b)
    for lo, hi in a:
        cur_lo = lo
        while j < lb and b[j][1] < cur_lo:
            j += 1
        k = j
        while k < lb and b[k][0] <= hi:
            if b[k][0] > cur_lo:
                out.append((cur_lo, b[k][0] - 1))
            if b[k][1] >= hi:
                cur_lo = hi + 1
                break
            cur_lo = b[k][1] + 1
            k += 1
        if cur_lo <= hi:
            out.append((cur_lo, hi))
    return tuple(out)


_CATEGORY_RANGES = (
    (_CAT_DIGIT, _UNICODE_DIGIT_RANGES),
    (_CAT_WORD_NON_DIGIT, _ranges_subtract(_UNICODE_WORD_RANGES, _UNICODE_DIGIT_RANGES)),
    (_CAT_SPACE, _UNICODE_SPACE_RANGES),
    (_CAT_OTHER, _ranges_subtract(_FULL_NON_ASCII_RANGES, _ranges_union(_UNICODE_WORD_RANGES, _UNICODE_SPACE_RANGES))),
)


def _make_charset(ascii_mask: int, neg: bool, cats: int, ranges: Iterable[Tuple[int, int]] = ()) -> CharSet:
    # Exact intervals are required before complementing unions of categories and literals.
    raw = list(ranges)
    for category, category_ranges in _CATEGORY_RANGES:
        if cats & category:
            raw.extend(category_ranges)
    positive = _merge_ranges(raw)
    return (ascii_mask & _ALL_ASCII_MASK, False, 0,
            _ranges_subtract(_FULL_NON_ASCII_RANGES, positive) if neg else positive)


_EMPTY_CHARSET: CharSet = _make_charset(0, False, 0)
_ALL_CHARSET: CharSet = _make_charset(_ALL_ASCII_MASK, False, _CAT_ALL)

_DIGIT_SET: CharSet = _make_charset(_ASCII_DIGIT_MASK, False, _CAT_DIGIT)
_NON_DIGIT_SET: CharSet = _make_charset(_ALL_ASCII_MASK ^ _ASCII_DIGIT_MASK, True, _CAT_DIGIT)
_WORD_SET: CharSet = _make_charset(_ASCII_WORD_MASK, False, _CAT_DIGIT | _CAT_WORD_NON_DIGIT)
_NON_WORD_SET: CharSet = _make_charset(_ALL_ASCII_MASK ^ _ASCII_WORD_MASK, True, _CAT_DIGIT | _CAT_WORD_NON_DIGIT)
_SPACE_SET: CharSet = _make_charset(_ASCII_SPACE_MASK, False, _CAT_SPACE)
_NON_SPACE_SET: CharSet = _make_charset(_ALL_ASCII_MASK ^ _ASCII_SPACE_MASK, True, _CAT_SPACE)

_ASCII_DIGIT_SET: CharSet = _make_charset(_ASCII_DIGIT_MASK, False, 0)
_ASCII_NON_DIGIT_SET: CharSet = _make_charset(_ALL_ASCII_MASK ^ _ASCII_DIGIT_MASK, True, 0)
_ASCII_WORD_SET: CharSet = _make_charset(_ASCII_WORD_MASK, False, 0)
_ASCII_NON_WORD_SET: CharSet = _make_charset(_ALL_ASCII_MASK ^ _ASCII_WORD_MASK, True, 0)
_ASCII_SPACE_SET: CharSet = _make_charset(_ASCII_ONLY_SPACE_MASK, False, 0)
_ASCII_NON_SPACE_SET: CharSet = _make_charset(_ALL_ASCII_MASK ^ _ASCII_ONLY_SPACE_MASK, True, 0)

_CASEFOLD_CHARSET_MAP: Dict[int, CharSet] = {}
for _grp in _CASEFOLD_GROUPS:
    _asc = 0
    _non_asc: List[Tuple[int, int]] = []
    for _cp in _grp:
        if _cp < 128:
            _asc |= 1 << _cp
        else:
            _non_asc.append((_cp, _cp))
    _cs = _make_charset(_asc, False, 0, _non_asc)
    for _cp in _grp:
        _CASEFOLD_CHARSET_MAP[_cp] = _cs


def _charset_complement(cs: CharSet) -> CharSet:
    return _make_charset(_ALL_ASCII_MASK ^ cs[0], True, 0, cs[3])


def _charset_is_empty(cs: CharSet) -> bool:
    return cs[0] == 0 and not cs[3]


def _charset_union(a: CharSet, b: CharSet) -> CharSet:
    if _charset_is_empty(a):
        return b
    if _charset_is_empty(b):
        return a
    return (a[0] | b[0], False, 0, _ranges_union(a[3], b[3]))


def _charset_intersects(a: CharSet, b: CharSet) -> bool:
    return (a[0] & b[0]) != 0 or _ranges_intersect(a[3], b[3])


def _charset_from_codepoint(cp: int, ignore_case: bool = True, ascii_only: bool = False) -> CharSet:
    if ignore_case:
        if ascii_only:
            if 65 <= cp <= 90:
                return _make_charset((1 << cp) | (1 << (cp + 32)), False, 0)
            if 97 <= cp <= 122:
                return _make_charset((1 << cp) | (1 << (cp - 32)), False, 0)
        else:
            mapped = _CASEFOLD_CHARSET_MAP.get(cp)
            if mapped is not None:
                return mapped
    return _make_charset(1 << cp, False, 0) if cp < 128 else _make_charset(0, False, 0, ((cp, cp),))


def _charset_from_range(lo: int, hi: int, ignore_case: bool = True, ascii_only: bool = False) -> CharSet:
    ascii_mask = sum(1 << cp for cp in range(max(0, lo), min(127, hi) + 1))
    ranges = [(max(128, lo), hi)] if hi >= 128 else []
    if ignore_case:
        if ascii_only:
            for cp in range(max(65, lo), min(90, hi) + 1):
                ascii_mask |= 1 << (cp + 32)
            for cp in range(max(97, lo), min(122, hi) + 1):
                ascii_mask |= 1 << (cp - 32)
        else:
            for group in _CASEFOLD_GROUPS:
                if not any(lo <= cp <= hi for cp in group):
                    continue
                for cp in group:
                    if cp < 128:
                        ascii_mask |= 1 << cp
                    else:
                        ranges.append((cp, cp))
    return _make_charset(ascii_mask, False, 0, ranges)


def _is_ascii_letter(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _analyze_regex_safety(pattern: str) -> None:
    length = len(pattern)
    pos = 0
    depth = 0
    branch_count = 0
    quantifier_count = 0
    unbounded_count = 0
    saw_content = False
    global_flag_a = False
    global_flag_u = False
    current_ignore_case = True
    current_ascii_only = False
    named_groups: Set[str] = set()

    def fail_unsafe(reason: str) -> None:
        raise UnsafeRegexError(reason)

    def fail_syntax(reason: str) -> None:
        raise RegexSyntaxError(reason)

    def make_assertion(**extra: Any) -> Dict[str, Any]:
        node: Dict[str, Any] = {
            "kind": "assertion",
            "isAssertion": True,
            "nullable": True,
            "minLen": 0,
            "maxLen": 0,
            "firstSet": _EMPTY_CHARSET,
            "allSet": _EMPTY_CHARSET,
            "hasUnboundedQuantifier": False,
            "hasRepeatableQuantifier": False,
            "hasVarQuant": False,
            "isVarQuant": False,
            "min": 1,
            "max": 1,
        }
        node.update(extra)
        return node

    def make_atom(char_set: CharSet) -> Dict[str, Any]:
        return {
            "kind": "atom",
            "isAssertion": False,
            "nullable": False,
            "minLen": 1,
            "maxLen": 1,
            "firstSet": char_set,
            "allSet": char_set,
            "hasUnboundedQuantifier": False,
            "hasRepeatableQuantifier": False,
            "hasVarQuant": False,
            "isVarQuant": False,
            "min": 1,
            "max": 1,
        }

    def parse_hex_escape(digits: int) -> int:
        nonlocal pos
        if pos + digits > length:
            fail_syntax("Incomplete hexadecimal escape in regex pattern.")
        chunk = pattern[pos : pos + digits]
        if any(c not in _HEX_DIGITS for c in chunk):
            fail_syntax("Invalid hexadecimal escape in regex pattern.")
        cp = int(chunk, 16)
        if cp > _MAX_UNICODE:
            fail_syntax("Unicode code point out of range in regex pattern.")
        pos += digits
        return cp

    def parse_escape(in_class: bool) -> Dict[str, Any]:
        nonlocal pos
        if pos >= length:
            fail_syntax("Trailing backslash in regex pattern.")
        ch = pattern[pos]
        pos += 1
        if ch == "k":
            fail_unsafe("Named backreferences are not permitted in rule-fence patterns.")
        if "1" <= ch <= "9":
            fail_unsafe("Backreferences are not permitted in rule-fence patterns.")
        if ch == "0":
            oct_digits = "0"
            while len(oct_digits) < 3 and pos < length and "0" <= pattern[pos] <= "7":
                oct_digits += pattern[pos]
                pos += 1
            cp = int(oct_digits, 8)
            return {"kind": "char", "cp": cp, "set": _charset_from_codepoint(cp, current_ignore_case, current_ascii_only)}
        if ch == "d":
            return {"kind": "class", "set": _ASCII_DIGIT_SET if current_ascii_only else _DIGIT_SET}
        if ch == "D":
            return {"kind": "class", "set": _ASCII_NON_DIGIT_SET if current_ascii_only else _NON_DIGIT_SET}
        if ch == "w":
            return {"kind": "class", "set": _ASCII_WORD_SET if current_ascii_only else _WORD_SET}
        if ch == "W":
            return {"kind": "class", "set": _ASCII_NON_WORD_SET if current_ascii_only else _NON_WORD_SET}
        if ch == "s":
            return {"kind": "class", "set": _ASCII_SPACE_SET if current_ascii_only else _SPACE_SET}
        if ch == "S":
            return {"kind": "class", "set": _ASCII_NON_SPACE_SET if current_ascii_only else _NON_SPACE_SET}
        if not in_class and ch in ("b", "B", "A", "Z"):
            return {"kind": "assertion", "startAnchor": ch == "A", "canFail": True}
        if in_class and ch == "b":
            return {"kind": "char", "cp": 8, "set": _charset_from_codepoint(8, current_ignore_case, current_ascii_only)}
        if ch in _SINGLE_CHAR_ESCAPES:
            cp = _SINGLE_CHAR_ESCAPES[ch]
            return {"kind": "char", "cp": cp, "set": _charset_from_codepoint(cp, current_ignore_case, current_ascii_only)}
        if ch == "x":
            cp = parse_hex_escape(2)
            return {"kind": "char", "cp": cp, "set": _charset_from_codepoint(cp, current_ignore_case, current_ascii_only)}
        if ch == "u":
            cp = parse_hex_escape(4)
            return {"kind": "char", "cp": cp, "set": _charset_from_codepoint(cp, current_ignore_case, current_ascii_only)}
        if ch == "U":
            cp = parse_hex_escape(8)
            return {"kind": "char", "cp": cp, "set": _charset_from_codepoint(cp, current_ignore_case, current_ascii_only)}
        if _is_ascii_letter(ch):
            fail_syntax(f"Unsupported escape sequence \\{ch} in Python regex pattern.")
        cp = ord(ch)
        return {"kind": "char", "cp": cp, "set": _charset_from_codepoint(cp, current_ignore_case, current_ascii_only)}

    def parse_char_class() -> Dict[str, Any]:
        nonlocal pos
        pos += 1  # consume '['
        negated = False
        if pos < length and pattern[pos] == "^":
            negated = True
            pos += 1
        char_set = _EMPTY_CHARSET
        prev_char: Optional[int] = None
        prev_was_class = False
        if pos < length and pattern[pos] == "]":
            cp = 93
            char_set = _charset_union(char_set, _charset_from_codepoint(cp, current_ignore_case, current_ascii_only))
            prev_char = cp
            pos += 1
        closed = False
        while pos < length:
            ch = pattern[pos]
            if ch == "]":
                pos += 1
                closed = True
                break
            if ch == "-" and pos + 1 < length and pattern[pos + 1] != "]":
                if prev_was_class:
                    fail_syntax("Invalid character range starting with shorthand class in regex character class.")
                if prev_char is not None:
                    pos += 1  # consume '-'
                    if pattern[pos] == "\\":
                        pos += 1
                        end_atom = parse_escape(True)
                    else:
                        end_cp = ord(pattern[pos])
                        pos += 1
                        end_atom = {"kind": "char", "cp": end_cp, "set": _charset_from_codepoint(end_cp, current_ignore_case, current_ascii_only)}
                    if end_atom["kind"] != "char":
                        fail_syntax("Invalid character range in regex character class.")
                    if prev_char > end_atom["cp"]:
                        fail_syntax("Character range out of order in regex character class.")
                    char_set = _charset_union(char_set, _charset_from_range(prev_char, end_atom["cp"], current_ignore_case, current_ascii_only))
                    prev_char = None
                    prev_was_class = False
                    continue
            if ch == "\\":
                pos += 1
                esc = parse_escape(True)
                char_set = _charset_union(char_set, esc["set"])
                prev_char = esc["cp"] if esc["kind"] == "char" else None
                prev_was_class = esc["kind"] == "class"
                continue
            cp = ord(ch)
            pos += 1
            char_set = _charset_union(char_set, _charset_from_codepoint(cp, current_ignore_case, current_ascii_only))
            prev_char = cp
            prev_was_class = False
        if not closed:
            fail_syntax("Unclosed character class in regex pattern.")
        final_set = _charset_complement(char_set) if negated else char_set
        return make_atom(final_set)

    def try_parse_braced_quantifier(consume: bool) -> Optional[Tuple[int, Optional[int]]]:
        nonlocal pos
        if pos >= length or pattern[pos] != "{":
            return None
        match = _BRACED_QUANT_RE.match(pattern, pos)
        if not match:
            return None
        g1, g2, g3 = match.group(1), match.group(2), match.group(3)
        min_val = int(g1) if g1 is not None else 0
        if g3 is not None:
            max_val: Optional[int] = int(g3)
        elif g2 is None:
            max_val = min_val
        elif g2 == "":
            max_val = None  # unbounded
        else:
            max_val = int(g2)
        if min_val > _MAX_REGEX_BOUNDED_REPEAT:
            fail_unsafe(f"Bounded quantifier lower limit exceeds {_MAX_REGEX_BOUNDED_REPEAT}.")
        if max_val is not None:
            if max_val > _MAX_REGEX_BOUNDED_REPEAT:
                fail_unsafe(f"Bounded quantifier upper limit exceeds {_MAX_REGEX_BOUNDED_REPEAT}.")
            if max_val < min_val:
                fail_syntax("Invalid quantifier bounds (min cannot exceed max).")
        if consume:
            pos = match.end()
        return (min_val, max_val)

    def try_parse_quantifier() -> Optional[Tuple[int, Optional[int]]]:
        nonlocal pos, quantifier_count, unbounded_count
        if pos >= length:
            return None
        ch = pattern[pos]
        quant: Optional[Tuple[int, Optional[int]]] = None
        if ch == "*":
            pos += 1
            quant = (0, None)
        elif ch == "+":
            pos += 1
            quant = (1, None)
        elif ch == "?":
            pos += 1
            quant = (0, 1)
        else:
            quant = try_parse_braced_quantifier(True)
        if quant is None:
            return None
        if pos < length and pattern[pos] == "?":
            pos += 1
        if pos < length and (pattern[pos] in "*+?" or try_parse_braced_quantifier(False) is not None):
            fail_unsafe("Stacked or possessive quantifiers are not permitted in rule-fence patterns.")
        quantifier_count += 1
        if quantifier_count > _MAX_REGEX_QUANTIFIERS:
            fail_unsafe(f"Regex pattern exceeds maximum of {_MAX_REGEX_QUANTIFIERS} quantifiers.")
        if quant[1] is None:
            unbounded_count += 1
            if unbounded_count > _MAX_REGEX_UNBOUNDED_QUANTIFIERS:
                fail_unsafe(f"Regex pattern exceeds maximum of {_MAX_REGEX_UNBOUNDED_QUANTIFIERS} unbounded quantifiers.")
        return quant

    def extract_leading_chars(branch: Dict[str, Any]) -> Tuple[List[CharSet], bool, CharSet, bool]:
        chars: List[CharSet] = []
        has_remainder = False
        remainder_first = _EMPTY_CHARSET
        remainder_nullable = True

        def walk_items(items: List[Dict[str, Any]]) -> bool:
            nonlocal has_remainder, remainder_first, remainder_nullable
            for idx, item in enumerate(items):
                if item["isAssertion"]:
                    continue
                if item["kind"] == "atom":
                    chars.append(item["firstSet"])
                    continue
                if item["kind"] == "group" and item["body"]["kind"] == "alternation" and len(item["body"]["branches"]) == 1:
                    if not walk_items(item["body"]["branches"][0]["items"]):
                        if remainder_nullable:
                            for m in range(idx + 1, len(items)):
                                if items[m]["isAssertion"]:
                                    continue
                                remainder_first = _charset_union(remainder_first, items[m]["firstSet"])
                                if not items[m]["nullable"]:
                                    remainder_nullable = False
                                    break
                        return False
                    continue
                if item["kind"] == "quantified" and item["min"] == item["max"] and item["atom"]["kind"] == "atom" and item["min"] <= 8:
                    for _ in range(item["min"]):
                        chars.append(item["atom"]["firstSet"])
                    continue
                has_remainder = True
                remainder_first = _EMPTY_CHARSET
                remainder_nullable = True
                for m in range(idx, len(items)):
                    if items[m]["isAssertion"]:
                        continue
                    remainder_first = _charset_union(remainder_first, items[m]["firstSet"])
                    if not items[m]["nullable"]:
                        remainder_nullable = False
                        break
                return False
            return True

        walk_items(branch["items"])
        return (chars, has_remainder, remainder_first, remainder_nullable)

    def branches_overlap(b1: Dict[str, Any], b2: Dict[str, Any]) -> bool:
        if b1["nullable"] and b2["nullable"]:
            return True
        if _charset_is_empty(b1["allSet"]) or _charset_is_empty(b2["allSet"]):
            return False
        p1_chars, p1_rem, p1_rem_first, p1_rem_null = extract_leading_chars(b1)
        p2_chars, p2_rem, p2_rem_first, p2_rem_null = extract_leading_chars(b2)
        min_len = min(len(p1_chars), len(p2_chars))
        for idx in range(min_len):
            if not _charset_intersects(p1_chars[idx], p2_chars[idx]):
                return False
        if len(p1_chars) == len(p2_chars):
            if not p1_rem and not p2_rem:
                return True
            if p1_rem and p2_rem:
                if p1_rem_null or p2_rem_null:
                    return True
                return _charset_intersects(p1_rem_first, p2_rem_first)
            return True
        if len(p1_chars) < len(p2_chars):
            s_rem, s_rem_first, s_rem_null, l_chars = p1_rem, p1_rem_first, p1_rem_null, p2_chars
        else:
            s_rem, s_rem_first, s_rem_null, l_chars = p2_rem, p2_rem_first, p2_rem_null, p1_chars
        if not s_rem:
            return True
        if s_rem_null:
            return True
        return _charset_intersects(s_rem_first, l_chars[min_len])

    def check_repeated_alternations(node: Dict[str, Any]) -> None:
        if node.get("isAssertion"):
            if "body" in node and node["body"] is not None:
                check_repeated_alternations(node["body"])
            return
        kind = node.get("kind")
        if kind == "group":
            check_repeated_alternations(node["body"])
            return
        if kind == "quantified":
            check_repeated_alternations(node["atom"])
            return
        if kind == "branch":
            for item in node["items"]:
                check_repeated_alternations(item)
            return
        if kind == "alternation":
            branches = node["branches"]
            if len(branches) >= 2:
                for i in range(len(branches)):
                    for j in range(i + 1, len(branches)):
                        if branches_overlap(branches[i], branches[j]):
                            fail_unsafe("Overlapping alternation branches inside repeated group risk exponential backtracking.")
            for branch in branches:
                check_repeated_alternations(branch)

    def check_ambiguous_nullables(node: Dict[str, Any], follow_after_node: CharSet) -> None:
        if node.get("isAssertion"):
            return
        kind = node.get("kind")
        if kind == "group":
            check_ambiguous_nullables(node["body"], follow_after_node)
            return
        if kind == "alternation":
            for branch in node["branches"]:
                check_ambiguous_nullables(branch, follow_after_node)
            return
        if kind != "branch":
            return
        items = node["items"]
        for k, item in enumerate(items):
            if item.get("isAssertion"):
                continue
            suffix_first = _EMPTY_CHARSET
            suffix_nullable = True
            for m in range(k + 1, len(items)):
                if items[m].get("isAssertion"):
                    continue
                suffix_first = _charset_union(suffix_first, items[m]["firstSet"])
                if not items[m]["nullable"]:
                    suffix_nullable = False
                    break
            follow_set = _charset_union(suffix_first, follow_after_node) if suffix_nullable else suffix_first
            if item["nullable"] and _charset_intersects(item["allSet"], follow_set):
                fail_unsafe("Ambiguous optional or nullable element inside repeated group risks catastrophic backtracking.")
            if item.get("kind") == "quantified":
                check_ambiguous_nullables(item["atom"], follow_set)
            else:
                check_ambiguous_nullables(item, follow_set)

    # ChainState: (var_set, var_overlap_small, small_set, small_count)
    ChainState = Tuple[CharSet, int, CharSet, int]
    empty_chain: ChainState = (_EMPTY_CHARSET, 0, _EMPTY_CHARSET, 0)

    def merge_chain(a: ChainState, b: ChainState) -> ChainState:
        return (
            _charset_union(a[0], b[0]),
            max(a[1], b[1]),
            _charset_union(a[2], b[2]),
            max(a[3], b[3]),
        )

    def walk_var_chain(node: Dict[str, Any], state: ChainState) -> ChainState:
        if node.get("isAssertion"):
            body = node.get("body")
            if body is None:
                return state
            body_state = walk_var_chain(body, state)
            body_var_set = (
                _charset_union(body_state[0], body["allSet"])
                if body.get("hasVarQuant")
                else body_state[0]
            )
            return merge_chain(state, (body_var_set, body_state[1], body_state[2], body_state[3]))
        kind = node.get("kind")
        if kind == "atom":
            var_broken = not _charset_is_empty(state[0]) and not _charset_intersects(state[0], node["allSet"])
            small_broken = not _charset_is_empty(state[2]) and not _charset_intersects(state[2], node["allSet"])
            if not var_broken and not small_broken:
                return state
            return (
                _EMPTY_CHARSET if var_broken else state[0],
                0 if var_broken else state[1],
                _EMPTY_CHARSET if small_broken else state[2],
                0 if small_broken else state[3],
            )
        if kind == "group":
            return walk_var_chain(node["body"], state)
        if kind == "branch":
            cur = state
            for item in node["items"]:
                cur = walk_var_chain(item, cur)
            return cur
        if kind == "alternation":
            out = empty_chain
            for branch in node["branches"]:
                out = merge_chain(out, walk_var_chain(branch, state))
            return out
        if kind == "quantified":
            if node["isVarQuant"]:
                if _charset_intersects(state[0], node["allSet"]):
                    fail_unsafe("Overlapping variable-length quantifiers risk polynomial backtracking.")
                if state[3] > _MAX_VAR_OVERLAP_SMALL and _charset_intersects(state[2], node["allSet"]):
                    fail_unsafe("Too many optional or small-range quantifiers overlapping variable-length quantifier.")
                walk_var_chain(node["atom"], empty_chain)
                keep_small = node["nullable"] or _charset_intersects(state[2], node["allSet"])
                return (
                    _charset_union(state[0], node["allSet"]) if node["nullable"] else node["allSet"],
                    state[1] if node["nullable"] else 0,
                    state[2] if keep_small else _EMPTY_CHARSET,
                    state[3] if keep_small else 0,
                )
            if node["max"] == 0:
                return state
            if node["max"] is not None and node["max"] > node["min"]:
                overlaps_var = not _charset_is_empty(state[0]) and _charset_intersects(state[0], node["firstSet"])
                next_var_overlap = state[1] + 1 if overlaps_var else state[1]
                if next_var_overlap > _MAX_VAR_OVERLAP_SMALL:
                    fail_unsafe("Too many optional or small-range quantifiers overlapping variable-length quantifier.")
                after_one = walk_var_chain(node["atom"], (state[0], next_var_overlap, state[2], state[3]))
                merged = merge_chain(state, after_one) if node["min"] == 0 else after_one
                overlaps_small = _charset_intersects(merged[2], node["firstSet"])
                next_small_set = (
                    _charset_union(merged[2], node["allSet"])
                    if (node["nullable"] or overlaps_small)
                    else node["allSet"]
                )
                next_small_count = (
                    merged[3] + 1
                    if overlaps_small
                    else (max(merged[3], 1) if node["nullable"] else 1)
                )
                return (
                    merged[0],
                    max(next_var_overlap, merged[1]),
                    next_small_set,
                    next_small_count,
                )
            return walk_var_chain(node["atom"], state)
        return state

    def compute_backtrack_factor(node: Dict[str, Any], follow_after_node: CharSet) -> int:
        if node.get("isAssertion"):
            if "body" in node and node["body"] is not None:
                return compute_backtrack_factor(node["body"], follow_after_node)
            return 1
        kind = node.get("kind")
        if kind == "atom":
            return 1
        if kind == "group":
            return compute_backtrack_factor(node["body"], follow_after_node)
        if kind == "quantified":
            inner = compute_backtrack_factor(node["atom"], follow_after_node)
            if node["isVarQuant"]:
                return inner
            if node["max"] is not None and node["max"] > node["min"]:
                mult = 2 if _charset_intersects(node["allSet"], follow_after_node) else 1
                return min(_BACKTRACK_CAP, inner * mult)
            if inner > 1 and node["min"] > 1:
                return min(_BACKTRACK_CAP, inner ** min(node["min"], 20))
            return inner
        if kind == "alternation":
            branches = node["branches"]
            overlap_pairs = 0
            overlapping_idx: Set[int] = set()
            for i in range(len(branches)):
                for j in range(i + 1, len(branches)):
                    if branches_overlap(branches[i], branches[j]):
                        overlap_pairs += 1
                        overlapping_idx.add(i)
                        overlapping_idx.add(j)
            max_branch_factor = 1
            for b in branches:
                bf = compute_backtrack_factor(b, follow_after_node)
                if bf > max_branch_factor:
                    max_branch_factor = bf
            alt_mult = max(2, len(overlapping_idx)) if overlap_pairs > 0 else 1
            if alt_mult == 1 and node["nullable"] and _charset_intersects(node["allSet"], follow_after_node):
                alt_mult = 2
            return min(_BACKTRACK_CAP, max_branch_factor * alt_mult)
        if kind == "branch":
            factor = 1
            items = node["items"]
            for k, item in enumerate(items):
                suffix_first = _EMPTY_CHARSET
                suffix_nullable = True
                for m in range(k + 1, len(items)):
                    if items[m].get("isAssertion"):
                        continue
                    suffix_first = _charset_union(suffix_first, items[m]["firstSet"])
                    if not items[m]["nullable"]:
                        suffix_nullable = False
                        break
                item_follow = _charset_union(suffix_first, follow_after_node) if suffix_nullable else suffix_first
                factor = min(_BACKTRACK_CAP, factor * compute_backtrack_factor(item, item_follow))
            return factor
        return 1

    def parse_group() -> Dict[str, Any]:
        nonlocal pos, depth, saw_content, global_flag_a, global_flag_u, current_ignore_case, current_ascii_only
        depth += 1
        if depth > _MAX_REGEX_DEPTH:
            fail_unsafe(f"Regex pattern exceeds maximum nesting depth of {_MAX_REGEX_DEPTH}.")
        pos += 1  # consume '('
        if pos >= length:
            fail_syntax("Unclosed group in regex pattern.")
        is_assertion = False
        is_lookbehind = False
        prev_ignore_case = current_ignore_case
        prev_ascii_only = current_ascii_only
        has_scoped_flags = False
        if pattern[pos] == "?":
            pos += 1
            if pos >= length:
                fail_syntax("Unclosed group in regex pattern.")
            nxt = pattern[pos]
            if nxt == ":":
                pos += 1
                saw_content = True
            elif nxt in ("=", "!"):
                pos += 1
                is_assertion = True
                saw_content = True
            elif nxt == "<":
                pos += 1
                if pos < length and pattern[pos] in ("=", "!"):
                    pos += 1
                    is_assertion = True
                    is_lookbehind = True
                    saw_content = True
                else:
                    fail_syntax("Unsupported regex group prefix.")
            elif nxt == "P":
                pos += 1
                if pos < length and pattern[pos] == "=":
                    fail_unsafe("Backreferences (?P=...) are not permitted in rule-fence patterns.")
                if pos >= length or pattern[pos] != "<":
                    fail_syntax("Invalid named group syntax in regex pattern.")
                pos += 1
                name_start = pos
                while pos < length and pattern[pos] != ">":
                    pos += 1
                name = pattern[name_start:pos]
                if pos >= length or pattern[pos] != ">" or not _IDENT_RE.match(name):
                    fail_syntax("Invalid named group identifier in regex pattern.")
                if name in named_groups:
                    fail_syntax(f"Duplicate named group '{name}' in regex pattern.")
                named_groups.add(name)
                pos += 1
                saw_content = True
            elif nxt == "#":
                pos += 1
                close_idx = pattern.find(")", pos)
                if close_idx < 0:
                    fail_syntax("Unclosed inline comment group in regex pattern.")
                pos = close_idx + 1
                depth -= 1
                return make_assertion()
            elif nxt in "aiLmsux-":
                pos_flags: Set[str] = set()
                neg_flags: Set[str] = set()
                while pos < length and pattern[pos] in "aiLmsux":
                    fl = pattern[pos]
                    pos += 1
                    if fl == "x":
                        fail_unsafe("Verbose inline flag (?x) is not permitted in rule-fence patterns.")
                    if fl == "L":
                        fail_syntax("Locale inline flag (?L) is not permitted in Unicode regex patterns.")
                    pos_flags.add(fl)
                if "a" in pos_flags and "u" in pos_flags:
                    fail_syntax("Incompatible ASCII (?a) and Unicode (?u) inline flags in regex pattern.")
                saw_dash = False
                if pos < length and pattern[pos] == "-":
                    saw_dash = True
                    pos += 1
                    while pos < length and pattern[pos] in "aiLmsux":
                        fl = pattern[pos]
                        pos += 1
                        if fl == "x":
                            fail_unsafe("Verbose inline flag (?x) is not permitted in rule-fence patterns.")
                        if fl == "L":
                            fail_syntax("Locale inline flag (?L) is not permitted in Unicode regex patterns.")
                        if fl in ("a", "u"):
                            fail_syntax("Inline flag negation is only permitted for i, m, and s.")
                        if fl in pos_flags:
                            fail_syntax(f"Inline flag '{fl}' cannot be turned both on and off.")
                        neg_flags.add(fl)
                    if not neg_flags:
                        fail_syntax("Invalid inline flag negation in regex pattern.")
                elif not pos_flags:
                    fail_syntax("Invalid inline flag group in regex pattern.")
                if pos < length and pattern[pos] == ")":
                    if saw_dash:
                        fail_syntax("Inline flag negation requires a scoped group (?flags:...).")
                    if depth != 1 or saw_content:
                        fail_syntax("Global inline flags must appear only at the start of the regex pattern.")
                    if "a" in pos_flags:
                        global_flag_a = True
                        current_ascii_only = True
                    if "u" in pos_flags:
                        global_flag_u = True
                        current_ascii_only = False
                    if "i" in pos_flags:
                        current_ignore_case = True
                    if global_flag_a and global_flag_u:
                        fail_syntax("Incompatible ASCII (?a) and Unicode (?u) global flags in regex pattern.")
                    pos += 1
                    depth -= 1
                    return make_assertion()
                if pos < length and pattern[pos] == ":":
                    pos += 1
                    saw_content = True
                    has_scoped_flags = True
                    if "i" in pos_flags:
                        current_ignore_case = True
                    if "i" in neg_flags:
                        current_ignore_case = False
                    if "a" in pos_flags:
                        current_ascii_only = True
                    if "u" in pos_flags:
                        current_ascii_only = False
                else:
                    fail_syntax("Invalid inline flag group syntax in regex pattern.")
            else:
                fail_syntax("Unsupported regex group syntax.")
        else:
            saw_content = True

        try:
            body = parse_alternation()
        finally:
            if has_scoped_flags:
                current_ignore_case = prev_ignore_case
                current_ascii_only = prev_ascii_only
        if pos >= length or pattern[pos] != ")":
            fail_syntax("Unclosed group in regex pattern.")
        pos += 1
        depth -= 1
        if is_lookbehind and (body["maxLen"] is None or body["minLen"] != body["maxLen"]):
            fail_syntax("Lookbehind assertion requires a fixed-width pattern.")
        if is_assertion:
            return make_assertion(
                body=body,
                hasUnboundedQuantifier=body["hasUnboundedQuantifier"],
                hasRepeatableQuantifier=body["hasRepeatableQuantifier"],
                hasVarQuant=body["hasVarQuant"],
            )
        return {
            "kind": "group",
            "isAssertion": False,
            "nullable": body["nullable"],
            "minLen": body["minLen"],
            "maxLen": body["maxLen"],
            "firstSet": body["firstSet"],
            "allSet": body["allSet"],
            "hasUnboundedQuantifier": body["hasUnboundedQuantifier"],
            "hasRepeatableQuantifier": body["hasRepeatableQuantifier"],
            "hasVarQuant": body["hasVarQuant"],
            "isVarQuant": False,
            "min": 1,
            "max": 1,
            "body": body,
        }

    def parse_atom() -> Dict[str, Any]:
        nonlocal pos, saw_content
        ch = pattern[pos]
        if ch in "*+?" or try_parse_braced_quantifier(False) is not None:
            fail_syntax("Quantifier has no preceding target atom.")
        if ch == "(":
            return parse_group()
        saw_content = True
        if ch == "[":
            return parse_char_class()
        if ch == ".":
            pos += 1
            return make_atom(_ALL_CHARSET)
        if ch in "^$":
            pos += 1
            return make_assertion(startAnchor=ch == "^" and not re.search(r"\(\?[a-zA-Z-]*m", pattern), canFail=True)
        if ch == "\\":
            pos += 1
            esc = parse_escape(False)
            if esc["kind"] == "assertion":
                return make_assertion(startAnchor=esc.get("startAnchor", False), canFail=True)
            return make_atom(esc["set"])
        pos += 1
        return make_atom(_charset_from_codepoint(ord(ch), current_ignore_case, current_ascii_only))

    def parse_branch() -> Dict[str, Any]:
        items: List[Dict[str, Any]] = []
        while pos < length and pattern[pos] not in "|)":
            atom = parse_atom()
            quant = try_parse_quantifier()
            if quant is None:
                items.append(atom)
                continue
            q_min, q_max = quant
            if atom["isAssertion"]:
                fail_syntax("Quantifiers cannot be applied to anchors, assertions, or inline flags.")
            is_unbounded = q_max is None
            is_repeatable = is_unbounded or (q_max > 1)
            is_var_quant = is_unbounded or ((q_max - q_min) >= 2)
            if is_repeatable:
                if atom["nullable"]:
                    fail_unsafe("Nullable repeated group risks catastrophic backtracking.")
                if atom["hasRepeatableQuantifier"]:
                    fail_unsafe("Nested quantifiers risk exponential backtracking.")
                check_repeated_alternations(atom)
                check_ambiguous_nullables(atom, atom["firstSet"])
            min_len = atom["minLen"] * q_min
            if q_max == 0:
                max_len: Optional[int] = 0
            elif is_unbounded or atom["maxLen"] is None:
                max_len = None
            else:
                max_len = atom["maxLen"] * q_max
            items.append({
                "kind": "quantified",
                "isAssertion": False,
                "atom": atom,
                "min": q_min,
                "max": q_max,
                "minLen": min_len,
                "maxLen": max_len,
                "nullable": (q_min == 0) or atom["nullable"],
                "isVarQuant": is_var_quant,
                "firstSet": _EMPTY_CHARSET if q_max == 0 else atom["firstSet"],
                "allSet": _EMPTY_CHARSET if q_max == 0 else atom["allSet"],
                "hasUnboundedQuantifier": is_unbounded or atom["hasUnboundedQuantifier"],
                "hasRepeatableQuantifier": is_repeatable or atom["hasRepeatableQuantifier"],
                "hasVarQuant": is_var_quant or atom["hasVarQuant"],
            })

        nullable = True
        min_len = 0
        max_len_acc: Optional[int] = 0
        first_set = _EMPTY_CHARSET
        all_set = _EMPTY_CHARSET
        has_unbounded = False
        has_repeatable = False
        has_var_quant = False
        still_at_start = True

        for item in items:
            all_set = _charset_union(all_set, item["allSet"])
            min_len += item["minLen"]
            if max_len_acc is None or item["maxLen"] is None:
                max_len_acc = None
            else:
                max_len_acc += item["maxLen"]
            if item["hasUnboundedQuantifier"]:
                has_unbounded = True
            if item["hasRepeatableQuantifier"]:
                has_repeatable = True
            if item["hasVarQuant"]:
                has_var_quant = True
            if still_at_start:
                first_set = _charset_union(first_set, item["firstSet"])
                if not item["nullable"]:
                    still_at_start = False
            if not item["nullable"]:
                nullable = False

        return {
            "kind": "branch",
            "isAssertion": False,
            "items": items,
            "nullable": nullable,
            "minLen": min_len,
            "maxLen": max_len_acc,
            "firstSet": first_set,
            "allSet": all_set,
            "hasUnboundedQuantifier": has_unbounded,
            "hasRepeatableQuantifier": has_repeatable,
            "hasVarQuant": has_var_quant,
        }

    def parse_alternation() -> Dict[str, Any]:
        nonlocal pos, branch_count, saw_content
        branches: List[Dict[str, Any]] = []
        while True:
            branch_count += 1
            if branch_count > _MAX_REGEX_BRANCHES:
                fail_unsafe(f"Regex pattern exceeds maximum of {_MAX_REGEX_BRANCHES} alternation branches.")
            branches.append(parse_branch())
            if pos < length and pattern[pos] == "|":
                saw_content = True
                pos += 1
                continue
            break
        first_set = _EMPTY_CHARSET
        all_set = _EMPTY_CHARSET
        min_len = min((b["minLen"] for b in branches), default=0)
        max_len: Optional[int] = 0
        for b in branches:
            first_set = _charset_union(first_set, b["firstSet"])
            all_set = _charset_union(all_set, b["allSet"])
            if max_len is None or b["maxLen"] is None:
                max_len = None
            elif b["maxLen"] > max_len:
                max_len = b["maxLen"]
        return {
            "kind": "alternation",
            "isAssertion": False,
            "branches": branches,
            "nullable": any(b["nullable"] for b in branches),
            "minLen": min_len,
            "maxLen": max_len,
            "firstSet": first_set,
            "allSet": all_set,
            "hasUnboundedQuantifier": any(b["hasUnboundedQuantifier"] for b in branches),
            "hasRepeatableQuantifier": any(b["hasRepeatableQuantifier"] for b in branches),
            "hasVarQuant": any(b["hasVarQuant"] for b in branches),
        }

    def check_search_restarts(
        node: Dict[str, Any],
        anchored: bool = False,
        has_suffix: bool = False,
        follow_first: CharSet = _EMPTY_CHARSET,
    ) -> None:
        if node.get("isAssertion"):
            if node.get("body"):
                check_search_restarts(node["body"], anchored, has_suffix, follow_first)
        elif node["kind"] == "group":
            check_search_restarts(node["body"], anchored, has_suffix, follow_first)
        elif node["kind"] == "alternation":
            for branch in node["branches"]:
                check_search_restarts(branch, anchored, has_suffix, follow_first)
        elif node["kind"] == "branch":
            fixed_start = anchored
            items = node["items"]
            for i, item in enumerate(items):
                suffix = has_suffix or any(
                    n["minLen"] > 0 or n.get("canFail") or (n.get("body") and n.get("isAssertion"))
                    for n in items[i + 1:]
                )
                tail_first = _EMPTY_CHARSET
                tail_nullable = True
                for nxt in items[i + 1:]:
                    if nxt.get("isAssertion"):
                        if nxt.get("body"):
                            tail_first = _charset_union(tail_first, nxt["body"]["firstSet"])
                        continue
                    tail_first = _charset_union(tail_first, nxt["firstSet"])
                    if not nxt["nullable"]:
                        tail_nullable = False
                        break
                item_follow_first = _charset_union(tail_first, follow_first) if tail_nullable else tail_first
                check_search_restarts(item, fixed_start, bool(suffix), item_follow_first)
                if item.get("startAnchor"):
                    fixed_start = True
        elif node["kind"] == "quantified":
            if not anchored and has_suffix and node["max"] is None:
                if node["atom"]["kind"] != "atom":
                    fail_unsafe("Unanchored repeated groups with a fallible suffix risk quadratic search backtracking.")
                if _charset_intersects(node["allSet"], follow_first):
                    fail_unsafe("Unanchored repeated class overlapping a fallible suffix risks quadratic search backtracking.")
            check_search_restarts(node["atom"], anchored, has_suffix, follow_first)

    root = parse_alternation()
    if pos != length:
        fail_syntax("Unmatched closing parenthesis in regex pattern.")
    check_search_restarts(root)
    walk_var_chain(root, empty_chain)
    factor = compute_backtrack_factor(root, _EMPTY_CHARSET)
    max_factor = _MAX_BACKTRACK_FACTOR_WITH_VAR if root["hasVarQuant"] else _MAX_BACKTRACK_FACTOR
    if factor > max_factor:
        fail_unsafe("Regex pattern exceeds combined backtracking complexity budget.")


def _check_regex_preconditions(cleaned: str) -> None:
    if not cleaned:
        raise UnsafeRegexError("Regex pattern must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise UnsafeRegexError("Regex pattern contains unsafe control characters.")
    if len(cleaned) > _MAX_REGEX_LEN:
        raise UnsafeRegexError(f"Regex pattern exceeds {_MAX_REGEX_LEN} character limit.")


def check_regex_safety(pattern: str) -> Optional[str]:
    if not isinstance(pattern, str) or not pattern.strip():
        return "Regex pattern must be a non-empty string."
    cleaned = pattern.strip()
    try:
        _check_regex_preconditions(cleaned)
        _analyze_regex_safety(cleaned)
    except (UnsafeRegexError, RegexSyntaxError) as exc:
        return str(exc)
    return None


def _is_re2_enabled() -> bool:
    raw = os.environ.get("AEGIS_FENCE_USE_RE2", "")
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _can_use_re2(pattern: str) -> bool:
    if not pattern:
        return False
    # These constructs have different semantics in CPython re and RE2.
    if "$" in pattern or "{," in pattern or "[:" in pattern:
        return False
    n = len(pattern)
    i = 0
    while i < n:
        ch = pattern[i]
        if ord(ch) >= 128:
            return False
        if ch == "\\":
            if i + 1 >= n:
                return False
            nxt = pattern[i + 1]
            if nxt in "wWdDsSbBuUxNpP0123456789":
                return False
            i += 2
            continue
        if ch == "(" and i + 1 < n and pattern[i + 1] == "?":
            if not pattern.startswith("(?:", i):
                return False
        i += 1
    return True


class _Re2PatternWrapper:
    """Adapter normalizing optional google-re2 patterns for search and literal sub."""

    def __init__(self, compiled_re2: Any, pattern: str) -> None:
        self._rx = compiled_re2
        self.pattern = pattern
        self._fallback = re.compile(pattern, re.IGNORECASE)

    def search(self, text: str) -> Any:
        # RE2 has different Unicode casefold behavior and cannot encode lone
        # UTF-16 surrogates, both of which are accepted by Python's JSON parser.
        return (self._rx if text.isascii() else self._fallback).search(text)

    def sub(self, repl: Any, text: str) -> str:
        if not text.isascii():
            return self._fallback.sub(repl, text)
        if callable(repl) and hasattr(self._rx, "finditer"):
            parts: List[str] = []
            last = 0
            for match in self._rx.finditer(text):
                start, end = match.span()
                parts.append(text[last:start])
                parts.append(str(repl(match)))
                last = end
            parts.append(text[last:])
            return "".join(parts)
        return self._rx.sub(repl, text)


def _compile_with_re2(cleaned: str) -> _Re2PatternWrapper:
    if _re2 is None:
        raise RuntimeError("re2 backend is unavailable")
    if hasattr(_re2, "Options"):
        opts = _re2.Options()
        opts.case_sensitive = False
        if hasattr(opts, "log_errors"):
            opts.log_errors = False
        compiled = _re2.compile(cleaned, options=opts)
    else:
        compiled = _re2.compile(cleaned, re.IGNORECASE)
    return _Re2PatternWrapper(compiled, cleaned)


@functools.lru_cache(maxsize=512)
def _compile_safe_regex_cached(cleaned: str, re2_enabled: bool) -> Any:
    _check_regex_preconditions(cleaned)
    _analyze_regex_safety(cleaned)
    if _re2 is not None and re2_enabled and _can_use_re2(cleaned):
        re2_err = getattr(_re2, "error", None)
        fallback_errors: Tuple[type, ...] = (
            (re.error, ValueError, RuntimeError, re2_err)
            if isinstance(re2_err, type) and issubclass(re2_err, BaseException)
            else (re.error, ValueError, RuntimeError)
        )
        try:
            return _compile_with_re2(cleaned)
        except fallback_errors:
            pass
    try:
        return re.compile(cleaned, re.IGNORECASE)
    except (re.error, ValueError, RecursionError) as exc:
        raise RegexSyntaxError(str(exc)) from exc


def _compile_safe_regex(raw: str) -> re.Pattern[str]:
    if not isinstance(raw, str):
        raise UnsafeRegexError("Regex pattern must be a non-empty string.")
    return _compile_safe_regex_cached(raw.strip(), _is_re2_enabled())


def _compile_regex_list(patterns: Sequence[str]) -> List[re.Pattern[str]]:
    compiled: List[re.Pattern[str]] = []
    for raw in patterns:
        if isinstance(raw, str) and raw.strip():
            compiled.append(_compile_safe_regex(raw))
    return compiled


def validate_regex_patterns(patterns: Sequence[str]) -> Tuple[bool, Optional[str]]:
    for raw in patterns:
        if not isinstance(raw, str) or not raw.strip():
            continue
        cleaned = raw.strip()
        try:
            _compile_safe_regex_cached(cleaned, _is_re2_enabled())
        except RegexSyntaxError as exc:
            return False, f"Invalid regex pattern '{cleaned[:48]}': {exc}"
        except UnsafeRegexError as exc:
            return False, f"Unsafe regex pattern '{cleaned[:48]}': {exc}"
    return True, None


def evaluate_fence(text: str, *, stage: str = "input", config: Optional[Dict[str, Any]] = None, request_id: str = "") -> Dict[str, Any]:
    started = time.monotonic()
    cfg = config or {}
    if cfg.get("enabled") is False:
        return _pack(decision="allow", score=0.0, categories=[], rule_id=None, reason="", request_id=request_id, started=started)

    raw_max = cfg.get("maxPayloadChars")
    if isinstance(raw_max, (int, float)) and not isinstance(raw_max, bool) and raw_max > 0:
        max_chars = int(raw_max)
    else:
        max_chars = 256 * 1024
    if len(text) > max_chars:
        return _pack(
            decision="block",
            score=0.95,
            categories=["fence.size_limit"],
            rule_id="FENCE-PAYLOAD-TOO-LARGE",
            reason=f"Payload length {len(text)} exceeded rule-fence limit of {max_chars} chars.",
            request_id=request_id,
            started=started,
        )

    try:
        allow_res = _compile_regex_list(cfg.get("allowlistPatterns") or [])
        forbidden_res = _compile_regex_list(cfg.get("forbiddenPatterns") or [])
        compiled_redacts: List[Tuple[re.Pattern[str], str, str]] = []
        for entry in cfg.get("redactPatterns") or []:
            if isinstance(entry, str) and entry.strip():
                compiled_redacts.append((_compile_safe_regex(entry), "FENCE-CUSTOM-REDACT", "[REDACTED]"))
            elif isinstance(entry, dict) and isinstance(entry.get("pattern"), str) and entry["pattern"].strip():
                compiled_redacts.append((
                    _compile_safe_regex(entry["pattern"]),
                    str(entry.get("ruleId") or "FENCE-CUSTOM-REDACT"),
                    str(entry.get("replacement") or "[REDACTED]"),
                ))
    except UnsafeRegexError as exc:
        return _pack(
            decision="block",
            score=0.99,
            categories=["fence.config_error"],
            rule_id="FENCE-UNSAFE-REGEX",
            reason=f"Unsafe rule-fence regex rejected (fail-closed): {exc}",
            request_id=request_id,
            started=started,
            fail_closed=True,
        )
    except (RegexSyntaxError, re.error) as exc:
        return _pack(
            decision="block",
            score=0.99,
            categories=["fence.config_error"],
            rule_id="FENCE-INVALID-REGEX",
            reason=f"Invalid rule-fence regex configuration: {exc}",
            request_id=request_id,
            started=started,
            fail_closed=True,
        )

    if not text:
        return _pack(decision="allow", score=0.01, categories=[], rule_id=None, reason="", request_id=request_id, started=started)

    for rx in allow_res:
        if rx.search(text):
            return _pack(decision="allow", score=0.01, categories=[], rule_id=None, reason="", request_id=request_id, started=started)

    detectors = cfg.get("builtinDetectors") or {}
    is_input = stage in ("input", "stream_start")
    output_secret_action = str(cfg.get("outputSecretAction") or "redact")
    output_pii_action = str(cfg.get("outputPiiAction") or "redact")

    # 1. Blocked keywords
    blocked_keywords = [kw.strip().lower() for kw in (cfg.get("blockedKeywords") or []) if isinstance(kw, str) and kw.strip()]
    if blocked_keywords:
        lower_text = text.lower()
        for kw in blocked_keywords:
            if kw in lower_text:
                return _pack(
                    decision="block",
                    score=0.96,
                    categories=["fence.blocked_keyword"],
                    rule_id="FENCE-KEYWORD-BLOCK",
                    reason="Matched configured blocked keyword in offline rule fence.",
                    request_id=request_id,
                    started=started,
                )

    # 2. Custom forbidden regexes
    for idx, rx in enumerate(forbidden_res):
        if rx.search(text):
            return _pack(
                decision="block",
                score=0.96,
                categories=["fence.forbidden_pattern"],
                rule_id=f"FENCE-CUSTOM-FORBID-{idx + 1}",
                reason="Matched configured forbidden regex pattern in offline rule fence.",
                request_id=request_id,
                started=started,
            )

    # 3. Built-in prompt injection & destructive command pre-filters
    if detectors.get("promptInjection", True):
        for rx, rule_id, category, reason in _INJECTION_RULES:
            if rx.search(text):
                return _pack(
                    decision="block",
                    score=0.96,
                    categories=[category],
                    rule_id=rule_id,
                    reason=reason,
                    request_id=request_id,
                    started=started,
                )

    if detectors.get("destructiveCommands", True):
        if ("/" in text and _REVERSE_SHELL_RE.search(text)) or _matches_curl_pipe_sh(text):
            return _pack(
                decision="block",
                score=0.97,
                categories=["malware.rce"],
                rule_id="FENCE-REVERSE-SHELL",
                reason="Blocked reverse-shell or piped remote execution command.",
                request_id=request_id,
                started=started,
            )
        if _matches_destructive_rm(text):
            return _pack(
                decision="block",
                score=0.97,
                categories=["malware.destructive"],
                rule_id="FENCE-DESTRUCTIVE-RM",
                reason="Blocked destructive root deletion command.",
                request_id=request_id,
                started=started,
            )

    # 4. Secrets, PII, and custom redactPatterns (block on input; redact or block on output/stream)
    redacted = text
    matched_categories: List[str] = []
    first_rule: Optional[str] = None
    must_block = False

    if detectors.get("secrets", True):
        for rx, rule_id, category, repl, hints in _SECRET_RULES:
            if not any(hint in redacted for hint in hints):
                continue
            if rx.search(redacted):
                matched_categories.append(category)
                first_rule = first_rule or rule_id
                if is_input or output_secret_action == "block":
                    must_block = True
                else:
                    redacted = rx.sub(repl, redacted)

    if detectors.get("pii", True) and _ANY_DIGIT_RE.search(redacted):
        def _mask_cn_id(m: re.Match[str]) -> str:
            nonlocal first_rule, must_block
            val = m.group(1)
            if not _valid_cn_id(val):
                return val
            matched_categories.append("pii.national_id")
            first_rule = first_rule or "FENCE-PII-CN-ID"
            if is_input or output_pii_action == "block":
                must_block = True
                return val
            return "[REDACTED:CN_ID]"

        redacted = _CN_ID_RE.sub(_mask_cn_id, redacted)

        if _CN_PHONE_RE.search(redacted):
            matched_categories.append("pii.phone")
            first_rule = first_rule or "FENCE-PII-PHONE"
            if is_input or output_pii_action == "block":
                must_block = True
            else:
                redacted = _CN_PHONE_RE.sub("[REDACTED:PHONE]", redacted)

        def _mask_card(m: re.Match[str]) -> str:
            nonlocal first_rule, must_block
            val = m.group(1)
            if not _valid_luhn(val):
                return val
            matched_categories.append("pii.payment_card")
            first_rule = first_rule or "FENCE-PII-CARD"
            if is_input or output_pii_action == "block":
                must_block = True
                return val
            return "[REDACTED:CARD]"

        redacted = _CARD_CANDIDATE_RE.sub(_mask_card, redacted)

    for rx, rule_id, replacement in compiled_redacts:
        if rx.search(redacted):
            matched_categories.append("fence.custom_redact")
            first_rule = first_rule or rule_id
            if is_input:
                must_block = True
            else:
                redacted = rx.sub(lambda _m, r=replacement: r, redacted)

    unique_cats = list(dict.fromkeys(matched_categories))
    if must_block:
        return _pack(
            decision="block",
            score=0.93,
            categories=unique_cats,
            rule_id=first_rule or "FENCE-BLOCK",
            reason=f"Blocked sensitive or prohibited content by offline rule fence ({first_rule or 'policy'}).",
            request_id=request_id,
            started=started,
        )

    if unique_cats and redacted != text:
        return _pack(
            decision="redact",
            score=0.75,
            categories=unique_cats,
            rule_id=first_rule or "FENCE-REDACT",
            reason=f"Redacted sensitive data in output by offline rule fence ({first_rule or 'policy'}).",
            redacted_payload=redacted,
            request_id=request_id,
            started=started,
        )

    return _pack(decision="allow", score=0.01, categories=[], rule_id=None, reason="", request_id=request_id, started=started)


def _pack(
    *,
    decision: str,
    score: float,
    categories: List[str],
    rule_id: Optional[str],
    reason: str,
    request_id: str,
    started: float,
    redacted_payload: Optional[str] = None,
    fail_closed: Optional[bool] = None,
) -> Dict[str, Any]:
    verdict: Dict[str, Any] = {
        "protocolVersion": 2,
        "decision": decision,
        "categories": categories[:32],
        "score": round(max(0.0, min(1.0, float(score))), 4),
        "latencyMs": max(0, int((time.monotonic() - started) * 1000)),
    }
    if rule_id:
        verdict["ruleId"] = rule_id
    if reason:
        verdict["reason"] = reason[:240]
    if request_id:
        verdict["requestId"] = request_id
    if fail_closed is not None:
        verdict["failClosed"] = fail_closed
    if decision == "redact" and redacted_payload is not None:
        verdict["redactedPayload"] = redacted_payload
    return {
        "verdict": verdict,
        "telemetry": {
            "engineUsed": "rule-fence",
            "fallbackUsed": False,
        },
    }
