#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify and synchronize CPython re Unicode tables across JS and Python rule-fence evaluators."""

from __future__ import annotations

import argparse
import re
import sys
import unicodedata
from pathlib import Path
from typing import Iterable, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
JS_PATH = ROOT / "packages" / "shared" / "src" / "fence-config.mjs"
PY_PATH = ROOT / "plugins" / "rule-fence" / "engine" / "detector.py"

JS_TABLE_KEYS = (
    "CASEFOLD_GROUPS",
    "UNICODE_DIGIT_RANGES",
    "UNICODE_WORD_RANGES",
    "UNICODE_SPACE_RANGES",
)
PY_TABLE_KEYS = (
    "_CASEFOLD_GROUPS",
    "_UNICODE_DIGIT_RANGES",
    "_UNICODE_WORD_RANGES",
    "_UNICODE_SPACE_RANGES",
)


def _decode_rows(body: str) -> Tuple[Tuple[int, ...], ...]:
    return tuple(
        tuple(int(part, 16) for part in token.split(","))
        for token in body.split()
    )


def _encode_rows(rows: Iterable[Sequence[int]], *, max_width: int = 118) -> str:
    tokens = [",".join(f"{cp:x}" for cp in row) for row in rows]
    lines = []
    current = ""
    for token in tokens:
        candidate = token if not current else f"{current} {token}"
        if current and len(candidate) > max_width:
            lines.append(current)
            current = token
        else:
            current = candidate
    if current:
        lines.append(current)
    return "\n".join(lines)


def _extract_js(text: str) -> Tuple[str, Tuple[Tuple[Tuple[int, ...], ...], ...]]:
    ver_match = re.search(r"const\s+REGEX_UNICODE_VERSION\s*=\s*'([^']+)'\s*;", text)
    if not ver_match:
        raise ValueError(f"Missing REGEX_UNICODE_VERSION in {JS_PATH}")
    tables = []
    for key in JS_TABLE_KEYS:
        m = re.search(rf"const\s+{re.escape(key)}\s*=\s*decodeUnicodeRows\(`([\s\S]*?)`\);", text)
        if not m:
            raise ValueError(f"Missing {key} in {JS_PATH}")
        tables.append(_decode_rows(m.group(1)))
    return ver_match.group(1), tuple(tables)


def _extract_py(text: str) -> Tuple[str, Tuple[Tuple[Tuple[int, ...], ...], ...]]:
    ver_match = re.search(r'_REGEX_UNICODE_VERSION\s*=\s*"([^"]+)"', text)
    if not ver_match:
        raise ValueError(f"Missing _REGEX_UNICODE_VERSION in {PY_PATH}")
    tables = []
    for key in PY_TABLE_KEYS:
        m = re.search(rf'{re.escape(key)}\s*=\s*_decode_unicode_rows\("""([\s\S]*?)"""\)', text)
        if not m:
            raise ValueError(f"Missing {key} in {PY_PATH}")
        tables.append(_decode_rows(m.group(1)))
    return ver_match.group(1), tuple(tables)


def _generate_live_tables() -> Tuple[str, Tuple[Tuple[Tuple[int, ...], ...], ...]]:
    import _sre

    try:
        from re._casefix import _EXTRA_CASES
    except ImportError:  # Python 3.10
        from sre_compile import _EXTRA_CASES

    groups = {}
    category_regexes = (re.compile(r"\d"), re.compile(r"\w"), re.compile(r"\s"))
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
        for idx, rx in enumerate(category_regexes):
            matched = rx.fullmatch(ch) is not None
            if matched and starts[idx] is None:
                starts[idx] = cp
            elif not matched and starts[idx] is not None:
                ranges[idx].append((starts[idx], cp - 1))
                starts[idx] = None

    for idx, start in enumerate(starts):
        if start is not None:
            ranges[idx].append((start, 0x10FFFF))

    folds = tuple(sorted((tuple(sorted(g)) for g in groups.values() if len(g) > 1), key=lambda g: g[0]))
    return unicodedata.unidata_version, (folds, *(tuple(items) for items in ranges))


def _replace_js(text: str, version: str, encoded: Sequence[str]) -> str:
    updated = re.sub(
        r"// Generated from CPython re Unicode [^\n]+\n",
        f"// Generated from CPython re Unicode {version}: all 0..0x10ffff code points.\n",
        text,
        count=1,
    )
    updated, ver_subs = re.subn(
        r"(const\s+REGEX_UNICODE_VERSION\s*=\s*')[^']+('\s*;)",
        rf"\g<1>{version}\g<2>",
        updated,
        count=1,
    )
    if ver_subs != 1:
        raise ValueError(f"Failed to replace REGEX_UNICODE_VERSION in {JS_PATH}")
    for key, body in zip(JS_TABLE_KEYS, encoded):
        updated, count = re.subn(
            rf"(const\s+{re.escape(key)}\s*=\s*decodeUnicodeRows\(`\n?)[\s\S]*?(\n?`\);)",
            rf"\g<1>{body}\g<2>",
            updated,
            count=1,
        )
        if count != 1:
            raise ValueError(f"Failed to replace {key} in {JS_PATH}")
    return updated


def _replace_py(text: str, version: str, encoded: Sequence[str]) -> str:
    updated = re.sub(
        r"# Generated from CPython re Unicode [^\n]+\n",
        f"# Generated from CPython re Unicode {version}, scanning all 0..0x10ffff code points.\n",
        text,
        count=1,
    )
    updated, ver_subs = re.subn(
        r'(_REGEX_UNICODE_VERSION\s*=\s*")[^"]+(")',
        rf"\g<1>{version}\g<2>",
        updated,
        count=1,
    )
    if ver_subs != 1:
        raise ValueError(f"Failed to replace _REGEX_UNICODE_VERSION in {PY_PATH}")
    for key, body in zip(PY_TABLE_KEYS, encoded):
        updated, count = re.subn(
            rf'({re.escape(key)}\s*=\s*_decode_unicode_rows\("""\n?)[\s\S]*?(\n?"""\))',
            rf"\g<1>{body}\g<2>",
            updated,
            count=1,
        )
        if count != 1:
            raise ValueError(f"Failed to replace {key} in {PY_PATH}")
    return updated


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check or synchronize regex Unicode tables between JS and Python.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify JS/Python parity (default).")
    mode.add_argument("--write", action="store_true", help="Regenerate both files from current Python unicodedata.")
    args = parser.parse_args(argv)

    if args.write:
        version, live_tables = _generate_live_tables()
        encoded = [_encode_rows(tbl) for tbl in live_tables]
        js_orig = JS_PATH.read_text(encoding="utf-8")
        py_orig = PY_PATH.read_text(encoding="utf-8")
        js_next = _replace_js(js_orig, version, encoded)
        py_next = _replace_py(py_orig, version, encoded)
        changed = []
        if js_next != js_orig:
            JS_PATH.write_text(js_next, encoding="utf-8")
            changed.append(str(JS_PATH.relative_to(ROOT)))
        if py_next != py_orig:
            PY_PATH.write_text(py_next, encoding="utf-8")
            changed.append(str(PY_PATH.relative_to(ROOT)))
        print(
            f"[ok] Synchronized regex Unicode {version} tables "
            f"({', '.join(changed) if changed else 'already up to date'})."
        )
        return 0

    js_text = JS_PATH.read_text(encoding="utf-8")
    py_text = PY_PATH.read_text(encoding="utf-8")
    js_ver, js_tables = _extract_js(js_text)
    py_ver, py_tables = _extract_py(py_text)

    if js_ver != py_ver:
        print(
            f"[fail] Unicode version mismatch: JS={js_ver!r} vs Python={py_ver!r}",
            file=sys.stderr,
        )
        return 1

    for idx, (js_key, py_key) in enumerate(zip(JS_TABLE_KEYS, PY_TABLE_KEYS)):
        if js_tables[idx] != py_tables[idx]:
            print(
                f"[fail] Table drift between JS {js_key} ({len(js_tables[idx])} entries) "
                f"and Python {py_key} ({len(py_tables[idx])} entries).",
                file=sys.stderr,
            )
            return 1

    host_ver = unicodedata.unidata_version
    if host_ver == js_ver:
        _, live_tables = _generate_live_tables()
        for idx, (js_key, py_key) in enumerate(zip(JS_TABLE_KEYS, PY_TABLE_KEYS)):
            if py_tables[idx] != live_tables[idx]:
                print(
                    f"[fail] Embedded {js_key}/{py_key} differs from live CPython re oracle "
                    f"(Unicode {host_ver}). Run --write to update.",
                    file=sys.stderr,
                )
                return 1
        print(
            f"[ok] Regex Unicode {js_ver} tables verified: JS == Python == live CPython oracle "
            f"(casefold={len(py_tables[0])}, digit={len(py_tables[1])}, word={len(py_tables[2])}, space={len(py_tables[3])})."
        )
    else:
        print(
            f"[ok] Regex Unicode {js_ver} tables verified JS <-> Python parity "
            f"(host Python uses Unicode {host_ver}; live oracle cross-check skipped)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
