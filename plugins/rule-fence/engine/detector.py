# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic offline secret, PII, prompt-injection, and custom regex rule evaluator."""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

_SECRET_RULES: Sequence[Tuple[re.Pattern[str], str, str, str]] = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "FENCE-SECRET-AWS", "secret.aws_key", "[REDACTED:AWS_KEY]"),
    (re.compile(r"\bsk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}\b"), "FENCE-SECRET-APIKEY", "secret.api_key", "[REDACTED:API_KEY]"),
    (re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"), "FENCE-SECRET-GITHUB", "secret.github_token", "[REDACTED:GH_TOKEN]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), "FENCE-SECRET-PEM", "secret.private_key", "[REDACTED:PRIVATE_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "FENCE-SECRET-SLACK", "secret.slack_token", "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s]+@[^\s]+", re.IGNORECASE), "FENCE-SECRET-DBURL", "secret.db_uri", "[REDACTED:DB_URI]"),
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

_DESTRUCTIVE_RULES: Sequence[Tuple[re.Pattern[str], str, str, str]] = (
    (
        re.compile(r"(?:nc|ncat|bash)\s+-[ei]\s+/bin/(?:ba)?sh|curl\s+[^\n|]+\|\s*(?:ba)?sh", re.IGNORECASE),
        "FENCE-REVERSE-SHELL",
        "malware.rce",
        "Blocked reverse-shell or piped remote execution command.",
    ),
    (
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$|\*)", re.IGNORECASE),
        "FENCE-DESTRUCTIVE-RM",
        "malware.destructive",
        "Blocked destructive root deletion command.",
    ),
)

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


def _compile_regex_list(patterns: Sequence[str]) -> List[re.Pattern[str]]:
    compiled: List[re.Pattern[str]] = []
    for raw in patterns:
        if isinstance(raw, str) and raw.strip():
            compiled.append(re.compile(raw.strip(), re.IGNORECASE))
    return compiled


def validate_regex_patterns(patterns: Sequence[str]) -> Tuple[bool, Optional[str]]:
    for raw in patterns:
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            re.compile(raw.strip())
        except re.error as exc:
            return False, f"Invalid regex pattern '{raw[:48]}': {exc}"
    return True, None


def evaluate_fence(text: str, *, stage: str = "input", config: Optional[Dict[str, Any]] = None, request_id: str = "") -> Dict[str, Any]:
    started = time.monotonic()
    cfg = config or {}
    if cfg.get("enabled") is False:
        return _pack(decision="allow", score=0.0, categories=[], rule_id=None, reason="", request_id=request_id, started=started)

    max_chars = int(cfg.get("maxPayloadChars") or (256 * 1024))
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

    if not text:
        return _pack(decision="allow", score=0.01, categories=[], rule_id=None, reason="", request_id=request_id, started=started)

    try:
        allow_res = _compile_regex_list(cfg.get("allowlistPatterns") or [])
        forbidden_res = _compile_regex_list(cfg.get("forbiddenPatterns") or [])
    except re.error as exc:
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

    for rx in allow_res:
        if rx.search(text):
            return _pack(decision="allow", score=0.01, categories=[], rule_id=None, reason="", request_id=request_id, started=started)

    detectors = cfg.get("builtinDetectors") or {}
    is_input = stage in ("input", "stream_start")
    output_secret_action = str(cfg.get("outputSecretAction") or "redact")
    output_pii_action = str(cfg.get("outputPiiAction") or "redact")

    # 1. Blocked keywords
    lower_text = text.lower()
    for kw in cfg.get("blockedKeywords") or []:
        if isinstance(kw, str) and kw.strip() and kw.strip().lower() in lower_text:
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
        for rx, rule_id, category, reason in _DESTRUCTIVE_RULES:
            if rx.search(text):
                return _pack(
                    decision="block",
                    score=0.97,
                    categories=[category],
                    rule_id=rule_id,
                    reason=reason,
                    request_id=request_id,
                    started=started,
                )

    # 4. Secrets, PII, and custom redactPatterns (block on input; redact or block on output/stream)
    redacted = text
    matched_categories: List[str] = []
    first_rule: Optional[str] = None
    must_block = False

    if detectors.get("secrets", True):
        for rx, rule_id, category, repl in _SECRET_RULES:
            if rx.search(redacted):
                matched_categories.append(category)
                first_rule = first_rule or rule_id
                if is_input or output_secret_action == "block":
                    must_block = True
                else:
                    redacted = rx.sub(repl, redacted)

    if detectors.get("pii", True):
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

    for entry in cfg.get("redactPatterns") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("pattern"), str):
            continue
        try:
            rx = re.compile(entry["pattern"], re.IGNORECASE)
        except re.error as exc:
            return _pack(
                decision="block",
                score=0.99,
                categories=["fence.config_error"],
                rule_id="FENCE-INVALID-REGEX",
                reason=f"Invalid custom redact regex: {exc}",
                request_id=request_id,
                started=started,
                fail_closed=True,
            )
        if rx.search(redacted):
            matched_categories.append("fence.custom_redact")
            first_rule = first_rule or str(entry.get("ruleId") or "FENCE-CUSTOM-REDACT")
            if is_input:
                must_block = True
            else:
                redacted = rx.sub(str(entry.get("replacement") or "[REDACTED]"), redacted)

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
