# SPDX-License-Identifier: AGPL-3.0-only
"""Shared structured result and HTTP JSON helpers for moderation engine backends."""

from __future__ import annotations

import json
import math
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..net_guard import HttpRequester, UpstreamError, safe_http_request


@dataclass
class BackendResult:
    decision: str
    score: float
    categories: List[str] = field(default_factory=list)
    rule_id: Optional[str] = None
    reason: str = ""
    redacted_text: Optional[str] = None
    engine_name: str = "backend"
    latency_ms: int = 0


def normalize_chat_or_explicit_url(raw_endpoint: str, default_path: str = "/v1/chat/completions", *, kind: str = "http") -> str:
    parsed = urllib.parse.urlparse(raw_endpoint.strip())
    path = parsed.path or "/"
    if kind == "ollama" and path in ("", "/", "/api"):
        return urllib.parse.urlunparse(parsed._replace(path="/api/chat"))
    if path == "/":
        return urllib.parse.urlunparse(parsed._replace(path=default_path))
    return raw_endpoint.strip()


def post_json_safe(
    url: str,
    payload: Any,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout_sec: float = 10.0,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
    http_requester: Optional[HttpRequester] = None,
) -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    merged_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        **(headers or {}),
    }
    status, _resp_headers, raw = safe_http_request(
        url,
        method="POST",
        headers=merged_headers,
        body=body,
        timeout_sec=timeout_sec,
        allow_loopback_http=allow_loopback_http,
        allow_private_network=allow_private_network,
        http_requester=http_requester,
    )
    if status < 200 or status >= 300:
        retryable = status in (408, 429) or status >= 500
        raise UpstreamError(f"Upstream HTTP {status}", status_code=status, retryable=retryable)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamError("Upstream returned invalid JSON moderation payload.", status_code=status, retryable=True) from exc
    if not isinstance(parsed, dict):
        raise UpstreamError("Upstream moderation response must be a JSON object.", status_code=status, retryable=True)
    return parsed


def sanitize_category(raw: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(raw or "").strip().lower())
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"mod_{cleaned or 'general'}"
    return cleaned[:48]


def require_probability(value: Any, *, field: str) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1:
        raise UpstreamError(f"Invalid moderation {field}.", retryable=True)
    return float(value)


def parse_openai_moderation_results(data: Dict[str, Any]) -> tuple[bool, float, List[str]]:
    results = data.get("results")
    if not isinstance(results, list) or not results or len(results) > 128:
        raise UpstreamError("Missing or invalid moderation results.", retryable=True)
    flagged = False
    max_score = 0.0
    categories: List[str] = []
    for item in results:
        if not isinstance(item, dict) or type(item.get("flagged")) is not bool:
            raise UpstreamError("Invalid moderation result flag.", retryable=True)
        cats = item.get("categories")
        scores = item.get("category_scores")
        if not isinstance(cats, dict) or not isinstance(scores, dict) or not cats or set(cats) != set(scores):
            raise UpstreamError("Incomplete moderation categories or scores.", retryable=True)
        if any(not isinstance(k, str) or type(v) is not bool for k, v in cats.items()):
            raise UpstreamError("Invalid moderation categories.", retryable=True)
        score = max(require_probability(v, field="category score") for v in scores.values())
        flagged = flagged or item["flagged"] or any(cats.values())
        max_score = max(max_score, score)
        categories.extend(sanitize_category(k) for k, v in cats.items() if v)
    return flagged, max_score, list(dict.fromkeys(categories))
