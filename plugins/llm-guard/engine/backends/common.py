# SPDX-License-Identifier: AGPL-3.0-only
"""Shared structured result and HTTP JSON helpers for moderation engine backends."""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..media_sanitizer import SanitizedPacket
from ..net_guard import HttpRequester, SecurityPolicyError, UpstreamError, safe_http_request

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_CLOUD_REGION_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}", re.ASCII)


def validate_cloud_region(region: Optional[str], default: str) -> str:
    resolved = default if region is None else region
    if not isinstance(resolved, str) or _CLOUD_REGION_RE.fullmatch(resolved) is None:
        raise SecurityPolicyError("Cloud moderation region is invalid.")
    return resolved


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
    fail_closed: Optional[bool] = None
    provider_review: Optional[Dict[str, Any]] = None


def sanitize_rule_id(raw: Any, fallback: Optional[str] = None) -> Optional[str]:
    if isinstance(raw, str):
        trimmed = raw.strip()
        if _RULE_ID_RE.match(trimmed):
            return trimmed
    return fallback


def url_path_endswith(url: str, suffix: str) -> bool:
    try:
        path = (urllib.parse.urlparse(url).path or "").rstrip("/")
    except ValueError as exc:
        raise SecurityPolicyError(f"Endpoint URL is malformed: {exc}") from exc
    return path.endswith(suffix.rstrip("/"))


def is_svg_packet(pkt: SanitizedPacket) -> bool:
    if pkt.modality != "image":
        return False
    # Only the sanitizer's canonical MIME can select the text-only SVG path.
    return (pkt.mime_type or "").strip().lower() == "image/svg+xml"


def uninspected_media_modalities(
    packets: List[SanitizedPacket],
    *,
    supports_raster_image: bool = False,
) -> List[str]:
    uninspected: List[str] = []
    for pkt in packets:
        if pkt.modality == "text":
            continue
        if pkt.modality == "image":
            if is_svg_packet(pkt):
                continue
            if not supports_raster_image and pkt.raw_bytes:
                if "image" not in uninspected:
                    uninspected.append("image")
        elif pkt.modality in ("audio", "video"):
            if pkt.modality not in uninspected:
                uninspected.append(pkt.modality)
        elif pkt.modality == "document":
            if pkt.raw_bytes and not pkt.extracted_text:
                if "document" not in uninspected:
                    uninspected.append("document")
        else:
            if pkt.modality not in uninspected:
                uninspected.append(pkt.modality)
    return uninspected


def normalize_chat_or_explicit_url(raw_endpoint: str, default_path: str = "/v1/chat/completions", *, kind: str = "http") -> str:
    trimmed = raw_endpoint.strip()
    try:
        parsed = urllib.parse.urlparse(trimmed)
    except ValueError as exc:
        raise SecurityPolicyError(f"Endpoint URL is malformed: {exc}") from exc
    path = parsed.path or "/"
    if kind == "ollama" and path in ("", "/", "/api"):
        return urllib.parse.urlunparse(parsed._replace(path="/api/chat"))
    if path == "/":
        return urllib.parse.urlunparse(parsed._replace(path=default_path))
    return trimmed


def parse_json_object(raw: bytes, *, provider: str, status_code: Optional[int] = None) -> Dict[str, Any]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamError(
            f"{provider} returned invalid JSON moderation payload.",
            status_code=status_code,
            retryable=True,
        ) from exc
    if not isinstance(parsed, dict):
        raise UpstreamError(
            f"{provider} moderation response must be a JSON object.",
            status_code=status_code,
            retryable=True,
        )
    return parsed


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
    require_utf8_strings(payload)
    try:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise UpstreamError("Invalid JSON moderation request.", retryable=False) from exc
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
    return parse_json_object(raw, provider="Upstream", status_code=status)


def require_utf8_strings(value: Any) -> None:
    """Reject non-scalar Unicode before a request reaches an encoder."""
    pending = [value]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise UpstreamError("Moderation text must contain valid Unicode.", retryable=False) from exc
        elif isinstance(current, (dict, list, tuple)):
            marker = id(current)
            if marker in seen:
                continue
            seen.add(marker)
            if isinstance(current, dict):
                pending.extend(current.keys())
                pending.extend(current.values())
            else:
                pending.extend(current)


def sanitize_category(raw: str) -> str:
    """Produce a stable category matching the shared ASCII category schema."""
    normalized = unicodedata.normalize("NFKC", str(raw or "")).strip().lower()
    if not normalized:
        return "mod_general"
    cleaned = re.sub(r"[^a-z0-9._-]", "_", normalized)
    if not cleaned or not ("a" <= cleaned[0] <= "z"):
        cleaned = f"mod_{cleaned or 'general'}"
    if not normalized.isascii():
        # Keep unrelated multilingual labels distinct without exporting Unicode
        # identifiers that consumers cannot validate.
        suffix = hashlib.sha256(normalized.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
        cleaned = f"{cleaned[:35].rstrip('._-')}_{suffix}"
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
