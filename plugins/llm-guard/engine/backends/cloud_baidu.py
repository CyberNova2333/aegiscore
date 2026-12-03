# SPDX-License-Identifier: AGPL-3.0-only
"""Baidu AIP Content Censor driver with singleflight OAuth2 token cache."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.parse
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from ..media_sanitizer import SanitizedPacket
from ..net_guard import HttpRequester, UpstreamError, safe_http_request
from .common import BackendResult, is_svg_packet, parse_json_object, require_probability, sanitize_category

_MAX_TOKEN_CACHE_ENTRIES = 64
_TOKEN_LOCK = threading.Lock()
_TOKEN_CACHE: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()
_KEY_LOCKS: Dict[str, Tuple[threading.Lock, int]] = {}

BAIDU_OAUTH_URL = "https://aip.baidubce.com/oauth/2.0/token"
BAIDU_BASE = "https://aip.baidubce.com"
_CONCLUSION_MAP = {"合规": 1, "不合规": 2, "疑似": 3, "审核失败": 4}
_TOKEN_EXPIRED_CODES = frozenset({110, 111, "110", "111"})


class _BaiduTokenExpiredError(UpstreamError):
    """Raised internally when Baidu AIP rejects an access token with error_code 110/111."""


def clear_baidu_token_cache() -> None:
    with _TOKEN_LOCK:
        _TOKEN_CACHE.clear()


def _prune_expired_tokens_locked(now: float) -> None:
    expired = [k for k, (_tok, exp) in _TOKEN_CACHE.items() if exp <= now]
    for k in expired:
        _TOKEN_CACHE.pop(k, None)


def _invalidate_baidu_access_token(cache_key: str, bad_token: Optional[str] = None) -> None:
    with _TOKEN_LOCK:
        cached = _TOKEN_CACHE.get(cache_key)
        if cached is not None and (bad_token is None or cached[0] == bad_token):
            _TOKEN_CACHE.pop(cache_key, None)


def _acquire_key_lock(cache_key: str) -> threading.Lock:
    with _TOKEN_LOCK:
        entry = _KEY_LOCKS.get(cache_key)
        if entry is None:
            lock = threading.Lock()
            _KEY_LOCKS[cache_key] = (lock, 1)
            return lock
        lock, waiters = entry
        _KEY_LOCKS[cache_key] = (lock, waiters + 1)
        return lock


def _release_key_lock(cache_key: str) -> None:
    with _TOKEN_LOCK:
        entry = _KEY_LOCKS.get(cache_key)
        if entry is None:
            return
        lock, waiters = entry
        if waiters <= 1:
            _KEY_LOCKS.pop(cache_key, None)
        else:
            _KEY_LOCKS[cache_key] = (lock, waiters - 1)


def _get_baidu_access_token(
    api_key: str,
    secret_key: str,
    *,
    http_requester: Optional[HttpRequester] = None,
    failed_token: Optional[str] = None,
) -> str:
    cache_key = hashlib.sha256(f"{api_key}:{secret_key}".encode("utf-8")).hexdigest()
    now = time.monotonic()
    with _TOKEN_LOCK:
        _prune_expired_tokens_locked(now)
        cached = _TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > now and (failed_token is None or cached[0] != failed_token):
            _TOKEN_CACHE.move_to_end(cache_key)
            return cached[0]

    key_lock = _acquire_key_lock(cache_key)
    try:
        with key_lock:
            now = time.monotonic()
            with _TOKEN_LOCK:
                _prune_expired_tokens_locked(now)
                cached = _TOKEN_CACHE.get(cache_key)
                if cached and cached[1] > now and (failed_token is None or cached[0] != failed_token):
                    _TOKEN_CACHE.move_to_end(cache_key)
                    return cached[0]
                if failed_token is not None and cached is not None and cached[0] == failed_token:
                    _TOKEN_CACHE.pop(cache_key, None)

            query = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": api_key, "client_secret": secret_key})
            status, _h, raw = safe_http_request(
                f"{BAIDU_OAUTH_URL}?{query}", method="POST", headers={"Accept": "application/json"}, body=b"",
                timeout_sec=10.0, allow_loopback_http=False, http_requester=http_requester,
            )
            if status < 200 or status >= 300:
                raise UpstreamError(f"Baidu OAuth HTTP {status}", status_code=status, retryable=True)
            parsed = parse_json_object(raw, provider="Baidu OAuth", status_code=status)
            if parsed.get("error") is not None:
                raise UpstreamError(f"Baidu OAuth error: {parsed.get('error')}", retryable=True)
            token = parsed.get("access_token")
            if not isinstance(token, str) or not token:
                raise UpstreamError("Baidu OAuth response omitted access_token.", retryable=True)
            raw_expires = parsed.get("expires_in", 3600)
            if type(raw_expires) is not int or raw_expires <= 0:
                raise UpstreamError("Baidu OAuth response has invalid expires_in.", retryable=True)
            expires_in = raw_expires
            ttl_sec = max(1, expires_in - min(60, expires_in // 2))
            expires_at = now + ttl_sec
            with _TOKEN_LOCK:
                _prune_expired_tokens_locked(time.monotonic())
                while len(_TOKEN_CACHE) >= _MAX_TOKEN_CACHE_ENTRIES:
                    _TOKEN_CACHE.popitem(last=False)
                _TOKEN_CACHE[cache_key] = (token, expires_at)
                _TOKEN_CACHE.move_to_end(cache_key)
            return token
    finally:
        _release_key_lock(cache_key)


def _post_baidu_form(
    path: str,
    *,
    form_fields: Dict[str, str],
    access_token: str,
    endpoint_override: Optional[str],
    http_requester: Optional[HttpRequester],
) -> Dict[str, Any]:
    parsed = urllib.parse.urlsplit(endpoint_override or BAIDU_BASE)
    target_path = parsed.path.rstrip("/") + "/" + path.lstrip("/")
    query = [(key, value) for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if key != "access_token"]
    query.append(("access_token", access_token))
    url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, target_path, urllib.parse.urlencode(query), ""))
    body = urllib.parse.urlencode(form_fields).encode("utf-8")
    status, _h, raw = safe_http_request(
        url, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        body=body, timeout_sec=10.0, allow_loopback_http=False, http_requester=http_requester,
    )
    if status < 200 or status >= 300:
        raise UpstreamError(f"Baidu AIP HTTP {status}", status_code=status, retryable=(status == 429 or status >= 500))
    data = parse_json_object(raw, provider="Baidu AIP", status_code=status)
    err_code = data.get("error_code")
    if err_code is not None and (type(err_code) is bool or err_code != 0):
        if type(err_code) is not bool and err_code in _TOKEN_EXPIRED_CODES:
            raise _BaiduTokenExpiredError(f"Baidu AIP API token error {err_code}", retryable=True)
        raise UpstreamError(f"Baidu AIP API error {err_code}", retryable=True)
    return data


def run_baidu_aip_moderation(
    combined_text: str,
    *,
    packets: List[SanitizedPacket],
    endpoint: Optional[str],
    stage: str,
    auth: Dict[str, str],
    http_requester: Optional[HttpRequester] = None,
) -> BackendResult:
    started = time.monotonic()
    api_key = auth.get("BAIDU_API_KEY")
    secret_key = auth.get("BAIDU_SECRET_KEY")
    if not api_key or not secret_key:
        raise UpstreamError("Missing BAIDU_API_KEY or BAIDU_SECRET_KEY.", status_code=401, retryable=True)

    cache_key = hashlib.sha256(f"{api_key}:{secret_key}".encode("utf-8")).hexdigest()
    token = _get_baidu_access_token(api_key, secret_key, http_requester=http_requester)

    def call_baidu_form(path: str, form_fields: Dict[str, str]) -> Dict[str, Any]:
        nonlocal token
        try:
            return _post_baidu_form(
                path,
                form_fields=form_fields,
                access_token=token,
                endpoint_override=endpoint,
                http_requester=http_requester,
            )
        except _BaiduTokenExpiredError:
            stale_token = token
            _invalidate_baidu_access_token(cache_key, bad_token=stale_token)
            token = _get_baidu_access_token(
                api_key,
                secret_key,
                http_requester=http_requester,
                failed_token=stale_token,
            )
            return _post_baidu_form(
                path,
                form_fields=form_fields,
                access_token=token,
                endpoint_override=endpoint,
                http_requester=http_requester,
            )

    decision = "allow"
    max_score = 0.04
    categories: List[str] = []
    rule_id: Optional[str] = None
    reason = ""

    def absorb(data: Dict[str, Any], default_rule: str) -> None:
        nonlocal decision, max_score, rule_id, reason
        if not isinstance(data, dict):
            raise UpstreamError("Invalid Baidu AIP moderation response object.", retryable=True)
        raw_ctype = data.get("conclusionType")
        if type(raw_ctype) is not int or raw_ctype not in (1, 2, 3, 4):
            raise UpstreamError("Missing or invalid Baidu AIP conclusionType.", retryable=True)
        ctype = raw_ctype
        raw_conclusion = data.get("conclusion")
        if raw_conclusion is not None:
            if not isinstance(raw_conclusion, str):
                raise UpstreamError("Invalid Baidu AIP conclusion field.", retryable=True)
            mapped_ctype = _CONCLUSION_MAP.get(raw_conclusion.strip())
            if mapped_ctype is not None and mapped_ctype != ctype:
                raise UpstreamError("Contradictory Baidu AIP conclusion and conclusionType.", retryable=True)
        hits = data.get("data")
        if hits is not None:
            if not isinstance(hits, list):
                raise UpstreamError("Invalid Baidu AIP data field.", retryable=True)
            for item in hits:
                if not isinstance(item, dict):
                    raise UpstreamError("Invalid Baidu AIP data item.", retryable=True)
                msg = str(item.get("msg") or "").strip()
                if msg:
                    categories.append(sanitize_category(msg))
                prob = item.get("probability")
                if prob is not None:
                    max_score = max(max_score, require_probability(prob, field="Baidu probability"))
        if ctype == 4:
            raise UpstreamError("Baidu AIP returned audit failure status (conclusionType=4).", retryable=True)
        if ctype == 2:
            decision = "block"
            max_score = max(max_score, 0.92)
            rule_id = rule_id or default_rule
            reason = reason or f"Blocked by Baidu AIP content censor ({data.get('conclusion', 'non-compliant')})."
        elif ctype == 3:
            if stage in ("input", "stream_start"):
                if decision == "allow":
                    decision = "escalate"
            else:
                decision = "block"
            max_score = max(max_score, 0.72)
            rule_id = rule_id or f"{default_rule}-SUSPECT"
            reason = reason or "Flagged suspect by Baidu AIP content censor."

    if combined_text:
        resp = call_baidu_form(
            "/rest/2.0/solution/v1/text_censor/v2/user_defined",
            {"text": combined_text},
        )
        absorb(resp, "CLOUD-BAIDU-TEXT")

    for pkt in packets:
        if is_svg_packet(pkt):
            continue
        if pkt.modality == "image" and pkt.raw_bytes:
            is_gif = pkt.raw_bytes[:6] in (b"GIF87a", b"GIF89a") or (pkt.mime_type or "").lower() == "image/gif"
            resp = call_baidu_form(
                "/rest/2.0/solution/v1/img_censor/v2/user_defined",
                {"image": base64.b64encode(pkt.raw_bytes).decode("ascii"), "imgType": "1" if is_gif else "0"},
            )
            absorb(resp, "CLOUD-BAIDU-IMAGE")
        elif pkt.modality == "audio" and pkt.raw_bytes:
            mime = (pkt.mime_type or "").lower()
            if pkt.raw_bytes[:4] == b"RIFF" or "wav" in mime:
                fmt = "wav"
            elif "amr" in mime:
                fmt = "amr"
            elif "m4a" in mime:
                fmt = "m4a"
            elif "aac" in mime:
                fmt = "aac"
            else:
                fmt = "mp3"
            resp = call_baidu_form(
                "/rest/2.0/solution/v1/voice_censor/v3/user_defined",
                {"base64": base64.b64encode(pkt.raw_bytes).decode("ascii"), "fmt": fmt, "rate": "16000"},
            )
            absorb(resp, "CLOUD-BAIDU-VOICE")
        elif pkt.modality == "video" and pkt.raw_bytes:
            raise UpstreamError(
                "Baidu video_censor/v1/video_censor requires a reachable videoUrl; inline binary bytes are not supported.",
                status_code=400,
                retryable=False,
            )
        elif pkt.modality == "document" and pkt.raw_bytes and not pkt.extracted_text:
            raise UpstreamError(
                "Baidu AIP does not support raw binary document inspection without extracted text.",
                status_code=400,
                retryable=False,
            )

    return BackendResult(
        decision=decision,
        score=max(0.0, min(1.0, max_score)),
        categories=list(dict.fromkeys(categories)),
        rule_id=rule_id,
        reason=reason,
        engine_name="cloud-baidu",
        latency_ms=int((time.monotonic() - started) * 1000),
    )
