# SPDX-License-Identifier: AGPL-3.0-only
"""Aliyun content security and AI Guardrails with complete text and image review."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import math
import os
import secrets
import time
import urllib.parse
from typing import Any, Dict, List, Optional

from ..media_sanitizer import SanitizedPacket
from ..net_guard import (
    ALIYUN_GREEN_TLS_POLICY,
    ALIYUN_GREEN_VPC_HOST_RE,
    HttpRequester, SecurityPolicyError, UpstreamError, resolve_pinned_target, safe_http_request,
)
from .common import BackendResult, is_svg_packet, parse_json_object, require_utf8_strings, sanitize_category, validate_cloud_region
from .cloud_aliyun_oss import upload_aliyun_image

TEXT_MAX_CODE_POINTS = 2000
CONTENT_SECURITY_OUTPUT_MAX_CODE_POINTS = 5000
API_FAMILIES = frozenset({"content-security", "ai-guardrails"})
CONTENT_SECURITY_IMAGE_REGIONS = frozenset({"cn-shanghai", "cn-beijing", "cn-hangzhou", "cn-shenzhen", "cn-chengdu"})
_RISK_SCORES = {"none": 0.04, "low": 0.45, "medium": 0.78, "high": 0.96}
MAX_IMAGES = 1
MAX_IMAGE_BYTES = 20 * 1024 * 1024
_SUGGESTIONS = {"pass": 0.04, "watch": 0.78, "mask": 0.90, "block": 0.96}
_LEVELS = frozenset({"none", "low", "medium", "high", "s0", "s1", "s2", "s3"})
_DETAIL_TYPES = frozenset({
    "contentModeration", "promptAttack", "sensitiveData", "modelHallucination",
    "maliciousFile", "maliciousUrl", "waterMark", "customLabel",
})
_BENIGN_LABELS = frozenset({"nonlabel", "nonlable", "normal", "pass", "none", "safe"})
_INPUT_STAGES = frozenset({"input", "stream_start"})
_OUTPUT_STAGES = frozenset({"output", "combined", "stream_chunk", "stream_end"})


def aliyun_cloud_capabilities() -> Dict[str, Any]:
    """Describe local code support, never a paid cloud account health check."""
    common = {
        "textMaxCodePoints": TEXT_MAX_CODE_POINTS,
        "maxImages": MAX_IMAGES,
        "maxImageBytes": MAX_IMAGE_BYTES,
        "imageMimeTypes": ["image/png", "image/jpeg", "image/gif", "image/webp"],
        "singleFrameOnly": True,
    }
    return {
        "apiVersion": "2022-03-02",
        "apiFamilies": {
            "ai-guardrails": {
                **common,
                "apiFamily": "ai-guardrails",
                "actions": ["MultiModalGuard", "MultiModalGuardForBase64"],
                "textOutputMaxCodePoints": TEXT_MAX_CODE_POINTS,
            },
            "content-security": {
                **common,
                "apiFamily": "content-security",
                "actions": ["TextModerationPlus", "DescribeUploadToken", "ImageModeration"],
                "textOutputMaxCodePoints": CONTENT_SECURITY_OUTPUT_MAX_CODE_POINTS,
                "imageRegions": sorted(CONTENT_SECURITY_IMAGE_REGIONS),
            },
        },
        "cloudConnectivityVerified": False,
    }


def aliyun_guardrail_capabilities() -> Dict[str, Any]:
    """Retain the existing helper for consumers inspecting this API family."""
    return {
        **aliyun_cloud_capabilities()["apiFamilies"]["ai-guardrails"],
        "apiVersion": "2022-03-02",
        "cloudConnectivityVerified": False,
    }

def _suggestion(value: Any) -> str:
    if not isinstance(value, str) or value.lower() not in _SUGGESTIONS:
        raise UpstreamError("Aliyun AI Guardrails returned an unknown or missing suggestion.", retryable=False)
    return value.lower()


def _parse_guardrail_response(data: Dict[str, Any]) -> tuple[str, float, List[str], List[str]]:
    if not isinstance(data, dict) or type(data.get("Code")) not in (int, str) or str(data["Code"]) != "200":
        raise UpstreamError("Aliyun AI Guardrails returned a missing or unsuccessful business status.", retryable=False)
    inner = data.get("Data")
    if not isinstance(inner, dict):
        raise UpstreamError("Aliyun AI Guardrails response is missing result data.", retryable=False)
    overall = _suggestion(inner.get("Suggestion"))
    details = inner.get("Detail", [])
    if not isinstance(details, list) or len(details) > 128:
        raise UpstreamError("Aliyun AI Guardrails response has missing or invalid details.", retryable=False)
    decisions = [overall]
    categories: List[str] = []
    dimensions: List[str] = []
    for detail in details:
        if not isinstance(detail, dict) or not isinstance(detail.get("Type"), str) or detail["Type"] not in _DETAIL_TYPES:
            raise UpstreamError("Aliyun AI Guardrails returned an unknown result dimension.", retryable=False)
        dimension = detail["Type"]
        dimensions.append(dimension)
        suggestion = _suggestion(detail.get("Suggestion"))
        decisions.append(suggestion)
        level = detail.get("Level")
        if not isinstance(level, str) or level.lower() not in _LEVELS:
            raise UpstreamError("Aliyun AI Guardrails returned an unknown result level.", retryable=False)
        results = detail.get("Result")
        if not isinstance(results, list) or len(results) > 512:
            raise UpstreamError("Aliyun AI Guardrails returned invalid result items.", retryable=False)
        for item in results:
            if not isinstance(item, dict):
                raise UpstreamError("Aliyun AI Guardrails returned invalid result items.", retryable=False)
            label = item.get("Label")
            if not isinstance(label, str) or not label.strip() or len(label) > 256:
                raise UpstreamError("Aliyun AI Guardrails returned a missing or invalid label.", retryable=False)
            if "Level" in item and (not isinstance(item["Level"], str) or item["Level"].lower() not in _LEVELS):
                raise UpstreamError("Aliyun AI Guardrails returned an unknown item level.", retryable=False)
            if "Confidence" in item:
                confidence = item["Confidence"]
                if type(confidence) not in (int, float) or not math.isfinite(confidence) or not 0 <= confidence <= 100:
                    raise UpstreamError("Aliyun AI Guardrails returned invalid confidence.", retryable=False)
            # Confidence measures confidence in a label, not the probability of harm.
            # In particular nonLable/nonLabel at 100 must remain a normal result.
            if suggestion != "pass" and label.lower() not in _BENIGN_LABELS:
                categories.append(sanitize_category(label))
        if suggestion != "pass" and not results:
            categories.append(sanitize_category(dimension))
    strongest = max(decisions, key=lambda decision: _SUGGESTIONS[decision])
    # This integration cannot prove that a partial mask safely rewrites structured
    # tool calls or media. All non-pass suggestions therefore stop release.
    return strongest, _SUGGESTIONS[strongest], list(dict.fromkeys(categories)), list(dict.fromkeys(dimensions))



def _parse_content_security_response(data: Dict[str, Any]) -> tuple[str, float, List[str], List[str]]:
    if not isinstance(data, dict) or type(data.get("Code")) not in (int, str) or str(data["Code"]) != "200":
        raise UpstreamError("Aliyun content security returned an unsuccessful business status.", retryable=False)
    inner = data.get("Data")
    if not isinstance(inner, dict):
        raise UpstreamError("Aliyun content security response is missing result data.", retryable=False)
    risk = inner.get("RiskLevel")
    if not isinstance(risk, str) or risk.lower() not in _RISK_SCORES:
        raise UpstreamError("Aliyun content security returned an unknown or missing risk level.", retryable=False)
    risk = risk.lower()
    if "Result" in inner and "Results" in inner and inner["Result"] != inner["Results"]:
        raise UpstreamError("Aliyun content security returned conflicting result collections.", retryable=False)
    items = inner.get("Result", inner.get("Results", []))
    if not isinstance(items, list) or len(items) > 512:
        raise UpstreamError("Aliyun content security returned invalid result items.", retryable=False)
    blocked = risk != "none"
    score = _RISK_SCORES[risk]
    categories: List[str] = []
    for item in items:
        if not isinstance(item, dict):
            raise UpstreamError("Aliyun content security returned invalid result items.", retryable=False)
        label = item.get("Label")
        if not isinstance(label, str) or not label.strip() or len(label) > 256:
            raise UpstreamError("Aliyun content security returned an invalid label.", retryable=False)
        benign = label.lower() in _BENIGN_LABELS
        if "Confidence" in item:
            confidence = item["Confidence"]
            if type(confidence) not in (int, float) or not math.isfinite(confidence) or not 0 <= confidence <= 100:
                raise UpstreamError("Aliyun content security returned invalid confidence.", retryable=False)
            if not benign:
                score = max(score, confidence / 100.0)
        if "Suggestion" in item:
            suggestion = item["Suggestion"]
            if not isinstance(suggestion, str) or suggestion.lower() not in {"pass", "block", "review", "watch", "mask"}:
                raise UpstreamError("Aliyun content security returned an unknown suggestion.", retryable=False)
            blocked = blocked or suggestion.lower() != "pass"
        if not benign:
            # In particular nonLabel_lib denotes a cloud exemption library hit,
            # not fresh complete content review. It must never create an allow proof.
            categories.append(sanitize_category(label))
            blocked = True
    if "Suggestion" in inner:
        suggestion = inner["Suggestion"]
        if not isinstance(suggestion, str) or suggestion.lower() not in {"pass", "block", "review", "watch", "mask"}:
            raise UpstreamError("Aliyun content security returned an unknown suggestion.", retryable=False)
        blocked = blocked or suggestion.lower() != "pass"
    return ("block" if blocked else "pass"), score, list(dict.fromkeys(categories)), ["contentModeration"]


def _remaining_budget(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0.5:
        raise UpstreamError("Aliyun review deadline exceeded.", retryable=False)
    return remaining


def _canonical_query_string(raw_query: str) -> str:
    if not raw_query:
        return ""
    pairs = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
    pairs.sort(key=lambda item: (item[0], item[1]))
    return "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in pairs
    )


def _sign_acs3(
    *,
    method: str,
    host: str,
    canonical_uri: str = "/",
    canonical_query: str = "",
    action: str,
    content_type: str,
    body_bytes: bytes,
    access_key_id: str,
    access_key_secret: str,
    version: str = "2022-03-02",
) -> Dict[str, str]:
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce = secrets.token_hex(12)
    payload_hash = hashlib.sha256(body_bytes).hexdigest()
    headers_to_sign = {
        "content-type": content_type,
        "host": host,
        "x-acs-action": action,
        "x-acs-content-sha256": payload_hash,
        "x-acs-date": now_iso,
        "x-acs-signature-nonce": nonce,
        "x-acs-version": version,
    }
    signed_keys = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = (
        f"{method.upper()}\n{canonical_uri}\n{canonical_query}\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    hashed_req = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"ACS3-HMAC-SHA256\n{hashed_req}"
    signature = hmac.new(access_key_secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "Accept": "application/json",
        "Content-Type": content_type,
        "host": host,
        "x-acs-action": action,
        "x-acs-content-sha256": payload_hash,
        "x-acs-date": now_iso,
        "x-acs-signature-nonce": nonce,
        "x-acs-version": version,
        "Authorization": f"ACS3-HMAC-SHA256 Credential={access_key_id},SignedHeaders={signed_headers},Signature={signature}",
    }


def _aliyun_tls_policy() -> Optional[str]:
    """Opt-in, host-scoped TLS 1.3/X25519 compatibility for Aliyun Green only.

    Public green-cip endpoints reject X25519MLKEM768 as of 2026-12-09.
    Default remains the mandated hybrid group; the classical exception is
    enforced by net_guard against exact green-cip/green-cip-vpc hostnames and
    this env flag. VPC private-network access is limited to the exact VPC host.
    OSS upload uses a separate exact bucket-host policy.
    """
    mode = os.environ.get("AEGIS_ALIYUN_TLS_MODE", "required")
    if mode == "required":
        return None
    if mode == "x25519":
        return ALIYUN_GREEN_TLS_POLICY
    raise UpstreamError(
        "AEGIS_ALIYUN_TLS_MODE must be required or x25519.",
        status_code=500,
        retryable=False,
    )


def _call_aliyun_action(
    # http_requester is a test-only injection hook; production must leave it None.
    # It bypasses both the stdlib TLS context and DNS pinning.
    endpoint_url: str,
    *,
    action: str,
    payload: Dict[str, Any],
    ak_id: str,
    ak_secret: str,
    http_requester: Optional[HttpRequester],
    timeout_sec: float = 10.0,
) -> Dict[str, Any]:
    parsed_endpoint = urllib.parse.urlsplit(endpoint_url)
    endpoint_hostname = (parsed_endpoint.hostname or "").lower()
    if endpoint_hostname.endswith("."):
        endpoint_hostname = endpoint_hostname[:-1]
    allow_private_network = bool(ALIYUN_GREEN_VPC_HOST_RE.fullmatch(endpoint_hostname))
    if allow_private_network and parsed_endpoint.scheme != "https":
        raise UpstreamError("Aliyun VPC review requires HTTPS.", status_code=400, retryable=False)
    target = resolve_pinned_target(
        endpoint_url,
        allow_loopback_http=False,
        allow_private_network=allow_private_network,
        resolve_dns=False,
    )
    if allow_private_network:
        for _family, address in target.pinned_addrs:
            if ipaddress.ip_address(address).is_loopback:
                raise SecurityPolicyError("Aliyun VPC review resolved to a loopback address.")
    host = target.host_header
    canonical_uri = target.request_target.split("?", 1)[0]
    canonical_query = _canonical_query_string(target.parsed.query or "")
    content_type = "application/x-www-form-urlencoded; charset=utf-8"
    body_bytes = urllib.parse.urlencode(payload).encode("utf-8")
    headers = _sign_acs3(
        method="POST",
        host=host,
        canonical_uri=canonical_uri,
        canonical_query=canonical_query,
        action=action,
        content_type=content_type,
        body_bytes=body_bytes,
        access_key_id=ak_id,
        access_key_secret=ak_secret,
    )
    status, _h, raw = safe_http_request(
        endpoint_url, method="POST", headers=headers, body=body_bytes, timeout_sec=timeout_sec,
        allow_loopback_http=False, allow_private_network=allow_private_network,
        http_requester=http_requester, tls_policy=_aliyun_tls_policy()
    )
    if status < 200 or status >= 300:
        raise UpstreamError(f"Aliyun Green HTTP {status}", status_code=status, retryable=(status == 429 or status >= 500))
    return parse_json_object(raw, provider="Aliyun Green", status_code=status)


def run_aliyun_green_moderation(
    combined_text: str,
    *,
    packets: List[SanitizedPacket],
    endpoint: Optional[str],
    region: Optional[str],
    stage: str,
    auth: Dict[str, str],
    api_family: str = "content-security",
    http_requester: Optional[HttpRequester] = None,
) -> BackendResult:
    started = time.monotonic()
    deadline = started + 10.0
    if not isinstance(api_family, str) or api_family not in API_FAMILIES:
        raise UpstreamError("Unsupported Aliyun API family.", status_code=400, retryable=False)
    if not isinstance(stage, str) or stage not in _INPUT_STAGES | _OUTPUT_STAGES:
        raise UpstreamError("Aliyun review received an unsupported inspection stage.", status_code=400, retryable=False)
    is_input = stage in _INPUT_STAGES or (api_family == "content-security" and stage == "combined")
    limit = CONTENT_SECURITY_OUTPUT_MAX_CODE_POINTS if api_family == "content-security" and not is_input else TEXT_MAX_CODE_POINTS
    if not isinstance(combined_text, str):
        raise UpstreamError("Aliyun review requires text.", status_code=400, retryable=False)
    require_utf8_strings(combined_text)
    if len(combined_text) > limit:
        raise UpstreamError("Aliyun review text exceeds this service's Unicode code point limit.", status_code=400, retryable=False)

    # Complete all media validation before text review or temporary object upload.
    images: List[SanitizedPacket] = []
    for packet in packets:
        if packet.modality == "text":
            continue
        if is_svg_packet(packet):
            if not packet.extracted_text:
                raise UpstreamError("SVG did not yield inspectable text.", status_code=400, retryable=False)
            continue
        if packet.modality == "image":
            if (
                packet.ref_kind != "inline" or not isinstance(packet.raw_bytes, bytes) or not packet.raw_bytes
                or packet.mime_type not in {"image/png", "image/jpeg", "image/gif", "image/webp"}
                or type(packet.image_width) is not int or type(packet.image_height) is not int
                or packet.image_width <= 0 or packet.image_height <= 0
                or max(packet.image_width, packet.image_height) > (16384 if api_family == "content-security" else 30000)
                or packet.image_pixels != packet.image_width * packet.image_height or packet.image_pixels > 250_000_000
                or len(packet.raw_bytes) > MAX_IMAGE_BYTES
            ):
                raise UpstreamError("Aliyun review requires a verified single-frame raster image.", status_code=400, retryable=False)
            images.append(packet)
        elif packet.modality == "document" and packet.extracted_text:
            continue
        else:
            raise UpstreamError("Aliyun review cannot inspect this media type.", status_code=400, retryable=False)
    if len(images) > MAX_IMAGES:
        raise UpstreamError("Aliyun review supports one image per complete inspection.", status_code=400, retryable=False)
    if not combined_text and not images:
        raise UpstreamError("Aliyun review received no inspectable content.", status_code=400, retryable=False)

    ak_id = auth.get("ALIYUN_ACCESS_KEY_ID")
    ak_secret = auth.get("ALIYUN_ACCESS_KEY_SECRET")
    if not ak_id or not ak_secret:
        raise UpstreamError("Missing ALIYUN_ACCESS_KEY_ID or ALIYUN_ACCESS_KEY_SECRET.", status_code=401, retryable=False)
    resolved_region = validate_cloud_region(region, "cn-shanghai")
    if images and api_family == "content-security" and resolved_region not in CONTENT_SECURITY_IMAGE_REGIONS:
        raise UpstreamError("Aliyun aigcCheck image review is unavailable in the selected region.", status_code=400, retryable=False)
    target_url = endpoint or f"https://green-cip.{resolved_region}.aliyuncs.com/"
    max_score = 0.04
    categories: List[str] = []
    flagged_rule: Optional[str] = None
    reason = ""
    completed_calls: List[Dict[str, Any]] = []

    def call(action: str, service: str, parameters: Dict[str, Any], *, image: Optional[SanitizedPacket] = None) -> None:
        nonlocal max_score, flagged_rule, reason
        payload: Dict[str, Any] = {
            "Service": service,
            "ServiceParameters": json.dumps(parameters, ensure_ascii=False, allow_nan=False, separators=(",", ":")),
        }
        if image is not None and api_family == "ai-guardrails":
            payload["ImageBase64Str"] = base64.b64encode(image.raw_bytes).decode("ascii")
        response = _call_aliyun_action(
            target_url, action=action, payload=payload, ak_id=ak_id, ak_secret=ak_secret,
            http_requester=http_requester, timeout_sec=_remaining_budget(deadline),
        )
        parser = _parse_guardrail_response if api_family == "ai-guardrails" else _parse_content_security_response
        suggestion, score, labels, dimensions = parser(response)
        completed_calls.append({"action": action, "service": service, "dimensions": dimensions})
        max_score = max(max_score, score)
        categories.extend(labels)
        if suggestion != "pass":
            flagged_rule = flagged_rule or ("CLOUD-ALIYUN-IMAGE" if image else "CLOUD-ALIYUN-TEXT")
            reason = reason or "Aliyun review did not explicitly pass; release is blocked."

    if combined_text:
        action = "MultiModalGuard" if api_family == "ai-guardrails" else "TextModerationPlus"
        service = ("query_security_check" if is_input else "response_security_check") if api_family == "ai-guardrails" else (
            "llm_query_moderation" if is_input else "llm_response_moderation"
        )
        call(action, service, {"content": combined_text})
    if images:
        if api_family == "ai-guardrails":
            # The joint service supplies content review, not a complete visual
            # prompt-attack detector; text guardrails remain a separate call.
            service = "text_img_security_check" if combined_text else ("img_query_security_check" if is_input else "img_response_security_check")
            call("MultiModalGuardForBase64", service, {"content": combined_text} if combined_text else {}, image=images[0])
        else:
            token = _call_aliyun_action(
                target_url, action="DescribeUploadToken", payload={}, ak_id=ak_id, ak_secret=ak_secret,
                http_requester=http_requester, timeout_sec=_remaining_budget(deadline),
            )
            parameters = upload_aliyun_image(
                token, image=images[0], region=resolved_region,
                http_requester=http_requester, deadline=deadline,
            )
            call("ImageModeration", "aigcCheck", parameters, image=images[0])

    _remaining_budget(deadline)
    return BackendResult(
        decision="block" if flagged_rule else "allow",
        score=max_score,
        categories=list(dict.fromkeys(categories)),
        rule_id=flagged_rule,
        reason=reason,
        engine_name="cloud-aliyun",
        latency_ms=int((time.monotonic() - started) * 1000),
        provider_review={
            "provider": "aliyun-green",
            "apiFamily": api_family,
            "completed": True,
            "textCodePoints": len(combined_text),
            "imageCount": len(images),
            "calls": completed_calls,
        },
    )
