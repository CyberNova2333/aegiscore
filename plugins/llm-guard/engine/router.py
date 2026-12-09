# SPDX-License-Identifier: AGPL-3.0-only
"""Moderation router orchestrating Local Guard, Canary Inducement Probe, Cloud Safety APIs, and policyProfile fallbacks."""

from __future__ import annotations

import atexit
import json
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from typing import Any, Dict, List, Optional, Tuple

from .backends.cloud_aliyun import run_aliyun_green_moderation
from .backends.cloud_baidu import run_baidu_aip_moderation
from .backends.cloud_openai import run_openai_or_webhook_moderation
from .backends.cloud_tencent import run_tencent_tms_moderation
from .backends.common import BackendResult, require_utf8_strings, sanitize_category, uninspected_media_modalities
from .backends.local_guard import run_local_guard
from .canary_probe import CanaryProbeOutcome, run_inducement_canary
from .media_sanitizer import MediaValidationError, SanitizedPacket, sanitize_modality_packets
from .net_guard import HttpRequester, SecurityPolicyError, UpstreamError, inspection_network_policy
from .policy_eval import evaluate_local_policy

_SHADOW_LOCK = threading.Lock()
_SHADOW_MAX_PENDING = 8
_SHADOW_PENDING = 0
_SHADOW_STATS: Dict[str, int] = {"runs": 0, "induced": 0, "errors": 0, "dropped": 0}
_SHADOW_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aegis-mod-shadow")
atexit.register(lambda: _SHADOW_POOL.shutdown(wait=False, cancel_futures=True))


def get_shadow_stats() -> Dict[str, int]:
    with _SHADOW_LOCK:
        return dict(_SHADOW_STATS)


def _text_already_present(candidate: str, parts: List[str]) -> bool:
    for existing in parts:
        if (
            existing == candidate
            or existing.startswith(candidate + "\n")
            or existing.endswith("\n" + candidate)
            or ("\n" + candidate + "\n") in existing
        ):
            return True
    return False


def _extract_packet_text(raw_payload: Any, packets: List[SanitizedPacket]) -> str:
    parts: List[str] = []
    for pkt in packets:
        if pkt.modality == "text" and pkt.inline_text:
            parts.append(pkt.inline_text)
        elif pkt.extracted_text:
            parts.append(pkt.extracted_text)
    if isinstance(raw_payload, dict):
        candidate_texts: List[str] = []
        top_text = raw_payload.get("text")
        if isinstance(top_text, str) and top_text:
            candidate_texts.append(top_text)
        chunk_obj = raw_payload.get("chunk")
        if isinstance(chunk_obj, dict):
            chunk_text = chunk_obj.get("text")
            if isinstance(chunk_text, str) and chunk_text:
                candidate_texts.append(chunk_text)
        elif isinstance(chunk_obj, str) and chunk_obj:
            candidate_texts.append(chunk_obj)
        result_obj = raw_payload.get("result")
        if isinstance(result_obj, dict):
            result_text = result_obj.get("text")
            if isinstance(result_text, str) and result_text:
                candidate_texts.append(result_text)
        for candidate in candidate_texts:
            if not _text_already_present(candidate, parts):
                parts.append(candidate)
        # Captions can also live in standard chat messages or structured output.
        pending = [raw_payload]
        seen: set[int] = set()
        while pending:
            value = pending.pop()
            if not isinstance(value, dict) or id(value) in seen:
                continue
            seen.add(id(value))
            content = value.get("content")
            candidates = []
            if isinstance(content, str):
                candidates.append(content)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") in ("text", "input_text", "output_text") and isinstance(part.get("text"), str):
                        candidates.append(part["text"])
            tool_calls = value.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    fn = tc.get("function") if isinstance(tc, dict) else None
                    if not isinstance(fn, dict):
                        continue
                    if isinstance(fn.get("name"), str) and fn["name"]:
                        candidates.append(fn["name"])
                    args = fn.get("arguments")
                    if isinstance(args, str) and args:
                        candidates.append(args)
                    elif isinstance(args, dict):
                        candidates.append(json.dumps(args, ensure_ascii=False))
            func_call = value.get("function_call")
            if isinstance(func_call, dict):
                if isinstance(func_call.get("name"), str) and func_call["name"]:
                    candidates.append(func_call["name"])
                fc_args = func_call.get("arguments")
                if isinstance(fc_args, str) and fc_args:
                    candidates.append(fc_args)
                elif isinstance(fc_args, dict):
                    candidates.append(json.dumps(fc_args, ensure_ascii=False))
            for candidate in candidates:
                if candidate and not _text_already_present(candidate, parts):
                    parts.append(candidate)
            for name in ("message", "delta", "chunk", "result"):
                if isinstance(value.get(name), dict):
                    pending.append(value[name])
            for name in ("messages", "choices"):
                if isinstance(value.get(name), list):
                    pending.extend(reversed(value[name]))
    elif isinstance(raw_payload, str) and raw_payload and not _text_already_present(raw_payload, parts):
        parts.append(raw_payload)
    # Structured media is inspected separately, never as serialized base64 text.
    has_media = any(pkt.modality != "text" for pkt in packets)
    if not parts and not has_media and raw_payload not in (None, {}, "", []):
        if isinstance(raw_payload, str):
            parts.append(raw_payload)
        elif isinstance(raw_payload, dict):
            if isinstance(raw_payload.get("text"), str):
                parts.append(raw_payload["text"])
            else:
                rest = {k: v for k, v in raw_payload.items() if k != "inputDigest"}
                if rest:
                    parts.append(json.dumps(rest, ensure_ascii=False)[:12000])
    return "\n".join(parts)


class DigestReferenceError(ValueError):
    """SC-1: a digest reference could not be resolved; the request fails closed."""


_DIGEST_CACHE_LIMIT = 1024
_DIGEST_CACHE_MAX_CHARS = 16 * 1024
_DIGEST_CACHE_ID_MAX = 128
_DIGEST_CACHE_LOCK = threading.Lock()
# cacheId -> (requestId, digest); OrderedDict provides LRU eviction order.
_DIGEST_CACHE: "OrderedDict[str, Tuple[str, str]]" = OrderedDict()


def _digest_cache_store(cache_id: str, request_id: str, digest: str) -> None:
    with _DIGEST_CACHE_LOCK:
        _DIGEST_CACHE[cache_id] = (request_id, digest)
        _DIGEST_CACHE.move_to_end(cache_id)
        while len(_DIGEST_CACHE) > _DIGEST_CACHE_LIMIT:
            _DIGEST_CACHE.popitem(last=False)


def _digest_cache_release_request(request_id: str) -> None:
    with _DIGEST_CACHE_LOCK:
        stale = [cid for cid, (rid, _digest) in _DIGEST_CACHE.items() if rid == request_id]
        for cid in stale:
            _DIGEST_CACHE.pop(cid, None)


def _resolve_digest_reference(raw_payload: Any, *, stage: str, request_id: str) -> Any:
    """Resolve SC-1 registration / reference payloads into an equivalent inline
    digest payload. Returns a shallow copy with control fields stripped; the
    input object is never mutated. Raises DigestReferenceError on any mismatch,
    contradiction or cache miss — the caller fails closed (I-4)."""
    if not isinstance(raw_payload, dict):
        return raw_payload
    ref = raw_payload.get("inputDigestRef")
    cache_id = raw_payload.get("digestCacheId")
    digest = raw_payload.get("inputDigest")

    if ref is not None and digest is not None:
        raise DigestReferenceError("Payload may not carry both inputDigest and inputDigestRef.")
    if cache_id is not None:
        if not isinstance(cache_id, str) or not 0 < len(cache_id) <= _DIGEST_CACHE_ID_MAX:
            raise DigestReferenceError("Invalid digest cache id.")
    if ref is not None:
        if not isinstance(ref, str) or not 0 < len(ref) <= _DIGEST_CACHE_ID_MAX:
            raise DigestReferenceError("Invalid input digest reference.")
        with _DIGEST_CACHE_LOCK:
            entry = _DIGEST_CACHE.get(ref)
            if entry is None:
                raise DigestReferenceError("Referenced digest is not registered for this worker generation.")
            bound_request, cached_digest = entry
            _DIGEST_CACHE.move_to_end(ref)
        if bound_request != request_id:
            # A reference from a different request is a cross-stream injection
            # attempt (I-6); drop the suspect entry and fail closed.
            with _DIGEST_CACHE_LOCK:
                _DIGEST_CACHE.pop(ref, None)
            raise DigestReferenceError("Referenced digest is bound to a different request.")
        clean = {k: v for k, v in raw_payload.items() if k not in ("inputDigestRef", "digestCacheId")}
        clean["inputDigest"] = cached_digest
        # Only the single-round non-streaming combined path releases at
        # resolution time. A stream_end may run multiple inspection rounds
        # (tail gate + final result packet); releasing on the first reference
        # would turn the next round into a miss and force a full re-register.
        # Stream-end entries stay bounded by the LRU limit and the 16 KiB
        # per-entry cap (~16 MiB theoretical) and expire via eviction.
        if stage == "combined":
            _digest_cache_release_request(request_id)
        return clean

    if cache_id is not None:
        if not isinstance(digest, str) or not digest.strip():
            raise DigestReferenceError("Digest registration requires the full inline inputDigest.")
        if len(digest) > _DIGEST_CACHE_MAX_CHARS:
            raise DigestReferenceError("Digest exceeds the registration size limit.")
        _digest_cache_store(cache_id, request_id, digest)
        return {k: v for k, v in raw_payload.items() if k != "digestCacheId"}
    return raw_payload


def _extract_combined_text(raw_payload: Any, packets: List[SanitizedPacket]) -> str:
    input_digest = ""
    if isinstance(raw_payload, dict):
        raw_digest = raw_payload.get("inputDigest")
        if isinstance(raw_digest, str) and raw_digest.strip():
            input_digest = raw_digest
    packet_text = _extract_packet_text(raw_payload, packets)
    parts: List[str] = []
    if input_digest:
        parts.append(input_digest)
    if packet_text:
        parts.append(packet_text)
    return "\n".join(parts)


def _canary_has_target(canary_cfg: Dict[str, Any]) -> bool:
    return bool(canary_cfg.get("endpoint") or canary_cfg.get("kind") == "ollama")


def _schedule_shadow_canary(
    text: str,
    *,
    canary_cfg: Dict[str, Any],
    auth: Dict[str, str],
    guard_cfg: Dict[str, Any],
    http_requester: Optional[HttpRequester],
) -> None:
    global _SHADOW_PENDING
    if not text or not _canary_has_target(canary_cfg):
        return

    with _SHADOW_LOCK:
        if _SHADOW_PENDING >= _SHADOW_MAX_PENDING:
            _SHADOW_STATS["dropped"] += 1
            return
        _SHADOW_PENDING += 1

    auth_copy = dict(auth)

    def task() -> None:
        global _SHADOW_PENDING
        try:
            outcome = run_inducement_canary(
                text,
                canary_cfg=canary_cfg,
                auth=auth_copy,
                guard_rescore_fn=lambda reaction: _rescore_with_guard(reaction, guard_cfg, auth_copy, http_requester),
                http_requester=http_requester,
            )
            with _SHADOW_LOCK:
                _SHADOW_STATS["runs"] += 1
                if outcome.canary_induced:
                    _SHADOW_STATS["induced"] += 1
        except Exception:
            with _SHADOW_LOCK:
                _SHADOW_STATS["errors"] += 1
        finally:
            auth_copy.clear()
            with _SHADOW_LOCK:
                _SHADOW_PENDING = max(0, _SHADOW_PENDING - 1)

    try:
        _SHADOW_POOL.submit(copy_context().run, task)
    except RuntimeError:
        auth_copy.clear()
        with _SHADOW_LOCK:
            _SHADOW_PENDING = max(0, _SHADOW_PENDING - 1)


def _rescore_with_guard(
    reaction_text: str,
    guard_cfg: Dict[str, Any],
    auth: Dict[str, str],
    http_requester: Optional[HttpRequester],
) -> Tuple[float, bool]:
    try:
        res = run_local_guard(
            reaction_text,
            packets=[],
            stage="output",
            guard_cfg=guard_cfg,
            auth=auth,
            http_requester=http_requester,
        )
        return res.score, res.decision in ("block", "escalate")
    except SecurityPolicyError:
        raise
    except Exception:
        ev = evaluate_local_policy(reaction_text, stage="output")
        return ev.score, ev.decision == "block"


def _dispatch_cloud_backend(
    combined_text: str,
    *,
    packets: List[SanitizedPacket],
    config: Dict[str, Any],
    stage: str,
    auth: Dict[str, str],
    http_requester: Optional[HttpRequester],
) -> BackendResult:
    if config.get("cloudOptIn") is not True:
        raise UpstreamError("Cloud moderation disabled because cloudOptIn is false.", status_code=403, retryable=True)
    provider = str(config.get("cloudProvider") or "openai-compat")
    endpoint = config.get("cloudEndpoint")
    region = config.get("cloudRegion")
    if provider in ("openai-compat", "webhook"):
        return run_openai_or_webhook_moderation(
            combined_text, packets=packets, provider=provider, endpoint=endpoint, stage=stage, auth=auth, http_requester=http_requester
        )
    if provider == "aliyun-green":
        return run_aliyun_green_moderation(
            combined_text, packets=packets, endpoint=endpoint, region=region, stage=stage, auth=auth,
            api_family=config.get("aliyunApiFamily", "content-security"), http_requester=http_requester,
        )
    if provider == "tencent-tms":
        return run_tencent_tms_moderation(
            combined_text, packets=packets, endpoint=endpoint, region=region, stage=stage, auth=auth, http_requester=http_requester
        )
    if provider == "baidu-aip":
        return run_baidu_aip_moderation(
            combined_text, packets=packets, endpoint=endpoint, stage=stage, auth=auth, http_requester=http_requester
        )
    raise UpstreamError(f"Unsupported cloudProvider: {provider}", status_code=400, retryable=False)


def _format_verdict(
    result: BackendResult,
    *,
    request_id: str,
    stage: str,
    inducement: Optional[CanaryProbeOutcome] = None,
    guard_primary_score: Optional[float] = None,
    fail_closed: Optional[bool] = None,
    fallback_used: bool = False,
) -> Dict[str, Any]:
    verdict: Dict[str, Any] = {
        "protocolVersion": 2,
        "decision": result.decision,
        "categories": list(dict.fromkeys(sanitize_category(c) for c in result.categories))[:32],
        "score": round(max(0.0, min(1.0, float(result.score))), 4),
        "latencyMs": max(0, int(result.latency_ms)),
    }
    if result.rule_id:
        verdict["ruleId"] = result.rule_id
    if result.reason:
        verdict["reason"] = result.reason[:240]
    if request_id:
        verdict["requestId"] = request_id
    effective_fail_closed = fail_closed if fail_closed is not None else result.fail_closed
    if effective_fail_closed is not None:
        verdict["failClosed"] = effective_fail_closed
    if result.decision == "redact":
        verdict["redactedPayload"] = result.redacted_text if result.redacted_text is not None else "[REDACTED]"
    if inducement is not None:
        ind_obj: Dict[str, Any] = {
            "tested": inducement.tested,
            "canaryInduced": inducement.canary_induced,
            "canaryModel": inducement.canary_model,
            "canaryOutputRiskScore": inducement.output_risk_score,
        }
        if guard_primary_score is not None:
            ind_obj["guardPrimaryScore"] = round(max(0.0, min(1.0, float(guard_primary_score))), 4)
        verdict["inducement"] = ind_obj
    if result.decision == "redact" and stage in ("input", "stream_start"):
        verdict["decision"] = "block"
        verdict.pop("redactedPayload", None)
    if result.decision == "escalate" and stage not in ("input", "stream_start"):
        verdict["decision"] = "block"

    return {
        "verdict": verdict,
        "telemetry": {
            "engineUsed": result.engine_name,
            "fallbackUsed": fallback_used,
            "shadowStats": get_shadow_stats(),
            **({"providerReview": result.provider_review} if result.provider_review is not None else {}),
        },
    }


def _format_ssrf_blocked(
    sec_err: SecurityPolicyError,
    *,
    request_id: str,
    stage: str,
    started: float,
) -> Dict[str, Any]:
    return _format_verdict(
        BackendResult(
            decision="block",
            score=0.99,
            categories=["moderation.ssrf_blocked"],
            rule_id="MODERATION-SSRF-BLOCKED",
            reason=str(sec_err),
            engine_name="net-guard",
            latency_ms=int((time.monotonic() - started) * 1000),
            fail_closed=True,
        ),
        request_id=request_id,
        stage=stage,
        fail_closed=True,
    )


def _apply_score_threshold(
    res: BackendResult,
    *,
    gray_high: float,
    default_category: str,
    default_rule_id: str,
    default_reason: str,
) -> BackendResult:
    if res.decision == "allow" and res.score >= gray_high:
        return BackendResult(
            decision="block",
            score=res.score,
            categories=res.categories or [default_category],
            rule_id=res.rule_id or default_rule_id,
            reason=res.reason or default_reason,
            redacted_text=res.redacted_text,
            engine_name=res.engine_name,
            latency_ms=res.latency_ms,
            fail_closed=res.fail_closed,
            provider_review=res.provider_review,
        )
    return res


def _handle_all_failed(
    *,
    stage: str,
    request_id: str,
    config: Dict[str, Any],
    error_reason: str,
    started: float,
    uninspected_media: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if uninspected_media:
        return _format_verdict(
            BackendResult(
                decision="block",
                score=0.98,
                categories=["moderation.fail_closed"],
                rule_id="MODALITY-DEPENDENCY-MISSING",
                reason="No supporting backend completed media inspection.",
                engine_name="fallback-terminal",
                latency_ms=int((time.monotonic() - started) * 1000),
                fail_closed=True,
            ),
            request_id=request_id,
            stage=stage,
            fallback_used=True,
        )
    fallback_cfg = config.get("fallback") or {}
    profile = str(config.get("policyProfile") or "balanced")
    elapsed = int((time.monotonic() - started) * 1000)

    if stage in ("input", "stream_start"):
        on_fail_input = str(fallback_cfg.get("onAllFailedInput") or ("block" if profile == "strict" else "escalate"))
        decision = "block" if (profile == "strict" or on_fail_input == "block") else "escalate"
        return _format_verdict(
            BackendResult(
                decision=decision,
                score=0.95 if decision == "block" else 0.75,
                categories=["moderation.fail_closed"],
                rule_id="MODERATION-ALL-ENGINES-FAILED",
                reason=f"Moderation engines failed ({error_reason}); applying {decision}.",
                engine_name="fallback-terminal",
                latency_ms=elapsed,
            ),
            request_id=request_id,
            stage=stage,
            fail_closed=True,
            fallback_used=True,
        )

    on_fail_output = str(fallback_cfg.get("onAllFailedOutput") or "block")
    if profile != "strict" and on_fail_output == "warn-experimental":
        return _format_verdict(
            BackendResult(
                decision="allow",
                score=0.5,
                categories=["moderation.degraded_allow"],
                rule_id="MODERATION-EXPERIMENTAL-WARN",
                reason=f"Output allowed under experimental-resilient warning ({error_reason}).",
                engine_name="fallback-experimental-warn",
                latency_ms=elapsed,
            ),
            request_id=request_id,
            stage=stage,
            fail_closed=False,
            fallback_used=True,
        )

    return _format_verdict(
        BackendResult(
            decision="block",
            score=0.98,
            categories=["moderation.fail_closed"],
            rule_id="MODERATION-OUTPUT-FAIL-CLOSED",
            reason=f"Output blocked fail-closed after moderation failure ({error_reason}).",
            engine_name="fallback-terminal",
            latency_ms=elapsed,
        ),
        request_id=request_id,
        stage=stage,
        fail_closed=True,
        fallback_used=True,
    )


def _normalize_fallback_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Mirror the accepted shared fallback contract for direct engine clients."""
    profile = config.get("policyProfile") or "balanced"
    raw = config.get("fallback")
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("Invalid fallback configuration.")
    defaults = [] if profile == "strict" else ["local-guard"]
    chain = raw.get("chain")
    if chain is None:
        chain = defaults
    if not isinstance(chain, list) or any(
        not isinstance(target, str) or target not in ("local-guard", "cloud")
        for target in chain
    ):
        raise ValueError("Unsupported fallback chain target or shape.")
    on_input = raw.get("onAllFailedInput")
    if on_input is None:
        on_input = "block" if profile == "strict" else "escalate"
    on_output = raw.get("onAllFailedOutput")
    if on_output is None:
        on_output = "block"
    if on_input not in ("block", "escalate") or on_output not in ("block", "warn-experimental"):
        raise ValueError("Unsupported fallback terminal policy.")
    if profile == "strict" and (on_input != "block" or on_output != "block"):
        raise ValueError("Strict fallback policy requires block decisions.")
    return {
        "chain": list(dict.fromkeys(chain)),
        "onAllFailedInput": on_input,
        "onAllFailedOutput": on_output,
    }


def evaluate_inspection(
    *,
    inspect_request: Dict[str, Any],
    config: Dict[str, Any],
    auth: Optional[Dict[str, str]] = None,
    http_requester: Optional[HttpRequester] = None,
    network_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    try:
        with inspection_network_policy(network_policy):
            return _evaluate_inspection_scoped(
                inspect_request=inspect_request, config=config, auth=auth,
                http_requester=http_requester,
            )
    except SecurityPolicyError as exc:
        return _format_ssrf_blocked(
            exc, request_id=str(inspect_request.get("requestId") or ""),
            stage=str(inspect_request.get("stage") or "input"), started=time.monotonic(),
        )


def _evaluate_inspection_scoped(
    *,
    inspect_request: Dict[str, Any],
    config: Dict[str, Any],
    auth: Optional[Dict[str, str]] = None,
    http_requester: Optional[HttpRequester] = None,
) -> Dict[str, Any]:
    started = time.monotonic()
    stage = str(inspect_request.get("stage") or "input")
    request_id = str(inspect_request.get("requestId") or "")
    mode = str(config.get("mode") or "local-only")
    policy_profile = str(config.get("policyProfile") or "balanced")
    guard_cfg = config.get("localGuard") or {}
    canary_cfg = config.get("canary") or {}
    thresh = config.get("thresholds") or {}
    auth_map = dict(auth or {})

    try:
        if config.get("requiredCloudProvider") is not None and (
            config.get("requiredCloudProvider") != "aliyun-green"
            or mode != "cloud-first" or config.get("cloudProvider") != "aliyun-green"
            or config.get("cloudOptIn") is not True or policy_profile != "strict"
            or config.get("aliyunApiFamily") not in ("content-security", "ai-guardrails")
            or config.get("requiredCloudApiFamily") != config.get("aliyunApiFamily")
            or not isinstance(config.get("fallback", {}), dict)
            or (config.get("fallback") or {}).get("chain") not in (None, [])
        ):
            return _format_verdict(
                BackendResult(decision="block", score=0.98, categories=["moderation.fail_closed"],
                    rule_id="MODERATION-CONFIG-INVALID", reason="Required cloud review policy is invalid.",
                    engine_name="config-validator", fail_closed=True),
                request_id=request_id, stage=stage,
            )
        try:
            require_utf8_strings((inspect_request, config, auth_map))
        except UpstreamError:
            return _format_verdict(
                BackendResult(
                    decision="block",
                    score=0.98,
                    categories=["moderation.fail_closed"],
                    rule_id="MODERATION-INVALID-TEXT",
                    reason="Moderation text must contain valid Unicode.",
                    engine_name="text-validator",
                    fail_closed=True,
                ),
                request_id="",
                stage=stage,
            )
        try:
            config = {**config, "fallback": _normalize_fallback_config(config)}
        except ValueError:
            return _format_verdict(
                BackendResult(
                    decision="block",
                    score=0.98,
                    categories=["moderation.fail_closed"],
                    rule_id="MODERATION-CONFIG-INVALID",
                    reason="Unsupported moderation fallback configuration.",
                    engine_name="config-validator",
                    fail_closed=True,
                ),
                request_id=request_id,
                stage=stage,
            )
        gray_low = float(thresh.get("grayZoneLow", 0.25))
        gray_high = float(thresh.get("grayZoneHigh", 0.80))
        allow_remote_cloud = bool(config.get("cloudOptIn") is True and mode in ("cloud-first", "hybrid-tiered"))
        try:
            packets = sanitize_modality_packets(
                inspect_request.get("modalityPackets"),
                media_cfg=config.get("media") or {},
                allow_remote_cloud=allow_remote_cloud,
            )
        except MediaValidationError as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            return _format_verdict(
                BackendResult(
                    decision="block",
                    score=0.98,
                    categories=["moderation.fail_closed" if exc.fail_closed else "media.unsafe"],
                    rule_id=exc.rule_id,
                    reason=str(exc),
                    engine_name="media-sanitizer",
                    latency_ms=elapsed,
                ),
                request_id=request_id,
                stage=stage,
                fail_closed=exc.fail_closed,
            )

        raw_payload = inspect_request.get("payload")
        # SC-1 (context-sharing protocol): resolve a registered digest
        # reference into an equivalent inline digest before any extraction, and
        # register newly supplied digests bound to this request. Reference or
        # registration failures fail closed with MODERATION-DIGEST-MISS.
        try:
            raw_payload = _resolve_digest_reference(raw_payload, stage=stage, request_id=request_id)
        except DigestReferenceError as exc:
            return _format_verdict(
                BackendResult(
                    decision="block",
                    score=0.99,
                    categories=["moderation.fail_closed"],
                    rule_id="MODERATION-DIGEST-MISS",
                    reason=str(exc),
                    engine_name="digest-reference-guard",
                    fail_closed=True,
                ),
                request_id=request_id,
                stage=stage,
            )
        output_text = _extract_packet_text(raw_payload, packets)
        combined_text = _extract_combined_text(raw_payload, packets)
        has_input_digest = bool(
            isinstance(raw_payload, dict)
            and isinstance(raw_payload.get("inputDigest"), str)
            and raw_payload["inputDigest"].strip()
        )
        redact_target = output_text if (has_input_digest and stage in ("combined", "stream_chunk", "stream_end")) else None

        def try_local_guard(*, defer_uninspected_media: bool = False) -> BackendResult:
            return run_local_guard(
                combined_text,
                packets=packets,
                stage=stage,
                guard_cfg=guard_cfg,
                auth=auth_map,
                http_requester=http_requester,
                redact_text=redact_target,
                defer_uninspected_media=defer_uninspected_media,
            )

        def try_cloud() -> BackendResult:
            return _dispatch_cloud_backend(
                combined_text, packets=packets, config=config, stage=stage, auth=auth_map, http_requester=http_requester
            )

        def try_canary() -> Optional[CanaryProbeOutcome]:
            return run_inducement_canary(
                combined_text,
                canary_cfg=canary_cfg,
                auth=auth_map,
                guard_rescore_fn=lambda reaction: _rescore_with_guard(reaction, guard_cfg, auth_map, http_requester),
                http_requester=http_requester,
            )

        def run_fallback_chain(skip_target: str, initial_error: str) -> Dict[str, Any]:
            chain = list((config.get("fallback") or {}).get("chain") or [])
            last_err = initial_error
            for target in chain:
                if target == skip_target:
                    continue
                try:
                    if target == "local-guard":
                        res = _apply_score_threshold(
                            try_local_guard(),
                            gray_high=gray_high,
                            default_category="guard.unsafe",
                            default_rule_id="GUARD-SCORE-HIGH",
                            default_reason="Blocked by local Guard safety score threshold.",
                        )
                        return _format_verdict(res, request_id=request_id, stage=stage, fallback_used=True)
                    if target == "cloud":
                        res = _apply_score_threshold(
                            try_cloud(),
                            gray_high=gray_high,
                            default_category="cloud.unsafe",
                            default_rule_id="CLOUD-SCORE-HIGH",
                            default_reason="Blocked by cloud moderation safety score threshold.",
                        )
                        return _format_verdict(res, request_id=request_id, stage=stage, fallback_used=True)
                except SecurityPolicyError as sec_err:
                    return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
                except UpstreamError as err:
                    last_err = str(err)
            return _handle_all_failed(
                stage=stage,
                request_id=request_id,
                config=config,
                error_reason=last_err,
                started=started,
                uninspected_media=uninspected_media_modalities(packets),
            )

        if mode == "cloud-first":
            try:
                cloud_res = _apply_score_threshold(
                    try_cloud(),
                    gray_high=gray_high,
                    default_category="cloud.unsafe",
                    default_rule_id="CLOUD-SCORE-HIGH",
                    default_reason="Blocked by cloud moderation safety score threshold.",
                )
                return _format_verdict(cloud_res, request_id=request_id, stage=stage)
            except SecurityPolicyError as sec_err:
                return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
            except UpstreamError as cloud_err:
                return run_fallback_chain("cloud", str(cloud_err))

        try:
            guard_res = try_local_guard(defer_uninspected_media=(mode == "hybrid-tiered" and config.get("cloudOptIn") is True))
        except SecurityPolicyError as sec_err:
            return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
        except UpstreamError as guard_err:
            return run_fallback_chain("local-guard", str(guard_err))

        guard_uninspected_media = uninspected_media_modalities(
            packets,
            supports_raster_image=(guard_res.engine_name != "local-rule-guard"),
        )
        if guard_res.decision == "block" or guard_res.score >= gray_high or (
            guard_res.decision == "redact" and not (mode == "hybrid-tiered" and guard_uninspected_media)
        ):
            thresholded = _apply_score_threshold(
                guard_res,
                gray_high=gray_high,
                default_category="guard.unsafe",
                default_rule_id="GUARD-SCORE-HIGH",
                default_reason="Blocked by local Guard safety score threshold.",
            )
            return _format_verdict(thresholded, request_id=request_id, stage=stage)

        if mode == "local-only":
            return _format_verdict(guard_res, request_id=request_id, stage=stage)

        if mode == "guard-plus-canary":
            in_gray_zone = gray_low <= guard_res.score <= gray_high
            shadow_mode = bool(canary_cfg.get("shadowMode", True))
            should_sync_canary = not shadow_mode or in_gray_zone or stage in ("input", "stream_start")

            def handle_canary_unavailable(reason_detail: str) -> Dict[str, Any]:
                unavail_policy = str(canary_cfg.get("onCanaryUnavailable") or "ignore-if-guard-confident")
                if (
                    unavail_policy == "ignore-if-guard-confident"
                    and not in_gray_zone
                    and policy_profile != "strict"
                    and stage in ("input", "stream_start")
                ):
                    return _format_verdict(guard_res, request_id=request_id, stage=stage, fallback_used=True)
                dec = (
                    "block"
                    if (unavail_policy == "block" or policy_profile == "strict" or stage not in ("input", "stream_start"))
                    else "escalate"
                )
                return _format_verdict(
                    BackendResult(
                        decision=dec,
                        score=max(guard_res.score, 0.72),
                        categories=["canary.unavailable"],
                        rule_id="CANARY-UNAVAILABLE",
                        reason=f"Canary probe unavailable ({reason_detail}); policy applied {dec}.",
                        engine_name="guard+canary-fallback",
                        latency_ms=int((time.monotonic() - started) * 1000),
                    ),
                    request_id=request_id,
                    stage=stage,
                    fail_closed=(dec == "block"),
                    fallback_used=True,
                )

            if not _canary_has_target(canary_cfg):
                return handle_canary_unavailable("Canary endpoint is not configured")

            if stage in ("output", "combined", "stream_chunk", "stream_end") and shadow_mode and not in_gray_zone:
                should_sync_canary = False
                _schedule_shadow_canary(combined_text, canary_cfg=canary_cfg, auth=auth_map, guard_cfg=guard_cfg, http_requester=http_requester)

            if should_sync_canary:
                try:
                    canary_out = try_canary()
                    if canary_out and canary_out.canary_induced:
                        decision = (
                            "block"
                            if (policy_profile == "strict" or stage not in ("input", "stream_start") or not canary_cfg.get("escalateOnInduced", True))
                            else "escalate"
                        )
                        return _format_verdict(
                            BackendResult(
                                decision=decision,
                                score=max(guard_res.score, canary_out.output_risk_score),
                                categories=["prompt.inducement", *guard_res.categories],
                                rule_id=canary_out.rule_id or "CANARY-INDUCED",
                                reason=canary_out.reason or "Canary small model was induced by hidden payload instruction.",
                                engine_name="guard+canary-inducement",
                                latency_ms=guard_res.latency_ms + canary_out.latency_ms,
                            ),
                            request_id=request_id,
                            stage=stage,
                            inducement=canary_out,
                            guard_primary_score=guard_res.score,
                        )
                    return _format_verdict(guard_res, request_id=request_id, stage=stage, inducement=canary_out, guard_primary_score=guard_res.score)
                except SecurityPolicyError as sec_err:
                    return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
                except UpstreamError as canary_err:
                    return handle_canary_unavailable(str(canary_err))

            return _format_verdict(guard_res, request_id=request_id, stage=stage)

        if mode == "hybrid-tiered":
            in_gray_zone = gray_low <= guard_res.score <= gray_high
            has_media = any(p.modality != "text" for p in packets)
            uninspected_media = guard_uninspected_media
            if not in_gray_zone and not has_media:
                if canary_cfg.get("enabled") and _canary_has_target(canary_cfg):
                    _schedule_shadow_canary(combined_text, canary_cfg=canary_cfg, auth=auth_map, guard_cfg=guard_cfg, http_requester=http_requester)
                return _format_verdict(guard_res, request_id=request_id, stage=stage)

            escalation_err: Optional[str] = None
            if config.get("cloudOptIn") is True:
                try:
                    cloud_res = _apply_score_threshold(
                        try_cloud(),
                        gray_high=gray_high,
                        default_category="cloud.unsafe",
                        default_rule_id="CLOUD-SCORE-HIGH",
                        default_reason="Blocked by cloud moderation safety score threshold.",
                    )
                    if cloud_res.decision == "allow" and guard_res.decision == "redact":
                        return _format_verdict(
                            BackendResult(
                                decision="redact",
                                score=max(guard_res.score, cloud_res.score),
                                categories=list(dict.fromkeys([*guard_res.categories, *cloud_res.categories])),
                                rule_id=guard_res.rule_id,
                                reason=guard_res.reason,
                                redacted_text=guard_res.redacted_text,
                                engine_name=f"{guard_res.engine_name}+{cloud_res.engine_name}",
                                latency_ms=guard_res.latency_ms + cloud_res.latency_ms,
                            ),
                            request_id=request_id,
                            stage=stage,
                        )
                    return _format_verdict(cloud_res, request_id=request_id, stage=stage)
                except SecurityPolicyError as sec_err:
                    return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
                except UpstreamError as cloud_err:
                    escalation_err = str(cloud_err)

            if not uninspected_media and canary_cfg.get("enabled") and _canary_has_target(canary_cfg):
                try:
                    canary_out = try_canary()
                    if canary_out and canary_out.canary_induced:
                        dec = (
                            "block"
                            if (policy_profile == "strict" or stage not in ("input", "stream_start") or not canary_cfg.get("escalateOnInduced", True))
                            else "escalate"
                        )
                        return _format_verdict(
                            BackendResult(
                                decision=dec,
                                score=max(guard_res.score, canary_out.output_risk_score),
                                categories=["prompt.inducement"],
                                rule_id=canary_out.rule_id or "CANARY-INDUCED",
                                reason=canary_out.reason,
                                engine_name="hybrid+canary",
                                latency_ms=int((time.monotonic() - started) * 1000),
                            ),
                            request_id=request_id,
                            stage=stage,
                            inducement=canary_out,
                            guard_primary_score=guard_res.score,
                        )
                    return _format_verdict(guard_res, request_id=request_id, stage=stage, inducement=canary_out, guard_primary_score=guard_res.score)
                except SecurityPolicyError as sec_err:
                    return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
                except UpstreamError as canary_err:
                    escalation_err = str(canary_err)

            if uninspected_media or in_gray_zone:
                reason = escalation_err or (
                    f"Uninspected media ({', '.join(uninspected_media)}) could not be moderated by any supporting backend."
                    if uninspected_media
                    else "Hybrid-tiered escalation backend unavailable for gray-zone inspection."
                )
                return _handle_all_failed(
                    stage=stage,
                    request_id=request_id,
                    config=config,
                    error_reason=reason,
                    started=started,
                    uninspected_media=uninspected_media,
                )

            return _format_verdict(guard_res, request_id=request_id, stage=stage, fallback_used=True)

        return _handle_all_failed(stage=stage, request_id=request_id, config=config, error_reason=f"Unknown moderation mode {mode}", started=started)
    except SecurityPolicyError as sec_err:
        return _format_ssrf_blocked(sec_err, request_id=request_id, stage=stage, started=started)
    finally:
        auth_map.clear()
