# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, offline regression coverage for moderation engine contracts."""

from __future__ import annotations

import base64
import json
import re
import struct
import sys
import unittest
import zlib
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.backends.common import (
    BackendResult,
    parse_openai_moderation_results,
    post_json_safe,
    sanitize_category,
    uninspected_media_modalities,
)
from engine.media_sanitizer import (
    MediaValidationError,
    SanitizedPacket,
    probe_optional_decoders,
    sanitize_modality_packets,
)
from engine.net_guard import UpstreamError
from engine.router import (
    _extract_combined_text,
    _extract_packet_text,
    _format_verdict,
    _normalize_fallback_config,
    evaluate_inspection,
)

_CATEGORY_RE = re.compile(r"[a-z][a-z0-9._-]{0,47}", re.ASCII)
_NO_DECODERS = {"pillow": False, "av": False, "faster_whisper": False, "rapidocr": False}
_HAS_PILLOW = probe_optional_decoders()["pillow"]


def _png() -> bytes:
    def chunk(name: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data) & 0xFFFFFFFF)

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\x00\x80\xff"))
        + chunk(b"IEND", b"")
    )


def _svg_packet(raw_image: bytes | None = None, *, image_mime: str = "image/png", images: int = 1) -> dict:
    child = ""
    if raw_image is not None:
        encoded = base64.b64encode(raw_image).decode("ascii")
        child = f'<image href="data:{image_mime};base64,{encoded}"/>' * images
    svg = f"<svg><text>Ordinary illustration</text>{child}</svg>".encode("utf-8")
    return {
        "modality": "image",
        "refKind": "inline",
        "mimeType": "image/svg+xml",
        "inlineData": base64.b64encode(svg).decode("ascii"),
        "sourceIndex": 7,
    }


def _request(*, text: str = "Ordinary message", packets: list | None = None, stage: str = "output") -> dict:
    return {
        "requestId": "contract-check",
        "stage": stage,
        "payload": text,
        "modalityPackets": packets or [{"modality": "text", "refKind": "inline", "inlineData": text}],
    }


def _allow() -> BackendResult:
    return BackendResult(decision="allow", score=0.01, engine_name="contract-stub")


class CategoryContractTests(unittest.TestCase):
    def test_categories_always_match_shared_ascii_schema(self):
        labels = ["General", "violence/graphic", "违禁内容", "إساءة", "嫌がらせ", "Übergriff", "２段階", "12unknown", "", " \t", chr(0xD800), "x" * 100]
        for label in labels:
            with self.subTest(index=labels.index(label)):
                normalized = sanitize_category(label)
                self.assertIsNotNone(_CATEGORY_RE.fullmatch(normalized))
                self.assertEqual(normalized, sanitize_category(normalized))

    def test_multilingual_labels_are_stable_and_distinct(self):
        labels = ["类别甲", "类别乙", "فئة", "分類"]
        categories = [sanitize_category(label) for label in labels]
        self.assertEqual(len(set(categories)), len(labels))
        self.assertEqual(categories, [sanitize_category(label) for label in labels])

    def test_compatibility_forms_have_a_stable_normalization(self):
        self.assertEqual(sanitize_category("ＨＡＴＥ"), "hate")
        self.assertEqual(sanitize_category("prompt.indirect_injection"), "prompt.indirect_injection")

    def test_final_verdict_enforces_category_contract(self):
        result = BackendResult(decision="block", score=0.9, categories=["类别甲", "类别甲", "Guard.Unsafe"])
        verdict = _format_verdict(result, request_id="category-contract", stage="output")["verdict"]
        self.assertEqual(len(verdict["categories"]), 2)
        self.assertTrue(all(_CATEGORY_RE.fullmatch(category) for category in verdict["categories"]))

    def test_openai_result_categories_preserve_separate_labels(self):
        flagged, score, categories = parse_openai_moderation_results({
            "results": [{
                "flagged": True,
                "categories": {"类别甲": True, "类别乙": True},
                "category_scores": {"类别甲": 0.8, "类别乙": 0.9},
            }],
        })
        self.assertTrue(flagged)
        self.assertEqual(score, 0.9)
        self.assertEqual(len(set(categories)), 2)
        self.assertTrue(all(_CATEGORY_RE.fullmatch(category) for category in categories))


class UnicodeAndWhitespaceContractTests(unittest.TestCase):
    def test_valid_unicode_json_request_round_trips(self):
        payload = {"text": "café 日本語 😀"}
        captured = []

        def requester(_url, **kwargs):
            captured.append(json.loads(kwargs["body"].decode("utf-8")))
            return 200, {}, b"{}"

        post_json_safe("https://moderation.example.invalid/check", payload, http_requester=requester)
        self.assertEqual(captured, [payload])

    def test_non_scalar_text_has_a_controlled_encoding_error(self):
        called = []
        with self.assertRaises(UpstreamError):
            post_json_safe(
                "https://moderation.example.invalid/check",
                {"text": chr(0xD800)},
                http_requester=lambda *args, **kwargs: called.append(True),
            )
        self.assertEqual(called, [])

    def test_engine_rejects_non_scalar_text_before_backend_dispatch(self):
        with patch("engine.router.run_local_guard") as guard:
            result = evaluate_inspection(inspect_request=_request(text=chr(0xD800)), config={"mode": "local-only"})
        self.assertEqual(result["verdict"]["decision"], "block")
        self.assertTrue(result["verdict"]["failClosed"])
        self.assertEqual(result["telemetry"]["engineUsed"], "text-validator")
        guard.assert_not_called()

    def test_non_scalar_configuration_is_rejected_before_parsing(self):
        with patch("engine.router.run_local_guard") as guard:
            result = evaluate_inspection(
                inspect_request=_request(),
                config={"thresholds": {"grayZoneLow": chr(0xD800)}},
            )
        self.assertEqual(result["verdict"]["decision"], "block")
        self.assertTrue(result["verdict"]["failClosed"])
        guard.assert_not_called()

    def test_packet_and_combined_text_keep_boundary_whitespace(self):
        text = " \tordinary message \n"
        packets = [SanitizedPacket(modality="text", ref_kind="inline", inline_text=text)]
        self.assertEqual(_extract_packet_text({}, packets), text)
        self.assertEqual(_extract_combined_text({"inputDigest": " prior context "}, packets), " prior context \n" + text)
        self.assertEqual(_extract_packet_text(text, []), text)

    def test_offline_redaction_preserves_source_whitespace(self):
        text = " \tprivate placeholder \n"

        def local_policy(combined_text, *, stage, redact_text=None):
            target = combined_text if redact_text is None else redact_text
            return SimpleNamespace(
                decision="redact",
                score=0.6,
                categories=["privacy.example"],
                rule_id="CONTRACT-REDACT",
                reason="Contract fixture.",
                redacted_text=target.replace("private placeholder", "[REDACTED]"),
            )

        with patch("engine.backends.local_guard.evaluate_local_policy", side_effect=local_policy):
            result = evaluate_inspection(inspect_request=_request(text=text), config={"mode": "local-only"})
        self.assertEqual(result["verdict"]["decision"], "redact")
        self.assertEqual(result["verdict"]["redactedPayload"], " \t[REDACTED] \n")

    def test_combined_redaction_preserves_only_output_source(self):
        text = " \tprivate placeholder \n"
        request = _request(text=text, stage="combined")
        request["payload"] = {"inputDigest": "prior context"}

        def local_policy(combined_text, *, stage, redact_text=None):
            self.assertEqual(combined_text, "prior context\n" + text)
            self.assertEqual(redact_text, text)
            return SimpleNamespace(
                decision="redact", score=0.6, categories=["privacy.example"],
                rule_id="CONTRACT-REDACT", reason="Contract fixture.",
                redacted_text=redact_text.replace("private placeholder", "[REDACTED]"),
            )

        with patch("engine.backends.local_guard.evaluate_local_policy", side_effect=local_policy):
            result = evaluate_inspection(inspect_request=request, config={"mode": "local-only"})
        self.assertEqual(result["verdict"]["redactedPayload"], " \t[REDACTED] \n")



class DecoderProbeContractTests(unittest.TestCase):
    def test_text_packet_calls_do_not_probe_decoders(self):
        text = " Ordinary documentation summary. "
        raw = [{"modality": "text", "refKind": "inline", "inlineData": text} for _ in range(3)]
        with patch("engine.media_sanitizer.probe_optional_decoders") as probe:
            packets = sanitize_modality_packets(raw, media_cfg={}, allow_remote_cloud=False)
        probe.assert_not_called()
        self.assertEqual([packet.inline_text for packet in packets], [text] * 3)

    def test_text_document_calls_do_not_probe_decoders(self):
        text = "Ordinary document body."
        raw = [{
            "modality": "document", "refKind": "inline", "mimeType": "text/plain",
            "inlineData": base64.b64encode(text.encode("utf-8")).decode("ascii"),
        }]
        with patch("engine.media_sanitizer.probe_optional_decoders") as probe:
            packets = sanitize_modality_packets(raw, media_cfg={}, allow_remote_cloud=False)
        probe.assert_not_called()
        self.assertEqual(packets[0].extracted_text, text)

    def test_media_probe_state_is_refreshed_per_call(self):
        raw = [{
            "modality": "image", "refKind": "inline", "mimeType": "image/png",
            "inlineData": base64.b64encode(_png()).decode("ascii"),
        }] * 3
        with patch("engine.media_sanitizer.probe_optional_decoders", return_value=_NO_DECODERS) as probe:
            first = sanitize_modality_packets(raw, media_cfg={}, allow_remote_cloud=True)
            second = sanitize_modality_packets(raw, media_cfg={}, allow_remote_cloud=True)
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(len(first), 3)
        self.assertEqual(len(second), 3)


class SvgContractTests(unittest.TestCase):
    def test_text_svg_still_works_without_optional_decoders(self):
        with patch("engine.media_sanitizer.probe_optional_decoders", return_value=_NO_DECODERS):
            result = evaluate_inspection(
                inspect_request=_request(packets=[_svg_packet()]),
                config={"mode": "local-only"},
            )
        self.assertEqual(result["verdict"]["decision"], "allow")

    def test_embedded_raster_requires_independent_validation(self):
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([_svg_packet(b"ordinary bytes")], media_cfg={}, allow_remote_cloud=True)

    def test_embedded_raster_fails_closed_without_decoder(self):
        with patch("engine.media_sanitizer.probe_optional_decoders", return_value=_NO_DECODERS):
            for remote in (False, True):
                with self.subTest(remote=remote), self.assertRaises(MediaValidationError) as captured:
                    sanitize_modality_packets([_svg_packet(_png())], media_cfg={}, allow_remote_cloud=remote)
                self.assertTrue(captured.exception.fail_closed)
                self.assertEqual(captured.exception.rule_id, "MODALITY-DEPENDENCY-MISSING")

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_verified_embedded_raster_becomes_a_separate_packet(self):
        raster = _png()
        packets = sanitize_modality_packets([_svg_packet(raster)], media_cfg={}, allow_remote_cloud=True)
        self.assertEqual(len(packets), 2)
        self.assertEqual(packets[0].extracted_text, "Ordinary illustration")
        self.assertEqual(packets[1].raw_bytes, raster)
        self.assertEqual(packets[1].mime_type, "image/png")
        self.assertEqual(packets[1].source_index, 7)
        self.assertEqual(uninspected_media_modalities(packets), ["image"])
        self.assertEqual(uninspected_media_modalities(packets, supports_raster_image=True), [])

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_declared_embedded_media_type_must_match_decoded_content(self):
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([_svg_packet(_png(), image_mime="image/jpeg")], media_cfg={}, allow_remote_cloud=True)

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_embedded_image_must_decode_beyond_header(self):
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([_svg_packet(_png()[:30])], media_cfg={}, allow_remote_cloud=True)

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_embedded_images_share_a_pixel_budget(self):
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([_svg_packet(_png(), images=2)], media_cfg={"maxImagePixels": 1}, allow_remote_cloud=True)

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_offline_guard_cannot_clear_embedded_raster(self):
        result = evaluate_inspection(
            inspect_request=_request(packets=[_svg_packet(_png())]),
            config={"mode": "local-only"},
        )
        self.assertEqual(result["verdict"]["decision"], "block")
        self.assertTrue(result["verdict"]["failClosed"])

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_cloud_receives_verified_embedded_raster(self):
        captured = []

        def requester(_url, **kwargs):
            captured.append(json.loads(kwargs["body"].decode("utf-8")))
            body = {"results": [{"flagged": False, "categories": {"general": False}, "category_scores": {"general": 0.01}}]}
            return 200, {}, json.dumps(body).encode("utf-8")

        result = evaluate_inspection(
            inspect_request=_request(packets=[_svg_packet(_png())]),
            config={"mode": "cloud-first", "cloudOptIn": True, "cloudEndpoint": "https://moderation.example.invalid/v1/moderations"},
            auth={"OPENAI_API_KEY": "contract-fixture"},
            http_requester=requester,
        )
        self.assertEqual(result["verdict"]["decision"], "allow")
        self.assertEqual(len(captured), 1)
        images = [item for item in captured[0]["input"] if item["type"] == "image_url"]
        self.assertEqual(len(images), 1)
        self.assertEqual(base64.b64decode(images[0]["image_url"]["url"].split(",", 1)[1]), _png())

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_local_http_guard_receives_verified_embedded_raster(self):
        captured = []

        def requester(_url, **kwargs):
            captured.append(json.loads(kwargs["body"].decode("utf-8")))
            body = {"results": [{"flagged": False, "categories": {"general": False}, "category_scores": {"general": 0.01}}]}
            return 200, {}, json.dumps(body).encode("utf-8")

        result = evaluate_inspection(
            inspect_request=_request(packets=[_svg_packet(_png())]),
            config={"mode": "local-only", "localGuard": {"endpoint": "https://guard.example.invalid/v1/moderations"}},
            http_requester=requester,
        )
        self.assertEqual(result["verdict"]["decision"], "allow")
        images = [item for item in captured[0]["input"] if item["type"] == "image_url"]
        self.assertEqual(len(images), 1)
        self.assertEqual(base64.b64decode(images[0]["image_url"]["url"].split(",", 1)[1]), _png())

    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_animated_embedded_media_requires_frame_support(self):
        from PIL import Image

        data = BytesIO()
        first = Image.new("RGB", (1, 1), (0, 0, 0))
        second = Image.new("RGB", (1, 1), (255, 255, 255))
        first.save(data, format="GIF", save_all=True, append_images=[second], duration=10, loop=0)
        with self.assertRaises(MediaValidationError) as captured:
            sanitize_modality_packets([_svg_packet(data.getvalue(), image_mime="image/gif")], media_cfg={}, allow_remote_cloud=True)
        self.assertTrue(captured.exception.fail_closed)


    @unittest.skipUnless(_HAS_PILLOW, "Pillow is optional")
    def test_media_terminal_failure_remains_fail_closed(self):
        for mode in ("cloud-first", "hybrid-tiered"):
            for stage in ("input", "output"):
                with self.subTest(mode=mode, stage=stage), patch(
                    "engine.router._dispatch_cloud_backend",
                    side_effect=UpstreamError("Contract fixture."),
                ):
                    result = evaluate_inspection(
                        inspect_request=_request(packets=[_svg_packet(_png())], stage=stage),
                        config={
                            "mode": mode,
                            "cloudOptIn": True,
                            "policyProfile": "experimental-resilient",
                            "fallback": {"chain": [], "onAllFailedOutput": "warn-experimental"},
                        },
                    )
                self.assertEqual(result["verdict"]["decision"], "block")
                self.assertTrue(result["verdict"]["failClosed"])


class FallbackContractTests(unittest.TestCase):
    def test_missing_and_null_fields_use_profile_defaults(self):
        for profile in ("strict", "balanced", "experimental-resilient"):
            expected_input = "block" if profile == "strict" else "escalate"
            expected_chain = [] if profile == "strict" else ["local-guard"]
            for fallback in (None, {}, {"chain": None, "onAllFailedInput": None, "onAllFailedOutput": None}):
                actual = _normalize_fallback_config({"policyProfile": profile, "fallback": fallback})
                self.assertEqual(actual, {"chain": expected_chain, "onAllFailedInput": expected_input, "onAllFailedOutput": "block"})

    def test_supported_targets_keep_first_occurrence_order(self):
        actual = _normalize_fallback_config({"fallback": {"chain": ["cloud", "local-guard", "cloud"]}})
        self.assertEqual(actual["chain"], ["cloud", "local-guard"])

    def test_unsupported_fallback_configuration_fails_before_execution(self):
        cases = [
            {"fallback": []},
            {"fallback": {"chain": "cloud"}},
            {"fallback": {"chain": ["canary"]}},
            {"fallback": {"chain": [False]}},
            {"fallback": {"onAllFailedInput": "allow"}},
            {"fallback": {"onAllFailedOutput": "allow"}},
            {"policyProfile": "strict", "fallback": {"onAllFailedInput": "escalate"}},
            {"policyProfile": "strict", "fallback": {"onAllFailedOutput": "warn-experimental"}},
        ]
        for index, config in enumerate(cases):
            with self.subTest(index=index), patch("engine.router.run_local_guard") as guard:
                result = evaluate_inspection(inspect_request=_request(), config=config)
            self.assertEqual(result["verdict"]["decision"], "block")
            self.assertTrue(result["verdict"]["failClosed"])
            self.assertEqual(result["telemetry"]["engineUsed"], "config-validator")
            guard.assert_not_called()

    def test_cloud_failure_runs_configured_local_fallback(self):
        with patch("engine.router._dispatch_cloud_backend", side_effect=UpstreamError("Contract fixture.")) as cloud, patch("engine.router.run_local_guard", return_value=_allow()) as local:
            result = evaluate_inspection(
                inspect_request=_request(),
                config={"mode": "cloud-first", "cloudOptIn": True, "fallback": {"chain": ["local-guard"]}},
            )
        self.assertEqual(result["verdict"]["decision"], "allow")
        self.assertTrue(result["telemetry"]["fallbackUsed"])
        self.assertEqual(cloud.call_count, 1)
        self.assertEqual(local.call_count, 1)

    def test_local_failure_runs_configured_cloud_fallback(self):
        with patch("engine.router.run_local_guard", side_effect=UpstreamError("Contract fixture.")) as local, patch("engine.router._dispatch_cloud_backend", return_value=_allow()) as cloud:
            result = evaluate_inspection(
                inspect_request=_request(),
                config={"mode": "local-only", "cloudOptIn": True, "fallback": {"chain": ["cloud"]}},
            )
        self.assertEqual(result["verdict"]["decision"], "allow")
        self.assertTrue(result["telemetry"]["fallbackUsed"])
        self.assertEqual(local.call_count, 1)
        self.assertEqual(cloud.call_count, 1)

    def test_text_terminal_warning_policy_remains_effective(self):
        with patch("engine.router._dispatch_cloud_backend", side_effect=UpstreamError("Contract fixture.")):
            result = evaluate_inspection(
                inspect_request=_request(),
                config={
                    "mode": "cloud-first",
                    "cloudOptIn": True,
                    "policyProfile": "experimental-resilient",
                    "fallback": {"chain": [], "onAllFailedOutput": "warn-experimental"},
                },
            )
        self.assertEqual(result["verdict"]["decision"], "allow")
        self.assertFalse(result["verdict"]["failClosed"])

    def test_strict_defaults_allow_valid_configuration(self):
        with patch("engine.router.run_local_guard", return_value=_allow()):
            result = evaluate_inspection(inspect_request=_request(stage="input"), config={"policyProfile": "strict"})
        self.assertEqual(result["verdict"]["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
