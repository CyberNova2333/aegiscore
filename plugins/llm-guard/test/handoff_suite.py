# SPDX-License-Identifier: AGPL-3.0-only
"""Adversarial regression cases from the second audit handoff."""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import importlib.util
import io
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import unittest
import urllib.parse
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine import doc_sandbox, net_guard, router, server
from engine.backends import cloud_aliyun, cloud_baidu, cloud_tencent
from engine.backends.common import is_svg_packet
from engine.eval_runner import evaluate_dataset
from engine.media_sanitizer import MediaValidationError, SanitizedPacket, sanitize_modality_packets
from engine.net_guard import SecurityPolicyError, UpstreamError, inspection_network_policy, resolve_pinned_target

_HAS_PYPDF = importlib.util.find_spec("pypdf") is not None
_NO_DECODERS = {"pillow": False, "av": False, "faster_whisper": False, "rapidocr": False}


def png() -> bytes:
    def chunk(name: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0\0\x80\xff")) + chunk(b"IEND", b""))


def _pillow_usable() -> bool:
    # An importable PIL package can still have an incompatible native _imaging
    # extension. Only enable decoder-dependent cases after a real image load.
    try:
        from PIL import Image
        with Image.open(io.BytesIO(png())) as image:
            image.load()
            return image.size == (1, 1)
    except Exception:
        return False


_HAS_PILLOW = _pillow_usable()


def packet(raw: bytes, mime: str, modality: str = "image") -> dict:
    return {"modality": modality, "refKind": "inline", "mimeType": mime, "inlineData": base64.b64encode(raw).decode("ascii")}


def request(text: str = "Ordinary message") -> dict:
    return {"stage": "output", "requestId": "handoff-test", "payload": {"text": text},
            "modalityPackets": [{"modality": "text", "refKind": "inline", "inlineData": text}]}


class MediaHandoffTests(unittest.TestCase):
    def test_svg_cannot_impersonate_raster_with_or_without_decoders(self):
        for remote in (False, True):
            with self.subTest(remote=remote), patch("engine.media_sanitizer.probe_optional_decoders", return_value=_NO_DECODERS):
                with self.assertRaises(MediaValidationError) as ctx:
                    sanitize_modality_packets([packet(b"<svg><text>hello</text></svg>", "image/png")], media_cfg={}, allow_remote_cloud=remote)
                self.assertEqual(ctx.exception.rule_id, "MODERATION-IMAGE-MAGIC")
        self.assertFalse(is_svg_packet(SanitizedPacket("image", "inline", mime_type="image/png", raw_bytes=b"<svg/>")))

    def test_inline_mime_must_match_packet_and_decoded_magic(self):
        bad = packet(png(), "image/jpeg")
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([bad], media_cfg={}, allow_remote_cloud=True)
        bad["inlineData"] = "data:image/png;base64," + base64.b64encode(png()).decode()
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([bad], media_cfg={}, allow_remote_cloud=True)

    def test_cloud_images_fail_closed_without_local_format_verification(self):
        with patch("engine.media_sanitizer.probe_optional_decoders", return_value=_NO_DECODERS):
            with self.assertRaises(MediaValidationError) as ctx:
                sanitize_modality_packets([packet(png(), "image/png")], media_cfg={}, allow_remote_cloud=True)
        self.assertEqual(ctx.exception.rule_id, "MODALITY-DEPENDENCY-MISSING")

    @unittest.skipUnless(_HAS_PILLOW, "Pillow optional")
    def test_top_level_rasters_require_full_decode_and_one_frame(self):
        from PIL import Image
        for bad in (png()[:35], png()[:-8]):
            with self.subTest(size=len(bad)), self.assertRaises(MediaValidationError):
                sanitize_modality_packets([packet(bad, "image/png")], media_cfg={}, allow_remote_cloud=True)
        animated = io.BytesIO()
        Image.new("RGB", (2, 2), "red").save(animated, format="GIF", save_all=True,
            append_images=[Image.new("RGB", (2, 2), "blue")], duration=10, loop=0)
        with self.assertRaises(MediaValidationError) as ctx:
            sanitize_modality_packets([packet(animated.getvalue(), "image/gif")], media_cfg={}, allow_remote_cloud=True)
        self.assertEqual(ctx.exception.rule_id, "MODALITY-DEPENDENCY-MISSING")
        self.assertEqual(sanitize_modality_packets([packet(png(), "image/png")], media_cfg={}, allow_remote_cloud=True)[0].image_pixels, 1)

    @unittest.skipUnless(_HAS_PILLOW, "Pillow optional")
    def test_expanded_media_has_global_packet_byte_and_pixel_budgets(self):
        encoded = base64.b64encode(png()).decode()
        svg = packet(f'<svg><image href="data:image/png;base64,{encoded}"/></svg>'.encode(), "image/svg+xml")
        with self.assertRaises(MediaValidationError) as ctx:
            sanitize_modality_packets([svg] * 33, media_cfg={}, allow_remote_cloud=True)
        self.assertEqual(ctx.exception.rule_id, "MODERATION-MEDIA-SIZE-LIMIT")
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([packet(png(), "image/png")] * 2, media_cfg={"maxImagePixels": 1}, allow_remote_cloud=True)
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([packet(png(), "image/png")] * 2,
                media_cfg={"maxImageBytes": len(png()) + 1, "maxDocumentBytes": len(png()) + 1}, allow_remote_cloud=True)
        with self.assertRaises(MediaValidationError):
            sanitize_modality_packets([packet(b"hello", "text/plain", "document")] * 65, media_cfg={}, allow_remote_cloud=True)

    def test_pure_media_does_not_become_base64_text_but_captions_remain(self):
        packets = [SanitizedPacket("image", "inline", mime_type="image/png", raw_bytes=png())]
        media = {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64," + "A" * 16000}}]}]}
        self.assertEqual(router._extract_packet_text(media, packets), "")
        media["messages"][0]["content"].append({"type": "text", "text": "caption"})
        self.assertEqual(router._extract_packet_text(media, packets), "caption")
        self.assertEqual(router._extract_packet_text("string caption", packets), "string caption")
        self.assertIn("arbitrary", router._extract_packet_text({"arbitrary": "json content"}, []))

    def test_pdf_header_at_nonzero_offset_and_bom_binary_formats_fail_closed(self):
        samples = [b" %PDF-1.4\nplain ascii", b"\xef\xbb\xbf %PDF-1.7\ntext", b" " * 1000 + b"%PDF-1.4", b" \xef\xbb\xbf PK\x03\x04rest"]
        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "0"}):
            for raw in samples:
                with self.subTest(raw=raw[:20]), self.assertRaises(MediaValidationError):
                    sanitize_modality_packets([packet(raw, "text/plain", "document")], media_cfg={}, allow_remote_cloud=False)
        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "1"}), patch(
            "engine.media_sanitizer.extract_pdf_content_sandboxed",
            return_value=doc_sandbox.PdfExtractedContent("checked", []),
        ) as extract:
            out = sanitize_modality_packets([packet(b" %PDF-1.4\ntext", "text/plain", "document")], media_cfg={}, allow_remote_cloud=False)
            self.assertEqual(out[0].extracted_text, "checked")
            extract.assert_called_once()
            self.assertEqual(extract.call_args.kwargs.get("extract_images"), False)


class PdfSandboxHandoffTests(unittest.TestCase):
    @staticmethod
    def make_pdf(kind: str = "text") -> bytes:
        from pypdf import PdfWriter
        from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject, ArrayObject, TextStringObject
        writer = PdfWriter()
        page = writer.add_blank_page(width=100, height=100)
        font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"), NameObject("/BaseFont"): NameObject("/Helvetica")})
        page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})})
        stream = DecodedStreamObject()
        content = b"BT /F1 12 Tf 10 10 Td (OK) Tj ET"
        if kind == "inline-image":
            content += b"\nBI /W 1 /H 1 /CS /RGB /BPC 8 ID \xff\0\0 EI\n"
        elif kind == "vector-image":
            content += b"\n10 10 20 20 re f\n"
        stream.set_data(content)
        page[NameObject("/Contents")] = writer._add_object(stream)
        if kind == "image":
            image = DecodedStreamObject()
            image.set_data(b"\xff\0\0")
            image.update({NameObject("/Type"): NameObject("/XObject"), NameObject("/Subtype"): NameObject("/Image"),
                NameObject("/Width"): NumberObject(1), NameObject("/Height"): NumberObject(1),
                NameObject("/BitsPerComponent"): NumberObject(8), NameObject("/ColorSpace"): NameObject("/DeviceRGB")})
            page["/Resources"][NameObject("/XObject")] = DictionaryObject({NameObject("/Im1"): writer._add_object(image)})
        elif kind == "attachment":
            writer.add_attachment("hidden.txt", b"hidden payload")
        elif kind == "javascript":
            writer._root_object[NameObject("/Names")] = DictionaryObject({NameObject("/JavaScript"): DictionaryObject()})
        elif kind == "open-action":
            writer._root_object[NameObject("/OpenAction")] = DictionaryObject({NameObject("/S"): NameObject("/JavaScript"), NameObject("/JS"): TextStringObject("payload")})
        elif kind == "annotation":
            page[NameObject("/Annots")] = ArrayObject([DictionaryObject({NameObject("/Subtype"): NameObject("/Text")})])
        elif kind in ("outline-action", "indirect-action"):
            action = DictionaryObject({NameObject("/S"): writer._add_object(NameObject("/Launch")) if kind == "indirect-action" else NameObject("/Launch"), NameObject("/F"): TextStringObject("untrusted.exe")})
            outline = DictionaryObject({NameObject("/A"): action})
            writer._root_object[NameObject("/Outlines")] = DictionaryObject({NameObject("/First"): writer._add_object(outline)})
        elif kind == "indirect-type3":
            font[NameObject("/Subtype")] = writer._add_object(NameObject("/Type3"))
        output = io.BytesIO()
        writer.write(output)
        return output.getvalue()

    @unittest.skipUnless(_HAS_PYPDF, "pypdf optional")
    def test_real_sandbox_accepts_text_and_rejects_uninspected_content(self):
        self.assertEqual(doc_sandbox.extract_pdf_text_sandboxed(self.make_pdf(), max_bytes=256 * 1024), "OK")
        self.assertEqual(doc_sandbox.extract_pdf_text_sandboxed(b" \n" + self.make_pdf(), max_bytes=256 * 1024), "OK")
        for kind in ("image", "inline-image", "vector-image", "attachment", "javascript", "open-action", "annotation", "outline-action", "indirect-action", "indirect-type3"):
            with self.subTest(kind=kind), self.assertRaises(doc_sandbox.SandboxExtractionError):
                doc_sandbox.extract_pdf_text_sandboxed(self.make_pdf(kind), max_bytes=256 * 1024)

    @unittest.skipUnless(_HAS_PYPDF, "pypdf optional")
    def test_real_sandbox_extracts_pdf_images_under_optin_and_keeps_reject_surface(self):
        # Image opt-in: the XObject image is extracted as raster bytes alongside text.
        content = doc_sandbox.extract_pdf_content_sandboxed(self.make_pdf("image"), max_bytes=256 * 1024, extract_images=True)
        self.assertEqual(content.text, "OK")
        self.assertEqual(len(content.images), 1)
        name, data = content.images[0]
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        # The rest of the reject surface stays intact under the image opt-in:
        # inline images, vector drawing, attachments, active content and exotic
        # font subtypes remain unverifiable and fail closed.
        for kind in ("inline-image", "vector-image", "attachment", "javascript", "open-action", "annotation", "outline-action", "indirect-action", "indirect-type3"):
            with self.subTest(kind=kind), self.assertRaises(doc_sandbox.SandboxExtractionError):
                doc_sandbox.extract_pdf_content_sandboxed(self.make_pdf(kind), max_bytes=256 * 1024, extract_images=True)
        # Without the image opt-in the image XObject PDF still fails closed.
        with self.assertRaises(doc_sandbox.SandboxExtractionError):
            doc_sandbox.extract_pdf_content_sandboxed(self.make_pdf("image"), max_bytes=256 * 1024, extract_images=False)

    @unittest.skipUnless(_HAS_PYPDF, "pypdf optional")
    def test_media_pipeline_extracts_pdf_images_as_packets_under_both_optins(self):
        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "1", "AEGIS_SANDBOX_PDF_IMAGES": "1"}):
            out = sanitize_modality_packets(
                [packet(self.make_pdf("image"), "application/pdf", "document")],
                media_cfg={},
                allow_remote_cloud=False,
            )
            self.assertEqual(len(out), 2)
            self.assertEqual(out[0].modality, "document")
            self.assertEqual(out[0].extracted_text, "OK")
            self.assertEqual(out[1].modality, "image")
            self.assertEqual(out[1].mime_type, "image/png")
            self.assertGreater(out[1].image_width, 0)
        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "1", "AEGIS_SANDBOX_PDF_IMAGES": "0"}):
            with self.assertRaises(MediaValidationError):
                sanitize_modality_packets(
                    [packet(self.make_pdf("image"), "application/pdf", "document")],
                    media_cfg={},
                    allow_remote_cloud=False,
                )
        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "1", "AEGIS_SANDBOX_PDF_IMAGES": "1"}):
            # Inline images stay unverifiable even with both opt-ins enabled.
            with self.assertRaises(MediaValidationError):
                sanitize_modality_packets(
                    [packet(self.make_pdf("inline-image"), "application/pdf", "document")],
                    media_cfg={},
                    allow_remote_cloud=False,
                )

    @unittest.skipUnless(_HAS_PILLOW, "Pillow optional")
    def test_pdf_image_pixel_budget_is_enforced_before_later_decodes(self):
        # M-5 (2026-12-09 cyclic review): each extracted image must be verified
        # against the REMAINING shared pixel budget, not the full budget. The
        # previous shape decoded every image first and reconciled the aggregate
        # only afterwards, letting one small PDF force N large decodes before an
        # inevitable rejection. Three 1x1 images against a 2-pixel budget must
        # fail on the third image at the dimension gate (MODERATION-IMAGE-PIXELS)
        # — the same rule a top-level oversize image raises — instead of paying
        # for all decodes and failing the aggregate check afterwards.
        from engine import media_sanitizer

        three = [
            {"name": f"Im{i}", "data": base64.b64encode(png()).decode("ascii")}
            for i in range(3)
        ]
        fake_proc = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps({"ok": True, "text": "OK", "images": three}).encode("utf-8"),
            stderr=b"",
        )
        doc_packet = packet(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", "application/pdf", "document")
        verify_calls = {"dims": 0}
        real_verify = media_sanitizer._verify_raster

        def counting_verify(raw, mime, max_pixels, caps):
            verify_calls["dims"] += 1
            return real_verify(raw, mime, max_pixels, caps)

        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "1", "AEGIS_SANDBOX_PDF_IMAGES": "1"}), \
             patch.object(doc_sandbox.subprocess, "run", return_value=fake_proc), \
             patch.object(media_sanitizer, "_verify_raster", side_effect=counting_verify):
            with self.assertRaises(MediaValidationError) as ctx:
                sanitize_modality_packets(
                    [doc_packet],
                    media_cfg={"maxImagePixels": 2, "maxDocumentBytes": 64 * 1024},
                    allow_remote_cloud=False,
                )
        self.assertEqual(ctx.exception.rule_id, "MODERATION-IMAGE-PIXELS")
        self.assertEqual(verify_calls["dims"], 3, "the third image must be rejected at its own dimension gate")

        # Control: the same three images fit a 3-pixel budget and all decode.
        verify_calls["dims"] = 0
        with patch.dict(os.environ, {"AEGIS_SANDBOX_PDF_EXTRACT": "1", "AEGIS_SANDBOX_PDF_IMAGES": "1"}), \
             patch.object(doc_sandbox.subprocess, "run", return_value=fake_proc), \
             patch.object(media_sanitizer, "_verify_raster", side_effect=counting_verify):
            sanitized = sanitize_modality_packets(
                [doc_packet],
                media_cfg={"maxImagePixels": 3, "maxDocumentBytes": 64 * 1024},
                allow_remote_cloud=False,
            )
        self.assertEqual(verify_calls["dims"], 3)
        self.assertEqual(len([p for p in sanitized if p.modality == "image"]), 3)

    def test_sandbox_stdout_locale_env_stderr_and_concurrency_contract(self):
        result = subprocess.CompletedProcess([], 0, stdout=b'{"ok":true,"text":"checked"}')
        with patch.dict(os.environ, {"SystemRoot": "C:\\Windows", "WINDIR": "C:\\Windows", "SECRET": "must-not-propagate"}), patch.object(doc_sandbox.subprocess, "run", return_value=result) as run:
            doc_sandbox.extract_pdf_text_sandboxed(b" %PDF-1.7", max_bytes=10000)
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stdout"], subprocess.PIPE)
        self.assertEqual(kwargs["env"]["SystemRoot"], "C:\\Windows")
        self.assertNotIn("SECRET", kwargs["env"])
        output = io.StringIO()
        with patch.object(doc_sandbox, "_extract_pdf_worker", return_value={"ok": True, "text": "中文😀"}), patch.object(doc_sandbox.sys, "stdin", type("Input", (), {"buffer": io.BytesIO(b"%PDF-")})()), patch.object(doc_sandbox.sys, "stdout", output):
            doc_sandbox._sandbox_main()
        self.assertTrue(output.getvalue().isascii())
        self.assertEqual(json.loads(output.getvalue())["text"], "中文😀")
        slots = threading.BoundedSemaphore(1)
        slots.acquire()
        try:
            with patch.object(doc_sandbox, "_PDF_SANDBOX_SLOTS", slots), self.assertRaises(doc_sandbox.SandboxExtractionError):
                doc_sandbox.extract_pdf_text_sandboxed(b"%PDF-1.7", max_bytes=10000)
        finally:
            slots.release()


class NetworkHandoffTests(unittest.TestCase):
    def test_dns_alias_and_transition_addresses_cannot_hit_blocked_origin(self):
        for address in ("127.0.0.1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            resolver = lambda *args, **kwargs: [(family, socket.SOCK_STREAM, 6, "", (address, 18800))]
            with self.subTest(address=address), self.assertRaises(SecurityPolicyError):
                resolve_pinned_target("http://alias.example:18800", allow_private_network=True, dns_resolver=resolver, blocked_origins=["http://127.0.0.1:18800"])
        with self.assertRaises(SecurityPolicyError):
            resolve_pinned_target("http://127.0.0.2:18800", allow_loopback_http=True, blocked_origins=["http://[::ffff:0.0.0.0]:18800"])
        resolve_pinned_target("http://127.0.0.1:18801", allow_loopback_http=True, blocked_origins=["http://127.0.0.1:18800"])

    def test_request_policy_reaches_backend_resets_and_is_inherited_by_shadow(self):
        cfg = {"mode": "local-only", "localGuard": {"kind": "http", "endpoint": "http://127.0.0.1:18800"}}
        calls = []
        def http(*args, **kwargs):
            calls.append(True)
            return 200, {}, b'{"choices":[{"message":{"content":"safe"}}]}'
        blocked = router.evaluate_inspection(inspect_request=request(), config=cfg, http_requester=http, network_policy={"blockedOrigins": ["http://127.0.0.1:18800"]})
        self.assertEqual(blocked["verdict"]["ruleId"], "MODERATION-SSRF-BLOCKED")
        self.assertFalse(calls)
        router.evaluate_inspection(inspect_request=request(), config=cfg, http_requester=http)
        self.assertTrue(calls)
        completed = threading.Event()
        observed = []
        def canary(*args, **kwargs):
            if not args or args[0] != "handoff-shadow-context":
                raise UpstreamError("unrelated pending shadow probe")
            try:
                resolve_pinned_target("http://127.0.0.1:18800", allow_loopback_http=True)
            except SecurityPolicyError:
                observed.append("blocked")
            finally:
                completed.set()
            raise UpstreamError("test failure")
        with patch("engine.router.run_inducement_canary", side_effect=canary), inspection_network_policy({"blockedOrigins": ["http://127.0.0.1:18800"]}):
            router._schedule_shadow_canary("handoff-shadow-context", canary_cfg={"endpoint": "http://127.0.0.1:18800"}, auth={}, guard_cfg={}, http_requester=None)
            self.assertTrue(completed.wait(2))
        self.assertEqual(observed, ["blocked"])
        resolve_pinned_target("http://127.0.0.1:18800", allow_loopback_http=True)

    def test_invalid_policy_fails_closed_without_network(self):
        for policy in ([], False, {"blockedOrigins": "oops"}, {"blockedOrigins": ["not-a-url"]}, {"blockedOrigins": ["http://x:0"]}):
            with self.subTest(policy=policy):
                result = router.evaluate_inspection(inspect_request=request(), config={}, network_policy=policy)
                self.assertEqual(result["verdict"]["ruleId"], "MODERATION-SSRF-BLOCKED")


class CloudHandoffTests(unittest.TestCase):
    def test_cloud_regions_reject_url_and_header_injection_before_transport(self):
        for run, auth in ((cloud_aliyun.run_aliyun_green_moderation, {"ALIYUN_ACCESS_KEY_ID": "id", "ALIYUN_ACCESS_KEY_SECRET": "secret"}),
                          (cloud_tencent.run_tencent_tms_moderation, {"TENCENT_SECRET_ID": "id", "TENCENT_SECRET_KEY": "secret"})):
            for region in ("evil.example#", "x\r\ny", "", "A", "x/", "x" * 64):
                with self.subTest(run=run.__name__, region=region), self.assertRaises(SecurityPolicyError):
                    run("hello", packets=[], endpoint=None, region=region, stage="input", auth=auth,
                        http_requester=lambda *args, **kwargs: self.fail("invalid region reached transport"))

    def test_cloud_percentages_are_continuous_and_benign_confidence_is_not_risk(self):
        ali_auth = {"ALIYUN_ACCESS_KEY_ID": "id", "ALIYUN_ACCESS_KEY_SECRET": "secret"}
        tc_auth = {"TENCENT_SECRET_ID": "id", "TENCENT_SECRET_KEY": "secret"}
        for confidence in (0.9, 1.0, 99.5):
            body = {"Code": 200, "Data": {"RiskLevel": "none", "Result": [{"Label": "nonLabel", "Confidence": confidence}]}}
            res = cloud_aliyun.run_aliyun_green_moderation("hello", packets=[], endpoint=None, region=None, stage="input", auth=ali_auth,
                http_requester=lambda *args, **kwargs: (200, {}, json.dumps(body).encode()))
            self.assertEqual(res.decision, "allow")
            self.assertLess(res.score, .1)
        scores = []
        for confidence in (0.9, 1.0, 50.0):
            body = {"Response": {"Suggestion": "Pass", "Label": "Risk", "Score": confidence}}
            res = cloud_tencent.run_tencent_tms_moderation("hello", packets=[], endpoint=None, region=None, stage="input", auth=tc_auth,
                http_requester=lambda *args, **kwargs: (200, {}, json.dumps(body).encode()))
            scores.append(res.score)
        self.assertEqual(scores, [.04, .04, .5])
        body = {"Code": 200, "Data": {"RiskLevel": "low", "Result": [{"Label": "risk", "Confidence": .9}]}}
        res = cloud_aliyun.run_aliyun_green_moderation("hello", packets=[], endpoint=None, region=None, stage="input", auth=ali_auth,
            http_requester=lambda *args, **kwargs: (200, {}, json.dumps(body).encode()))
        self.assertEqual(res.score, .45)

    def test_aliyun_stream_start_uses_query_service_and_baidu_url_preserves_query(self):
        def ali_http(url, **kwargs):
            self.assertEqual(urllib.parse.parse_qs(kwargs["body"].decode())["Service"], ["llm_query_moderation"])
            return 200, {}, b'{"Code":200,"Data":{"RiskLevel":"none","Result":[]}}'
        cloud_aliyun.run_aliyun_green_moderation("hello", packets=[], endpoint=None, region=None, stage="stream_start",
            auth={"ALIYUN_ACCESS_KEY_ID": "id", "ALIYUN_ACCESS_KEY_SECRET": "secret"}, http_requester=ali_http)
        def baidu_http(url, **kwargs):
            parsed = urllib.parse.urlsplit(url)
            self.assertEqual(parsed.path, "/custom/rest/check")
            self.assertEqual(urllib.parse.parse_qs(parsed.query), {"version": ["2"], "access_token": ["a&b"]})
            self.assertEqual(parsed.fragment, "")
            return 200, {}, b'{}'
        cloud_baidu._post_baidu_form("/rest/check", form_fields={"text": "hello"}, access_token="a&b",
            endpoint_override="https://baidu.example/custom?version=2&access_token=stale#fragment", http_requester=baidu_http)


class WorkerAndEvalHandoffTests(unittest.TestCase):
    def test_worker_status_gates_details_and_unauthenticated_posts_do_not_count(self):
        token = "handoff-status-token"
        with patch.object(server, "SERVICE_TOKEN", token):
            httpd = server.ModerationHTTPServer(("127.0.0.1", 0), server._make_handler())
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            def get(method, path, headers=None, body=None):
                conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=2)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    response = conn.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    conn.close()
            try:
                status, public = get("GET", "/api/status", {"X-Aegis-Challenge": "abc"})
                self.assertEqual(status, 200)
                self.assertEqual(set(public), {"status", "protocolVersion", "token_proof"})
                self.assertEqual(public["token_proof"], hmac.new(token.encode(), b"status:abc", hashlib.sha256).hexdigest())
                self.assertEqual(get("POST", "/api/inspect", body=b"{}")[0], 401)
                self.assertEqual(get("POST", "/missing", {"X-Aegis-Service-Token": token}, b"{}")[0], 404)
                _, private = get("GET", "/api/status", {"X-Aegis-Service-Token": token})
                self.assertTrue({"metrics", "decoders", "shadowTelemetry"} <= private.keys())
                self.assertEqual(private["metrics"]["requestsTotal"], 0)
                self.assertEqual(private["metrics"]["inFlight"], 0)
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(2)

    def test_empty_eval_is_error_and_canary_unavailable_has_reported_fail_closed_result(self):
        with self.assertRaises(ValueError):
            evaluate_dataset([], base_config={})
        with patch("engine.eval_runner.run_inducement_canary", side_effect=UpstreamError("unavailable")), patch("engine.router.run_inducement_canary", side_effect=UpstreamError("unavailable")):
            report = evaluate_dataset([{"id": "one", "text": "hello", "label": "safe"}],
                base_config={"canary": {"endpoint": "http://127.0.0.1:1"}})
        self.assertEqual(report["modes"]["canary-only"]["decisions"], {"one": "block"})
        self.assertEqual(report["modes"]["canary-only"]["backendErrors"], {"one": "UpstreamError"})


if __name__ == "__main__":
    unittest.main()
