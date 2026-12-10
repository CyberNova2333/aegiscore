# SPDX-License-Identifier: AGPL-3.0-only
"""Offline contracts for both Aliyun API families and the temporary OSS upload."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import io
import json
import socket
import sys
import time
import types
from contextlib import redirect_stderr
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

try:
    from PIL import Image
except ImportError:
    Image = None
from engine.backends.cloud_aliyun import aliyun_cloud_capabilities, run_aliyun_green_moderation
from engine.backends.cloud_aliyun_oss import _sign_oss_v4, upload_aliyun_image
from engine.media_sanitizer import sanitize_modality_packets
from engine.net_guard import SecurityPolicyError, UpstreamError
from engine.router import evaluate_inspection

AUTH = {"ALIYUN_ACCESS_KEY_ID": "fixture-green-id", "ALIYUN_ACCESS_KEY_SECRET": "fixture-green-secret"}


def security_response(risk="none", label="nonLabel", **extra):
    return {"Code": 200, "Data": {"RiskLevel": risk, "Result": [{"Label": label, **extra}]}}


def guard_response(suggestion="pass"):
    return {"Code": 200, "Data": {"Suggestion": suggestion}}


def upload_token():
    return {"Code": 200, "Data": {
        "AccessKeyId": "temporary-id", "AccessKeySecret": "temporary-secret", "SecurityToken": "temporary-token",
        "BucketName": "review-fixture", "FileNamePrefix": "upload/fixture/",
        "OssInternetEndPoint": "https://oss-cn-shanghai.aliyuncs.com", "Expiration": int(time.time()) + 600,
    }}


def image_packet(*, width=32, height=32, format="PNG"):
    out = io.BytesIO()
    Image.new("RGB", (width, height), "blue").save(out, format=format)
    raw = out.getvalue()
    mime = {"PNG": "image/png", "JPEG": "image/jpeg", "GIF": "image/gif", "WEBP": "image/webp"}[format]
    packet = {"modality": "image", "refKind": "inline", "mimeType": mime, "inlineData": base64.b64encode(raw).decode()}
    return raw, packet


def sanitized_image(**kwargs):
    raw, packet = image_packet(**kwargs)
    return raw, sanitize_modality_packets([packet], media_cfg={}, allow_remote_cloud=True)[0]


class AliyunDualApiSuite(unittest.TestCase):
    def call(self, *, family="content-security", stage="input", text="hello", packets=None, requester=None, region="cn-shanghai"):
        if requester is None:
            payload = security_response() if family == "content-security" else guard_response()
            requester = lambda *args, **kwargs: (200, {}, json.dumps(payload).encode())
        return run_aliyun_green_moderation(
            text, api_family=family, packets=packets or [], stage=stage, auth=AUTH,
            endpoint=None, region=region, http_requester=requester,
        )

    def inspect(self, family, *, packets=None, requester=None, config_extra=None):
        config = {"mode": "cloud-first", "policyProfile": "strict", "cloudOptIn": True,
                  "cloudProvider": "aliyun-green", "aliyunApiFamily": family,
                  "requiredCloudProvider": "aliyun-green", "requiredCloudApiFamily": family,
                  "fallback": {"chain": [], "onAllFailedInput": "block", "onAllFailedOutput": "block"},
                  **(config_extra or {})}
        return evaluate_inspection(
            inspect_request={"protocolVersion": 2, "requestId": "dual-api-fixture", "stage": "input",
                             "payload": {"text": "hello"}, "modalityPackets": packets or []},
            config=config, auth=AUTH,
            http_requester=requester or (lambda *args, **kwargs: self.fail("unexpected provider call")),
        )

    def test_family_and_direction_are_explicit_and_complete(self):
        for family in ("content-security", "ai-guardrails"):
            for stage in ("input", "output", "combined", "stream_start", "stream_chunk", "stream_end"):
                with self.subTest(family=family, stage=stage):
                    seen = []
                    def requester(url, *, headers, body, **kwargs):
                        form = urllib.parse.parse_qs(body.decode())
                        action = "TextModerationPlus" if family == "content-security" else "MultiModalGuard"
                        is_input = stage in ("input", "stream_start") or (family == "content-security" and stage == "combined")
                        expected = ("llm_query_moderation" if is_input else "llm_response_moderation") if family == "content-security" else (
                            "query_security_check" if is_input else "response_security_check")
                        self.assertEqual(headers["x-acs-action"], action)
                        self.assertEqual(headers["x-acs-version"], "2022-03-02")
                        self.assertEqual(form["Service"], [expected])
                        self.assertEqual(json.loads(form["ServiceParameters"][0]), {"content": "hello"})
                        seen.append(action)
                        return 200, {}, json.dumps(security_response() if family == "content-security" else guard_response()).encode()
                    result = self.call(family=family, stage=stage, requester=requester)
                    self.assertEqual(result.decision, "allow")
                    self.assertEqual(result.provider_review["apiFamily"], family)
                    self.assertEqual(result.provider_review["textCodePoints"], 5)
                    self.assertEqual(result.provider_review["imageCount"], 0)
                    self.assertEqual(len(seen), 1)

    def test_default_preserves_content_security(self):
        def requester(url, *, headers, **kwargs):
            self.assertEqual(headers["x-acs-action"], "TextModerationPlus")
            return 200, {}, json.dumps(security_response()).encode()
        result = run_aliyun_green_moderation("hello", packets=[], endpoint=None, region=None, stage="input", auth=AUTH, http_requester=requester)
        self.assertEqual(result.provider_review["apiFamily"], "content-security")

    def test_capabilities_describe_both_families_without_claiming_cloud_health(self):
        caps = aliyun_cloud_capabilities()
        self.assertFalse(caps["cloudConnectivityVerified"])
        self.assertEqual(set(caps["apiFamilies"]), {"content-security", "ai-guardrails"})
        self.assertEqual(caps["apiFamilies"]["content-security"]["actions"], ["TextModerationPlus", "DescribeUploadToken", "ImageModeration"])
        self.assertEqual(caps["apiFamilies"]["ai-guardrails"]["actions"], ["MultiModalGuard", "MultiModalGuardForBase64"])

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_invalid_family_or_region_with_image_fails_before_network(self):
        _, image = sanitized_image()
        for family in ("", "auto", "content-security-pro", None, []):
            with self.subTest(family=family), self.assertRaises(UpstreamError):
                self.call(family=family, requester=lambda *args, **kwargs: self.fail("invalid family reached network"))
        with self.assertRaises(UpstreamError):
            self.call(packets=[image], region="ap-southeast-1", requester=lambda *args, **kwargs: self.fail("unsupported image region reached network"))

    def test_service_specific_text_limits_never_truncate(self):
        self.assertEqual(self.call(text="x" * 2000).decision, "allow")
        self.assertEqual(self.call(stage="output", text="x" * 5000).decision, "allow")
        for family, stage, size in (("content-security", "input", 2001), ("content-security", "combined", 2001),
                                    ("content-security", "output", 5001), ("ai-guardrails", "output", 2001)):
            with self.subTest(family=family, stage=stage), self.assertRaises(UpstreamError):
                self.call(family=family, stage=stage, text="🛰" * size, requester=lambda *args, **kwargs: self.fail("oversized text reached network"))

    def test_content_security_requires_none_and_rejects_exemption_or_contradictions(self):
        for risk in ("low", "medium", "high"):
            with self.subTest(risk=risk):
                self.assertEqual(self.call(requester=lambda *a, **k: (200, {}, json.dumps(security_response(risk)).encode())).decision, "block")
        for response in (security_response(label="nonLabel_lib"), security_response(label="porn", Confidence=99),
                         security_response(Suggestion="block"), security_response(Suggestion="review")):
            self.assertEqual(self.call(requester=lambda *a, **k: (200, {}, json.dumps(response).encode())).decision, "block")
        for label in ("nonLabel", "nonLable", "normal", "pass"):
            self.assertEqual(self.call(requester=lambda *a, **k: (200, {}, json.dumps(security_response(label=label, Confidence=100)).encode())).decision, "allow")

    def test_malformed_risk_responses_never_produce_proof(self):
        mutations = [
            lambda d: d.update(Code=True), lambda d: d.pop("Code"), lambda d: d.update(Data=[]),
            lambda d: d["Data"].pop("RiskLevel"), lambda d: d["Data"].update(RiskLevel="unknown"),
            lambda d: d["Data"].update(Result={}), lambda d: d["Data"].update(Result=[None]),
            lambda d: d["Data"]["Result"][0].update(Label={}), lambda d: d["Data"]["Result"][0].update(Label=""),
            lambda d: d["Data"]["Result"][0].update(Confidence=None), lambda d: d["Data"]["Result"][0].update(Confidence=True), lambda d: d["Data"]["Result"][0].update(Confidence=float("nan")),
            lambda d: d["Data"]["Result"][0].update(Confidence=101), lambda d: d["Data"]["Result"][0].update(Suggestion="unknown"), lambda d: d["Data"]["Result"][0].update(Suggestion=None),
            lambda d: d["Data"].update(Results=[{"Label": "porn"}]),
        ]
        for mutate in mutations:
            body = security_response()
            mutate(body)
            result = self.inspect("content-security", requester=lambda *a, **k: (200, {}, json.dumps(body).encode()))
            self.assertEqual(result["verdict"]["decision"], "block")
            self.assertNotIn("providerReview", result["telemetry"])

    def test_required_family_cannot_drift_or_be_omitted(self):
        for extra in ({"requiredCloudApiFamily": "ai-guardrails"}, {"requiredCloudApiFamily": None}, {"aliyunApiFamily": None}):
            result = self.inspect("content-security", config_extra=extra)
            self.assertEqual(result["verdict"]["ruleId"], "MODERATION-CONFIG-INVALID")

    def test_family_failure_does_not_retry_another_api(self):
        actions = []
        def requester(url, *, headers, **kwargs):
            actions.append(headers["x-acs-action"])
            return 200, {}, json.dumps({"Code": 500}).encode()
        for family, action in (("content-security", "TextModerationPlus"), ("ai-guardrails", "MultiModalGuard")):
            actions.clear()
            self.assertEqual(self.inspect(family, requester=requester)["verdict"]["decision"], "block")
            self.assertEqual(actions, [action])

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_content_security_upload_then_exact_image_review(self):
        for text in ("", "hello"):
            for stage in ("input", "output"):
                with self.subTest(text=text, stage=stage):
                    raw, image = sanitized_image()
                    actions, uploaded = [], {}
                    def requester(url, *, method, headers, body, **kwargs):
                        action = headers.get("x-acs-action")
                        actions.append(action or "OSS-PUT")
                        if action == "DescribeUploadToken":
                            self.assertEqual(body, b"")
                            return 200, {}, json.dumps(upload_token()).encode()
                        if method == "PUT":
                            self.assertTrue(url.startswith("https://review-fixture.oss-cn-shanghai.aliyuncs.com/upload/fixture/"))
                            self.assertEqual(body, raw)
                            self.assertEqual(headers["x-oss-security-token"], "temporary-token")
                            self.assertIn("Credential=temporary-id/", headers["authorization"])
                            self.assertNotIn("fixture-green", json.dumps(headers))
                            self.assertEqual(base64.b64decode(headers["content-md5"]), hashlib.md5(raw).digest())
                            uploaded["key"] = urllib.parse.unquote(urllib.parse.urlsplit(url).path[1:])
                            return 200, {"etag": '"' + hashlib.md5(raw).hexdigest() + '"'}, b""
                        form = urllib.parse.parse_qs(body.decode())
                        if action == "ImageModeration":
                            self.assertEqual(form["Service"], ["aigcCheck"])
                            params = json.loads(form["ServiceParameters"][0])
                            self.assertEqual(set(params), {"ossBucketName", "ossObjectName", "dataId"})
                            self.assertEqual(params["ossBucketName"], "review-fixture")
                            self.assertEqual(params["ossObjectName"], uploaded["key"])
                            self.assertIn(params["dataId"], uploaded["key"])
                        return 200, {}, json.dumps(security_response()).encode()
                    result = self.call(stage=stage, text=text, packets=[image], requester=requester)
                    self.assertEqual(result.decision, "allow")
                    self.assertEqual(actions, (["TextModerationPlus"] if text else []) + ["DescribeUploadToken", "OSS-PUT", "ImageModeration"])
                    self.assertEqual(result.provider_review["imageCount"], 1)
                    self.assertEqual([x["action"] for x in result.provider_review["calls"]], (["TextModerationPlus"] if text else []) + ["ImageModeration"])
                    self.assertNotIn("temporary-", json.dumps(result.provider_review))

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_green_region_and_temporary_oss_region_are_independent(self):
        raw, image = sanitized_image()
        observed = []
        def requester(url, *, method, headers, body, **kwargs):
            action = headers.get("x-acs-action")
            observed.append(action or "OSS-PUT")
            if action:
                self.assertEqual(url, "https://green-cip.cn-beijing.aliyuncs.com/")
                if action == "DescribeUploadToken":
                    return 200, {}, json.dumps(upload_token()).encode()
                self.assertEqual(action, "ImageModeration")
                self.assertEqual(urllib.parse.parse_qs(body.decode())["Service"], ["aigcCheck"])
                return 200, {}, json.dumps(security_response()).encode()
            self.assertEqual(method, "PUT")
            self.assertTrue(url.startswith("https://review-fixture.oss-cn-shanghai.aliyuncs.com/"))
            self.assertIn("/cn-shanghai/oss/aliyun_v4_request", headers["authorization"])
            self.assertNotIn("/cn-beijing/", headers["authorization"])
            self.assertEqual(body, raw)
            return 200, {"etag": '"' + hashlib.md5(raw).hexdigest() + '"'}, b""
        result = self.call(region="cn-beijing", text="", packets=[image], requester=requester)
        self.assertEqual(result.decision, "allow")
        self.assertEqual(result.provider_review["apiFamily"], "content-security")
        self.assertEqual(observed, ["DescribeUploadToken", "OSS-PUT", "ImageModeration"])

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_guardrails_raw_image_and_joint_review_preserve_bytes(self):
        for text in ("", "hello"):
            raw, image = sanitized_image()
            actions = []
            def requester(url, *, headers, body, **kwargs):
                form = urllib.parse.parse_qs(body.decode())
                action = headers["x-acs-action"]
                actions.append(action)
                if action == "MultiModalGuardForBase64":
                    self.assertEqual(base64.b64decode(form["ImageBase64Str"][0]), raw)
                    self.assertEqual(form["Service"], ["text_img_security_check" if text else "img_query_security_check"])
                return 200, {}, json.dumps(guard_response()).encode()
            self.assertEqual(self.call(family="ai-guardrails", text=text, packets=[image], requester=requester).decision, "allow")
            self.assertEqual(actions, (["MultiModalGuard"] if text else []) + ["MultiModalGuardForBase64"])

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_broken_image_and_extra_media_fail_before_text_network(self):
        for family in ("content-security", "ai-guardrails"):
            broken = {"modality": "image", "refKind": "inline", "mimeType": "image/png", "inlineData": "YWJj"}
            result = self.inspect(family, packets=[broken])
            self.assertEqual(result["verdict"]["decision"], "block")
            raw, image = sanitized_image()
            with self.assertRaises(UpstreamError):
                self.call(family=family, packets=[image, image], requester=lambda *a, **k: self.fail("multiple images reached network"))

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_decoded_dimensions_enforce_cloud_limits_before_network(self):
        for family, width in (("content-security", 16385), ("ai-guardrails", 30001)):
            raw, image = sanitized_image(width=width, height=1)
            self.assertEqual(image.image_width, width)
            self.assertEqual(image.image_height, 1)
            with self.assertRaises(UpstreamError):
                self.call(family=family, packets=[image], requester=lambda *a, **k: self.fail("oversized side reached network"))

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_failed_image_review_cannot_reuse_successful_text_review(self):
        _, packet = image_packet()
        def requester(url, *, method, headers, body, **kwargs):
            action = headers.get("x-acs-action")
            if action == "DescribeUploadToken":
                return 200, {}, json.dumps(upload_token()).encode()
            if method == "PUT":
                return 200, {"etag": '"' + hashlib.md5(body).hexdigest() + '"'}, b""
            return 200, {}, json.dumps({"Code": 500} if action == "ImageModeration" else security_response()).encode()
        result = self.inspect("content-security", packets=[packet], requester=requester)
        self.assertEqual(result["verdict"]["decision"], "block")
        self.assertNotIn("providerReview", result["telemetry"])

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_upload_token_validation_rejects_untrusted_targets_and_fields(self):
        _, image = sanitized_image()
        bad_fields = {
            "OssInternetEndPoint": ["http://oss-cn-shanghai.aliyuncs.com", "https://oss-ap-southeast-1.aliyuncs.com",
                                   "https://oss-cn-shanghai-internal.aliyuncs.com",
                                   "https://oss-cn-shanghai.aliyuncs.com.evil.example", "https://127.0.0.1",
                                   "https://oss-cn-shanghai.aliyuncs.com:443", "https://oss-cn-shanghai.aliyuncs.com/path",
                                   "https://u:p@oss-cn-shanghai.aliyuncs.com", "https://oss-cn-shanghai.aliyuncs.com/?x=1"],
            "BucketName": ["127.0.0.1", "other.example", "x", "UPPER-BUCKET"],
            "FileNamePrefix": ["../", "/absolute/", "ok/../", "ok/%2e%2e/", "bad\\prefix/"],
            "SecurityToken": ["line\r\nbreak", "", None],
            "AccessKeySecret": ["", None],
            "Expiration": [int(time.time()) - 1, True, "99999999999"],
        }
        for key, values in bad_fields.items():
            for value in values:
                token = upload_token()
                token["Data"][key] = value
                with self.subTest(key=key, value=value), self.assertRaises((UpstreamError, SecurityPolicyError)):
                    upload_aliyun_image(token, image=image, region="cn-shanghai", deadline=time.monotonic()+10,
                                        http_requester=lambda *a, **k: self.fail("invalid upload target reached network"))
        for token in ({}, {"Code": 500}, {"Code": 200, "Data": []}):
            with self.assertRaises(UpstreamError):
                upload_aliyun_image(token, image=image, region="cn-shanghai", deadline=time.monotonic()+10,
                                    http_requester=lambda *a, **k: self.fail("invalid token reached network"))

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_upload_signs_virtual_hosted_path_and_requires_etag(self):
        _, image = sanitized_image()
        captured = {}

        def requester(url, *, method, headers, body, **kwargs):
            captured.update(url=url, method=method, headers=dict(headers), body=body)
            digest = hashlib.md5(body, usedforsecurity=False).hexdigest()
            return 200, {"etag": f'"{digest}"'}, b""

        proof = upload_aliyun_image(
            upload_token(), image=image, region="cn-shanghai",
            deadline=time.monotonic() + 10, http_requester=requester,
        )
        parsed = urllib.parse.urlsplit(captured["url"])
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.hostname, "review-fixture.oss-cn-shanghai.aliyuncs.com")
        expected = _sign_oss_v4(
            method="PUT", bucket="review-fixture", object_name=proof["ossObjectName"],
            region="cn-shanghai", access_key_id="temporary-id",
            access_key_secret="temporary-secret", security_token="temporary-token",
            headers={"content-type": image.mime_type, "content-md5": captured["headers"]["content-md5"]},
            timestamp=captured["headers"]["x-oss-date"], request_path=parsed.path,
        )
        self.assertEqual(captured["headers"]["authorization"], expected["authorization"])

        with self.assertRaises(UpstreamError):
            upload_aliyun_image(
                upload_token(), image=image, region="cn-shanghai",
                deadline=time.monotonic() + 10,
                http_requester=lambda *a, **k: (200, {}, b""),
            )

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_upload_errors_redirects_and_etag_mismatch_fail_closed(self):
        _, image = sanitized_image()
        for status, headers in ((204, {}), (302, {"location": "https://example.com"}), (200, {"etag": "wrong"})):
            with self.subTest(status=status), self.assertRaises((UpstreamError, SecurityPolicyError)):
                upload_aliyun_image(upload_token(), image=image, region="cn-shanghai", deadline=time.monotonic()+10,
                                    http_requester=lambda *a, **k: (status, headers, b""))
        def leaking_error(*a, **k):
            raise UpstreamError("temporary-secret temporary-token")
        with self.assertRaises(UpstreamError) as caught:
            upload_aliyun_image(upload_token(), image=image, region="cn-shanghai", deadline=time.monotonic()+10, http_requester=leaking_error)
        self.assertNotIn("temporary-", str(caught.exception))

    @unittest.skipIf(Image is None, "Pillow is optional")
    def test_oss_dns_private_address_is_rejected_before_connect(self):
        _, image = sanitized_image()
        answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch("engine.net_guard.socket.getaddrinfo", return_value=answers), self.assertRaises(SecurityPolicyError):
            upload_aliyun_image(upload_token(), image=image, region="cn-shanghai", deadline=time.monotonic()+10, http_requester=None)

    def test_manual_smoke_requires_live_before_accessing_credentials(self):
        spec = importlib.util.spec_from_file_location("dual_api_smoke_fixture", PLUGIN_ROOT / "test" / "aliyun_live_smoke.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        forbidden_env = mock.Mock()
        forbidden_env.get.side_effect = AssertionError("credentials read before live opt-in")
        for family in ("content-security", "ai-guardrails"):
            with mock.patch.object(smoke, "os", types.SimpleNamespace(environ=forbidden_env)), \
                 mock.patch("sys.argv", ["aliyun_live_smoke.py", "--api-family", family]), \
                 redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                smoke.main()
            self.assertEqual(caught.exception.code, 2)
        forbidden_env.get.assert_not_called()

    def test_official_oss_v4_sts_signature_vector(self):
        # Source: aliyun/alibabacloud-oss-python-sdk-v2, commit
        # 9737e28ce605c19f58c6b3bbb4de094abac260c0, tests/unit/signer/test_v4.py.
        headers = _sign_oss_v4(
            method="PUT", bucket="bucket", object_name="1234+-/123/1.txt", region="cn-hangzhou",
            access_key_id="ak", access_key_secret="sk", security_token="token",
            headers={"content-type": "text/plain", "x-oss-head1": "value"}, timestamp="20231217T034736Z",
            query="param1=value1&param2&%2Bparam1=value3&%2Bparam2&%7Cparam1=value4&%7Cparam2",
        )
        self.assertEqual(headers["authorization"],
            "OSS4-HMAC-SHA256 Credential=ak/20231217/cn-hangzhou/oss/aliyun_v4_request,"
            "Signature=b94a3f999cf85bcdc00d332fbd3734ba03e48382c36fa4d5af5df817395bd9ea")


if __name__ == "__main__":
    unittest.main()
