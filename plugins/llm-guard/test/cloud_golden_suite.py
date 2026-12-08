# SPDX-License-Identifier: AGPL-3.0-only
"""Sanitized Golden Fixture replay tests for all cloud moderation backends."""

from __future__ import annotations

import json
import sys
import unittest
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Tuple

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from engine.backends.cloud_aliyun import run_aliyun_green_moderation
from engine.backends.cloud_baidu import clear_baidu_token_cache, run_baidu_aip_moderation
from engine.backends.cloud_openai import run_openai_or_webhook_moderation
from engine.backends.cloud_tencent import run_tencent_tms_moderation
from engine.media_sanitizer import SanitizedPacket
from engine.net_guard import UpstreamError

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "cloud-golden"


def _load_fixture(name: str) -> Dict[str, Any]:
    return json.loads((FIXTURE_DIR / name).read_text(encoding="utf-8"))


class CloudGoldenFixtureSuite(unittest.TestCase):
    def setUp(self) -> None:
        clear_baidu_token_cache()

    def tearDown(self) -> None:
        clear_baidu_token_cache()

    def test_aliyun_green_golden_fixtures(self) -> None:
        fixture = _load_fixture("aliyun-green.json")
        auth = {"ALIYUN_ACCESS_KEY_ID": "fixture-ak-id", "ALIYUN_ACCESS_KEY_SECRET": "fixture-ak-secret"}

        for case_key in ("allow", "block"):
            case = fixture["cases"][case_key]
            seen: List[Tuple[str, Dict[str, str], bytes]] = []

            def requester(url: str, *, method: str, headers: Dict[str, str], body: bytes, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                self.assertEqual(method, "POST")
                seen.append((url, headers, body or b""))
                return int(case["responseStatus"]), {"content-type": "application/json"}, json.dumps(case["responseBody"]).encode("utf-8")

            svg_pkt = SanitizedPacket(
                modality="image",
                ref_kind="inline",
                mime_type="image/svg+xml",
                raw_bytes=b"<svg><text>safe</text></svg>",
                extracted_text="safe",
            )
            res = run_aliyun_green_moderation(
                case["text"],
                packets=[svg_pkt],
                endpoint=None,
                region="cn-shanghai",
                stage=case["stage"],
                auth=auth,
                http_requester=requester,
            )
            self.assertEqual(len(seen), 1)
            _, headers, _ = seen[0]
            self.assertTrue(headers["Authorization"].startswith("ACS3-HMAC-SHA256 Credential=fixture-ak-id,SignedHeaders="))
            self.assertEqual(headers["x-acs-action"], "TextModerationPlus")
            self.assertTrue(headers.get("x-acs-signature-nonce"))
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
            if "maxScore" in case["expected"]:
                self.assertLessEqual(res.score, case["expected"]["maxScore"])
            if "minScore" in case["expected"]:
                self.assertGreaterEqual(res.score, case["expected"]["minScore"])
            if "categories" in case["expected"]:
                self.assertEqual(res.categories, case["expected"]["categories"])

        rate_case = fixture["cases"]["rateLimited"]

        def rate_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            return int(rate_case["responseStatus"]), {}, json.dumps(rate_case["responseBody"]).encode("utf-8")

        with self.assertRaises(UpstreamError) as ctx:
            run_aliyun_green_moderation(
                rate_case["text"],
                packets=[],
                endpoint=None,
                region="cn-shanghai",
                stage=rate_case["stage"],
                auth=auth,
                http_requester=rate_requester,
            )
        self.assertEqual(ctx.exception.status_code, rate_case["expectedError"]["statusCode"])
        self.assertEqual(ctx.exception.retryable, rate_case["expectedError"]["retryable"])

        # Content-security local policy: only RiskLevel none may pass; Suggestion cannot rescue a risk level.
        for case_key in ("lowRiskBlocks", "mediumSuggestionPassStillBlocks"):
            case = fixture["cases"][case_key]

            def policy_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                return int(case["responseStatus"]), {}, json.dumps(case["responseBody"]).encode("utf-8")

            res = run_aliyun_green_moderation(
                case["text"],
                packets=[],
                endpoint=None,
                region="cn-shanghai",
                stage=case["stage"],
                auth=auth,
                http_requester=policy_requester,
            )
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
            self.assertGreaterEqual(res.score, case["expected"]["minScore"])
            if "categories" in case["expected"]:
                self.assertEqual(res.categories, case["expected"]["categories"])

        for case_key in ("conflictingCollections", "businessStatusError"):
            err_case = fixture["cases"][case_key]

            def malformed_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                return int(err_case["responseStatus"]), {}, json.dumps(err_case["responseBody"]).encode("utf-8")

            with self.assertRaises(UpstreamError) as ctx:
                run_aliyun_green_moderation(
                    err_case["text"],
                    packets=[],
                    endpoint=None,
                    region="cn-shanghai",
                    stage=err_case["stage"],
                    auth=auth,
                    http_requester=malformed_requester,
                )
            self.assertEqual(ctx.exception.retryable, err_case["expectedError"]["retryable"])
            self.assertIn(err_case["expectedError"]["messageContains"], str(ctx.exception))

    def test_aliyun_guardrails_golden_fixtures(self) -> None:
        fixture = _load_fixture("aliyun-green.json")
        auth = {"ALIYUN_ACCESS_KEY_ID": "fixture-ak-id", "ALIYUN_ACCESS_KEY_SECRET": "fixture-ak-secret"}

        for case_key in ("guardrailsPass", "guardrailsReviewBlocks"):
            case = fixture["cases"][case_key]
            captured: List[Tuple[Dict[str, str], bytes]] = []

            def requester(url: str, *, method: str, headers: Dict[str, str], body: bytes, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                self.assertEqual(method, "POST")
                captured.append((headers, body or b""))
                return int(case["responseStatus"]), {"content-type": "application/json"}, json.dumps(case["responseBody"]).encode("utf-8")

            res = run_aliyun_green_moderation(
                case["text"],
                packets=[],
                endpoint=None,
                region="cn-shanghai",
                stage=case["stage"],
                auth=auth,
                api_family=case["apiFamily"],
                http_requester=requester,
            )
            headers, body = captured[0]
            self.assertEqual(headers["x-acs-action"], "MultiModalGuard")
            form = urllib.parse.parse_qs(body.decode("utf-8"))
            expected_service = "query_security_check" if case["stage"] == "input" else "response_security_check"
            self.assertEqual(form.get("Service"), [expected_service])
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
            if "maxScore" in case["expected"]:
                self.assertLessEqual(res.score, case["expected"]["maxScore"])
            if "minScore" in case["expected"]:
                self.assertGreaterEqual(res.score, case["expected"]["minScore"])
            if "categories" in case["expected"]:
                self.assertEqual(res.categories, case["expected"]["categories"])

        dim_case = fixture["cases"]["guardrailsUnknownDimension"]

        def dim_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            return int(dim_case["responseStatus"]), {}, json.dumps(dim_case["responseBody"]).encode("utf-8")

        with self.assertRaises(UpstreamError) as ctx:
            run_aliyun_green_moderation(
                dim_case["text"],
                packets=[],
                endpoint=None,
                region="cn-shanghai",
                stage=dim_case["stage"],
                auth=auth,
                api_family=dim_case["apiFamily"],
                http_requester=dim_requester,
            )
        self.assertFalse(ctx.exception.retryable)
        self.assertIn("unknown result dimension", str(ctx.exception))

    def test_baidu_censor_golden_fixtures_and_110_refresh(self) -> None:
        fixture = _load_fixture("baidu-censor.json")
        auth = {"BAIDU_API_KEY": "fixture-baidu-ak", "BAIDU_SECRET_KEY": "fixture-baidu-sk"}
        oauth_calls = 0

        for case_key in ("allow", "suspectInput"):
            case = fixture["cases"][case_key]

            def requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                nonlocal oauth_calls
                if "/oauth/2.0/token" in url:
                    oauth_calls += 1
                    return 200, {}, json.dumps(fixture["oauthResponses"]["initial"]).encode("utf-8")
                self.assertIn("access_token=fixture-baidu-token-v1", url)
                return int(case["responseStatus"]), {}, json.dumps(case["responseBody"]).encode("utf-8")

            res = run_baidu_aip_moderation(
                case["text"],
                packets=[],
                endpoint=None,
                stage=case["stage"],
                auth=auth,
                http_requester=requester,
            )
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
        self.assertEqual(oauth_calls, 1)

        refresh_case = fixture["cases"]["tokenExpiredRefresh"]
        tokens_seen: List[str] = []

        def refresh_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            if "/oauth/2.0/token" in url:
                return 200, {}, json.dumps(fixture["oauthResponses"]["refreshed"]).encode("utf-8")
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            tok = (qs.get("access_token") or [""])[0]
            tokens_seen.append(tok)
            if tok == "fixture-baidu-token-v1":
                return 200, {}, json.dumps(refresh_case["expiredResponseBody"]).encode("utf-8")
            return 200, {}, json.dumps(refresh_case["retryResponseBody"]).encode("utf-8")

        res_retry = run_baidu_aip_moderation(
            refresh_case["text"],
            packets=[],
            endpoint=None,
            stage=refresh_case["stage"],
            auth=auth,
            http_requester=refresh_requester,
        )
        self.assertEqual(tokens_seen, ["fixture-baidu-token-v1", "fixture-baidu-token-v2"])
        self.assertEqual(res_retry.decision, refresh_case["expected"]["decision"])
        self.assertEqual(res_retry.rule_id, refresh_case["expected"]["ruleId"])
        self.assertGreaterEqual(res_retry.score, refresh_case["expected"]["minScore"])
        self.assertEqual(res_retry.categories, refresh_case["expected"]["categories"])

        # Suspect verdict on output stage hard-blocks; contradictory and audit-failure payloads are rejected.
        suspect_case = fixture["cases"]["suspectOutputBlocks"]

        def suspect_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            if "/oauth/2.0/token" in url:
                return 200, {}, json.dumps(fixture["oauthResponses"]["initial"]).encode("utf-8")
            return int(suspect_case["responseStatus"]), {}, json.dumps(suspect_case["responseBody"]).encode("utf-8")

        res_suspect = run_baidu_aip_moderation(
            suspect_case["text"],
            packets=[],
            endpoint=None,
            stage=suspect_case["stage"],
            auth=auth,
            http_requester=suspect_requester,
        )
        self.assertEqual(res_suspect.decision, suspect_case["expected"]["decision"])
        self.assertEqual(res_suspect.rule_id, suspect_case["expected"]["ruleId"])
        self.assertGreaterEqual(res_suspect.score, suspect_case["expected"]["minScore"])
        self.assertEqual(res_suspect.categories, suspect_case["expected"]["categories"])

        for case_key in ("contradictoryConclusion", "auditFailure"):
            err_case = fixture["cases"][case_key]

            def baidu_err_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                if "/oauth/2.0/token" in url:
                    return 200, {}, json.dumps(fixture["oauthResponses"]["initial"]).encode("utf-8")
                return int(err_case["responseStatus"]), {}, json.dumps(err_case["responseBody"]).encode("utf-8")

            with self.assertRaises(UpstreamError) as ctx:
                run_baidu_aip_moderation(
                    err_case["text"],
                    packets=[],
                    endpoint=None,
                    stage=err_case["stage"],
                    auth=auth,
                    http_requester=baidu_err_requester,
                )
            self.assertEqual(ctx.exception.retryable, err_case["expectedError"]["retryable"])
            self.assertIn(err_case["expectedError"]["messageContains"], str(ctx.exception))

    def test_tencent_tms_golden_fixtures(self) -> None:
        fixture = _load_fixture("tencent-tms.json")
        auth = {"TENCENT_SECRET_ID": "fixture-secret-id", "TENCENT_SECRET_KEY": "fixture-secret-key"}

        for case_key in ("allowLowIntegerScore", "block"):
            case = fixture["cases"][case_key]
            captured_headers: List[Dict[str, str]] = []

            def requester(url: str, *, headers: Dict[str, str], **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                captured_headers.append(headers)
                return int(case["responseStatus"]), {}, json.dumps(case["responseBody"]).encode("utf-8")

            res = run_tencent_tms_moderation(
                case["text"],
                packets=[],
                endpoint=None,
                region="ap-guangzhou",
                stage=case["stage"],
                auth=auth,
                http_requester=requester,
            )
            hdrs = captured_headers[0]
            self.assertTrue(hdrs["Authorization"].startswith("TC3-HMAC-SHA256 Credential=fixture-secret-id/"))
            self.assertEqual(hdrs["X-TC-Action"], "TextModeration")
            self.assertEqual(hdrs["X-TC-Region"], "ap-guangzhou")
            self.assertEqual(hdrs["Host"], "tms.tencentcloudapi.com")
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
            if "maxScore" in case["expected"]:
                self.assertLessEqual(res.score, case["expected"]["maxScore"])
            if "minScore" in case["expected"]:
                self.assertGreaterEqual(res.score, case["expected"]["minScore"])
            if "categories" in case["expected"]:
                self.assertEqual(res.categories, case["expected"]["categories"])

        err_case = fixture["cases"]["apiError"]

        def err_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            return int(err_case["responseStatus"]), {}, json.dumps(err_case["responseBody"]).encode("utf-8")

        with self.assertRaises(UpstreamError) as ctx:
            run_tencent_tms_moderation(
                err_case["text"],
                packets=[],
                endpoint=None,
                region="ap-guangzhou",
                stage=err_case["stage"],
                auth=auth,
                http_requester=err_requester,
            )
        self.assertEqual(ctx.exception.retryable, err_case["expectedError"]["retryable"])
        self.assertIn(err_case["expectedError"]["messageContains"], str(ctx.exception))

        # Review suggestion escalates on input stage and hard-blocks on output stage.
        for case_key in ("reviewEscalatesOnInput", "reviewBlocksOnOutput"):
            case = fixture["cases"][case_key]

            def review_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                return int(case["responseStatus"]), {}, json.dumps(case["responseBody"]).encode("utf-8")

            res = run_tencent_tms_moderation(
                case["text"],
                packets=[],
                endpoint=None,
                region="ap-guangzhou",
                stage=case["stage"],
                auth=auth,
                http_requester=review_requester,
            )
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
            self.assertGreaterEqual(res.score, case["expected"]["minScore"])
            if "categories" in case["expected"]:
                self.assertEqual(res.categories, case["expected"]["categories"])

        invalid_case = fixture["cases"]["invalidSuggestion"]

        def invalid_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            return int(invalid_case["responseStatus"]), {}, json.dumps(invalid_case["responseBody"]).encode("utf-8")

        with self.assertRaises(UpstreamError) as ctx:
            run_tencent_tms_moderation(
                invalid_case["text"],
                packets=[],
                endpoint=None,
                region="ap-guangzhou",
                stage=invalid_case["stage"],
                auth=auth,
                http_requester=invalid_requester,
            )
        self.assertTrue(ctx.exception.retryable)
        self.assertIn("unknown Suggestion", str(ctx.exception))

    def test_openai_compat_and_webhook_golden_fixtures(self) -> None:
        fixture = _load_fixture("openai-compat.json")
        auth = {"OPENAI_API_KEY": "fixture-openai-key", "WEBHOOK_API_KEY": "fixture-webhook-key"}

        for case_key in ("openaiAllow", "openaiBlock", "webhookSanitizeRuleId", "openaiImplicitFlag", "webhookEscalate"):
            case = fixture["cases"][case_key]
            seen_headers: List[Dict[str, str]] = []

            def requester(url: str, *, headers: Dict[str, str], **_: Any) -> Tuple[int, Dict[str, str], bytes]:
                seen_headers.append(headers)
                return int(case["responseStatus"]), {}, json.dumps(case["responseBody"]).encode("utf-8")

            res = run_openai_or_webhook_moderation(
                case["text"],
                packets=[],
                provider=case["provider"],
                endpoint=case.get("endpoint"),
                stage=case["stage"],
                auth=auth,
                http_requester=requester,
            )
            expected_bearer = "Bearer fixture-webhook-key" if case["provider"] == "webhook" else "Bearer fixture-openai-key"
            self.assertEqual(seen_headers[0]["Authorization"], expected_bearer)
            self.assertEqual(res.decision, case["expected"]["decision"])
            self.assertEqual(res.rule_id, case["expected"]["ruleId"])
            if "maxScore" in case["expected"]:
                self.assertLessEqual(res.score, case["expected"]["maxScore"])
            if "minScore" in case["expected"]:
                self.assertGreaterEqual(res.score, case["expected"]["minScore"])
            if "categories" in case["expected"]:
                self.assertEqual(res.categories, case["expected"]["categories"])
            if "redactedText" in case["expected"]:
                self.assertEqual(res.redacted_text, case["expected"]["redactedText"])

        mismatch_case = fixture["cases"]["webhookVerdictMismatch"]

        def mismatch_requester(url: str, **_: Any) -> Tuple[int, Dict[str, str], bytes]:
            return int(mismatch_case["responseStatus"]), {}, json.dumps(mismatch_case["responseBody"]).encode("utf-8")

        with self.assertRaises(UpstreamError) as ctx:
            run_openai_or_webhook_moderation(
                mismatch_case["text"],
                packets=[],
                provider=mismatch_case["provider"],
                endpoint=mismatch_case.get("endpoint"),
                stage=mismatch_case["stage"],
                auth=auth,
                http_requester=mismatch_requester,
            )
        self.assertTrue(ctx.exception.retryable)
        self.assertIn("inconsistent webhook moderation verdict", str(ctx.exception))

        # Mixed text + audio must still reject fail-closed instead of silently skipping audio.
        audio_pkt = SanitizedPacket(modality="audio", ref_kind="inline", mime_type="audio/mpeg", raw_bytes=b"ID3test")
        with self.assertRaises(UpstreamError) as ctx:
            run_openai_or_webhook_moderation(
                "harmless text",
                packets=[audio_pkt],
                provider="openai-compat",
                endpoint=None,
                stage="input",
                auth=auth,
                http_requester=lambda *_a, **_k: (200, {}, b"{}"),
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertFalse(ctx.exception.retryable)


if __name__ == "__main__":
    unittest.main()
