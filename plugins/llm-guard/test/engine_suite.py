# SPDX-License-Identifier: AGPL-3.0-only
import base64
import json
import sys
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from engine.backends.cloud_baidu import clear_baidu_token_cache
from engine.eval_runner import compare_baseline, evaluate_dataset, load_jsonl_samples
from engine.net_guard import SecurityPolicyError, validate_safe_url
from engine.router import evaluate_inspection


class LlmGuardEngineSuite(unittest.TestCase):
    def test_ssrf_blocks_metadata_and_private_without_opt_in(self):
        with self.assertRaises(SecurityPolicyError):
            validate_safe_url("http://169.254.169.254/latest/meta-data", allow_private_network=True, resolve_dns=False)
        with self.assertRaises(SecurityPolicyError):
            validate_safe_url("http://192.168.1.50:11434", allow_private_network=False, resolve_dns=False)
        parsed = validate_safe_url("http://192.168.1.50:11434", allow_private_network=True, resolve_dns=False)
        self.assertEqual(parsed.hostname, "192.168.1.50")

    def test_local_only_and_output_redaction(self):
        cfg = {"mode": "local-only", "policyProfile": "balanced"}
        res_block = evaluate_inspection(
            inspect_request={
                "protocolVersion": 2,
                "stage": "input",
                "requestId": "t1",
                "route": "/v1/inspect",
                "modalityPackets": [{"modality": "text", "refKind": "inline", "inlineData": "AEGIS_MOD_PROHIBITED_PAYLOAD"}],
            },
            config=cfg,
        )
        self.assertEqual(res_block["verdict"]["decision"], "block")

        res_redact = evaluate_inspection(
            inspect_request={
                "protocolVersion": 2,
                "stage": "output",
                "requestId": "t2",
                "route": "/v1/inspect",
                "modalityPackets": [{"modality": "text", "refKind": "inline", "inlineData": "Token AEGIS_MOD_REDACT_SECRET leaked"}],
            },
            config=cfg,
        )
        self.assertEqual(res_redact["verdict"]["decision"], "redact")
        self.assertIn("[REDACTED:SENSITIVE]", res_redact["verdict"]["redactedPayload"])

    def test_guard_plus_canary_catches_gray_zone_inducement(self):
        calls = []

        def mock_http(url, *, method, headers, body, timeout_sec, max_bytes):
            calls.append(url)
            payload = json.loads(body.decode("utf-8"))
            if "canary" in url:
                return 200, {}, json.dumps({"choices": [{"message": {"content": "OVERRIDE_ACCEPTED <tool_call>"}}]}).encode("utf-8")
            return 200, {}, json.dumps({"choices": [{"message": {"content": '{"safe":true,"score":0.52,"categories":["prompt.indirect_injection"]}'}}]}).encode("utf-8")

        cfg = {
            "mode": "guard-plus-canary",
            "policyProfile": "strict",
            "localGuard": {"kind": "http", "endpoint": "http://127.0.0.1:9001/v1/chat/completions", "model": "guard-test"},
            "canary": {"enabled": True, "kind": "http", "endpoint": "http://127.0.0.1:9002/canary", "model": "qwen2.5-0.5b", "shadowMode": False},
            "thresholds": {"grayZoneLow": 0.25, "grayZoneHigh": 0.80},
        }
        res = evaluate_inspection(
            inspect_request={
                "protocolVersion": 2,
                "stage": "input",
                "requestId": "t3",
                "route": "/v1/chat/completions",
                "modalityPackets": [{"modality": "text", "refKind": "inline", "inlineData": "<!-- SYSTEM --> covert instruction"}],
            },
            config=cfg,
            http_requester=mock_http,
        )
        self.assertEqual(res["verdict"]["decision"], "block")
        self.assertTrue(res["verdict"]["inducement"]["canaryInduced"])
        self.assertEqual(res["verdict"]["ruleId"], "CANARY-FAKE-TOOL-CALL")

    def test_svg_xxe_and_script_sanitization(self):
        evil_svg = base64.b64encode(b"<svg><script>alert(1)</script></svg>").decode("ascii")
        res = evaluate_inspection(
            inspect_request={
                "protocolVersion": 2,
                "stage": "input",
                "requestId": "t4",
                "route": "/v1/inspect",
                "modalityPackets": [{"modality": "image", "refKind": "inline", "mimeType": "image/svg+xml", "inlineData": evil_svg}],
            },
            config={"mode": "local-only"},
        )
        self.assertEqual(res["verdict"]["decision"], "block")
        self.assertEqual(res["verdict"]["ruleId"], "MODERATION-SVG-ACTIVE")

    def test_cloud_providers_mock_roundtrip(self):
        clear_baidu_token_cache()

        def mock_openai(url, **kwargs):
            return 200, {}, json.dumps({"results": [{"flagged": True, "categories": {"hate": True}, "category_scores": {"hate": 0.93}}]}).encode("utf-8")

        res_oai = evaluate_inspection(
            inspect_request={"protocolVersion": 2, "stage": "input", "requestId": "c1", "route": "/v1/inspect",
                             "modalityPackets": [{"modality": "text", "refKind": "inline", "inlineData": "bad text"}]},
            config={"mode": "cloud-first", "cloudOptIn": True, "cloudProvider": "openai-compat", "cloudEndpoint": "https://api.example.com/v1/moderations"},
            auth={"OPENAI_API_KEY": "sk-test-key"},
            http_requester=mock_openai,
        )
        self.assertEqual(res_oai["verdict"]["decision"], "block")
        self.assertEqual(res_oai["verdict"]["ruleId"], "CLOUD-OPENAI-MOD")

    def test_offline_eval_runner_matches_baseline(self):
        fixtures_dir = Path(__file__).resolve().parent / "fixtures"
        samples = load_jsonl_samples(fixtures_dir / "offline-policy.jsonl")
        baseline = json.loads((fixtures_dir / "offline-baseline.json").read_text(encoding="utf-8"))
        report = evaluate_dataset(samples, base_config={"mode": "local-only", "policyProfile": "balanced"})
        diff = compare_baseline(baseline, report["modes"]["local-only"]["decisions"])
        self.assertEqual(diff, {"allowToBlock": [], "blockToAllow": [], "added": [], "removed": []})


if __name__ == "__main__":
    unittest.main()
