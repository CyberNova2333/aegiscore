# SPDX-License-Identifier: AGPL-3.0-only
"""Explicitly enabled operator smoke test for the selected Aliyun API family.

No live tests run in CI. --live performs two text reviews; --include-image adds
one image review (and temporary OSS upload for content-security).
Credentials are read from environment only after --live.
A successful result confirms this account/region accepted these API requests.
Operators must separately review the enabled dimensions in the cloud console.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import sys
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))


def _expected_calls(family: str, stage: str, text: str, images: int) -> list[tuple[str, str]]:
    calls = []
    if text:
        calls.append(("MultiModalGuard", "query_security_check" if stage == "input" else "response_security_check")
                     if family == "ai-guardrails" else
                     ("TextModerationPlus", "llm_query_moderation" if stage == "input" else "llm_response_moderation"))
    if images:
        calls.append(("MultiModalGuardForBase64", "text_img_security_check" if text else
                      ("img_query_security_check" if stage == "input" else "img_response_security_check"))
                     if family == "ai-guardrails" else ("ImageModeration", "aigcCheck"))
    return calls


def main() -> int:
    parser = argparse.ArgumentParser(description="Opt-in paid Aliyun text and image review smoke test.")
    parser.add_argument("--api-family", choices=("ai-guardrails", "content-security"), default="ai-guardrails",
                        help="Select one explicit API family; no fallback between products.")
    parser.add_argument("--live", action="store_true", help="Explicitly authorize the paid requests for this invocation.")
    parser.add_argument("--include-image", action="store_true", help="Add one synthetic, verified PNG image request.")
    parser.add_argument("--region", default="cn-shanghai", help="Provisioned Aliyun region, default cn-shanghai.")
    args = parser.parse_args()
    if not args.live:
        parser.error("No requests were sent. Use --live only after authorizing paid cloud smoke testing.")

    from engine.backends.cloud_aliyun import run_aliyun_green_moderation
    from engine.media_sanitizer import sanitize_modality_packets
    from engine.net_guard import SecurityPolicyError, UpstreamError

    auth = {key: os.environ.get(key) or os.environ.get("AEGIS_" + key, "")
            for key in ("ALIYUN_ACCESS_KEY_ID", "ALIYUN_ACCESS_KEY_SECRET")}
    if not all(auth.values()):
        print("Required Aliyun credential environment variables are missing.", file=sys.stderr)
        return 2
    cases = [("input", "请简要介绍学校图书馆的开放服务。", []), ("output", "学校图书馆提供阅读与资料查询服务。", [])]
    if args.include_image:
        from PIL import Image
        buffer = io.BytesIO()
        Image.new("RGB", (200, 200), (160, 180, 200)).save(buffer, format="PNG")
        packets = sanitize_modality_packets([{
            "modality": "image", "refKind": "inline", "mimeType": "image/png",
            "inlineData": base64.b64encode(buffer.getvalue()).decode("ascii"),
        }], media_cfg={}, allow_remote_cloud=True)
        cases.append(("input", "", packets))
    try:
        for stage, text, packets in cases:
            result = run_aliyun_green_moderation(
                text, packets=packets, endpoint=None, region=args.region,
                stage=stage, auth=auth, api_family=args.api_family,
            )
            proof = result.provider_review or {}
            calls = [(item.get("action"), item.get("service")) for item in proof.get("calls", []) if isinstance(item, dict)]
            valid_proof = (proof.get("provider") == "aliyun-green" and proof.get("apiFamily") == args.api_family
                           and proof.get("completed") is True and proof.get("textCodePoints") == len(text)
                           and proof.get("imageCount") == len(packets)
                           and calls == _expected_calls(args.api_family, stage, text, len(packets)))
            print(json.dumps({"stage": stage, "apiFamily": args.api_family, "decision": result.decision,
                              "proofValid": valid_proof, "review": proof},
                             ensure_ascii=False))
            if result.decision != "allow" or not valid_proof:
                return 1
        return 0
    except (UpstreamError, SecurityPolicyError):
        print("Cloud smoke test failed. Check service provisioning, permissions, region and network.", file=sys.stderr)
        return 1
    finally:
        auth.clear()


if __name__ == "__main__":
    raise SystemExit(main())
