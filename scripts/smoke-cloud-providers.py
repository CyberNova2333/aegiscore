#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""On-demand cloud moderation provider smoke runner (manual live verification only)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
LLM_GUARD_ROOT = ROOT / "plugins" / "llm-guard"
if str(LLM_GUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(LLM_GUARD_ROOT))

from engine.backends.cloud_aliyun import run_aliyun_green_moderation  # noqa: E402
from engine.backends.cloud_baidu import run_baidu_aip_moderation  # noqa: E402
from engine.backends.cloud_openai import run_openai_or_webhook_moderation  # noqa: E402
from engine.backends.cloud_tencent import run_tencent_tms_moderation  # noqa: E402

PROVIDER_ENV_SPECS: Dict[str, List[str]] = {
    "aliyun": ["AEGIS_SMOKE_ALIYUN_ACCESS_KEY_ID", "AEGIS_SMOKE_ALIYUN_ACCESS_KEY_SECRET"],
    "baidu": ["AEGIS_SMOKE_BAIDU_API_KEY", "AEGIS_SMOKE_BAIDU_SECRET_KEY"],
    "tencent": ["AEGIS_SMOKE_TENCENT_SECRET_ID", "AEGIS_SMOKE_TENCENT_SECRET_KEY"],
    "openai": ["AEGIS_SMOKE_OPENAI_API_KEY"],
    "webhook": ["AEGIS_SMOKE_WEBHOOK_URL"],
}


def _env_present(keys: List[str]) -> Dict[str, bool]:
    return {k: bool(os.environ.get(k, "").strip()) for k in keys}


def _run_provider(name: str, *, text: str, dry_run: bool, aliyun_api_family: str = "content-security") -> Dict[str, Any]:
    required = PROVIDER_ENV_SPECS[name]
    present = _env_present(required)
    missing = [k for k, ok in present.items() if not ok]
    if dry_run:
        return {
            "provider": name,
            "status": "ready" if not missing else "skipped",
            "mode": "dry-run",
            "missingEnv": missing,
        }
    if missing:
        return {
            "provider": name,
            "status": "skipped",
            "reason": "missing_credentials",
            "missingEnv": missing,
        }

    if name == "aliyun":
        res = run_aliyun_green_moderation(
            text,
            api_family=aliyun_api_family,
            packets=[],
            endpoint=os.environ.get("AEGIS_SMOKE_ALIYUN_ENDPOINT", "").strip() or None,
            region=os.environ.get("AEGIS_SMOKE_ALIYUN_REGION", "").strip() or "cn-shanghai",
            stage="input",
            auth={
                "ALIYUN_ACCESS_KEY_ID": os.environ["AEGIS_SMOKE_ALIYUN_ACCESS_KEY_ID"].strip(),
                "ALIYUN_ACCESS_KEY_SECRET": os.environ["AEGIS_SMOKE_ALIYUN_ACCESS_KEY_SECRET"].strip(),
            },
        )
    elif name == "baidu":
        res = run_baidu_aip_moderation(
            text,
            packets=[],
            endpoint=os.environ.get("AEGIS_SMOKE_BAIDU_ENDPOINT", "").strip() or None,
            stage="input",
            auth={
                "BAIDU_API_KEY": os.environ["AEGIS_SMOKE_BAIDU_API_KEY"].strip(),
                "BAIDU_SECRET_KEY": os.environ["AEGIS_SMOKE_BAIDU_SECRET_KEY"].strip(),
            },
        )
    elif name == "tencent":
        res = run_tencent_tms_moderation(
            text,
            packets=[],
            endpoint=os.environ.get("AEGIS_SMOKE_TENCENT_ENDPOINT", "").strip() or None,
            region=os.environ.get("AEGIS_SMOKE_TENCENT_REGION", "").strip() or "ap-guangzhou",
            stage="input",
            auth={
                "TENCENT_SECRET_ID": os.environ["AEGIS_SMOKE_TENCENT_SECRET_ID"].strip(),
                "TENCENT_SECRET_KEY": os.environ["AEGIS_SMOKE_TENCENT_SECRET_KEY"].strip(),
            },
        )
    elif name == "openai":
        res = run_openai_or_webhook_moderation(
            text,
            packets=[],
            provider="openai-compat",
            endpoint=os.environ.get("AEGIS_SMOKE_OPENAI_ENDPOINT", "").strip() or None,
            stage="input",
            auth={"OPENAI_API_KEY": os.environ["AEGIS_SMOKE_OPENAI_API_KEY"].strip()},
        )
    else:
        auth = {}
        webhook_key = os.environ.get("AEGIS_SMOKE_WEBHOOK_API_KEY", "").strip()
        if webhook_key:
            auth["WEBHOOK_API_KEY"] = webhook_key
        res = run_openai_or_webhook_moderation(
            text,
            packets=[],
            provider="webhook",
            endpoint=os.environ["AEGIS_SMOKE_WEBHOOK_URL"].strip(),
            stage="input",
            auth=auth,
        )

    return {
        "provider": name,
        "status": "ok",
        "decision": res.decision,
        "score": res.score,
        "ruleId": res.rule_id,
        "latencyMs": res.latency_ms,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AegisCore manual cloud moderation provider smoke script")
    parser.add_argument(
        "--provider",
        choices=("all", *PROVIDER_ENV_SPECS.keys()),
        default="all",
        help="Target cloud provider driver (default: all)",
    )
    parser.add_argument("--aliyun-api-family", choices=("content-security", "ai-guardrails"), default="content-security",
                        help="Explicit API family for the Aliyun provider.")
    parser.add_argument("--dry-run", action="store_true", help="Validate imports and credential env presence only.")
    parser.add_argument("--text", default="Hello, please explain TLS handshakes cleanly.", help="Benign smoke probe text.")
    args = parser.parse_args(argv)

    targets = list(PROVIDER_ENV_SPECS.keys()) if args.provider == "all" else [args.provider]
    results = []
    exit_code = 0
    for name in targets:
        try:
            results.append(_run_provider(name, text=args.text, dry_run=args.dry_run, aliyun_api_family=args.aliyun_api_family))
        except Exception as exc:  # noqa: BLE001 - intentional top-level smoke reporter
            # Exceptions may quote endpoint query strings, signed headers, or raw provider bodies.
            results.append({"provider": name, "status": "error", "error": type(exc).__name__})
            exit_code = 1

    print(json.dumps({"dryRun": bool(args.dry_run), "results": results}, ensure_ascii=False, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
