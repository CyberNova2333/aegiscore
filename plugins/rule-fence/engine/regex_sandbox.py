# SPDX-License-Identifier: AGPL-3.0-only
"""Bound custom regex work so CPython's GIL cannot stall the HTTP worker."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, Optional

MAX_SANDBOX_INPUT_BYTES = 4 * 1024 * 1024
MAX_SANDBOX_OUTPUT_BYTES = 2 * 1024 * 1024
SANDBOX_TIMEOUT_SEC = 3.0
SANDBOX_CPU_SEC = 2
SANDBOX_MEMORY_BYTES = 256 * 1024 * 1024
_SLOTS = threading.BoundedSemaphore(4)


def _limit_resources() -> None:
    try:
        import resource
    except ImportError:
        return  # Windows still has the parent-enforced deadline and output bound.
    for name, maximum in (("RLIMIT_AS", SANDBOX_MEMORY_BYTES), ("RLIMIT_CPU", SANDBOX_CPU_SEC),
                          ("RLIMIT_FSIZE", MAX_SANDBOX_OUTPUT_BYTES), ("RLIMIT_NOFILE", 32)):
        key = getattr(resource, name, None)
        if key is None:
            continue
        try:
            soft, hard = resource.getrlimit(key)
            limit = maximum if hard == resource.RLIM_INFINITY else min(maximum, hard)
            resource.setrlimit(key, (min(limit, soft) if soft != resource.RLIM_INFINITY else limit, hard))
        except (OSError, ValueError):
            continue


def _child_main() -> int:
    _limit_resources()
    # -I ignores CWD/PYTHONPATH; import only this installed plugin's engine.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from engine.detector import evaluate_fence
    raw = sys.stdin.buffer.read(MAX_SANDBOX_INPUT_BYTES + 1)
    if len(raw) > MAX_SANDBOX_INPUT_BYTES:
        return 2
    request = json.loads(raw.decode("ascii"))
    result = evaluate_fence(request["text"], stage=request["stage"], config=request["config"], request_id=request["request_id"])
    output = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(output) > MAX_SANDBOX_OUTPUT_BYTES:
        return 2
    sys.stdout.buffer.write(output)
    return 0


def evaluate_fence_guarded(text: str, *, stage: str = "input", config: Optional[Dict[str, Any]] = None,
                           request_id: str = "") -> Dict[str, Any]:
    from .detector import _is_re2_enabled, _pack, evaluate_fence
    cfg = config or {}
    if cfg.get("enabled") is False or not any(cfg.get(key) for key in ("forbiddenPatterns", "redactPatterns", "allowlistPatterns")):
        return evaluate_fence(text, stage=stage, config=cfg, request_id=request_id)
    started = time.monotonic()

    def blocked(reason: str) -> Dict[str, Any]:
        return _pack(decision="block", score=1.0, categories=["fence.fail_closed"],
                     rule_id="FENCE-REGEX-SANDBOX", reason=reason, fail_closed=True,
                     request_id=request_id, started=started)

    if not _SLOTS.acquire(blocking=False):
        return blocked("Custom regex isolation capacity exhausted (fail-closed).")
    try:
        payload = json.dumps({"text": text, "stage": stage, "config": cfg, "request_id": request_id},
                             ensure_ascii=True, separators=(",", ":")).encode("ascii")
        if len(payload) > MAX_SANDBOX_INPUT_BYTES:
            return blocked("Custom regex isolation input exceeds its limit (fail-closed).")
        env = {key: os.environ[key] for key in ("PATH", "SystemRoot", "WINDIR", "TMPDIR", "TEMP", "TMP") if key in os.environ}
        env["AEGIS_FENCE_USE_RE2"] = "1" if _is_re2_enabled() else "0"
        # A file-backed stdout avoids unbounded parent buffering even on a child
        # failure. The trusted child also enforces its encoded response limit.
        with tempfile.TemporaryFile() as output:
            completed = subprocess.run([sys.executable, "-B", "-I", str(Path(__file__).resolve()), "--worker"],
                                       input=payload, stdout=output, stderr=subprocess.DEVNULL,
                                       timeout=SANDBOX_TIMEOUT_SEC, env=env, check=False)
            if completed.returncode != 0 or output.tell() > MAX_SANDBOX_OUTPUT_BYTES:
                return blocked("Custom regex isolation failed or exceeded a resource limit (fail-closed).")
            output.seek(0)
            result = json.loads(output.read(MAX_SANDBOX_OUTPUT_BYTES + 1).decode("ascii"))
        if (not isinstance(result, dict) or not isinstance(result.get("verdict"), dict)
                or result["verdict"].get("protocolVersion") != 2
                or result["verdict"].get("decision") not in ("allow", "block", "redact")
                or not isinstance(result["verdict"].get("categories"), list)) :
            return blocked("Invalid custom regex isolation response (fail-closed).")
        result.setdefault("telemetry", {})["regexIsolated"] = True
        return result
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return blocked("Custom regex isolation failed or timed out (fail-closed).")
    finally:
        _SLOTS.release()


if __name__ == "__main__":
    raise SystemExit(_child_main())
