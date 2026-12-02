# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated resource-bounded subprocess extractor for complex binary documents (PDF)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

_DEFAULT_MEMORY_BYTES = 128 * 1024 * 1024
_DEFAULT_TIMEOUT_SEC = 3.0
_MAX_PDF_PAGES = 100


class SandboxExtractionError(ValueError):
    """Raised when sandboxed binary document extraction fails or is unavailable."""


def _apply_resource_limits(memory_limit_bytes: int) -> None:
    try:
        import resource
    except ImportError:
        return

    mem_bytes = max(64 * 1024 * 1024, int(memory_limit_bytes))
    for limit_name, target in (
        ("RLIMIT_AS", mem_bytes),
        ("RLIMIT_CPU", 2),
        ("RLIMIT_NOFILE", 32),
    ):
        res_const = getattr(resource, limit_name, None)
        if res_const is None:
            continue
        try:
            soft, hard = resource.getrlimit(res_const)
            bounded = target if hard == resource.RLIM_INFINITY else min(target, hard)
            next_soft = bounded if soft == resource.RLIM_INFINITY else min(soft, bounded)
            resource.setrlimit(res_const, (max(1, next_soft), hard))
        except (OSError, ValueError):
            pass


def _extract_pdf_worker(raw_bytes: bytes, *, max_bytes: int, memory_limit_bytes: int) -> dict:
    _apply_resource_limits(memory_limit_bytes)
    if not raw_bytes.startswith(b"%PDF-"):
        return {"ok": False, "error": "not_pdf"}
    if len(raw_bytes) > max_bytes:
        return {"ok": False, "error": "payload_too_large"}
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]
    except ImportError:
        return {"ok": False, "error": "pypdf_unavailable"}

    try:
        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = getattr(reader, "pages", ())
        if len(pages) > _MAX_PDF_PAGES:
            return {"ok": False, "error": "too_many_pages"}
        chunks = []
        total_chars = 0
        for page in pages:
            page_text = (page.extract_text() or "").strip()
            if not page_text:
                continue
            chunks.append(page_text)
            total_chars += len(page_text)
            if total_chars > max_bytes:
                return {"ok": False, "error": "extracted_text_limit"}
        joined = "\n".join(chunks).strip()
        if not joined:
            return {"ok": False, "error": "empty_pdf_text"}
        return {"ok": True, "text": joined}
    except Exception as exc:  # noqa: BLE001 - worker boundary converts parser crashes into fail-closed JSON
        return {"ok": False, "error": f"pdf_parse_failed:{type(exc).__name__}"}


def _sandbox_main() -> int:
    max_bytes = max(4096, min(16 * 1024 * 1024, int(os.environ.get("AEGIS_DOC_MAX_BYTES", str(256 * 1024)))))
    mem_bytes = max(64 * 1024 * 1024, int(os.environ.get("AEGIS_DOC_SANDBOX_MEM_BYTES", str(_DEFAULT_MEMORY_BYTES))))
    raw = sys.stdin.buffer.read(max_bytes + 1)
    result = _extract_pdf_worker(raw, max_bytes=max_bytes, memory_limit_bytes=mem_bytes)
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.flush()
    return 0


def extract_pdf_text_sandboxed(
    raw_bytes: bytes,
    *,
    max_bytes: int,
    timeout_sec: float = _DEFAULT_TIMEOUT_SEC,
    memory_limit_bytes: int = _DEFAULT_MEMORY_BYTES,
    script_path: Optional[Path] = None,
) -> str:
    if not raw_bytes.startswith(b"%PDF-"):
        raise SandboxExtractionError("Unsupported binary document format; only PDF sandbox extraction is implemented.")
    if len(raw_bytes) > max_bytes:
        raise SandboxExtractionError(f"PDF document exceeds {max_bytes} byte moderation limit.")

    target_script = str(script_path or Path(__file__).resolve())
    env = {
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "AEGIS_DOC_MAX_BYTES": str(int(max_bytes)),
        "AEGIS_DOC_SANDBOX_MEM_BYTES": str(int(memory_limit_bytes)),
    }
    try:
        proc = subprocess.run(
            [sys.executable, "-B", "-I", target_script],
            input=raw_bytes,
            capture_output=True,
            timeout=timeout_sec,
            env=env,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise SandboxExtractionError(f"PDF sandbox execution failed: {exc}") from exc

    if proc.returncode != 0:
        raise SandboxExtractionError(f"PDF sandbox exited with code {proc.returncode}.")
    try:
        parsed = json.loads((proc.stdout or b"").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxExtractionError("PDF sandbox returned invalid JSON output.") from exc

    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        err = parsed.get("error") if isinstance(parsed, dict) else "unknown"
        raise SandboxExtractionError(f"PDF sandbox refused or failed extraction ({err}).")

    text = parsed.get("text")
    if not isinstance(text, str) or not text.strip():
        raise SandboxExtractionError("PDF sandbox returned empty text; failing closed.")
    if len(text.encode("utf-8")) > max_bytes:
        raise SandboxExtractionError(f"Extracted PDF text exceeds {max_bytes} byte limit.")
    return text


if __name__ == "__main__":
    raise SystemExit(_sandbox_main())
