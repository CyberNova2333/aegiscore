# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated resource-bounded subprocess extractor for complex binary documents (PDF)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Optional

_DEFAULT_MEMORY_BYTES = 128 * 1024 * 1024
_DEFAULT_TIMEOUT_SEC = 3.0
_MAX_PDF_PAGES = 100
_MAX_PDF_OBJECTS = 20000
_PDF_SANDBOX_SLOTS = threading.BoundedSemaphore(2)
_FORBIDDEN_PDF_KEYS = frozenset({
    "/JS", "/JavaScript", "/OpenAction", "/A", "/AA", "/EmbeddedFiles", "/EmbeddedFile",
    "/EF", "/AF", "/Annots", "/AcroForm", "/XFA", "/RichMedia", "/Launch",
    "/Movie", "/Sound", "/3D", "/Collection", "/Pattern", "/Shading",
})
_ACTIVE_PDF_ACTIONS = frozenset({
    "/JavaScript", "/Launch", "/URI", "/GoToR", "/GoToE", "/SubmitForm",
    "/ImportData", "/Rendition", "/Movie", "/Sound", "/Hide", "/SetOCGState",
    "/Trans", "/Named", "/Thread", "/ResetForm",
})
_NON_TEXT_PDF_OPERATORS = frozenset({
    b"INLINE IMAGE", b"BI", b"Do", b"sh", b"m", b"l", b"c", b"v", b"y",
    b"h", b"re", b"S", b"s", b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*",
})


class SandboxExtractionError(ValueError):
    """Raised when sandboxed binary document extraction fails or is unavailable."""


def is_pdf_document(raw_bytes: bytes) -> bool:
    # Readers accept a header within the first 1024 bytes, including BOM or whitespace.
    return b"%PDF-" in raw_bytes[:1024]


def _require_text_only_pdf(reader) -> None:
    """Inspect the resolved object graph before extracting any apparently benign text."""
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

    def resolve_scalar(value):
        refs = set()
        while isinstance(value, IndirectObject):
            marker = (value.idnum, value.generation)
            if marker in refs or len(refs) >= 64:
                raise SandboxExtractionError("pdf_indirect_reference_cycle")
            refs.add(marker)
            value = value.get_object()
        return value

    if reader.is_encrypted:
        raise SandboxExtractionError("encrypted_pdf")
    pending = [reader.trailer]
    seen = set()
    visited = 0
    while pending:
        value = pending.pop()
        visited += 1
        if visited > _MAX_PDF_OBJECTS:
            raise SandboxExtractionError("pdf_object_budget")
        if isinstance(value, IndirectObject):
            marker = (value.idnum, value.generation)
            if marker in seen:
                continue
            seen.add(marker)
            pending.append(value.get_object())
            continue
        elif isinstance(value, (DictionaryObject, ArrayObject)):
            marker = id(value)
            if marker in seen:
                continue
            seen.add(marker)
        if isinstance(value, DictionaryObject):
            if _FORBIDDEN_PDF_KEYS.intersection(value):
                raise SandboxExtractionError("pdf_active_or_attached_content")
            # Dictionary.get does not resolve indirect values in pypdf.
            subtype = resolve_scalar(value.get("/Subtype"))
            action = resolve_scalar(value.get("/S"))
            if isinstance(action, str) and action in _ACTIVE_PDF_ACTIONS:
                raise SandboxExtractionError("pdf_active_or_attached_content")
            if subtype in ("/Image", "/Form", "/Type3"):
                raise SandboxExtractionError("pdf_uninspected_graphics")
            pending.extend(value.values())
        elif isinstance(value, ArrayObject):
            pending.extend(value)
    for page in reader.pages:
        contents = page.get_contents()
        if contents is not None and any(operator in _NON_TEXT_PDF_OPERATORS for _, operator in contents.operations):
            raise SandboxExtractionError("pdf_uninspected_graphics")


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
    if not is_pdf_document(raw_bytes):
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
        _require_text_only_pdf(reader)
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
    # -I ignores PYTHONUTF8. ASCII JSON works under every inherited locale.
    sys.stdout.write(json.dumps(result, ensure_ascii=True))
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
    if not is_pdf_document(raw_bytes):
        raise SandboxExtractionError("Unsupported binary document format; only PDF sandbox extraction is implemented.")
    if len(raw_bytes) > max_bytes:
        raise SandboxExtractionError(f"PDF document exceeds {max_bytes} byte moderation limit.")

    target_script = str(script_path or Path(__file__).resolve())
    env = {
        "AEGIS_DOC_MAX_BYTES": str(int(max_bytes)),
        "AEGIS_DOC_SANDBOX_MEM_BYTES": str(int(memory_limit_bytes)),
    }
    for name in ("SystemRoot", "WINDIR"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    if not _PDF_SANDBOX_SLOTS.acquire(blocking=False):
        raise SandboxExtractionError("PDF sandbox concurrency limit reached.")
    try:
        proc = subprocess.run(
            [sys.executable, "-B", "-I", target_script],
            input=raw_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout_sec,
            env=env,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise SandboxExtractionError(f"PDF sandbox execution failed: {exc}") from exc
    finally:
        _PDF_SANDBOX_SLOTS.release()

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
