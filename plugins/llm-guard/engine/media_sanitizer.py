# SPDX-License-Identifier: AGPL-3.0-only
"""Multimodal packet verification, magic-byte inspection, SVG sanitization, and fail-closed optional decoder probing."""

from __future__ import annotations

import base64
import binascii
import os
import re
import struct
import threading
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple

from .doc_sandbox import SandboxExtractionError, extract_pdf_content_sandboxed, is_pdf_document


class MediaValidationError(ValueError):
    """Raised when a media payload is malformed, oversized, unsafe, or unverified."""

    def __init__(self, message: str, *, rule_id: str = "MODERATION-MEDIA-INVALID", fail_closed: bool = True):
        super().__init__(message)
        self.rule_id = rule_id
        self.fail_closed = fail_closed


@dataclass
class SanitizedPacket:
    modality: str
    ref_kind: str
    mime_type: Optional[str] = None
    inline_text: str = ""
    raw_bytes: Optional[bytes] = None
    extracted_text: str = ""
    source_index: Optional[int] = None
    image_pixels: int = 0
    image_width: int = 0
    image_height: int = 0


_DECODER_PROBE_LOCK = threading.Lock()
_DECODER_PROBE_CACHE: Optional[Dict[str, bool]] = None


def _reset_decoder_probe_cache() -> None:
    global _DECODER_PROBE_CACHE
    with _DECODER_PROBE_LOCK:
        _DECODER_PROBE_CACHE = None


def probe_optional_decoders() -> Dict[str, bool]:
    global _DECODER_PROBE_CACHE
    with _DECODER_PROBE_LOCK:
        if _DECODER_PROBE_CACHE is not None:
            return dict(_DECODER_PROBE_CACHE)
    caps = {"pillow": False, "av": False, "faster_whisper": False, "rapidocr": False}
    for mod_name, cap_key in (
        ("PIL.Image", "pillow"),
        ("av", "av"),
        ("faster_whisper", "faster_whisper"),
        ("rapidocr_onnxruntime", "rapidocr"),
    ):
        try:
            __import__(mod_name)
            caps[cap_key] = True
        except Exception:
            caps[cap_key] = False
    with _DECODER_PROBE_LOCK:
        _DECODER_PROBE_CACHE = dict(caps)
    return dict(caps)


def _decode_inline_bytes(inline_data: str, max_bytes: int) -> bytes:
    cleaned = inline_data.strip()
    if cleaned.startswith("data:"):
        comma = cleaned.find(",")
        if comma < 0:
            raise MediaValidationError("Malformed data: URL media payload.")
        cleaned = cleaned[comma + 1 :]
    if len(cleaned) > ((max_bytes * 4) // 3 + 64):
        raise MediaValidationError("Media base64 payload exceeds byte limit.", rule_id="MODERATION-MEDIA-SIZE-LIMIT")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MediaValidationError("Invalid base64 encoding in media payload.", rule_id="MODERATION-MEDIA-BASE64") from exc
    if len(raw) > max_bytes:
        raise MediaValidationError("Decoded media payload exceeds byte limit.", rule_id="MODERATION-MEDIA-SIZE-LIMIT")
    return raw


_MAX_TEXT_DOCUMENT_BYTES = 256 * 1024
_FORBIDDEN_SVG_TAGS = frozenset({
    "script",
    "foreignobject",
    "iframe",
    "object",
    "embed",
    "style",
    "animate",
    "set",
    "animatetransform",
    "animatemotion",
    "animatecolor",
    "discard",
})
_SVG_TEXT_CONTAINER_TAGS = frozenset({"text", "title", "desc"})
_BINARY_DOC_MAGICS = (
    b"%PDF-",
    b"PK\x03\x04",
    b"\xd0\xcf\x11\xe0",
    b"\x1f\x8b",
    b"\x7fELF",
)
_BINARY_DOC_MIMES = frozenset({
    "application/pdf",
    "application/octet-stream",
    "application/zip",
    "application/gzip",
    "application/msword",
})
_SVG_SCRIPT_PROTOCOLS = ("javascript:", "vbscript:")
_SAFE_SVG_DATA_URI_RE = re.compile(r"data:image/(png|jpeg|gif|webp);base64,([a-z0-9+/=]+)", re.IGNORECASE)
_MAX_SVG_EMBEDDED_IMAGES = 32
_MAX_SVG_XML_DEPTH = 128
_MAX_SANITIZED_PACKETS = 64
_JPEG_SOF_MARKERS = frozenset({
    0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
    0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
})


def _itertext_iterative(root: ET.Element) -> str:
    parts: List[str] = []
    stack: List[Tuple[ET.Element, int]] = [(root, 0)]
    while stack:
        elem, phase = stack.pop()
        if phase == 1:
            if elem.tail:
                parts.append(elem.tail)
            continue
        if elem.text:
            parts.append(elem.text)
        if elem is not root:
            stack.append((elem, 1))
        for child in reversed(list(elem)):
            stack.append((child, 0))
    return "".join(parts)


def _extract_svg_text_blocks(root: ET.Element, blocks: List[str]) -> None:
    stack: List[Tuple[ET.Element, int]] = [(root, 0)]
    while stack:
        elem, phase = stack.pop()
        if phase == 1:
            if elem.tail and elem.tail.strip():
                blocks.append(elem.tail.strip())
            continue
        tag = elem.tag.split("}")[-1].lower()
        if tag in _SVG_TEXT_CONTAINER_TAGS:
            joined = _itertext_iterative(elem).strip()
            if joined:
                blocks.append(joined)
            if elem.tail and elem.tail.strip():
                blocks.append(elem.tail.strip())
            continue
        if elem.text and elem.text.strip():
            blocks.append(elem.text.strip())
        stack.append((elem, 1))
        for child in reversed(list(elem)):
            stack.append((child, 0))


def _check_svg_safe(
    raw: bytes,
    *,
    max_image_bytes: int,
    max_image_pixels: int,
    caps: Dict[str, bool],
    source_index: Optional[int],
    max_embedded_packets: int = _MAX_SVG_EMBEDDED_IMAGES,
) -> tuple[str, List[SanitizedPacket]]:
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise MediaValidationError("SVG DOCTYPE/ENTITY declarations are forbidden.", rule_id="MODERATION-SVG-XXE")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MediaValidationError("SVG must contain valid UTF-8.", rule_id="MODERATION-SVG-MALFORMED") from exc
    lower = text.lower()
    if "<script" in lower or re.search(r"\bon[a-z]+\s*=", lower) or "javascript:" in lower:
        raise MediaValidationError("SVG contains active script or event handler payload.", rule_id="MODERATION-SVG-ACTIVE")
    try:
        root = ET.fromstring(text)
    except RecursionError as exc:
        raise MediaValidationError("SVG XML nesting depth exceeds safe limit.", rule_id="MODERATION-SVG-DEPTH") from exc
    except ET.ParseError as exc:
        raise MediaValidationError("Malformed SVG XML payload.", rule_id="MODERATION-SVG-MALFORMED") from exc
    if root.tag.split("}")[-1].lower() != "svg":
        raise MediaValidationError("Image XML must have an SVG root.", rule_id="MODERATION-SVG-MALFORMED")
    embedded_images: List[SanitizedPacket] = []
    remaining_bytes = max_image_bytes
    remaining_pixels = max_image_pixels
    traversal_stack: List[Tuple[ET.Element, int]] = [(root, 1)]
    while traversal_stack:
        elem, depth = traversal_stack.pop()
        if depth > _MAX_SVG_XML_DEPTH:
            raise MediaValidationError("SVG XML nesting depth exceeds safe limit.", rule_id="MODERATION-SVG-DEPTH")
        for child in reversed(list(elem)):
            traversal_stack.append((child, depth + 1))
        tag = elem.tag.split("}")[-1].lower()
        if tag == "script":
            raise MediaValidationError("Forbidden SVG tag <script> detected.", rule_id="MODERATION-SVG-ACTIVE")
        if tag in _FORBIDDEN_SVG_TAGS:
            raise MediaValidationError(f"Forbidden SVG tag <{tag}> detected.", rule_id="MODERATION-SVG-FORBIDDEN-TAG")
        for attr_name, attr_val in elem.attrib.items():
            local_attr = attr_name.split("}")[-1].lower().strip()
            if local_attr.startswith("on"):
                raise MediaValidationError(
                    f"SVG contains forbidden event handler attribute {local_attr}.",
                    rule_id="MODERATION-SVG-ACTIVE",
                )
            if not isinstance(attr_val, str):
                continue
            compact_val = re.sub(r"[\x00-\x20]+", "", attr_val).lower()
            if any(proto in compact_val for proto in _SVG_SCRIPT_PROTOCOLS):
                raise MediaValidationError(
                    "SVG contains dangerous active protocol in attribute.",
                    rule_id="MODERATION-SVG-ACTIVE",
                )
            if "data:" in compact_val:
                uri = attr_val.strip()
                if tag not in ("image", "feimage") or local_attr != "href" or not _SAFE_SVG_DATA_URI_RE.fullmatch(uri):
                    raise MediaValidationError(
                        "SVG contains an unsupported embedded media reference.",
                        rule_id="MODERATION-SVG-ACTIVE",
                    )
                if len(embedded_images) >= min(_MAX_SVG_EMBEDDED_IMAGES, max_embedded_packets):
                    raise MediaValidationError(
                        "SVG embedded media exceeds the inspection budget.",
                        rule_id="MODERATION-MEDIA-SIZE-LIMIT",
                    )
                embedded, pixels = _inspect_svg_raster(
                    uri,
                    max_image_bytes=remaining_bytes,
                    max_image_pixels=remaining_pixels,
                    caps=caps,
                    source_index=source_index,
                )
                remaining_bytes -= len(embedded.raw_bytes or b"")
                remaining_pixels -= pixels
                embedded_images.append(embedded)
                continue
            if tag in ("image", "feimage") and local_attr == "href" and attr_val.strip() and not attr_val.strip().startswith("#"):
                raise MediaValidationError(
                    "SVG image references require inline verified media.",
                    rule_id="MODERATION-SVG-EXTERNAL-REF",
                )
            if re.search(r"https?://", compact_val) or "//" in compact_val:
                raise MediaValidationError(
                    "External href URL inside SVG is forbidden.",
                    rule_id="MODERATION-SVG-EXTERNAL-REF",
                )
            if tag == "use" and local_attr == "href":
                trimmed_ref = attr_val.strip()
                if trimmed_ref and not trimmed_ref.startswith("#"):
                    raise MediaValidationError(
                        "External <use> reference inside SVG is forbidden.",
                        rule_id="MODERATION-SVG-EXTERNAL-REF",
                    )
    extracted_parts: List[str] = []
    _extract_svg_text_blocks(root, extracted_parts)
    return " ".join(extracted_parts), embedded_images



def _inspect_svg_raster(
    uri: str,
    *,
    max_image_bytes: int,
    max_image_pixels: int,
    caps: Dict[str, bool],
    source_index: Optional[int],
) -> tuple[SanitizedPacket, int]:
    match = _SAFE_SVG_DATA_URI_RE.fullmatch(uri)
    if match is None:
        raise MediaValidationError("Invalid SVG embedded image reference.", rule_id="MODERATION-IMAGE-MAGIC")
    media_type = match.group(1).lower()
    raw = _decode_inline_bytes(match.group(2), max_image_bytes)
    mime_type = f"image/{media_type}"
    width, height = _verify_raster(raw, mime_type, max_image_pixels, caps)
    return SanitizedPacket(
        modality="image",
        ref_kind="inline",
        mime_type=mime_type,
        raw_bytes=raw,
        source_index=source_index,
        image_pixels=width * height,
        image_width=width,
        image_height=height,
    ), width * height


def _raster_mime(raw: bytes) -> Optional[str]:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


def _verify_raster(raw: bytes, mime_type: Optional[str], max_pixels: int, caps: Dict[str, bool]) -> tuple[int, int]:
    detected_mime = _raster_mime(raw)
    if detected_mime is None or (mime_type is not None and mime_type != detected_mime):
        raise MediaValidationError("Image content does not match its declared format.", rule_id="MODERATION-IMAGE-MAGIC")
    width, height = _inspect_image_magic_and_dims(raw, max_pixels, caps, False)
    try:
        from PIL import Image

        expected_format = {"image/png": "PNG", "image/jpeg": "JPEG", "image/gif": "GIF", "image/webp": "WEBP"}[detected_mime]
        with Image.open(BytesIO(raw)) as image:
            if image.format != expected_format or image.size != (width, height):
                raise MediaValidationError("Image content does not match its declared format.", rule_id="MODERATION-IMAGE-MAGIC")
            if getattr(image, "n_frames", 1) != 1:
                raise MediaValidationError(
                    "Animated images require frame inspection support.",
                    rule_id="MODALITY-DEPENDENCY-MISSING",
                )
            image.verify()
        with Image.open(BytesIO(raw)) as image:
            image.load()
    except MediaValidationError:
        raise
    except ImportError as exc:
        raise MediaValidationError("Image decoder is unavailable.", rule_id="MODALITY-DEPENDENCY-MISSING") from exc
    except Exception as exc:
        raise MediaValidationError("Image could not be decoded and verified.", rule_id="MODERATION-IMAGE-HEADER") from exc
    return width, height


def _extract_jpeg_dims(raw: bytes) -> tuple[int, int]:
    pos = 2
    n = len(raw)
    while pos + 1 < n:
        if raw[pos] != 0xFF:
            raise MediaValidationError("Malformed JPEG marker structure.", rule_id="MODERATION-IMAGE-HEADER")
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            break
        if marker in (0x00, 0x01, 0xD8) or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xDA:  # SOS
            break
        if pos + 2 > n:
            raise MediaValidationError("Truncated JPEG segment header.", rule_id="MODERATION-IMAGE-HEADER")
        seg_len = struct.unpack(">H", raw[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            raise MediaValidationError("Invalid JPEG segment length.", rule_id="MODERATION-IMAGE-HEADER")
        if marker in _JPEG_SOF_MARKERS:
            if seg_len < 7:
                raise MediaValidationError("Truncated JPEG SOF header.", rule_id="MODERATION-IMAGE-HEADER")
            h, w = struct.unpack(">HH", raw[pos + 3 : pos + 7])
            return w, h
        pos += seg_len
    raise MediaValidationError("JPEG image is missing SOF dimensions.", rule_id="MODERATION-IMAGE-HEADER")


def _extract_webp_dims(raw: bytes) -> tuple[int, int]:
    if len(raw) < 20:
        raise MediaValidationError("WebP payload too small to carry header.", rule_id="MODERATION-IMAGE-HEADER")
    chunk_type = raw[12:16]
    if chunk_type == b"VP8 ":
        if len(raw) < 30 or raw[23:26] != b"\x9d\x01\x2a":
            raise MediaValidationError("Malformed VP8 WebP frame header.", rule_id="MODERATION-IMAGE-HEADER")
        raw_w, raw_h = struct.unpack("<HH", raw[26:30])
        return raw_w & 0x3FFF, raw_h & 0x3FFF
    if chunk_type == b"VP8L":
        if len(raw) < 25 or raw[20] != 0x2F:
            raise MediaValidationError("Malformed VP8L WebP header.", rule_id="MODERATION-IMAGE-HEADER")
        bits = struct.unpack("<I", raw[21:25])[0]
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if chunk_type == b"VP8X":
        if len(raw) < 30:
            raise MediaValidationError("Malformed VP8X WebP header.", rule_id="MODERATION-IMAGE-HEADER")
        w = int.from_bytes(raw[24:27], "little") + 1
        h = int.from_bytes(raw[27:30], "little") + 1
        return w, h
    raise MediaValidationError("Unsupported or malformed WebP chunk header.", rule_id="MODERATION-IMAGE-HEADER")


def _inspect_image_magic_and_dims(raw: bytes, max_pixels: int, caps: Dict[str, bool], allow_remote_cloud: bool) -> tuple[int, int]:
    if len(raw) < 8:
        raise MediaValidationError("Image payload too small to carry valid header.", rule_id="MODERATION-IMAGE-HEADER")
    is_png = raw.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpeg = raw.startswith(b"\xff\xd8\xff")
    is_gif = raw.startswith(b"GIF87a") or raw.startswith(b"GIF89a")
    is_webp = len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    if not (is_png or is_jpeg or is_gif or is_webp):
        raise MediaValidationError("Image bytes failed magic-header verification.", rule_id="MODERATION-IMAGE-MAGIC")

    if is_png:
        if len(raw) < 24 or raw[12:16] != b"IHDR":
            raise MediaValidationError("Truncated or malformed PNG IHDR header.", rule_id="MODERATION-IMAGE-HEADER")
        w, h = struct.unpack(">II", raw[16:24])
        fmt = "PNG"
    elif is_jpeg:
        w, h = _extract_jpeg_dims(raw)
        fmt = "JPEG"
    elif is_gif:
        if len(raw) < 10:
            raise MediaValidationError("Truncated GIF header.", rule_id="MODERATION-IMAGE-HEADER")
        w, h = struct.unpack("<HH", raw[6:10])
        fmt = "GIF"
    else:
        w, h = _extract_webp_dims(raw)
        fmt = "WebP"

    if w <= 0 or h <= 0 or (w * h) > max_pixels:
        raise MediaValidationError(f"{fmt} image dimensions exceed safe pixel budget.", rule_id="MODERATION-IMAGE-PIXELS")

    if not caps["pillow"] and not allow_remote_cloud:
        raise MediaValidationError(
            "Image decoder (Pillow) is not installed; raster images fail closed before any local or cloud inspection.",
            rule_id="MODALITY-DEPENDENCY-MISSING",
            fail_closed=True,
        )
    return w, h


def _sandbox_pdf_extract_enabled() -> bool:
    return os.environ.get("AEGIS_SANDBOX_PDF_EXTRACT", "").strip().lower() in ("1", "true", "yes", "on")


def _sandbox_pdf_images_enabled() -> bool:
    return os.environ.get("AEGIS_SANDBOX_PDF_IMAGES", "").strip().lower() in ("1", "true", "yes", "on")


def _extract_document_content(
    raw: bytes,
    mime_type: Optional[str],
    max_doc_bytes: int,
    *,
    caps: Dict[str, bool],
    remaining_pixels: int,
    source_index: Optional[int],
) -> Tuple[str, List[SanitizedPacket]]:
    """Extract inspectable text (and, under the explicit opt-in, raster images) from documents."""
    mime_lower = (mime_type or "").strip().lower()
    if (is_pdf_document(raw) or mime_lower == "application/pdf") and _sandbox_pdf_extract_enabled():
        if len(raw) > max_doc_bytes:
            raise MediaValidationError(
                f"Text document exceeds {max_doc_bytes} byte moderation limit.",
                rule_id="MODERATION-MEDIA-SIZE-LIMIT",
                fail_closed=True,
            )
        try:
            content = extract_pdf_content_sandboxed(raw, max_bytes=max_doc_bytes, extract_images=_sandbox_pdf_images_enabled())
        except SandboxExtractionError as exc:
            raise MediaValidationError(
                str(exc),
                rule_id="MODALITY-DEPENDENCY-MISSING",
                fail_closed=True,
            ) from exc
        extracted_images: List[SanitizedPacket] = []
        # M-5 (2026-12-09 cyclic review): enforce the shared pixel budget
        # BEFORE each decode, decrementing per image. The previous shape verified
        # every image against the full budget and only reconciled the aggregate
        # afterwards, letting one small document force N large decodes before
        # the eventual rejection (budget-before-work invariant restored).
        pixel_budget = max(0, int(remaining_pixels))
        for name, data in content.images:
            # Extracted images pass through the exact same raster pipeline as
            # top-level image packets (magic, dimensions, single frame, Pillow
            # verify/load); any failure rejects the whole document.
            width, height = _verify_raster(data, None, pixel_budget, caps)
            pixel_budget -= width * height
            extracted_images.append(SanitizedPacket(
                modality="image",
                ref_kind="inline",
                mime_type=_raster_mime(data),
                raw_bytes=data,
                extracted_text="",
                source_index=source_index,
                image_pixels=width * height,
                image_width=width,
                image_height=height,
            ))
        return content.text, extracted_images
    return _extract_plain_document_text(raw, mime_type, max_doc_bytes), []


def _extract_plain_document_text(raw: bytes, mime_type: Optional[str], max_doc_bytes: int) -> str:
    mime_lower = (mime_type or "").strip().lower()
    is_binary_mime = mime_lower in _BINARY_DOC_MIMES or mime_lower.startswith("application/vnd.")
    header = raw.lstrip(b" \t\r\n\x0b\x0c")
    if header.startswith(b"\xef\xbb\xbf"):
        header = header[3:].lstrip(b" \t\r\n\x0b\x0c")
    is_binary_magic = is_pdf_document(raw) or any(header.startswith(magic) for magic in _BINARY_DOC_MAGICS)
    if is_binary_mime or is_binary_magic or b"\x00" in raw:
        raise MediaValidationError(
            "Binary document inspection requires an installed document extractor; failing closed.",
            rule_id="MODALITY-DEPENDENCY-MISSING",
            fail_closed=True,
        )
    if len(raw) > max_doc_bytes:
        raise MediaValidationError(
            f"Text document exceeds {max_doc_bytes} byte moderation limit.",
            rule_id="MODERATION-MEDIA-SIZE-LIMIT",
            fail_closed=True,
        )
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MediaValidationError(
            "Non-UTF-8 binary document cannot be inspected without an extractor; failing closed.",
            rule_id="MODALITY-DEPENDENCY-MISSING",
            fail_closed=True,
        ) from exc
    if not decoded.strip():
        raise MediaValidationError(
            "Document payload yielded no extractable text; failing closed.",
            rule_id="MODALITY-DEPENDENCY-MISSING",
            fail_closed=True,
        )
    return decoded


def _inspect_audio_or_video_bytes(modality: str, raw: bytes, caps: Dict[str, bool], allow_remote_cloud: bool) -> None:
    if len(raw) < 12:
        raise MediaValidationError(f"{modality.title()} payload too small to carry container header.", rule_id=f"MODERATION-{modality.upper()}-HEADER")
    if modality == "audio":
        valid = (raw[:4] == b"RIFF" and raw[8:12] == b"WAVE") or raw.startswith(b"ID3") or raw[:2] in (b"\xff\xfb", b"\xff\xf3") or raw.startswith(b"OggS") or raw.startswith(b"fLaC")
    else:
        valid = raw[4:8] == b"ftyp" or raw.startswith(b"\x1a\x45\xdf\xa3")
    if not valid:
        raise MediaValidationError(f"{modality.title()} container failed magic-header check.", rule_id=f"MODERATION-{modality.upper()}-MAGIC")

    if not allow_remote_cloud and not (caps["av"] and (modality != "audio" or caps["faster_whisper"])):
        raise MediaValidationError(
            f"Local {modality} decoder dependencies (PyAV/Whisper) are missing; failing closed for {modality}.",
            rule_id="MODALITY-DEPENDENCY-MISSING",
            fail_closed=True,
        )


_SUPPORTED_MODALITIES = frozenset({"text", "image", "audio", "video", "document"})


def sanitize_modality_packets(
    raw_packets: Any,
    *,
    media_cfg: Dict[str, Any],
    allow_remote_cloud: bool,
) -> List[SanitizedPacket]:
    if not raw_packets:
        return []
    if not isinstance(raw_packets, list) or len(raw_packets) > _MAX_SANITIZED_PACKETS:
        raise MediaValidationError("Media packet count exceeds the inspection budget.", rule_id="MODERATION-MEDIA-SIZE-LIMIT")
    # Probe at most once per media-bearing call. Each new call observes current
    # decoder availability; text and document paths do not need these decoders.
    caps: Dict[str, bool] = {}
    max_img_bytes = int(media_cfg.get("maxImageBytes", 20 * 1024 * 1024))
    max_img_pixels = int(media_cfg.get("maxImagePixels", 4096 * 4096))
    max_doc_bytes = int(media_cfg.get("maxDocumentBytes", _MAX_TEXT_DOCUMENT_BYTES))
    remaining_bytes = max(max_img_bytes, max_doc_bytes)
    remaining_pixels = max_img_pixels

    sanitized: List[SanitizedPacket] = []
    for idx, pkt in enumerate(raw_packets):
        if not isinstance(pkt, dict):
            raise MediaValidationError(f"Invalid modality packet at index {idx}.")
        modality = str(pkt.get("modality") or "")
        if modality not in _SUPPORTED_MODALITIES:
            raise MediaValidationError(f"Unsupported modality at index {idx}: {modality}", rule_id="MODERATION-MEDIA-INVALID")
        ref_kind = str(pkt.get("refKind") or "inline")
        raw_mime = pkt.get("mimeType")
        if raw_mime is not None and not isinstance(raw_mime, str):
            raise MediaValidationError(f"Invalid mimeType at index {idx}: expected string.", rule_id="MODERATION-MEDIA-INVALID")
        mime_type = raw_mime.strip().lower() or None if isinstance(raw_mime, str) else None
        src_idx = pkt.get("sourceIndex")

        if modality == "text":
            inline_text = str(pkt.get("inlineData") or "")
            remaining_bytes -= len(inline_text.encode("utf-8"))
            if remaining_bytes < 0 or len(sanitized) >= _MAX_SANITIZED_PACKETS:
                raise MediaValidationError("Media packets exceed the shared inspection budget.", rule_id="MODERATION-MEDIA-SIZE-LIMIT")
            sanitized.append(SanitizedPacket(
                modality="text",
                ref_kind=ref_kind,
                inline_text=inline_text,
                source_index=src_idx if isinstance(src_idx, int) else None,
            ))
            continue

        if ref_kind != "inline":
            raise MediaValidationError(f"Unsupported modality refKind: {ref_kind}")

        inline_data = pkt.get("inlineData")
        if not isinstance(inline_data, str) or not inline_data.strip():
            raise MediaValidationError(f"Empty {modality} inline payload at index {idx}.")
        if inline_data.strip().startswith("data:"):
            data_header = inline_data.strip().split(",", 1)[0]
            match = re.fullmatch(r"data:([^;,]+);base64", data_header, re.IGNORECASE)
            if match is None or (mime_type is not None and mime_type != match.group(1).lower()):
                raise MediaValidationError("Data URL MIME does not match its packet.", rule_id="MODERATION-IMAGE-MAGIC")
            mime_type = match.group(1).lower()
        decode_limit = min(remaining_bytes, max_doc_bytes if modality == "document" else max_img_bytes)
        raw_bytes = _decode_inline_bytes(inline_data, decode_limit)
        remaining_bytes -= len(raw_bytes)

        extracted_text = ""
        embedded_images: List[SanitizedPacket] = []
        image_pixels = 0
        width = height = 0
        if modality == "image":
            if not caps:
                caps = probe_optional_decoders()
            if mime_type == "image/svg+xml" or (mime_type is None and raw_bytes.lstrip().startswith(b"<")):
                mime_type = "image/svg+xml"
                extracted_text, embedded_images = _check_svg_safe(
                    raw_bytes,
                    max_image_bytes=remaining_bytes,
                    max_image_pixels=remaining_pixels,
                    caps=caps,
                    source_index=src_idx if isinstance(src_idx, int) else None,
                    max_embedded_packets=_MAX_SANITIZED_PACKETS - len(sanitized) - 1,
                )
            else:
                width, height = _verify_raster(raw_bytes, mime_type, remaining_pixels, caps)
                mime_type = _raster_mime(raw_bytes)
                image_pixels = width * height
        elif modality in ("audio", "video"):
            if not caps:
                caps = probe_optional_decoders()
            _inspect_audio_or_video_bytes(modality, raw_bytes, caps, allow_remote_cloud)
        elif modality == "document":
            # Only the PDF image-extraction path needs decoder capabilities; plain
            # text documents must not pay a decoder probe.
            if not caps and is_pdf_document(raw_bytes) and _sandbox_pdf_extract_enabled() and _sandbox_pdf_images_enabled():
                caps = probe_optional_decoders()
            extracted_text, doc_images = _extract_document_content(
                raw_bytes,
                mime_type,
                max_doc_bytes,
                caps=caps,
                remaining_pixels=remaining_pixels,
                source_index=src_idx if isinstance(src_idx, int) else None,
            )
            embedded_images.extend(doc_images)

        remaining_bytes -= sum(len(pkt.raw_bytes or b"") for pkt in embedded_images)
        remaining_pixels -= image_pixels + sum(pkt.image_pixels for pkt in embedded_images)
        if remaining_bytes < 0 or remaining_pixels < 0 or len(sanitized) + 1 + len(embedded_images) > _MAX_SANITIZED_PACKETS:
            raise MediaValidationError("Expanded media packets exceed the shared inspection budget.", rule_id="MODERATION-MEDIA-SIZE-LIMIT")
        sanitized.append(SanitizedPacket(
            modality=modality,
            ref_kind=ref_kind,
            mime_type=mime_type,
            raw_bytes=raw_bytes,
            extracted_text=extracted_text,
            source_index=src_idx if isinstance(src_idx, int) else None,
            image_pixels=image_pixels,
            image_width=width,
            image_height=height,
        ))
        sanitized.extend(embedded_images)
    return sanitized
