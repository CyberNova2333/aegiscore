# SPDX-License-Identifier: AGPL-3.0-only
"""Loopback HTTP worker for the out-of-process Aegis rule-fence engine."""

from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import ipaddress
import json
import math
import os
import signal
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Tuple

try:
    import resource
except ImportError:
    resource = None

from .detector import validate_regex_patterns
from .regex_sandbox import evaluate_fence_guarded

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_CONCURRENT_REQUESTS = 64
MAX_VALIDATE_PATTERNS = 256
REQUEST_TIMEOUT_SEC = 15.0
SERVICE_TOKEN = os.environ.pop("AEGIS_FENCE_SERVICE_TOKEN", "") or ""


def is_loopback_host(host: str) -> bool:
    cleaned = (host or "").strip().lower().strip("[]")
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _read_rss_bytes() -> Tuple[int, int]:
    peak_rss = 0
    if resource is not None:
        try:
            raw = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            if raw > 0:
                peak_rss = raw if sys.platform == "darwin" else raw * 1024
        except OSError:
            peak_rss = 0
    rss = peak_rss
    try:
        with open("/proc/self/statm", "r", encoding="utf-8") as fh:
            parts = fh.read().split()
        if len(parts) >= 2:
            pages = int(parts[1])
            page_size = os.sysconf("SC_PAGE_SIZE")
            if pages > 0 and page_size > 0:
                rss = pages * page_size
    except (OSError, ValueError):
        pass
    return rss, peak_rss


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(math.ceil(pct * len(ordered))) - 1))
    return round(ordered[idx], 3)


class FenceHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True

    def __init__(self, address, handler):
        if not is_loopback_host(address[0]):
            raise ValueError("Rule-fence service must bind strictly to a loopback address.")
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self._concurrency_sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        self._started_at = time.monotonic()
        self._metrics_lock = threading.Lock()
        self._in_flight = 0
        self._requests_total = 0
        self._errors_total = 0
        self._latencies_ms: collections.deque[float] = collections.deque(maxlen=256)
        super().__init__(address, handler)

    def begin_post(self) -> float:
        with self._metrics_lock:
            self._in_flight += 1
            self._requests_total += 1
        return time.monotonic()

    def end_post(self, started: float, *, error: bool = False) -> None:
        elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
        with self._metrics_lock:
            self._in_flight = max(0, self._in_flight - 1)
            if error:
                self._errors_total += 1
            self._latencies_ms.append(elapsed_ms)

    def get_metrics(self) -> Dict[str, Any]:
        rss_bytes, peak_rss_bytes = _read_rss_bytes()
        with self._metrics_lock:
            latencies = list(self._latencies_ms)
            in_flight = self._in_flight
            requests_total = self._requests_total
            errors_total = self._errors_total
        return {
            "pid": os.getpid(),
            "uptimeSec": round(max(0.0, time.monotonic() - self._started_at), 3),
            "rssBytes": rss_bytes,
            "peakRssBytes": peak_rss_bytes,
            "inFlight": in_flight,
            "requestsTotal": requests_total,
            "errorsTotal": errors_total,
            "p50LatencyMs": _percentile(latencies, 0.50),
            "p95LatencyMs": _percentile(latencies, 0.95),
        }

    def process_request(self, request, client_address):
        if not self._concurrency_sem.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                body = b'{"error":"too_many_concurrent_requests"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                request.sendall(resp)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._concurrency_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_sem.release()


def _extract_text(inspect_req: Dict[str, Any]) -> str:
    # Traverse only textual fields in the recognized request/message shapes.
    # A media packet must never erase captions, and base64 is never prose.
    parts = []
    seen_text = set()
    pending = [inspect_req]
    has_media = False
    saw_text_field = False
    visited = 0
    while pending:
        value = pending.pop()
        visited += 1
        if visited > 4096:
            raise ValueError("structured_text_budget")
        if isinstance(value, str):
            saw_text_field = True
            if value and value not in seen_text:
                parts.append(value)
                seen_text.add(value)
        elif isinstance(value, list):
            pending.extend(reversed(value))
        elif isinstance(value, dict):
            modality = value.get("modality")
            part_type = value.get("type")
            if modality in ("image", "audio", "video", "document") or part_type in (
                    "image", "image_url", "audio", "input_audio", "video", "video_url", "document", "file"):
                has_media = True
            if modality == "text" and isinstance(value.get("inlineData"), str):
                pending.append(value["inlineData"])
            # Traverse the recognized text-bearing fields, including tool
            # arguments, reasoning and refusal/annotation text. Metadata and
            # binary fields stay out of the text corpus.
            textual_keys = (
                "payload", "messages", "content", "choices", "message",
                "modalityPackets", "text", "tool_calls", "function_call",
                "function", "arguments", "name", "reasoning_content",
                "reasoning", "reasoning_details", "refusal", "annotations",
                "extractedText",
            )
            for key in textual_keys:
                child = value.get(key)
                if key in ("data", "rawBytes"):
                    continue
                if key == "inlineData" and modality != "text":
                    has_media = True
                    continue
                if isinstance(child, (str, list, dict)):
                    pending.append(child)
    if parts:
        return "\n".join(parts)
    if has_media or saw_text_field:
        return ""
    payload = inspect_req.get("payload")
    return json.dumps(payload, ensure_ascii=False) if isinstance(payload, dict) else ""


def _make_handler():
    class FenceHandler(BaseHTTPRequestHandler):
        server_version = "AegisRuleFence/1.0"
        timeout = REQUEST_TIMEOUT_SEC

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            self._last_status = code
            # JSON escapes preserve every code point, including lone UTF-16
            # surrogates accepted by JSON parsers, without breaking the socket.
            raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _authorize(self) -> bool:
            if not SERVICE_TOKEN:
                return False
            token = self.headers.get("X-Aegis-Service-Token", "")
            return bool(token) and hmac.compare_digest(token.encode("utf-8"), SERVICE_TOKEN.encode("utf-8"))

        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] == "/api/status":
                resp: Dict[str, Any] = {
                    "status": "ok",
                    "engine": "rule-fence",
                    "protocolVersion": 2,
                }
                if self._authorize():
                    resp["metrics"] = self.server.get_metrics()
                challenge = self.headers.get("X-Aegis-Challenge", "")
                if challenge and SERVICE_TOKEN and len(challenge) <= 128:
                    resp["token_proof"] = hmac.new(
                        SERVICE_TOKEN.encode("utf-8"),
                        f"status:{challenge}".encode("utf-8"),
                        hashlib.sha256,
                    ).hexdigest()
                self._send_json(200, resp)
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            self._last_status = 500
            started = None
            had_error = False
            try:
                route = self.path.split("?", 1)[0]
                if route not in ("/api/inspect", "/api/validate-regex"):
                    self._send_json(404, {"error": "not_found"})
                    return
                if not self._authorize():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                started = self.server.begin_post()
                try:
                    content_len = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                if content_len <= 0 or content_len > MAX_BODY_BYTES:
                    self._send_json(413, {"error": "payload_too_large"})
                    return
                try:
                    raw_bytes = self.rfile.read(content_len)
                    body = json.loads(raw_bytes.decode("utf-8"))
                except (TimeoutError, socket.timeout, OSError):
                    self.close_connection = True
                    return
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "invalid_json"})
                    return
                if not isinstance(body, dict):
                    self._send_json(400, {"error": "invalid_body"})
                    return

                if route == "/api/validate-regex":
                    patterns = body.get("patterns")
                    if not isinstance(patterns, list):
                        self._send_json(400, {"error": "patterns must be a list"})
                        return
                    if len(patterns) > MAX_VALIDATE_PATTERNS:
                        self._send_json(400, {"error": f"patterns cannot exceed {MAX_VALIDATE_PATTERNS} entries"})
                        return
                    ok, err = validate_regex_patterns(patterns)
                    self._send_json(200 if ok else 400, {"ok": ok, **({"error": err} if err else {})})
                    return

                req_obj = body.get("request")
                cfg_obj = body.get("config")
                if not isinstance(req_obj, dict) or not isinstance(cfg_obj, dict):
                    self._send_json(400, {"error": "invalid_inspect_envelope"})
                    return

                text = _extract_text(req_obj)
                stage = str(req_obj.get("stage") or "input")
                request_id = str(req_obj.get("requestId") or "")
                result = evaluate_fence_guarded(text, stage=stage, config=cfg_obj, request_id=request_id)
                self._send_json(200, result)
            except BaseException:
                had_error = True
                raise
            finally:
                if started is not None:
                    self.server.end_post(started, error=had_error or self._last_status >= 400)

    return FenceHandler


def main(argv: list[str] | None = None) -> int:
    if not SERVICE_TOKEN:
        print("AEGIS_ERROR missing service token", file=sys.stderr, flush=True)
        return 2

    parser = argparse.ArgumentParser(description="Aegis Out-of-Process Rule-Fence Engine")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host")
    parser.add_argument("--port", type=int, default=0, help="Loopback bind port")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        raise SystemExit("Port must be between 0 and 65535.")
    if not is_loopback_host(args.host):
        raise SystemExit("Refusing non-loopback bind host.")
    httpd = FenceHTTPServer((args.host, args.port), _make_handler())
    if hasattr(signal, "SIGTERM"):
        def _handle_sigterm(_signum, _frame):
            threading.Thread(target=httpd.shutdown, daemon=True).start()
        try:
            signal.signal(signal.SIGTERM, _handle_sigterm)
        except (ValueError, OSError):
            pass
    print("AEGIS_FENCE_READY " + json.dumps({"port": httpd.server_port, "host": args.host}, ensure_ascii=False), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
