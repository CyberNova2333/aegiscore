# SPDX-License-Identifier: AGPL-3.0-only
"""Loopback HTTP server for the out-of-process Aegis multimodal LLM moderation engine."""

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

from .backends.cloud_aliyun import aliyun_cloud_capabilities
from .media_sanitizer import probe_optional_decoders
from .router import evaluate_inspection, get_shadow_stats

MAX_BODY_BYTES = 48 * 1024 * 1024
MAX_CONCURRENT_REQUESTS = 64
REQUEST_SOCKET_TIMEOUT_SEC = 15.0
SERVICE_TOKEN = os.environ.pop("AEGIS_MODERATION_SERVICE_TOKEN", "") or ""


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


class ModerationHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, address, handler, *, max_concurrent: int = MAX_CONCURRENT_REQUESTS):
        if not is_loopback_host(address[0]):
            raise ValueError("LLM moderation service must bind strictly to a loopback address.")
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self._concurrency_sem = threading.BoundedSemaphore(max(1, int(max_concurrent)))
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
                body = b'{"error":"server_busy"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Content-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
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


def _make_handler():
    class ModerationRequestHandler(BaseHTTPRequestHandler):
        server_version = "AegisModeration/2.0"
        timeout = REQUEST_SOCKET_TIMEOUT_SEC

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            self._last_status = code
            # Escape JSON string code points so every valid JSON envelope remains serializable.
            raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _authorize_post(self) -> bool:
            if not SERVICE_TOKEN:
                return False
            token = self.headers.get("X-Aegis-Service-Token", "")
            return bool(token) and hmac.compare_digest(token.encode("utf-8"), SERVICE_TOKEN.encode("utf-8"))

        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] == "/api/status":
                resp: Dict[str, Any] = {
                    "status": "ok",
                    "protocolVersion": 2,
                }
                if self._authorize_post():
                    resp.update({
                        "decoders": probe_optional_decoders(),
                        "cloudCapabilities": {"aliyun-green": aliyun_cloud_capabilities()},
                        "shadowTelemetry": get_shadow_stats(),
                        "metrics": self.server.get_metrics(),
                    })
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
            if self.path.split("?", 1)[0] != "/api/inspect":
                self._send_json(404, {"error": "not_found"})
                return
            if not self._authorize_post():
                self._send_json(401, {"error": "unauthorized"})
                return
            self._last_status = 500
            started = self.server.begin_post()
            had_error = False
            try:
                try:
                    content_len = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                if content_len <= 0 or content_len > MAX_BODY_BYTES:
                    self._send_json(413, {"error": "payload_too_large"})
                    return
                try:
                    raw_body = self.rfile.read(content_len)
                except (TimeoutError, socket.timeout, OSError):
                    self.close_connection = True
                    return
                if len(raw_body) != content_len:
                    self._send_json(400, {"error": "truncated_body"})
                    return
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "invalid_json"})
                    return
                if not isinstance(body, dict) or not isinstance(body.get("request"), dict) or not isinstance(body.get("config"), dict):
                    self._send_json(400, {"error": "invalid_inspect_envelope"})
                    return

                try:
                    result = evaluate_inspection(
                        inspect_request=body["request"],
                        config=body["config"],
                        auth=body.get("auth") if isinstance(body.get("auth"), dict) else None,
                        network_policy=body.get("networkPolicy"),
                    )
                except Exception:
                    had_error = True
                    req_obj = body["request"]
                    raw_stage = req_obj.get("stage")
                    safe_stage = raw_stage if raw_stage in (
                        "input", "output", "combined", "stream_start", "stream_chunk", "stream_end"
                    ) else "input"
                    raw_req_id = req_obj.get("requestId")
                    verdict: Dict[str, Any] = {
                        "protocolVersion": 2,
                        "decision": "block",
                        "categories": ["moderation.fail_closed"],
                        "ruleId": "MODERATION-INTERNAL-ERROR",
                        "reason": "Moderation engine encountered an internal error (fail-closed).",
                        "failClosed": True,
                        "score": 0.99,
                    }
                    if isinstance(raw_req_id, str) and raw_req_id:
                        verdict["requestId"] = raw_req_id[:128]
                    self._send_json(200, {
                        "verdict": verdict,
                        "telemetry": {
                            "stage": safe_stage,
                            "engineUsed": "fail-closed",
                            "fallbackUsed": False,
                            "canaryUsed": False,
                            "provider": "none",
                        },
                    })
                    return
                finally:
                    if isinstance(body.get("auth"), dict):
                        body["auth"].clear()

                self._send_json(200, result)
            except BaseException:
                had_error = True
                raise
            finally:
                self.server.end_post(started, error=had_error or self._last_status >= 400)

    return ModerationRequestHandler


def main(argv: list[str] | None = None) -> int:
    if not SERVICE_TOKEN:
        print("AEGIS_ERROR missing service token", file=sys.stderr, flush=True)
        return 2

    parser = argparse.ArgumentParser(description="Aegis Out-of-Process LLM Content Moderation Engine")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host")
    parser.add_argument("--port", type=int, default=0, help="Loopback bind port (0 for ephemeral)")
    args = parser.parse_args(argv)

    if not is_loopback_host(args.host):
        raise SystemExit("Refusing non-loopback bind host.")

    httpd = ModerationHTTPServer((args.host, args.port), _make_handler())
    if hasattr(signal, "SIGTERM"):
        def _handle_sigterm(_signum, _frame):
            threading.Thread(target=httpd.shutdown, daemon=True).start()
        try:
            signal.signal(signal.SIGTERM, _handle_sigterm)
        except (ValueError, OSError):
            pass

    print("AEGIS_READY " + json.dumps({"port": httpd.server_port, "host": args.host}, ensure_ascii=False), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
