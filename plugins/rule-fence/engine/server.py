# SPDX-License-Identifier: AGPL-3.0-only
"""Loopback HTTP worker for the out-of-process AegisCore rule-fence engine."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from .detector import evaluate_fence, validate_regex_patterns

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


class FenceHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler):
        if not is_loopback_host(address[0]):
            raise ValueError("Rule-fence service must bind strictly to a loopback address.")
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self._concurrency_sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(address, handler)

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
    packets = inspect_req.get("modalityPackets")
    parts = []
    if isinstance(packets, list):
        for pkt in packets:
            if isinstance(pkt, dict) and pkt.get("modality") == "text" and isinstance(pkt.get("inlineData"), str):
                parts.append(pkt["inlineData"])
    if parts:
        return "\n".join(parts)
    payload = inspect_req.get("payload")
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        if isinstance(payload.get("text"), str):
            return payload["text"]
        return json.dumps(payload, ensure_ascii=False)
    return ""


def _make_handler():
    class FenceHandler(BaseHTTPRequestHandler):
        server_version = "AegisRuleFence/1.0"
        timeout = REQUEST_TIMEOUT_SEC

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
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
                resp: Dict[str, Any] = {"status": "ok", "engine": "rule-fence", "protocolVersion": 2}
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
            route = self.path.split("?", 1)[0]
            if route not in ("/api/inspect", "/api/validate-regex"):
                self._send_json(404, {"error": "not_found"})
                return
            if not self._authorize():
                self._send_json(401, {"error": "unauthorized"})
                return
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
            result = evaluate_fence(text, stage=stage, config=cfg_obj, request_id=request_id)
            self._send_json(200, result)

    return FenceHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AegisCore Out-of-Process Rule-Fence Engine")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host")
    parser.add_argument("--port", type=int, default=0, help="Loopback bind port")
    args = parser.parse_args(argv)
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
