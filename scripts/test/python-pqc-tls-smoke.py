#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Real loopback TLS 1.3 X25519MLKEM768 handshake and classical X25519 anti-downgrade check for net_guard.py."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "plugins" / "llm-guard" / "engine"))

from net_guard import create_outbound_tls_context  # noqa: E402


def _generate_ml_dsa_65_cert(cert_path: Path, key_path: Path) -> None:
    """Create a temporary self-signed ML-DSA-65 cert/key pair without RSA or standalone ECC."""
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        res = subprocess.run(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "ML-DSA-65",
                "-nodes",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and cert_path.is_file() and key_path.is_file():
            return

    node_bin = shutil.which("node")
    if node_bin:
        js = r"""
const crypto = require("node:crypto");
const fs = require("node:fs");
const [certOut, keyOut] = process.argv.slice(1);
const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
const spki = publicKey.export({ type: "spki", format: "der" });
const pkcs8 = privateKey.export({ type: "pkcs8", format: "pem" });
const derLen = n => {
  if (n < 128) return Buffer.from([n]);
  const b = [];
  for (let x = n; x > 0; x >>= 8) b.unshift(x & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
};
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
};
const utc = d => {
  const p = n => String(n).padStart(2, "0");
  return Buffer.from(`${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`);
};
const algId = tlv(0x30, Buffer.from("0609608648016503040312", "hex"));
const name = tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from("0603550403", "hex"), tlv(0x0c, Buffer.from("localhost")))));
const now = Date.now();
const validity = tlv(0x30, tlv(0x17, utc(new Date(now - 60000))), tlv(0x17, utc(new Date(now + 86400000))));
const sanVal = tlv(0x30, tlv(0x82, Buffer.from("localhost")), tlv(0x87, Buffer.from([127, 0, 0, 1])));
const sanExt = tlv(0x30, Buffer.from("0603551d11", "hex"), tlv(0x04, sanVal));
const bcExt = tlv(0x30, Buffer.from("0603551d13", "hex"), Buffer.from("0101ff", "hex"), tlv(0x04, tlv(0x30, Buffer.from("0101ff", "hex"))));
const tbs = tlv(0x30, tlv(0xa0, tlv(0x02, Buffer.from([2]))), tlv(0x02, Buffer.from([1])), algId, name, validity, name, spki, tlv(0xa3, tlv(0x30, bcExt, sanExt)));
const sig = crypto.sign(null, tbs, privateKey);
const der = tlv(0x30, tbs, algId, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
const pem = `-----BEGIN CERTIFICATE-----\n${der.toString("base64").match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;
fs.writeFileSync(certOut, pem, "utf8");
fs.writeFileSync(keyOut, pkcs8, { encoding: "utf8", mode: 0o600 });
"""
        res = subprocess.run([node_bin, "-e", js, str(cert_path), str(key_path)], capture_output=True, text=True, check=False)
        if res.returncode == 0 and cert_path.is_file() and key_path.is_file():
            return

    raise RuntimeError("Neither OpenSSL >= 3.5 ML-DSA-65 nor Node.js >= 24 was available to generate test certificate.")


class _SingleShotTlsServer:
    def __init__(self, cert_path: Path, key_path: Path, ecdh_group: str) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.set_groups(ecdh_group)
        self._ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(5.0)
        self.port = int(self._sock.getsockname()[1])
        self.negotiated_version = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            with conn:
                try:
                    with self._ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(5.0)
                        self.negotiated_version = tls_conn.version()
                        _ = tls_conn.recv(4096)
                        body = b"pqc-python-ok"
                        resp = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/plain\r\n"
                            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                            + body
                        )
                        tls_conn.sendall(resp)
                except ssl.SSLError:
                    pass
                except OSError:
                    pass

    def __enter__(self) -> "_SingleShotTlsServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aegis-py-pqc-") as tmp:
        cert_path = Path(tmp) / "cert.pem"
        key_path = Path(tmp) / "key.pem"
        _generate_ml_dsa_65_cert(cert_path, key_path)

        # 1. Verify PQC handshake succeeds over TLS 1.3 + X25519MLKEM768
        with _SingleShotTlsServer(cert_path, key_path, "X25519MLKEM768") as pqc_srv:
            ctx = create_outbound_tls_context()
            ctx.load_verify_locations(cafile=str(cert_path))
            conn = http.client.HTTPSConnection("127.0.0.1", pqc_srv.port, context=ctx, timeout=5.0)
            try:
                conn.request("GET", "/", headers={"Host": "localhost"})
                resp = conn.getresponse()
                proto = conn.sock.version() if conn.sock else None
                body = resp.read().decode("utf-8")
            finally:
                conn.close()
            if resp.status != 200 or body != "pqc-python-ok" or (proto or pqc_srv.negotiated_version) != "TLSv1.3":
                raise AssertionError(
                    f"Unexpected PQC HTTPS result: status={resp.status}, proto={proto or pqc_srv.negotiated_version}, body={body!r}"
                )

        # 2. Verify classical-only X25519 server is rejected (zero silent downgrade)
        with _SingleShotTlsServer(cert_path, key_path, "X25519") as classical_srv:
            ctx = create_outbound_tls_context()
            ctx.load_verify_locations(cafile=str(cert_path))
            conn = http.client.HTTPSConnection("127.0.0.1", classical_srv.port, context=ctx, timeout=5.0)
            try:
                conn.request("GET", "/", headers={"Host": "localhost"})
                _ = conn.getresponse()
            except (ssl.SSLError, OSError):
                pass
            else:
                raise AssertionError("Expected handshake rejection against classical-only X25519 server.")
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        print(json.dumps({
            "ok": True,
            "python": sys.version.split()[0],
            "openssl": ssl.OPENSSL_VERSION,
            "group": "X25519MLKEM768",
            "classicalDowngradeRejected": True,
        }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
