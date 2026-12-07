# AegisCore Inbound PQC Reverse-Proxy Templates

The AegisCore HTTP gateway (`127.0.0.1:18800`) binds strictly to loopback by default. For cross-host production access, place Caddy or Nginx in front of the gateway—**never** expose the WebUI console (`127.0.0.1:18897`, keep it local or over an SSH tunnel).

## Prerequisites

- **Caddy**: `>= 2.10` (built with Go `>= 1.24`, supporting `curves x25519mlkem768`).
- **Nginx**: built against **OpenSSL `>= 3.5`** (supporting `ssl_ecdh_curve X25519MLKEM768;`).

## Certificate Guidance (ML-DSA Migration)

- Do not provision new RSA or standalone ECC server certificates where your PKI and calling SDKs support **ML-DSA-65** (`id-ml-dsa-65`).
- If an external CA or legacy client trust store blocks immediate `ML-DSA` adoption, isolate that external compatibility boundary behind the reverse proxy, document the blocker, and plan a dual-chain transition without downgrading TLS 1.3 `X25519MLKEM768` key exchange.

## Verification (Positive + Anti-Downgrade)

Use OpenSSL `>= 3.5` to verify both hybrid PQC negotiation and strict rejection of classical-only handshakes:

```bash
# 1) Must succeed with TLSv1.3 and X25519MLKEM768
openssl s_client -connect aegis.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null

# 2) Must FAIL handshake (proves no silent downgrade to classical X25519)
openssl s_client -connect aegis.example.com:443 -tls1_3 -groups X25519 </dev/null
```

Validate the Caddy template syntax without starting a listener:

```bash
caddy adapt --config deploy/reverse-proxy/Caddyfile.aegis-core --adapter caddyfile >/dev/null
```
