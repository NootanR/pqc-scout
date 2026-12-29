# pqc-scout

Open-source **Post-Quantum Cryptography (PQC) discovery & CI/CD policy gate** built in Go (standard library only). Scans live TLS endpoints and source codebases, detects hybrid `X25519MLKEM768` key exchange, and exports an **OWASP CycloneDX 1.6 CBOM**.

Includes **`pqc-proxy`**, a lightweight sidecar reverse proxy that terminates hybrid PQ-TLS in front of legacy HTTP backends with zero application code changes.

## Features
- **Live TLS & Hybrid KEX Detection:** Identifies `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` vs. classical `CurveP384`/`CurveP256`.
- **OWASP CycloneDX 1.6 CBOM:** Outputs audit-ready JSON aligned with CERT-In `CIAD-2026-0063` and RBI Q-SAFE inventory guidance.
- **Concurrent Batch Scanning:** Scan dozens of domains in seconds via `--file` and `--workers`.
- **CI/CD Policy Gating:** Exit with code `1` on classical-only (`HIGH` risk) endpoints using `--fail-on-high`.
- **Static Code Scanning:** Detect classical RSA, ECDSA/ECC, MD5, and SHA-1 usage via `--dir`.
- **Sidecar Proxy (`cmd/proxy`):** Upgrade legacy HTTP APIs to hybrid PQ-TLS immediately.

## Quick Start

### 1. Scan a single endpoint
```bash
go run . --target hdfc.bank.in --out hdfc-cbom.json
