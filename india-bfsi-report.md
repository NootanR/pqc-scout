# PQC & Cryptographic Readiness Report

- **Reachable Endpoints:** 46
- **Hybrid PQ-TLS (`MLKEM`):** 23
- **Classical-Only KEX (`HIGH` risk):** 23
- **CERT-In `CIAD-2026-0063` P-256 Chain Warnings:** 8
- **RSA-2048 Leaf Certificates:** 37

| Target | Key Exchange | Cert Key | Expires | Risk | CERT-In P256 |
|---|---|---|---|---|---|
| `rbi.org.in` | `X25519MLKEM768` | `RSA-2048` | 2027-04-23 | **MEDIUM** | OK |
| `www.cdslindia.com` | `X25519MLKEM768` | `RSA-4096` | 2027-03-14 | **MEDIUM** | OK |
| `bseindia.com` | `X25519MLKEM768` | `ECDSA-256` | 2027-05-20 | **MEDIUM** | WARN |
| `npci.org.in` | `X25519MLKEM768` | `ECDSA-256` | 2027-06-20 | **MEDIUM** | WARN |
| `nseindia.com` | `X25519MLKEM768` | `ECDSA-256` | 2027-05-06 | **MEDIUM** | WARN |
| `sbi.bank.in` | `CurveP384` | `RSA-2048` | 2027-02-28 | **HIGH** | OK |
| `sebi.gov.in` | `CurveP384` | `RSA-2048` | 2027-01-15 | **HIGH** | OK |
| `sbi.co.in` | `CurveP384` | `RSA-2048` | 2026-12-31 | **HIGH** | OK |
| `irdai.gov.in` | `X25519MLKEM768` | `RSA-2048` | 2027-02-15 | **MEDIUM** | OK |
| `unionbankofindia.bank.in` | `CurveP384` | `RSA-2048` | 2027-03-26 | **HIGH** | OK |
| `canarabank.com` | `X25519MLKEM768` | `RSA-2048` | 2027-04-15 | **MEDIUM** | OK |
| `bankofindia.co.in` | `X25519MLKEM768` | `RSA-2048` | 2027-03-10 | **MEDIUM** | OK |
| `pnb.bank.in` | `CurveP384` | `RSA-2048` | 2027-02-18 | **HIGH** | OK |
| `centralbank.bank.in` | `CurveP384` | `RSA-2048` | 2027-04-25 | **HIGH** | OK |
| `hdfc.bank.in` | `X25519MLKEM768` | `RSA-2048` | 2027-01-15 | **MEDIUM** | OK |
| `bankofbaroda.in` | `CurveP384` | `RSA-2048` | 2027-01-09 | **HIGH** | OK |
| `axis.bank.in` | `CurveP384` | `RSA-2048` | 2027-07-03 | **HIGH** | OK |
| `icici.bank.in` | `CurveP384` | `RSA-2048` | 2027-03-28 | **HIGH** | OK |
| `indusind.bank.in` | `X25519MLKEM768` | `RSA-2048` | 2027-01-25 | **MEDIUM** | OK |
| `bandhanbank.com` | `CurveP256` | `RSA-2048` | 2027-05-08 | **HIGH** | OK |
| `federal.bank.in` | `CurveP384` | `RSA-2048` | 2027-04-25 | **HIGH** | OK |
| `southindianbank.com` | `X25519MLKEM768` | `RSA-2048` | 2027-02-18 | **MEDIUM** | OK |
| `idfcfirst.bank.in` | `X25519MLKEM768` | `ECDSA-256` | 2027-04-11 | **MEDIUM** | WARN |
| `ucobank.com` | `X25519MLKEM768` | `RSA-2048` | 2027-06-11 | **MEDIUM** | OK |
| `rblbank.com` | `X25519MLKEM768` | `ECDSA-256` | 2027-03-20 | **MEDIUM** | WARN |
| `iob.in` | `X25519MLKEM768` | `RSA-2048` | 2027-04-18 | **MEDIUM** | OK |
| `yesbank.in` | `X25519MLKEM768` | `ECDSA-256` | 2027-02-08 | **MEDIUM** | WARN |
| `csb.bank.in` | `CurveP384` | `RSA-2048` | 2027-04-09 | **HIGH** | OK |
| `dcbbank.com` | `CurveP384` | `RSA-2048` | 2027-03-25 | **HIGH** | OK |
| `idbi.com` | `CurveP384` | `RSA-2048` | 2027-03-25 | **HIGH** | OK |
| `aubank.in` | `X25519MLKEM768` | `ECDSA-256` | 2027-02-27 | **MEDIUM** | WARN |
| `dhanbank.com` | `X25519MLKEM768` | `RSA-2048` | 2027-02-15 | **MEDIUM** | OK |
| `www.karnatakabank.bank.in` | `X25519MLKEM768` | `RSA-2048` | 2027-05-09 | **MEDIUM** | OK |
| `jkbank.com` | `CurveP384` | `RSA-2048` | 2027-05-08 | **HIGH** | OK |
| `equitasbank.com` | `X25519MLKEM768` | `RSA-2048` | 2027-06-14 | **MEDIUM** | OK |
| `ujjivansfb.in` | `CurveP256` | `RSA-2048` | 2027-04-03 | **HIGH** | OK |
| `airtel.in` | `CurveP384` | `RSA-2048` | 2027-06-02 | **HIGH** | OK |
| `kvb.bank.in` | `X25519MLKEM768` | `RSA-2048` | 2027-04-16 | **MEDIUM** | OK |
| `nabard.org` | `CurveP384` | `RSA-2048` | 2027-06-24 | **HIGH** | OK |
| `tmb.in` | `X25519MLKEM768` | `RSA-2048` | 2027-06-09 | **MEDIUM** | OK |
| `finobank.com` | `CurveP256` | `RSA-2048` | 2027-03-25 | **HIGH** | OK |
| `eximbankindia.in` | `CurveP384` | `RSA-2048` | 2027-03-05 | **HIGH** | OK |
| `sidbi.in` | `CurveP384` | `RSA-2048` | 2027-05-10 | **HIGH** | OK |
| `indianbank.in` | `CurveP384` | `RSA-2048` | 2027-04-03 | **HIGH** | OK |
| `nhb.org.in` | `X25519MLKEM768` | `ECDSA-256` | 2027-02-06 | **MEDIUM** | WARN |
| `kotak.bank.in` | `CurveP256` | `RSA-2048` | 2027-04-29 | **HIGH** | OK |
