# 05 · TLS Certificate Monitor

Checks the TLS health of hosts you list: certificate expiry, chain and hostname validity, negotiated protocol and cipher, and whether the server still accepts deprecated **TLS 1.0 / 1.1**. Expired certificates are a classic, avoidable outage and a security smell.

## Usage
```bash
python3 tls_check.py --host example.com
python3 tls_check.py --file domains.example.txt --warn-days 30 --crit-days 7
python3 tls_check.py --file domains.txt --json --no-legacy-probe
```
Exit codes: `0` all OK · `1` warnings · `2` critical/errors, which makes it cron- and CI-friendly (for example, run it daily from a GitHub Action against your own domains).

## Status levels
| Level | Triggered by |
|---|---|
| CRITICAL | expired / ≤7 days left, failed verification, weak cipher, deprecated negotiated version, connection error |
| WARNING | ≤30 days left, server still accepts TLS 1.0/1.1 |
| OK | none of the above |

## Tests
```bash
python3 -m unittest discover -s tests -v
```
Includes a local TLS server with a self-signed certificate (needs the `openssl` CLI; skipped if missing) to prove untrusted certs are caught without touching the internet.

## Skills demonstrated
PKI/TLS fundamentals, Python `ssl`/`socket`, monitoring and alerting design, pure-function analysis for testability.

> Only scan hosts you own or are authorized to test. `domains.example.txt` lists public `badssl.com` endpoints that exist for exactly this purpose.
