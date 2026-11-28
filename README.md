# secops-defender-toolkit
![CI](https://github.com/2005agyemangr-ai/Second-Secops-Defender-Toolkit/actions/workflows/ci.yml/badge.svg)
Six self-contained defensive security projects: five standard-library Python tools and a framework-free Wi-Fi security audit dashboard. Each project has its own README and test coverage where applicable.

| # | Project | What it does |
|---|---|---|
| 01 | [`secrets-scanner`](01-secrets-scanner) | Finds leaked keys/tokens in files or staged git changes; ships a pre-commit hook |
| 02 | [`phishing-email-analyzer`](02-phishing-email-analyzer) | Scores `.eml` files and extracts defanged IOCs |
| 03 | [`detection-rule-engine`](03-detection-rule-engine) | Runs JSON detection rules on auth logs with MITRE ATT&CK tags |
| 04 | [`linux-hardening-auditor`](04-linux-hardening-auditor) | Read-only CIS-style audit with a weighted score |
| 05 | [`tls-certificate-monitor`](05-tls-certificate-monitor) | Tracks certificate expiry and weak TLS configuration |
| 06 | [`wifi-security-audit`](06-wifi-security-audit) | Imports authorized Wi-Fi scan exports and builds a privacy-preserving remediation dashboard |

## Quick start
```bash
git clone https://github.com/<your-username>/secops-defender-toolkit.git
cd secops-defender-toolkit
python3 --version                      # Python 3.10+ required, no pip installs needed
for d in 0*/; do (cd "$d" && python3 -m unittest discover -s tests); done
python3 03-detection-rule-engine/detect.py 03-detection-rule-engine/samples/sample_auth.log --year 2026
```

## CI
GitHub Actions runs every project's tests on Python 3.10-3.13 and then scans this repository with its own secrets scanner. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Responsible use
These tools are for **defensive** purposes. Only run them against systems, mailboxes and endpoints you own or are explicitly authorized to assess. Sample data is entirely fictional (documentation IP ranges, `example.*` domains, and the public AWS example key).

## License
MIT - see [LICENSE](LICENSE).
