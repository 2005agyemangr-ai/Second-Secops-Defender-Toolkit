# Publishing checklist

1. Create an empty repo on GitHub named `secops-defender-toolkit` (no README/license; they're included).
2. Replace `<Your Name>` in `LICENSE` and `<your-username>` in `README.md`.
3. Push:
```bash
git init -b main
git add .
git commit -m "feat: add secops-defender-toolkit (5 defensive security projects)"
git remote add origin https://github.com/<your-username>/secops-defender-toolkit.git
git push -u origin main
```
4. Install the pre-commit hook in your clone (see `01-secrets-scanner/README.md`).
5. In the repo: add topics `security`, `blue-team`, `python`, `devsecops`, `soc`, then check the green CI badge.

## Optional: one commit per project (nicer history)
```
feat(01): secrets scanner with pre-commit hook
feat(02): phishing email analyzer with defanged IOC output
feat(03): sigma-style detection rule engine with ATT&CK tags
feat(04): read-only linux hardening auditor
feat(05): tls certificate and protocol monitor
ci: run tests on py3.10-3.13 and self-scan for secrets
```
