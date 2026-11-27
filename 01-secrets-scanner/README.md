# 01 · Secrets Scanner

A dependency-free scanner that finds leaked credentials in files or in **git-staged changes** before they reach GitHub. Output is always redacted, and the exit code makes it usable as a pre-commit hook or CI gate.

## What it detects
| Rule | Severity |
|---|---|
| Private key blocks | critical |
| AWS access key IDs, GitHub tokens, Slack tokens, Google API keys | high |
| Hard-coded `password` / `secret` / `api_key` / `token` assignments | medium |
| JSON Web Tokens | medium |
| High-entropy quoted strings (Shannon entropy ≥ 4.5) | low |

Placeholders (`changeme`, `<...>`, `${VAR}`) and environment lookups (`os.environ`, `getenv`) are ignored. Add `nosecret` to a line to suppress a false positive.

## Usage
```bash
python3 secret_scan.py samples                  # scan a directory
python3 secret_scan.py . --exclude "*/samples/*" --min-severity medium
python3 secret_scan.py --staged                 # only what's about to be committed
python3 secret_scan.py . --json > findings.json
```

### Install as a git pre-commit hook
```bash
cp 01-secrets-scanner/hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## Tests
```bash
python3 -m unittest discover -s tests -v
```
Test fixtures are assembled at runtime, so the repository itself never contains real-looking secrets.

## Skills demonstrated
Regex engineering, entropy analysis, secure output handling (redaction), git integration, DevSecOps gating.

> If a real secret is ever flagged: **rotate it first**, then remove it from history.
