#!/usr/bin/env python3
"""secret_scan.py - a lightweight, dependency-free secrets scanner.

Finds likely credentials (cloud keys, tokens, private keys, hard-coded
passwords, high-entropy strings) in files or in git-staged changes.
Findings are always redacted in output. Exit code 1 when anything is found,
so it can be used as a pre-commit hook or CI gate.
"""
import argparse
import fnmatch
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("Private Key Block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
     "critical"),
    ("JSON Web Token",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     "medium"),
]

CRED_RE = re.compile(
    r"""(?i)(?<![A-Za-z])(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"""
    r"""\s*[:=]\s*['"]?([^\s'"#]{8,})['"]?"""
)
QUOTED_RE = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{20,})['"]""")
PLACEHOLDER_HINTS = ("example", "changeme", "your", "xxxx", "placeholder", "dummy",
                     "<", "${", "{{", "os.environ", "getenv", "process.env", "(")

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox"}
MAX_BYTES = 1_000_000
ENTROPY_THRESHOLD = 4.5


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(value):
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * 6}{value[-2:]}"


def is_placeholder(value):
    low = value.lower()
    return any(h in low for h in PLACEHOLDER_HINTS)


def scan_text(text, path="<text>"):
    """Return a list of finding dicts for the given text."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "nosecret" in line:
            continue
        hit_on_line = False
        for name, rx, sev in PATTERNS:
            for m in rx.finditer(line):
                findings.append({"file": path, "line": lineno, "rule": name,
                                 "severity": sev, "match": redact(m.group(0))})
                hit_on_line = True
        m = CRED_RE.search(line)
        if m and not is_placeholder(m.group(1)):
            findings.append({"file": path, "line": lineno, "rule": "Hardcoded Credential",
                             "severity": "medium", "match": redact(m.group(1))})
            hit_on_line = True
        if not hit_on_line:
            for q in QUOTED_RE.finditer(line):
                val = q.group(1)
                if shannon_entropy(val) >= ENTROPY_THRESHOLD and not is_placeholder(val):
                    findings.append({"file": path, "line": lineno, "rule": "High-Entropy String",
                                     "severity": "low", "match": redact(val)})
    return findings


def looks_binary(chunk):
    return b"\0" in chunk


def iter_files(paths, excludes):
    for base in paths:
        if os.path.isfile(base):
            yield base
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                norm = full.replace(os.sep, "/")
                if any(fnmatch.fnmatch(norm, pat) for pat in excludes):
                    continue
                yield full


def scan_file(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return []
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return []
    if looks_binary(raw[:1024]):
        return []
    return scan_text(raw.decode("utf-8", errors="replace"), path)


def staged_files():
    out = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, check=True).stdout
    return [p for p in out.splitlines() if p]


def scan_staged():
    findings = []
    for path in staged_files():
        blob = subprocess.run(["git", "show", f":{path}"], capture_output=True)
        if blob.returncode != 0 or looks_binary(blob.stdout[:1024]):
            continue
        findings.extend(scan_text(blob.stdout.decode("utf-8", errors="replace"), path))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan files or staged git changes for leaked secrets.")
    ap.add_argument("paths", nargs="*", default=["."], help="files/directories (default: .)")
    ap.add_argument("--staged", action="store_true", help="scan git-staged content only")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="glob of paths to skip (repeatable), e.g. '*/samples/*'")
    ap.add_argument("--min-severity", choices=SEVERITY_ORDER, default="low")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = ap.parse_args(argv)

    if args.staged:
        findings = scan_staged()
    else:
        findings = []
        for f in iter_files(args.paths, args.exclude):
            findings.extend(scan_file(f))

    floor = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in findings if SEVERITY_ORDER[f["severity"]] >= floor]

    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    elif findings:
        for f in sorted(findings, key=lambda x: (-SEVERITY_ORDER[x["severity"]], x["file"], x["line"])):
            print(f"[{f['severity'].upper():8}] {f['file']}:{f['line']}  {f['rule']}  ({f['match']})")
        print(f"\n{len(findings)} potential secret(s) found. Add 'nosecret' to a line to suppress a false positive.",
              file=sys.stderr)
    else:
        print("No secrets found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
