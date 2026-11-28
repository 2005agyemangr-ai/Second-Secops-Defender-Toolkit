#!/usr/bin/env python3
"""harden_audit.py - read-only, CIS-inspired Linux hardening checks.

Checks SSH daemon settings, kernel (sysctl) parameters, sensitive file modes,
account hygiene and basic host protections, then prints a weighted score.
It only READS configuration; it never changes anything.

Use --root to audit a copied/mounted filesystem (or the bundled sample_root)
instead of the live system.
"""
import argparse
import json
import os
import shutil
import sys

WEIGHT = {"high": 3, "medium": 2, "low": 1}
SSH_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                "x11forwarding": "no", "maxauthtries": "6", "permitemptypasswords": "no"}


class Audit:
    def __init__(self, root="/"):
        self.root = root
        self.results = []

    def path(self, p):
        return os.path.join(self.root, p.lstrip("/"))

    def read(self, p):
        try:
            with open(self.path(p), errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def add(self, cid, title, status, severity, detail="", fix=""):
        self.results.append({"id": cid, "title": title, "status": status, "severity": severity,
                             "detail": detail, "fix": fix})


def parse_sshd(text):
    """First occurrence wins (sshd semantics); stops at Match blocks."""
    cfg = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if parts[0].lower() == "match":
            break
        if len(parts) == 2:
            cfg.setdefault(parts[0].lower(), parts[1].strip().lower())
    return cfg


def check_ssh(a):
    text = a.read("/etc/ssh/sshd_config")
    specs = [
        ("SSH-01", "Root login over SSH disabled", "permitrootlogin", lambda v: v in ("no", "prohibit-password", "without-password"), "high", "PermitRootLogin no"),
        ("SSH-02", "Password authentication disabled (use keys)", "passwordauthentication", lambda v: v == "no", "high", "PasswordAuthentication no"),
        ("SSH-03", "Empty passwords not permitted", "permitemptypasswords", lambda v: v == "no", "high", "PermitEmptyPasswords no"),
        ("SSH-04", "MaxAuthTries is 4 or less", "maxauthtries", lambda v: v.isdigit() and int(v) <= 4, "medium", "MaxAuthTries 4"),
        ("SSH-05", "X11 forwarding disabled", "x11forwarding", lambda v: v == "no", "low", "X11Forwarding no"),
    ]
    for cid, title, key, ok, sev, fix in specs:
        if text is None:
            a.add(cid, title, "SKIP", sev, "/etc/ssh/sshd_config not found")
            continue
        cfg = parse_sshd(text)
        val = cfg.get(key, SSH_DEFAULTS[key])
        src = "configured" if key in cfg else "default"
        a.add(cid, title, "PASS" if ok(val) else "FAIL", sev, f"{key}={val} ({src})", f"Set '{fix}' in sshd_config and reload sshd")


def check_sysctl(a):
    specs = [
        ("KRN-01", "IP forwarding disabled", "/proc/sys/net/ipv4/ip_forward", "0", "medium", "sysctl -w net.ipv4.ip_forward=0"),
        ("KRN-02", "TCP SYN cookies enabled", "/proc/sys/net/ipv4/tcp_syncookies", "1", "medium", "sysctl -w net.ipv4.tcp_syncookies=1"),
        ("KRN-03", "ASLR fully enabled", "/proc/sys/kernel/randomize_va_space", "2", "high", "sysctl -w kernel.randomize_va_space=2"),
        ("KRN-04", "ICMP redirects not accepted", "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "low", "sysctl -w net.ipv4.conf.all.accept_redirects=0"),
    ]
    for cid, title, p, want, sev, fix in specs:
        raw = a.read(p)
        if raw is None:
            a.add(cid, title, "SKIP", sev, f"{p} not readable")
        else:
            got = raw.strip()
            a.add(cid, title, "PASS" if got == want else "FAIL", sev, f"value={got}, expected {want}", fix)


def check_perms(a):
    if os.name != "posix":
        for cid, title, p, maxmode, sev in (
            ("FIL-01", "/etc/passwd mode <= 644", "/etc/passwd", 0o644, "medium"),
            ("FIL-02", "/etc/shadow mode <= 640", "/etc/shadow", 0o640, "high"),
            ("FIL-03", "/etc/gshadow mode <= 640", "/etc/gshadow", 0o640, "high"),
            ("FIL-04", "sshd_config mode <= 644", "/etc/ssh/sshd_config", 0o644, "medium"),
        ):
            a.add(cid, title, "SKIP", sev, f"{p} permission check unavailable on Windows")
        return

    specs = [("FIL-01", "/etc/passwd mode <= 644", "/etc/passwd", 0o644, "medium"),
             ("FIL-02", "/etc/shadow mode <= 640", "/etc/shadow", 0o640, "high"),
             ("FIL-03", "/etc/gshadow mode <= 640", "/etc/gshadow", 0o640, "high"),
             ("FIL-04", "sshd_config mode <= 644", "/etc/ssh/sshd_config", 0o644, "medium")]
    for cid, title, p, maxmode, sev in specs:
        try:
            mode = os.stat(a.path(p)).st_mode & 0o777
        except OSError:
            a.add(cid, title, "SKIP", sev, f"{p} not found")
            continue
        ok = (mode & ~maxmode) == 0
        a.add(cid, title, "PASS" if ok else "FAIL", sev, f"mode={oct(mode)[2:]}", f"chmod {oct(maxmode)[2:]} {p}")


def check_accounts(a):
    passwd, shadow = a.read("/etc/passwd"), a.read("/etc/shadow")
    if passwd is None:
        a.add("ACC-01", "Only root has UID 0", "SKIP", "high", "/etc/passwd not found")
    else:
        extra = [l.split(":")[0] for l in passwd.splitlines()
                 if l.count(":") >= 6 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
        a.add("ACC-01", "Only root has UID 0", "FAIL" if extra else "PASS", "high",
              f"extra UID-0 accounts: {', '.join(extra)}" if extra else "no extra UID-0 accounts",
              "Remove or re-assign UID for the listed accounts")
    if shadow is None:
        a.add("ACC-02", "No accounts with empty passwords", "SKIP", "high", "/etc/shadow not readable")
    else:
        empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
        a.add("ACC-02", "No accounts with empty passwords", "FAIL" if empty else "PASS", "high",
              f"empty password: {', '.join(empty)}" if empty else "none found", "passwd -l <user> or set a password")


def check_host(a):
    if a.root != "/":
        a.add("HST-01", "Host firewall installed", "SKIP", "medium", "live-system check; skipped with --root")
    else:
        found = [t for t in ("ufw", "nft", "iptables", "firewall-cmd") if shutil.which(t)]
        a.add("HST-01", "Host firewall installed", "PASS" if found else "FAIL", "medium",
              f"found: {', '.join(found)}" if found else "no firewall tooling found", "Install and enable ufw or nftables")
    cfg = a.read("/etc/apt/apt.conf.d/20auto-upgrades")
    if cfg is None:
        a.add("HST-02", "Automatic security updates enabled", "SKIP", "medium", "20auto-upgrades not present (non-Debian or not configured)")
    else:
        on = 'Unattended-Upgrade "1"' in cfg
        a.add("HST-02", "Automatic security updates enabled", "PASS" if on else "FAIL", "medium",
              "Unattended-Upgrade enabled" if on else "Unattended-Upgrade not enabled", "apt install unattended-upgrades")


def run_audit(root="/"):
    a = Audit(root)
    for fn in (check_ssh, check_sysctl, check_perms, check_accounts, check_host):
        fn(a)
    return a.results


def score(results):
    scored = [r for r in results if r["status"] in ("PASS", "FAIL")]
    total = sum(WEIGHT[r["severity"]] for r in scored)
    got = sum(WEIGHT[r["severity"]] for r in scored if r["status"] == "PASS")
    return round(100 * got / total) if total else 0


def grade(s):
    return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 70 else "D" if s >= 60 else "F"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only Linux hardening audit.")
    ap.add_argument("--root", default="/", help="filesystem root to audit (default: /)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-under", type=int, metavar="N", help="exit 1 if score < N (for CI)")
    args = ap.parse_args(argv)

    results = run_audit(args.root)
    s = score(results)
    if args.json:
        print(json.dumps({"score": s, "grade": grade(s), "results": results}, indent=2))
    else:
        icon = {"PASS": "[ OK ]", "FAIL": "[FAIL]", "SKIP": "[SKIP]"}
        for r in results:
            print(f"{icon[r['status']]} {r['id']}  {r['title']}  -- {r['detail']}")
            if r["status"] == "FAIL":
                print(f"         fix: {r['fix']}")
        print(f"\nHardening score: {s}/100 (grade {grade(s)})")
    return 1 if args.fail_under is not None and s < args.fail_under else 0


if __name__ == "__main__":
    sys.exit(main())
