#!/usr/bin/env python3
"""tls_check.py - TLS certificate and protocol health monitor.

For each host it reports certificate expiry, validity (chain + hostname),
negotiated protocol/cipher, and whether the server still accepts deprecated
TLS 1.0 / 1.1. Exit code: 0 = all OK, 1 = warnings, 2 = critical/errors.

Only point this at hosts you own or are authorized to test.
"""
import argparse
import json
import socket
import ssl
import sys
import time
import warnings

WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "MD5", "EXPORT")
LEGACY = (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1))


def parse_target(line):
    host, _, port = line.strip().partition(":")
    return host, int(port) if port else 443


def load_targets(path):
    with open(path) as fh:
        return [parse_target(l) for l in fh if l.strip() and not l.lstrip().startswith("#")]


def name_of(rdn_seq, key):
    for rdn in rdn_seq or ():
        for k, v in rdn:
            if k == key:
                return v
    return ""


def fetch_cert(host, port, timeout=8):
    """Returns (cert_dict, tls_version, cipher_tuple). Raises ssl/OSError on failure."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(), tls.version(), tls.cipher()


def accepts_legacy(host, port, timeout=5):
    """Returns the list of deprecated protocol versions the server still accepts."""
    accepted = []
    for label, ver in LEGACY:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                ctx.minimum_version = ctx.maximum_version = ver
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        accepted.append(label)
        except (ssl.SSLError, OSError, ValueError):
            continue
    return accepted


def analyze(info, now=None, warn_days=30, crit_days=7):
    """Pure function: turn collected facts into status + findings (easy to unit test)."""
    now = now if now is not None else time.time()
    findings = []
    level = 0  # 0 ok, 1 warn, 2 critical

    def flag(lvl, msg):
        nonlocal level
        level = max(level, lvl)
        findings.append({"level": ["ok", "warning", "critical"][lvl], "message": msg})

    if info.get("error"):
        flag(2, info["error"])
        return {"status": "CRITICAL", "findings": findings, "days_left": None}

    days_left = int((info["not_after"] - now) // 86400)
    if days_left < 0:
        flag(2, f"Certificate EXPIRED {-days_left} day(s) ago")
    elif days_left <= crit_days:
        flag(2, f"Certificate expires in {days_left} day(s)")
    elif days_left <= warn_days:
        flag(1, f"Certificate expires in {days_left} day(s)")

    if info.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
        flag(2, f"Negotiated deprecated protocol {info['version']}")
    cipher = (info.get("cipher") or "").upper()
    if any(m in cipher for m in WEAK_CIPHER_MARKERS):
        flag(2, f"Weak cipher negotiated: {info['cipher']}")
    if info.get("legacy"):
        flag(1, f"Server still accepts deprecated protocols: {', '.join(info['legacy'])}")
    return {"status": ["OK", "WARNING", "CRITICAL"][level], "findings": findings, "days_left": days_left}


def check_host(host, port, probe_legacy=True, now=None, warn_days=30, crit_days=7):
    info = {"host": host, "port": port}
    try:
        cert, version, cipher = fetch_cert(host, port)
        info.update(
            not_after=ssl.cert_time_to_seconds(cert["notAfter"]),
            issuer=name_of(cert.get("issuer"), "organizationName") or name_of(cert.get("issuer"), "commonName"),
            subject_cn=name_of(cert.get("subject"), "commonName"),
            san=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"],
            version=version, cipher=cipher[0] if cipher else "",
        )
        if probe_legacy:
            info["legacy"] = accepts_legacy(host, port)
    except ssl.SSLCertVerificationError as e:
        info["error"] = f"Certificate verification failed: {e.verify_message or e}"
    except (ssl.SSLError, OSError) as e:
        info["error"] = f"Connection/TLS error: {e}"
    report = analyze(info, now=now, warn_days=warn_days, crit_days=crit_days)
    report.update({k: info.get(k) for k in ("host", "port", "issuer", "subject_cn", "version", "cipher", "legacy")})
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="Monitor TLS certificate expiry and protocol health.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", help="file with one host[:port] per line")
    src.add_argument("--host", action="append", help="host[:port] (repeatable)")
    ap.add_argument("--warn-days", type=int, default=30)
    ap.add_argument("--crit-days", type=int, default=7)
    ap.add_argument("--no-legacy-probe", action="store_true", help="skip TLS 1.0/1.1 probing")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    targets = load_targets(args.file) if args.file else [parse_target(h) for h in args.host]
    reports = [check_host(h, p, not args.no_legacy_probe, warn_days=args.warn_days, crit_days=args.crit_days)
               for h, p in targets]

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for r in reports:
            days = "n/a" if r["days_left"] is None else f"{r['days_left']}d"
            print(f"[{r['status']:8}] {r['host']}:{r['port']}  expires_in={days}  {r.get('version') or ''}  {r.get('issuer') or ''}")
            for f in r["findings"]:
                print(f"           - {f['message']}")
    worst = max((["OK", "WARNING", "CRITICAL"].index(r["status"]) for r in reports), default=0)
    return worst


if __name__ == "__main__":
    sys.exit(main())
