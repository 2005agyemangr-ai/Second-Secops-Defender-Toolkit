# 04 · Linux Hardening Auditor

A **read-only**, CIS-inspired audit of a Linux host. It checks SSH daemon settings, kernel parameters, sensitive file permissions, account hygiene and basic host protections, then prints a weighted score and a fix for every failure.

## Checks (18)
- **SSH:** root login, password auth, empty passwords, `MaxAuthTries`, X11 forwarding
- **Kernel/sysctl:** IP forwarding, SYN cookies, ASLR, ICMP redirects
- **File modes:** `/etc/passwd`, `/etc/shadow`, `/etc/gshadow`, `sshd_config`
- **Accounts:** extra UID-0 accounts, empty-password accounts
- **Host:** firewall tooling present, automatic security updates

Checks that cannot run (file missing / not readable) are reported as `SKIP` and excluded from the score.

## Usage
```bash
python3 harden_audit.py                          # audit this machine (run as root for shadow checks)
python3 harden_audit.py --root sample_root       # offline demo against a deliberately weak config
python3 harden_audit.py --json --fail-under 80   # CI gate: exit 1 if score < 80
```
`--root` lets you audit a mounted disk image or a copy of `/etc` from another machine.

## Tests
```bash
python3 -m unittest discover -s tests -v
```

## Skills demonstrated
Linux security configuration, CIS benchmark thinking, risk-weighted scoring, testable design (a `--root` abstraction instead of hard-coded paths).

> Only audit systems you own or are authorized to assess.
