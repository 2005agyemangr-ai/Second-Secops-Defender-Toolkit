#!/usr/bin/env python3
"""detect.py - a tiny Sigma-inspired detection engine for Linux auth logs.

Pipeline:  raw syslog lines -> normalized events -> JSON rules -> alerts
Rule types:
  match      single event that satisfies conditions
  threshold  N events of a type, grouped by a field, inside a time window
  sequence   N failures followed by a success from the same entity in a window
Every rule can carry MITRE ATT&CK technique IDs.
"""
import argparse
import json
import re
import sys
from collections import defaultdict, deque
from datetime import datetime

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w\-/.]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# (event name, regex on message, field names for capture groups)
EVENT_PATTERNS = [
    ("ssh_failed_login", re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)"), ("user", "ip")),
    ("ssh_invalid_user", re.compile(r"Invalid user (\S+) from (\S+)"), ("user", "ip")),
    ("ssh_login_success", re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)"), ("user", "ip")),
    ("sudo_command", re.compile(r"^\s*(\S+) : .*?USER=root ; COMMAND=(.*)$"), ("user", "command")),
    ("user_created", re.compile(r"new user: name=(\S+?),"), ("user",)),
]


def parse_line(line, year):
    m = SYSLOG_RE.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    for name, rx, fields in EVENT_PATTERNS:
        em = rx.search(m["msg"])
        if em:
            ev = {"time": ts, "host": m["host"], "program": m["prog"], "event": name, "raw": line.strip()}
            ev.update(dict(zip(fields, em.groups())))
            return ev
    return None


def load_events(lines, year):
    events = [e for e in (parse_line(l, year) for l in lines) if e]
    return sorted(events, key=lambda e: e["time"])


def load_rules(path):
    with open(path) as fh:
        rules = json.load(fh)
    for r in rules:
        for key in ("id", "name", "type", "severity"):
            if key not in r:
                raise ValueError(f"rule missing '{key}': {r}")
        if r["type"] not in ("match", "threshold", "sequence"):
            raise ValueError(f"unknown rule type in {r['id']}: {r['type']}")
    return rules


def make_alert(rule, ev, group=None, count=1):
    return {"rule_id": rule["id"], "name": rule["name"], "severity": rule["severity"],
            "mitre": rule.get("mitre", []), "time": ev["time"].isoformat(sep=" "),
            "group": group, "evidence_count": count, "sample": ev["raw"]}


def conditions_ok(rule, ev):
    if ev["event"] != rule.get("event"):
        return False
    for k, v in rule.get("where", {}).items():
        if ev.get(k) != v:
            return False
    for k, rx in rule.get("where_regex", {}).items():
        if not re.search(rx, str(ev.get(k, ""))):
            return False
    return True


def run_match(rule, events):
    return [make_alert(rule, e, group=e.get("user")) for e in events if conditions_ok(rule, e)]


def run_threshold(rule, events):
    alerts, windows = [], defaultdict(deque)
    field, n, span = rule["group_by"], rule["threshold"], rule["window"]
    for e in events:
        if not conditions_ok(rule, e):
            continue
        key, dq = e.get(field), windows[e.get(field)]
        dq.append(e["time"])
        while (e["time"] - dq[0]).total_seconds() > span:
            dq.popleft()
        if len(dq) >= n:
            alerts.append(make_alert(rule, e, group=key, count=len(dq)))
            dq.clear()  # one alert per burst
    return alerts


def run_sequence(rule, events):
    alerts, fails = [], defaultdict(deque)
    field, span, need = rule["group_by"], rule["window"], rule["min_count"]
    for e in events:
        key = e.get(field)
        if e["event"] == rule["first"]:
            fails[key].append(e["time"])
        elif e["event"] == rule["then"]:
            dq = fails[key]
            while dq and (e["time"] - dq[0]).total_seconds() > span:
                dq.popleft()
            if len(dq) >= need:
                alerts.append(make_alert(rule, e, group=key, count=len(dq)))
                dq.clear()
    return alerts


RUNNERS = {"match": run_match, "threshold": run_threshold, "sequence": run_sequence}


def evaluate(rules, events):
    alerts = []
    for r in rules:
        alerts.extend(RUNNERS[r["type"]](r, events))
    return sorted(alerts, key=lambda a: a["time"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run JSON detection rules against a syslog-style auth log.")
    ap.add_argument("logfile")
    ap.add_argument("--rules", default="rules/default_rules.json")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="syslog lines have no year; default is the current year")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    with open(args.logfile, errors="replace") as fh:
        events = load_events(fh, args.year)
    alerts = evaluate(load_rules(args.rules), events)

    if args.json:
        print(json.dumps({"events_parsed": len(events), "alert_count": len(alerts), "alerts": alerts}, indent=2))
    else:
        print(f"Parsed {len(events)} security-relevant events -> {len(alerts)} alert(s)\n")
        for a in alerts:
            mitre = ",".join(a["mitre"]) or "-"
            print(f"[{a['severity'].upper():8}] {a['time']}  {a['rule_id']}  {a['name']}")
            print(f"           group={a['group']}  evidence={a['evidence_count']}  ATT&CK={mitre}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
