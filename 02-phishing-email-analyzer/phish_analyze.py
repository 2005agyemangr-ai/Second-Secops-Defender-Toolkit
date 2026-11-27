#!/usr/bin/env python3
"""phish_analyze.py - static phishing triage for .eml files.

Never opens links or executes attachments. It inspects headers, authentication
results, URLs and attachment names, then produces a risk score and a defanged
list of indicators that are safe to paste into a ticket.
"""
import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly"}
SUSPICIOUS_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".work", ".support",
                   ".country", ".gq", ".tk", ".ml", ".cf")
RISKY_EXT = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".iso",
             ".lnk", ".hta", ".docm", ".xlsm", ".html", ".htm")
DOC_EXT = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt")
BRANDS = ("paypal", "microsoft", "apple", "amazon", "google", "netflix", "dhl", "fedex",
          "docusign", "dropbox", "linkedin", "facebook", "bank")
URGENCY = ("urgent", "immediately", "verify your account", "account suspended", "suspended",
           "password expires", "within 24 hours", "final notice", "confirm your identity",
           "unusual activity", "click here")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


class LinkParser(HTMLParser):
    """Collects (href, visible_text) pairs from anchor tags."""
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def defang(url):
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def domain_of(address):
    return parseaddr(address)[1].rsplit("@", 1)[-1].lower() if "@" in parseaddr(address)[1] else ""


def host_of(url):
    try:
        return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def parse_auth(msg):
    blob = " ".join(msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", []))
    return {k.lower(): v.lower() for k, v in re.findall(r"\b(spf|dkim|dmarc)=(\w+)", blob, re.I)}


def extract_bodies(msg):
    text, html, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name:
            attachments.append(name)
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, UnicodeDecodeError):
            continue
        if ctype == "text/plain":
            text.append(content)
        elif ctype == "text/html":
            html.append(content)
    return "\n".join(text), "\n".join(html), attachments


def analyze(msg):
    findings = []

    def flag(points, message):
        findings.append({"points": points, "message": message})

    from_hdr = str(msg.get("From", ""))
    display, from_addr = parseaddr(from_hdr)
    from_dom = domain_of(from_hdr)
    reply_dom = domain_of(str(msg.get("Reply-To", ""))) if msg.get("Reply-To") else ""
    path_dom = domain_of(str(msg.get("Return-Path", ""))) if msg.get("Return-Path") else ""

    for brand in BRANDS:
        if brand in display.lower() and brand not in from_dom:
            flag(25, f"Display name impersonates '{brand}' but sender domain is '{from_dom}'")
            break
    if "@" in display and domain_of(display) != from_dom:
        flag(20, "Display name contains a different email address than the real sender")
    if reply_dom and reply_dom != from_dom:
        flag(15, f"Reply-To domain '{reply_dom}' differs from From domain '{from_dom}'")
    if path_dom and path_dom != from_dom:
        flag(5, f"Return-Path domain '{path_dom}' differs from From domain '{from_dom}'")

    auth = parse_auth(msg)
    weights = {"spf": 20, "dkim": 20, "dmarc": 25}
    for mech, weight in weights.items():
        result = auth.get(mech)
        if result in ("fail", "softfail", "permerror", "temperror"):
            flag(weight, f"{mech.upper()} result: {result}")
    if not auth:
        flag(5, "No SPF/DKIM/DMARC results present in headers")

    text, html, attachments = extract_bodies(msg)
    urls = {}
    for u in URL_RE.findall(text + "\n" + html):
        urls[u.rstrip(".,;")] = None
    lp = LinkParser()
    if html:
        lp.feed(html)
    for href, label in lp.links:
        if href.lower().startswith("http"):
            urls[href] = None
        label_host = host_of(label) if URL_RE.search(label) else ""
        if label_host and label_host != host_of(href):
            flag(25, f"Link text shows '{label_host}' but points to '{host_of(href)}'")

    for u in urls:
        host = host_of(u)
        if IP_RE.match(host):
            flag(25, f"URL uses a raw IP address: {defang(u)}")
        if "xn--" in host:
            flag(20, f"URL uses punycode (possible homograph): {defang(u)}")
        if host in SHORTENERS:
            flag(10, f"URL shortener hides destination: {defang(u)}")
        if host.endswith(SUSPICIOUS_TLDS):
            flag(10, f"URL uses a high-abuse TLD: {defang(u)}")
        if u.lower().startswith("http://"):
            flag(5, f"Unencrypted (http) link: {defang(u)}")
        if "@" in urlparse(u).netloc:
            flag(20, f"URL contains credentials/userinfo trick: {defang(u)}")

    for name in attachments:
        low = name.lower()
        parts = low.split(".")
        if len(parts) > 2 and "." + parts[-2] in DOC_EXT and low.endswith(RISKY_EXT):
            flag(30, f"Attachment '{name}' uses a double extension to disguise an executable")
        elif low.endswith(RISKY_EXT):
            flag(25, f"Risky attachment type: '{name}'")

    body_low = (text + " " + str(msg.get("Subject", ""))).lower()
    hits = [w for w in URGENCY if w in body_low]
    if len(hits) >= 2:
        flag(10, f"Urgency/pressure language detected ({', '.join(hits[:3])})")

    score = min(100, sum(f["points"] for f in findings))
    verdict = "HIGH RISK" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW RISK"
    return {
        "subject": str(msg.get("Subject", "")),
        "from": from_hdr,
        "reply_to": str(msg.get("Reply-To", "")),
        "authentication": auth,
        "urls_defanged": sorted(defang(u) for u in urls),
        "attachments": attachments,
        "findings": sorted(findings, key=lambda f: -f["points"]),
        "score": score,
        "verdict": verdict,
    }


def load(path):
    with open(path, "rb") as fh:
        return BytesParser(policy=policy.default).parse(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static phishing triage for .eml files.")
    ap.add_argument("eml", nargs="+", help="one or more .eml files")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    reports = {p: analyze(load(p)) for p in args.eml}
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for path, r in reports.items():
            print(f"=== {path}\nSubject : {r['subject']}\nFrom    : {r['from']}")
            print(f"Auth    : {r['authentication'] or 'none'}")
            print(f"Verdict : {r['verdict']} (score {r['score']}/100)")
            for f in r["findings"]:
                print(f"  +{f['points']:<3} {f['message']}")
            if r["urls_defanged"]:
                print("IOCs (defanged):")
                for u in r["urls_defanged"]:
                    print(f"  {u}")
            print()
    return 1 if any(r["score"] >= 60 for r in reports.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
