# 02 · Phishing Email Analyzer

Static triage for suspicious emails (`.eml`). It **never opens links or runs attachments**: it inspects headers, authentication results, URLs and attachment names, then outputs a 0–100 risk score and a **defanged** IOC list that is safe to paste into a ticket.

## Checks
- Display-name impersonation (e.g. "PayPal Support" from an unrelated domain)
- `Reply-To` / `Return-Path` mismatches
- SPF, DKIM and DMARC failures from `Authentication-Results`
- Link text that shows one domain but points to another
- Raw-IP URLs, punycode (homograph) domains, URL shorteners, high-abuse TLDs, `user@host` URL tricks, plain `http`
- Risky attachment types and disguised double extensions (`invoice.pdf.exe`)
- Urgency / pressure language

## Usage
```bash
python3 phish_analyze.py samples/phish_paypal.eml samples/legit_newsletter.eml
python3 phish_analyze.py suspicious.eml --json
```
Verdicts: `LOW RISK` (<30), `SUSPICIOUS` (30–59), `HIGH RISK` (60+). Exit code is `1` if any message is HIGH RISK.

**Tip:** in Gmail use *Show original → Download original*; in Outlook, save the message as `.eml`.

## Tests
```bash
python3 -m unittest discover -s tests -v
```

## Skills demonstrated
Email header forensics, email authentication (SPF/DKIM/DMARC), IOC extraction and defanging, risk scoring, SOC analyst workflow.
