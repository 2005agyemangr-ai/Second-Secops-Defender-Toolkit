import os, sys, unittest
from email.message import EmailMessage
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import phish_analyze as pa

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def build(frm="Alice <alice@example.org>", body="hello", auth=None, html=None, attach=None, **hdrs):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = frm, "bob@example.net", hdrs.pop("Subject", "hi")
    for k, v in hdrs.items():
        m[k.replace("_", "-")] = v
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    if attach:
        m.add_attachment(b"x", maintype="application", subtype="octet-stream", filename=attach)
    return m


def msgs(report):
    return " | ".join(f["message"] for f in report["findings"])


class PhishTests(unittest.TestCase):
    def test_sample_phish_is_high_risk(self):
        r = pa.analyze(pa.load(os.path.join(SAMPLES, "phish_paypal.eml")))
        self.assertEqual(r["verdict"], "HIGH RISK")
        self.assertIn("impersonates 'paypal'", msgs(r))
        self.assertIn("raw IP", msgs(r))
        self.assertIn("Link text shows", msgs(r))

    def test_sample_legit_is_low_risk(self):
        r = pa.analyze(pa.load(os.path.join(SAMPLES, "legit_newsletter.eml")))
        self.assertEqual(r["verdict"], "LOW RISK")
        self.assertEqual(r["score"], 0)

    def test_auth_failures_scored(self):
        r = pa.analyze(build(auth="mx; spf=fail; dkim=fail; dmarc=fail"))
        self.assertGreaterEqual(r["score"], 65)

    def test_double_extension_attachment(self):
        r = pa.analyze(build(attach="invoice.pdf.exe", auth="mx; spf=pass; dkim=pass; dmarc=pass"))
        self.assertIn("double extension", msgs(r))

    def test_plain_risky_attachment(self):
        r = pa.analyze(build(attach="run.ps1", auth="mx; spf=pass"))
        self.assertIn("Risky attachment", msgs(r))

    def test_punycode_and_shortener(self):
        r = pa.analyze(build(body="see https://xn--pple-43d.com/x and http://bit.ly/abc", auth="mx; spf=pass"))
        self.assertIn("punycode", msgs(r))
        self.assertIn("shortener", msgs(r))

    def test_urls_are_defanged(self):
        r = pa.analyze(build(body="https://evil.example.com/a", auth="mx; spf=pass"))
        self.assertEqual(r["urls_defanged"], ["hxxps://evil[.]example[.]com/a"])

    def test_reply_to_mismatch(self):
        r = pa.analyze(build(Reply_To="x@other.example", auth="mx; spf=pass"))
        self.assertIn("Reply-To domain", msgs(r))

    def test_defang_helper(self):
        self.assertEqual(pa.defang("http://a.b/c"), "hxxp://a[.]b/c")


if __name__ == "__main__":
    unittest.main()
