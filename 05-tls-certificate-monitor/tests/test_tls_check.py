import os, shutil, socket, ssl, subprocess, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tls_check as tc

NOW = 1_800_000_000
DAY = 86400


def info(days, **kw):
    d = {"not_after": NOW + days * DAY, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "legacy": []}
    d.update(kw)
    return d


class AnalyzeTests(unittest.TestCase):
    def test_healthy(self):
        self.assertEqual(tc.analyze(info(90), now=NOW)["status"], "OK")

    def test_warning_window(self):
        r = tc.analyze(info(20), now=NOW)
        self.assertEqual((r["status"], r["days_left"]), ("WARNING", 20))

    def test_critical_window(self):
        self.assertEqual(tc.analyze(info(3), now=NOW)["status"], "CRITICAL")

    def test_expired(self):
        r = tc.analyze(info(-5), now=NOW)
        self.assertEqual(r["status"], "CRITICAL")
        self.assertIn("EXPIRED", r["findings"][0]["message"])

    def test_weak_cipher_and_deprecated_version(self):
        r = tc.analyze(info(90, cipher="ECDHE-RSA-3DES-EDE-CBC-SHA", version="TLSv1.1"), now=NOW)
        self.assertEqual(r["status"], "CRITICAL")
        self.assertEqual(len(r["findings"]), 2)

    def test_legacy_support_is_warning(self):
        r = tc.analyze(info(90, legacy=["TLSv1.0"]), now=NOW)
        self.assertEqual(r["status"], "WARNING")

    def test_error_is_critical(self):
        self.assertEqual(tc.analyze({"error": "boom"}, now=NOW)["status"], "CRITICAL")

    def test_custom_thresholds(self):
        self.assertEqual(tc.analyze(info(20), now=NOW, warn_days=10)["status"], "OK")


class ParseTests(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(tc.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(tc.parse_target("host.test:8443\n"), ("host.test", 8443))

    def test_load_targets_skips_comments(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# c\n\na.test\nb.test:444\n")
        self.assertEqual(tc.load_targets(f.name), [("a.test", 443), ("b.test", 444)])
        os.unlink(f.name)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class LocalServerTest(unittest.TestCase):
    """Spins up a local TLS server with a self-signed cert: it must be reported as untrusted."""

    def test_self_signed_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                            "-out", crt, "-days", "5", "-subj", "/CN=localhost"],
                           check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
            srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
            port = srv.getsockname()[1]

            def serve():
                try:
                    conn, _ = srv.accept()
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    pass
            t = threading.Thread(target=serve, daemon=True); t.start()
            report = tc.check_host("localhost", port, probe_legacy=False)
            srv.close()
            self.assertEqual(report["status"], "CRITICAL")
            self.assertIn("verification failed", report["findings"][0]["message"].lower())


if __name__ == "__main__":
    unittest.main()
