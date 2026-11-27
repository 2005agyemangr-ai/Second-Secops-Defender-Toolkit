import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import secret_scan as ss

# Tokens are assembled at runtime so this file never contains a literal secret.
GH = "ghp_" + "a1B2c3D4" * 5
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----"


class ScannerTests(unittest.TestCase):
    def rules(self, text):
        return {f["rule"] for f in ss.scan_text(text)}

    def test_aws_key(self):
        self.assertIn("AWS Access Key ID", self.rules(f"key={AWS}"))

    def test_github_token(self):
        self.assertIn("GitHub Token", self.rules(f"token: {GH}"))

    def test_private_key_is_critical(self):
        self.assertEqual(ss.scan_text(PEM)[0]["severity"], "critical")

    def test_hardcoded_password_including_env_style_names(self):
        self.assertIn("Hardcoded Credential", self.rules('password = "Tr0ub4dor&3xyz"'))  # nosecret
        self.assertIn("Hardcoded Credential", self.rules('DB_PASSWORD="Tr0ub4dor&3xyz"'))  # nosecret

    def test_placeholders_and_env_lookups_ignored(self):
        self.assertEqual(ss.scan_text('password = "changeme123"'), [])
        self.assertEqual(ss.scan_text('api_key = os.environ.get("KEY")'), [])

    def test_nosecret_suppresses(self):
        self.assertEqual(ss.scan_text(f"key={AWS}  # nosecret"), [])

    def test_output_is_redacted(self):
        f = ss.scan_text(f"key={AWS}")[0]
        self.assertNotIn(AWS, f["match"])
        self.assertTrue(f["match"].startswith("AKIA"))

    def test_entropy_detects_random_string_not_hex_hash(self):
        self.assertIn("High-Entropy String", self.rules('x = "9fQ2xLmZpR7vTb1KdW8sYcN4uHeJ0aGo5XiV3"'))
        self.assertEqual(ss.scan_text('h = "' + "a3f5" * 16 + '"'), [])

    def test_directory_scan_skips_binary_and_excluded(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.txt"), "w").write(f"k={AWS}")
            open(os.path.join(d, "b.bin"), "wb").write(b"\0\0" + AWS.encode())
            os.mkdir(os.path.join(d, "skipme"))
            open(os.path.join(d, "skipme", "c.txt"), "w").write(f"k={AWS}")
            found = []
            for p in ss.iter_files([d], ["*/skipme/*"]):
                found += ss.scan_file(p)
            self.assertEqual(len(found), 1)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            clean = os.path.join(d, "ok.txt"); open(clean, "w").write("hello")
            dirty = os.path.join(d, "bad.txt"); open(dirty, "w").write(f"k={AWS}")
            self.assertEqual(ss.main([clean]), 0)
            self.assertEqual(ss.main([dirty]), 1)


if __name__ == "__main__":
    unittest.main()
