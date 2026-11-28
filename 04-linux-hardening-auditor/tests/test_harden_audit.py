import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import harden_audit as ha

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "sample_root")


def write(root, rel, text, mode=0o644):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)
    os.chmod(p, mode)


def status(results, cid):
    return next(r["status"] for r in results if r["id"] == cid)


class AuditTests(unittest.TestCase):
    def test_parse_sshd_first_wins_and_match_stops(self):
        cfg = ha.parse_sshd("PermitRootLogin no\nPermitRootLogin yes\nMatch User bob\nPasswordAuthentication yes\n")
        self.assertEqual(cfg["permitrootlogin"], "no")
        self.assertNotIn("passwordauthentication", cfg)

    def test_sample_root_findings(self):
        r = ha.run_audit(SAMPLE)
        self.assertEqual(status(r, "SSH-01"), "FAIL")
        self.assertEqual(status(r, "SSH-02"), "FAIL")
        self.assertEqual(status(r, "SSH-04"), "FAIL")
        self.assertEqual(status(r, "SSH-05"), "PASS")
        self.assertEqual(status(r, "KRN-01"), "FAIL")
        self.assertEqual(status(r, "KRN-03"), "PASS")
        self.assertEqual(status(r, "ACC-01"), "FAIL")   # 'toor' has UID 0
        self.assertEqual(status(r, "ACC-02"), "SKIP")   # no shadow file
        self.assertLess(ha.score(r), 60)

    def test_hardened_system_scores_100(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\nX11Forwarding no\nPermitEmptyPasswords no\n")
            write(d, "etc/passwd", "root:x:0:0::/root:/bin/bash\n")
            write(d, "etc/shadow", "root:$6$abc:19000:0:99999:7:::\n", 0o640)
            for rel, v in [("net/ipv4/ip_forward", "0"), ("net/ipv4/tcp_syncookies", "1"),
                           ("kernel/randomize_va_space", "2"), ("net/ipv4/conf/all/accept_redirects", "0")]:
                write(d, f"proc/sys/{rel}", v + "\n")
            r = ha.run_audit(d)
            self.assertEqual(ha.score(r), 100, [x for x in r if x["status"] == "FAIL"])

    @unittest.skipUnless(os.name == "posix", "POSIX file modes are not available on Windows")
    def test_loose_shadow_permissions_fail(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "etc/shadow", "root:$6$x:1:::::\n", 0o644)
            self.assertEqual(status(ha.run_audit(d), "FIL-02"), "FAIL")

    def test_empty_password_detected(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "etc/shadow", "guest::19000:0:99999:7:::\n", 0o640)
            self.assertEqual(status(ha.run_audit(d), "ACC-02"), "FAIL")

    def test_missing_files_skip_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            r = ha.run_audit(d)
            self.assertTrue(all(x["status"] == "SKIP" for x in r))
            self.assertEqual(ha.score(r), 0)

    def test_fail_under_exit_code(self):
        self.assertEqual(ha.main(["--root", SAMPLE, "--fail-under", "90"]), 1)
        self.assertEqual(ha.main(["--root", SAMPLE]), 0)

    def test_grade(self):
        self.assertEqual((ha.grade(95), ha.grade(72), ha.grade(10)), ("A", "C", "F"))


if __name__ == "__main__":
    unittest.main()
