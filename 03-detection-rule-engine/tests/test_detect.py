import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import detect

HERE = os.path.dirname(__file__)
RULES = detect.load_rules(os.path.join(HERE, "..", "rules", "default_rules.json"))
LOG = os.path.join(HERE, "..", "samples", "sample_auth.log")


def ev(lines):
    return detect.load_events(lines, 2026)


def fail(sec, ip="1.2.3.4"):
    return f"Nov 27 10:00:{sec:02d} h sshd[1]: Failed password for root from {ip} port 22 ssh2"


class DetectTests(unittest.TestCase):
    def test_parse_failed_login(self):
        e = detect.parse_line(fail(5), 2026)
        self.assertEqual((e["event"], e["user"], e["ip"]), ("ssh_failed_login", "root", "1.2.3.4"))

    def test_unrelated_lines_ignored(self):
        self.assertIsNone(detect.parse_line("Nov 27 10:00:00 h CRON[1]: session opened", 2026))
        self.assertIsNone(detect.parse_line("garbage", 2026))

    def test_threshold_fires_once_per_burst(self):
        alerts = detect.evaluate(RULES, ev([fail(s) for s in range(0, 12, 2)]))
        ids = [a["rule_id"] for a in alerts]
        self.assertEqual(ids.count("DET-001"), 1)

    def test_threshold_respects_window(self):
        lines = [f"Nov 27 10:0{m}:00 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2" for m in range(5)]
        alerts = detect.evaluate(RULES, ev(lines))  # one per minute: never 5 within 60s
        self.assertNotIn("DET-001", [a["rule_id"] for a in alerts])

    def test_threshold_groups_by_ip(self):
        lines = [fail(s, ip=f"10.0.0.{s}") for s in range(5)]
        self.assertEqual(detect.evaluate(RULES, ev(lines)), [])

    def test_sequence_success_after_failures(self):
        lines = [fail(1), fail(2), fail(3),
                 "Nov 27 10:00:10 h sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2"]
        ids = {a["rule_id"] for a in detect.evaluate(RULES, ev(lines))}
        self.assertIn("DET-003", ids)
        self.assertIn("DET-004", ids)  # root login

    def test_sequence_needs_minimum_failures(self):
        lines = [fail(1), "Nov 27 10:00:10 h sshd[1]: Accepted password for bob from 1.2.3.4 port 22 ssh2"]
        self.assertNotIn("DET-003", {a["rule_id"] for a in detect.evaluate(RULES, ev(lines))})

    def test_sample_log_end_to_end(self):
        with open(LOG) as fh:
            events = ev(fh.read().splitlines())
        ids = {a["rule_id"] for a in detect.evaluate(RULES, events)}
        self.assertEqual(ids, {"DET-001", "DET-002", "DET-003", "DET-004", "DET-005", "DET-006"})

    def test_benign_activity_is_quiet(self):
        lines = ["Nov 27 09:00:00 h sshd[1]: Accepted publickey for alice from 192.0.2.10 port 1 ssh2",
                 "Nov 27 09:05:00 h sudo:  alice : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update"]
        self.assertEqual(detect.evaluate(RULES, ev(lines)), [])

    def test_invalid_rule_rejected(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([{"id": "X", "name": "n", "severity": "low", "type": "bogus"}], f)
        with self.assertRaises(ValueError):
            detect.load_rules(f.name)
        os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
