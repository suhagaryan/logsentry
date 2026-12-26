import unittest
from pathlib import Path

import logsentry as ls

SAMPLES = Path(__file__).parent / "samples"


def run(lines, config=None):
    detector = ls.Detector(config)
    for line in lines:
        if event := ls.parse_line(line, 2026):
            detector.feed(event)
    return {a.title: a for a in detector.results()}


def fail(minute, user="root", ip="203.0.113.1"):
    return f"Mar  3 10:{minute:02d}:00 host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


def web(path, status=404):
    return f'203.0.113.2 - - [10/Mar/2026:12:00:00 +0530] "GET {path} HTTP/1.1" {status} 10 "-" "-"'


class ParserTests(unittest.TestCase):
    def test_syslog_and_iso_times(self):
        self.assertEqual(ls.parse_line(fail(5), 2026).time.isoformat(), "2026-03-03T10:05:00+00:00")
        line = "2026-03-03T10:05:00.123+05:30 host sshd-session[9]: Accepted publickey for a from 192.0.2.1 port 1 ssh2"
        self.assertEqual(ls.parse_line(line, 2000).kind, "ssh_ok")

    def test_leap_day_needs_the_right_year(self):
        line = "Feb 29 10:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2"
        self.assertIsNotNone(ls.parse_line(line, 2024))
        self.assertIsNone(ls.parse_line(line, 2025))

    def test_fake_address_in_username_is_not_trusted(self):
        event = ls.parse_line(fail(1, user="x from 192.0.2.99 port 1"), 2026)
        self.assertEqual(event.ip, "203.0.113.1")

    def test_other_lines_are_ignored(self):
        self.assertIsNone(ls.parse_line("nonsense", 2026))


class RuleTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        self.assertNotIn("SSH password guessing", run([fail(i) for i in range(4)]))
        self.assertIn("SSH password guessing", run([fail(i) for i in range(5)]))

    def test_slow_failures_fall_outside_the_window(self):
        self.assertEqual(run([fail(i * 11) for i in range(5)]), {})

    def test_success_after_failures_is_critical(self):
        ok = "Mar  3 10:06:00 host sshd[1]: Accepted password for root from 203.0.113.1 port 22 ssh2"
        self.assertEqual(run([fail(i) for i in range(5)] + [ok])["SSH login after repeated failures"].severity, "critical")
        self.assertEqual(run([fail(1), ok]), {})

    def test_spray(self):
        self.assertIn("SSH attempts against many users", run([fail(i, user=f"u{i}") for i in range(4)]))

    def test_double_encoded_traversal(self):
        self.assertIn("Path traversal attempt", run([web("/a?f=%252e%252e%252fx")]))

    def test_success_reply_is_raised(self):
        self.assertIn("SQL injection attempt (server replied with success)", run([web("/?q=1+union+select+2", 200)]))

    def test_normal_search_is_quiet(self):
        self.assertEqual(run([web("/search?q=student+union+events", 200)]), {})

    def test_ignored_address(self):
        self.assertEqual(run([fail(i) for i in range(6)], {"ignore_ips": ["203.0.113.1"]}), {})

    def test_samples(self):
        events, _ = ls.read_events([SAMPLES / "auth.log", SAMPLES / "access.log"], 2026)
        detector = ls.Detector()
        for event in events:
            detector.feed(event)
        alerts = detector.results()
        self.assertEqual(alerts[0].severity, "critical")
        self.assertNotIn("192.0.2.5", {a.ip for a in alerts})


if __name__ == "__main__":
    unittest.main()
