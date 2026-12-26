#!/usr/bin/env python3
"""Find signs of attack in SSH and web server logs."""
import argparse
import gzip
import json
import re
import sys
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

DEFAULTS = {
    "window_minutes": 10,
    "ssh_failures": 5,
    "ssh_spray_users": 4,
    "login_failures": 8,
    "not_found": 15,
    "login_paths": ["/login", "/signin", "/wp-login.php", "/api/login"],
    "ignore_ips": [],
}
ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SSH_LINE = re.compile(r"^(?P<time>\w{3}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\dT\S+) \S+ sshd(?:-session)?\[\d+\]: (?P<msg>.*)$")
SSH_FAIL = re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+")
SSH_OK = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
WEB_LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) ')
WEB_ATTACKS = [
    ("Path traversal attempt", re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I)),
    ("SQL injection attempt", re.compile(r"\bunion\b.{1,40}\bselect\b|'\s*(?:or|and)\s+['\d]|\bsleep\(\d", re.I)),
    ("Cross-site scripting attempt", re.compile(r"<script|javascript:|\bon(?:error|load)\s*=", re.I)),
    ("Sensitive file request", re.compile(r"/\.(?:env|git/)|/wp-config\.php|/id_rsa", re.I)),
    ("Command injection attempt", re.compile(r"[;|`]\s*(?:cat|wget|curl|bash|id)\b|\$\(", re.I)),
]


@dataclass
class Event:
    time: datetime
    kind: str
    ip: str
    user: str = ""
    path: str = ""
    method: str = ""
    status: int = 0


@dataclass
class Alert:
    severity: str
    title: str
    ip: str
    technique: str
    first: datetime
    last: datetime
    count: int = 1
    details: list = field(default_factory=list)


def parse_line(line, year):
    """Turn a log line into an Event, or None if it is not relevant."""
    if match := SSH_LINE.match(line):
        raw = match["time"]
        try:
            if raw[0].isdigit():
                time = datetime.fromisoformat(raw)
            else:
                time = datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        if time.tzinfo is None:
            time = time.replace(tzinfo=timezone.utc)
        for kind, pattern in (("ssh_fail", SSH_FAIL), ("ssh_ok", SSH_OK)):
            if found := pattern.match(match["msg"]):
                return Event(time, kind, found["ip"], user=found["user"])
        return None
    if match := WEB_LINE.match(line):
        try:
            time = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None
        return Event(time, "web", match["ip"], path=match["path"], method=match["method"], status=int(match["status"]))
    return None


def decode(path):
    """Undo up to two layers of URL encoding, a common way to hide attacks."""
    for _ in range(2):
        path = unquote_plus(path)
    return path


class Detector:
    """Reads events in time order and keeps one alert per rule and address."""

    def __init__(self, config=None):
        self.config = {**DEFAULTS, **(config or {})}
        self.window = timedelta(minutes=self.config["window_minutes"])
        self.recent = defaultdict(deque)
        self.alerts = {}

    def _track(self, key, event, value=""):
        """Add to a sliding window and return everything still inside it."""
        queue = self.recent[key]
        queue.append((event.time, value))
        return self._current(key, event.time)

    def _current(self, key, now):
        queue = self.recent[key]
        while queue and now - queue[0][0] > self.window:
            queue.popleft()
        return queue

    def _alert(self, severity, title, event, technique, first=None, count=1, detail=""):
        key = (title, event.ip)
        alert = self.alerts.get(key)
        if alert is None:
            alert = self.alerts[key] = Alert(severity, title, event.ip, technique, first or event.time, event.time, count)
        else:
            alert.last = max(alert.last, event.time)
            alert.count += 1
        if detail and detail not in alert.details and len(alert.details) < 5:
            alert.details.append(detail)

    def feed(self, event):
        if event.ip in self.config["ignore_ips"]:
            return
        if event.kind == "ssh_fail":
            queue = self._track(("ssh", event.ip), event, event.user)
            users = {user for _, user in queue}
            if len(queue) >= self.config["ssh_failures"]:
                self._alert("medium", "SSH password guessing", event, "T1110.001", queue[0][0], len(queue))
            if len(users) >= self.config["ssh_spray_users"]:
                self._alert("high", "SSH attempts against many users", event, "T1110.003", queue[0][0], len(queue),
                            f"{len(users)} different users")
        elif event.kind == "ssh_ok":
            queue = self._current(("ssh", event.ip), event.time)
            if len(queue) >= self.config["ssh_failures"]:
                self._alert("critical", "SSH login after repeated failures", event, "T1078", queue[0][0],
                            detail=f"signed in as {event.user} after {len(queue)} failures")
        elif event.kind == "web":
            self._web(event)

    def _web(self, event):
        text = decode(event.path)
        for title, pattern in WEB_ATTACKS:
            if pattern.search(text):
                # A 2xx reply does not prove success, but it should be looked at first.
                severity = "high" if 200 <= event.status < 300 else "medium"
                name = title + (" (server replied with success)" if severity == "high" else "")
                self._alert(severity, name, event, "T1190", detail=f"{event.method} {event.path[:150]} -> {event.status}")
        if event.status == 404:
            queue = self._track(("404", event.ip), event)
            if len(queue) >= self.config["not_found"]:
                self._alert("low", "Many missing pages requested", event, "T1595.003", queue[0][0], len(queue))
        page = event.path.split("?")[0]
        if event.method == "POST" and page in self.config["login_paths"] and event.status in (401, 403, 429):
            queue = self._track(("login", event.ip), event)
            if len(queue) >= self.config["login_failures"]:
                self._alert("medium", "Web login guessing", event, "T1110", queue[0][0], len(queue))

    def results(self):
        return sorted(self.alerts.values(), key=lambda a: (-ORDER[a.severity], a.first))


def read_events(paths, year):
    events, total = [], 0
    for path in paths:
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                total += 1
                if event := parse_line(line.rstrip("\n"), year):
                    events.append(event)
    return sorted(events, key=lambda e: e.time), total


def printable(text):
    """Log text is written by attackers, so remove terminal control characters."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", help="auth.log, access.log or .gz files")
    parser.add_argument("--config", help="JSON file with thresholds")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year for logs that leave it out")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--min-severity", choices=ORDER, default="low")
    args = parser.parse_args(argv)
    try:
        config = {}
        if args.config:
            with open(args.config, encoding="utf-8") as handle:
                config = json.load(handle)
            if unknown := set(config) - set(DEFAULTS):
                raise ValueError(f"unknown settings: {', '.join(sorted(unknown))}")
        events, total = read_events(args.logs, args.year)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    detector = Detector(config)
    for event in events:
        detector.feed(event)
    alerts = [a for a in detector.results() if ORDER[a.severity] >= ORDER[args.min_severity]]
    if args.json:
        print(json.dumps([asdict(a) for a in alerts], indent=2, default=lambda d: d.isoformat()))
    else:
        print(f"Read {total} lines, {len(events)} relevant events\n")
        for a in alerts:
            print(f"[{a.severity.upper():8}] {a.title}\n           {printable(a.ip)}  events: {a.count}  "
                  f"{a.first:%Y-%m-%d %H:%M:%S} to {a.last:%H:%M:%S}  ATT&CK {a.technique}")
            for detail in a.details:
                print(f"           - {printable(detail)}")
        print(f"\n{len(alerts)} alert(s)")
    return int(bool(alerts))


if __name__ == "__main__":
    sys.exit(main())
