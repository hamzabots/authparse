#!/usr/bin/env python3
"""Tests for authparse. Run: python3 test_authparse.py"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authparse  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROG = os.path.join(HERE, "authparse.py")
SAMPLE = os.path.join(HERE, "sample-auth.log")
SAMPLE_ISO = os.path.join(HERE, "sample-auth-iso.log")

# Keep the environment's own GeoIP database out of the run so results are
# reproducible on any machine.
BASE = [sys.executable, PROG, "--no-geoip"]

passed = failed = 0


def check(name, got, want):
    global passed, failed
    if got == want:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}\n         got:  {got!r}\n         want: {want!r}")


def parse(line, year=2026):
    return authparse.parse_line(line, year, datetime(year, 12, 31))


# ---------------------------------------------------------------- field extraction
print("field extraction")

ev = parse("Aug  4 03:12:52 web01 sshd[9016]: "
           "Failed password for root from 203.0.113.44 port 51230 ssh2")
check("failed: outcome", ev.outcome, "failure")
check("failed: event", ev.event, "failed_password")
check("failed: user", ev.user, "root")
check("failed: ip", ev.source_ip, "203.0.113.44")
check("failed: port", ev.source_port, 51230)
check("failed: not flagged invalid", ev.invalid_user, False)
check("failed: host", ev.hostname, "web01")
check("failed: pid", ev.pid, 9016)
check("failed: timestamp", ev.timestamp, datetime(2026, 8, 4, 3, 12, 52))

ev = parse("Aug  4 03:12:41 web01 sshd[9012]: Failed password for invalid user "
           "admin from 203.0.113.44 port 51102 ssh2")
check("failed-invalid: user is clean", ev.user, "admin")
check("failed-invalid: flag set", ev.invalid_user, True)

ev = parse("Aug  4 03:14:22 web01 sshd[9101]: "
           "Accepted password for deploy from 192.0.2.15 port 60122 ssh2")
check("accepted: outcome", ev.outcome, "success")
check("accepted: user", ev.user, "deploy")
check("accepted: method", ev.method, "password")

ev = parse("Aug  4 03:12:47 web01 sshd[9014]: "
           "Invalid user oracle from 203.0.113.44 port 51188")
check("invalid_user: event", ev.event, "invalid_user")
check("invalid_user: user", ev.user, "oracle")
check("invalid_user: outcome", ev.outcome, "failure")

ev = parse("Aug  4 03:11:20 web01 sshd[9001]: Invalid user backup from 10.0.0.1")
check("invalid_user w/o port", (ev.user, ev.source_ip, ev.source_port),
      ("backup", "10.0.0.1", None))

ev = parse("Aug  4 03:16:02 web01 sshd[9155]: "
           "Failed password for backup from 2001:db8::dead:beef port 47712 ssh2")
check("ipv6 source", ev.source_ip, "2001:db8::dead:beef")

ev = parse("Aug  4 03:15:33 web01 sshd[9140]: Accepted publickey for ci-runner "
           "from 192.0.2.90 port 33210 ssh2: RSA SHA256:9kQmZ0V1oXbP2sNc")
check("publickey: event", ev.event, "accepted_publickey")
check("publickey: key material not in user", ev.user, "ci-runner")

ev = parse("2026-08-04T03:18:01.115003+00:00 web01 sshd[9200]: "
           "Accepted password for root from 203.0.113.44 port 52140 ssh2")  # noqa
check("iso8601 stamp parsed", ev.timestamp.isoformat(), "2026-08-04T03:18:01.115003+00:00")
check("iso8601 user", ev.user, "root")

ev = parse("<38>Aug  4 03:12:52 web01 sshd[9016]: "
           "Failed password for root from 198.51.100.9 port 22 ssh2")
check("syslog priority prefix", ev.source_ip, "198.51.100.9")

# ---------------------------------------------------------------- non-events
print("\nlines that must NOT produce records")
for junk in [
    "Aug  4 03:13:01 web01 CRON[9021]: pam_unix(cron:session): session opened for user root by (uid=0)",
    "Aug  4 03:13:09 web01 sudo:   deploy : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls",
    "Aug  4 03:16:40 web01 systemd-logind[712]: New session 42 of user deploy.",
    "Aug  4 03:11:02 web01 sshd[8801]: Server listening on 0.0.0.0 port 22.",
    "Aug  4 03:14:22 web01 sshd[9101]: pam_unix(sshd:session): session opened for user deploy by (uid=0)",
    "this is not a syslog line at all",
    "",
    "   ",
]:
    check(f"ignored: {junk[:52]!r}", parse(junk), None)

# ---------------------------------------------------------------- year rollover
print("\nyear inference")
ev = authparse.parse_line("Dec 31 23:59:01 web01 sshd[1]: Failed password for "
                          "root from 10.0.0.2 port 22 ssh2",
                          2026, datetime(2026, 1, 2, 0, 0, 0))
check("Dec line in a Jan-mtime file rolls back a year", ev.timestamp.year, 2025)
ev = authparse.parse_line("Jan  2 00:00:01 web01 sshd[1]: Failed password for "
                          "root from 10.0.0.2 port 22 ssh2",
                          2026, datetime(2026, 1, 2, 0, 0, 0))
check("Jan line keeps reference year", ev.timestamp.year, 2026)

# ---------------------------------------------------------------- static CLI
print("\nstatic mode (CLI)")
out = subprocess.run(BASE + [SAMPLE, "--alerts", "off"],
                     capture_output=True, text=True)
recs = [json.loads(l) for l in out.stdout.splitlines()]
check("record count", len(recs), 25)
check("exit code", out.returncode, 0)
check("no stderr", out.stderr, "")
check("failures", sum(r["outcome"] == "failure" for r in recs), 21)
check("successes", sum(r["outcome"] == "success" for r in recs), 4)
check("all tagged as events", {r["record_type"] for r in recs}, {"event"})

out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--only", "success"],
                     capture_output=True, text=True)
recs = [json.loads(l) for l in out.stdout.splitlines()]
check("--only success", [r["user"] for r in recs],
      ["root", "deploy", "ci-runner", "deploy"])

out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--ip", "198.51.100.7"],
                     capture_output=True, text=True)
check("--ip filter", len(out.stdout.splitlines()), 6)

out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--user", "root",
                             "--only", "failure"], capture_output=True, text=True)
check("--user + --only", len(out.stdout.splitlines()), 4)

out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--format", "csv"],
                     capture_output=True, text=True)
check("csv header", out.stdout.splitlines()[0].split(",")[:4],
      ["record_type", "timestamp", "raw_timestamp", "hostname"])
check("csv rows", len(out.stdout.strip().splitlines()), 26)  # 25 + header

out = subprocess.run(BASE + [SAMPLE, "--format", "csv"],
                     capture_output=True, text=True)
check("csv keeps alerts out of stdout",
      all("alert" not in l for l in out.stdout.splitlines()), True)
check("csv sends alerts to stderr as json",
      json.loads(out.stderr.splitlines()[0])["record_type"], "alert")

out = subprocess.run(BASE + [SAMPLE, "--summary"], capture_output=True, text=True)
check("summary reports alerts", "== 5 alerts" in out.stdout, True)
check("summary shows compromise", "suspected compromise" in out.stdout, True)
check("summary does not duplicate alerts on stderr", out.stderr, "")

out = subprocess.run(BASE + ["-", "--alerts", "off"], stdin=open(SAMPLE),
                     capture_output=True, text=True)
check("reads stdin", len(out.stdout.splitlines()), 25)

out = subprocess.run(BASE + [SAMPLE_ISO, "--alerts", "off"],
                     capture_output=True, text=True)
recs = [json.loads(l) for l in out.stdout.splitlines()]
check("iso sample parses", len(recs), 5)
check("iso timestamps kept aware", recs[0]["timestamp"].endswith("+00:00"), True)

# gzip input
tmp = tempfile.mkdtemp()
try:
    import gzip
    gz = os.path.join(tmp, "auth.log.gz")
    with open(SAMPLE, "rb") as src, gzip.open(gz, "wb") as dst:
        dst.write(src.read())
    out = subprocess.run(BASE + [gz, "--alerts", "off"],
                         capture_output=True, text=True)
    check("reads .gz", len(out.stdout.splitlines()), 25)

    out = subprocess.run(BASE + [SAMPLE, gz, "--alerts", "off"],
                         capture_output=True, text=True)
    check("multiple files", len(out.stdout.splitlines()), 50)

    out = subprocess.run(BASE + [os.path.join(tmp, "nope.log")],
                         capture_output=True, text=True)
    check("missing file exits 1", out.returncode, 1)
    check("missing file warns", "No such file" in out.stderr, True)
finally:
    shutil.rmtree(tmp)

# ---------------------------------------------------------------- follow mode
print("\nfollow mode (-f)")
tmp = tempfile.mkdtemp()
try:
    live = os.path.join(tmp, "auth.log")
    with open(live, "w") as f:
        f.write("Aug  4 03:00:00 web01 sshd[1]: Failed password for old "
                "from 10.0.0.1 port 22 ssh2\n")

    proc = subprocess.Popen(BASE + ["-f", live, "--poll", "0.05",
                                    "--alerts", "off"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1)
    time.sleep(0.6)  # let it seek to EOF

    # 1. a normal appended line
    with open(live, "a") as f:
        f.write("Aug  4 03:20:01 web01 sshd[2]: Failed password for root "
                "from 203.0.113.99 port 40001 ssh2\n")
        f.flush()
    time.sleep(0.4)

    # 2. a line written in two pieces - must not emit until the newline lands
    with open(live, "a") as f:
        f.write("Aug  4 03:20:05 web01 sshd[3]: Invalid user admin from ")
        f.flush()
    time.sleep(0.3)
    with open(live, "a") as f:
        f.write("203.0.113.99 port 40002\n")
        f.flush()
    time.sleep(0.4)

    # 3. logrotate-style rotation: move aside, create a fresh file
    os.rename(live, live + ".1")
    with open(live, "w") as f:
        f.write("Aug  4 03:21:00 web01 sshd[4]: Accepted password for deploy "
                "from 192.0.2.15 port 40003 ssh2\n")
        f.flush()
    time.sleep(1.6)  # rotation check runs on a ~1s cadence

    # 4. copytruncate-style: truncate in place, write again
    with open(live, "w") as f:
        f.write("Aug  4 03:22:00 web01 sshd[5]: Failed password for invalid user "
                "guest from 198.51.100.5 port 40004 ssh2\n")
        f.flush()
    time.sleep(1.6)

    proc.terminate()
    stdout, stderr = proc.communicate(timeout=5)
    recs = [json.loads(l) for l in stdout.splitlines() if l.strip()]

    check("pre-existing line not replayed",
          all(r["user"] != "old" for r in recs), True)
    check("streamed 4 new events", len(recs), 4)
    check("appended line", (recs[0]["user"], recs[0]["source_ip"]),
          ("root", "203.0.113.99"))
    check("split line reassembled", (recs[1]["event"], recs[1]["user"],
                                     recs[1]["source_port"]),
          ("invalid_user", "admin", 40002))
    check("survives rotation", (recs[2]["outcome"], recs[2]["user"]),
          ("success", "deploy"))
    check("survives truncation", (recs[3]["user"], recs[3]["invalid_user"]),
          ("guest", True))
    check("follow mode quiet on stderr", stderr.strip(), "")

    # -n replays the tail before following
    proc = subprocess.Popen(BASE + ["-f", live, "-n", "10", "--poll", "0.05",
                                    "--alerts", "off"],
                            stdout=subprocess.PIPE, text=True, bufsize=1)
    time.sleep(0.8)
    proc.terminate()
    stdout, _ = proc.communicate(timeout=5)
    check("-n replays existing lines",
          len([l for l in stdout.splitlines() if l.strip()]), 1)
finally:
    shutil.rmtree(tmp)

# ---------------------------------------------------------------- detection
print("\ndetection: brute force (sliding window)")


def make_events(specs, host="web01"):
    """specs: (offset_seconds, outcome, user, ip, invalid) -> AuthEvent list."""
    base = datetime(2026, 8, 4, 3, 0, 0)
    out = []
    for i, (off, outcome, user, ip, invalid) in enumerate(specs, start=1):
        out.append(authparse.AuthEvent(
            raw_timestamp="", hostname=host, process="sshd", pid=1,
            event="invalid_user" if invalid else (
                "accepted_password" if outcome == "success" else "failed_password"),
            outcome=outcome, user=user, invalid_user=invalid, source_ip=ip,
            source_port=22, method="password", message="", line_no=i,
            timestamp=base + timedelta(seconds=off),
        ))
    return out


def run_detector(events, **kw):
    kw.setdefault("check_passwd", False)
    det = authparse.Detector(**kw)
    fired = []
    for ev in events:
        fired.extend(det.feed(ev))
    return fired


# 5 failures with a threshold of "more than 5" must stay quiet.
alerts = run_detector(make_events(
    [(i * 10, "failure", "root", "10.0.0.1", False) for i in range(5)]))
check("5 failures under threshold", alerts, [])

alerts = run_detector(make_events(
    [(i * 10, "failure", "root", "10.0.0.1", False) for i in range(6)]))
check("6 failures alert", [(a.alert_type, a.severity) for a in alerts],
      [("brute_force", "medium")])
check("alert counts attempts", alerts[0].attempt_count, 6)

# The sliding-window case: 6 attempts 2 minutes apart. Clock-aligned 10-minute
# buckets split these 5/1 and would never fire; a sliding window sees 6.
slow = make_events([(60 + i * 120, "failure", "postgres", "10.0.0.2", False)
                    for i in range(6)])
alerts = run_detector(slow)
check("slow paced attack still caught", len(alerts), 1)
check("slow attack spans the full window", alerts[0].window_span_seconds, 600)

# Spread the same 6 beyond the window and it must go quiet again.
spread = make_events([(i * 200, "failure", "postgres", "10.0.0.2", False)
                      for i in range(6)])
check("attempts outside window do not accumulate", run_detector(spread), [])

# 18 failures = 3x threshold. Fires medium at 6, then escalates to high at 15;
# suppression must not lock the alert at its opening severity.
alerts = run_detector(make_events(
    [(i * 5, "failure", "root", "10.0.0.3", False) for i in range(18)]))
check("severity escalates with volume", [a.severity for a in alerts],
      ["medium", "high"])
check("escalates once, not per attempt", len(alerts), 2)
check("escalation reports the larger count", alerts[1].attempt_count, 15)

# success after failures -> critical
alerts = run_detector(make_events(
    [(i * 10, "failure", "root", "10.0.0.4", False) for i in range(6)]
    + [(70, "success", "root", "10.0.0.4", False)]))
check("success after failures is critical",
      [a.severity for a in alerts], ["medium", "critical"])
check("critical names the account", "'root'" in alerts[-1].detail, True)

print("\ndetection: username enumeration")

# 3 distinct nonexistent users, one attempt each: enumeration but not brute force
enum = make_events([(0, "failure", "git", "10.0.0.5", True),
                    (120, "failure", "jenkins", "10.0.0.5", True),
                    (240, "failure", "ansible", "10.0.0.5", True)])
alerts = run_detector(enum)
check("enumeration fires on distinct users",
      [a.alert_type for a in alerts], ["user_enumeration"])
check("enumeration lists usernames", alerts[0].usernames,
      ["ansible", "git", "jenkins"])
check("enumeration is not brute force",
      all(a.alert_type != "brute_force" for a in alerts), True)

# Same volume against ONE nonexistent user is not enumeration.
same = make_events([(i * 60, "failure", "git", "10.0.0.6", True) for i in range(3)])
check("repeat attempts on one user are not enumeration", run_detector(same), [])

# A username that exists locally is not enumeration evidence.
known = make_events([(0, "failure", "git", "10.0.0.7", True),
                     (60, "failure", "jenkins", "10.0.0.7", True),
                     (120, "failure", "deploy", "10.0.0.7", True)])
check("passwd-known user excluded from enumeration",
      run_detector(known, known_users={"deploy"}, check_passwd=True), [])
check("same events alert when passwd check is off",
      len(run_detector(known)), 1)

check("--enum-threshold 1 flags every invalid user",
      len(run_detector(make_events([(0, "failure", "git", "10.0.0.8", True)]),
                       enum_threshold=1)), 1)

# ---------------------------------------------------------------- geo
print("\ndetection: impossible travel")


class StubGeo:
    """Stands in for a GeoLite2 reader so the check is testable without one."""

    PLACES = {
        "10.1.0.1": ("US", "New York", 40.7128, -74.0060),
        "10.2.0.1": ("SG", "Singapore", 1.3521, 103.8198),
        "10.3.0.1": ("US", "Newark", 40.7357, -74.1724),   # ~15 km from NYC
        "10.4.0.1": ("GB", "London", 51.5074, -0.1278),
    }

    def lookup(self, ip):
        p = self.PLACES.get(ip)
        if not p:
            return None
        return authparse.GeoLocation(country=p[1] and p[0], country_code=p[0],
                                     city=p[1], lat=p[2], lon=p[3])


check("haversine NYC->Singapore",
      round(authparse.haversine_km(40.7128, -74.0060, 1.3521, 103.8198) / 100),
      153)  # ~15,300 km

# NYC then Singapore 1 hour later: ~15,300 km/h.
alerts = run_detector(make_events([(0, "success", "deploy", "10.1.0.1", False),
                                   (3600, "success", "deploy", "10.2.0.1", False)]),
                      geo=StubGeo())
check("impossible travel fires",
      [a.alert_type for a in alerts], ["impossible_travel"])
check("severity critical for absurd speed", alerts[0].severity, "critical")
check("reports distance", round(alerts[0].distance_km / 1000), 15)
check("reports implied speed", round(alerts[0].implied_speed_kmh) > 15000, True)
check("reports gap", alerts[0].time_gap_seconds, 3600)
check("records both endpoints",
      [l["location"] for l in alerts[0].locations],
      ["New York, US", "Singapore, SG"])
check("names the account", alerts[0].usernames, ["deploy"])

# Same trip with 30 hours between logins is a normal flight.
check("plausible travel does not fire",
      run_detector(make_events([(0, "success", "deploy", "10.1.0.1", False),
                                (108000, "success", "deploy", "10.2.0.1", False)]),
                   geo=StubGeo()), [])

# NYC -> Newark in a minute: real distance, but inside the GeoIP jitter floor.
check("short hop below distance floor ignored",
      run_detector(make_events([(0, "success", "deploy", "10.1.0.1", False),
                                (60, "success", "deploy", "10.3.0.1", False)]),
                   geo=StubGeo()), [])

# Different accounts from far apart are unrelated.
check("different users are not compared",
      run_detector(make_events([(0, "success", "alice", "10.1.0.1", False),
                                (60, "success", "bob", "10.2.0.1", False)]),
                   geo=StubGeo()), [])

# Two logins from the same IP can't be travel.
check("same ip twice ignored",
      run_detector(make_events([(0, "success", "deploy", "10.1.0.1", False),
                                (60, "success", "deploy", "10.1.0.1", False)]),
                   geo=StubGeo()), [])

# Failures don't establish a location - only successful logins do.
check("failed logins do not seed a location",
      run_detector(make_events([(0, "failure", "deploy", "10.1.0.1", False),
                                (60, "success", "deploy", "10.2.0.1", False)]),
                   geo=StubGeo()), [])

# An IP the database doesn't know must not break the chain.
check("unknown ip tolerated",
      run_detector(make_events([(0, "success", "deploy", "10.1.0.1", False),
                                (60, "success", "deploy", "10.9.9.9", False),
                                (120, "success", "deploy", "10.2.0.1", False)]),
                   geo=StubGeo())[0].alert_type, "impossible_travel")

check("threshold is configurable",
      run_detector(make_events([(0, "success", "deploy", "10.1.0.1", False),
                                (3600, "success", "deploy", "10.2.0.1", False)]),
                   geo=StubGeo(), max_speed_kmh=20000), [])

print("\ngeoip: graceful degradation")
g = authparse.GeoIP(None)
check("no database -> unavailable", g.available, False)
check("no database -> explains why", "README" in g.reason, True)
check("no database -> lookup returns None", g.lookup("8.8.8.8"), None)

g = authparse.GeoIP("/nonexistent/GeoLite2-City.mmdb")
check("missing file -> unavailable", g.available, False)
check("missing file -> names the path", "/nonexistent" in g.reason, True)

tmp = tempfile.mkdtemp()
try:
    junk = os.path.join(tmp, "GeoLite2-City.mmdb")
    with open(junk, "wb") as f:
        f.write(b"this is not an mmdb file")
    g = authparse.GeoIP(junk)
    check("corrupt database -> unavailable, no crash", g.available, False)
    check("corrupt database -> lookup returns None", g.lookup("8.8.8.8"), None)

    # detector must run normally with geo disabled
    check("detector works with geo=None",
          len(run_detector(make_events(
              [(i * 10, "failure", "root", "10.0.0.9", False) for i in range(6)]),
              geo=None)), 1)

    # CLI: missing db warns on stderr, still emits records, exit 0
    out = subprocess.run([sys.executable, PROG, SAMPLE, "--geoip-db",
                          os.path.join(tmp, "absent.mmdb"), "--alerts", "off"],
                         capture_output=True, text=True)
    check("cli missing db exits 0", out.returncode, 0)
    check("cli missing db warns", "skipping geolocation" in out.stderr, True)
    check("cli missing db still parses", len(out.stdout.splitlines()), 25)

    env = dict(os.environ, AUTHPARSE_GEOIP_DB=os.path.join(tmp, "fromenv.mmdb"))
    out = subprocess.run([sys.executable, PROG, SAMPLE, "--alerts", "off"],
                         capture_output=True, text=True, env=env)
    check("env var honoured for db path", "fromenv.mmdb" in out.stderr, True)
finally:
    shutil.rmtree(tmp)

check("explicit path beats env var",
      authparse.resolve_geoip_path("/explicit/path.mmdb"), "/explicit/path.mmdb")

# The maxminddb backend hands back raw GeoLite2 records; normalising them is
# pure logic, so it is testable without the library or the database itself.
raw = {
    "city": {"names": {"en": "Amsterdam"}},
    "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
    "location": {"latitude": 52.3740, "longitude": 4.8897, "accuracy_radius": 20},
}
loc = authparse.GeoIP._from_raw(raw)
check("raw record -> city", loc.city, "Amsterdam")
check("raw record -> country", loc.country, "Netherlands")
check("raw record -> code", loc.country_code, "NL")
check("raw record -> coords", (loc.lat, loc.lon), (52.3740, 4.8897))
check("raw record -> label", loc.label(), "Amsterdam, Netherlands")
check("raw record -> has coords", loc.has_coords, True)

# Country-level records (no city) are common in GeoLite2 and must still work.
loc = authparse.GeoIP._from_raw(
    {"country": {"iso_code": "JP", "names": {"en": "Japan"}},
     "location": {"latitude": 35.69, "longitude": 139.69}})
check("country-only record", loc.label(), "Japan")

# Some records carry no location block at all.
loc = authparse.GeoIP._from_raw({"country": {"iso_code": "AQ"}})
check("record without coords", loc.has_coords, False)
check("record without coords still labels", loc.label(), "AQ")
check("empty record", authparse.GeoIP._from_raw({}), None)

# Registered-country fallback for anonymous proxies / satellite ranges.
loc = authparse.GeoIP._from_raw(
    {"registered_country": {"iso_code": "CH", "names": {"en": "Switzerland"}}})
check("registered_country fallback", loc.country, "Switzerland")

check("private ip is not geolocated", authparse.GeoIP._is_routable("10.0.0.1"), False)
check("loopback is not geolocated", authparse.GeoIP._is_routable("127.0.0.1"), False)
check("public ip is routable", authparse.GeoIP._is_routable("8.8.8.8"), True)
check("public ipv6 is routable",
      authparse.GeoIP._is_routable("2606:4700:4700::1111"), True)
check("garbage ip rejected", authparse.GeoIP._is_routable("not-an-ip"), False)

# ---------------------------------------------------------------- alerts CLI
print("\nalerts (CLI)")
out = subprocess.run(BASE + [SAMPLE, "--alerts", "only"],
                     capture_output=True, text=True)
alerts = [json.loads(l) for l in out.stdout.splitlines()]
check("sample produces 5 alerts", len(alerts), 5)
check("all records are alerts", {a["record_type"] for a in alerts}, {"alert"})
kinds = [(a["alert_type"], a["severity"], a["source_ip"]) for a in alerts]
check("expected alert set", kinds, [
    ("brute_force", "medium", "203.0.113.44"),
    ("user_enumeration", "medium", "203.0.113.44"),
    ("brute_force", "critical", "203.0.113.44"),
    ("brute_force", "medium", "198.51.100.7"),
    ("user_enumeration", "medium", "192.0.2.200"),
])
check("slow attack detected in sample",
      [a["window_span_seconds"] for a in alerts if a["source_ip"] == "198.51.100.7"],
      [600])

out = subprocess.run(BASE + [SAMPLE], capture_output=True, text=True)
mixed = [json.loads(l) for l in out.stdout.splitlines()]
check("inline mode interleaves",
      (sum(r["record_type"] == "event" for r in mixed),
       sum(r["record_type"] == "alert" for r in mixed)), (25, 5))

out = subprocess.run(BASE + [SAMPLE, "--alerts", "only", "--fail-threshold", "2"],
                     capture_output=True, text=True)
tighter = [json.loads(l) for l in out.stdout.splitlines()]
check("lower threshold finds more", len(tighter) > 5, True)
check("lower threshold now flags the enumerating scanner too",
      ("brute_force", "192.0.2.200") in
      [(a["alert_type"], a["source_ip"]) for a in tighter], True)

# A window shorter than the attacker's pacing is how you MISS the slow attack -
# the sliding window only helps if it is wider than the gap between attempts.
out = subprocess.run(BASE + [SAMPLE, "--alerts", "only", "--window", "1"],
                     capture_output=True, text=True)
check("window narrower than pacing misses the slow attack",
      any(json.loads(l)["source_ip"] == "198.51.100.7"
          for l in out.stdout.splitlines()), False)

# Display filters must not disarm detection.
out = subprocess.run(BASE + [SAMPLE, "--only", "success"],
                     capture_output=True, text=True)
recs = [json.loads(l) for l in out.stdout.splitlines()]
check("--only still emits alerts",
      sum(r["record_type"] == "alert" for r in recs), 5)
check("--only filters events",
      {r["outcome"] for r in recs if r["record_type"] == "event"}, {"success"})

out = subprocess.run(BASE + [SAMPLE, "--format", "table", "--alerts", "only"],
                     capture_output=True, text=True)
check("table alerts render", "** ALERT [CRITICAL]" in out.stdout, True)

# ---------------------------------------------------------------- alert output
print("\nalert output: json log")
tmp = tempfile.mkdtemp()
try:
    log = os.path.join(tmp, "alerts.jsonl")
    out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--alert-log", log],
                         capture_output=True, text=True)
    check("alert log exit 0", out.returncode, 0)
    check("events still on stdout", len(out.stdout.splitlines()), 25)
    check("no alerts on stdout with --alerts off",
          all(json.loads(l)["record_type"] == "event"
              for l in out.stdout.splitlines()), True)
    written = [json.loads(l) for l in open(log)]
    check("alert log has all alerts", len(written), 5)
    check("alert log entries are alerts",
          {a["record_type"] for a in written}, {"alert"})
    check("alert log is valid jsonl with full schema",
          set(written[0]) == set(authparse.ALERT_FIELDS), True)

    # Detection must keep running even when nothing goes to stdout.
    subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--alert-log", log],
                   capture_output=True, text=True)
    check("alert log appends across runs", len(open(log).readlines()), 10)

    out = subprocess.run(BASE + [SAMPLE, "--no-detect", "--alert-log", log],
                         capture_output=True, text=True)
    check("--no-detect writes nothing", len(open(log).readlines()), 10)
    check("--no-detect still parses", len(out.stdout.splitlines()), 25)

    out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--alert-log", "-"],
                         capture_output=True, text=True)
    check("alert log to stdout",
          sum(json.loads(l)["record_type"] == "alert"
              for l in out.stdout.splitlines()), 5)
finally:
    shutil.rmtree(tmp)

print("\nalert output: console summary and colour")
out = subprocess.run(BASE + [SAMPLE, "--alerts", "off",
                             "--console-summary", "always", "--color", "always"],
                     capture_output=True, text=True)
check("console summary on stderr", "== 5 alerts" in out.stderr, True)
check("stdout stays machine-readable",
      all(json.loads(l)["record_type"] == "event"
          for l in out.stdout.splitlines()), True)
check("critical severity coloured", "\033[1;97;41m" in out.stderr, True)
check("medium severity coloured", "\033[1;33m" in out.stderr, True)
check("colour is reset", "\033[0m" in out.stderr, True)

out = subprocess.run(BASE + [SAMPLE, "--alerts", "off",
                             "--console-summary", "always", "--color", "never"],
                     capture_output=True, text=True)
check("colour never -> no escapes", "\033[" in out.stderr, False)
check("summary still readable without colour", "CRITICAL" in out.stderr, True)

out = subprocess.run(BASE + [SAMPLE, "--alerts", "off",
                             "--console-summary", "never"],
                     capture_output=True, text=True)
check("console summary never", out.stderr, "")

# Not a terminal under capture, so auto must stay quiet.
out = subprocess.run(BASE + [SAMPLE, "--alerts", "off"],
                     capture_output=True, text=True)
check("console summary auto is off when piped", out.stderr, "")

env = dict(os.environ, NO_COLOR="1")
out = subprocess.run(BASE + [SAMPLE, "--alerts", "off",
                             "--console-summary", "always"],
                     capture_output=True, text=True, env=env)
check("NO_COLOR honoured", "\033[" in out.stderr, False)

check("supports_color never", authparse.supports_color(sys.stdout, "never"), False)
check("supports_color always", authparse.supports_color(sys.stdout, "always"), True)
check("paint is a no-op when disabled",
      authparse.paint("x", authparse.ANSI_BOLD, False), "x")

print("\nalert output: webhook")

import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402

received = []
server_mode = {"status": 200}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        received.append({
            "path": self.path,
            "content_type": self.headers.get("Content-Type"),
            "user_agent": self.headers.get("User-Agent"),
            "auth": self.headers.get("Authorization"),
            "body": json.loads(body.decode()),
        })
        self.send_response(server_mode["status"])
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


httpd = HTTPServer(("127.0.0.1", 0), Handler)
port = httpd.server_port
thread = threading.Thread(target=httpd.serve_forever, daemon=True)
thread.start()
url = f"http://127.0.0.1:{port}/webhook/authparse"

try:
    out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--webhook", url,
                                 "--webhook-header", "Authorization: Bearer t0k3n"],
                         capture_output=True, text=True)
    check("webhook exit 0", out.returncode, 0)
    check("one POST per alert", len(received), 5)
    check("posts to the given path", received[0]["path"], "/webhook/authparse")
    check("content-type json", received[0]["content_type"], "application/json")
    check("sends user-agent",
          received[0]["user_agent"].startswith("authparse/"), True)
    check("custom header passed through", received[0]["auth"], "Bearer t0k3n")
    check("body is one full alert object",
          set(received[0]["body"]) == set(authparse.ALERT_FIELDS), True)
    check("body carries severity",
          [r["body"]["severity"] for r in received].count("critical"), 1)
    check("delivery counted on stderr", "webhook delivered 5, failed 0"
          in out.stderr, True)

    # Server errors must warn and continue, not abort the run.
    received.clear()
    server_mode["status"] = 500
    out = subprocess.run(BASE + [SAMPLE, "--alerts", "off", "--webhook", url,
                                 "--webhook-retries", "2"],
                         capture_output=True, text=True)
    check("5xx does not crash the run", out.returncode, 0)
    check("5xx retried once per alert", len(received), 10)  # 5 alerts x 2
    check("5xx warns", "HTTP 500" in out.stderr, True)
    check("5xx counted as failures", "delivered 0, failed 5" in out.stderr, True)
    check("parsing unaffected by webhook failure",
          len(out.stdout.splitlines()), 25)
    server_mode["status"] = 200

    # All three sinks at once.
    received.clear()
    tmp = tempfile.mkdtemp()
    try:
        log = os.path.join(tmp, "a.jsonl")
        out = subprocess.run(BASE + [SAMPLE, "--webhook", url, "--alert-log", log,
                                     "--console-summary", "always",
                                     "--color", "never"],
                             capture_output=True, text=True)
        stdout_alerts = sum(json.loads(l)["record_type"] == "alert"
                            for l in out.stdout.splitlines())
        check("all four outputs agree",
              (stdout_alerts, len(open(log).readlines()), len(received),
               out.stderr.count("brute_force") + out.stderr.count("user_enumeration")),
              (5, 5, 5, 5))
    finally:
        shutil.rmtree(tmp)
finally:
    httpd.shutdown()

# Unreachable endpoint: port 1 is not listening.
out = subprocess.run(BASE + [SAMPLE, "--alerts", "off",
                             "--webhook", "http://127.0.0.1:1/hook",
                             "--webhook-retries", "1", "--webhook-timeout", "1"],
                     capture_output=True, text=True)
check("unreachable webhook exits 0", out.returncode, 0)
check("unreachable webhook warns", "failed" in out.stderr, True)
check("unreachable webhook still parses", len(out.stdout.splitlines()), 25)

check("header parses", authparse.parse_header_arg("X-Key: abc"), ("X-Key", "abc"))
check("header strips whitespace",
      authparse.parse_header_arg("  X-Key :  abc  "), ("X-Key", "abc"))
check("header keeps colons in value",
      authparse.parse_header_arg("X: a:b"), ("X", "a:b"))
out = subprocess.run(BASE + [SAMPLE, "--webhook-header", "nocolon"],
                     capture_output=True, text=True)
check("malformed header rejected", out.returncode, 2)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
