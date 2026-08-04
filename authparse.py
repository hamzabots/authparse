#!/usr/bin/env python3
"""
authparse - parse Linux auth.log / secure files for SSH authentication events.

Handles the traditional syslog (RFC3164) line format:

    Aug  4 03:14:22 web01 sshd[1234]: Failed password for root from 1.2.3.4 port 55214 ssh2

as well as the ISO-8601 stamps that modern rsyslog/journald emit:

    2026-08-04T03:14:22.812345+00:00 web01 sshd[1234]: Accepted password for ...

Two modes:
    static  - read one or more files (or stdin) to EOF and exit
    follow  - -f/--follow, like `tail -f`, including log-rotation handling
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Iterator, Optional, TextIO

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Line grammar
# --------------------------------------------------------------------------

SYSLOG_RE = re.compile(
    r"""
    ^
    (?:<\d{1,3}>)?                       # optional priority, e.g. <38>
    (?P<ts>
        [A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}          # Aug  4 03:14:22
      |
        \d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}
        (?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?                  # 2026-08-04T03:14:22.81+00:00
    )
    \s+
    (?P<host>\S+)
    \s+
    (?P<proc>[^\s\[:]+)                  # sshd, sudo, systemd-logind, ...
    (?:\[(?P<pid>\d+)\])?
    :\s?
    (?P<msg>.*)
    $
    """,
    re.VERBOSE,
)

# "Failed password for invalid user admin from 10.0.0.5 port 51234 ssh2"
# "Accepted publickey for deploy from 10.0.0.9 port 44012 ssh2: RSA SHA256:..."
AUTH_RE = re.compile(
    r"^(?P<result>Failed|Accepted)\s+(?P<method>\S+)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>.+?)\s+"
    r"from\s+(?P<ip>[0-9a-fA-F:.]+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
    r"(?:\s+(?P<proto>ssh\d?))?"
)

# "Invalid user admin from 10.0.0.5 port 51234"
INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>.*?)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
)

# A few neighbours that show up constantly around the three core events and
# are cheap to pick up while we already have the line in hand.
EXTRA_RES = [
    (
        "connection_closed",
        "failure",
        re.compile(
            r"^Connection closed by\s+(?:(?P<invalid>invalid|authenticating)\s+user\s+)?"
            r"(?P<user>\S+)?\s*(?P<ip>[0-9a-fA-F:.]+)"
            r"(?:\s+port\s+(?P<port>\d+))?"
        ),
    ),
    (
        "max_auth_attempts",
        "failure",
        re.compile(
            r"^error:\s+maximum authentication attempts exceeded for\s+"
            r"(?:(?P<invalid>invalid user)\s+)?(?P<user>.+?)\s+from\s+"
            r"(?P<ip>[0-9a-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?"
        ),
    ),
    (
        "pam_auth_failure",
        "failure",
        re.compile(
            r"^pam_unix\([^)]*\):\s+authentication failure;.*?"
            r"rhost=(?P<ip>\S*)"
            r"(?:\s+user=(?P<user>\S+))?"
        ),
    ),
]

MONTHS = {
    m: i
    for i, m in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}

FIELDS = [
    "record_type",
    "timestamp",
    "raw_timestamp",
    "hostname",
    "process",
    "pid",
    "event",
    "outcome",
    "user",
    "invalid_user",
    "source_ip",
    "source_port",
    "method",
    "geo_country",
    "geo_country_code",
    "geo_city",
    "geo_lat",
    "geo_lon",
    "source",
    "line_no",
    "message",
]


@dataclass
class AuthEvent:
    """One structured authentication record."""

    raw_timestamp: str
    hostname: str
    process: str
    pid: Optional[int]
    event: str  # failed_password / accepted_password / invalid_user / ...
    outcome: str  # success | failure | info
    user: Optional[str]
    invalid_user: bool
    source_ip: Optional[str]
    source_port: Optional[int]
    method: Optional[str]  # password, publickey, none, ...
    message: str
    source: str = "-"
    line_no: int = 0
    timestamp: Optional[datetime] = field(default=None, repr=False)
    # Filled in by the GeoIP layer when a database is available.
    geo_country: Optional[str] = None
    geo_country_code: Optional[str] = None
    geo_city: Optional[str] = None
    geo_lat: Optional[float] = None
    geo_lon: Optional[float] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat() if self.timestamp else None
        d["record_type"] = "event"
        return {k: d[k] for k in FIELDS}


ALERT_FIELDS = [
    "record_type",
    "alert_type",
    "severity",
    "source_ip",
    "hostname",
    "usernames",
    "attempt_count",
    "distinct_users",
    "window_start",
    "window_end",
    "window_span_seconds",
    "window_config_minutes",
    "threshold",
    "detail",
    "locations",
    "distance_km",
    "implied_speed_kmh",
    "time_gap_seconds",
    "triggering_line",
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Plain ANSI SGR codes - no curses, no third-party colour library.
ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
SEVERITY_COLOR = {
    "critical": "\033[1;97;41m",  # bold white on red
    "high": "\033[1;31m",         # bold red
    "medium": "\033[1;33m",       # bold yellow
    "low": "\033[36m",            # cyan
}


def supports_color(stream, mode: str = "auto") -> bool:
    """`always`/`never` are absolute; `auto` means a real terminal that has not
    asked for plain output via the NO_COLOR convention."""
    if mode == "always":
        return True
    if mode == "never":
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{ANSI_RESET}" if enabled and code else text


@dataclass
class Alert:
    """A detection, emitted alongside the events that produced it."""

    alert_type: str  # brute_force | user_enumeration
    severity: str  # critical | high | medium | low
    source_ip: str
    hostname: str
    usernames: list
    attempt_count: int
    distinct_users: int
    window_start: Optional[str]
    window_end: Optional[str]
    window_span_seconds: int
    window_config_minutes: float
    threshold: str
    detail: str
    triggering_line: int = 0
    # impossible_travel only
    locations: list = field(default_factory=list)
    distance_km: Optional[float] = None
    implied_speed_kmh: Optional[float] = None
    time_gap_seconds: Optional[int] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["record_type"] = "alert"
        return {k: d[k] for k in ALERT_FIELDS}


# --------------------------------------------------------------------------
# Timestamp handling
# --------------------------------------------------------------------------


def as_aware(dt: datetime) -> datetime:
    """Comparison key for stamps. A file can mix year-less local-time syslog
    stamps with tz-aware ISO ones, which are not orderable against each other;
    a naive stamp was written by the host, so read it as local time."""
    return dt.astimezone() if dt.tzinfo is None else dt


def parse_timestamp(raw: str, ref_year: int, ref: Optional[datetime] = None):
    """Turn a syslog stamp into a datetime.

    Traditional syslog omits the year, so we take one from the caller (file
    mtime, or --year, or now). If that lands us more than a day in the future
    relative to `ref`, the file straddles a New Year and the line belongs to
    the previous year.
    """
    raw = raw.strip()
    if raw[:1].isdigit():  # ISO-8601
        text = raw.replace(" ", "T", 1).replace(",", ".")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(text)
        except ValueError:
            return None

    mon, day, clock = raw.split(None, 2)
    month = MONTHS.get(mon)
    if month is None:
        return None
    hh, mm, ss = (int(x) for x in clock.split(":"))
    try:
        ts = datetime(ref_year, month, int(day), hh, mm, ss)
    except ValueError:  # Feb 29 in a non-leap reference year
        return None
    if ref is not None and (ts - ref).days > 1:
        try:
            ts = ts.replace(year=ref_year - 1)
        except ValueError:
            return None
    return ts


# --------------------------------------------------------------------------
# Line -> AuthEvent
# --------------------------------------------------------------------------


def classify(msg: str):
    """Match an sshd message body. Returns a dict of fields, or None."""
    m = AUTH_RE.match(msg)
    if m:
        failed = m.group("result") == "Failed"
        method = m.group("method").lower()
        return {
            "event": f"{'failed' if failed else 'accepted'}_{method.replace('/', '_')}",
            "outcome": "failure" if failed else "success",
            "user": m.group("user"),
            "invalid_user": bool(m.group("invalid")),
            "source_ip": m.group("ip"),
            "source_port": int(m.group("port")) if m.group("port") else None,
            "method": method,
        }

    m = INVALID_USER_RE.match(msg)
    if m:
        return {
            "event": "invalid_user",
            "outcome": "failure",
            "user": m.group("user"),
            "invalid_user": True,
            "source_ip": m.group("ip"),
            "source_port": int(m.group("port")) if m.group("port") else None,
            "method": None,
        }

    for event, outcome, rx in EXTRA_RES:
        m = rx.match(msg)
        if not m:
            continue
        groups = m.groupdict()
        return {
            "event": event,
            "outcome": outcome,
            "user": groups.get("user") or None,
            "invalid_user": (groups.get("invalid") or "").startswith("invalid"),
            "source_ip": groups.get("ip") or None,
            "source_port": int(groups["port"]) if groups.get("port") else None,
            "method": None,
        }
    return None


def parse_line(
    line: str,
    ref_year: int,
    ref: Optional[datetime] = None,
    source: str = "-",
    line_no: int = 0,
    ssh_only: bool = True,
) -> Optional[AuthEvent]:
    """Parse a single log line into an AuthEvent, or None if it isn't one."""
    line = line.rstrip("\n").rstrip("\r")
    if not line.strip():
        return None

    head = SYSLOG_RE.match(line)
    if not head:
        return None

    proc = head.group("proc")
    msg = head.group("msg")
    if ssh_only and not proc.startswith(("sshd", "ssh")):
        return None

    fields = classify(msg)
    if fields is None:
        return None

    return AuthEvent(
        raw_timestamp=head.group("ts"),
        timestamp=parse_timestamp(head.group("ts"), ref_year, ref),
        hostname=head.group("host"),
        process=proc,
        pid=int(head.group("pid")) if head.group("pid") else None,
        message=msg,
        source=source,
        line_no=line_no,
        **fields,
    )


# --------------------------------------------------------------------------
# GeoIP
# --------------------------------------------------------------------------

GEOIP_ENV_VAR = "AUTHPARSE_GEOIP_DB"

# Searched in order when neither --geoip-db nor the env var is set. These are
# where the common install routes (maxmind's geoipupdate, distro packages,
# homebrew) drop the file; see README for how to obtain it.
GEOIP_SEARCH_PATHS = [
    "./GeoLite2-City.mmdb",
    "~/.local/share/GeoIP/GeoLite2-City.mmdb",
    "/usr/share/GeoIP/GeoLite2-City.mmdb",
    "/usr/local/share/GeoIP/GeoLite2-City.mmdb",
    "/opt/homebrew/var/GeoIP/GeoLite2-City.mmdb",
    "/var/lib/GeoIP/GeoLite2-City.mmdb",
]

EARTH_RADIUS_KM = 6371.0


@dataclass(frozen=True)
class GeoLocation:
    country: Optional[str]
    country_code: Optional[str]
    city: Optional[str]
    lat: Optional[float]
    lon: Optional[float]

    @property
    def has_coords(self) -> bool:
        return self.lat is not None and self.lon is not None

    def label(self) -> str:
        parts = [p for p in (self.city, self.country or self.country_code) if p]
        return ", ".join(parts) or "unknown"


def haversine_km(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in km."""
    from math import asin, cos, radians, sin, sqrt

    dlat = radians(lat2 - lat1)
    dlon = radians(lon2 - lon1)
    a = (sin(dlat / 2) ** 2
         + cos(radians(lat1)) * cos(radians(lat2)) * sin(dlon / 2) ** 2)
    return 2 * EARTH_RADIUS_KM * asin(sqrt(a))


def resolve_geoip_path(explicit: Optional[str]) -> Optional[str]:
    """--geoip-db, then $AUTHPARSE_GEOIP_DB, then the conventional locations.
    Nothing is baked in as *the* path; an explicit setting always wins."""
    if explicit:
        return os.path.expanduser(explicit)
    env = os.environ.get(GEOIP_ENV_VAR)
    if env:
        return os.path.expanduser(env)
    for candidate in GEOIP_SEARCH_PATHS:
        path = os.path.expanduser(candidate)
        if os.path.exists(path):
            return path
    return None


class GeoIP:
    """Thin wrapper over a GeoLite2-City database.

    Every failure mode here is soft: a missing database, a missing reader
    library, an unreadable file or an unknown address all degrade to "no
    location" rather than raising, because geolocation is an enrichment and
    must never take the parser down.
    """

    def __init__(self, path: Optional[str] = None, explicit: bool = False):
        self.path = path
        self.available = False
        self.reason = ""
        self._reader = None
        self._kind = None
        self._cache: dict = {}

        if path is None:
            self.reason = (
                f"no GeoLite2 database found (set --geoip-db or ${GEOIP_ENV_VAR}; "
                f"see README for download instructions)"
            )
            return
        if not os.path.exists(path):
            self.reason = f"GeoIP database not found at {path}"
            return

        try:
            import geoip2.database  # type: ignore
            self._reader = geoip2.database.Reader(path)
            self._kind = "geoip2"
            self.available = True
            return
        except ImportError:
            pass
        except Exception as e:  # corrupt or wrong-format file
            self.reason = f"could not open {path}: {e}"
            return

        try:
            import maxminddb  # type: ignore
            self._reader = maxminddb.open_database(path)
            self._kind = "maxminddb"
            self.available = True
            return
        except ImportError:
            self.reason = ("no MaxMind reader installed "
                           "(pip install geoip2, or maxminddb)")
        except Exception as e:
            self.reason = f"could not open {path}: {e}"

    def close(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass

    @staticmethod
    def _is_routable(ip: str) -> bool:
        import ipaddress
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_multicast or addr.is_unspecified)

    @staticmethod
    def _from_raw(raw: dict) -> Optional[GeoLocation]:
        if not raw:
            return None
        country = raw.get("country") or raw.get("registered_country") or {}
        city = raw.get("city") or {}
        loc = raw.get("location") or {}
        return GeoLocation(
            country=(country.get("names") or {}).get("en"),
            country_code=country.get("iso_code"),
            city=(city.get("names") or {}).get("en"),
            lat=loc.get("latitude"),
            lon=loc.get("longitude"),
        )

    def lookup(self, ip: Optional[str]) -> Optional[GeoLocation]:
        if not self.available or not ip:
            return None
        if ip in self._cache:
            return self._cache[ip]
        result = None
        if self._is_routable(ip):
            try:
                if self._kind == "geoip2":
                    r = self._reader.city(ip)
                    result = GeoLocation(
                        country=r.country.name,
                        country_code=r.country.iso_code,
                        city=r.city.name,
                        lat=r.location.latitude,
                        lon=r.location.longitude,
                    )
                else:
                    result = self._from_raw(self._reader.get(ip))
            except Exception:
                result = None  # address not in the database, or lookup error
        self._cache[ip] = result
        return result

    def annotate(self, ev: AuthEvent) -> None:
        loc = self.lookup(ev.source_ip)
        if loc is None:
            return
        ev.geo_country = loc.country
        ev.geo_country_code = loc.country_code
        ev.geo_city = loc.city
        ev.geo_lat = loc.lat
        ev.geo_lon = loc.lon


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------


def load_known_users(path: str) -> set:
    """Usernames from an /etc/passwd-format file."""
    users = set()
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            users.add(line.split(":", 1)[0])
    return users


class Detector:
    """Sliding-window detection over the parsed event stream.

    Two independent signals, deliberately kept apart because they mean
    different things:

    brute_force       - one IP exceeding `fail_threshold` failed attempts
                        inside any `window` span. The window slides with each
                        event rather than resetting on a fixed boundary, so an
                        attacker pacing attempts to straddle a boundary (or
                        spreading them thinly across the window) is still
                        caught; a flat per-bucket counter would miss both.

    user_enumeration  - one IP probing `enum_threshold` or more *distinct*
                        usernames that do not exist on the host. This is
                        reconnaissance, not password guessing: the attacker is
                        mapping which accounts exist. Low attempt counts per
                        user, high username variety - the inverse of the
                        brute-force shape, which is why counting them together
                        would hide it.

    impossible_travel - the same account authenticating successfully from two
                        places further apart than anyone could travel in the
                        elapsed time. Needs GeoIP; inactive without it.
    """

    def __init__(self, fail_threshold=5, window_minutes=10.0, enum_threshold=3,
                 known_users=None, check_passwd=True, geo=None,
                 max_speed_kmh=800.0, min_distance_km=50.0):
        self.fail_threshold = fail_threshold
        self.enum_threshold = enum_threshold
        self.window = timedelta(minutes=window_minutes)
        self.window_minutes = window_minutes
        self.known_users = known_users or set()
        self.check_passwd = check_passwd and bool(known_users)
        self.geo = geo
        self.max_speed_kmh = max_speed_kmh
        self.min_distance_km = min_distance_km
        self.fails: dict = defaultdict(deque)  # ip -> (ts, user, line)
        self.unknown: dict = defaultdict(deque)  # ip -> (ts, user, line)
        self.last_login: dict = {}  # user -> (ts, ip, GeoLocation)
        self.last_alert: dict = {}  # (alert_type, ip) -> ts
        self.alerts: list = []

    # -- helpers ---------------------------------------------------------
    def _evict(self, dq: deque, now: datetime) -> None:
        cutoff = now - self.window
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def _suppressed(self, key, now: datetime, severity: str) -> bool:
        """One alert per IP per window, so a long attack doesn't emit a line
        per packet. Re-arms once the window has elapsed - but an escalation in
        severity always gets through, otherwise an attack that starts slow and
        turns into a flood would stay reported at its opening severity."""
        prev = self.last_alert.get(key)
        if prev is not None:
            prev_ts, prev_sev = prev
            escalated = (SEVERITY_ORDER.get(severity, 9)
                         < SEVERITY_ORDER.get(prev_sev, 9))
            if now - prev_ts < self.window and not escalated:
                return True
        self.last_alert[key] = (now, severity)
        return False

    def is_unknown_user(self, ev: AuthEvent) -> bool:
        """Did this attempt target an account that does not exist?

        sshd's own "invalid user" marker is the primary signal - it means the
        account was absent from the target host's passwd database at the time.
        When a passwd file is supplied we additionally drop names that do
        exist locally, which matters when analysing logs shipped from another
        host or replayed after the account was created.
        """
        if not (ev.invalid_user or ev.event == "invalid_user"):
            return False
        if not ev.user:
            return False
        if self.check_passwd and ev.user in self.known_users:
            return False
        return True

    @staticmethod
    def _span(dq: deque):
        first, last = dq[0][0], dq[-1][0]
        return first.isoformat(), last.isoformat(), int((last - first).total_seconds())

    # -- impossible travel -----------------------------------------------
    def _check_travel(self, ev: AuthEvent, now: datetime) -> list:
        """Compare this successful login against the account's previous one.

        Deliberately conservative: a distance floor absorbs the tens of km of
        jitter that city-level GeoIP routinely has (and the metro-scale error
        of mobile carrier NAT), so only genuinely impossible hops alert.
        """
        if self.geo is None or not ev.user:
            return []
        loc = self.geo.lookup(ev.source_ip)
        prev = self.last_login.get(ev.user)

        if loc is not None and loc.has_coords:
            self.last_login[ev.user] = (now, ev.source_ip, loc)
        if prev is None or loc is None or not loc.has_coords:
            return []

        prev_ts, prev_ip, prev_loc = prev
        if prev_ip == ev.source_ip:
            return []  # same origin, nothing to compare
        distance = haversine_km(prev_loc.lat, prev_loc.lon, loc.lat, loc.lon)
        if distance < self.min_distance_km:
            return []
        gap = (now - prev_ts).total_seconds()
        if gap < 0:
            return []  # out-of-order lines; can't reason about direction

        if gap == 0:
            speed = float("inf")
            speed_text = "instantaneous"
        else:
            speed = distance / (gap / 3600.0)
            speed_text = f"{speed:.0f} km/h"
        if speed <= self.max_speed_kmh:
            return []

        return [Alert(
            alert_type="impossible_travel",
            severity="critical" if speed >= self.max_speed_kmh * 5 else "high",
            source_ip=ev.source_ip,
            hostname=ev.hostname,
            usernames=[ev.user],
            attempt_count=2,
            distinct_users=1,
            window_start=prev_ts.isoformat(),
            window_end=now.isoformat(),
            window_span_seconds=int(gap),
            window_config_minutes=self.window_minutes,
            threshold=f">{self.max_speed_kmh:g} km/h implied speed "
                      f"(min {self.min_distance_km:g} km apart)",
            detail=f"'{ev.user}' logged in from {prev_loc.label()} ({prev_ip}) "
                   f"then {loc.label()} ({ev.source_ip}) "
                   f"{int(gap)}s later - {distance:.0f} km apart, "
                   f"implying {speed_text}",
            locations=[
                {"ip": prev_ip, "location": prev_loc.label(),
                 "lat": prev_loc.lat, "lon": prev_loc.lon,
                 "timestamp": prev_ts.isoformat()},
                {"ip": ev.source_ip, "location": loc.label(),
                 "lat": loc.lat, "lon": loc.lon, "timestamp": now.isoformat()},
            ],
            distance_km=round(distance, 1),
            implied_speed_kmh=(None if speed == float("inf") else round(speed, 1)),
            time_gap_seconds=int(gap),
            triggering_line=ev.line_no,
        )]

    # -- main entry point ------------------------------------------------
    def feed(self, ev: AuthEvent) -> list:
        """Consume one event, return any alerts it triggered."""
        if ev.timestamp is None or not ev.source_ip:
            return []  # windowing needs a clock and an actor
        now = as_aware(ev.timestamp)
        out = []

        if ev.outcome == "failure":
            dq = self.fails[ev.source_ip]
            dq.append((now, ev.user, ev.line_no))
            self._evict(dq, now)
            sev = "high" if len(dq) >= self.fail_threshold * 3 else "medium"
            if len(dq) > self.fail_threshold and not self._suppressed(
                ("brute_force", ev.source_ip), now, sev
            ):
                users = sorted({u for _, u, _ in dq if u})
                start, end, span = self._span(dq)
                out.append(Alert(
                    alert_type="brute_force",
                    severity=sev,
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    usernames=users,
                    attempt_count=len(dq),
                    distinct_users=len(users),
                    window_start=start,
                    window_end=end,
                    window_span_seconds=span,
                    window_config_minutes=self.window_minutes,
                    threshold=f">{self.fail_threshold} failures "
                              f"in {self.window_minutes:g}m",
                    detail=f"{len(dq)} failed attempts from {ev.source_ip} "
                           f"across {span}s targeting {len(users)} username(s)",
                    triggering_line=ev.line_no,
                ))

        elif ev.outcome == "success":
            out.extend(self._check_travel(ev, now))
            # A success from an IP that is mid-window on failures is the one
            # case worth interrupting for: the guessing may have landed.
            dq = self.fails.get(ev.source_ip)
            if dq:
                self._evict(dq, now)
            if dq and len(dq) >= self.fail_threshold:
                users = sorted({u for _, u, _ in dq if u})
                start, end, span = self._span(dq)
                self.last_alert[("brute_force", ev.source_ip)] = (now, "critical")
                out.append(Alert(
                    alert_type="brute_force",
                    severity="critical",
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    usernames=sorted(set(users) | {ev.user} if ev.user else users),
                    attempt_count=len(dq),
                    distinct_users=len(users),
                    window_start=start,
                    window_end=now.isoformat(),
                    window_span_seconds=span,
                    window_config_minutes=self.window_minutes,
                    threshold=f">={self.fail_threshold} failures then success "
                              f"in {self.window_minutes:g}m",
                    detail=f"SUCCESSFUL login as '{ev.user}' from {ev.source_ip} "
                           f"after {len(dq)} failures in the same window - "
                           f"treat as a suspected compromise",
                    triggering_line=ev.line_no,
                ))

        if self.is_unknown_user(ev):
            dq = self.unknown[ev.source_ip]
            dq.append((now, ev.user, ev.line_no))
            self._evict(dq, now)
            users = sorted({u for _, u, _ in dq if u})
            sev = "high" if len(users) >= self.enum_threshold * 3 else "medium"
            if len(users) >= self.enum_threshold and not self._suppressed(
                ("user_enumeration", ev.source_ip), now, sev
            ):
                start, end, span = self._span(dq)
                out.append(Alert(
                    alert_type="user_enumeration",
                    severity=sev,
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    usernames=users,
                    attempt_count=len(dq),
                    distinct_users=len(users),
                    window_start=start,
                    window_end=end,
                    window_span_seconds=span,
                    window_config_minutes=self.window_minutes,
                    threshold=f">={self.enum_threshold} nonexistent usernames "
                              f"in {self.window_minutes:g}m",
                    detail=f"{ev.source_ip} probed {len(users)} nonexistent "
                           f"account(s) in {span}s: {', '.join(users[:10])}"
                           f"{' ...' if len(users) > 10 else ''}"
                           + ("" if self.check_passwd
                              else " (sshd invalid-user marker; no passwd file checked)"),
                    triggering_line=ev.line_no,
                ))

        self.alerts.extend(out)
        return out


# --------------------------------------------------------------------------
# Input: static files and follow mode
# --------------------------------------------------------------------------


def open_log(path: str) -> TextIO:
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), errors="replace")
    return open(path, "r", errors="replace")


def reference_year(path: str, override: Optional[int]) -> int:
    """Year to assume for year-less syslog stamps."""
    if override:
        return override
    if path not in ("-",) and os.path.exists(path):
        return datetime.fromtimestamp(os.path.getmtime(path)).year
    return datetime.now().year


def scan_file(path: str, args) -> Iterator[AuthEvent]:
    """Static mode: read a file (or stdin) start to finish."""
    year = reference_year(path, args.year)
    ref = datetime(year, 12, 31, 23, 59, 59)
    fh = open_log(path)
    try:
        for n, line in enumerate(fh, start=1):
            ev = parse_line(line, year, ref, source=path, line_no=n,
                            ssh_only=not args.all_processes)
            if ev is not None:
                yield ev
    finally:
        if fh is not sys.stdin:
            fh.close()


SIG_BYTES = 64


def _signature(fh: TextIO) -> bytes:
    """First bytes of the open file, used to notice content being replaced
    underneath us when neither the inode nor the size gives it away."""
    if not hasattr(os, "pread"):
        return b""
    try:
        return os.pread(fh.fileno(), SIG_BYTES, 0)
    except OSError:
        return b""


def follow_file(path: str, args) -> Iterator[AuthEvent]:
    """Follow mode: stream new lines, surviving truncation and rotation.

    Three ways a log can go out from under us, all handled:
      * logrotate create/move  - inode at `path` changes
      * copytruncate          - file shrinks below our read offset
      * truncate-then-rewrite - neither of the above fires (the new content can
                                be longer than our offset), so we also compare a
                                fingerprint of the file's opening bytes
    """
    poll = args.poll
    fh = None
    inode = None
    signature = b""
    line_no = 0
    pending = ""  # partial line held until its newline arrives
    last_check = 0.0

    def reopen(seek_end: bool):
        nonlocal fh, inode, line_no, pending, signature
        if fh:
            fh.close()
        fh = open(path, "r", errors="replace")
        inode = os.fstat(fh.fileno()).st_ino
        signature = _signature(fh)
        pending = ""
        line_no = 0
        if seek_end:
            fh.seek(0, os.SEEK_END)

    # Wait for the file to appear rather than dying on a missing path.
    while not os.path.exists(path):
        if not args.retry:
            raise FileNotFoundError(path)
        time.sleep(poll)

    # Always follow from EOF; -n replays history separately so the two paths
    # can't emit the same line twice.
    reopen(seek_end=True)
    if args.lines:
        for ev in tail_events(path, args):
            yield ev

    while True:
        chunk = fh.readline()
        if chunk:
            pending += chunk
            if not pending.endswith("\n"):
                continue  # writer is mid-line; wait for the rest
            line, pending = pending, ""
            line_no += 1
            year = reference_year(path, args.year)
            ev = parse_line(line, year, datetime.now(), source=path,
                            line_no=line_no, ssh_only=not args.all_processes)
            if ev is not None:
                yield ev
            continue

        time.sleep(poll)
        now = time.monotonic()
        if now - last_check < 1.0:
            continue
        last_check = now

        try:
            st = os.stat(path)
        except FileNotFoundError:
            if not args.retry:
                return
            continue
        if st.st_ino != inode:  # rotated away; new file in its place
            reopen(seek_end=False)
            continue
        if st.st_size < fh.tell():  # copytruncate
            fh.seek(0)
            signature = _signature(fh)
            line_no = 0
            pending = ""
            continue
        sig = _signature(fh)
        overlap = min(len(sig), len(signature))
        if overlap and sig[:overlap] != signature[:overlap]:
            reopen(seek_end=False)  # rewritten in place
        elif len(sig) > len(signature):
            signature = sig  # file was shorter than SIG_BYTES at open; extend


def tail_events(path: str, args) -> Iterator[AuthEvent]:
    """Yield events from roughly the last N lines of a file."""
    with open(path, "r", errors="replace") as fh:
        lines = fh.readlines()[-args.lines :]
    year = reference_year(path, args.year)
    ref = datetime(year, 12, 31, 23, 59, 59)
    for line in lines:
        ev = parse_line(line, year, ref, source=path,
                        ssh_only=not args.all_processes)
        if ev is not None:
            yield ev


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


class Writer:
    def __init__(self, fmt: str, out: TextIO, alert_out: Optional[TextIO] = None):
        self.fmt = fmt
        self.out = out
        # CSV is a flat table and alerts have a different shape, so they go to
        # stderr there rather than corrupting the columns.
        self.alert_out = alert_out or (sys.stderr if fmt == "csv" else out)
        self._csv = None
        self._header_done = False

    def write_alert(self, alert: Alert) -> None:
        if self.fmt in ("jsonl", "csv"):
            self.alert_out.write(json.dumps(alert.to_dict()) + "\n")
        else:
            users = ", ".join(alert.usernames[:6]) or "-"
            if len(alert.usernames) > 6:
                users += f" (+{len(alert.usernames) - 6} more)"
            self.alert_out.write(
                f"\n  ** ALERT [{alert.severity.upper()}] {alert.alert_type} "
                f"ip={alert.source_ip} attempts={alert.attempt_count} "
                f"users={users}\n"
                f"     window {alert.window_start} -> {alert.window_end} "
                f"({alert.window_span_seconds}s, rule: {alert.threshold})\n"
                f"     {alert.detail}\n\n"
            )
        self.alert_out.flush()

    def write(self, ev: AuthEvent) -> None:
        if self.fmt == "jsonl":
            self.out.write(json.dumps(ev.to_dict()) + "\n")
        elif self.fmt == "csv":
            if self._csv is None:
                self._csv = csv.DictWriter(self.out, fieldnames=FIELDS,
                                           extrasaction="ignore")
                self._csv.writeheader()
            self._csv.writerow(ev.to_dict())
        else:  # table
            if not self._header_done:
                self.out.write(
                    f"{'TIMESTAMP':<19}  {'OUTCOME':<8} {'EVENT':<20} "
                    f"{'USER':<16} {'SOURCE IP':<39} PORT\n"
                )
                self._header_done = True
            ts = ev.timestamp.strftime("%Y-%m-%d %H:%M:%S") if ev.timestamp else ev.raw_timestamp
            user = (ev.user or "-") + ("*" if ev.invalid_user else "")
            self.out.write(
                f"{ts:<19}  {ev.outcome:<8} {ev.event:<20} {user:<16} "
                f"{ev.source_ip or '-':<39} {ev.source_port or '-'}\n"
            )
        self.out.flush()


def render_alert_console(alert: Alert, color: bool = False) -> str:
    """Human-readable block for one alert, severity colour-coded."""
    sev = alert.severity.upper()
    badge = paint(f" {sev:<8} ", SEVERITY_COLOR.get(alert.severity, ""), color)
    head = paint(alert.alert_type, ANSI_BOLD, color)
    ip = paint(alert.source_ip or "-", ANSI_BOLD, color)

    users = ", ".join(alert.usernames[:6]) or "-"
    if len(alert.usernames) > 6:
        users += f" (+{len(alert.usernames) - 6} more)"

    facts = [f"{alert.attempt_count} attempts",
             f"{alert.distinct_users} user(s)"]
    if alert.distance_km is not None:
        facts.append(f"{alert.distance_km:.0f} km")
    if alert.implied_speed_kmh is not None:
        facts.append(f"{alert.implied_speed_kmh:.0f} km/h")
    facts.append(f"{alert.window_span_seconds}s window")
    if alert.triggering_line:
        facts.append(f"line {alert.triggering_line}")

    lines = [
        f"{badge} {head}  {ip}",
        f"           {alert.detail}",
        f"           {paint(' · '.join(facts), ANSI_DIM, color)}",
        f"           {paint('users: ' + users, ANSI_DIM, color)}",
        f"           {paint('rule:  ' + alert.threshold, ANSI_DIM, color)}",
    ]
    if alert.window_start:
        lines.append(f"           {paint(alert.window_start + ' -> ' + (alert.window_end or '-'), ANSI_DIM, color)}")
    return "\n".join(lines)


def render_alert_banner(alerts: list, color: bool = False) -> str:
    """Header line counting alerts by severity, worst first."""
    counts = Counter(a.severity for a in alerts)
    parts = []
    for sev in ("critical", "high", "medium", "low"):
        if counts.get(sev):
            parts.append(paint(f"{counts[sev]} {sev}",
                               SEVERITY_COLOR.get(sev, ""), color))
    total = len(alerts)
    label = f"{total} alert{'s' if total != 1 else ''}"
    return (f"{paint('== ' + label, ANSI_BOLD, color)}"
            + (f"  ({', '.join(parts)})" if parts else ""))


def post_webhook(url: str, payload: dict, headers: list, timeout: float,
                 attempts: int = 2):
    """POST one alert as JSON. Returns (ok, detail). Never raises."""
    import urllib.error
    import urllib.request

    body = json.dumps(payload).encode("utf-8")
    last = "unknown error"
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", f"authparse/{__version__}")
        for key, value in headers:
            req.add_header(key, value)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return True, getattr(resp, "status", resp.getcode())
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
        except Exception as e:  # URLError, timeout, DNS, TLS - all non-fatal
            last = str(e)
        if attempt < attempts:
            time.sleep(0.5 * attempt)
    return False, last


def parse_header_arg(raw: str):
    """'Authorization: Bearer x' -> ('Authorization', 'Bearer x')."""
    if ":" not in raw:
        raise argparse.ArgumentTypeError(
            f"header must be 'Name: value', got {raw!r}")
    name, value = raw.split(":", 1)
    if not name.strip():
        raise argparse.ArgumentTypeError(f"header name is empty in {raw!r}")
    return (name.strip(), value.strip())


class AlertDispatcher:
    """Fans each alert out to every configured destination.

    The three sinks are independent on purpose: the JSON log is the machine
    feed, the console block is for a human watching, and the webhook is the
    hand-off to another system. A failure in one must not disturb the others,
    and none of them may take the parser down.
    """

    def __init__(self, alert_log=None, webhook=None, webhook_headers=None,
                 webhook_timeout=5.0, webhook_attempts=2, console="auto",
                 color="auto", live=False, console_stream=None):
        self.webhook = webhook
        self.webhook_headers = webhook_headers or []
        self.webhook_timeout = webhook_timeout
        self.webhook_attempts = webhook_attempts
        self.live = live
        self.collected: list = []
        self.webhook_failures = 0
        self.webhook_sent = 0
        self._warned = False

        self.console_stream = console_stream or sys.stderr
        self.console = (console == "always"
                        or (console == "auto" and self._isatty(self.console_stream)))
        self.color = supports_color(self.console_stream, color)

        self.log_fh = None
        self.log_path = alert_log
        if alert_log:
            if alert_log == "-":
                self.log_fh = sys.stdout
            else:
                # Append: successive runs against rotated logs build one feed.
                self.log_fh = open(alert_log, "a", encoding="utf-8")

    @staticmethod
    def _isatty(stream) -> bool:
        try:
            return bool(stream.isatty())
        except (AttributeError, ValueError):
            return False

    @property
    def active(self) -> bool:
        return bool(self.log_fh or self.webhook or self.console)

    def emit(self, alert: Alert) -> None:
        payload = alert.to_dict()
        self.collected.append(alert)

        if self.log_fh is not None:
            try:
                self.log_fh.write(json.dumps(payload) + "\n")
                self.log_fh.flush()
            except OSError as e:
                if not self._warned:
                    print(f"authparse: alert log {self.log_path}: {e}",
                          file=sys.stderr)
                    self._warned = True

        if self.webhook:
            ok, detail = post_webhook(self.webhook, payload,
                                      self.webhook_headers,
                                      self.webhook_timeout,
                                      self.webhook_attempts)
            if ok:
                self.webhook_sent += 1
            else:
                self.webhook_failures += 1
                print(f"authparse: webhook POST to {self.webhook} failed "
                      f"({detail})", file=sys.stderr)

        # Live tail prints as it happens; a static run groups at the end.
        if self.console and self.live:
            self.console_stream.write(
                render_alert_console(alert, self.color) + "\n\n")
            self.console_stream.flush()

    def finish(self) -> None:
        """End-of-run console summary for static mode."""
        if self.console and not self.live:
            out = self.console_stream
            if not self.collected:
                out.write(paint("== no alerts\n", ANSI_DIM, self.color))
            else:
                ordered = sorted(self.collected,
                                 key=lambda a: (SEVERITY_ORDER.get(a.severity, 9),
                                                a.window_start or ""))
                out.write("\n" + render_alert_banner(ordered, self.color) + "\n\n")
                for a in ordered:
                    out.write(render_alert_console(a, self.color) + "\n\n")
            out.flush()

        if self.webhook and (self.webhook_sent or self.webhook_failures):
            print(f"authparse: webhook delivered {self.webhook_sent}, "
                  f"failed {self.webhook_failures}", file=sys.stderr)

        if self.log_fh is not None and self.log_fh is not sys.stdout:
            self.log_fh.close()


def print_summary(events: list[AuthEvent], out: TextIO, alerts: list,
                  color: bool = False) -> None:
    if not events:
        out.write("No SSH authentication events found.\n")
        return

    outcomes = Counter(e.outcome for e in events)
    kinds = Counter(e.event for e in events)
    by_ip: dict[str, Counter] = defaultdict(Counter)
    for e in events:
        if e.source_ip:
            by_ip[e.source_ip][e.outcome] += 1

    stamps = sorted((e.timestamp for e in events if e.timestamp), key=as_aware)
    out.write(f"\nEvents parsed : {len(events)}\n")
    if stamps:
        out.write(f"Time range    : {stamps[0]}  ->  {stamps[-1]}\n")
    out.write("Outcomes      : " +
              ", ".join(f"{k}={v}" for k, v in outcomes.most_common()) + "\n")
    out.write("Event types   : " +
              ", ".join(f"{k}={v}" for k, v in kinds.most_common()) + "\n")

    out.write("\nTop source IPs\n")
    ranked = sorted(by_ip.items(), key=lambda kv: -sum(kv[1].values()))
    for ip, c in ranked[:10]:
        out.write(f"  {ip:<39} total={sum(c.values()):<5} "
                  f"failure={c['failure']:<5} success={c['success']}\n")

    out.write("\nTop targeted usernames\n")
    for user, n in Counter(e.user for e in events if e.user).most_common(10):
        out.write(f"  {user:<24} {n}\n")

    if alerts:
        out.write("\n" + render_alert_banner(alerts, color) + "\n\n")
        for a in sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a.severity, 9),
                                               a.window_start or "")):
            out.write(render_alert_console(a, color) + "\n\n")
    else:
        out.write("\nAlerts: none\n\n")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authparse",
        description="Parse SSH authentication events out of auth.log / secure.",
        epilog="Examples:\n"
               "  authparse.py /var/log/auth.log --format table\n"
               "  authparse.py /var/log/auth.log --summary\n"
               "  authparse.py -f /var/log/auth.log --only failure\n"
               "  journalctl -u ssh -o short | authparse.py -\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("files", nargs="*", default=["-"], metavar="FILE",
                   help="log files ('-' for stdin, .gz supported); default stdin")
    p.add_argument("-f", "--follow", action="store_true",
                   help="stream new lines as they are written (like tail -f)")
    p.add_argument("-n", "--lines", type=int, default=0, metavar="N",
                   help="with -f, replay the last N lines first (default 0)")
    p.add_argument("--retry", action="store_true",
                   help="with -f, keep trying if the file is missing")
    p.add_argument("--poll", type=float, default=0.25, metavar="SEC",
                   help="follow-mode poll interval (default 0.25)")
    p.add_argument("--format", choices=("jsonl", "csv", "table"), default="jsonl",
                   help="output format (default jsonl)")
    p.add_argument("--only", choices=("failure", "success", "info"),
                   help="emit only records with this outcome")
    p.add_argument("--user", help="only records for this username")
    p.add_argument("--ip", help="only records from this source IP")
    p.add_argument("--summary", action="store_true",
                   help="print an aggregate report instead of records (static mode)")

    d = p.add_argument_group("detection")
    d.add_argument("--alerts", choices=("inline", "only", "off"), default="inline",
                   help="what reaches the stdout record stream: alerts beside "
                        "events (inline, default), alerts alone (only), or "
                        "events alone (off). Detection still runs and still "
                        "feeds --alert-log/--webhook/the console summary; use "
                        "--no-detect to switch it off entirely. With "
                        "--format csv, inline alerts go to stderr as JSON")
    d.add_argument("--no-detect", action="store_true",
                   help="disable all detection")
    d.add_argument("--fail-threshold", type=int, default=5, metavar="N",
                   help="alert when one IP exceeds N failures in the window "
                        "(default 5)")
    d.add_argument("--window", type=float, default=10.0, metavar="MIN",
                   help="sliding window in minutes (default 10)")
    d.add_argument("--enum-threshold", type=int, default=3, metavar="N",
                   help="alert when one IP probes N or more nonexistent "
                        "usernames in the window (default 3); use 1 to flag "
                        "every invalid-user attempt")
    d.add_argument("--passwd-file", default="/etc/passwd", metavar="PATH",
                   help="passwd file defining which accounts exist "
                        "(default /etc/passwd)")
    d.add_argument("--no-passwd-check", action="store_true",
                   help="trust sshd's own invalid-user marker instead of "
                        "reading a passwd file (use when the log came from "
                        "another host)")

    o = p.add_argument_group("alert output")
    o.add_argument("--alert-log", metavar="PATH",
                   help="append every alert as JSON (one object per line) to "
                        "PATH, for other tools to consume; '-' for stdout")
    o.add_argument("--console-summary", choices=("auto", "always", "never"),
                   default="auto",
                   help="human-readable coloured alert block on stderr: at the "
                        "end of a static run, or live under -f. auto = on when "
                        "stderr is a terminal (default)")
    o.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                   help="ANSI colour for severity levels; auto respects "
                        "NO_COLOR and non-terminal output (default)")
    o.add_argument("--webhook", metavar="URL",
                   help="POST each alert as a JSON body to URL (e.g. an n8n "
                        "webhook node). Delivery failures warn and are skipped, "
                        "never fatal")
    o.add_argument("--webhook-header", action="append", default=[],
                   type=parse_header_arg, metavar="'Name: value'",
                   help="extra header for --webhook, repeatable "
                        "(e.g. 'Authorization: Bearer ...')")
    o.add_argument("--webhook-timeout", type=float, default=5.0, metavar="SEC",
                   help="per-attempt webhook timeout (default 5)")
    o.add_argument("--webhook-retries", type=int, default=2, metavar="N",
                   help="webhook attempts per alert (default 2)")

    g = p.add_argument_group("geolocation")
    g.add_argument("--geoip-db", metavar="PATH",
                   help=f"GeoLite2-City.mmdb to use; falls back to "
                        f"${GEOIP_ENV_VAR}, then the conventional install "
                        f"locations. Absent database = geo checks skipped "
                        f"with a warning (see README)")
    g.add_argument("--no-geoip", action="store_true",
                   help="disable geolocation and impossible-travel entirely")
    g.add_argument("--max-speed", type=float, default=800.0, metavar="KMH",
                   help="implied travel speed above which two logins by one "
                        "account are impossible (default 800)")
    g.add_argument("--min-distance", type=float, default=50.0, metavar="KM",
                   help="ignore hops shorter than this; absorbs city-level "
                        "GeoIP error (default 50)")
    p.add_argument("--all-processes", action="store_true",
                   help="do not restrict to sshd lines")
    p.add_argument("--year", type=int,
                   help="year to assume for year-less syslog stamps")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def keep(ev: AuthEvent, args) -> bool:
    if args.only and ev.outcome != args.only:
        return False
    if args.user and ev.user != args.user:
        return False
    if args.ip and ev.source_ip != args.ip:
        return False
    return True


def build_geoip(args) -> Optional[GeoIP]:
    """Never fatal: without a usable database we warn once and carry on with
    geo enrichment and impossible-travel disabled."""
    if args.no_geoip:
        return None
    geo = GeoIP(resolve_geoip_path(args.geoip_db))
    if not geo.available:
        print(f"authparse: {geo.reason}; skipping geolocation and "
              f"impossible-travel checks", file=sys.stderr)
        return None
    return geo


def build_detector(args, geo: Optional[GeoIP]) -> Detector:
    known: set = set()
    check = not args.no_passwd_check
    if check:
        try:
            known = load_known_users(args.passwd_file)
        except OSError as e:
            print(f"authparse: {args.passwd_file}: {e.strerror or e}; falling "
                  f"back to sshd's invalid-user marker", file=sys.stderr)
            check = False
    return Detector(fail_threshold=args.fail_threshold,
                    window_minutes=args.window,
                    enum_threshold=args.enum_threshold,
                    known_users=known,
                    check_passwd=check,
                    geo=geo,
                    max_speed_kmh=args.max_speed,
                    min_distance_km=args.min_distance)


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    files = args.files or ["-"]
    geo = build_geoip(args)
    detector = None if args.no_detect else build_detector(args, geo)
    show_events = args.alerts != "only"
    stream_alerts = args.alerts != "off"

    dispatcher = AlertDispatcher(
        alert_log=args.alert_log,
        webhook=args.webhook,
        webhook_headers=args.webhook_header,
        webhook_timeout=args.webhook_timeout,
        webhook_attempts=max(1, args.webhook_retries),
        console=args.console_summary,
        color=args.color,
        live=args.follow,
    ) if detector else None

    def handle(ev: AuthEvent, writer: Optional[Writer]) -> None:
        """Detection sees every event; --only/--user/--ip filter display only,
        so narrowing the view can't silently disarm the detector."""
        if geo:
            geo.annotate(ev)
        alerts = detector.feed(ev) if detector else []
        for a in alerts:
            if dispatcher:
                dispatcher.emit(a)
        if writer:
            if show_events and keep(ev, args):
                writer.write(ev)
            if stream_alerts:
                for a in alerts:
                    writer.write_alert(a)

    if args.follow:
        if len(files) != 1 or files[0] == "-":
            print("authparse: -f requires exactly one regular file",
                  file=sys.stderr)
            return 2
        if args.summary:
            print("authparse: --summary is a static-mode option", file=sys.stderr)
            return 2
        writer = Writer(args.format, sys.stdout)
        try:
            for ev in follow_file(files[0], args):
                handle(ev, writer)
        except KeyboardInterrupt:
            return 130
        except FileNotFoundError as e:
            print(f"authparse: {e}: no such file (use --retry to wait)",
                  file=sys.stderr)
            return 1
        finally:
            if dispatcher:
                dispatcher.finish()
        return 0

    events: list[AuthEvent] = []
    writer = None if args.summary else Writer(args.format, sys.stdout)
    status = 0
    for path in files:
        try:
            stream: Iterable[AuthEvent] = scan_file(path, args)
            for ev in stream:
                handle(ev, writer)
                if writer is None and keep(ev, args):
                    events.append(ev)
        except BrokenPipeError:  # downstream closed, e.g. `| head` - not an error
            return 0
        except OSError as e:
            print(f"authparse: {path}: {e.strerror or e}", file=sys.stderr)
            status = 1

    if args.summary:
        # --summary already prints the alerts; don't repeat them on stderr.
        print_summary(events, sys.stdout, detector.alerts if detector else [],
                      color=supports_color(sys.stdout, args.color))
        if dispatcher:
            dispatcher.console = False
    if dispatcher:
        dispatcher.finish()
    return status


if __name__ == "__main__":
    try:
        code = main()
        sys.stdout.flush()
    except BrokenPipeError:
        code = 0
    # Keep the interpreter's final flush from raising on an already-closed pipe.
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, sys.stdout.fileno())
    sys.exit(code)
