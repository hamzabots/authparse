# authparse

Parses Linux `auth.log` / `secure` files into structured SSH authentication
records, and runs three detections over the stream: brute force, username
enumeration, and impossible travel.

Pure standard library. Python 3.8+. GeoIP is optional.

```
authparse.py [-f] [FILE ...]
```

## Modes

**Static** — read files to EOF and exit. Accepts multiple files, `.gz`
archives, and `-` for stdin.

```sh
./authparse.py /var/log/auth.log
./authparse.py /var/log/auth.log.*.gz --summary
journalctl -u ssh -o short | ./authparse.py -
```

**Follow** (`-f`) — stream events as they are written, like `tail -f`. Survives
the three ways a log can move underneath a reader: logrotate create/move (inode
change), `copytruncate` (file shrinks below the read offset), and
truncate-then-rewrite (caught by fingerprinting the file's opening bytes, since
neither the inode nor the size gives that one away). Lines written in pieces are
held until their newline arrives, so a record is never emitted half-parsed.

```sh
./authparse.py -f /var/log/auth.log --format table
./authparse.py -f /var/log/auth.log -n 100 --only failure   # replay 100 lines first
./authparse.py -f /var/log/auth.log --retry                 # wait for the file to appear
```

## Line formats

Traditional syslog (RFC3164) and the ISO-8601 stamps modern rsyslog/journald
emit, with or without a `<38>` priority prefix:

```
Aug  4 03:12:52 web01 sshd[9016]: Failed password for root from 203.0.113.44 port 51230 ssh2
2026-08-04T03:18:01.115003+00:00 web01 sshd[9200]: Accepted password for root from ...
```

Year-less stamps take their year from the file's mtime (override with
`--year`); a December line in a January file is rolled back a year rather than
landing in the future.

Recognised messages: `Failed password`, `Accepted password`, `Invalid user`,
plus `Failed`/`Accepted publickey` and other methods, `Connection closed by
[invalid|authenticating] user`, `maximum authentication attempts exceeded`, and
`pam_unix` authentication failures. Non-SSH lines (cron, sudo, systemd-logind)
are skipped unless you pass `--all-processes`.

## Output

`--format jsonl` (default), `csv`, or `table`. Every record carries a
`record_type` of `event` or `alert`.

```json
{"record_type": "event", "timestamp": "2026-08-04T03:12:52", "hostname": "web01",
 "process": "sshd", "pid": 9016, "event": "failed_password", "outcome": "failure",
 "user": "root", "invalid_user": false, "source_ip": "203.0.113.44",
 "source_port": 51230, "method": "password", "geo_country": null, ...}
```

Filters `--only`, `--user` and `--ip` narrow what is **displayed**; the
detectors always see the full stream, so a narrowed view cannot silently
disarm them.

## Alert output

Alerts go to four independent destinations, any combination at once. A failure
in one never disturbs the others, and none of them can take the parser down.

**1. The stdout record stream** — `--alerts inline` (default) interleaves alerts
with events, `only` emits alerts alone, `off` leaves stdout to events. Under
`--format csv` inline alerts go to stderr as JSON rather than corrupting the
columns. `--alerts off` does *not* stop detection; `--no-detect` does.

**2. A JSON log** — `--alert-log PATH` appends one alert object per line, the
feed for other tools. Appends rather than truncates, so successive runs over
rotated logs build a single continuous file. `-` writes to stdout.

**3. A human-readable console summary** on stderr, with severity colour-coded
using plain ANSI SGR codes — no curses, no dependency. Grouped at the end of a
static run, printed live as each alert fires under `-f`. On by default when
stderr is a terminal; `--console-summary always|never` overrides. `--color`
takes the same three values and `auto` respects `NO_COLOR` and `TERM=dumb`.

```
== 5 alerts  (1 critical, 4 medium)

 CRITICAL  brute_force  203.0.113.44
           SUCCESSFUL login as 'root' from 203.0.113.44 after 11 failures ...
           11 attempts · 4 user(s) · 41s window · line 14
           users: admin, oracle, root, testuser
           rule:  >=5 failures then success in 10m
```

Because the summary is on stderr and the records are on stdout, you can pipe
the machine feed and still watch the coloured summary:

```sh
./authparse.py -f /var/log/auth.log --alerts off | tee events.jsonl
```

**4. A webhook** — `--webhook URL` POSTs each alert as a JSON body
(`Content-Type: application/json`), one request per alert. This is the hand-off
to another system; an n8n Webhook node consumes it as-is, no transformation
needed.

```sh
./authparse.py -f /var/log/auth.log \
  --webhook https://n8n.example.com/webhook/ssh-alerts \
  --webhook-header 'Authorization: Bearer <token>'
```

`--webhook-header` is repeatable. `--webhook-retries` (default 2 attempts) and
`--webhook-timeout` (default 5s) bound each delivery; failures warn on stderr,
are counted in an end-of-run tally, and never interrupt parsing. The JSON body
is exactly the alert object described below, so nothing needs rewriting when
the consumer changes.

## Detections

Three signals, deliberately kept apart because they mean different things.

### Brute force

An IP exceeding `--fail-threshold` (default 5) failures inside a
`--window`-minute (default 10) **sliding** window. The window slides with each
event instead of resetting on a fixed boundary, so an attacker pacing attempts
to straddle a boundary is still caught. Six attempts two minutes apart split
5/1 across clock-aligned buckets and never fire a flat counter; the sliding
window sees all six.

Severity is `medium`, `high` at 3× the threshold, and `critical` when a
**successful** login arrives from an IP that is mid-window on failures — the
guessing may have landed. One alert per IP per window, except that an
escalation in severity always gets through.

The window only helps if it is wider than the attacker's pacing — `--window 1`
against attempts two minutes apart will miss them by design.

### Username enumeration

An IP probing `--enum-threshold` (default 3) or more **distinct** usernames that
do not exist. This is reconnaissance, not password guessing: low attempts per
user, high username variety — the inverse of the brute-force shape, which is why
counting them together would hide it. `--enum-threshold 1` flags every
invalid-user attempt.

A name counts as nonexistent when sshd marked it `invalid user` (the account was
absent from the target's passwd database at the time) and it is absent from
`--passwd-file` (default `/etc/passwd`). Pass `--no-passwd-check` when analysing
logs shipped from another host, where the local passwd file says nothing useful.

### Impossible travel

Two **successful** logins by the same account from locations further apart than
anyone could travel in the elapsed time — above `--max-speed` km/h (default
800). Requires GeoIP; inactive without it.

Hops shorter than `--min-distance` km (default 50) are ignored, which absorbs
the tens of km of jitter that city-level GeoIP routinely has and the
metro-scale error of mobile carrier NAT. Only successful logins establish a
location, and an IP the database does not recognise is skipped without breaking
the chain.

```json
{"record_type": "alert", "alert_type": "impossible_travel", "severity": "critical",
 "source_ip": "203.0.113.44", "usernames": ["deploy"], "distance_km": 15343.6,
 "implied_speed_kmh": 15343.6, "time_gap_seconds": 3600,
 "locations": [{"ip": "...", "location": "New York, United States", ...},
               {"ip": "...", "location": "Singapore, Singapore", ...}],
 "detail": "'deploy' logged in from New York, United States (...) then ..."}
```

## GeoIP setup

Geolocation is optional. **Without a database the parser warns once on stderr
and carries on with geo enrichment and impossible travel disabled** — a missing,
unreadable or corrupt database is never fatal.

You need MaxMind's free GeoLite2 City database and a reader library.

**1. Install a reader**

```sh
pip install geoip2        # or the lighter: pip install maxminddb
```

**2. Get the database.** GeoLite2 is free but requires an account.

- Sign up at <https://www.maxmind.com/en/geolite2/signup>.
- From the account portal, go to *Download Files* and fetch
  **GeoLite2 City** in `.mmdb` (binary) format, or create a licence key and use
  MaxMind's `geoipupdate` tool.
- Extract `GeoLite2-City.mmdb` from the tarball:

```sh
tar -xzf GeoLite2-City_*.tar.gz --strip-components=1 -C . '*/GeoLite2-City.mmdb'
```

Many distributions also package it (`geoipupdate` on Debian/Ubuntu,
`brew install geoipupdate` on macOS), which writes to one of the conventional
locations below.

**3. Point authparse at it.** No path is baked in. Resolution order:

1. `--geoip-db /path/to/GeoLite2-City.mmdb`
2. `$AUTHPARSE_GEOIP_DB`
3. the conventional install locations, in order:
   `./GeoLite2-City.mmdb`, `~/.local/share/GeoIP/`, `/usr/share/GeoIP/`,
   `/usr/local/share/GeoIP/`, `/opt/homebrew/var/GeoIP/`, `/var/lib/GeoIP/`

```sh
export AUTHPARSE_GEOIP_DB=~/.local/share/GeoIP/GeoLite2-City.mmdb
./authparse.py /var/log/auth.log --summary
```

`--no-geoip` disables the whole layer.

The database is a point-in-time snapshot; refresh it periodically or
attributions drift. GeoLite2 is accurate to country level far more often than
to city level, which is what `--min-distance` exists to absorb.

## Summary report

`--summary` prints an aggregate instead of records: event counts, time range,
top source IPs and targeted usernames, and every alert sorted by severity.

```sh
./authparse.py sample-auth.log --summary
```

## Testing

```sh
python3 test_authparse.py
```

183 assertions covering field extraction, non-events, year rollover, both CLI
modes, live tail (append, split lines, rotation, truncation), all three
detections, GeoIP degradation, and every alert sink — the webhook is tested
against a real `http.server` instance in-process, including 5xx retry
behaviour and an unreachable endpoint. `sample-auth.log` carries a fabricated attack
narrative: a fast brute force that ends in a successful root login, a slow
six-attempt run paced to defeat fixed buckets, a low-volume username scanner,
and legitimate logins — plus cron/sudo noise that must be ignored.
`sample-auth-iso.log` covers the ISO-8601 and priority-prefix formats.

Impossible travel is unit-tested through an injected stub resolver, and the
MaxMind record normalisation is tested against raw GeoLite2-shaped records; the
reader libraries themselves are not exercised by the suite.

## Options

```
-f, --follow            stream new lines as they are written
-n, --lines N           with -f, replay the last N lines first
    --retry             with -f, keep trying if the file is missing
    --poll SEC          follow-mode poll interval (default 0.25)
    --format FMT        jsonl (default) | csv | table
    --only OUTCOME      failure | success | info
    --user U            only records for this username
    --ip ADDR           only records from this source IP
    --summary           aggregate report instead of records
    --all-processes     do not restrict to sshd lines
    --year Y            year to assume for year-less stamps

alert output:
    --alert-log PATH    append alerts as JSON lines ('-' for stdout)
    --console-summary M auto (default) | always | never
    --color M           auto (default) | always | never
    --webhook URL       POST each alert as a JSON body
    --webhook-header H  extra header, repeatable ('Name: value')
    --webhook-timeout S per-attempt timeout (default 5)
    --webhook-retries N attempts per alert (default 2)

detection:
    --alerts MODE       stdout stream: inline (default) | only | off
    --no-detect         disable detection entirely
    --fail-threshold N  failures per IP per window (default 5)
    --window MIN        sliding window in minutes (default 10)
    --enum-threshold N  distinct nonexistent usernames (default 3)
    --passwd-file PATH  accounts that exist (default /etc/passwd)
    --no-passwd-check   trust sshd's invalid-user marker instead

geolocation:
    --geoip-db PATH     GeoLite2-City.mmdb to use
    --no-geoip          disable geolocation and impossible travel
    --max-speed KMH     impossible implied speed (default 800)
    --min-distance KM   ignore hops shorter than this (default 50)
```
