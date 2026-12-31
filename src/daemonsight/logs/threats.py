"""Compare Unbound lookups with two public lists on the hub. Only the fixed list URLs leave the hub."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import sqlite3
import threading
import time
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

import httpx

from .. import db, home
from ..config import Config
from ..cve.feeds import USER_AGENT, is_due
from ..findings import Finding, digest, held
from ..remote import devices
from ..remote.client import host_port
from . import store

log = logging.getLogger("daemonsight.logs")
DAY = 86400
WINDOW = 30 * DAY
SLICE = 2000
HOST = "raw.githubusercontent.com"


@dataclass(frozen=True)
class Feed:
    title: str
    url: str
    hours: int
    limit: int
    minimum: int
    rule: str
    source: str


# The two files below were checked on 2026-12-30. HaGeZi's header gives the
# count before the domains. Sigma's references and tags also contain lists.
FEEDS = {
    "tif": Feed("HaGeZi Threat Intelligence Feeds",
                f"https://{HOST}/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
                24, 40 << 20, 100_000, "dns.threat",
                "HaGeZi Threat Intelligence Feeds covers scams and phishing sites as well as malware and command servers."),
    "miners": Feed("Sigma crypto-mining pools",
                   f"https://{HOST}/SigmaHQ/sigma/master/rules/windows/network_connection/net_connection_win_domain_crypto_mining_pools.yml",
                   7 * 24, 1 << 20, 100, "dns.miner",
                   "The mining pool list comes from a Sigma rule by Florian Roth and Nasreddine Bencherchali "
                   "(Nextron Systems, Detection Rule License 1.1), with two domains added by DaemonSight."),
}
EXTRA = ("antpool.com", "nicehash.com")

SCHEMA = """
CREATE TABLE IF NOT EXISTS domain (
    list TEXT, name TEXT, PRIMARY KEY(name, list)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS feed (
    name TEXT PRIMARY KEY, url TEXT, first_try REAL, checked_at REAL, ok_at REAL, changed_at REAL,
    status TEXT, detail TEXT, etag TEXT, last_modified TEXT, size INTEGER, rows INTEGER
);
CREATE TABLE IF NOT EXISTS hit (
    list TEXT, source TEXT, client TEXT, domain TEXT, first_seen REAL, last_seen REAL, count INTEGER, names TEXT,
    PRIMARY KEY(list, source, client, domain)
) WITHOUT ROWID;
-- The writer updates a day's counters in place. Keep only the ones that matched,
-- so reading a counter again replaces its contribution instead of adding it twice.
CREATE TABLE IF NOT EXISTS matched (
    list TEXT, source TEXT, client TEXT, domain TEXT, day TEXT, name TEXT, qtype TEXT,
    first_seen REAL, last_seen REAL, count INTEGER,
    PRIMARY KEY(list, source, client, day, name, qtype)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scan (id INTEGER PRIMARY KEY, through REAL, days TEXT, checked_at REAL, error TEXT);
INSERT OR IGNORE INTO scan(id) VALUES (1);
CREATE TABLE IF NOT EXISTS checks (ts REAL PRIMARY KEY, names INTEGER);
"""


def _path(cfg: Config) -> Path:
    return Path(cfg.data_dir) / "threats.db"


def _prepare(path, now):
    """The lists that are due. A damaged file is started again: everything in it can be downloaded or worked out from the logs."""
    try:
        return _open(path, now)
    except sqlite3.DatabaseError as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 255 not in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
            raise
        log.error("The DNS list database is damaged and is downloaded again: %s", exc)
        for suffix in ("-wal", "-shm", ""):
            Path(f"{path}{suffix}").unlink(missing_ok=True)
        return _open(path, now)


def _open(path, now):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        conn.executemany("INSERT OR IGNORE INTO feed(name,url,first_try) VALUES (?,?,?)",
                         ((key, feed.url, now) for key, feed in FEEDS.items()))
        return [dict(r) for r in conn.execute("SELECT * FROM feed") if is_due(r, now, FEEDS[r["name"]].hours)]


# RFC 1035 sections 2.3.1 and 2.3.4, RFC 1123 section 2.1. Use Python's
# encodings.idna on both sides locally. Never ask a resolver for a log entry.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
_HEADER = re.compile(r"# Number of entries:\s*([0-9]+)")
_ITEM = re.compile(r"""\s+-\s+(['"])([^'"]{1,254})\1\s*(?:#.*)?""")


def _ascii(name):
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    return name.lower().removesuffix(".")


def parse(key: str, body: bytes):
    """Yield host names only. The importer counts distinct entries after normalization."""
    detection = False
    for raw in BytesIO(body):
        line = raw.decode("utf-8").rstrip()
        if key == "miners":
            if not line or line.lstrip().startswith("#"):
                continue
            if not line[0].isspace():
                detection = line.partition("#")[0].rstrip() == "detection:"
                continue
            item = _ITEM.fullmatch(line) if detection else None
            if not item:
                continue
            line = item[2]
        else:
            line = line.partition("#")[0].strip()
        if len(line) <= 254:
            name = _ascii(line)
            if len(name) <= 253 and _DOMAIN.fullmatch(name):
                yield name


def _replace(conn, key, body):
    header = None
    if key == "tif":
        for line in BytesIO(body):
            if not line.strip():
                continue
            if not line.lstrip().startswith(b"#"):
                break
            if m := _HEADER.fullmatch(line.decode().strip()):
                header = int(m[1])
                break
        if header is None:
            raise ValueError("missing entry count in the HaGeZi header")
    conn.execute("DELETE FROM domain WHERE list=?", (key,))
    sql = "INSERT OR IGNORE INTO domain VALUES (?,?)"
    rows = conn.executemany(sql, ((key, name) for name in parse(key, body))).rowcount
    minimum = max(FEEDS[key].minimum, ((header or 0) * 9 + 9) // 10)
    if rows < minimum:
        raise ValueError(f"only {rows} valid domains, expected at least {minimum}")
    if key == "miners":
        rows += conn.executemany(sql, ((key, name) for name in EXTRA)).rowcount
    # This also survives a restart or a failed index read between import and scan.
    conn.execute("UPDATE scan SET through=NULL")
    return rows


async def _download(client, row):
    # As in cve/priority_fetch.py, check each hop before sending the request.
    feed = FEEDS[row["name"]]
    url = httpx.URL(feed.url)
    headers = {"User-Agent": USER_AGENT}
    if row["etag"]:
        headers["If-None-Match"] = row["etag"]
    if row["last_modified"]:
        headers["If-Modified-Since"] = row["last_modified"]
    for _ in range(4):
        if url.scheme != "https" or url.host != HOST or url.userinfo or url.port not in (None, 443):
            raise ValueError("redirect outside the feed host")
        async with client.stream("GET", url, headers=headers, follow_redirects=False) as r:
            if r.is_redirect and r.headers.get("location"):
                url = url.join(r.headers["location"])
                continue
            if r.status_code == 304 and row["ok_at"] is not None:
                return None
            if r.status_code != 200:
                raise ValueError(f"HTTP {r.status_code}")
            if int(r.headers.get("content-length", 0)) > feed.limit:
                raise ValueError("download is larger than the limit")
            body = bytearray()
            async for chunk in r.aiter_bytes(65536):
                if len(body) + len(chunk) > feed.limit:
                    raise ValueError("download is larger than the limit")
                body.extend(chunk)
            return body, r.headers.get("etag"), r.headers.get("last-modified")
    raise ValueError("too many redirects")


def _save(path, key, now, answer):
    with closing(sqlite3.connect(path)) as conn, conn:
        # The list is not in the order of the table, so with SQLite's 2 MB cache an import keeps seeking on a hard disk.
        conn.execute("PRAGMA cache_size=-131072")
        if answer is None:
            conn.execute("UPDATE feed SET checked_at=?,ok_at=?,status='not modified',detail=NULL WHERE name=?", (now, now, key))
        else:
            body, etag, modified = answer
            rows = _replace(conn, key, body)
            conn.execute("""UPDATE feed SET checked_at=?,ok_at=?,changed_at=?,status='ok',detail=NULL,
                            etag=?,last_modified=?,size=?,rows=? WHERE name=?""", (now, now, now, etag, modified, len(body), rows, key))


def _failed(path, key, now, detail):
    log.warning("DNS list %s: %s", key, detail)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE feed SET checked_at=?,status='error',detail=? WHERE name=?", (now, detail, key))


async def _refresh(path, row, now, client):
    try:
        answer = await _download(client, row)
        await asyncio.to_thread(_save, path, row["name"], now, answer)
    except (ValueError, httpx.HTTPError, httpx.InvalidURL, sqlite3.Error) as exc:
        reason = str(exc)[:160] if isinstance(exc, (ValueError, sqlite3.Error)) else type(exc).__name__
        kept = "Kept the last good list." if row["ok_at"] is not None else "No list available yet."
        await asyncio.to_thread(_failed, path, row["name"], now, f"{reason}. {kept}")


def match(conn, name: str) -> dict[str, str]:
    """Most specific listed suffix per list. A query can have non-host labels before it."""
    name = _ascii(name)
    suffixes = []
    while "." in name:
        suffixes.append(name)
        name = name.partition(".")[2]
    if not suffixes:
        return {}
    marks = ",".join("?" for _ in suffixes)
    return dict(conn.execute(f"SELECT list,name FROM domain WHERE name IN ({marks}) ORDER BY length(name)", suffixes))


def _batches(index, day, since):
    # SQLite wal.html section 2.2. Finish each read before comparing names,
    # so a large recheck cannot hold up checkpoints for the whole pass.
    cursor = ("", "", "", "")
    while True:
        rows = index.execute("""SELECT source,client,name,qtype,first_seen,last_seen,count FROM dns
            WHERE day=? AND (source,client,name,qtype) > (?,?,?,?) AND last_seen > ?
            ORDER BY source,client,name,qtype LIMIT ?""", (day, *cursor, since, SLICE)).fetchall()
        if not rows:
            return
        yield rows
        cursor = rows[-1][:4]


def _scan(conn, index, now, stop):
    cutoff = now - WINDOW
    scan = conn.execute("SELECT through,days FROM scan").fetchone()
    since = max(cutoff, scan["through"] if scan["through"] is not None else cutoff)
    previous = json.loads(scan["days"]) if scan["through"] is not None else {}

    # store.Batch.prepare charges folded repeats to the original day, even
    # across midnight. store._index commits hourly and dns together. Comparing
    # these small totals avoids reading 30 days of unchanged rows every minute.
    index.execute("BEGIN")
    days = {store.day(d * DAY): count for d, count in index.execute("""
        SELECT hour / 86400, sum(count) FROM hourly WHERE hour>=? AND kind='dns' GROUP BY hour / 86400
        """, (int(cutoff // DAY) * DAY,))}
    senders = {}
    latest = since
    for source, address, ts in index.execute("SELECT name,address,last_seen FROM source ORDER BY last_seen"):
        senders[source] = address
        latest = max(latest, ts)
    index.commit()

    # Advance only to the last committed receipt. A query still queued at
    # the start of the scan can have an earlier timestamp than the scan.
    conn.execute("BEGIN")
    checked = 0
    # Always read the dates since the last check directly from dns. Hourly
    # totals are only needed to find older days with late repeats.
    dates = {store.day(d * DAY) for d in range(int(since // DAY), int(now // DAY) + 1)}
    dates.update(day for day in days if days[day] != previous.get(day))
    for day in sorted(dates):
        prior = None
        for rows in _batches(index, day, since):
            if stop.is_set():
                raise asyncio.CancelledError
            updates = []
            for source, client, name, qtype, first, last, count in rows:
                if (source, client, name) != prior:
                    matches = match(conn, name)
                    prior = source, client, name
                    checked += 1
                for key, domain in matches.items():
                    updates.append((key, source, client, domain, day, name, qtype, first, last, count))
            conn.executemany("INSERT OR REPLACE INTO matched VALUES (?,?,?,?,?,?,?,?,?,?)", updates)

    conn.execute("DELETE FROM matched WHERE last_seen <= ?", (cutoff,))
    conn.execute("DELETE FROM hit")
    conn.execute("""INSERT INTO hit SELECT list,source,client,domain,min(first_seen),max(last_seen),sum(count),
                    json_group_array(DISTINCT name) FROM matched GROUP BY list,source,client,domain""")
    conn.execute("DELETE FROM checks WHERE ts<=?", (now - DAY,))
    conn.execute("INSERT OR REPLACE INTO checks VALUES (?,?)", (now, checked))
    conn.execute("UPDATE scan SET through=?,days=?,checked_at=?,error=NULL", (latest, json.dumps(days), now))
    return senders


def _check(cfg, now, stop):
    with closing(sqlite3.connect(_path(cfg))) as conn:
        conn.row_factory = sqlite3.Row
        senders = {}
        if conn.execute("SELECT 1 FROM feed WHERE ok_at IS NOT NULL").fetchone():
            try:
                with closing(store._reader(cfg.logs_dir / "index.db")) as index, conn:
                    senders = _scan(conn, index, now, stop)
            except sqlite3.Error as exc:
                log.warning("DNS check failed: %s", exc)
                with conn:
                    conn.execute("UPDATE scan SET error=?", (str(exc),))
        return _state(conn, now), senders


def _empty():
    lists = {k: dict(title=f.title, source=f.source, entries=0, ok_at=None, error=None, first_try=None, checked=False)
             for k, f in FEEDS.items()}
    return dict(lists=lists, checked=False, checked_at=None, checked_24h=None, hits=[], read_error=None)


def _state(conn, now):
    result = _empty()
    for row in conn.execute("SELECT * FROM feed"):
        result["lists"][row["name"]].update(entries=row["rows"] or 0, ok_at=row["ok_at"], error=row["detail"],
                                            first_try=row["first_try"])
    scan = conn.execute("SELECT * FROM scan").fetchone()
    result.update(checked_at=scan["checked_at"], read_error=scan["error"])
    result["checked"] = scan["through"] is not None and not scan["error"]
    if result["checked"]:
        for row in result["lists"].values():
            row["checked"] = row["ok_at"] is not None
        result["checked_24h"] = conn.execute("SELECT coalesce(sum(names),0) FROM checks WHERE ts>?", (now - DAY,)).fetchone()[0]
    result["hits"] = [dict(r, names=json.loads(r["names"])) for r in conn.execute("SELECT * FROM hit ORDER BY last_seen DESC,domain")]
    return result


def state(cfg: Config, now: float | None = None) -> dict:
    """The last completed comparison. checked_24h is None without a check. Each list has its own success and error."""
    result = _empty()
    if cfg.logs.enabled and _path(cfg).exists():
        try:
            with closing(store._reader(_path(cfg))) as conn:
                conn.execute("BEGIN")
                return _state(conn, time.time() if now is None else now)
        except sqlite3.Error as exc:
            result["read_error"] = str(exc)
    return result


def _finding(key, source, client, hits):
    feed = FEEDS[key]
    if key == "miners":
        what = "a crypto-mining pool"
    else:
        what = "a known-bad domain" if len(hits) == 1 else f"{len(hits)} known-bad domains"
    newest = hits[0]
    stamp = time.gmtime(newest["last_seen"])
    when = f"{time.strftime('%b', stamp)} {stamp.tm_mday} at {time.strftime('%H:%M', stamp)} UTC"
    count = newest["count"]
    times = "once" if count == 1 else f"{count} times"
    names = newest["names"]
    name = names[0] if len(names) == 1 else f"names under {newest['domain']}"
    # docs/UI.md, One line first. Keep the time even for a 253-byte name.
    short = name if len(name) <= 90 else "…" + name[-89:]
    # An alert on a phone shows the title only, so one listed domain is named there.
    named = f": {newest['domain']}" if len(hits) == 1 and len(newest["domain"]) <= 80 else ""
    detail = (f"It asked for {short} {times}, last on {when}.\n{feed.source} "
              "A lookup alone does not prove infection. A page you visited, an ad or a mail preview can cause one. "
              "Many lookups at regular intervals point to software running on the device.")
    if len(hits) > 1 or len(names) > 1 or short != name or name != newest["domain"]:
        # As in web.entry.as_list, keep the complete count even for a long list.
        def shown(items):
            more = f" and {len(items) - 20} more" if len(items) > 20 else ""
            return ", ".join(items[:20]) + more + "."

        detail += "\nListed domains: " + shown([h["domain"] for h in hits])
        detail += "\nNames requested: " + shown([n for h in hits for n in h["names"]])
    steps = (f"Find {client} in the firewall's DHCP leases to identify the device.\n"
             "Check what is running on it.\n"
             "On a server or container, look for a process with high CPU use.\n"
             "If the activity is unexpected, take the device off the network.\n"
             "If you expect this activity, accept the finding with a note.")
    device = f"{source} {client}"
    return Finding(feed.rule, device, "high", f"{client} looked up {what}{named}", detail,
                   basis=f"{device} {key} {digest(h['domain'] for h in hits)}", howto=steps)


def _stale(key, row, now):
    ok = row["ok_at"]
    if ok is None:
        if now - row["first_try"] < DAY:
            return None
        detail = "DNS lookups are not checked against this list. The hub has never downloaded it successfully."
    else:
        if now - ok < 7 * DAY:
            return None
        detail = "DNS lookups are not fully checked. The hub is using a copy at least seven days old."
    return Finding("dns.list_stale", key, "low", f"{row['title']} is unavailable", f"{detail} {row['error'] or ''}".strip(),
                   basis=key, howto=f"Check that the hub can reach {HOST} over HTTPS.")


def _systems(remotes):
    # As with remote.client.Net.certificate, only configured URL hosts go to
    # the system resolver. Never use a hostname supplied by a syslog sender.
    systems = {}
    for host, url in remotes:
        try:
            name, port = host_port(url)
            for *_, address in socket.getaddrinfo(name, port, type=socket.SOCK_STREAM):
                systems.setdefault(address[0], host)
        except (OSError, ValueError):
            continue
    return systems


def _report(conn, result, senders, systems, now):
    fallback, there = home._carrier(conn), devices.known(conn)
    prior = defaultdict(dict)
    for row in conn.execute("SELECT * FROM findings WHERE rule LIKE 'dns.%' AND resolved_at IS NULL"):
        prior[row["host"]][row["rule"], row["key"]] = row
    current = defaultdict(list)
    uncertain = set()
    for key, row in result["lists"].items():
        if fallback and (f := _stale(key, row, now)):
            current[fallback].append(f)
        if not result["checked"] or row["error"] or row["ok_at"] is None:
            uncertain.add(FEEDS[key].rule)
    groups = defaultdict(list)
    if result["checked"]:
        for hit in result["hits"]:
            groups[hit["list"], hit["source"], hit["client"]].append(hit)
    for (key, source, client), hits in groups.items():
        # When a system's name does not resolve for a while, its finding stays where it is instead of opening again elsewhere.
        stays = next((h for h, rows in prior.items() if (FEEDS[key].rule, f"{source} {client}") in rows), fallback)
        host = systems.get(senders.get(source), stays)
        if host:
            current[host].append(devices.named(_finding(key, source, client, hits), there))
    emitted = {(f.rule, f.key) for group in current.values() for f in group}
    for host, rows in prior.items():
        for rule, key in rows:
            if rule in uncertain and (rule, key) not in emitted:
                current[host].append(held(rows, rule, key))
    for host in sorted(prior.keys() | current.keys()):
        for change, f in db.reconcile_findings(conn, host, now, current[host], only_prefix="dns."):
            if change == "opened":
                db.add_event(conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail)
            else:
                db.add_event(conn, host, now, "finding_resolved", f"Resolved: {f['title']}")


def clear_findings(conn, now):
    for (host,) in conn.execute("SELECT DISTINCT host FROM findings WHERE rule LIKE 'dns.%' AND resolved_at IS NULL").fetchall():
        db.reconcile_findings(conn, host, now, [], only_prefix="dns.")


async def run_once(cfg: Config, conn, now: float | None = None, client: httpx.AsyncClient | None = None):
    now = time.time() if now is None else now
    if not cfg.logs.enabled:
        clear_findings(conn, now)
        return
    path = _path(cfg)
    due = await asyncio.to_thread(_prepare, path, now)
    if due:
        own = client is None
        if own:
            client = httpx.AsyncClient(timeout=httpx.Timeout(60, read=120), trust_env=False)
        try:
            for row in due:
                await _refresh(path, row, now, client)
        finally:
            if own:
                await client.aclose()
    stop = threading.Event()
    try:
        result, senders = await asyncio.to_thread(_check, cfg, now, stop)
    finally:
        stop.set()
    systems = {}
    if result["checked"] and result["hits"]:
        hosts = {f"host:{r[0]}": r[0] for r in conn.execute("SELECT id FROM hosts WHERE kind IS NULL")}      # journal.py
        remotes = conn.execute("SELECT id,url FROM remotes WHERE enabled=1 AND kind!='github' ORDER BY id").fetchall()
        systems = await asyncio.to_thread(_systems, remotes) | hosts
    _report(conn, result, senders, systems, now)


async def loop(cfg: Config, conn):
    await asyncio.sleep(3)
    while True:
        try:
            await run_once(cfg, conn)
        except Exception:
            log.exception("The DNS list check failed")
        await asyncio.sleep(60)
