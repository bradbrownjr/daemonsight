"""What the firewall and the systems stopped: devices trying to reach an address on CrowdSec's list, failed sign-ins from
inside the network, and the attacks CrowdSec banned.

CrowdSec looks outward: it bans attackers from the internet and leaves private addresses alone. A device at home that
calls a listed address, or tries passwords on its neighbours, is the other half.

watch.db holds small totals, not lines. The lines are in the day files."""

from __future__ import annotations

import asyncio
import logging
import re
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from ipaddress import ip_address
from pathlib import Path

from .. import db, home
from ..config import Config
from ..findings import Finding, digest, held
from ..remote import devices
from . import senders, store

log = logging.getLogger("daemonsight.logs")
DAY = 86400
WINDOW = 30 * DAY           # how long what was seen is kept and shown
OPEN_FOR = 7 * DAY          # a finding closes when nothing was seen for this long
SLICE = 20_000
BUCKET = 300                # one try: a connection repeats its first packet for about a minute (RFC 9293, 3.8.3)
OFTEN = 3                   # tries to one address before it is High. One can be an ad or a link
FAILS, FAILS_IN, SYSTEMS = 10, 600, 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS cursor(day TEXT PRIMARY KEY, id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rule(label TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS checked(one INTEGER PRIMARY KEY CHECK(one=1), at REAL, error TEXT);
CREATE TABLE IF NOT EXISTS blocked(source TEXT, client TEXT, dest TEXT, port TEXT, proto TEXT, bucket INTEGER,
    last REAL NOT NULL, PRIMARY KEY(source,client,dest,port,proto,bucket)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS failed(source TEXT, client TEXT, try TEXT, ts REAL NOT NULL, PRIMARY KEY(source,client,try)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS attack(system TEXT, id INTEGER, value TEXT NOT NULL, scenario TEXT NOT NULL, first REAL NOT NULL,
    PRIMARY KEY(system,id,value)) WITHOUT ROWID;       -- CrowdSec counts from 1 again when its database is made anew
"""

# The address is the last thing in each line, and the name before it is the sender's to choose, so match from the end.
_SSH = re.compile(r"^(?:Invalid user |Failed \S+ for |(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user |"
                  r"(?:error: )?maximum authentication attempts exceeded for ).*?(?: from)? ?([0-9A-Fa-f.:]+) port ([0-9]+)(?: ssh2)?(?: \[preauth\])?$")
# OPNsense, www/authgui.inc. Unraid 7, dynamix/include/.login.php (a sentence about the wait can follow).
_WEB = re.compile(r"^(?:\S+: )?(?:Web GUI authentication error for '.*' from ([0-9A-Fa-f.:]+)$|Unsuccessful login user .* from ([0-9A-Fa-f.:]+?)\.(?: |$))")


def _path(cfg: Config) -> Path:
    return Path(cfg.data_dir) / "watch.db"


def _open(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(path, timeout=5)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
    except BaseException:
        conn.close()
        raise
    conn.row_factory = sqlite3.Row
    return conn


def _ready(path: Path) -> sqlite3.Connection:
    try:
        return _open(path)
    except sqlite3.DatabaseError as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 255 not in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
            raise
        log.error("watch.db is damaged. It is set aside and started again: %s", exc)
        for suffix in ("-wal", "-shm"):
            Path(f"{path}{suffix}").unlink(missing_ok=True)
        path.replace(f"{path}.damaged")
        return _open(path)


def _inside(address: str) -> str | None:
    """The address in its usual form if it is one of the owner's own networks (private, VPN, link-local)."""
    try:
        a = ip_address(address)
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    return str(a) if not (a.is_global or a.is_loopback or a.is_multicast or a.is_unspecified) else None


def fields(x: list[str]) -> tuple[str, str, str, str] | None:
    """(source, destination, port, protocol) of a firewall log line split at its commas, or None for a line that can't be read
    or a leftover of a connection that is over. The fields are in OPNsense's scripts/filter/read_log.py."""
    if len(x) < 17:
        return None
    if x[8] == "4" and len(x) >= 20:
        proto, src, dst, rest = x[16], x[18], x[19], x[20:]
    elif x[8] == "6":
        proto, src, dst, rest = x[12], x[15], x[16], x[17:]
    else:
        return None
    proto = proto.lower()
    if proto == "tcp" and (len(rest) < 4 or "S" not in rest[3] or "A" in rest[3]):
        return None
    return src, dst, rest[1] if proto in ("tcp", "udp") and len(rest) > 1 and rest[1].isdigit() else "", proto[:16]


def blocked(msg: str, labels: dict) -> tuple[str, str, str, str] | None:
    """(client, destination, port, protocol) of a new connection stopped by one of `labels`.
    A client of "" means the log can't say which device."""
    x = msg.split(",", 24)
    if len(x) < 17 or x[3] not in labels or x[6] not in ("block", "reject") or not (f := fields(x)):
        return None
    try:
        dst = str(ip_address(f[1]))
    except ValueError:
        return None
    return _inside(f[0]) or "", dst, *f[2:]


def failed(msg: str, ts: float) -> tuple[str, str] | None:
    """(client, one try) of a failed sign-in from inside. sshd writes several lines about one try, all with its port."""
    if m := _SSH.match(msg):
        client, one = _inside(m[1]), m[2]
    elif m := _WEB.match(msg):
        client, one = _inside(m[1] or m[2]), f"t{ts:.0f}"
    else:
        return None
    return (client, f"{one}/{int(ts // DAY)}") if client else None


def labels(conn) -> dict[str, dict]:
    """The log labels of the firewall rules that block connections to CrowdSec's list (remote/opnsense.py, parse_rules)."""
    out = {}
    for r in conn.execute("SELECT id FROM remotes WHERE kind='opnsense' AND enabled=1"):
        snap = db.get_snapshot(conn, r["id"], "opnsense_rules")
        for x in ((snap.data or {}).get("to_listed") or []) if snap else []:
            out[x["label"]] = x
    return out


def scan(cfg: Config, rules: dict, now: float, stop=lambda: False) -> None:
    """Read the lines added since the last pass."""
    with closing(_ready(_path(cfg))) as conn:
        error = None
        if new := set(rules) - {r["label"] for r in conn.execute("SELECT label FROM rule")}:
            with conn:                  # its lines may be stored already: the rules are read every few minutes. Nothing counts twice
                conn.executemany("INSERT INTO rule VALUES (?)", [(x,) for x in sorted(new)])
                conn.execute("DELETE FROM cursor")
        for day in (store.day(now - DAY), store.day(now)):
            path = cfg.logs_dir / f"{day}.db"
            if not path.is_file():
                continue
            row = conn.execute("SELECT id FROM cursor WHERE day=?", (day,)).fetchone()
            at = row["id"] if row else 0
            try:
                while not stop():
                    with closing(store._reader(path)) as lines:
                        rows = lines.execute("SELECT id,ts,source,kind,msg FROM line WHERE id>? ORDER BY id LIMIT ?", (at, SLICE)).fetchall()
                    if not rows:
                        break
                    at = rows[-1]["id"]
                    hits, fails = [], []
                    for r in rows:
                        if r["kind"] == "traffic" and rules and (b := blocked(r["msg"], rules)):
                            hits.append((r["source"], *b, int(r["ts"] // BUCKET), r["ts"]))
                        elif r["kind"] == "signin" and (f := failed(r["msg"], r["ts"])):
                            fails.append((r["source"], *f, r["ts"]))
                    with conn:
                        conn.executemany("INSERT INTO blocked VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET last=max(last,excluded.last)", hits)
                        conn.executemany("INSERT OR IGNORE INTO failed VALUES (?,?,?,?)", fails)
                        conn.execute("INSERT OR REPLACE INTO cursor VALUES (?,?)", (day, at))
            except sqlite3.Error as exc:
                error = f"{day}: {exc}"
                log.warning("Checking the lines of %s failed: %s", day, exc)
        with conn:
            conn.execute("DELETE FROM cursor WHERE day<?", (store.day(now - 2 * DAY),))
            conn.execute("DELETE FROM blocked WHERE last<?", (now - WINDOW,))
            conn.execute("DELETE FROM failed WHERE ts<?", (now - WINDOW,))
            conn.execute("DELETE FROM attack WHERE first<?", (now - (cfg.logs.keep_days * DAY if cfg.logs.keep_days else now),))
            conn.execute("INSERT OR REPLACE INTO checked VALUES (1,?,?)", (now, error))


def remember(cfg: Config, system: str, bans: list[dict], now: float) -> None:
    """Keep the bans CrowdSec made from what it saw itself. They last hours, and its own history about a week."""
    with closing(_ready(_path(cfg))) as conn, conn:
        conn.executemany("INSERT OR IGNORE INTO attack VALUES (?,?,?,?,?)",
                         [(system, b["id"], b["value"], b["scenario"] or "(no scenario)", now) for b in bans if b["id"] is not None])


def _bursts(rows) -> dict[str, dict]:
    """client -> its worst ten minutes, if they were bad enough: how many tries, on which systems, when last."""
    by = defaultdict(list)
    for r in rows:
        by[r["client"]].append((r["ts"], r["source"]))
    out = {}
    for client, tries in by.items():
        tries.sort()
        start, best = 0, None
        for end, (ts, _source) in enumerate(tries):
            while ts - tries[start][0] > FAILS_IN:
                start += 1
            some = tries[start:end + 1]
            systems = {s for _t, s in some}
            if (len(some) >= FAILS or len(systems) >= SYSTEMS) and (best is None or (len(systems), len(some)) >= (len(best["systems"]), best["tries"])):
                best = {"client": client, "tries": len(some), "systems": sorted(systems), "last": ts}
        if best:
            out[client] = dict(best, last=max(best["last"], max((t for t, _s in tries if t >= best["last"]), default=0)))
    return out


def state(cfg: Config, now: float | None = None) -> dict:
    """What was seen in the last 30 days. `checked` is None before the first pass."""
    now = time.time() if now is None else now
    out = {"checked": None, "error": None, "blocked": [], "bursts": [], "types": [], "attackers": [], "attacks": 0, "since": None}
    if not cfg.logs.enabled or not _path(cfg).exists():
        return out
    try:
        with closing(store._reader(_path(cfg))) as conn:
            conn.execute("BEGIN")
            if row := conn.execute("SELECT * FROM checked").fetchone():
                out.update(checked=row["at"], error=row["error"])
            out["blocked"] = [dict(r) for r in conn.execute("""SELECT source,client,dest,group_concat(DISTINCT nullif(port,'')) AS ports,
                count(DISTINCT bucket) AS tries,max(last) AS last FROM blocked GROUP BY source,client,dest ORDER BY last DESC LIMIT 1000""")]
            out["bursts"] = sorted(_bursts(conn.execute("SELECT * FROM failed")).values(), key=lambda x: -x["last"])
            since = now - WINDOW
            out["types"] = [dict(r) for r in conn.execute("""SELECT scenario,count(*) AS n,count(DISTINCT value) AS addresses,max(first) AS last
                FROM attack WHERE first>=? GROUP BY scenario ORDER BY n DESC,scenario LIMIT 50""", (since,))]
            out["attackers"] = [dict(r) for r in conn.execute("""SELECT value,count(*) AS n,group_concat(DISTINCT scenario) AS types,max(first) AS last
                FROM attack WHERE first>=? GROUP BY value ORDER BY n DESC,last DESC LIMIT 10""", (since,))]
            out["attacks"], out["since"] = conn.execute("SELECT count(*),min(first) FROM attack WHERE first>=?", (since,)).fetchone()
    except sqlite3.Error as exc:
        out["error"] = str(exc)
    return out


# --- findings -----------------------------------------------------------------------------------------------------------------

LAN_RULE = ("Add a rule under Firewall, Rules [new]: action Block, interface LAN, direction In, destination crowdsec_blocklists, Log on. "
            "Give it a lower sequence than your other LAN rules. The same with crowdsec6_blocklists covers IPv6.")


def _list(items: list[str], n: int = 20) -> str:
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")


def _times(n: int) -> str:
    return "once" if n == 1 else f"{n} times"


def _blocked_finding(client: str, rows: list[dict]) -> Finding:
    rows = sorted(rows, key=lambda r: (-r["tries"], -r["last"]))
    top = rows[0]
    what = f"{top['dest']}, on CrowdSec's list" if len(rows) == 1 else f"{len(rows)} addresses on CrowdSec's list"
    last = senders._clock(max(r["last"] for r in rows))
    who = client or "The firewall, or a device behind it,"
    detail = (f"The firewall blocked it. {who} tried {top['dest']}{' port ' + top['ports'] if top['ports'] and ',' not in top['ports'] else ''} {_times(top['tries'])}. Last on {last}.\n"
              "The list names addresses that attacked others or belong to malware. One try can come from an ad, a link or a file-sharing "
              "program. Tries that keep coming point to software on the device.")
    if len(rows) > 1:
        detail += "\nAddresses: " + _list([r["dest"] for r in rows]) + "."
    steps = [f"Find {client} in the firewall's DHCP leases to identify the device." if client else
             "The firewall's log can't say which device it was: this rule works after address translation. " + LAN_RULE,
             "Check what is running on it.", "If you don't expect this, take the device off the network.",
             "If you expect it, accept the finding with a note."]
    return Finding("traffic.listed", client or "firewall", "high" if top["tries"] >= OFTEN else "medium",
                   f"{client or 'Something on your network'} tried to reach {what}", detail, "/logs",
                   basis=f"{client} {digest(r['dest'] for r in rows)}", howto="\n".join(steps))


def _signin_finding(b: dict, names: dict) -> Finding:
    systems = sorted({names.get(s, s) for s in b["systems"]})
    where = systems[0] if len(systems) == 1 else f"{len(systems)} systems"
    return Finding("traffic.signins", b["client"], "high", f"{b['client']} failed to sign in {_times(b['tries'])} on {where}",
                   f"It is an address on your own network. The tries came within {FAILS_IN // 60} minutes, the last on {senders._clock(b['last'])}.\n"
                   f"Systems: {_list(systems)}.\nA script with an old password or key does this too. CrowdSec does not act on private addresses.",
                   "/logs", basis=f"{b['client']} {digest(systems)}",
                   howto=f"Find out which device has the address {b['client']}.\nLook for a backup job, a script or an app with an old password or key.\n"
                         "If you can't explain it, take the device off the network and check it for malware.")


def evaluate(conn, seen: dict, sources: list[dict], now: float) -> dict[str, list[Finding]]:
    names, fallback, there = senders.names(conn, sources), home._carrier(conn), devices.known(conn)
    known = {r[0] for r in conn.execute("SELECT id FROM hosts")}
    out: dict[str, list[Finding]] = defaultdict(list)
    groups = defaultdict(list)
    for r in seen["blocked"]:
        if now - r["last"] < OPEN_FOR:
            groups[r["source"], r["client"]].append(r)
    for (source, client), rows in groups.items():
        host = names.get(source, source)
        if host := host if host in known else fallback:
            out[host].append(devices.named(_blocked_finding(client, rows), there))
    for b in seen["bursts"]:
        if now - b["last"] < OPEN_FOR and fallback:
            host = names.get(b["systems"][0], b["systems"][0])
            out[host if len(b["systems"]) == 1 and host in known else fallback].append(devices.named(_signin_finding(b, names), there))
    return out


async def run_once(cfg: Config, conn, now: float | None = None) -> None:
    now = time.time() if now is None else now
    stopping = False
    try:
        await asyncio.to_thread(scan, cfg, labels(conn), now, lambda: stopping)
    finally:
        stopping = True
    seen, st = await asyncio.to_thread(state, cfg, now), await asyncio.to_thread(store.state, cfg.logs_dir)
    if seen["checked"] is None or seen["error"] or st.get("read_error"):
        return                      # what is not known stays as it was
    senders.report(conn, evaluate(conn, seen, st["sources"], now), now, "traffic.")


async def loop(cfg: Config, conn) -> None:
    await asyncio.sleep(30)
    while True:
        try:
            await run_once(cfg, conn)
        except Exception:
            log.exception("Checking what the firewall blocked failed")
        await asyncio.sleep(60)
