"""What the charts on the Logs page are drawn from: lines, repeated problems, blocked ports and DNS lookups over time.

Counting every line when a page opens takes seconds a day, so a pass a minute adds the new lines to `counts.db`. The day files
stay the truth: delete counts.db, or raise VERSION, and everything is counted again. A question the totals can't answer (some
text, or a time finer than they are) is counted from the lines themselves, by the same rules (`Tally`)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass, replace
from functools import lru_cache
from http import HTTPStatus
from ipaddress import ip_address
from pathlib import Path

from ..config import Config
from . import explain, store, syslog, traffic

log = logging.getLogger("daemonsight.logs")
VERSION = 1
DAY = 86400
FINE, SLOT = 60, 1800      # seconds in one count: of lines, and of everything else
FINE_FOR = 8 * DAY          # how long the detailed counts are kept. The others stay as long as the lines
SLICE = 20_000
TOP = 6
WHO_LINES = 20_000          # lines looked at to list the addresses in them

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen(day TEXT PRIMARY KEY, id INTEGER NOT NULL, stamp TEXT);
CREATE TABLE IF NOT EXISTS checked(one INTEGER PRIMARY KEY CHECK(one=1), at REAL, error TEXT);
CREATE TABLE IF NOT EXISTS volume(slot INTEGER, source TEXT, kind TEXT, app TEXT, level INTEGER, n INTEGER,
    PRIMARY KEY(slot,source,kind,app,level)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hourly(slot INTEGER, source TEXT, kind TEXT, app TEXT, level INTEGER, n INTEGER,
    PRIMARY KEY(slot,source,kind,app,level)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS problem(slot INTEGER, id TEXT, n INTEGER, last REAL, PRIMARY KEY(slot,id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS problem_name(id TEXT PRIMARY KEY, source TEXT, kind TEXT, app TEXT, level INTEGER, text TEXT, detail TEXT,
    first REAL, last REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS port(slot INTEGER, source TEXT, port TEXT, n INTEGER, PRIMARY KEY(slot,source,port)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS knock(slot INTEGER, source TEXT, port TEXT, address TEXT, n INTEGER, PRIMARY KEY(slot,source,port,address)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS lookup(slot INTEGER, source TEXT, client TEXT, name TEXT, n INTEGER, PRIMARY KEY(slot,source,client,name)) WITHOUT ROWID;
"""
_KEPT, _DETAILED = ("hourly", "problem", "port"), ("volume", "knock", "lookup")


# --- what a line counts as ------------------------------------------------------------------------------------------------------

def level(severity: int | None) -> int:
    """3 an error or worse, 4 a warning, 7 anything else."""
    return 7 if severity is None or severity > 4 else 3 if severity <= 3 else 4


@lru_cache(4096)
def _outside(address: str) -> bool:
    try:
        return ip_address(address).is_global
    except ValueError:
        return False


def knock(msg: str) -> tuple[str, str] | None:
    """(port, address) of a connection from the internet that the firewall stopped, the port as 443/tcp."""
    x = msg.split(",", 24)
    if len(x) < 17 or x[6] not in ("block", "reject") or x[7] != "in" or not (f := traffic.fields(x)) or not f[2] or not _outside(f[0]):
        return None
    return f"{f[2]}/{f[3]}", f[0]


def looked_up(msg: str) -> tuple[str, str] | None:
    """(device, name) of a DNS lookup."""
    m = syslog._QUERY.match(msg)
    return (m[1], m[2].rstrip(".").lower()) if m else None


_HEX = re.compile(r"\b0x[0-9a-f]+\b|\b(?=[0-9a-f-]*\d)[0-9a-f]{8,}(?:-[0-9a-f]{4,}){0,4}\b", re.I)
_DATE = re.compile(r"\b\d{4}-\d\d-\d\d(?=\b|T)")
_NUMBER = re.compile(r"(?<![\w./-])\d+(?:\.\d+)?(?![\w/]|\.\d|-\d)")
_ADDRESS = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:]|\.\d)", re.I)


def _any_outsider(m) -> str:
    return "an outside address" if _outside(m[0]) else m[0]


def problem(app: str, msg: str) -> tuple[str, str]:
    """(what is wrong, more about it). Lines about the same problem give the same first text: numbers and addresses on the
    internet are left out, the owner's own devices are not."""
    if (app or "").lower() == "caddy" and msg.startswith("{"):
        try:
            d = json.loads(msg)
            status, host = d.get("status"), d["request"]["host"]
            if isinstance(status, int) and status >= 400 and isinstance(host, str) and host:
                # Caddy writes two lines about one failed request: its answer, and why.
                phrase = HTTPStatus(status).phrase if status in HTTPStatus._value2member_map_ else ""
                why = d.get("msg") if d.get("msg") != "handled request" else ""
                return f"{explain._cut(host, 100)} answered {status}{f', {phrase}' if phrase else ''}", explain._cut(explain._words(why, 160), 160)
        except (ValueError, KeyError, TypeError):
            pass
    try:
        said = explain.explain(app, msg)
    except Exception:
        said = None
    text = explain._command((said or msg).split("\n", 1)[0])
    text = _NUMBER.sub("#", _ADDRESS.sub(_any_outsider, _HEX.sub("#", _DATE.sub("#", text))))
    return explain._cut(text.strip() or "(no text)", 200), ""


def problem_id(source: str, app: str, text: str) -> str:
    return hashlib.sha256("\0".join((source, app or "", text)).encode()).hexdigest()[:12]


def address_in(app: str, msg: str) -> str | None:
    """The other side's address in a line: the client of a web request, or else the last address named."""
    if msg.startswith("{"):
        try:
            r = json.loads(msg).get("request") or {}
            return r.get("client_ip") or r.get("remote_ip")
        except (ValueError, AttributeError):
            return None
    if (app or "").lower() == "filterlog":
        f = traffic.fields(msg.split(",", 24))
        return f[0] if f else None
    if m := explain._CLF.match(msg):
        return m[1]
    for a in reversed(_ADDRESS.findall(msg)):
        try:
            return str(ip_address(a))
        except ValueError:
            pass                        # a time of day looks like one too
    return None


class Tally:
    """Counts of the lines given to it, in steps of `fine` seconds for lines and `coarse` for the rest."""

    def __init__(self, fine: int = FINE, coarse: int = SLOT, offset: int = 0):
        self.fine, self.coarse, self.offset = fine, coarse, offset
        self.volume, self.problem, self.port, self.knock, self.lookup = Counter(), {}, Counter(), Counter(), Counter()
        self.names: dict[str, list] = {}

    def slot(self, ts: float, step: int) -> int:
        return int((ts + self.offset) // step) * step - self.offset

    def add(self, r) -> None:
        ts, source, kind, app, msg = r["ts"], r["source"], r["kind"], (r["app"] or "")[:64], r["msg"]
        lv, at = level(r["severity"]), self.slot(r["ts"], self.coarse)
        self.volume[self.slot(ts, self.fine), source, kind, app, lv] += 1
        if lv < 7:
            text, detail = problem(app, msg)
            key = problem_id(source, app, text)
            n, last = self.problem.get((at, key), (0, 0.0))
            self.problem[at, key] = n + 1, max(last, ts)
            if (x := self.names.get(key)) is None:
                self.names[key] = [source, kind, app, lv, text, detail, ts, ts]
            else:
                x[3], x[5], x[6], x[7] = min(x[3], lv), x[5] or detail, min(x[6], ts), max(x[7], ts)
        if kind == "traffic":
            if k := knock(msg):
                self.port[at, source, k[0]] += 1
                self.knock[at, source, *k] += 1
        elif kind == "dns" and (k := looked_up(msg)):
            self.lookup[at, source, *k] += 1


# --- the pass a minute -----------------------------------------------------------------------------------------------------------

def _path(cfg: Config) -> Path:
    return Path(cfg.data_dir) / "counts.db"


def _open(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(path, timeout=5)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        if conn.execute("PRAGMA user_version").fetchone()[0] != VERSION:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                    conn.execute(f'DROP TABLE "{name}"')
                for statement in SCHEMA.split(";"):
                    conn.execute(statement)
                conn.execute(f"PRAGMA user_version={VERSION}")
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
        log.error("counts.db is damaged. It is deleted and the lines are counted again: %s", exc)
        for suffix in ("-wal", "-shm", ""):
            Path(f"{path}{suffix}").unlink(missing_ok=True)
        return _open(path)


def _stamp(path: Path) -> str:
    """Changes whenever something was written to a day file."""
    out = []
    for p in (path, Path(f"{path}-wal")):
        try:
            s = p.stat()
            out.append(f"{s.st_mtime_ns}:{s.st_size}")
        except FileNotFoundError:
            out.append("-")
    return " ".join(out)


def _save(conn, date: str, at: int, t: Tally, now: float) -> None:
    add = "ON CONFLICT DO UPDATE SET n=n+excluded.n"
    keep, hours = now - FINE_FOR, Counter()
    for (slot, *rest), n in t.volume.items():
        hours[slot // 3600 * 3600, *rest] += n
    with conn:
        conn.executemany(f"INSERT INTO volume VALUES (?,?,?,?,?,?) {add}", ((*k, n) for k, n in t.volume.items() if k[0] >= keep))
        conn.executemany(f"INSERT INTO hourly VALUES (?,?,?,?,?,?) {add}", ((*k, n) for k, n in hours.items()))
        conn.executemany(f"INSERT INTO problem VALUES (?,?,?,?) {add}, last=max(last,excluded.last)", ((*k, *v) for k, v in t.problem.items()))
        conn.executemany("""INSERT INTO problem_name VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET level=min(level,excluded.level),
            detail=CASE WHEN excluded.detail!='' AND excluded.last>=last THEN excluded.detail ELSE detail END,
            first=min(first,excluded.first), last=max(last,excluded.last)""", ((k, *v) for k, v in t.names.items()))
        conn.executemany(f"INSERT INTO port VALUES (?,?,?,?) {add}", ((*k, n) for k, n in t.port.items()))
        conn.executemany(f"INSERT INTO knock VALUES (?,?,?,?,?) {add}", ((*k, n) for k, n in t.knock.items() if k[0] >= keep))
        conn.executemany(f"INSERT INTO lookup VALUES (?,?,?,?,?) {add}", ((*k, n) for k, n in t.lookup.items() if k[0] >= keep))
        # Without its stamp a day is read on from here, also after a restart in the middle of it.
        conn.execute("INSERT OR REPLACE INTO seen VALUES (?,?,NULL)", (date, at))


_SCANNING = threading.Lock()        # two passes at once would count the same lines twice


def scan(cfg: Config, now: float, stop=lambda: False, wait: float = -1) -> bool:
    """Count the lines added since the last pass, the newest day first. False when another pass was still busy after `wait` seconds."""
    if not _SCANNING.acquire(timeout=wait):
        return False
    try:
        _scan(cfg, now, stop)
    finally:
        _SCANNING.release()
    return True


def _scan(cfg: Config, now: float, stop) -> None:
    with closing(_ready(_path(cfg))) as conn:
        errors = []
        for date in store._days(cfg.logs_dir):
            path = cfg.logs_dir / f"{date}.db"
            stamp = _stamp(path)
            row = conn.execute("SELECT id,stamp FROM seen WHERE day=?", (date,)).fetchone()
            if row and row["stamp"] == stamp:
                continue
            at = row["id"] if row else 0
            try:
                with closing(store._reader(path)) as lines:
                    if (lines.execute("SELECT max(id) FROM line").fetchone()[0] or 0) < at:
                        at = 0                      # the file was damaged, set aside and started again
                while not stop():
                    with closing(store._reader(path)) as lines:
                        rows = lines.execute("SELECT id,ts,source,kind,app,severity,msg FROM line WHERE id>? ORDER BY id LIMIT ?", (at, SLICE)).fetchall()
                    if not rows:
                        with conn:
                            conn.execute("INSERT OR REPLACE INTO seen VALUES (?,?,?)", (date, at, stamp))
                        break
                    tally = Tally()
                    for r in rows:
                        tally.add(r)
                    at = rows[-1]["id"]
                    _save(conn, date, at, tally, now)
                    time.sleep(0.01)                # a long first pass lets the pages have a turn
            except sqlite3.Error as exc:
                errors.append(f"{date}: {exc}")
                log.warning("Counting the lines of %s failed: %s", date, exc)
        if stop():
            return
        with conn:
            for table in _DETAILED:
                conn.execute(f"DELETE FROM {table} WHERE slot<?", (now - FINE_FOR - DAY,))
            if cfg.logs.keep_days > 0:
                start = (int(now // DAY) + 1 - cfg.logs.keep_days) * DAY
                for table in _KEPT:
                    conn.execute(f"DELETE FROM {table} WHERE slot<?", (start,))
                conn.execute("DELETE FROM problem_name WHERE last<?", (start,))
                conn.execute("DELETE FROM seen WHERE day<?", (store.day(start),))
            conn.execute("INSERT OR REPLACE INTO checked VALUES (1,?,?)", (now, "; ".join(errors) or None))


async def loop(cfg: Config) -> None:
    await asyncio.sleep(5)
    while True:
        stopping = False
        try:
            await asyncio.to_thread(scan, cfg, time.time(), lambda: stopping)
        except Exception:
            log.exception("Counting the log lines failed")
        finally:
            stopping = True
        await asyncio.sleep(60)


# --- reading ---------------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Want:
    """What to count: the same choices as a search, over [start, end)."""
    start: float
    end: float
    text: str = ""
    sources: tuple = ()
    kinds: tuple = ()
    severity: int | None = None
    app: str | None = None
    problem: str | None = None          # an id. `sources` and `app` hold where it comes from
    said: str | None = None             # its text
    port: str | None = None             # 443/tcp
    client: str | None = None
    name: str | None = None

    def only(self) -> store.Only | None:
        """These choices as a filter for a search."""
        if self.problem:
            return store.Only(self.app, "", lambda app, msg: problem(app, msg)[0] == self.said)
        if self.port:
            return store.Only(None, self.port.partition("/")[0], lambda _app, msg: (knock(msg) or ("",))[0] == self.port)
        if self.name:
            return store.Only(None, self.name, lambda _app, msg: looked_up(msg) == (self.client, self.name))
        return store.Only(self.app) if self.app is not None else None

    def search(self) -> dict:
        """The arguments for store.search and store.each that say which lines."""
        severity = self.severity if self.problem is None else min(4, self.severity or 4)
        return dict(text=self.text, sources=self.sources, kinds=("traffic",) if self.port else ("dns",) if self.name else self.kinds,
                    max_severity=severity, only=self.only())


def steps(start: float, end: float, step: int, offset: int) -> list[int]:
    first = int((start + offset) // step) * step - offset
    return list(range(first, int(end), step))


def _step(step: int, offset: int) -> str:
    """The start of the step a slot is in, in SQL. The brackets matter: west of Greenwich the offset is negative, and -- starts a comment."""
    return f"((slot+({offset}))/{step}*{step}-({offset}))"


def _where(w: Want, *, timed: bool = True, level_too: bool = True) -> tuple[str, list]:
    out, args = (["slot>=? AND slot<?"], [w.start, w.end]) if timed else ([], [])
    for field, values in (("source", w.sources), ("kind", w.kinds)):
        if values:
            out.append(f"{field} IN ({','.join('?' for _ in values)})")
            args += values
    if w.app is not None:
        out.append("app=?")
        args.append(w.app)
    if level_too and w.severity is not None:
        out.append("level<=?")
        args.append(w.severity)
    return " AND ".join(out), args


def state(cfg: Config) -> dict:
    """When the last whole pass ended, what went wrong in it, and the first day counted."""
    out = {"checked": None, "error": None, "first": None}
    if _path(cfg).exists():
        try:
            with closing(store._reader(_path(cfg))) as conn:
                if row := conn.execute("SELECT * FROM checked").fetchone():
                    out.update(checked=row["at"], error=row["error"])
                out["first"] = conn.execute("SELECT min(slot) FROM hourly").fetchone()[0]
        except sqlite3.Error as exc:
            out["error"] = str(exc)
    return out


def problem_named(cfg: Config, key: str) -> dict | None:
    try:
        with closing(store._reader(_path(cfg))) as conn:
            row = conn.execute("SELECT * FROM problem_name WHERE id=?", (key,)).fetchone()
            return dict(row) if row else None
    except sqlite3.Error:
        return None


def quiet(cfg: Config, resolved: dict[str, float]) -> set[str]:
    """Of the problems marked as resolved (id -> the newest line then), those that did not happen again."""
    if not resolved:
        return set()
    with closing(store._reader(_path(cfg))) as conn:
        last = {r["id"]: r["last"] for r in conn.execute(f"SELECT id,last FROM problem_name WHERE id IN ({','.join('?' for _ in resolved)})", (*resolved,))}
    return {key for key, newest in resolved.items() if last.get(key, 0) <= newest}


def _sorted_out(out: dict, found: list, most: int, resolved: dict[str, float], hidden: set[str], only_hidden: bool) -> list:
    """The problems to list, of all in this time: not those that are resolved, and first those that came back. One line is
    enough for those. `found` is in order, the most frequent first."""
    still = [x for x in found if x["id"] in hidden and x["last"] <= resolved[x["id"]]]
    gone = {x["id"] for x in still}
    rest = [x for x in found if x["id"] not in gone]
    back = [x for x in rest if x["id"] in resolved]
    many = still if only_hidden else back + [x for x in rest if x["n"] > 1 and x["id"] not in resolved]
    out.update(problems=many[:most], problems_total=len(many), once=0 if only_hidden else len(rest) - len(many), resolved=len(still))
    return out["problems"]


def _from_lines(cfg: Config, w: Want, step: int, offset: int, had: dict | None = None) -> tuple[Tally, dict]:
    """`had` keeps the answer, so the chart and the lists over the same time read the lines once."""
    if had is not None and (w, step) in had:
        return had[w, step]
    status: dict = {}
    t = Tally(step, step, offset)
    for r in store.each(cfg.logs_dir, status, w.start, w.end, **w.search()):
        t.add(r)
    if had is not None:
        had[w, step] = t, status
    return t, status


def bars(cfg: Config, w: Want, step: int, offset: int, now: float, had: dict | None = None) -> dict:
    """{"bars": {start of a step: [lines, of them errors and warnings]}, "reached": …, "errors": …}"""
    out: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    at = _step(step, offset)
    recent = w.start >= now - FINE_FOR
    table = None
    if not w.text and offset % SLOT == 0:
        if w.problem or w.port or w.name:
            table = None if step < SLOT else "problem" if w.problem else "port" if w.port else "lookup" if recent else None
        elif step >= 3600 and offset % 3600 == 0:
            table = "hourly"
        elif step >= FINE and recent:
            table = "volume"
    if table is None:
        t, status = _from_lines(cfg, w, step, offset, had)
        for (slot, *_rest, lv), n in t.volume.items():
            out[slot][0] += n
            out[slot][1] += n if lv < 7 else 0
        return {"bars": dict(out), **status}
    with closing(store._reader(_path(cfg))) as conn:
        if table in ("volume", "hourly"):
            where, args = _where(w)
            rows = conn.execute(f"SELECT {at} AS t,sum(n),sum(CASE WHEN level<7 THEN n ELSE 0 END) FROM {table} WHERE {where} GROUP BY t", args)
        else:
            more, args = {"problem": ("id=?", [w.problem]), "port": ("port=?", [w.port]), "lookup": ("client=? AND name=?", [w.client, w.name])}[table]
            if w.sources and table != "problem":
                more += f" AND source IN ({','.join('?' for _ in w.sources)})"
                args += w.sources
            rows = conn.execute(f"SELECT {at} AS t,sum(n),{'sum(n)' if table == 'problem' else '0'} FROM {table} WHERE slot>=? AND slot<? AND {more} GROUP BY t",
                                (w.start, w.end, *args))
        for t, n, bad in rows:
            out[t] = [n, bad]
    return {"bars": dict(out), "reached": None, "errors": []}


def lists(cfg: Config, w: Want, step: int, offset: int, now: float, most: int = 10, had: dict | None = None,
          resolved: dict[str, float] | None = None, only_resolved: bool = False) -> dict:
    """What there was most of in [start, end): problems, programs, ports and lookups. A list that the choices leave nothing
    to say about is empty. `resolved` are the problems marked so, as for `quiet`."""
    resolved = resolved or {}
    out = {"problems": [], "problems_total": 0, "once": 0, "resolved": 0, "apps": [], "ports": [], "lookups": [], "reached": None, "errors": []}
    if w.problem or w.port or w.name:
        return out
    recent, hours = w.start >= now - FINE_FOR, w.start % 3600 == 0 and w.end % 3600 == 0
    whole = w.start % SLOT == 0 and w.end % SLOT == 0 and step >= SLOT and offset % SLOT == 0 and (recent or hours)
    if w.text or not whole:
        t, status = _from_lines(cfg, w, step, offset, had)
        out.update(status)
        by: dict[str, dict] = {}
        for (slot, key), (n, last) in t.problem.items():
            x = by.setdefault(key, {"id": key, "n": 0, "last": 0.0, "bars": Counter()})
            x["n"] += n
            x["last"] = max(x["last"], last)
            x["bars"][slot] += n
        found = sorted(by.values(), key=lambda x: (-x["n"], -x["last"]))
        for x in _sorted_out(out, found, most, resolved, quiet(cfg, resolved), only_resolved):
            source, kind, app, lv, text, detail, first, _last = t.names[x["id"]]
            before = problem_named(cfg, x["id"])        # these lines only say when it was first seen in them
            x.update(source=source, app=app, level=lv, text=text, detail=detail, first=min(first, before["first"]) if before else first, bars=dict(x["bars"]))
        apps, ports, looks = Counter(), Counter(), Counter()
        for (_slot, source, _kind, app, _lv), n in t.volume.items():
            apps[source, app] += n
        for (_slot, _source, port), n in t.port.items():
            ports[port] += n
        for (_slot, _source, client, name), n in t.lookup.items():
            looks[client, name] += n
        who = defaultdict(set)
        for _slot, _source, port, address in t.knock:
            who[port].add(address)
        out.update(apps=[(*k, n) for k, n in apps.most_common(TOP)], ports=[(k, n, len(who[k])) for k, n in ports.most_common(TOP)],
                   lookups=[(*k, n) for k, n in looks.most_common(TOP)])
        return out
    with closing(store._reader(_path(cfg))) as conn:
        where, args = _where(w, timed=False)
        only = f"AND id IN (SELECT id FROM problem_name WHERE {where})" if where else ""
        found = conn.execute(f"SELECT id,sum(n) AS n,max(last) AS last FROM problem WHERE slot>=? AND slot<? {only} GROUP BY id ORDER BY n DESC,last DESC",
                             (w.start, w.end, *args)).fetchall()
        shown = {x["id"]: x for x in _sorted_out(out, [dict(r) for r in found], most, resolved, quiet(cfg, resolved), only_resolved)}
        some = ",".join("?" for _ in shown)
        for r in conn.execute(f"SELECT * FROM problem_name WHERE id IN ({some})", (*shown,)):
            shown[r["id"]].update({k: r[k] for k in r.keys() if k != "last"}, bars={})
        for key, t, n in conn.execute(f"SELECT id,{_step(step, offset)} AS t,sum(n) FROM problem WHERE slot>=? AND slot<? AND id IN ({some}) GROUP BY id,t", (w.start, w.end, *shown)):
            shown[key]["bars"][t] = n
        where, args = _where(w)
        table = "hourly" if hours else "volume"
        out["apps"] = [tuple(r) for r in conn.execute(f"SELECT source,app,sum(n) AS n FROM {table} WHERE {where} GROUP BY source,app ORDER BY n DESC LIMIT ?", (*args, TOP))]
        if w.severity is not None or w.app is not None:
            return out                  # what the firewall and the resolver write is not an error, and it is one program's
        where, args = _where(replace(w, kinds=()), level_too=False)
        if not w.kinds or "traffic" in w.kinds:
            top = conn.execute(f"SELECT port,sum(n) AS n FROM port WHERE {where} GROUP BY port ORDER BY n DESC LIMIT ?", (*args, TOP)).fetchall()
            callers = dict(tuple(r) for r in conn.execute(f"SELECT port,count(DISTINCT address) FROM knock WHERE {where} AND port IN ({','.join('?' for _ in top)}) GROUP BY port",
                                                         (*args, *(r["port"] for r in top)))) if recent else {}
            out["ports"] = [(r["port"], r["n"], callers.get(r["port"])) for r in top]
        if not w.kinds or "dns" in w.kinds:
            if recent:
                out["lookups"] = [tuple(r) for r in conn.execute(f"SELECT client,name,sum(n) AS n FROM lookup WHERE {where} GROUP BY client,name ORDER BY n DESC LIMIT ?", (*args, TOP))]
    if not recent and w.severity is None and w.app is None and (not w.kinds or "dns" in w.kinds):
        # Older than the detailed counts: the store's own totals, which are by UTC day.
        source = f" AND source IN ({','.join('?' for _ in w.sources)})" if w.sources else ""
        with closing(store._reader(cfg.logs_dir / "index.db")) as conn:
            out["lookups"] = [(r[0], r[1].rstrip(".").lower(), r[2]) for r in conn.execute(
                f"SELECT client,name,sum(count) AS n FROM dns WHERE day>=? AND day<=?{source} GROUP BY client,name ORDER BY n DESC LIMIT ?",
                (store.day(w.start), store.day(w.end - 1), *w.sources, TOP))]
    return out


def askers(cfg: Config, now: float) -> dict[str, int] | None:
    """Device -> its DNS lookups in the last 24 hours. Empty when nothing was counted yet, None when that can't be read."""
    path = _path(cfg)
    if not path.exists():
        return {}
    try:
        with closing(store._reader(path)) as conn:
            return dict(conn.execute("SELECT client,sum(n) FROM lookup WHERE slot>=? GROUP BY client", (int(now) - 86400,)).fetchall())
    except sqlite3.Error:
        return None


def who(cfg: Config, w: Want, now: float) -> dict:
    """The addresses behind a chosen problem, port or name, busiest first: {"rows": [(address, lines)], "of": lines looked at or None}"""
    if w.start >= now - FINE_FOR and not w.text and w.start % SLOT == 0 and w.end % SLOT == 0 and (w.port or w.name):
        table, field, value, address = ("knock", "port", w.port, "address") if w.port else ("lookup", "name", w.name, "client")
        with closing(store._reader(_path(cfg))) as conn:
            return {"rows": [tuple(r) for r in conn.execute(f"SELECT {address},sum(n) AS n FROM {table} WHERE slot>=? AND slot<? AND {field}=? GROUP BY {address} ORDER BY n DESC LIMIT 10",
                                                            (w.start, w.end, value))], "of": None}
    seen, n, status = Counter(), 0, {}
    ask = w.search()
    if w.name:
        ask["only"] = store.Only(None, w.name, lambda _app, msg: (looked_up(msg) or ("", ""))[1] == w.name)
    for r in store.each(cfg.logs_dir, status, w.start, w.end, **ask):
        n += 1
        if a := looked_up(r["msg"])[0] if w.name else address_in(r["app"], r["msg"]):
            seen[a] += 1
        if n >= WHO_LINES:
            break
    return {"rows": seen.most_common(10), "of": n if n >= WHO_LINES or status.get("reached") else None}
