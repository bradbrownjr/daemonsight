"""CPU, memory, disk and network over time, kept longer than the raw points.

The `metrics` table holds every reading for `[retention] metrics_hours` (two days). Once a minute the hub works out averages
from it, with the highest reading beside each: 10 minutes at a time, kept FINE_DAYS, and an hour at a time, kept
`[retention] usage_days`. Both are in the `usage` table, so a backup has them. Only the hub does this.

`usage_top` holds which containers used the most in the same 10 minutes and hours. Unraid reports its containers every minute;
the ones that used little are dropped when the 10 minutes are over. The row with an empty name is all containers together.

`usage_programs` holds the same for the services and programs of a Linux host. Its collector adds them up
(collector/sources/programs.py) and sends the sums in its `programs` snapshot.
"""

from __future__ import annotations

import json
import logging
import math

from . import db

log = logging.getLogger("daemonsight.usage")

FINE, HOUR = 600, 3600
FINE_DAYS = 31
TOP = 8                       # containers kept for each time: this many by CPU and this many by memory
ALL = ""                      # the row for all containers together; no container has an empty name
# What `systemd-detect-virt` calls a container (its manual lists them).
CONTAINERS = frozenset({"lxc", "lxc-libvirt", "systemd-nspawn", "docker", "podman", "rkt", "proot", "pouch", "openvz", "container-other"})
KEEP = 13                     # times a host sends the sums of: the running one and the two hours before it
UNITS, PROGRAMS = 8, 6        # kept for each time on a Linux host: this many services by CPU and by memory, and this many programs in each
OTHER = "(other)"             # the programs of a service that used less
OWN = ("cpu.percent", "mem.percent")
_WANTED = "(name IN ('cpu.percent','mem.percent') OR name GLOB 'disk.*' OR name GLOB 'net.*')"


def _since(conn) -> dict[str, float]:
    """Host -> from when its CPU and memory are its own, for hosts that are containers. An older collector sends the
    figures of the whole server for a container, and those must not end up in its history."""
    out = {}
    for r in conn.execute("SELECT host, json_extract(data,'$.virt') AS virt, json_extract(data,'$.own') AS own, taken_at FROM snapshots WHERE source='system' AND data IS NOT NULL"):
        if r["virt"] not in CONTAINERS:
            continue
        key = f"usage.own.{r['host']}"
        known = db.get_meta(conn, key)
        if known is None and r["own"]:
            known = r["taken_at"]
            db.set_meta(conn, {key: known})
        out[r["host"]] = float(known) if known is not None else float("inf")
    return out


def roll(conn) -> int:
    """Bring the averages up to date with the points that arrived since the last time. Returns how many were written.

    A time is worked out again whenever a point for it arrives, so an upload that comes hours late counts as well. An
    average is never replaced by one made from fewer points: those are left over from pruning."""
    top = conn.execute("SELECT max(rowid) FROM metrics").fetchone()[0]
    if top is None:
        return 0
    last = int(db.get_meta(conn, "usage.rowid", "0"))
    if last > top:                        # the table was emptied, or a backup was restored
        last = 0
    if last == top:
        return 0
    since, done, hours = _since(conn), 0, set()
    conn.execute("BEGIN IMMEDIATE")
    try:
        touched = conn.execute(f"SELECT DISTINCT host, name, CAST(ts/{FINE} AS INTEGER)*{FINE} AS at FROM metrics WHERE rowid>? AND rowid<=? AND {_WANTED}",  # noqa: S608
                               (last, top)).fetchall()
        for host, name, at in touched:
            start = max(at, since.get(host, 0)) if name in OWN else at
            if start >= at + FINE:
                continue
            avg, high, n = conn.execute("SELECT avg(value), max(value), count(*) FROM metrics WHERE host=? AND name=? AND ts>=? AND ts<?",
                                        (host, name, start, at + FINE)).fetchone()
            if n:
                _put(conn, host, name, FINE, at, avg, high, n)
                hours.add((host, name, at // HOUR * HOUR))
                done += 1
        for host, name, at in hours:
            avg, high, n = conn.execute("SELECT sum(avg*n)/sum(n), max(high), sum(n) FROM usage WHERE host=? AND name=? AND step=? AND ts>=? AND ts<?",
                                        (host, name, FINE, at, at + HOUR)).fetchone()
            _put(conn, host, name, HOUR, at, avg, high, n)
        db.set_meta(conn, {"usage.rowid": top})
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return done


def _put(conn, host: str, name: str, step: int, at: int, avg: float, high: float, n: int) -> None:
    conn.execute("INSERT INTO usage (host,name,step,ts,avg,high,n) VALUES (?,?,?,?,?,?,?) ON CONFLICT (host,name,step,ts) DO UPDATE SET "
                 "avg=excluded.avg, high=excluded.high, n=excluded.n WHERE excluded.n>=usage.n", (host, name, step, at, avg, high, n))


def add_containers(conn, host: str, now: float, containers: dict[str, dict], threads: int | None) -> None:
    """Count one reading of a server's containers. CPU is stored as a share of the whole server, as its own CPU figure is;
    Docker's is of one thread."""
    if not threads or not containers:
        return
    at = int(now // FINE) * FINE
    rows = [(name, (c.get("cpu") or 0) / threads, c.get("mem_used") or 0) for name, c in containers.items() if name]
    rows.append((ALL, sum(r[1] for r in rows), sum(r[2] for r in rows)))
    conn.executemany("INSERT INTO usage_top (host,step,ts,name,cpu,mem,n) VALUES (?,?,?,?,?,?,1) ON CONFLICT (host,step,ts,name) DO UPDATE SET "
                     "cpu=cpu+excluded.cpu, mem=mem+excluded.mem, n=n+1", [(host, FINE, at, *r) for r in rows])


def trim_containers(conn, now: float) -> None:
    """For each 10 minutes that are over: add them to their hour, and keep only the containers that used the most."""
    done = float(db.get_meta(conn, "usage.top", "0"))
    end = int(now // FINE) * FINE
    slots = conn.execute("SELECT DISTINCT host, ts FROM usage_top WHERE step=? AND ts>=? AND ts<?", (FINE, done, end)).fetchall()
    if not slots:
        return
    keep = ("name!='' AND name NOT IN (SELECT name FROM usage_top WHERE host=?1 AND step=?2 AND ts=?3 AND name!='' ORDER BY cpu DESC LIMIT ?4) "
            "AND name NOT IN (SELECT name FROM usage_top WHERE host=?1 AND step=?2 AND ts=?3 AND name!='' ORDER BY mem DESC LIMIT ?4)")
    conn.execute("BEGIN IMMEDIATE")
    try:
        for host, ts in slots:
            conn.execute("INSERT INTO usage_top (host,step,ts,name,cpu,mem,n) SELECT host,?,?,name,cpu,mem,n FROM usage_top WHERE host=? AND step=? AND ts=? "
                         "ON CONFLICT (host,step,ts,name) DO UPDATE SET cpu=cpu+excluded.cpu, mem=mem+excluded.mem, n=n+excluded.n", (HOUR, ts // HOUR * HOUR, host, FINE, ts))
            conn.execute(f"DELETE FROM usage_top WHERE host=?1 AND step=?2 AND ts=?3 AND {keep}", (host, FINE, ts, TOP))  # noqa: S608
        for host, hour in conn.execute("SELECT DISTINCT host, ts FROM usage_top WHERE step=? AND ts>=? AND ts<=?", (HOUR, done - HOUR, end - HOUR)).fetchall():
            conn.execute(f"DELETE FROM usage_top WHERE host=?1 AND step=?2 AND ts=?3 AND {keep}", (host, HOUR, hour, TOP))  # noqa: S608
        db.set_meta(conn, {"usage.top": end})
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def ranked(units: dict[str, dict]) -> list[tuple[str, str, float]]:
    """(service, program, CPU time), the most first. The program is empty when the service has only one, and None
    stands for programs that ended between two readings."""
    out = []
    for name, u in units.items():
        inside = [(p, c) for p, c in u["programs"].items() if p != OTHER]
        gone = u["cpu"] - sum(u["programs"].values())
        if len(inside) < 2:
            out.append((name, "", u["cpu"]))
            continue
        out += [(name, p, c) for p, c in inside]
        if gone > .05 * u["cpu"]:
            out.append((name, None, gone))
    return sorted((x for x in out if x[2] > 0), key=lambda x: -x[2])


def short(slot: dict) -> dict:
    """The services that used the most, with whole numbers for memory."""
    units = slot["units"]
    keep = {*sorted(units, key=lambda k: -units[k]["cpu"])[:UNITS], *sorted(units, key=lambda k: -units[k]["mem"][3])[:UNITS]}
    out = {}
    for name in keep:
        u = units[name]
        order = sorted((p for p in u["programs"] if p != OTHER), key=lambda p: -u["programs"][p])
        programs = {p: round(u["programs"][p], 3) for p in order[:PROGRAMS]}
        if rest := sum(c for p, c in u["programs"].items() if p not in programs):
            programs[OTHER] = round(rest, 3)
        out[name] = {"cpu": round(u["cpu"], 3), "mem": u["mem"], "programs": programs}
    high = slot["high"] and {**slot["high"], "cpu": round(slot["high"]["cpu"], 2), "top": [[u, p, round(c, 2)] for u, p, c in slot["high"]["top"]]}
    return {**slot, "s": round(slot["s"], 2), "all": round(slot["all"], 3), "units": out, "high": high}


def _number(v, most: float = 1e18) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not 0 <= v <= most:
        raise ValueError("not a number that can be right")
    return v


def _name(v) -> str:
    if not isinstance(v, str) or len(v) > 300 or not v.isprintable():
        raise ValueError("not a name")
    return v[:120]


def clean(slot: dict, now: float, names: dict[str, str]) -> dict:
    """A host's sums for 10 minutes, checked: they come from outside the hub. ValueError when they can't be right. `names` are
    the host's containers, by the start of their id."""
    def unit(v) -> str:
        v = _name(v)
        return names.get(v.removeprefix("container "), v) if v.startswith("container ") else v
    try:
        at, part, n = (int(_number(slot[k])) for k in ("at", "part", "n"))
        if at % FINE or not now - 2 * 86400 <= at <= now + FINE or not 1 <= n <= FINE or len(slot["units"]) > 2 * UNITS + 1:
            raise ValueError("not a time or a count that can be right")
        units = {}
        for k, u in slot["units"].items():
            if len(u["programs"]) > PROGRAMS + 1 or len(u["mem"]) != 4:
                raise ValueError("too many programs")
            units[unit(k)] = {"cpu": _number(u["cpu"]), "mem": [int(_number(m)) for m in u["mem"]], "programs": {_name(p): _number(c) for p, c in u["programs"].items()}}
        high = slot["high"]
        return {"at": at, "part": part, "n": n, "s": _number(slot["s"]) or 1, "all": _number(slot["all"]), "units": units,
                "high": {"at": _number(high["at"]), "cpu": _number(high["cpu"], 1e4), "top": [[unit(u), None if p is None else _name(p), _number(c, 1e4)] for u, p, c in high["top"][:3]]}}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"not what was expected: {exc}") from exc


def merge(slots: list[dict]) -> dict | None:
    """Several times as one."""
    if not slots:
        return None
    units: dict[str, dict] = {}
    for s in slots:
        for name, u in s["units"].items():
            x = units.setdefault(name, {"cpu": 0.0, "mem": [0, 0, 0, 0], "programs": {}})
            x["cpu"] += u["cpu"]
            x["mem"] = [a + b for a, b in zip(x["mem"], u["mem"])]
            for p, c in u["programs"].items():
                x["programs"][p] = x["programs"].get(p, 0) + c
    return {**{k: sum(s[k] for s in slots) for k in ("n", "s", "all")}, "units": units, "high": max((s["high"] for s in slots), key=lambda h: h["cpu"])}


def add_programs(conn, now: float) -> None:
    """Take over what the hosts added up since the last time. An hour is worked out again from its 10 minutes."""
    for r in conn.execute("SELECT host, taken_at, data FROM snapshots WHERE source='programs' AND ok=1 AND data IS NOT NULL").fetchall():
        host, key = r["host"], f"usage.programs.{r['host']}"
        if float(db.get_meta(conn, key, "0")) == r["taken_at"]:
            continue
        docker = db.get_snapshot(conn, host, "docker")
        names = {str(c.get("id"))[:12]: f"container {c['name']}" for c in ((docker.data if docker else None) or {}).get("containers", []) if isinstance(c.get("name"), str) and c["name"].isprintable()}
        good, bad = [], None
        for slot in (json.loads(r["data"]).get("slots") or [])[-KEEP:]:
            try:
                good.append(clean(slot, now, names))
            except ValueError as exc:
                bad = exc
        if bad:
            log.warning("Some of what %s says about its programs was left out: %s", host, bad)
        conn.execute("BEGIN IMMEDIATE")
        try:
            for s in good:
                conn.execute("INSERT INTO usage_programs (host,step,ts,part,n,data) VALUES (?,?,?,?,?,?) ON CONFLICT (host,step,ts,part) DO UPDATE SET n=excluded.n, data=excluded.data "
                             "WHERE excluded.n>=usage_programs.n", (host, FINE, s["at"], s["part"], s["n"], json.dumps(s, separators=(",", ":"))))
            for hour in {s["at"] // HOUR * HOUR for s in good}:
                whole = short(merge(programs(conn, host, FINE, hour, hour + HOUR)))
                conn.execute("INSERT OR REPLACE INTO usage_programs (host,step,ts,part,n,data) VALUES (?,?,?,0,?,?)", (host, HOUR, hour, whole["n"], json.dumps(whole, separators=(",", ":"))))
            db.set_meta(conn, {key: r["taken_at"]})
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def programs(conn, host: str, step: int, a: float, b: float) -> list[dict]:
    return [json.loads(r[0]) for r in conn.execute("SELECT data FROM usage_programs WHERE host=? AND step=? AND ts>=? AND ts<?", (host, step, a, b))]


def prune(conn, now: float, days: float) -> None:
    """Drop what is older than the settings keep. 0 keeps the hours for good; the 10 minutes always go after FINE_DAYS."""
    for table in ("usage", "usage_top", "usage_programs"):
        fine = min(FINE_DAYS, days) if days else FINE_DAYS
        conn.execute(f"DELETE FROM {table} WHERE step=? AND ts<?", (FINE, now - fine * 86400))  # noqa: S608
        if days:
            conn.execute(f"DELETE FROM {table} WHERE step=? AND ts<?", (HOUR, now - days * 86400))  # noqa: S608


def rates(old: dict | None, new: dict, seconds: float) -> dict[str, float]:
    """Bits a second in and out of each interface, from two readings of its byte counters. Nothing for an interface whose
    counter went back (a restart), or when the readings are more than half an hour apart."""
    before = {i.get("name"): i for i in (old or {}).get("interfaces") or []}
    out = {}
    if not 0 < seconds <= 1800:
        return out
    for i in new.get("interfaces") or []:
        was = before.get(i["name"]) or {}
        for key, name in (("rx_bytes", "rx_bps"), ("tx_bytes", "tx_bps")):
            a, b = was.get(key), i.get(key)
            if a is not None and b is not None and b >= a:
                out[f"net.{i['name']}.{name}"] = (b - a) * 8 / seconds
    return out
