"""CPU, memory, disk and network over time, kept longer than the raw points.

The `metrics` table holds every reading for `[retention] metrics_hours` (two days). Once a minute the hub works out averages
from it, with the highest reading beside each: 10 minutes at a time, kept FINE_DAYS, and an hour at a time, kept
`[retention] usage_days`. Both are in the `usage` table, so a backup has them. Only the hub does this.

`usage_top` holds which containers used the most in the same 10 minutes and hours. Unraid reports its containers every minute;
the ones that used little are dropped when the 10 minutes are over. The row with an empty name is all containers together.
"""

from __future__ import annotations

from . import db

FINE, HOUR = 600, 3600
FINE_DAYS = 31
TOP = 8                       # containers kept for each time: this many by CPU and this many by memory
ALL = ""                      # the row for all containers together; no container has an empty name
# What `systemd-detect-virt` calls a container (its manual lists them).
CONTAINERS = frozenset({"lxc", "lxc-libvirt", "systemd-nspawn", "docker", "podman", "rkt", "proot", "pouch", "openvz", "container-other"})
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


def prune(conn, now: float, days: float) -> None:
    """Drop what is older than the settings keep. 0 keeps the hours for good; the 10 minutes always go after FINE_DAYS."""
    for table in ("usage", "usage_top"):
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
