"""The Usage page: CPU, memory, disk and network over time, for all systems side by side or one in detail.

The numbers are the averages in `usage` and `usage_top` (../usage.py). A chart has at most BARS points, so a longer time has
longer averages; the highest reading in each is kept beside it. Times are the hub's until app.js writes the reader's own.
"""

from __future__ import annotations

import json
import re
import time
from bisect import bisect_right
from collections import defaultdict
from urllib.parse import urlencode

from .. import db, usage
from ..config import Config
from . import history
from .history import DAY, _day, lasted, midnight
from .log_charts import TICKS
from .log_views import _iso

PERIODS = {"48h": ("48 hours", 2), "7d": ("7 days", 7), "30d": ("30 days", 30), "1y": ("1 year", 365)}
STEPS = (600, 1800, 3600, 7200, 21600, DAY)
BARS = 370
SHORTEST = 1800                 # the least a drag zooms in to
PLOT = 120
BUSY = 85                       # percent of CPU, averaged over 10 minutes, that counts as busy
SHOWN, CHANGES = 10, 50
TOP = 6
LEAST = 5                       # times listed when the CPU was never that busy
INSIDE = 500 * 2**20            # memory of a service worth splitting up
GONE = "programs that ended within seconds"
# Events that say nothing about why a system was busy, or that come in floods.
QUIET = ("port_new", "port_gone", "ban", "unban", "setting", "remote_back", "finding_resolved")
KIND = {"unraid": "Unraid server", "opnsense": "Firewall", "unifi": "UniFi", "github": "GitHub"}


def _views():
    from . import views
    return views


def bits(v: float) -> str:
    return _views().fmt_bits(v)


class Ask:
    """What the page was asked for. Anything in the address it can't use counts as not given."""

    def __init__(self, conn, q: dict, now: float):
        self.now = now
        self.hosts = [r["id"] for r in conn.execute("SELECT id, kind FROM hosts ORDER BY id COLLATE NOCASE") if r["kind"] != "github"]
        self.period = q.get("period") if q.get("period") in PERIODS else "48h"
        self.host = q.get("host") if q.get("host") in self.hosts else ""
        first = conn.execute("SELECT min(ts) FROM usage WHERE step=?" + (" AND host=?" if self.host else ""), (usage.HOUR, *([self.host] if self.host else []))).fetchone()[0]
        self.first = first
        start, end = now - PERIODS[self.period][1] * DAY, now
        self.short = first is not None and first > start
        if self.short:
            start = max(start, min(first, now - 2 * DAY))      # not a year of empty chart in the first week
        m = re.fullmatch(r"(\d{1,10})-(\d{1,10})", q.get("view") or "")
        self.view = None
        if m and int(m[1]) < min(int(m[2]), now) and int(m[1]) > now - 20 * 366 * DAY:
            a, b = int(m[1]), min(int(m[2]), int(now))
            if b - a < SHORTEST:
                a = b - SHORTEST
            self.view = start, end = a, b
        self.fine = start >= now - (usage.FINE_DAYS - 1) * DAY
        self.base_step = usage.FINE if self.fine else usage.HOUR
        self.step = next((s for s in STEPS if s >= self.base_step and (end - start) / s <= BARS), STEPS[-1])
        if self.step == DAY:
            n = min(4000, round((midnight(end) - midnight(start)) / DAY) + 1)
            self.edges = [midnight(start, i) for i in range(n + 1)]
        else:
            a = int(start // self.step) * self.step
            self.edges = list(range(a, int(-(-end // self.step)) * self.step + 1, self.step))
        self.slots = self.edges[:-1]
        self.start, self.end = self.edges[0], self.edges[-1]
        self.base = {k: v for k, v in {"host": self.host, "period": self.period}.items() if v}

    def url(self, hash_: str = "", **more) -> str:
        return "/usage?" + urlencode({k: v for k, v in {**self.base, **more}.items() if v not in (None, "")}) + (f"#{hash_}" if hash_ else "")


def _ticks(ask: Ask) -> list[dict]:
    length, zone = ask.end - ask.start, int(time.localtime(ask.now).tm_gmtoff)
    every = next((t for t in TICKS if length / t <= 9), TICKS[-1])
    out, mark = [], -(-(ask.start + zone) // every) * every - zone
    while mark < ask.end:
        if .02 < (mark - ask.start) / length < .98:
            out.append({"x": f"{(mark - ask.start) * 100 / length:.3f}%", "iso": _iso(mark), "day": every >= DAY, "odd": len(out) % 2 == 1,
                        "text": time.strftime("%b %-d" if every >= DAY else "%H:%M", time.localtime(mark))})
        mark += every
    return out


def _series(conn, ask: Ask, host: str, name: str, also: str | None = None) -> list[tuple | None]:
    """(average, highest) for each slot, None where there is nothing. `also` is added to it (traffic in and out)."""
    def read(n: str) -> list:
        got: dict[int, list] = defaultdict(lambda: [0.0, 0, 0.0])
        for ts, avg, high, count in conn.execute("SELECT ts,avg,high,n FROM usage WHERE host=? AND name=? AND step=? AND ts>=? AND ts<?", (host, n, ask.base_step, ask.start, ask.end)):
            x = got[bisect_right(ask.slots, ts) - 1]
            x[0] += avg * count
            x[1] += count
            x[2] = max(x[2], high)
        return [(got[i][0] / got[i][1], got[i][2], got[i][1]) if i in got else None for i in range(len(ask.slots))]
    a = read(name)
    if not also:
        return a
    return [x and y and (x[0] + y[0], x[1] + y[1], x[2]) for x, y in zip(a, read(also))]


def _sum(s: list) -> tuple[float, float, float] | None:
    """Average, highest reading and highest average of a series."""
    got = [x for x in s if x]
    n = sum(x[2] for x in got)
    return (sum(x[0] * x[2] for x in got) / n, max(x[1] for x in got), max(x[0] for x in got)) if n else None


def _paths(s: list, top: float, peaks: bool = True) -> dict:
    """Points for the drawing, in a box as wide as there are slots and 100 high. A gap in the data is a gap in the line."""
    lines, areas, run = [], [], []

    def y(v: float) -> str:
        return f"{100 - min(v, top) * 100 / top:.2f}"

    def close() -> None:
        if not run:
            return
        xs = [i + .5 for i, _x in run] if len(run) > 1 else [run[0][0] + .1, run[0][0] + .9]
        vs = [x for _i, x in run] if len(run) > 1 else [run[0][1]] * 2
        lines.append(" ".join(f"{x:g},{y(v[0])}" for x, v in zip(xs, vs)))
        if peaks:
            areas.append(" ".join([f"{x:g},{y(v[1])}" for x, v in zip(xs, vs)] + [f"{x:g},{y(v[0])}" for x, v in reversed(list(zip(xs, vs)))]))
        run.clear()
    for i, x in enumerate(s):
        if x is None:
            close()
        else:
            run.append((i, x))
    close()
    return {"lines": lines, "areas": areas, "n": len(s)}


def _round_up(v: float) -> float:
    """The top of a traffic axis: 1, 2, 4, 6 or 8 times a power of ten."""
    power = 1000.0
    while power * 10 <= v:
        power *= 10
    return next(k * power for k in (1, 2, 4, 6, 8, 10) if k * power >= v or k == 10)


def _chart(title: str, sub: str, s: list, top: float, unit: str) -> dict:
    def text(v: float) -> str:
        if unit == "pct":
            return f"{v:.0f}%"
        k, letter = next(((k, x) for k, x in ((1e9, "G"), (1e6, "M"), (1e3, "k")) if v >= k), (1, ""))
        return f"{v / k:g}{letter}"                # the title has the unit: there is no room for it here
    return {"title": title, "sub": sub, "unit": unit, **_paths(s, top), "axis": [{"y": 0, "text": text(top)}, {"y": 50, "text": text(top / 2)}, {"y": 100, "text": "0%" if unit == "pct" else "0"}],
            "data": json.dumps([x and [round(x[0], 1 if unit == "pct" else 0), round(x[1], 1 if unit == "pct" else 0)] for x in s], separators=(",", ":"))}


def _nics(conn, ask: Ask, host: str) -> list[str]:
    """The interfaces of a system that had traffic, the busiest first. A firewall's WAN comes before its LAN: the same traffic goes through both."""
    got = [(name[4:-7], v) for name, v in conn.execute("SELECT name, avg(avg) FROM usage WHERE host=? AND step=? AND ts>=? AND ts<? AND name GLOB 'net.*.rx_bps' GROUP BY name",
                                                       (host, usage.HOUR, ask.start - usage.HOUR, ask.end))]
    out = dict(conn.execute("SELECT name, avg(avg) FROM usage WHERE host=? AND step=? AND ts>=? AND ts<? AND name GLOB 'net.*.tx_bps' GROUP BY name",
                            (host, usage.HOUR, ask.start - usage.HOUR, ask.end)).fetchall())
    both = [(nic, v + out.get(f"net.{nic}.tx_bps", 0)) for nic, v in got]
    return [nic for nic, v in sorted(both, key=lambda x: (x[0].lower() != "wan", -x[1])) if v > 0]


def _disks(conn, ask: Ask, host: str) -> list[dict]:
    """Every disk with readings in this time, the main one first and then the fullest."""
    out = []
    for (name,) in conn.execute("SELECT DISTINCT name FROM usage WHERE host=? AND step=? AND ts>=? AND ts<? AND name GLOB 'disk.*.percent'", (host, usage.HOUR, ask.start - usage.HOUR, ask.end)).fetchall():
        s = _series(conn, ask, host, name)
        got = [x for x in s if x]
        if got:
            disk = name[5:-8]
            out.append({"name": {"array": "The array"}.get(disk, disk), "main": disk in ("/", "array"), "now": got[-1][0], "change": got[-1][0] - got[0][0], "series": s})
    return sorted(out, key=lambda d: (not d["main"], -d["now"]))


def _change(d: float) -> str:
    return "no change" if abs(d) < .05 else f"{'up' if d > 0 else 'down'} {abs(d):.1f} points"


def _hosts(conn, ask: Ask) -> dict[str, dict]:
    """What is known about each system: a word for what it is, and if it is a container that can't tell its own use yet."""
    out = {}
    for r in conn.execute("SELECT h.id, h.kind, json_extract(s.data,'$.virt') AS virt, json_extract(s.data,'$.own') AS own FROM hosts h LEFT JOIN snapshots s ON s.host=h.id AND s.source='system'"):
        box = r["virt"] in usage.CONTAINERS
        out[r["id"]] = {"what": KIND.get(r["kind"]) or ("Container" if box else "Server"), "old": box and not r["own"]}
    return {h: out[h] for h in ask.hosts if h in out}


# --- all systems ----------------------------------------------------------------------------------------------------------------

def _row(conn, ask: Ask, host: str, about: dict) -> dict:
    old = "This host needs the newest DaemonSight to tell its own use from its server's." if about["old"] else None
    cells = []
    for name in ("cpu.percent", "mem.percent"):
        s = _series(conn, ask, host, name)
        t = _sum(s)
        cells.append({"none": old or "No figures in this period"} if not t else {"big": f"{t[0]:.0f}%", "small": f"average, highest {t[1]:.0f}%", **_paths(s, 100)})
    disks = _disks(conn, ask, host)
    if disks:
        d = disks[0]
        worst = max(disks, key=lambda x: x["now"])
        of = f"of {d['name'].lower() if d['name'] == 'The array' else d['name']}, {_change(d['change'])}"
        cells.append({"big": f"{d['now']:.0f}%", "small": of + (f". {worst['name']} is fullest, {worst['now']:.0f}%" if worst is not d and worst["now"] > d["now"] + .5 else ""), **_paths(d["series"], 100, False)})
    else:
        cells.append({"none": "No figures in this period"})
    nics = _nics(conn, ask, host)
    s = _series(conn, ask, host, f"net.{nics[0]}.rx_bps", f"net.{nics[0]}.tx_bps") if nics else []
    t = _sum(s)
    cells.append({"big": bits(t[0]), "small": f"average on {nics[0]}, busiest {_span(ask.step)} {bits(t[2])}", **_paths(s, max(t[2], 1), False)} if t else {"none": "No figures in this period"})
    return {"host": host, "what": about["what"], "cells": list(zip(("CPU", "Memory", "Disk", "Network, in and out"), cells)), "any": any("big" in c for c in cells), "url": ask.url(host=host)}


def _span(step: int) -> str:
    return "10 minutes" if step == 600 else "30 minutes" if step == 1800 else "hour" if step == 3600 else "day" if step == DAY else f"{step // 3600} hours"


# --- one system -----------------------------------------------------------------------------------------------------------------

def _changes(conn, host: str, a: float, b: float, limit: int, again: bool = False) -> list[dict]:
    """What the hub recorded about a system in a time. The same thing twice is listed once, the first time, unless `again`."""
    out, seen = [], set()
    for r in conn.execute(f"SELECT ts,title,detail FROM events WHERE host=? AND ts>=? AND ts<? AND kind NOT IN ({','.join('?' * len(QUIET))}) ORDER BY ts LIMIT 2000", (host, a, b, *QUIET)):  # noqa: S608
        if (again or r["title"] not in seen) and len(out) < limit:
            seen.add(r["title"])
            out.append({"title": r["title"], "at": _iso(r["ts"]), "text": time.strftime("%b %-d, %H:%M", time.localtime(r["ts"])), "ts": r["ts"]})
    return out


def _containers(conn, host: str, a: float, b: float, step: int, server: float | None = None) -> dict | None:
    """Who used the most between two times: shares of the whole server's CPU, and memory. None when nothing was recorded."""
    rows = conn.execute("SELECT name, sum(cpu) AS cpu, sum(mem) AS mem, sum(n) AS n FROM usage_top WHERE host=? AND step=? AND ts>=? AND ts<? GROUP BY name", (host, step, a, b)).fetchall()
    total = next((r for r in rows if r["name"] == usage.ALL), None)
    if total is None:
        return None
    n, fmt = total["n"], _views().fmt_bytes
    by = [r for r in rows if r["name"] != usage.ALL]
    cpu = sorted(((r["name"], r["cpu"] / n) for r in by), key=lambda x: -x[1])[:TOP]
    mem = sorted(((r["name"], r["mem"] / n) for r in by), key=lambda x: -x[1])[:TOP]
    every = total["cpu"] / n
    top_c, top_m = max([v for _n, v in cpu], default=0) or 1, max([v for _n, v in mem], default=0) or 1
    return {"cpu": [{"text": k, "n": _pct(v), "w": f"{v * 100 / top_c:.1f}"} for k, v in cpu if v >= .05], "mem": [{"text": k, "n": fmt(v), "w": f"{v * 100 / top_m:.1f}"} for k, v in mem if v],
            "all": _pct(every), "mem_all": fmt(total["mem"] / n), "rest": _pct(max(0, server - every)) if server is not None else None}


def _who(unit: str, program: str | None) -> str:
    return unit if program == "" else f"{program or GONE} in {unit}"


def _programs(conn, host: str, a: float, b: float, step: int) -> dict | None:
    """Which services and programs of a Linux host used the most between two times. None when nothing was recorded."""
    got = usage.merge(usage.programs(conn, host, step, a, b))
    if not got:
        return None
    fmt, units, high = _views().fmt_bytes, got["units"], got["high"]

    def row(text, v, top, show, **more):
        return {"text": text, "n": show(v), "w": f"{min(100, v * 100 / (top or 1)):.1f}", **more}
    share = {k: u["cpu"] * 100 / got["s"] for k, u in units.items()}
    cpu, most = [], max(share.values(), default=0)
    for name in sorted(share, key=lambda k: -share[k])[:TOP]:
        if share[name] < .05:
            break
        inside = [(p, c * 100 / got["s"]) for _u, p, c in usage.ranked({name: units[name]}) if p != ""] if share[name] >= 1 else []
        gone = [row(GONE, v, most, _pct, quiet=True) for p, v in inside if p is None]
        cpu.append(row(name, share[name], most, _pct, inside=[row(p, v, most, _pct) for p, v in inside if p is not None and v >= .05][:3] + gone))
    mem, most = [], max((u["mem"][3] / got["n"] for u in units.values()), default=0)
    for name in sorted(units, key=lambda k: -units[k]["mem"][3])[:TOP]:
        own, files, cache, every = (m / got["n"] for m in units[name]["mem"])
        if not every:
            break
        split = every >= INSIDE and files + cache >= every / 4
        mem.append(row(name, every, most, fmt, inside=[row(t, v, most, fmt) for t, v in (("its programs", own), ("files in memory, such as /tmp", files), ("disk cache", cache)) if v >= every / 100] if split else []))
    every = got["all"] * 100 / got["s"]
    left = every - sum(share[x["text"]] for x in cpu)
    top = [{"text": _who(u, p), "n": _pct(c * 100 / got["s"])} for u, p, c in usage.ranked(units)[:3] if c * 100 / got["s"] >= .05]
    return {"cpu": cpu, "mem": mem, "all": _pct(every), "rest": _pct(left) if left >= .05 else None, "top": top,
            "high": {"at": _iso(high["at"]), "text": time.strftime("%H:%M", time.localtime(high["at"])), "n": _pct(high["cpu"]), "who": _who(*high["top"][0][:2]), "of": _pct(high["top"][0][2])} if high["top"] else None}


def _pct(v: float) -> str:
    return f"{v:.0f}%" if v >= 9.95 else f"{v:.1f}%"


def _busy(conn, ask: Ask, host: str, log_url) -> dict | None:
    """The times the CPU was busy, the most work first. Two that are one step apart are one."""
    rows = conn.execute("SELECT ts,avg,high FROM usage WHERE host=? AND name='cpu.percent' AND step=? AND ts>=? AND ts<? ORDER BY ts", (host, ask.base_step, ask.start, ask.end)).fetchall()
    if not rows:
        return None
    step, found = ask.base_step, []
    for ts, avg, high in rows:
        if avg < BUSY:
            continue
        if found and ts - found[-1]["b"] <= step:
            found[-1]["b"] = ts + step
            found[-1]["v"].append(avg)
            found[-1]["high"] = max(found[-1]["high"], high)
        else:
            found.append({"a": ts, "b": ts + step, "v": [avg], "high": high})
    never = not found
    if never:                   # the most there was, so that there is something to look into
        found = [{"a": r["ts"], "b": r["ts"] + step, "v": [r["avg"]], "high": r["high"]} for r in sorted(rows, key=lambda r: -r["avg"])[:LEAST] if r["avg"] >= .5]
    found.sort(key=lambda x: -(x["b"] - x["a"]) * sum(x["v"]) / len(x["v"]))
    out = []
    for x in found[:SHOWN]:
        avg = sum(x["v"]) / len(x["v"])
        got = _containers(conn, host, x["a"], x["b"], step, avg)
        changed = _changes(conn, host, x["a"] - 600, x["b"] + 300, 20)
        out.append({"from": _iso(x["a"]), "text": time.strftime("%b %-d, %H:%M", time.localtime(x["a"])), "lasted": lasted(x["b"] - x["a"]), "avg": f"{avg:.0f}%", "high": f"{x['high']:.0f}%",
                    "url": ask.url("charts", view=f"{x['a'] - 3600}-{x['b'] + 3600}"), "used": got, "programs": _programs(conn, host, x["a"], x["b"], step), "changed": changed[:2], "more": max(0, len(changed) - 2), "logs": log_url(host, x["a"], x["b"])})
    return {"rows": out, "total": len(found), "containers": any(r["used"] or r["programs"] for r in out), "limit": BUSY, "span": _span(step), "never": never}


def _one(conn, ask: Ask, host: str, about: dict, log_url) -> dict:
    out: dict = {"what": about["what"], "old": about["old"], "charts": [], "disks": [], "net": []}
    cpu = _series(conn, ask, host, "cpu.percent")
    if t := _sum(cpu):
        slots = [x for x in cpu if x]
        busy = round(100 * sum(x[0] > 80 for x in slots) / len(slots))
        out["charts"].append(_chart("CPU", f"average {t[0]:.0f}%, highest {t[1]:.0f}%" + (f", over 80% for {busy}% of the time" if busy else ""), cpu, 100, "pct"))
    mem = _series(conn, ask, host, "mem.percent")
    if t := _sum(mem):
        out["charts"].append(_chart("Memory", f"average {t[0]:.0f}%, highest {t[1]:.0f}%", mem, 100, "pct"))
    for nic in _nics(conn, ask, host)[:1]:
        pair = [(way, _series(conn, ask, host, f"net.{nic}.{key}")) for way, key in (("in", "rx_bps"), ("out", "tx_bps"))]
        pair = [(way, s, t) for way, s in pair if (t := _sum(s))]
        # The scale is that of the averages: one short burst would flatten the rest. Both ways have the same one.
        top = _round_up(max([t[2] for _w, _s, t in pair], default=1))
        out["net"] += [_chart(f"Network {way}, {nic}", f"average {bits(t[0])}, highest {bits(t[1])}", s, top, "bps") for way, s, t in pair]
    for d in _disks(conn, ask, host):
        out["disks"].append({"name": d["name"], "now": f"{d['now']:.1f}%", "change": _change(d["change"]), **_paths(d["series"], 100, False)})
    out["marks"] = []
    if out["charts"]:
        per: dict[int, list[str]] = defaultdict(list)
        for e in _changes(conn, host, ask.start, ask.end, 2000, again=True):
            if e["title"] not in (here := per[bisect_right(ask.slots, e["ts"]) - 1]):
                here.append(e["title"])
        out["marks"] = [{"x": f"{(i + .5) * 100 / len(ask.slots):.3f}%", "text": "\n".join(t[:5] + ([f"and {len(t) - 5} more"] if len(t) > 5 else []))} for i, t in sorted(per.items())]
    out["busy"] = _busy(conn, ask, host, log_url)
    if ask.view:
        a, b, step = ask.start, ask.end, ask.base_step
    else:                       # now: the last whole 10 minutes and the one that is running
        b, step = int(ask.now) + 1, usage.FINE
        a = int(ask.now // step) * step - step
    server = conn.execute("SELECT sum(avg*n)/sum(n) FROM usage WHERE host=? AND name='cpu.percent' AND step=? AND ts>=? AND ts<?", (host, step, a, b)).fetchone()[0]
    out["containers"] = _containers(conn, host, a, b, step, server)
    out["programs"] = _programs(conn, host, a, b, step)
    snap = db.get_snapshot(conn, host, "programs")
    out["why"] = None if not snap else snap.error if not snap.ok else (snap.data or {}).get("reason")
    out["changed"] = _changes(conn, host, *ask.view, CHANGES) if ask.view else None
    out["logs"] = log_url(host, *ask.view) if ask.view else None
    return out


def page(cfg: Config, conn, q: dict, now: float, logs: dict | None = None) -> dict:
    """Everything the template shows. `logs` is the state of the log store, for links to the lines of a time."""
    ask = Ask(conn, q, now)
    about = _hosts(conn, ask)
    link = history.log_links(conn, logs)
    out = {"host": None, "no_filter": True, "chosen": ask.host, "hosts": ask.hosts, "period": ask.period, "span": _span(ask.step), "ticks": _ticks(ask), "slots": len(ask.slots),
           "edges": json.dumps(ask.edges, separators=(",", ":")), "pattern": ask.url("charts", view="WINDOW"), "empty": ask.first is None,
           "periods": [{"text": t, "url": ask.url(period=p), "on": p == ask.period and not ask.view} for p, (t, _n) in PERIODS.items()],
           "first": _day(ask.first) if ask.short and not ask.view else None,
           "view": {"from": _iso(ask.view[0]), "to": _iso(ask.view[1]), "text": " to ".join(time.strftime("%b %-d, %H:%M", time.localtime(t)) for t in ask.view), "off": ask.url()} if ask.view else None}
    if ask.host:
        out["one"] = _one(conn, ask, ask.host, about[ask.host], lambda host, a, b: link(host, int(a), int(b)))
        return out
    rows = [_row(conn, ask, h, x) for h, x in about.items()]
    out["rows"] = [r for r in rows if r["any"] or about[r["host"]]["old"]]
    out["without"] = [r["host"] for r in rows if r not in out["rows"]]
    return out
