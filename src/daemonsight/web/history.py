"""The History page: open findings and events over time, for every host or one, and what is behind each bar.

It is drawn from the `findings` and `events` tables as they are, so it needs no totals of its own. A bar is a day on the
hub's clock, or a week when there are too many days. The severity of a finding is the last one it had: earlier ones are
not kept.
"""

from __future__ import annotations

import re
import time
from bisect import bisect_right
from collections import Counter, defaultdict
from statistics import median
from urllib.parse import urlencode

from .. import db, guidance, settings
from ..config import Config
from .log_charts import nice, short
from .log_views import _iso

DAY = 86400
PERIODS = {"7d": ("7 days", 7), "30d": ("30 days", 30), "90d": ("90 days", 90), "all": ("All", None)}
SEVERITIES = ("critical", "high", "medium", "low", "info")
DAILY = 92                  # more days than this and a bar is a week
OFTEN = 3                   # a finding that opened this many times keeps coming back
SHOWN, MOST = 8, 100        # rows of that list, and after "Show all"; rows of the lists behind a bar
# These come and go because the system is looked after: an update is waiting, then installed.
ROUTINE = ("pkg.updates", "pkg.security_updates", "pkg.reboot", "pkg.restart", "docker.build_cache", "unraid.container_updates", "unraid.os_update",
           "opnsense.updates", "unifi.fw_update")

# Event kinds on one chart: title, one and many of what is counted, the kinds in the `events` table.
KINDS = {
    "ban": ("Addresses banned", ("ban", "bans"), ("ban",)),
    "restart": ("Services and containers restarted", ("restart", "restarts"), ("svc_restart", "ctr_restart")),
    "port": ("New open ports", ("new port", "new ports"), ("port_new",)),
    "silent": ("Systems that did not answer", ("time", "times"), ("remote_error", "host_silent")),
}
_OF = {k: key for key, (_t, _u, kinds) in KINDS.items() for k in kinds}

# What several findings of one rule are called together.
TOGETHER = {
    "docker.image_cves": "Container images with fixable CVEs", "unraid.container_missing": "Containers that are gone", "unraid.disk_full": "Nearly full disks",
    "unraid.disk_smart": "Disks with SMART warnings", "unraid.disk_errors": "Disks with errors", "unraid.disk_temp": "Hot disks",
    "jail.uncovered": "Services no jail covers", "opnsense.caddy_dead_upstream": "Sites pointing at nothing", "opnsense.nat_dead": "Port forwards to nothing",
    "opnsense.rule_no_descr": "Firewall rules without a description", "opnsense.service_stopped": "Stopped firewall services", "cve.package": "Packages with CVEs",
    "github.alert": "Vulnerable packages on GitHub", "svc.failed": "Failed services", "ctr.down": "Containers that are down", "pkg.auto_uncovered": "Packages automatic updates leave out",
    "traffic.listed": "Devices that tried a listed address", "traffic.signins": "Devices that failed to sign in", "access.new_key": "New SSH keys", "access.unused_key": "Unused SSH keys",
    "crypto.aging": "Encryption to replace", "crypto.site_ca": "Sites Chrome will stop trusting", "log.unrotated": "Logs that nothing rotates", "sys.disk": "Nearly full disks", "unifi.device_offline": "UniFi devices that are offline",
}


def _views():
    from . import views
    return views


def midnight(ts: float, days: int = 0) -> int:
    """Midnight on the hub's clock, `days` after the day `ts` is in. A day can have 23 or 25 hours."""
    t = time.localtime(ts)
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday + days, 0, 0, 0, 0, 0, -1)))


def _day(ts: float) -> str:
    return time.strftime("%b %-d", time.localtime(ts))


def lasted(seconds: float) -> str:
    if seconds < 90:
        return "1 min" if seconds >= 30 else "under a minute"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.0f} h" if seconds < 2 * DAY else f"{seconds / DAY:.0f} days"


class Ask:
    """What the page was asked for. Anything in the address it can't use counts as not given."""

    def __init__(self, conn, q: dict, now: float):
        self.now = now
        self.hosts = [r[0] for r in conn.execute("SELECT id FROM hosts ORDER BY id COLLATE NOCASE")]
        self.period = q.get("period") if q.get("period") in PERIODS else "30d"
        self.host = q.get("host") if q.get("host") in self.hosts else ""
        self.kind = q.get("kind") if q.get("kind") in KINDS else ""
        self.what = (q.get("what") or "")[:300] if self.kind else ""
        self.on = q.get("on") if q.get("on") in self.hosts else ""
        self.rule = q.get("rule") if self.on and re.fullmatch(r"[a-z_]+\.[a-z_]+", q.get("rule") or "") else ""
        self.f = int(q["f"]) if re.fullmatch(r"\d{1,15}", q.get("f") or "") else None
        self.all = q.get("all") == "1"
        where, args = ("WHERE host=?", [self.host]) if self.host else ("WHERE host!=?", [db.HUB_HOST])
        first = [r[0] for sql in (f"SELECT min(first_seen) FROM findings {where}", f"SELECT min(ts) FROM events {where}")  # noqa: S608
                 for r in conn.execute(sql, args) if r[0] is not None]
        self.first = min([*first, now])
        length = PERIODS[self.period][1]
        start = midnight(now, 1 - length) if length else 0
        start = max(start, midnight(self.first))
        days = round((midnight(now) - start) / DAY) + 1
        step = 1 if days <= DAILY else 7
        lead = -days % step                                     # whole weeks that end today
        self.slots = [midnight(start, i - lead) for i in range(0, days + lead, step)]
        self.start, self.end, self.step = self.slots[0], midnight(now, 1), step
        self.edges = [*self.slots, self.end]
        m = re.fullmatch(r"(\d{1,10})-(\d{1,10})", q.get("win") or "")
        a, b = (int(m[1]), int(m[2])) if m else (0, 0)
        self.win = (a, b) if self.start <= a < b <= self.end else None
        self.scope = self.win or (self.start, self.end)
        self.base = {k: v for k, v in {"period": self.period, "host": self.host, "kind": self.kind, "what": self.what, "on": self.on if self.rule else "", "rule": self.rule,
                                       "f": self.f, "win": "-".join(map(str, self.win)) if self.win else None}.items() if v}

    def bar(self, ts: float) -> int:
        """The bar a time belongs to: -1 is before the first."""
        return bisect_right(self.slots, ts) - 1

    def label(self, i: int) -> str:
        return _day(self.slots[i]) if self.step == 1 else f"{_day(self.slots[i])} to {_day(self.edges[i + 1] - 1)}"

    def url(self, hash_: str = "", **more) -> str:
        return "/history?" + urlencode({k: v for k, v in {**self.base, **more}.items() if v not in (None, "")}) + (f"#{hash_}" if hash_ else "")

    def out(self, i: int) -> bool:
        return self.win is not None and not (self.slots[i] < self.win[1] and self.edges[i + 1] > self.win[0])


TOP = {"f": None, "kind": None, "what": None, "rule": None, "on": None, "win": None}


def chart(ask: Ask, title: str, values: list[int], unit: tuple[str, str], *, height: int = 64, top: int | None = None, last: bool = False,
          axis: bool = True, hash_: str = "day") -> dict:
    """One row of bars. `last`: the number of several days is that of the last one, not their sum."""
    n, top = len(values), top or nice(max([*values, 1]))
    bars = [{"x": f"{(i + .06) * 100 / n:.3f}%", "w": f"{88 / n:.3f}%", "hx": f"{i * 100 / n:.3f}%", "hw": f"{100 / n:.3f}%", "y": round(height - h, 1), "h": h, "n": f"{v:,}",
             "a": ask.slots[i], "b": ask.edges[i + 1], "day": ask.label(i), "out": ask.out(i), "url": ask.url(hash_, win=f"{ask.slots[i]}-{ask.edges[i + 1]}"),
             "unit": unit[v != 1]} for i, v in enumerate(values) for h in [round(max(2, (height - 4) * v / top), 1) if v else 0]]
    every = max(1, -(-n // 7))
    ticks = [{"x": f"{(i + .5) * 100 / n:.3f}%", "text": _day(ask.slots[i]), "odd": k % 2 == 1} for k, i in enumerate(range(n - 1 - (n - 1) // every * every, n, every))]
    # A label in the middle of the last or first bar would run over the edge when the bars are narrow.
    ticks = [t for t in ticks if n <= 12 or 2 < float(t["x"][:-1]) < 98]
    return {"title": title, "bars": bars, "height": height, "unit": "|".join(unit), "last": last, "ticks": ticks if axis else [], "top": short(top), "pattern": ask.url(hash_, win="WINDOW")}


# --- findings -------------------------------------------------------------------------------------------------------------------

def _findings(conn, ask: Ask) -> list[dict]:
    more, args = (" AND host=?", [ask.host]) if ask.host else ("", [])
    return [dict(r) for r in conn.execute(f"SELECT id,host,rule,key,severity,title,link,first_seen,resolved_at FROM findings WHERE (resolved_at IS NULL OR resolved_at>=?){more}",  # noqa: S608
                                          (ask.start, *args))]


def _row(ask: Ask, f: dict, at: float | None = None) -> dict:
    label, badge = _views().SEVERITY_BADGE.get(f["severity"], (f["severity"], "bg-secondary-lt"))
    at = f["first_seen"] if at is None else at
    return {"title": f["title"], "host": f["host"], "label": label, "badge": badge, "at": _iso(at), "ago": _views().fmt_when(at),
            "url": ask.url("finding", **{**TOP, "f": f["id"]}), "open": f["resolved_at"] is None}


def _list(ask: Ask, title: str, rows: list[dict], at: str) -> dict:
    """What opened or cleared in the chosen time. The same thing is one row, with how often and the last time."""
    out = []
    for (_host, _rule, name), g in together(rows).items():
        times = {f[at] for f in g}
        out.append((max(times), {**_row(ask, max(g, key=lambda f: f[at]), max(times)), "title": name, "times": len(times)}))
    out.sort(key=lambda x: -x[0])
    return {"title": title, "n": sum(r["times"] for _t, r in out), "of": len(out), "rows": [r for _t, r in out[:MOST]]}


def _open(ask: Ask, rows: list[dict], held: int) -> dict:
    """How many were open at the end of each bar, by severity, and what is open now."""
    change = {s: [0] * (len(ask.slots) + 1) for s in SEVERITIES}
    before = Counter()
    for f in rows:
        per = change.get(f["severity"])
        if per is None:
            continue
        if (i := ask.bar(f["first_seen"])) < 0:
            before[f["severity"]] += 1
        else:
            per[i] += 1
        if f["resolved_at"] is not None:
            per[max(0, ask.bar(f["resolved_at"]))] -= 1
    values = {}
    for s in SEVERITIES:
        n, values[s] = before[s], []
        for d in change[s][:-1]:
            n += d
            values[s].append(n)
    top = max([1, *(max(v) for v in values.values())])
    out = []
    for s in SEVERITIES:
        v = values[s]
        if s == "info" and not any(v):
            continue
        label, badge = _views().SEVERITY_BADGE.get(s, (s, "bg-secondary-lt"))
        d = v[-1] - v[0]
        out.append({"label": label, "badge": badge, "n": v[-1], "chart": chart(ask, f"{label} findings open", v, ("open", "open"), height=44, top=top, last=True, axis=False),
                    "change": None if len(v) < 2 else f"same as {_day(ask.slots[0])}" if not d else f"{abs(d)} {'more' if d > 0 else 'fewer'} than {_day(ask.slots[0])}"})
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for f in rows:
        if f["resolved_at"] is None:
            groups[f["host"], f["rule"]].append(f)
    many = sorted((g for g in groups.items() if len(g[1]) > 1), key=lambda g: (-len(g[1]), g[0]))[:6]
    most, total = max((len(g) for _k, g in many), default=1), sum(map(len, groups.values()))
    return {"rows": out, "axis": chart(ask, "", [0] * len(ask.slots), ("", ""))["ticks"], "total": total, "held": held,
            "table": [{"day": ask.label(i), "n": [values[s][i] for s in SEVERITIES]} for i in range(len(ask.slots))], "names": [_views().SEVERITY_BADGE.get(s, (s,))[0] for s in SEVERITIES],
            "groups": [{"text": TOGETHER.get(rule) or f"{g[0]['title']}, and {len(g) - 1} more like it", "more": host, "n": len(g), "w": f"{len(g) * 100 / most:.1f}",
                        "url": ask.url("group", **{**TOP, "rule": rule, "on": host})} for (host, rule), g in many], "others": total - sum(len(g) for _k, g in many)}


def merge(spans: list[tuple[float, float | None]]) -> list[tuple[float, float | None]]:
    """Times that overlap as one: three addresses of one site go down together. None is "still open"."""
    out: list[tuple[float, float | None]] = []
    for a, b in sorted(spans, key=lambda s: (s[0], s[1] is None, s[1] or 0)):
        if out and (out[-1][1] is None or a < out[-1][1] or a == out[-1][0]):
            out[-1] = (out[-1][0], None if b is None or out[-1][1] is None else max(b, out[-1][1]))
        else:
            out.append((a, b))
    return out


def together(rows: list[dict]) -> dict[tuple, list[dict]]:
    """(host, rule, title) -> the findings that are the same thing. A finding's title can change ("4 updates waiting"), so the
    newest one names it."""
    keys: dict[tuple, list[dict]] = defaultdict(list)
    for f in rows:
        keys[f["host"], f["rule"], f["key"]].append(f)
    out: dict[tuple, list[dict]] = defaultdict(list)
    for (host, rule, _key), g in keys.items():
        out[host, rule, max(g, key=lambda f: f["first_seen"])["title"]] += g
    return out


def _again(ask: Ask, rows: list[dict]) -> dict:
    found = []
    for (host, rule, title), g in together(rows).items():
        if rule in ROUTINE:
            continue
        spans = [s for s in merge([(f["first_seen"], f["resolved_at"]) for f in g]) if s[0] >= ask.start]
        if len(spans) >= OFTEN:
            found.append((host, title, max(g, key=lambda f: f["first_seen"]), spans))
    found.sort(key=lambda x: (-len(x[3]), x[0], x[1]))
    n, out = len(ask.slots), []
    for host, title, newest, spans in found[:MOST if ask.all else SHOWN]:
        per = Counter(ask.bar(a) for a, _b in spans)
        top = max(per.values())
        long = [(b or ask.now) - a for a, b in spans]
        out.append({"title": title, "host": host, "times": len(spans), "usually": lasted(median(long)), "sum": lasted(sum(long)), "open": spans[-1][1] is None,
                    "at": _iso(spans[-1][0]), "ago": _views().fmt_when(spans[-1][0]), "url": ask.url("finding", **{**TOP, "f": newest["id"]}),
                    "bars": [{"x": f"{(i + .06) * 100 / n:.3f}%", "w": f"{88 / n:.3f}%", "y": 24 - h, "h": h} for i, c in sorted(per.items()) for h in [round(max(2, 22 * c / top), 1)]]})
    return {"rows": out, "total": len(found), "all": ask.url("again", all="1") if len(found) > len(out) and not ask.all else None}


def _finding(conn, ask: Ask, log_url) -> dict | None:
    one = conn.execute("SELECT host,rule,key FROM findings WHERE id=?", (ask.f,)).fetchone()
    if one is None:
        return None
    rows = [dict(r) for r in conn.execute("SELECT id,host,rule,key,severity,title,detail,link,fix,howto,deadline_days,first_seen,resolved_at FROM findings WHERE host=? AND rule=?", (one["host"], one["rule"]))]
    (_h, _r, title), g = next((k, g) for k, g in together(rows).items() if any(f["id"] == ask.f for f in g))
    newest = max(g, key=lambda f: f["first_seen"])
    every = merge([(f["first_seen"], f["resolved_at"]) for f in g])
    spans = [s for s in every if s[0] >= ask.start]
    per, hours = Counter(ask.bar(a) for a, _b in spans), Counter(time.localtime(a).tm_hour for a, _b in spans)
    most = max(hours.values(), default=1)
    long = [(b or ask.now) - a for a, b in spans]
    chosen = [s for s in spans if ask.scope[0] <= s[0] < ask.scope[1]]
    now_open = next((f for f in g if f["resolved_at"] is None), None)
    how = [x.strip() for x in (newest["howto"] or "").split("\n") if x.strip()] or guidance.steps(newest["rule"], newest["key"], newest["title"])
    return {**_row(ask, newest), "rule": newest["rule"], "key": newest["key"], "title": title, "entry": _views().entry.layout(newest["detail"], how, newest["deadline_days"] if now_open else None, newest["first_seen"]), "fix": newest["fix"] if now_open else None, "times": len(spans), "usually": lasted(median(long)) if long else None,
            "sum": lasted(sum(long)), "before": len(every) - len(spans), "now": f"/h/{newest['host']}/#{_views().rules.anchor('finding', now_open['rule'], now_open['key'])}" if now_open else None,
            "chart": chart(ask, "By day" if ask.step == 1 else "By week", [per[i] for i in range(len(ask.slots))], ("time", "times"), hash_="finding") if spans else None,
            "hours": [{"x": f"{(h + .06) * 100 / 24:.3f}%", "w": f"{88 / 24:.3f}%", "y": 64 - y, "h": y, "text": f"{h:02}:00 to {(h + 1) % 24:02}:00: {hours[h]}"}
                      for h in range(24) if hours[h] for y in [round(max(2, 60 * hours[h] / most), 1)]],
            "rows": [{"from": _iso(a), "from_text": _views().fmt_when(a), "to": _iso(b) if b else None, "to_text": _views().fmt_when(b) if b else None, "lasted": lasted((b or ask.now) - a),
                      "logs": log_url(newest["host"], a)} for a, b in chosen[::-1][:MOST]], "of": len(chosen)}


# --- events ---------------------------------------------------------------------------------------------------------------------

def _what(kind: str, title: str) -> str:
    """What an event is about, without what happened to it: "sshd banned 2 addresses" is about sshd."""
    if kind == "ban":
        return title.partition(" banned")[0]
    if kind == "port":
        return title.replace("New listener", "Port", 1)
    return title.partition(" restarted")[0] if kind == "restart" else ""


def _count(kind: str, title: str, n: int) -> int:
    m = re.search(r" banned (\d+) address", title) if kind == "ban" else None
    return n * int(m[1]) if m else n


def _events(conn, ask: Ask) -> dict[str, list[tuple]]:
    """Kind -> (time, host, title, how many), in quarters of an hour: a day starts on one in every time zone."""
    more, args = (" AND host=?", [ask.host]) if ask.host else ("", [])
    kinds = [k for key, (_t, _u, ks) in KINDS.items() if not ask.kind or key == ask.kind for k in ks]
    out: dict[str, list[tuple]] = {key: [] for key in KINDS}
    for r in conn.execute(f"SELECT kind,host,title,CAST(ts/900 AS INTEGER)*900 AS at,count(*) AS n FROM events WHERE kind IN ({','.join('?' * len(kinds))}) AND ts>=?{more} GROUP BY 1,2,3,4",  # noqa: S608
                          (*kinds, ask.start, *args)):
        key = _OF[r["kind"]]
        out[key].append((r["at"], r["host"], r["title"], _count(key, r["title"], r["n"])))
    return out


def _kind(ask: Ask, key: str, got: list[tuple], height: int) -> dict:
    title, unit, _kinds = KINDS[key]
    if ask.what and key == ask.kind:
        got = [e for e in got if f"{_what(key, e[2])}@{e[1]}" == ask.what]
    values, about, last = [0] * len(ask.slots), Counter(), 0
    for at, host, name, n in got:
        values[min(len(values) - 1, max(0, ask.bar(at)))] += n
        last = max(last, at)
        if ask.scope[0] <= at < ask.scope[1]:
            about[_what(key, name), host] += n
    total, inside = sum(values), sum(about.values())
    rows = [{"text": what or host, "more": host if what else "", "n": f"{n:,}", "w": f"{n * 100 / about.most_common(1)[0][1]:.1f}",
             "url": ask.url("events", **{**TOP, "kind": key, "what": f"{what}@{host}", "win": ask.base.get("win")})} for (what, host), n in about.most_common(10)]
    top = about.most_common(1)[0] if about else None
    busiest = max(values, default=0)
    return {"key": key, "title": title, "total": f"{total:,}", "inside": f"{inside:,}" if ask.win else None, "unit": unit[total != 1], "rows": rows, "more": max(0, len(about) - 10),
            "chart": chart(ask, title, values, unit, height=height, hash_="events" if ask.kind else "day") if total else None, "url": ask.url("events", **{**TOP, "kind": key}),
            "busiest": f"{busiest:,}" if total and len(values) > 1 else None,
            "top": {"share": "Nearly all" if top[1] >= .9 * inside else "Most", "text": " on ".join(filter(None, top[0])), "url": rows[0]["url"]} if top and (len(about) > 1 or top[0][0]) else None,
            "since": _day(last) if total and ask.slots[-1] - last > 3 * DAY else None}


def _latest(conn, ask: Ask, got: list[tuple], log_url) -> dict:
    """The events behind the chosen kind, newest first."""
    kinds, args, more = KINDS[ask.kind][2], [], ""
    if ask.what:
        titles = sorted({e[2] for e in got if f"{_what(ask.kind, e[2])}@{e[1]}" == ask.what})[:400]
        more, args = f" AND host=? AND title IN ({','.join('?' * len(titles))})", [ask.what.rpartition("@")[2], *titles]
    elif ask.host:
        more, args = " AND host=?", [ask.host]
    rows = conn.execute(f"SELECT ts,host,title,detail FROM events WHERE kind IN ({','.join('?' * len(kinds))}) AND ts>=? AND ts<?{more} ORDER BY ts DESC LIMIT ?",  # noqa: S608
                        (*kinds, *ask.scope, *args, MOST + 1)).fetchall()
    return {"rows": [{"at": _iso(r["ts"]), "ago": _views().fmt_when(r["ts"]), "host": r["host"], "title": r["title"], "detail": (r["detail"] or "").splitlines()[0][:300] if r["detail"] else "",
                      "logs": log_url(r["host"], r["ts"])} for r in rows[:MOST]], "cut": len(rows) > MOST}


# --- the page -------------------------------------------------------------------------------------------------------------------

def _chips(ask: Ask) -> list[dict]:
    out = []
    if ask.what:
        what, _, host = ask.what.rpartition("@")
        out.append({"text": f"{what} on {host}" if what else host, "off": ask.url("events", what=None)})
    if ask.win:
        first, last = ask.bar(ask.win[0]), ask.bar(ask.win[1] - 1)
        out.append({"text": ask.label(first) if first == last else f"{_day(ask.win[0])} to {_day(ask.win[1] - 1)}", "off": ask.url(win=None)})
    return out


def log_links(conn, logs: dict | None):
    """A function that gives the address of a system's log lines between two times, or None when none are kept.
    `logs` is the state of the log store."""
    from ..logs import senders
    systems = set(senders.names(conn, logs["sources"]).values()) if logs else set()
    oldest = logs["oldest_day"] if logs else None

    def link(host: str, a: int, b: int) -> str | None:
        if host not in systems or not oldest or time.strftime("%Y-%m-%d", time.gmtime(b)) < oldest:
            return None
        return "/logs?" + urlencode({"from": host, "view": f"{a}-{b}"}) + "#activity"
    return link


def page(cfg: Config, conn, q: dict, now: float, logs: dict | None = None) -> dict:
    """Everything the template shows. `logs` is the state of the log store, for links to the lines around a time."""
    ask = Ask(conn, q, now)
    link = log_links(conn, logs)

    def log_url(host: str, at: float) -> str | None:
        return link(host, int(at) - 600, int(at) + 900)

    keep = settings.effective(cfg, conn).retention
    note = []
    for days, what in ((keep.resolved_findings_days, "Cleared findings"), (keep.events_days, "Events")):
        if days and ask.start < now - days * DAY:
            note.append(f"{what} are kept for {days} days, so the days before {_day(now - days * DAY)} show too few.")
    out = {"host": None, "no_filter": True, "chosen": ask.host, "hosts": ask.hosts, "note": note, "chips": _chips(ask), "win": bool(ask.win), "clear": ask.url(**TOP), "back": ask.url(**TOP),
           "periods": [{"text": t, "url": ask.url(period=p, win=None), "on": p == ask.period} for p, (t, _n) in PERIODS.items()], "period": ask.period,
           "weekly": ask.step > 1, "mode": "all", "first": _day(ask.first) if PERIODS[ask.period][1] is None or ask.first > ask.start else None}
    if ask.f is not None:
        got = _finding(conn, ask, log_url)
        return {**out, "mode": "finding", "finding": got}
    if ask.kind:
        got = _events(conn, ask)[ask.kind]
        return {**out, "mode": "kind", "k": _kind(ask, ask.kind, got, 120), "latest": _latest(conn, ask, got, log_url)}
    rows = _findings(conn, ask)
    if ask.rule:
        mine = sorted((f for f in rows if f["host"] == ask.on and f["rule"] == ask.rule and f["resolved_at"] is None), key=lambda f: (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9, f["title"].lower()))
        return {**out, "mode": "group", "group": {"title": TOGETHER.get(ask.rule) or "Findings of one kind", "host": ask.on, "rows": [_row(ask, f) for f in mine]}}
    active = db.active_findings_by_host(conn)
    live = sum(f["resolved_at"] is None for f in rows)
    out["open"] = _open(ask, rows, live - sum(len(v) for h, v in active.items() if not ask.host or h == ask.host))
    out["again"] = _again(ask, rows)
    got = _events(conn, ask)
    out["events"] = [_kind(ask, k, got[k], 64) for k in KINDS]
    if ask.win:
        a, b = ask.win
        opened, cleared = [f for f in rows if a <= f["first_seen"] < b], [f for f in rows if f["resolved_at"] is not None and a <= f["resolved_at"] < b]
        out["day"] = {"title": out["chips"][-1]["text"], "lists": [
            _list(ask, t, x, at) for t, x, at in (("Opened", opened, "first_seen"), ("Cleared", cleared, "resolved_at"))]}
    return out
