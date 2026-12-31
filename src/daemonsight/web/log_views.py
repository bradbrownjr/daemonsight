"""What the Logs page and the log cards on a system's page show."""

from __future__ import annotations

import logging
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import replace
from urllib.parse import urlencode

from .. import access, db, hub, settings
from ..ai import ask as ai_ask
from ..config import Config
from ..logs import counts, explain, guide, journal, senders, store, threats, traffic
from ..remote import devices

log = logging.getLogger("daemonsight.logs")
PAGE = 100
PERIODS = {"1h": ("1 hour", 3600), "24h": ("24 hours", 86400), "7d": ("7 days", 7 * 86400), "30d": ("30 days", 30 * 86400), "all": ("Everything", None)}
LEVELS = {"": ("Any level", None), "warning": ("Warnings and worse", 4), "error": ("Errors and worse", 3)}
KINDS = {"traffic": "Firewall traffic", "dns": "DNS lookups", "signin": "Sign-ins", "web": "Web server", "kernel": "Kernel", "system": "Everything else"}
SEVERITY = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug")
BAR_SECONDS = (60, 300, 1800, 3600, 10800, 43200, 86400, 7 * 86400)     # what one bar can stand for
BARS = 96
NEAR = 300              # seconds either side of a line, for "what else happened then"

# Why a line was not stored, in the order shown. "not-allowed" has a card of its own.
DROPS = {
    "kernel": "lost because they came faster than they could be read", "queue-full": "lost because they came faster than they could be stored",
    "disk-full": "lost because the disk was nearly full", "shutdown": "lost when the hub stopped", "journal-gap": "gaps where a host deleted lines before sending them",
    "connection-limit": "connections refused because too many were open", "incomplete": "messages cut off by a closed connection",
    "repeat-unknown": "repeats of a line that never arrived", "unreadable": "lines that could not be read", "expired": "lines older than the hub keeps",
    "skipped": "left out by your skip rules", "housekeeping": "routine firewall messages left out on purpose", "empty": "empty lines",
}

STEPS = {
    "opnsense": ["In OPNsense open System, Settings, Logging and choose the Remote tab.",
                 "Add a destination: transport UDP(4), the address of the server DaemonSight runs on, and its syslog port.",
                 "Leave Applications, Levels and Facilities empty, which sends everything. The firewall's block lines are in the facility local0.",
                 "Tick RFC5424, then Save and Apply."],
    "unraid": ["In Unraid open Settings, Syslog Server.",
               "Under Remote syslog server enter the address of the server DaemonSight runs on. Set the port to its syslog port if that field is shown.",
               "Choose Apply.",
               "If DaemonSight runs on this same server, the lines come from the address of its Docker network, not from the server's own. It shows up here as a sender to keep."],
    "unifi": ["In the UniFi console, turn on sending logs to a remote syslog (SIEM) server.",
              "Enter the address of the server DaemonSight runs on and its syslog port.",
              "Access points and switches can send from their own addresses. Each shows up here as a sender to keep."],
}


def service(app):
    return getattr(app.state, "logs", None)


def state(app, cfg: Config) -> dict:
    s = service(app)
    return s.state() if s is not None else {**store.state(cfg.logs_dir), "running": False, "start_error": None, "strangers": []}


def _views():
    from . import views                 # views imports a good part of the app
    return views


def _name(text: str) -> str:
    """A name a sender gives itself, as a system's name if it can be one."""
    text = text.partition(".")[0]
    return text if hub.HOST_RE.match(text) else ""


def _kind(apps: list[str]) -> str | None:
    """Which kind of system an unknown sender looks like. A guess that only fills in a form."""
    names = {a.lower() for a in apps}
    if names & {"filterlog", "configd.py", "unbound", "opnsense", "lighttpd"}:
        return "opnsense"
    if names & {"emhttpd", "shfs", "webgui", "unraid-api"}:
        return "unraid"
    return None


def _sender(x: dict, now: float) -> dict:
    ago = _views().fmt_ago
    kind, name = _kind(x["apps"]), _name(x["name"])
    add = f"/remotes/new?{urlencode({'kind': kind, 'name': name, 'sender': x['address']})}" if kind else f"/hosts/new?{urlencode({'name': name})}"
    return {**x, "since": ago(x["first"], now), "seen": ago(x["last"], now), "add": add, "add_text": "Add it as a system" if kind else "Add it as a host"}


def new_senders(app, cfg: Config, conn) -> list[dict]:
    s = service(app)
    if not cfg.logs.enabled or s is None or s.receiver is None:
        return []
    now = time.time()
    there = devices.known(conn)
    return [{**_sender(x, now), "device": there.get(x["address"])} for x in senders.new(conn, cfg, {"strangers": s.receiver.refusals()}, now)]


def apply(app, conn) -> None:
    """Tell the running receiver whose lines to keep."""
    if (s := service(app)) is not None:
        s.keep(senders.load(conn)["kept"])


def event(request, conn, title: str, detail: str | None = None) -> None:
    db.add_event(conn, db.HUB_HOST, time.time(), "setting", title,
                 detail=f"by {request.session.get('user') or 'admin'}" + (f"; {detail}" if detail else ""))


def keep(request, cfg: Config, conn, address: str, system: str | None) -> None:
    senders.keep(conn, address, system, time.time())
    apply(request.app, conn)
    event(request, conn, f"Logs kept from {address}", f"as {system}" if system else None)
    log.info("Logs from %s kept%s", address, f" as {system}" if system else "")


def _context(conn) -> dict[str, dict]:
    """System -> what its firewall log calls things: rules by label, interfaces by device."""
    out = {}
    for r in conn.execute("SELECT id FROM remotes WHERE kind='opnsense'"):
        rules, ifs = db.get_snapshot(conn, r["id"], "opnsense_rules"), db.get_snapshot(conn, r["id"], "opnsense_interfaces")
        out[r["id"]] = {"rules": (rules.data or {}).get("names") or {} if rules else {},
                        "interfaces": {i["device"]: i["name"] for i in ((ifs.data or {}).get("interfaces") or [])} if ifs else {}}
    return out


def sender_rows(cfg: Config, conn, st: dict, now: float) -> list[dict]:
    """Every address whose lines are kept: what it is, how much came, when last, and what can be done here."""
    ago = _views().fmt_ago
    belongs, kept = senders.owners(conn), senders.load(conn)["kept"]
    rows: dict[str, dict] = {}
    for r in st["sources"]:
        x = rows.setdefault(r["address"], {"names": [], "lines": 0, "last": 0.0})
        x["names"].append(r["name"])
        x["lines"] += r["lines"]
        x["last"] = max(x["last"], r["last_seen"])
    for a in kept:
        rows.setdefault(a, {"names": [], "lines": 0, "last": 0.0})
    agents = {}
    for r in conn.execute("SELECT id, address FROM hosts WHERE kind IS NULL"):
        agents[r["id"]] = r["address"]
        if journal.setting(conn, r["id"]).get("on"):
            rows.setdefault(f"host:{r['id']}", {"names": [], "lines": 0, "last": 0.0})
    out = []
    for a, x in rows.items():
        host = a.removeprefix("host:") if a.startswith("host:") else None
        who = belongs.get(a) or (x["names"][0] if x["names"] else a)
        system = conn.execute("SELECT 1 FROM remotes WHERE id=?", (who,)).fetchone() is not None
        on = bool(journal.setting(conn, host).get("on")) if host else a in kept or senders.in_config(cfg, a)
        out.append({"type": "Journal" if host else "Syslog", "address": (agents.get(host) or "–") if host else a, "raw": a, "who": who, "calls": ", ".join(sorted(set(x["names"]) - {who}))[:120],
                    "lines": f"{x['lines']:,}", "lines_v": x["lines"], "seen": ago(x["last"], now), "seen_v": x["last"], "on": on,
                    "manage": f"/hosts/{host}/manage#manage-journal" if host else f"/remotes/{who}/edit#logs" if system else None,
                    "stop": not host and a in kept, "config": not host and a not in kept and senders.in_config(cfg, a)})
    return sorted(out, key=lambda r: (not r["on"], r["who"].lower(), r["raw"]))


def system_card(app, cfg: Config, conn, row) -> dict | None:
    """The Logs card on a system's page."""
    if not cfg.logs.enabled or row["kind"] == "github":
        return None
    now = time.time()
    st = state(app, cfg)
    mine = [r for r in sender_rows(cfg, conn, st, now) if r["who"] == row["id"] and not r["raw"].startswith("host:") and r["on"]]
    asking = new_senders(app, cfg, conn)
    suggested = senders.url_address(row["url"]) or ""
    if any(r["raw"] == suggested for r in mine):
        suggested = ""
    missing = None
    if row["kind"] == "opnsense" and mine and any(r["lines_v"] > 1000 for r in mine):
        names = [r["name"] for r in st["sources"] if r["address"] in {m["raw"] for m in mine}]
        try:
            with closing(store._reader(cfg.logs_dir / "index.db")) as i:
                marks = ",".join("?" for _ in names)
                if not i.execute(f"SELECT 1 FROM hourly WHERE kind='traffic' AND hour>=? AND source IN ({marks}) LIMIT 1",  # noqa: S608
                                 (now - 86400, *names)).fetchone():
                    missing = "No block lines from this firewall in the last day. In OPNsense, clear Facilities on the logging destination so it sends them too."
        except sqlite3.Error:
            pass
    return {"rows": mine, "suggested": suggested, "asking": asking, "steps": STEPS.get(row["kind"], []), "missing": missing}


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _level(n: int | None) -> dict:
    if n is None:
        return {"text": "", "badge": ""}
    return {"text": SEVERITY[n], "badge": "bg-orange-lt" if n <= 3 else "bg-secondary-lt" if n == 4 else ""}


def _cursor(text: str):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)~(\d{4}-\d\d-\d\d)~(\d+)", text or "")
    return (float(m[1]), m[2], int(m[3])) if m else None


def _span(text: str, now: float) -> tuple[int, int] | None:
    """A time window in the address, as 1767100000-1767101800."""
    m = re.fullmatch(r"(\d{1,10})-(\d{1,10})", text or "")
    a, b = (int(m[1]), int(m[2])) if m else (0, 0)
    return (a, b) if 0 < b - a <= 10 * 366 * 86400 and a < now else None


class Ask:
    """What the page was asked for. Anything in the address it can't use counts as not given.

    `period` is what the charts show, `view` replaces it when somebody zoomed in, and `win` is the part of the chart that was
    chosen: the lists and the lines are about that part."""

    def __init__(self, cfg: Config, conn, st: dict, q: dict, now: float):
        self.now, self.names, self.devices = now, senders.names(conn, st["sources"]), devices.known(conn)
        self.hide = guide.private_words([*self.names, *self.names.values(), *(x for d in self.devices.values() for x in (d["name"], d["note"])), *_people(conn)])
        self.period = q.get("period") if q.get("period") in PERIODS else "24h"
        self.level = q.get("level") if q.get("level") in LEVELS else ""
        self.kind = q.get("kind") if q.get("kind") in KINDS else ""
        self.who = q.get("from") if q.get("from") in self.names.values() else ""
        self.text = (q.get("q") or "").strip()[:200]
        self.raw, self.before = q.get("raw") == "1", _cursor(q.get("before", ""))
        self.at = self.until = None
        try:
            at = float(q["at"]) if q.get("at") else None
            until = float(q["until"]) if q.get("until") else None
            if all(v is None or 0 <= v <= 4e9 for v in (at, until)):
                self.at, self.until = at, until if at is None else None
        except ValueError:
            pass
        self.view, self.win = _span(q.get("view"), now), _span(q.get("win"), now)
        if self.at is not None:
            self.view, self.win = (int(self.at) - 3600, int(self.at) + 3600), None
        self.resolved = {r["id"]: dict(r) for r in conn.execute("SELECT id,newest,marked_at FROM log_resolved")}
        self.ai = settings.effective(cfg, conn).ai.provider != "off"
        self.answered = ai_ask.answered(conn) if self.ai else {}
        pick = self._pick(cfg, q)
        self.pick = {k: v for k, v in pick.items() if k in ("p", "port", "dev", "name", "app", "src")}
        self.chosen = pick.get("chosen")            # the problem, as it was counted

        # The charts: whole steps, so a bar is never a part of one.
        offset = int(time.localtime(now).tm_gmtoff // 3600 * 3600)
        length = PERIODS[self.period][1]
        begin, end = self.view or (now - length if length else self._first(st, now), now)
        self.step = next((x for x in BAR_SECONDS if (end - begin) / x <= BARS), BAR_SECONDS[-1])
        while (end - begin) / self.step > BARS:
            self.step *= 2
        self.offset = offset if self.step > 1800 else 0
        slots = counts.steps(begin, end, self.step, self.offset)
        self.slots, self.start, self.end = slots, slots[0], slots[-1] + self.step
        self.scope = (self.at - NEAR, self.at + NEAR) if self.at is not None else self.win or (self.start, self.end)
        sources = tuple(n for n, w in self.names.items() if w == self.who) if self.who else ()
        self.want = counts.Want(self.start, self.end, self.text, sources, (self.kind,) if self.kind else (), LEVELS[self.level][1])
        if self.chosen:
            c = self.chosen
            self.want = replace(self.want, sources=self._both(sources, c["source"]), app=c["app"], problem=c["id"], said=c["text"])
        elif "port" in self.pick:
            self.want = replace(self.want, port=self.pick["port"])
        elif "name" in self.pick:
            self.want = replace(self.want, client=self.pick["dev"], name=self.pick["name"])
        elif "app" in self.pick:
            self.want = replace(self.want, sources=self._both(sources, self.pick["src"]), app=self.pick["app"])
        self.base = {k: v for k, v in {
            "raw": "1" if self.raw else None, "q": self.text, "from": self.who, "kind": self.kind, "level": self.level, "period": self.period, **self.pick,
            "at": q.get("at") if self.at is not None else None, "until": q.get("until") if self.until is not None else None,
            "view": "-".join(map(str, self.view)) if self.view and self.at is None else None, "win": "-".join(map(str, self.win)) if self.win else None}.items() if v}

    @staticmethod
    def _both(sources: tuple, one: str) -> tuple:
        """The chosen program's system, or nothing at all when another system was asked for."""
        return (one,) if not sources or one in sources else ("\0",)

    @staticmethod
    def _first(st: dict, now: float) -> float:
        return min(_day_end(st["oldest_day"]) - 86400, now - 3600) if st.get("oldest_day") else now - 86400

    @staticmethod
    def _pick(cfg: Config, q: dict) -> dict:
        """The one row that was chosen in a list, if any."""
        if re.fullmatch(r"[0-9a-f]{12}", q.get("p") or "") and (found := counts.problem_named(cfg, q["p"])):
            return {"p": q["p"], "chosen": found}
        if re.fullmatch(r"\d{1,5}/(?:tcp|udp)", q.get("port") or ""):
            return {"port": q["port"]}
        if q.get("dev") and q.get("name"):
            return {"dev": q["dev"][:64], "name": q["name"][:255].lower()}
        if q.get("app") is not None and q.get("src"):
            return {"app": q["app"][:64], "src": q["src"][:255]}
        return {}

    def url(self, page: str = "/logs", hash_: str = "", **more) -> str:
        """This page's address with some of it changed. None takes a part out."""
        return f"{page}?" + urlencode({k: v for k, v in {**self.base, **more}.items() if v not in (None, "")}) + (f"#{hash_}" if hash_ else "")


def asked(ask: Ask) -> dict:
    """What the search form shows."""
    return {"raw": ask.raw, "f": {"q": ask.text, "from": ask.who, "kind": ask.kind, "level": ask.level, "period": ask.period}, "pick": ask.pick,
            "sources": sorted(set(ask.names.values()), key=str.lower)}


def lines(cfg: Config, conn, ask: Ask) -> dict:
    """One page of results."""
    since, until = ask.scope
    # The end is a guess at now: a sender's clock may run a little ahead, and its newest line belongs on the page.
    until = min(x for x in (until if ask.win or ask.view or ask.at is not None else None, ask.until, 4e9) if x is not None)
    since = None if ask.period == "all" and not (ask.win or ask.view) and ask.at is None else since
    got = store.search(cfg.logs_dir, since=since, until=until if until < 4e9 else None, limit=PAGE, before=ask.before, **ask.want.search())
    ctx = _context(conn)

    def say(r):
        try:
            said = None if ask.raw else explain.explain(r["app"], r["msg"], ctx.get(ask.names.get(r["source"], r["source"])))
            # What was searched for has to be in view, so a sentence without it gives way to the line.
            return devices.in_text(said, ask.devices) if said and ask.text.lower() in said.lower() else None
        except Exception:                   # a line nobody thought of must not take the page down
            log.exception("Explaining a line of %s failed", r["app"])
            return None

    rows = [{"ts": r["ts"], "iso": _iso(r["ts"]), "utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["ts"])),
             "who": ask.names.get(r["source"], r["source"]), "app": r["app"], "msg": r["msg"], "said": say(r), "level": _level(r["severity"]),
             "near": "/logs?" + urlencode({"at": f"{r['ts']:.3f}"}) + "#lines", "here": ask.at is not None and abs(r["ts"] - ask.at) < 0.001} for r in got["rows"]]
    more = older = None
    live = not got["timed_out"] and ask.at is None and ask.until is None and not ask.before and not ask.win and not ask.view
    if got["cursor"]:
        older = ask.url(hash_="lines", before="~".join(map(str, got["cursor"])))
    if got["timed_out"]:
        # Go on from the day the search was in. When that is the first one, the same search would end in the same place.
        end = _day_end(got["reached"])
        more = ask.url(hash_="lines", until=f"{end:.0f}") if end < min(until, ask.now) - 1 else None
    return {**asked(ask), "toggle": ask.url(hash_="lines", raw=None if ask.raw else "1"), "live": live, "lines_url": ask.url("/logs/lines"),
            "clear": "/logs" + ("?raw=1" if ask.raw else "") + "#activity", "newest": ask.url(hash_="lines", until=None, at=None), "rows": rows, "older": older, "more": more,
            "timed_out": got["timed_out"], "reached": got["reached"], "errors": got["errors"],
            "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ask.at)) if ask.at is not None else None, "paged": bool(ask.before or ask.until is not None)}


def _day_end(date: str) -> float:
    from datetime import datetime, timezone
    return datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp() + 86400


def summary(cfg: Config, st: dict) -> dict:
    v = _views()
    problems = []
    if not st.get("running"):
        problems.append(f"The log receiver is not running, so nothing is stored. {st.get('start_error') or ''}".strip())
    if st.get("disk_full"):
        problems.append("The disk with the logs is nearly full, so new lines are dropped.")
    if st.get("failing_since"):
        problems.append(f"Writing has failed since {v.fmt_ago(st['failing_since'])}: {st.get('last_write_error') or 'unknown error'}.")
    if st.get("damaged"):
        problems.append(f"{len(st['damaged'])} damaged log file{'s were' if len(st['damaged']) != 1 else ' was'} set aside: {', '.join(st['damaged'][:5])}.")
    if st.get("read_error"):
        problems.append(f"The index can't be read: {st['read_error']}.")
    return {"problems": problems, "size": v.fmt_bytes(st["size"]), "oldest": st["oldest_day"], "keep_days": cfg.logs.keep_days,
            "drops": [(f"{st['drops'][k]:,}", text) for k, text in DROPS.items() if st["drops"].get(k)]}


def dns(cfg: Config, there: dict) -> dict:
    v = _views()
    st = threats.state(cfg)
    lists = [{"title": x["title"], "entries": f"{x['entries']:,}", "ok": v.fmt_ago(x["ok_at"]) if x["ok_at"] else "never", "error": x["error"]} for x in st["lists"].values()]
    hits = [{"client": h["client"], "name": _called(there, h["client"]), "domain": h["domain"], "list": st["lists"][h["list"]]["title"], "count": f"{h['count']:,}", "seen": v.fmt_ago(h["last_seen"])}
            for h in st["hits"][:100]]
    return {"lists": lists, "hits": hits, "total": len(st["hits"]), "checked": st["checked"], "read_error": st["read_error"],
            "count": f"{st['checked_24h']:,}" if st["checked_24h"] is not None else None}


def _called(there: dict, address: str) -> str:
    return (there.get(address) or {}).get("name") or ""


def _people(conn) -> list[str]:
    """The account names on the hosts, which a web search must not contain."""
    out = []
    for r in conn.execute("SELECT id FROM hosts WHERE kind IS NULL"):
        snap = db.get_snapshot(conn, r["id"], access.SOURCE)
        out += [a["user"] for a in ((snap.data or {}).get("accounts") or []) if isinstance(a, dict) and isinstance(a.get("user"), str)] if snap else []
    return out


def device_card(cfg: Config, there: dict, now: float) -> dict:
    """Every device with an address on the local network that the hub has a name, a MAC or a DNS lookup for."""
    ago, got = _views().fmt_ago, counts.askers(cfg, now)
    looks, rows = got or {}, []
    for a in {*there, *(x for x in looks if devices.private(x))}:
        d = there.get(a) or {"name": "", "note": "", "mac": "", "maker": "", "via": "", "seen": 0.0, "system": None}
        rows.append({"address": a, "name": d["name"], "note": d["note"], "mac": d["mac"], "maker": d["maker"], "via": d["via"] or "DNS lookups", "n": looks.get(a, 0),
                     "lookups": f"{looks[a]:,}" if a in looks else "–", "gone": ago(d["seen"], now) if d["seen"] and now - d["seen"] > 3600 else None,
                     "url": "/logs?" + urlencode({"q": a}) + "#activity"})
    return {"rows": sorted(rows, key=lambda r: (-r["n"], not r["name"], r["name"].lower(), r["address"])), "unread": got is None}


def watch(cfg: Config, conn, st: dict, there: dict) -> dict:
    """What the firewall and CrowdSec stopped. Empty parts are left out by the page."""
    v, now = _views(), time.time()
    names, seen, rules = senders.names(conn, st["sources"]), traffic.state(cfg, now), traffic.labels(conn)
    ago = lambda t: v.fmt_ago(t, now)       # noqa: E731
    return {"checked": seen["checked"], "error": seen["error"], "rules": bool(rules), "unnamed": bool(rules) and all(r["direction"] == "out" for r in rules.values()),
            "unlogged": bool(rules) and not any(r["log"] for r in rules.values()), "lan_rule": traffic.LAN_RULE,
            "firewall": conn.execute("SELECT 1 FROM remotes WHERE kind='opnsense' AND enabled=1").fetchone() is not None,
            "crowdsec": conn.execute("SELECT 1 FROM remotes WHERE kind='opnsense' AND enabled=1 AND crowdsec_url IS NOT NULL AND crowdsec_url!=''").fetchone() is not None,
            "blocked": [{"device": r["client"] or "Not known", "name": _called(there, r["client"]), "dest": r["dest"], "ports": (r["ports"] or "").replace(",", ", "), "tries": f"{r['tries']:,}", "seen": ago(r["last"])}
                        for r in seen["blocked"][:50]], "blocked_total": len(seen["blocked"]),
            "bursts": [{"device": b["client"], "name": _called(there, b["client"]), "tries": b["tries"], "systems": ", ".join(sorted({names.get(s, s) for s in b["systems"]})), "seen": ago(b["last"])} for b in seen["bursts"][:50]],
            "attacks": f"{seen['attacks']:,}", "any": bool(seen["attacks"]), "since": ago(seen["since"]) if seen["since"] else None,
            "types": [{"name": t["scenario"], "n": f"{t['n']:,}", "addresses": f"{t['addresses']:,}", "seen": ago(t["last"])} for t in seen["types"]],
            "attackers": [{"address": a["value"], "n": f"{a['n']:,}", "types": a["types"].replace(",", ", ")[:200], "seen": ago(a["last"])} for a in seen["attackers"]]}
