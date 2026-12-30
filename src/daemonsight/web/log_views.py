"""What the Logs page and the log cards on a system's page show."""

from __future__ import annotations

import logging
import re
import sqlite3
import time
from contextlib import closing
from urllib.parse import urlencode

from .. import db, hub
from ..config import Config
from ..logs import explain, journal, senders, store, threats, traffic

log = logging.getLogger("daemonsight.logs")
PAGE = 100
PERIODS = {"1h": ("1 hour", 3600), "24h": ("24 hours", 86400), "7d": ("7 days", 7 * 86400), "30d": ("30 days", 30 * 86400), "all": ("Everything", None)}
LEVELS = {"": ("Any level", None), "warning": ("Warnings and worse", 4), "error": ("Errors and worse", 3)}
KINDS = {"traffic": "Firewall traffic", "dns": "DNS lookups", "signin": "Sign-ins", "web": "Web server", "kernel": "Kernel", "system": "Everything else"}
SEVERITY = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug")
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
    return [_sender(x, now) for x in senders.new(conn, cfg, {"strangers": s.receiver.refusals()}, now)]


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


def _level(n: int | None) -> dict:
    if n is None:
        return {"text": "", "badge": ""}
    return {"text": SEVERITY[n], "badge": "bg-orange-lt" if n <= 3 else "bg-secondary-lt" if n == 4 else ""}


def _cursor(text: str):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)~(\d{4}-\d\d-\d\d)~(\d+)", text or "")
    return (float(m[1]), m[2], int(m[3])) if m else None


def lines(cfg: Config, conn, st: dict, q: dict, now: float) -> dict:
    """One page of results. `q` is the page's query as text; anything it can't use counts as not given."""
    names = senders.names(conn, st["sources"])
    period = q.get("period") if q.get("period") in PERIODS else "24h"
    level = q.get("level") if q.get("level") in LEVELS else ""
    kind = q.get("kind") if q.get("kind") in KINDS else ""
    who = q.get("from") if q.get("from") in names.values() else ""
    text = (q.get("q") or "").strip()[:200]
    since = now - PERIODS[period][1] if PERIODS[period][1] else None
    until = at = None
    try:
        at = float(q["at"]) if q.get("at") else None
        until = float(q["until"]) if q.get("until") else None
        if not all(v is None or 0 <= v <= 4e9 for v in (at, until)):
            at = until = None
    except ValueError:
        at = None
    if at is not None:
        since, until = at - NEAR, at + NEAR
    got = store.search(cfg.logs_dir, text=text, since=since, until=until, sources=[n for n, w in names.items() if w == who] if who else (),
                       kinds=(kind,) if kind else (), max_severity=LEVELS[level][1], limit=PAGE, before=_cursor(q.get("before", "")))
    raw, ctx = q.get("raw") == "1", _context(conn)

    def say(r):
        who = names.get(r["source"], r["source"])
        try:
            said = None if raw else explain.explain(r["app"], r["msg"], ctx.get(who))
            # What was searched for has to be in view, so a sentence without it gives way to the line.
            return said if said and text.lower() in said.lower() else None
        except Exception:                   # a line nobody thought of must not take the page down
            log.exception("Explaining a line of %s failed", r["app"])
            return None

    base = {k: v for k, v in {"raw": "1" if raw else None, "q": text, "from": who, "kind": kind, "level": level, "period": period, "at": q.get("at") if at is not None else None,
                              "until": q.get("until") if until is not None and at is None else None}.items() if v}

    def url(**more):
        return "/logs?" + urlencode({k: v for k, v in {**base, **more}.items() if v}) + "#lines"

    rows = [{"ts": r["ts"], "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["ts"])), "utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["ts"])),
             "who": names.get(r["source"], r["source"]), "app": r["app"], "msg": r["msg"], "said": say(r), "level": _level(r["severity"]),
             "near": "/logs?" + urlencode({"at": f"{r['ts']:.3f}"}) + "#lines", "here": at is not None and abs(r["ts"] - at) < 0.001} for r in got["rows"]]
    more = older = None
    live = not got["timed_out"] and at is None and until is None and not q.get("before")
    if got["cursor"]:
        older = url(before="~".join(map(str, got["cursor"])))
    if got["timed_out"]:
        # Go on from the day the search was in. When that is the first one, the same search would end in the same place.
        end = _day_end(got["reached"])
        more = url(until=f"{end:.0f}") if end < (until or now) - 1 else None
    return {"raw": raw, "toggle": url(raw=None if raw else "1"), "live": live, "lines_url": url().replace("/logs?", "/logs/lines?", 1).partition("#")[0],
            "clear": "/logs" + ("?raw=1" if raw else "") + "#lines", "newest": url(until=None, at=None), "rows": rows, "older": older, "more": more, "timed_out": got["timed_out"], "reached": got["reached"], "errors": got["errors"],
            "f": {"q": text, "from": who, "kind": kind, "level": level, "period": period}, "sources": sorted(set(names.values()), key=str.lower),
            "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(at)) if at is not None else None, "paged": bool(q.get("before") or base.get("until"))}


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


def dns(cfg: Config) -> dict:
    v = _views()
    st = threats.state(cfg)
    lists = [{"title": x["title"], "entries": f"{x['entries']:,}", "ok": v.fmt_ago(x["ok_at"]) if x["ok_at"] else "never", "error": x["error"]} for x in st["lists"].values()]
    hits = [{"client": h["client"], "domain": h["domain"], "list": st["lists"][h["list"]]["title"], "count": f"{h['count']:,}", "seen": v.fmt_ago(h["last_seen"])}
            for h in st["hits"][:100]]
    return {"lists": lists, "hits": hits, "total": len(st["hits"]), "checked": st["checked"], "read_error": st["read_error"],
            "count": f"{st['checked_24h']:,}" if st["checked_24h"] is not None else None}


def watch(cfg: Config, conn, st: dict) -> dict:
    """What the firewall and CrowdSec stopped. Empty parts are left out by the page."""
    v, now = _views(), time.time()
    names, seen, rules = senders.names(conn, st["sources"]), traffic.state(cfg, now), traffic.labels(conn)
    ago = lambda t: v.fmt_ago(t, now)       # noqa: E731
    return {"checked": seen["checked"], "error": seen["error"], "rules": bool(rules), "unnamed": bool(rules) and all(r["direction"] == "out" for r in rules.values()),
            "unlogged": bool(rules) and not any(r["log"] for r in rules.values()), "lan_rule": traffic.LAN_RULE,
            "firewall": conn.execute("SELECT 1 FROM remotes WHERE kind='opnsense' AND enabled=1").fetchone() is not None,
            "crowdsec": conn.execute("SELECT 1 FROM remotes WHERE kind='opnsense' AND enabled=1 AND crowdsec_url IS NOT NULL AND crowdsec_url!=''").fetchone() is not None,
            "blocked": [{"device": r["client"] or "Not known", "dest": r["dest"], "ports": (r["ports"] or "").replace(",", ", "), "tries": f"{r['tries']:,}", "seen": ago(r["last"])}
                        for r in seen["blocked"][:50]], "blocked_total": len(seen["blocked"]),
            "bursts": [{"device": b["client"], "tries": b["tries"], "systems": ", ".join(sorted({names.get(s, s) for s in b["systems"]})), "seen": ago(b["last"])} for b in seen["bursts"][:50]],
            "attacks": f"{seen['attacks']:,}", "any": bool(seen["attacks"]), "since": ago(seen["since"]) if seen["since"] else None,
            "types": [{"name": t["scenario"], "n": f"{t['n']:,}", "addresses": f"{t['addresses']:,}", "seen": ago(t["last"])} for t in seen["types"]],
            "attackers": [{"address": a["value"], "n": f"{a['n']:,}", "types": a["types"].replace(",", ", ")[:200], "seen": ago(a["last"])} for a in seen["attackers"]]}
