"""Whose syslog is kept, who is sending without being kept, and the findings about both.

A sender is an address. It is kept when an administrator said so, on a system's page or on the Logs page, or when `[logs] allow`
in the config file covers it. The name a sender gives itself is only a label: anyone on the network can send any name, and over
UDP any address too, so nothing is ever kept or added without a click.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from .. import db, home
from ..config import Config
from ..findings import Finding
from . import journal

log = logging.getLogger("daemonsight.logs")
META = "logs.senders"
DAY = 86400
NEW_FOR = 60                # seconds a sender must have been at it before it is a finding: a single stray packet is not news
SILENT_AFTER = DAY
FAILING_AFTER = 600
TOGETHER = 5                # more new senders than this make one finding


def clean_address(raw: object) -> str:
    try:
        ip = ip_address(str(raw or "").strip())
    except ValueError:
        raise ValueError("Give one IP address, for example 192.0.2.10.") from None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified or ip.is_multicast or getattr(ip, "scope_id", None):
        raise ValueError("That address can't send logs.")
    return str(ip)


def load(conn) -> dict:
    """{"kept": {address: {"system": id or None, "at": time}}, "ignored": {address: time}}"""
    try:
        got = json.loads(db.get_meta(conn, META) or "{}")
    except ValueError:
        got = {}
    got = got if isinstance(got, dict) else {}
    return {k: got[k] if isinstance(got.get(k), dict) else {} for k in ("kept", "ignored")}


def _save(conn, value: dict) -> None:
    db.set_meta(conn, {META: json.dumps(value, separators=(",", ":"))})


def keep(conn, address: str, system: str | None, now: float) -> None:
    s = load(conn)
    s["kept"][address] = {"system": system, "at": now}
    s["ignored"].pop(address, None)
    _save(conn, s)


def ignore(conn, address: str, now: float) -> None:
    s = load(conn)
    s["ignored"][address] = now
    _save(conn, s)


def stop(conn, address: str) -> bool:
    s = load(conn)
    if s["kept"].pop(address, None) is None:
        return False
    _save(conn, s)
    return True


def forget_system(conn, system: str) -> list[str]:
    """The system is removed: what it sends is not kept any more. Returns its addresses."""
    s = load(conn)
    gone = [a for a, v in s["kept"].items() if v.get("system") == system]
    for a in gone:
        del s["kept"][a]
    if gone:
        _save(conn, s)
    return gone


def in_config(cfg: Config, address: str) -> bool:
    try:
        return any(ip_address(address) in ip_network(n) for n in cfg.logs.allow)
    except ValueError:
        return False


def url_address(url: str | None) -> str | None:
    """The address in a system's URL, when it is one and not a name."""
    try:
        return clean_address(urlsplit(url or "").hostname)
    except ValueError:
        return None


def owners(conn) -> dict[str, str]:
    """Address -> the system or host whose lines come from it."""
    out = {}
    for r in conn.execute("SELECT id, url FROM remotes WHERE kind != 'github' ORDER BY id"):
        if (a := url_address(r["url"])) is not None:
            out.setdefault(a, r["id"])
    out.update({a: v["system"] for a, v in load(conn)["kept"].items() if v.get("system")})
    out.update({f"host:{r['id']}": r["id"] for r in conn.execute("SELECT id FROM hosts WHERE kind IS NULL")})
    return out


def names(conn, sources: list[dict]) -> dict[str, str]:
    """Name in the lines -> the system's name here, or the same name when it isn't one system's."""
    belongs = owners(conn)
    out: dict[str, set] = {}
    for r in sources:
        out.setdefault(r["name"], set()).add(belongs.get(r["address"], r["name"]))
    return {name: next(iter(who)) if len(who) == 1 else name for name, who in out.items()}


def new(conn, cfg: Config, state: dict, now: float) -> list[dict]:
    """The senders nobody has decided about, busiest first: address, name, apps, first, last, count."""
    s = load(conn)
    return sorted((x for x in state.get("strangers", ()) if x["address"] not in s["kept"] and x["address"] not in s["ignored"]
                   and not in_config(cfg, x["address"]) and now - x["last"] < DAY), key=lambda x: -x["count"])


# --- findings -----------------------------------------------------------------------------------------------------------------

def _clock(ts: float) -> str:
    t = time.gmtime(ts)
    return f"{time.strftime('%b', t)} {t.tm_mday} at {time.strftime('%H:%M', t)} UTC"


def _new_finding(x: dict) -> Finding:
    calls = f" It calls itself {x['name']}." if x["name"] else ""
    lines = "1 line" if x["count"] == 1 else f"{x['count']:,} lines"
    return Finding("logs.new_sender", x["address"], "medium", f"{x['address']} is sending logs that are not kept",
                   f"It has sent {lines} since {_clock(x['first'])}.{calls}\nThe name is what the sender says and can be made up. Check the address.",
                   "/logs", basis=x["address"],
                   howto="Open the Logs page.\nChoose Keep its logs if you know the device, or Ignore if you don't want them.")


def evaluate(conn, cfg: Config, state: dict, now: float) -> dict[str, list[Finding]]:
    """Findings by the host they are shown on."""
    out: dict[str, list[Finding]] = {}
    carrier = home._carrier(conn)

    def add(host, f):
        if host or carrier:
            out.setdefault(host or carrier, []).append(f)

    failing = state.get("failing_since")
    why = None
    if not state.get("running"):
        why = f"The log receiver is not running. {state.get('start_error') or 'It stopped.'}"
    elif state.get("disk_full"):
        why = "The disk with the logs is nearly full, so new lines are dropped."
    elif failing and now - failing > FAILING_AFTER:
        why = f"Writing has failed since {_clock(failing)}. {state.get('last_write_error') or ''}".strip()
    if why:
        add(None, Finding("logs.stopped", "hub", "high", "Logs are not being stored", why, "/logs", basis="hub",
                          howto="Check the free space on the disk that holds the hub's data.\nCheck the hub's log for the full error."))

    fresh = [x for x in new(conn, cfg, state, now) if now - x["first"] >= NEW_FOR]
    if len(fresh) > TOGETHER:
        add(None, Finding("logs.new_sender", "many", "medium", f"{len(fresh)} addresses are sending logs that are not kept",
                          f"The busiest is {fresh[0]['address']}.\nAddresses: " + ", ".join(x["address"] for x in fresh[:50]), "/logs", basis="many",
                          howto="Open the Logs page and choose Keep its logs or Ignore for each."))
    else:
        for x in fresh:
            add(None, _new_finding(x))

    # A sender that stopped. Silence would otherwise look like "nothing happened".
    if state.get("running") and not why:
        seen: dict[str, float] = {}
        for r in state.get("sources", ()):
            seen[r["address"]] = max(seen.get(r["address"], 0), r["last_seen"])
        belongs = owners(conn)
        for a, v in load(conn)["kept"].items():
            last = max(seen.get(a, 0), v.get("at") or 0)
            if now - last > SILENT_AFTER:
                who = belongs.get(a) or a
                never = a not in seen
                add(belongs.get(a), Finding("logs.silent", a, "medium", f"No logs from {who} for a day",
                                            f"{'Nothing has come' if never else 'The last line came'} from {a}{' since you chose to keep its logs' if never else ''} on {_clock(last)}.",
                                            "/logs", basis=a, howto="Check on the system that it still sends its log to this hub.\nIf it should not, open its page here and choose Stop."))
        for r in conn.execute("SELECT id FROM hosts WHERE kind IS NULL").fetchall():
            st = journal.setting(conn, r["id"])
            last = st.get("stored_at") or st.get("since")
            down = conn.execute("SELECT 1 FROM findings WHERE host=? AND rule='host.silent' AND resolved_at IS NULL", (r["id"],)).fetchone()
            if st.get("on") and not st.get("refused") and last and now - last > SILENT_AFTER and not down:
                add(r["id"], Finding("logs.silent", "journal", "medium", f"No logs from {r['id']} for a day",
                                     f"The last lines of its journal were stored on {_clock(last)}. {journal.status(conn, r['id'], lambda _t: 'a day ago')['text']}",
                                     "/logs", basis="journal", howto="Open the host's Manage page and read the Journal card."))
    return out


def report(conn, found: dict[str, list[Finding]], now: float, prefix: str = "logs.") -> None:
    held = {r["host"] for r in conn.execute("SELECT DISTINCT host FROM findings WHERE rule LIKE ? AND resolved_at IS NULL", (prefix + "%",))}
    for host in sorted(held | found.keys()):
        for change, f in db.reconcile_findings(conn, host, now, found.get(host, []), only_prefix=prefix):
            if change == "opened":
                db.add_event(conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail, link=f.link)
            else:
                db.add_event(conn, host, now, "finding_resolved", f"Resolved: {f['title']}", link=f["link"])


async def loop(cfg: Config, conn, service) -> None:
    await asyncio.sleep(20)
    while True:
        try:
            now = time.time()
            report(conn, evaluate(conn, cfg, await asyncio.to_thread(service.state), now), now)
        except Exception:
            log.exception("The check of the log senders failed")
        await asyncio.sleep(60)
