"""Is this host banning the owner's home address? Read by the collector, from what fail2ban and CrowdSec say.

The hub sends the address with each upload reply (home.for_host) and the collector keeps the last one, so the check goes on
while the host can't reach the hub, which is when it matters: a CrowdSec ban of the home address also drops the hub's
replies. fail2ban's own bans usually cover only the jail's ports.

Rules:
  ban.home           high     a ban covers the home address now. The finding has the unban command; nothing is ever unbanned here.
  ban.home_unlisted  medium   it isn't on fail2ban's ignoreip or a CrowdSec allowlist, or only an older address of it is.
                              Only on a host that reaches the hub over the internet.
  ban.unread         low      CrowdSec could not be asked for a while, so a ban could be missed.
"""

from __future__ import annotations

import json
import shlex
import time

from . import db
from .findings import Finding, anchor
from .home import covers, net_of

META = "home"
READ_FAILS = 3
PAGE = "/fail2ban#home"
RULE = "ban.home"
FAIL2BAN_DOC = "https://github.com/fail2ban/fail2ban/blob/master/man/jail.conf.5"


# --- what the hub said ------------------------------------------------------------------

def clean(raw: object) -> dict | None:
    """The `home` field of an upload reply, checked. None when the hub sent none (an older hub)."""
    if not isinstance(raw, dict):
        return None

    def nets(v) -> list[str]:
        return [a for a in v if isinstance(a, str) and len(a) <= 60 and net_of(a) is not None][:200] if isinstance(v, list) else []

    names = raw.get("names") if isinstance(raw.get("names"), dict) else {}
    return {"addresses": nets(raw.get("addresses")), "old": nets(raw.get("old")), "remote": raw.get("remote") is True,
            "names": {str(n)[:253].lower(): nets(v) for n, v in list(names.items())[:20]}}


def load(conn) -> dict | None:
    try:
        return clean(json.loads(db.get_meta(conn, META) or "null"))
    except ValueError:
        return None


def save(conn, home: dict | None) -> None:
    if home is None:
        db.delete_meta(conn, META)
    else:
        db.set_meta(conn, {META: json.dumps(home, separators=(",", ":"))})


# --- the bans ---------------------------------------------------------------------------

def _data(snaps, source: str) -> dict | None:
    s = snaps.get(source)
    return s.data if s is not None and s.data and s.data.get("available") is not False else None


def _at(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def _what(value: str, home: str) -> str:
    return f"your home address {home}" if value == home else f"{value}, which covers your home address {home}"


def _fail2ban_bans(data: dict, addresses: list[str]) -> list[Finding]:
    out = []
    for j in data.get("jails", []):
        actions = [str(a) for a in j.get("actions") or []]
        if actions and all("multiport" in a for a in actions):
            reach = "It blocks only this jail's ports, so the host can still report to the hub."
        elif any("allports" in a for a in actions):
            reach = "It blocks every port, so this host may stop reporting to the hub."
        else:
            reach = f"Which ports it blocks depends on the jail's action ({', '.join(actions) or 'none listed'})."
        for b in j.get("bans", []):
            hit = next((a for a in addresses if covers(b.get("ip"), a)), None)
            if hit is None:
                continue
            when = f" Banned at {b['banned_at']}, until {b['until']} (this host's time)." if b.get("banned_at") else ""
            out.append(Finding(RULE, f"fail2ban|{j['name']}|{b['ip']}", "high",
                               f"fail2ban is banning {_what(b['ip'], hit)} (jail {j['name']})", f"{reach}{when}",
                               f"/fail2ban#{anchor('jail', j['name'])}",
                               f"sudo fail2ban-client set {shlex.quote(j['name'])} unbanip {b['ip']}", basis=f"fail2ban|{j['name']}"))
    return out


def allow_commands(address: str, lists: list[dict] | None) -> str:
    """The commands that put an address on a CrowdSec allowlist: an existing one when there is one that can be edited here."""
    name = next((x["name"] for x in lists or [] if x.get("name") and not x.get("console")), None)
    add = f"sudo cscli allowlists add {shlex.quote(name or 'home')} {address} -d {shlex.quote('My home address')}"
    return add if name else f"sudo cscli allowlists create home -d {shlex.quote('Addresses that must never be banned')}\n{add}"


def _crowdsec_bans(data: dict, addresses: list[str], now: float) -> list[Finding]:
    out, lists = [], data.get("allowlists")
    blocked = data.get("blocked")
    in_firewall = {b["value"]: b for b in blocked or []}
    shown = set()
    for b in data.get("bans") or []:
        hit = next((a for a in addresses if covers(b["value"], a)), None)
        if hit is None or (b.get("until") is not None and b["until"] <= now) or b["value"] in shown:
            continue
        shown.add(b["value"])
        if hit in in_firewall:
            reach = "The firewall is dropping everything from it, the hub's replies to this host included."
        elif blocked is not None and "/" not in hit:
            reach = "The firewall bouncer's sets don't have it, so the firewall isn't blocking it at the moment."
        else:
            reach = "DaemonSight can't tell from here whether the firewall is blocking it."
        until = f" Until {_at(b['until'])}." if b.get("until") else ""
        out.append(Finding(RULE, f"crowdsec|{b['value']}", "high", f"CrowdSec is banning {_what(b['value'], hit)}",
                           f"{reach} Scenario {b.get('scenario') or 'not named'}, origin {b.get('origin') or 'not named'}.{until}", PAGE,
                           f"sudo cscli decisions delete {'--range' if '/' in b['value'] else '--ip'} {b['value']}",
                           basis=f"crowdsec|{b.get('origin')}|{b.get('scenario')}"))
    listed = [f for f in data.get("bans") or []]
    for a, e in sorted(in_firewall.items()):
        if a not in addresses or any(covers(b["value"], a) for b in listed):
            continue
        out.append(Finding(RULE, f"crowdsec|{a}", "high", f"CrowdSec's firewall bouncer is blocking your home address {a}",
                           "The firewall is dropping everything from it, the hub's replies to this host included. cscli doesn't list a ban for "
                           f"it, so it probably comes from a shared blocklist (firewall set {e.get('origin') or 'not named'}). An allowlist "
                           "keeps it from coming back.", PAGE,
                           f"sudo cscli decisions delete --ip {a}\n{allow_commands(a, lists)}", basis=f"crowdsec|{e.get('origin')}"))
    return out


# --- before it happens ------------------------------------------------------------------

def missing_from_jail(jail: dict, home: dict) -> list[str]:
    """The home addresses a jail's ignoreip doesn't cover. It may name a host: fail2ban looks that up itself."""
    entries = [str(e).lower().rstrip(".") for e in jail.get("ignoreip") or []]
    named = {a for n in entries for a in home["names"].get(n, [])}
    return [a for a in home["addresses"] if a not in named
            and not any(net_of(e) is not None and net_of(a).version == net_of(e).version and net_of(a).subnet_of(net_of(e)) for e in entries)]


def missing_from_allowlists(lists: list[dict], home: dict, now: float) -> list[str]:
    items = [net_of(i["value"]) for x in lists for i in x["items"] if i.get("until") is None or i["until"] > now]
    return [a for a in home["addresses"] if not any(net_of(a).version == n.version and net_of(a).subnet_of(n) for n in items)]


def _unlisted(snaps, home: dict, now: float) -> list[Finding]:
    out = []
    f2b = _data(snaps, "fail2ban")
    lacking = [(j, m) for j in (f2b or {}).get("jails", []) if (m := missing_from_jail(j, home))]
    if lacking:
        names = [j["name"] for j, _m in lacking]
        old = sorted({a for j, _m in lacking for a in home["old"] if any(covers(a, e) for e in j.get("ignoreip") or [])})
        use = " ".join([*home["names"], *[a for a in home["addresses"] if not any(a in v for v in home["names"].values())]])
        out.append(Finding("ban.home_unlisted", "fail2ban", "medium",
                           "fail2ban still ignores an old home address, not the current one" if old else "fail2ban could ban your home address",
                           f"{len(names)} jail{'' if len(names) == 1 else 's'} ({', '.join(names[:8])}{', ...' if len(names) > 8 else ''}) "
                           f"{'has' if len(names) == 1 else 'have'} no ignoreip entry for it{': ' + ', '.join(old) + ' is an address you had before' if old else ''}. "
                           f"Add it under [DEFAULT] in /etc/fail2ban/jail.local: ignoreip = 127.0.0.1/8 ::1 {use}. A jail with its own "
                           f"ignoreip needs it there too. Then run: sudo fail2ban-client reload. ignoreip takes host names, so a name follows "
                           f"the address when it changes ({FAIL2BAN_DOC}).", PAGE, basis="fail2ban|" + ",".join(sorted(names))))
    cs = _data(snaps, "crowdsec")
    lists = (cs or {}).get("allowlists")
    if cs and lists is not None and (lack := missing_from_allowlists(lists, home, now)):
        old = [(x["name"], i["value"]) for x in lists if not x.get("console") for i in x["items"] if i["value"] in home["old"]]
        fix = "\n".join([allow_commands(a, lists) if n == 0 else allow_commands(a, lists).splitlines()[-1] for n, a in enumerate(lack)]
                        + [f"sudo cscli allowlists remove {shlex.quote(n)} {v}" for n, v in old])
        out.append(Finding("ban.home_unlisted", "crowdsec", "medium",
                           "CrowdSec's allowlist has an old home address, not the current one" if old else "CrowdSec could ban your home address",
                           f"{', '.join(lack)} is on no allowlist. A CrowdSec ban blocks every port, so this host would stop reporting to the hub "
                           "too. An allowlist takes addresses and ranges, not names, so it has to be changed whenever your address does.",
                           PAGE, fix, basis="crowdsec|" + ",".join(lack)))
    return out


def rule(snaps, cfg, ctx) -> list[Finding]:
    """For findings.RULES. `ctx["home"]` is what the hub last sent, None on a host that has not been told."""
    home, now = ctx.get("home"), ctx.get("now") or time.time()
    if not home or not home["addresses"]:
        return []
    out = []
    f2b, cs = _data(snaps, "fail2ban"), _data(snaps, "crowdsec")
    if f2b:
        out += _fail2ban_bans(f2b, home["addresses"])
    if cs:
        out += _crowdsec_bans(cs, home["addresses"], now)
        stopped = cs.get("service") and not cs["service"]["up"]       # cscli can't answer then, and ban.stopped says so
        if (cs.get("fails") or 0) >= READ_FAILS and not stopped:
            out.append(Finding("ban.unread", "crowdsec", "low", "Can't ask CrowdSec about your home address",
                               f"{cs.get('error')}. A ban of your home address could be missed until this works.", PAGE, basis="crowdsec"))
    if home["remote"]:
        out += _unlisted(snaps, home, now)
    return out
