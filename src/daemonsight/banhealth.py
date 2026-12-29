"""Do fail2ban and CrowdSec work on this host? Read by the collector.

Rules:
  ban.stopped     high     fail2ban, CrowdSec or CrowdSec's firewall bouncer is installed and has been down for a few minutes.
                           medium when its service is turned off (disabled or masked): someone may have meant it.
  ban.no_bouncer  high     CrowdSec runs but nothing enforces its bans: it has no bouncer, its firewall bouncer stopped asking for
                           them, or the bouncer's nftables table is gone. medium when only bouncers of another kind went quiet,
                           because some of those ask only when a visitor comes.
  ban.unread      low      CrowdSec's bans and bouncers could not be read for a while, so the checks above could miss something.

Nothing is started, stopped or changed here; the findings have the commands.
"""

from __future__ import annotations

import time

from .findings import Finding

DOWN_FOR = 180              # seconds: an update or a restart is over by then
UNGUARDED_FOR = 600         # two reads of the bouncers' list
READ_FAILS = 3
PAGE = "/fail2ban#protection"
OFF = ("disabled", "masked", "masked-runtime")
BOUNCER_DOCS = "https://docs.crowdsec.net/u/bouncers/intro"
SERVICES = {"fail2ban": ("fail2ban", "Nothing is banned while it is down."),
            "crowdsec": ("CrowdSec", "It detects nothing and makes no new bans while it is down."),
            "firewall_bouncer": ("CrowdSec's firewall bouncer", "CrowdSec still detects attacks, but this is what puts its bans in the firewall.")}


def states(snaps) -> dict[str, dict | None]:
    """The three services' last known state. fail2ban's is known only while it is down: its socket answers otherwise."""
    f2b, cs = (s.data if s is not None and s.data else {} for s in (snaps.get("fail2ban"), snaps.get("crowdsec")))
    return {"fail2ban": f2b.get("service"), "crowdsec": cs.get("service"), "firewall_bouncer": cs.get("firewall_bouncer")}


def is_down(state: dict | None, now: float, after: float = 0) -> bool:
    return bool(state) and not state["up"] and now - (state.get("down_since") or now) >= after


def _failed_units(snaps) -> set[str]:
    s = snaps.get("systemd")
    return {u["name"] for u in (s.data or {}).get("units", []) if u.get("active") == "failed"} if s is not None and s.data else set()


def _stopped(key: str, state: dict) -> Finding:
    name, effect = SERVICES[key]
    unit, off = state["unit"], state.get("enabled") in OFF
    if off:
        title, how = f"{name} is installed but turned off", f"Its service is {state['enabled'].removesuffix('-runtime')}, so it won't start with the host."
        fix = (f"sudo systemctl unmask {unit}\n" if state["enabled"].startswith("masked") else "") + f"sudo systemctl enable --now {unit}"
    elif state["active"] == "activating":
        title, how = f"{name} keeps trying to start", f"Check: journalctl -u {unit}"
        fix = f"sudo systemctl restart {unit}"
    else:
        title, how = f"{name} is installed but stopped", f"Check: journalctl -u {unit}"
        fix = f"sudo systemctl start {unit}"
    return Finding("ban.stopped", key, "medium" if off else "high", title, f"{effect} {how}", PAGE, fix, basis="off" if off else "stopped")


def _ago(seconds: float) -> str:
    hours = int(seconds // 3600)
    return f"{hours} hour{'' if hours == 1 else 's'}" if hours < 48 else f"{hours // 24} days"


def _no_bouncer(cs: dict, now: float) -> list[Finding]:
    since = cs.get("unguarded_since")
    if since is None or now - since < UNGUARDED_FOR:
        return []
    live = [b for b in cs.get("bouncers") or [] if not b["revoked"] and "daemonsight" not in (b["name"] + b["type"]).lower()]
    if not live:
        what = "Every bouncer registered here is revoked, or only reads." if cs.get("bouncers") else "No bouncer is registered."
        return [Finding("ban.no_bouncer", "crowdsec", "high", "CrowdSec has no bouncer, so it blocks nothing",
                        f"{what} CrowdSec only decides who to ban; a bouncer, such as crowdsec-firewall-bouncer-nftables, does the blocking "
                        f"({BOUNCER_DOCS}).", PAGE, basis="none")]
    pulls = [b["last_pull"] for b in live if b["last_pull"] is not None]
    names = ", ".join(b["name"] for b in live[:5]) + (", ..." if len(live) > 5 else "")
    quiet = f"in {_ago(now - max(pulls))}" if pulls else "yet"
    firewall = any("firewall" in (b["name"] + b["type"]).lower() for b in live)
    return [Finding("ban.no_bouncer", "crowdsec", "high" if firewall else "medium", "CrowdSec's bouncers have stopped asking for its bans",
                    f"{names}: no request {quiet}. New bans aren't being enforced." if firewall else
                    f"{names}: no request {quiet}. New bans may not be enforced. A bouncer in a web server can be quiet just because no visitor came.",
                    PAGE, "sudo cscli bouncers list", basis="quiet|" + ",".join(sorted(b["name"] for b in live)))]


def rule(snaps, cfg, ctx) -> list[Finding]:
    now = ctx.get("now") or time.time()
    failed, out = _failed_units(snaps), []
    st = states(snaps)
    for key, state in st.items():
        if key == "firewall_bouncer" and is_down(st["crowdsec"], now):
            continue                        # it has nothing to ask until CrowdSec is back: one finding at a time
        if is_down(state, now, DOWN_FOR) and not (state["active"] == "failed" and state["unit"] in failed):     # svc.failed says that
            out.append(_stopped(key, state))
    s = snaps.get("crowdsec")
    cs = s.data if s is not None and s.data and s.data.get("available") is not False else None
    if cs is None or is_down(st["crowdsec"], now):
        return out
    if not is_down(st["firewall_bouncer"], now):
        out += _no_bouncer(cs, now)
        if cs.get("table_gone") is not None and now - cs["table_gone"] >= DOWN_FOR:
            out.append(Finding("ban.no_bouncer", "firewall", "high", "CrowdSec's rules are gone from the firewall",
                               "The firewall bouncer is running, but its nftables table isn't there any more, so its bans block nothing. Reloading "
                               "the firewall's own rules clears it when they start with flush ruleset. Restarting the bouncer puts it back.",
                               PAGE, "sudo systemctl restart crowdsec-firewall-bouncer.service", basis="table"))
    if (cs.get("list_fails") or 0) >= READ_FAILS and not (cs.get("fails") or 0) >= READ_FAILS:
        out.append(Finding("ban.unread", "crowdsec-list", "low", "Can't read CrowdSec's bans and bouncers",
                           f"{cs.get('list_error')}. Until this works, DaemonSight can't tell whether its bans are enforced.", PAGE, basis="crowdsec"))
    return out
