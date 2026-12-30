"""Say in a sentence what a log line means. Pure functions: the raw line is stored as it came and is one click away.

Only shapes known from the program's source, its documentation or real lines are put into words. For any other line the answer
is None and the page shows the line itself: a wrong sentence is worse than none. Nothing is judged here, that is for findings."""

from __future__ import annotations

import json
import re

from ..collector.sources.docker import mask_secrets

LONG = 300


def _cut(text: str, n: int = LONG) -> str:
    return text if len(text) <= n else text[:n - 1] + "…"


def _words(value, n: int = 120) -> str:
    return _cut(value, n) if isinstance(value, str) else str(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else ""


# --- the firewall (fields: OPNsense, scripts/filter/read_log.py) ---------------------------------------------------------------

_ACTION = {"block": "Blocked", "reject": "Rejected", "pass": "Allowed"}


def _filterlog(msg: str, ctx: dict) -> str | None:
    x = msg.split(",")
    if len(x) < 17 or x[6] not in _ACTION:
        return None
    if x[8] == "4" and len(x) >= 20:
        proto, src, dst, rest = x[16], x[18], x[19], x[20:]
    elif x[8] == "6":
        proto, src, dst, rest = x[12], x[15], x[16], x[17:]
    else:
        return None
    proto = proto.lower()
    port = f" port {rest[1]}" if proto in ("tcp", "udp") and len(rest) > 1 and rest[1].isdigit() else ""
    late = proto == "tcp" and x[6] != "pass" and len(rest) > 3 and "S" not in rest[3]
    where = {"in": "arriving on", "out": "leaving on"}.get(x[7], "on")
    rule = (ctx.get("rules") or {}).get(x[3])
    return (f"{_ACTION[x[6]]}{', part of an older connection' if late else ''}: {src} to {dst}{port} ({proto.upper()}), {where} "
            f"{(ctx.get('interfaces') or {}).get(x[4], x[4])}.{f' Rule: {_cut(rule, 100)}' if rule else ''}")


# --- DNS and DHCP -------------------------------------------------------------------------------------------------------------

_UNBOUND = re.compile(r"^(?:\[[0-9:]+\] )?info: +(\S{1,45}) +(\S{1,254}) +([A-Za-z0-9-]{1,16}) +IN *$")
_DHCP = re.compile(r"^DHCP(REQUEST for|ACK on|OFFER on|NAK on|RELEASE of) (\S+) (?:\(\S+\) )?(?:from|to) (\S+)(?: \((.{1,80}?)\))? via (\S+)")
_DISCOVER = re.compile(r"^DHCPDISCOVER from (\S+)(?: \((.{1,80}?)\))? via (\S+)")
_DHCP_WORDS = {"REQUEST for": "{who} asks for {ip}", "ACK on": "{who} was given {ip}", "OFFER on": "{ip} was offered to {who}",
               "NAK on": "{who} may not use {ip}", "RELEASE of": "{who} gave back {ip}"}


def _unbound(msg: str, _ctx: dict) -> str | None:
    m = _UNBOUND.match(msg)
    return f"{m[1]} looked up {m[2].rstrip('.') or 'the root'} ({m[3]})" if m else None


def _dhcpd(msg: str, _ctx: dict) -> str | None:
    if m := _DHCP.match(msg):
        return _DHCP_WORDS[m[1]].format(who=f"{m[4]} ({m[3]})" if m[4] else m[3], ip=m[2])
    if m := _DISCOVER.match(msg):
        return f"{f'{m[2]} ({m[1]})' if m[2] else m[1]} is looking for an address"
    return None


# --- web requests -------------------------------------------------------------------------------------------------------------

_CLF = re.compile(r'^(\S+) (\S+) \S+ \[[^\]]+\] "([A-Z]+) (\S+) HTTP/[0-9.]+" ([0-9]{3}) (?:[0-9]+|-)(?: "[^"]*" "([^"]*)")?')
_UVICORN = re.compile(r'^INFO: +(\S+):[0-9]+ - "([A-Z]+) (\S+) HTTP/[0-9.]+" ([0-9]{3})(?: (.{1,40}))?$')
_SOCKET = re.compile(r'^INFO: +(\S+):[0-9]+ - "WebSocket (\S+)" (?:\[(accepted)\]|([0-9]{3}))')


def _path(uri: str) -> str:
    """Without the query: it is long, and where a token would be. The raw line has it."""
    return _cut(uri.partition("?")[0], 160)


def _clf(msg: str, _ctx: dict) -> str | None:
    m = _CLF.match(msg)
    return f"{m[3]} {_path(m[4])}: {m[5]}, for {m[1]}{f' ({_cut(m[6], 60)})' if m[6] and m[6] != '-' else ''}" if m else None


def _caddy(msg: str, _ctx: dict) -> str | None:
    try:
        d = json.loads(msg)
    except ValueError:
        return None
    if not isinstance(d, dict) or not isinstance(d.get("msg"), str):
        return None
    r = d["request"] if isinstance(d.get("request"), dict) else d
    what = f"{_words(r.get('method'), 12)} {_words(r.get('host'), 100)}{_path(_words(r.get('uri'), 2000))}".strip()
    who = _words(r.get("client_ip") or r.get("remote_ip"), 45)
    by = f", for {who}" if who else ""
    if d["msg"] == "handled request" and r is not d:
        return f"{what}: {_words(d.get('status')) or 'no status'}{by}"
    if r is not d:
        return f"{what} failed: {_cut(d['msg'], 160)}{by}"
    error = _words(d.get("error"), 200)
    return _cut(d["msg"], 200) + (f": {error}" if error else "") + (f": {what}{by}" if d.get("uri") else "")


def _json(msg: str, _ctx: dict) -> str | None:
    """Any program that logs JSON: its message and its error."""
    try:
        d = json.loads(msg)
    except ValueError:
        return None
    text = next((d[k] for k in ("msg", "message") if isinstance(d.get(k), str) and d[k]), None) if isinstance(d, dict) else None
    error = _words(next((d[k] for k in ("error", "err") if d.get(k)), ""), 200) if text else ""
    return _cut(text) + (f": {error}" if error else "") if text else None


def _server(msg: str) -> str | None:
    if m := _UVICORN.match(msg):
        return f"{m[2]} {_path(m[3])}: {m[4]}{f' {m[5]}' if m[5] else ''}, for {m[1]}"
    if m := _SOCKET.match(msg):
        return f"Live connection {_path(m[2])}: {'opened' if m[3] else 'refused, ' + m[4]}, for {m[1]}"
    return None


# --- signing in ---------------------------------------------------------------------------------------------------------------

# The name in these lines is typed by the caller, so the address is matched from the end.
_SSHD = (
    (re.compile(r"^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$"), lambda m: f"{m[2]} signed in from {m[3]} with {'a key' if m[1] == 'publickey' else 'a ' + m[1]}"),
    (re.compile(r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$"),
     lambda m: f"Sign-in failed for {'unknown user ' if m[2] else ''}{m[3] or '(no name)'} from {m[4]}, wrong {'key' if m[1] == 'publickey' else m[1]}"),
    (re.compile(r"^Invalid user (.*) from (\S+) port \d+$"), lambda m: f"{m[2]} tried to sign in as {m[1].strip() or '(no name)'}, which does not exist"),
    (re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from) (invalid|authenticating) user (.*) (\S+) port \d+ \[preauth\]$"),
     lambda m: f"{m[3]} left without signing in, as {'unknown user ' if m[1] == 'invalid' else ''}{m[2].strip() or '(no name)'}"),
    (re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from) (\S+) port \d+(?: \[preauth\])?$"), lambda m: f"{m[1]} left without signing in"),
    (re.compile(r"^Disconnected from user (.*) (\S+) port \d+$"), lambda m: f"{m[1]} signed out, from {m[2]}"),
    (re.compile(r"^Received disconnect from (\S+) port \d+:\d+: (.*?)(?: \[preauth\])?$"), lambda m: f"{m[1]} ended the connection: {_cut(m[2], 80)}"),
    (re.compile(r"^Connection from (\S+) port \d+ on (\S+) port (\d+)"), lambda m: f"{m[1]} connected"),
    (re.compile(r"^Accepted key (\S+) \S+ found at (\S+?):(\d+)$"), lambda m: f"The key on line {m[3]} of {m[2]} was accepted"),
    (re.compile(r"^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port \d+"),
     lambda m: f"{m[3]} was cut off after too many tries as {'unknown user ' if m[1] else ''}{m[2]}"),
)
_PAM = re.compile(r"^pam_unix\(([^:)]+):session\): session (opened|closed) for user ([^\s(]+)(?:\(uid=\d+\))?(?: by ([^\s(]+)?\(uid=\d+\))?$")
_SUDO = re.compile(r"^ *(\S+) : (?:(.*?) ; )??(?:TTY=\S+ ; )?PWD=.*? ; USER=(\S+) ; (?:ENV=.*? ; )?COMMAND=(.*)$")
_CRON = re.compile(r"^\((\S+)\) CMD \((.*)\)$", re.S)
_GUI = re.compile(r"^(?:\S+: )?(Successful login for user|Web GUI authentication error for) '(.*)' from:? (\S+)$")
_CONFIG = re.compile(r"^user (\S+) changed configuration to \S+ in (\S+)")
_UNRAID = re.compile(r"^(Successful|Unsuccessful) login user (.*) from (\S+?)\.?(?: .*)?$")
_PAM_NAMES = {"sshd": "SSH", "cron": "a scheduled job", "sudo": "sudo", "systemd-user": "background services", "login": "the console"}


def _sign_in(msg: str, _ctx: dict) -> str | None:
    for pattern, say in _SSHD:
        if m := pattern.match(msg):
            return say(m)
    return None


def _pam(msg: str) -> str | None:
    if m := _PAM.match(msg):
        by = f", by {m[4]}" if m[4] and m[4] != m[3] else ""
        return f"Session {'started' if m[2] == 'opened' else 'ended'} for {m[3]} ({_PAM_NAMES.get(m[1], m[1])}){by}"
    return None


_URL = re.compile(r"(https?://)(?:[^/\s@]+@)?([^/\s?#]+)[/?#][^\s'\"]*")


def _command(text: str) -> str:
    """Of a web address only the site: the rest can hold a token."""
    return _cut(_URL.sub(r"\1\2/…", mask_secrets(" ".join(text.split()))), 220)


def _sudo(msg: str, _ctx: dict) -> str | None:
    if not (m := _SUDO.match(msg)):
        return None
    if m[2]:
        return f"{m[1]} was refused as {m[3]} ({_cut(m[2], 60)}): {_command(m[4])}"
    return f"{m[1]} ran as {m[3]}: {_command(m[4])}"


def _cron(msg: str, _ctx: dict) -> str | None:
    m = _CRON.match(msg)
    return f"Scheduled job of {m[1]}: {_command(m[2])}" if m else None


def _audit(msg: str, _ctx: dict) -> str | None:
    if m := _GUI.match(msg):
        return f"{m[2]} signed in to the web page from {m[3]}" if m[1].startswith("Succ") else f"Web page sign-in failed for {m[2]} from {m[3]}"
    if m := _CONFIG.match(msg):
        return f"{m[1]} changed the configuration: {_path(m[2])}"
    return None


def _webgui(msg: str, _ctx: dict) -> str | None:
    if m := _UNRAID.match(msg):
        return f"{m[2]} signed in to the web page from {m[3]}" if m[1] == "Successful" else f"Web page sign-in failed for {m[2]} from {m[3]}"
    return None


# --- services -----------------------------------------------------------------------------------------------------------------

_UNIT = re.compile(r"^(Starting|Started|Finished|Stopping|Stopped|Reloading|Reloaded|Failed to start) (\S+\.\w+) - (.+?)(?:\.\.\.|\.)?$")
_ENDED = re.compile(r"^(\S+\.\w+): (Deactivated successfully|Failed with result '([\w-]+)'|Main process exited, code=(\w+), status=(\S+))\.?$")


def _systemd(msg: str, _ctx: dict) -> str | None:
    if m := _UNIT.match(msg):
        return f"{m[1]}: {m[3]} ({m[2]})"
    if m := _ENDED.match(msg):
        return f"{m[1]} ended normally" if m[2].startswith("Dea") else f"{m[1]} failed: {m[3]}" if m[3] else f"{m[1]} stopped by itself, {m[4]} {m[5]}"
    return None


APPS = {"filterlog": _filterlog, "unbound": _unbound, "dhcpd": _dhcpd, "caddy": _caddy, "lighttpd": _clf, "nginx": _clf, "sshd": _sign_in, "sshd-session": _sign_in,
        "sudo": _sudo, "cron": _cron, "crond": _cron, "audit": _audit, "webgui": _webgui, "systemd": _systemd}


def explain(app: str, msg: str, ctx: dict | None = None) -> str | None:
    """The sentence, or None to show the line itself. `ctx` has the names of the sending firewall's `rules` and `interfaces`."""
    known = APPS.get((app or "").lower())
    said = (known(msg, ctx or {}) if known else None) or _pam(msg) or _server(msg) or (_json(msg, ctx or {}) if msg.startswith("{") else None)
    return said if said and said != msg else None
