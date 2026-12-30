"""Turn one syslog message into bounded text. Only the peer address identifies the sender."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address

MAX_BYTES = 8192
CUT = " [truncated]"
_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
_PRI = re.compile(r"<([0-9]{1,3})>")
_HEADER = re.compile(r"1 (\S+) (\S+) (\S+) \S+ \S+ ")
_SD = re.compile(r"\[(?:[^\\\]]|\\.)*\]")
# RFC 3164 sections 4.1.2 and 5.3. Also accept a year on either side of the time,
# and rsyslog's ISO timestamp. A year alone still tells us no time zone.
_DATE = re.compile(r"(?:[A-Z][a-z]{2} +[0-9]{1,2} (?:[0-9]{4} )?[0-9]{2}:[0-9]{2}:[0-9]{2}(?: [0-9]{4})?"
                   r"|[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+) +")
_TAG = re.compile(r"([a-zA-Z0-9_./-]+)(?:\[[^\]]*\])?: *(.*)")
_QUERY = re.compile(r"^(?:\[[0-9:]+\] )?info: +(\S{1,45}) +(\S{1,254}) +([A-Za-z0-9-]{1,16}) +IN *$")
# syslog-ng quotes only the start of the message it folded: Last message '[35373:3] info: 192.' repeated 2 times, suppressed by ...
_REPEAT = re.compile(r"^Last message '(.*)' repeated ([1-9][0-9]{0,8}) times?, suppressed by syslog-ng on \S+ *$")

# First match wins. Keep failures and sign-ins even when the same line says "allowed".
# The action spelling comes from OPNsense logs (forum.opnsense.org/index.php?topic=45194.0).
_RULES = (
    ({"sshd", "sshd-session", "sudo", "su", "login", "pam"}, None, "signin"),
    ({"audit", "configd.py"},
     re.compile(r"\b(?:pam(?:_\w+)?|log[ -]?(?:in|on|out)|logged in|sign[ -]?in|authenticat\w*)\b", re.I), "signin"),
    ({"audit", "configd.py"},
     re.compile(r"\b(?:fail\w*|error\w*|denied|refused|not allowed|exception|invalid|unsuccessful|unable|could not|timed out)\b", re.I), "system"),
    ({"configd.py"}, None, "housekeeping"),
    ({"audit"}, re.compile(r"^(?:\S+: )?action (?:allowed(?: \S+)?|[\w.-]+ allowed)(?: for user \S+)?\.?$", re.I), "housekeeping"),
    ({"webgui"}, re.compile(r"\blog(?:in|out)\b", re.I), "signin"),         # Unraid, dynamix/include/.login.php
    ({"filterlog"}, None, "traffic"),
    ({"unbound"}, _QUERY, "dns"),
    ({"caddy", "lighttpd"}, None, "web"),
    ({"kernel"}, None, "kernel"),
    (None, re.compile(r"\bpam(?:_\w+)?\b", re.I), "signin"),
)


@dataclass(frozen=True, slots=True)
class Line:
    address: str
    received: float
    size: int
    ts: float
    source: str
    app: str
    severity: int | None
    msg: str
    kind: str
    dns: tuple[str, str, str] | None = None
    repeat: int = 0
    original: float | None = None
    folded: str = ""          # the start of the message a "repeated" line stands for


def _timestamp(stamp: str, received: float) -> float:
    # RFC 5424 section 6.2.3. Never guess a year or use the hub's local zone.
    if "T" in stamp:
        try:
            dt = datetime.fromisoformat(stamp)
            if dt.tzinfo is not None and abs(dt.timestamp() - received) <= 86400:
                return dt.timestamp()
        except (ValueError, OverflowError, OSError):
            pass
    return received


def _fields(text: str) -> tuple[str, str, str, str]:
    if header := _HEADER.match(text):
        stamp, host, app = header.groups()
        # RFC 5424 sections 6.3.3 and 6.4. An escaped ] does not end an element,
        # and several elements can run together without a space.
        pos = header.end()
        if text.startswith("-", pos):
            pos += 1
        else:
            while element := _SD.match(text, pos):
                pos = element.end()
        return stamp, host, app, text[pos:].lstrip()

    stamp = host = ""
    if date := _DATE.match(text):
        stamp = date[0].strip()
        text = text[date.end():]
        if not _TAG.match(text) or text.partition(" ")[0].count(":") > 1:
            host, _, text = text.partition(" ")
            text = text.lstrip()
    if tag := _TAG.fullmatch(text):
        return stamp, host, tag[1], tag[2]
    return stamp, host, "", text


def clean(text: str) -> str:
    # A lone surrogate (JSON can carry one) can't be stored as UTF-8.
    return _CONTROLS.sub("", text.encode("utf-8", "replace").decode().replace("\t", " ")).strip()


def cut(msg: str) -> str:
    return msg.encode()[:MAX_BYTES - len(CUT)].decode("utf-8", "ignore") + CUT


def classify(app: str, msg: str) -> tuple[str, tuple[str, str, str] | None]:
    """The kind of a line, and (client, name, type) of a DNS query."""
    name = app.lower()
    for apps, pattern, result in _RULES:
        if apps is not None and name not in apps:
            continue
        if pattern is not None and not (match := pattern.search(msg)):
            continue
        if result == "dns":
            try:
                client = str(ip_address(match[1]))
            except ValueError:
                break
            return result, (client, match[2].removesuffix(".").lower() or ".", match[3].upper())
        return result, None
    return "system", None


def parse(raw: bytes, address: str, received: float, size: int | None = None) -> Line | None:
    """size includes bytes discarded while framing a long TCP message."""
    size = len(raw) if size is None else size
    text = clean(raw[:MAX_BYTES].decode("utf-8", "replace"))
    if not text:
        return None
    severity = None
    # RFC 5424 section 6.2.1 and RFC 3164 section 4.1.1. Missing PRI has unknown severity.
    if (pri := _PRI.match(text)) and (value := int(pri[1])) <= 191:
        severity = value % 8
        text = text[pri.end():].lstrip()
    stamp, host, app, msg = _fields(text)
    source = host[:64] if host and host != "-" else address
    app = app[:48] if app != "-" else ""
    if size > MAX_BYTES:
        msg = cut(msg)
    repeat = _REPEAT.search(msg)
    kind, dns = classify(app, msg)
    return Line(address, received, size, _timestamp(stamp, received), source, app, severity, msg, kind, dns,
                int(repeat[2]) if repeat else 0, None, repeat[1] if repeat else "")
