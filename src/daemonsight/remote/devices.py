"""Names for the addresses on the local network.

A log line has an address and no name. The firewall's DHCP leases and ARP table and UniFi's client list have both, with
the MAC. Each source keeps a list of {"ip", "mac", "name", "maker", "note", "fixed", "seen"}; `known` puts them together.
Only private addresses are kept, so a neighbour on the provider's network never is.
"""

from __future__ import annotations

import re
from dataclasses import replace
from ipaddress import ip_address, ip_network

from .. import db

KEEP = 30 * 86400           # a device that was switched off is still named this long after it was last listed
MOST = 2000
_PRIVATE = tuple(ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_IN_TEXT = re.compile(r"(?<![\w./:-])(\d{1,3}(?:\.\d{1,3}){3})(:\d{1,5})?(?![\w/]|[.:-]\w)")


def private(value: object) -> str:
    """The address as text when it is one of a local network, else ""."""
    try:
        a = ip_address(str(value or "").strip())
    except ValueError:
        return ""
    return str(a) if any(a in n for n in _PRIVATE if n.version == a.version) else ""


def mac(value: object) -> str:
    m = str(value or "").strip().lower().replace("-", ":")
    return m if _MAC.fullmatch(m) else ""


def name(value: object) -> str:
    """A name somebody can read. UniFi gives a client without one its MAC, and dhcpd writes "?"."""
    text = " ".join(str(value or "").split())[:80]
    return "" if mac(text) or text in ("?", "*", "-") else text


def remember(old: dict | None, new: dict, now: float) -> dict:
    """The new list, and the devices from the old one that are not listed any more."""
    rows = [{**d, "seen": now} for d in new["devices"]]
    here = {d["ip"] for d in rows}
    rows += [d for d in (old or {}).get("devices") or [] if d.get("ip") not in here and now - (d.get("seen") or 0) < KEEP]
    return {**new, "devices": rows[:MOST]}


def _lists(conn, kind: str, source: str) -> list[dict]:
    out = []
    for r in conn.execute("SELECT id FROM remotes WHERE kind=? ORDER BY id", (kind,)):
        snap = db.get_snapshot(conn, r["id"], source)
        out += (snap.data or {}).get("devices") or [] if snap else []
    return out


def known(conn) -> dict[str, dict]:
    """Address -> {"name", "note", "mac", "maker", "via", "seen", "system"}. `name` can be empty. `system` is set for a host or
    system on this hub, `seen` is None for those."""
    from ..logs import senders
    leases, wifi, arp = _lists(conn, "opnsense", "opnsense_leases"), _lists(conn, "unifi", "unifi_clients"), _lists(conn, "opnsense", "opnsense_arp")
    out: dict[str, dict] = {}
    # The first list that has a name for the address gives it. A reservation's was typed by the owner; UniFi's tells apart
    # devices that all call themselves the same.
    for via, rows in (("DHCP reservation", [d for d in leases if d.get("fixed")]), ("UniFi", wifi),
                      ("DHCP lease", [d for d in leases if not d.get("fixed")]), ("ARP table", arp)):
        for d in sorted(rows, key=lambda d: -(d.get("seen") or 0)):
            x = out.setdefault(d["ip"], {"name": "", "note": "", "mac": d["mac"], "maker": "", "via": via, "seen": 0.0, "system": None})
            if x["mac"] and d["mac"] and x["mac"] != d["mac"]:
                if (d.get("seen") or 0) <= x["seen"]:
                    continue                        # the address belonged to another device before
                x.update(name="", note="", mac=d["mac"], maker="")
            x["mac"] = x["mac"] or d["mac"]
            x["maker"] = x["maker"] or d.get("maker") or ""
            x["seen"] = max(x["seen"], d.get("seen") or 0)
            if d["name"] and not x["name"]:
                x.update(name=d["name"], note=d.get("note") or "", via=via)
    for a, system in _own(conn, senders.owners(conn)).items():
        x = out.setdefault(a, {"note": "", "mac": "", "maker": "", "seen": 0.0})
        x.update(name=system, note="", via="This hub", system=system, seen=None)
    return out


def _own(conn, owners: dict[str, str]) -> dict[str, str]:
    """Addresses of the hosts and systems on this hub. One that two hosts have, such as Docker's own network, names neither."""
    mine: dict[str, set] = {}
    for h in conn.execute("SELECT id FROM hosts WHERE kind IS NULL"):
        snap = db.get_snapshot(conn, h["id"], "ports")
        for a in ((snap.data or {}).get("addresses") or []) if snap else []:
            if isinstance(a, dict) and (ip := private(a.get("ip"))):
                mine.setdefault(ip, set()).add(h["id"])
    out = {ip: next(iter(ids)) for ip, ids in mine.items() if len(ids) == 1}
    out.update({a: s for a, s in owners.items() if private(a)})
    return out


def named(finding, names: dict[str, dict]):
    """A finding about a device, with its name in the title and the detail. What an acceptance is tied to stays the address."""
    return replace(finding, title=in_text(finding.title, names), detail=in_text(finding.detail, names))


def in_text(text: str, names: dict[str, dict]) -> str:
    """The text with the device's name before each address that has one: "NAS (192.168.1.5:445)"."""
    def one(m):
        d = names.get(m[1])
        if not d or not d["name"] or re.search(rf"(?<!\w){re.escape(d['name'])}(?!\w)", text):
            return m[0]
        return f"{d['name']} ({m[0]})"
    return _IN_TEXT.sub(one, text) if names else text
