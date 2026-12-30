"""Hub-side checks of what a host already reports: a service of your own that runs as root and is open to the internet, a port forward that
hides a service on the host itself, installed packages that automatic updates leave out, and log files nothing rotates.

They run on the hub because the first needs the forwards of the OPNsense firewalls, and because only the hub's findings carry steps
("What to do"). A host without a hub runs them itself. Each check is quiet where the answer is usually "that's meant to be":

* Root. A program from a package decides itself what needs root (sshd, tailscaled), and one that hands its connections to processes of
  another account (nginx's workers) isn't what this is about. So: services set up on this host, under /etc/systemd/system.
* Forwards. Multicast name lookup and DHCP stay on the local network. A rule for a wide range of ports is compared with TCP services only:
  what listens on UDP there is mostly a client waiting for replies, and those are let back in without the rule.
* Automatic updates. One Low finding for the host, and it stays accepted until another repository is left out.
* Logs. Over 500 MB, written to in the last week, and not rotated for 40 days (a monthly rotation is on time).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import shlex
import time

from . import db
from .findings import Finding, _names, anchor, auto_updates_off, digest, upstream_allows

log = logging.getLogger("daemonsight.hostchecks")

DAY = 86400
SOURCES = ("ports", "firewall", "packages", "logs")
RULES = {"expose.root_service": "ports", "expose.forward_hides": "firewall", "pkg.auto_uncovered": "packages", "log.unrotated": "logs", "log.unread": "logs"}
PROXIES = ("docker-proxy", "rootlessport", "conmon", "aardvark-dns")   # they listen for a container's published port
LAN_ONLY = {68, 546, 5353, 5355}              # DHCP clients; multicast DNS (RFC 6762) and LLMNR (RFC 4795), which are link-local
WIDE = 1000                                   # ports; the same line as expose.forward_all
RUNNERS = ("cron.service", "crond.service", "atd.service", "rc-local.service")     # what runs under these was started by the owner
OWN_UNITS = ("/etc/systemd/system/", "/run/systemd/", "/usr/local/lib/systemd/")
LOG_SIZE = 500 * 1024 * 1024
LOG_ACTIVE_DAYS, LOG_ROTATED_DAYS = 7, 40


def _data(snaps: dict, source: str) -> dict | None:
    s = snaps.get(source)
    return s.data if s and s.data and s.data.get("available") is not False else None


# --- services running as root -------------------------------------------------------------------------------------------------

def _own_service(row: dict, units: dict[str, dict]) -> str | None:
    """What to call a listener that runs as root and that somebody set up on this host, or None."""
    if row.get("user") != "root" or row.get("workers") or row["scope"] == "loopback" or row.get("process") in PROXIES:
        return None
    kind, ident = (row.get("owner") or {}).get("kind"), (row.get("owner") or {}).get("id")
    if kind in ("container", "init"):         # root in a container is another matter; "init" is a socket systemd holds for a service
        return None
    if kind == "unit" and ident and ident not in RUNNERS:
        path = (units.get(ident) or {}).get("fragment")
        return ident if path is None or path.startswith(OWN_UNITS) else None
    return row.get("process")


def root_services(conn, cfg, host: str, snaps: dict) -> list[Finding]:
    from .cve import exposure
    units = {u["name"]: u for u in (_data(snaps, "systemd") or {}).get("units", [])}
    found: dict[str, dict] = {}
    for r in _data(snaps, "ports")["listeners"]:
        name = _own_service(r, units)
        why = exposure.port_reach(conn, cfg, host, {r["port"]}, r["proto"]) if name else None
        if why:
            f = found.setdefault(name, {"ports": [], "why": why, "unit": (r.get("owner") or {}).get("id") == name})
            f["ports"].append(f"{r['port']}/{r['proto']}")
    out = []
    for name, f in sorted(found.items()):
        ports = sorted(set(f["ports"]))
        steps = [f"Give it an account of its own: sudo systemctl edit {shlex.quote(name)}, then under [Service] set DynamicUser=yes, or User= "
                 "with an account you made for it. Check that it can still read and write its files",
                 "For a port below 1024, also set AmbientCapabilities=CAP_NET_BIND_SERVICE"] if f["unit"] else \
                ["Run it from a systemd service with an account of its own (User= or DynamicUser=yes)"]
        steps += ["If only this host or your own network uses it, listen on 127.0.0.1 or a private address instead",
                  "If it needs root and has to be public, accept this with a note"]
        out.append(Finding("expose.root_service", name, "high", f"{name} runs as root and is open to the internet",
                           (f"It listens on {_names(ports)}. " if len(ports) > 1 else "") + f"{f['why'][0].upper()}{f['why'][1:]}. Anyone who finds a flaw in it gets full control of this host.",
                           "/services#ports", basis=f"{name}|{','.join(ports)}", howto="\n".join(steps)))
    return out


# --- forwards that hide a service ---------------------------------------------------------------------------------------------

def _ip(text: str) -> str:
    """The address of "10.0.0.2:80", "[fd00::2]:80" or "10.0.0.2"."""
    m = re.match(r"\[([^\]]+)\]", text or "")
    if m:
        return m[1]
    return text.rsplit(":", 1)[0] if (text or "").count(":") == 1 else text or ""


def _is_here(ip: str, own: set[str]) -> bool:
    try:
        return ip in own or ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _applies(fwd: dict, own: set[str]) -> tuple[bool, str | None]:
    """(whether the rule's conditions are ones this check understands, the interface it is for)."""
    nic = None
    for c in fwd.get("conditions") or []:
        what, _, value = c.partition(" ")
        if what == "in" and nic is None and re.fullmatch(r"[\w.@-]+", value):
            nic = value
        elif not (what == "to" and _is_here(value.split("/")[0], own)):
            return False, None
    return True, nic


def hidden_services(cfg, snaps: dict) -> list[Finding]:
    ports = _data(snaps, "ports")
    if ports is None:
        return []
    addresses = [a for a in ports.get("addresses", []) if a.get("scope") != "loopback"]
    own = {a["ip"] for a in addresses}
    published = {(p["proto"], p["host_port"]) for c in (_data(snaps, "docker") or {}).get("containers", []) for p in c.get("ports", [])
                 if isinstance(p.get("host_port"), int)}
    out: dict[str, Finding] = {}
    for fwd in _data(snaps, "firewall")["forwards"]:
        clear, nic = _applies(fwd, own)
        target = _ip(fwd.get("to") or "")
        if not clear or not target or _is_here(target, own):
            continue
        wide = sum(hi - lo + 1 for lo, hi in fwd["ranges"]) > WIDE
        for r in ports["listeners"]:
            port, proto = r["port"], r["proto"]
            if fwd["proto"] not in (proto, "all", "th") or not any(lo <= port <= hi for lo, hi in fwd["ranges"]) or r["scope"] == "loopback" \
                    or port in LAN_ONLY or (wide and proto == "udp") or (proto, port) in published or r.get("process") in PROXIES:
                continue
            v6 = fwd["family"] == "ip6"
            facing = [a for a in addresses if (nic is None or a["nic"] == nic) and (":" in a["ip"]) == v6]
            # A socket on "::" takes IPv4 connections too, unless the program turned that off (ipv6(7), IPV6_V6ONLY).
            wild = "::" in r["addresses"] or (not v6 and "0.0.0.0" in r["addresses"])
            if not facing or not (wild or {a["ip"] for a in facing} & set(r["addresses"])):
                continue
            if any(a["scope"] == "public" for a in facing) and not upstream_allows(cfg, proto, port):
                continue            # the provider's firewall stops it first
            owner = r.get("owner") or {}
            who = owner["id"] if owner.get("kind") == "unit" and owner.get("id") else r.get("process") or "a program"
            key = f"{port}/{proto}"
            where = f" that arrive on {nic}" if nic else ""
            rule = f"The rule covers {fwd['ports']}. " if fwd["ports"] != str(port) else ""
            out.setdefault(key, Finding(
                "expose.forward_hides", key, "low", f"Port {key} is forwarded past {who}",
                f"A firewall rule on this host passes {proto.upper()} connections for port {port}{where} to {target}. {who} listens on the same port "
                f"here and never gets them. {rule}".strip(), "/exposure#" + anchor("fwd", fwd["family"], fwd["proto"], fwd["to"]),
                basis=f"{key}|{who}|{fwd['to']}",
                howto=f"If {who} should answer, leave port {port} out of the forward\nIf {target} should, accept this with a note, or stop {who} from "
                      "listening on that address"))
    return list(out.values())


# --- packages automatic updates leave out ---------------------------------------------------------------------------------------

def uncovered_packages(cfg, snaps: dict) -> list[Finding]:
    data = _data(snaps, "packages")
    skips = (data.get("auto_updates") or {}).get("skips") or []
    if not skips or auto_updates_off(data, cfg):
        return []
    n = sum(s["count"] for s in skips)
    steps = ["Decide for each repository. Its updates can bring a new major version, and usually restart the service"]
    if any(s.get("pattern") for s in skips):
        steps += ["To have them installed, add the repository's line from the Packages page (Automatic updates) to a new file, "
                  "/etc/apt/apt.conf.d/52unattended-upgrades-local", "Check the result with sudo unattended-upgrade --dry-run --debug"]
    steps.append("To keep installing them yourself, accept this with a note")
    return [Finding("pkg.auto_uncovered", "auto", "low", f"Automatic updates leave out {n} package{'' if n == 1 else 's'}",
                    "unattended-upgrades installs only from the repositories it is told to use, so updates for these wait for you: "
                    + "; ".join(f"{_names(s['packages'])} ({s['from']})" for s in skips[:8]) + (f"; and {len(skips) - 8} more repositories" if len(skips) > 8 else "") + ".",
                    "/packages#auto", basis=f"skips:{digest(s['from'] for s in skips)}", howto="\n".join(steps))]


# --- logs ---------------------------------------------------------------------------------------------------------------------

def _size(n: int) -> str:
    return f"{n / 1024 ** 3:.1f} GB" if n >= 1000 * 1024 ** 2 else f"{n / 1024 ** 2:.0f} MB"


def growing_logs(snaps: dict) -> list[Finding]:
    data, now = _data(snaps, "logs"), snaps["logs"].taken_at
    names = {c["id"]: c["name"] for c in (_data(snaps, "docker") or {}).get("containers", []) if c.get("id")}
    dnf = (_data(snaps, "packages") or {}).get("backend") == "dnf"
    out = []
    for f in data["files"]:
        rotated = f.get("rotated_at")
        if f["size"] < LOG_SIZE or now - f["written_at"] > LOG_ACTIVE_DAYS * DAY or (rotated and now - rotated < LOG_ROTATED_DAYS * DAY):
            continue
        path, size, fix = re.sub(r"[\x00-\x1f\x7f]", "?", f["path"])[:200], _size(f["size"]), None
        if f.get("container"):
            name = names.get(f["container"]) or f["container"][:12]
            title = f"The log of container {name} is {size} and nothing rotates it"
            detail = f"{path}. Docker keeps everything a container prints, without a limit, unless it is given one."
            steps = ['Set a limit in /etc/docker/daemon.json: "log-driver": "local", which rotates, or "log-opts" with "max-size" and "max-file"',
                     "Restart Docker, then recreate the container. Existing containers keep the old setting"]
        else:
            since = f"hasn't been rotated since {time.strftime('%Y-%m-%d', time.localtime(rotated))}" if rotated else "nothing rotates it"
            title = f"{path} is {size} and {since}"
            detail = "It is still being written to, so it keeps growing until the disk is full."
            if path.endswith("/btmp"):
                detail += " It holds a record of every failed sign-in."
            if data.get("logrotate"):
                steps = ["Add a rule for it in /etc/logrotate.d. logrotate(8) shows the format",
                         "Try the rules without changing anything: sudo logrotate -d /etc/logrotate.conf"]
            else:
                detail += " logrotate isn't installed here, so the rules in /etc/logrotate.d do nothing."
                fix = f"sudo {'dnf' if dnf else 'apt'} install logrotate"
                steps = ["Install logrotate", "If /etc/logrotate.d has no rule for this file, add one. logrotate(8) shows the format"]
        key = f"container {name}" if f.get("container") else path
        out.append(Finding("log.unrotated", key, "low", title, detail, "/#system", fix=fix, basis=key, howto="\n".join(steps)))
    if data.get("errors"):
        out.append(Finding("log.unread", "read", "low", "Some log files can't be checked", f"{'; '.join(data['errors'][:3])}. A log that keeps growing there "
                           "wouldn't be reported.", "/#system", basis="unread"))
    return out


# --- all of them ----------------------------------------------------------------------------------------------------------------

def evaluate(conn, cfg, host: str) -> tuple[list[Finding], tuple[str, ...]]:
    """(the findings, the rules that could be checked). A rule whose data is missing isn't checked, so what it found stays open."""
    snaps = db.get_snapshots(conn, host)
    ready = tuple(r for r, source in RULES.items() if _data(snaps, source) is not None and (r != "expose.forward_hides" or _data(snaps, "ports") is not None))
    out = []
    if "expose.root_service" in ready:
        out += root_services(conn, cfg, host, snaps)
    if "expose.forward_hides" in ready:
        out += hidden_services(cfg, snaps)
    if "pkg.auto_uncovered" in ready:
        out += uncovered_packages(cfg, snaps)
    if "log.unrotated" in ready:
        out += growing_logs(snaps)
    return out, ready


def check(conn, cfg, host: str, now: float) -> None:
    """Hub: evaluate one host and store the findings. A failure is a finding, never a missing one."""
    failed = Finding("host.checks", "check", "low", "Some checks of this host failed", "Root services, port forwards, automatic updates and log sizes "
                     "aren't being checked here. The hub's log has the reason.", "/")
    try:
        found, ready = evaluate(conn, cfg, host)
    except Exception:
        log.exception("the host checks of %s failed", host)
        db.set_finding(conn, host, now, failed, rule=failed.rule, key=failed.key)
        return
    db.set_finding(conn, host, now, None, rule=failed.rule, key=failed.key)
    for change, f in db.reconcile_findings(conn, host, now, found, only_prefix=ready) if ready else []:
        if change == "opened":
            db.add_event(conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail, link=f.link)
        else:
            db.add_event(conn, host, now, "finding_resolved", f"Resolved: {f['title']}", link=f["link"])
