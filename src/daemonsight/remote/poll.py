"""The hub's remote chore: read each enabled system every `interval` seconds
and keep its rows current. It runs on the hub's event loop like the CVE
chore; the network reads are async, the database writes are short and
synchronous (no await inside one), so a page request never waits for it.

Per system, one poll:
  1. `me`: the key's roles. A key with more than the Viewer role stops the
     poll (nothing else is asked) and shows as the error.
  2. The sources that are due (see unraid.SOURCES; SMART and notifications
     every five minutes, the rest every `interval`). Each is its own query,
     so one that fails (VMs switched off, say) doesn't stop the others; it
     keeps its last data and shows its error.
     The container statistics (`unraid_stats`) are the one source that is not
     a query: Unraid offers them only as a subscription, so once the container
     list is read a task subscribes for up to SAMPLE_SECONDS (it stops at once
     when every running container has reported, about two seconds on 69
     running ones) while the remaining queries run. A failed sample keeps the
     last data, and shows its age and error on the page; it never ends the poll.
  3. Rules (unraid_rules.py) make the open `unraid.*` findings match.

A UniFi Network controller is polled over REST too (`poll_unifi`): the site list every time, then the sources that are
due (unifi.SOURCES), each a few GETs through the GET-only client with the key in X-API-KEY; unifi_rules.py makes the open
`unifi.*` findings match.

An OPNsense firewall is polled the same way but over REST (`poll_opnsense`): each source of opnsense.SOURCES that is
due is one GET (or two) through the GET-only client; a source the user may not read (403) stores "needs privilege X"
and the others carry on; opnsense_rules.py makes the open `opnsense.*` findings match.

Unreachable: a poll that can't read the server leaves every stored reading as
it was and records `last_error`. After three intervals (and at least three
minutes) without a good poll the hub opens `remote.unreachable` (High).
`host.silent` isn't reused: its text blames a collector, and its checks
(`[upload]`, tokens) don't apply to a system the hub reads itself.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import time

from .. import db, home, settings, usage
from ..config import Config
from ..findings import Finding
from . import container_watch, crowdsec, devices, docker_images, docker_storage, github, github_rules, opnsense, release, roles, store, unifi, unraid
from .client import Graph, Net, RemoteError, Rest

log = logging.getLogger("daemonsight.remote")
UNREACHABLE_AFTER_INTERVALS = 3
UNREACHABLE_MIN_SECONDS = 180
MAX_PARALLEL = 4
SLOW_KINDS = ("github",)       # many requests one after another: read beside the others, so that these keep their interval
RULE_PREFIX = {"unraid": ("unraid.", "docker."), "opnsense": ("opnsense.", "crowdsec."), "unifi": ("unifi.",),
               "github": ("github.",)}


HOWTO_UNREACHABLE_OPNSENSE = "\n".join((
    "Check that the firewall is on and reachable: ping its address from the machine the hub runs on",
    "Open Hosts and Edit this system: check its address (https, with the web GUI's port) and that the key and secret are still right",
    "In OPNsense, System \u2192 Access \u2192 Users shows whether the user and its API key still exist",
    "If you pinned its certificate and the firewall's certificate changed, pin the new one in the same form",
    "The finding goes away at the next good read"))

HOWTO_UNREACHABLE_UNIFI = "\n".join((
    "Check that the controller is on and reachable: ping its address from the machine the hub runs on",
    "Open Hosts and Edit this system: check its address (https, with its port) and that the API key is still right",
    "In the UniFi Network app, Integrations lists the keys; a key stops working when its admin is removed or changed",
    "If you pinned its certificate and the controller's certificate changed, pin the new one in the same form",
    "The finding goes away at the next good read"))

HOWTO_UNREACHABLE_GITHUB = "\n".join((
    "Check that the machine the hub runs on can reach api.github.com over HTTPS (DNS, firewall, proxy)",
    "See https://www.githubstatus.com for a GitHub outage",
    "The alerts shown are from the last good read; new ones are not seen until this is fixed",
    "The finding goes away at the next good read"))

HOWTO_UNREACHABLE = "\n".join((
    "Check that the system is on and on the network: ping its address from the machine the hub runs on",
    "Open Hosts and Edit this system: check its address and that the API key is still right",
    "In Unraid, Settings \u2192 Management Access \u2192 API Keys shows whether the key still exists; it must have the Viewer role only",
    "If you pinned its certificate and Unraid's certificate changed, pin the new one in the same form",
    "The finding goes away at the next good read"))


def _put_source(conn, host: str, source: str, now: float, ok: bool, error: str | None, data: dict | None) -> None:
    """Store one source. A failed read keeps the previous data, as the collector does, so findings don't flap."""
    if data is None:
        old = db.get_snapshot(conn, host, source)
        data = old.data if old else None
    db.put_snapshot(conn, host, source, now, ok, error, data)


def _add_traffic(conn, host: str, source: str, results: dict, now: float) -> None:
    """Points for the speed of each interface since the last reading, from its byte counters. Before the new reading is stored."""
    got, old = results.get(source), db.get_snapshot(conn, host, source)
    if got and got[0] and got[2] and old and old.ok and old.data:
        now_ = {"interfaces": [i for i in got[2].get("interfaces") or [] if i.get("name") and i.get("assigned", True) and i.get("id") != "lo0"]}
        db.add_metrics(conn, host, now, usage.rates(old.data, now_, now - old.taken_at))


def open_findings(conn, host: str, prefixes: tuple[str, ...]) -> dict:
    """(rule, key) -> row of the host's open findings under these rule prefixes: what a rule re-emits when it cannot tell yet
    whether a finding still holds (findings.held)."""
    return {(r["rule"], r["key"]): r for r in conn.execute("SELECT * FROM findings WHERE host = ? AND resolved_at IS NULL", (host,))
            if r["rule"].startswith(prefixes)}


def _rule_inputs(conn, host: str, cfg: Config | None = None) -> dict[str, dict | None]:
    snaps = db.get_snapshots(conn, host)
    out: dict[str, dict | None] = {}
    for src in unraid.SOURCES:
        s = snaps.get(src)
        out[src.removeprefix("unraid_")] = s.data if s and s.data and s.data.get("available") is not False else None
    out["release"] = release.stored(conn)
    s = snaps.get(docker_storage.SNAPSHOT)
    out["docker_storage"] = s.data if s and s.data else None
    # What the CVE chore found in the Debian and Alpine images (needs the CVE database, so only with the config).
    out["image_cves"] = docker_images.load_cves(cfg, conn, host, out["docker_storage"]) if cfg is not None else None
    out["prior"] = open_findings(conn, host, ("docker.image_cves",)) if cfg is not None else None
    return out


def _event(conn, host: str, now: float, kind: str, title: str, severity: str | None = None, detail: str | None = None) -> None:
    db.add_event(conn, host, now, kind, title, severity=severity, detail=detail, link=None)


def _set_unreachable(conn, row, now: float, error: str | None) -> None:
    """Open, update or resolve remote.unreachable for a system."""
    host = row["id"]
    f = None
    if error is not None:
        base = row["last_ok"] or row["created_at"]
        if now - base > max(UNREACHABLE_AFTER_INTERVALS * row["interval"], UNREACHABLE_MIN_SECONDS):
            since = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(row["last_ok"])) if row["last_ok"] else "never"
            f = Finding("remote.unreachable", "unreachable", "high", "Can't read this system",
                        f"The hub has not read this system for {int(now - base)} seconds (last good read: {since}). "
                        f"Last error: {error} Check that it is on, that its address and key are right "
                        "(Hosts, Edit) and, for a pinned certificate, that it hasn't changed.", "/", None, None,
                        {"opnsense": HOWTO_UNREACHABLE_OPNSENSE, "unifi": HOWTO_UNREACHABLE_UNIFI,
                         "github": HOWTO_UNREACHABLE_GITHUB}.get(row["kind"], HOWTO_UNREACHABLE))
    change = db.set_finding(conn, host, now, f, rule="remote.unreachable", key="unreachable")
    if change == "opened":
        db.add_event(conn, host, now, "remote_unreachable", f.title, severity="high", detail=error, link="/")
    elif change == "resolved":
        db.add_event(conn, host, now, "remote_back", "Reading this system again", link="/")


def _record_failure(conn, row, now: float, error: str, unreachable: bool = True) -> None:
    """`unreachable` False: the failure has a finding of its own, so `remote.unreachable` would say it twice."""
    fails = (row["fails"] or 0) + 1
    conn.execute("UPDATE remotes SET last_poll=?, last_error=?, fails=? WHERE id=?", (now, error, fails, row["id"]))
    if fails == 1:
        _event(conn, row["id"], now, "remote_error", "Could not read this system", "low", error)
    _set_unreachable(conn, store.get(conn, row["id"]), now, error if unreachable else None)


def _record_success(conn, row, now: float, system: dict | None, cfg: Config | None = None) -> None:
    host = row["id"]
    kind = row["kind"]
    was_down = (row["fails"] or 0) > 0
    conn.execute("UPDATE remotes SET last_poll=?, last_ok=?, last_error=?, fails=0 WHERE id=?", (now, now, None, host))
    version = (system or {}).get("version")
    conn.execute("UPDATE hosts SET last_seen=?, version=COALESCE(?, version) WHERE id=?",
                 (now, f"{store.KINDS.get(kind, kind)} {version}" if version else None, host))
    if was_down:
        _event(conn, host, now, "remote_back", "Reading this system again")
    _set_unreachable(conn, store.get(conn, host), now, None)
    reconcile(conn, host, kind, now, cfg)


def reconcile(conn, host: str, kind: str, now: float, cfg: Config | None = None) -> None:
    """Make the open findings of this kind of system match what its stored readings say now, with events. `cfg` lets
    an Unraid system's image CVE findings read the CVE database; without it they are not evaluated."""
    if kind == "opnsense":
        current = opnsense_rules_evaluate(conn, host, now, cfg)
    elif kind == "unifi":
        current = unifi_rules_evaluate(conn, host, now, cfg)
    elif kind == "github":
        if cfg is None:
            return
        snap = db.get_snapshot(conn, host, github.SNAPSHOT)
        current = github_rules.evaluate(cfg, conn, host, snap.data if snap else None, open_findings(conn, host, ("github.",)), now)
    else:
        current = unraid_rules_evaluate(conn, host, now, cfg)
    for change, f in db.reconcile_findings(conn, host, now, current, only_prefix=RULE_PREFIX.get(kind, ("unraid.", "docker."))):
        if change == "opened":
            db.add_event(conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail, link=f.link)
        else:
            db.add_event(conn, host, now, "finding_resolved", f"Resolved: {f['title']}", link=f["link"])


def unraid_rules_evaluate(conn, host: str, now: float, cfg: Config | None = None) -> list[Finding]:
    from . import unraid_rules
    return unraid_rules.evaluate(_rule_inputs(conn, host, cfg), now)


def unifi_inputs(conn, host: str) -> dict[str, dict | None]:
    """Each UniFi source's stored data by short name, None when it can't be read."""
    snaps = db.get_snapshots(conn, host)
    out: dict[str, dict | None] = {}
    for name in unifi.SOURCES:
        s = snaps.get(name)
        out[name.removeprefix(unifi.SNAPSHOT_PREFIX)] = s.data if s and s.data and s.data.get("available") is not False else None
    return out


def unifi_rules_evaluate(conn, host: str, now: float, cfg: Config | None = None) -> list[Finding]:
    """`cfg` lets the CVEs of what the system runs (matched by the CVE chore) in; without it there is no CVE finding."""
    from . import unifi_cves, unifi_rules
    if cfg is None:
        return unifi_rules.evaluate(unifi_inputs(conn, host), now)
    return unifi_rules.evaluate(unifi_inputs(conn, host), now, settings.effective(cfg, conn).remote.unifi_offline_hours,
                                unifi_cves.load(cfg, conn, host), open_findings(conn, host, ("unifi.cves", "unifi.os_unchecked")))


def opnsense_inputs(conn, host: str) -> dict[str, dict | None]:
    """Each OPNsense source's stored data by short name, None when it can't be read (no privilege, not installed)."""
    snaps = db.get_snapshots(conn, host)
    out: dict[str, dict | None] = {}
    for name in opnsense.SOURCES:
        s = snaps.get(name)
        out[name.removeprefix(opnsense.SNAPSHOT_PREFIX)] = s.data if s and s.data and s.data.get("available") is not False else None
    return out


def opnsense_rules_evaluate(conn, host: str, now: float, cfg: Config | None = None) -> list[Finding]:
    """`cfg` lets the pending update's CVEs (matched by the CVE chore) into the updates finding; without it that finding
    has no CVEs in it."""
    from . import opnsense_cves, opnsense_rules
    inputs = opnsense_inputs(conn, host)
    cves = opnsense_cves.load(cfg, conn, host, inputs.get("firmware")) if cfg is not None else None
    prior = open_findings(conn, host, ("opnsense.updates", "opnsense.unseen_release")) if cfg is not None else None
    out = opnsense_rules.evaluate(inputs, now, roles.load_overrides(conn, host), opnsense.collector_hosts(conn), cves, prior)
    snap = db.get_snapshot(conn, host, crowdsec.SNAPSHOT)
    if snap is not None and snap.data:
        out += crowdsec.evaluate(snap.data, None if snap.ok else snap.error)
    return out


def crowdsec_hosts(conn, self_id: str) -> list[tuple[str, str | None]]:
    """(name, address) of every host the hub knows: a collector's reported address, a remote system's address from its
    URL (a name stays a name: it is listed as not checked)."""
    out = []
    for h in conn.execute("SELECT h.id, h.address, h.kind, r.url FROM hosts h LEFT JOIN remotes r ON r.id = h.id ORDER BY h.id"):
        if h["id"] == self_id or h["kind"] == "github":      # GitHub's address is not a host of the owner's
            continue
        address = h["address"]
        if h["kind"] is not None:
            from urllib.parse import urlsplit
            address = urlsplit(h["url"] or "").hostname
        out.append((h["id"], address))
    return out


async def read_crowdsec(conn, cfg: Config, row, net: Net, now: float, results: dict, snaps: dict) -> None:
    """CrowdSec's bans on the addresses DaemonSight protects, when this firewall has CrowdSec set up and the last read
    is older than READ_EVERY. Like the Docker reader it is optional: a failed read keeps the last data, counts the
    failure (crowdsec.unreachable opens after a few) and never fails the poll."""
    url = row["crowdsec_url"] if "crowdsec_url" in row.keys() else None
    if not url:
        return
    prev = snaps.get(crowdsec.SNAPSHOT)
    if prev is not None and now - prev.taken_at < max(crowdsec.READ_EVERY, row["interval"]) - 1:
        return
    old = prev.data if prev and prev.data else None
    key = store.read_crowdsec_key(cfg.data_dir, row["id"])
    if key is None:
        results[crowdsec.SNAPSHOT] = (False, "The CrowdSec key file is missing or unreadable. Edit the system and enter "
                                              "the bouncer key again.", crowdsec.failed(old))
        return
    try:
        fresh = results.get("opnsense_interfaces")
        iface = fresh[2] if fresh and fresh[0] else (snaps["opnsense_interfaces"].data if snaps.get("opnsense_interfaces") else None)
        iface = iface if iface and iface.get("available") is not False else None
        from . import opnsense_rules
        rl = opnsense_rules.interface_roles({"interfaces": iface}, roles.load_overrides(conn, row["id"]))
        entries, unresolved = crowdsec.protected(iface, rl, crowdsec_hosts(conn, row["id"]), store.never_list(row), row["id"],
                                                  home.current(settings.effective(cfg, conn).home.addresses, home.load(conn))["addresses"])
        data = await crowdsec.read(net, url, key, entries, unresolved, now)
        own = data.pop("own_bans")              # for the history on the Logs page, not for the snapshot
        results[crowdsec.SNAPSHOT] = (True, None, data)
        if own and cfg.logs.enabled:
            from ..logs import traffic
            try:
                await asyncio.to_thread(traffic.remember, cfg, row["id"], own, now)
            except Exception:                   # the bans on protected addresses matter more than the history
                log.exception("Keeping CrowdSec's bans failed")
    except RemoteError as exc:
        results[crowdsec.SNAPSHOT] = (False, crowdsec.error_text(exc, key), crowdsec.failed(old))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        results[crowdsec.SNAPSHOT] = (False, f"Unexpected reply: {type(exc).__name__}", crowdsec.failed(old))


async def _sample_stats(graph: Graph, docker: dict | None, key: str, now: float) -> tuple[bool, str | None, dict | None]:
    """The container statistics, as (ok, error, data) like any other source. Never raises. `docker` is the parsed
    container list: it says which containers are running (so the sample can stop when all have reported) and what
    each Docker id is called."""
    if docker is None:
        return False, "The container list is not available yet.", None
    containers = [c for c in docker.get("containers", []) if c.get("id")]
    expected = {c["id"] for c in containers if c.get("state") == "RUNNING"}
    if not expected:
        return True, None, {"containers": {}, "sampled_at": now, "reported": 0, "seconds": 0}
    try:
        sample = await graph.sample(expected=expected)
        if not sample.items:
            raise RemoteError("graphql", "The server sent no container statistics.")
        return True, None, unraid.parse_stats(sample, {c["id"]: c["name"] for c in containers}, now)
    except RemoteError as exc:
        return False, unraid.error_text(exc, key), None
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return False, f"Unexpected reply: {type(exc).__name__}", None


async def read_docker_storage(conn, cfg: Config, row, net: Net, now: float,
                              results: dict, snaps: dict) -> None:
    """The Docker reader's summary, when this system has one and the last read is older than READ_EVERY. Like the
    container statistics it is optional: a failed read keeps the last data and shows its error on the Docker storage
    page, and never fails the poll."""
    url = row["reader_url"] if "reader_url" in row.keys() else None
    if not url:
        return
    prev = snaps.get(docker_storage.SNAPSHOT)
    if prev is not None and now - prev.taken_at < max(docker_storage.READ_EVERY, row["interval"]) - 1:
        return
    token = store.read_reader_token(cfg.data_dir, row["id"])
    if token is None:
        results[docker_storage.SNAPSHOT] = (False, "The reader's token file is missing or unreadable. Edit the system "
                                                   "and enter the token again.", None)
        return
    try:
        raw = await docker_storage.fetch(net, url, token)
        old = prev.data if prev and prev.data else None
        docker = (results.get("unraid_docker") or (False, None, None))[2] or \
            ((snaps.get("unraid_docker").data) if snaps.get("unraid_docker") else None)
        results[docker_storage.SNAPSHOT] = (True, None, docker_storage.parse_summary(raw, old, docker, now))
    except RemoteError as exc:
        results[docker_storage.SNAPSHOT] = (False, docker_storage.error_text(exc, token), None)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        results[docker_storage.SNAPSHOT] = (False, f"Unexpected reply: {type(exc).__name__}", None)


async def poll_one(conn, cfg: Config, row, net: Net, now: float | None = None) -> None:
    """One poll of one system. Never raises."""
    now = time.time() if now is None else now
    host = row["id"]
    if row["kind"] == "opnsense":
        await poll_opnsense(conn, cfg, row, net, now)
        return
    if row["kind"] == "unifi":
        await poll_unifi(conn, cfg, row, net, now)
        return
    if row["kind"] == "github":
        await poll_github(conn, cfg, row, net, now)
        return
    key = store.read_key(cfg.data_dir, host)
    if key is None:
        if store.get(conn, host) is not None:
            _record_failure(conn, row, now, "The API key file is missing or unreadable. Edit the system and enter the key again.")
        return
    results: dict[str, tuple[bool, str | None, dict | None]] = {}
    try:
        graph = Graph(row["url"], key, net.http(row["tls"], row["tls_cert"]),
                      ws=functools.partial(net.websocket, tls=row["tls"], pem=row["tls_cert"]))
    except RemoteError as exc:
        _record_failure(conn, row, now, unraid.error_text(exc, key))
        return
    stats_task: asyncio.Task | None = None
    try:
        try:
            me = (await graph.query(unraid.Q_ME, ("me",))).data["me"]
            problem = unraid.key_problem(me)
            if problem:
                raise RemoteError("key", problem)
            snaps = db.get_snapshots(conn, host)
            prev_stats = snaps.get(unraid.STATS)
            stats_due = unraid.due(now, prev_stats.taken_at if prev_stats else None, unraid.STATS_TIER, row["interval"])
            for source, (doc, require, tier) in unraid.SOURCES.items():
                prev = snaps.get(source)
                if not unraid.due(now, prev.taken_at if prev else None, tier, row["interval"]):
                    continue
                try:
                    reply = await graph.query(doc, require)
                    data = unraid.parse(source, reply.data, reply.warnings)
                    if source == "unraid_docker":
                        data["known"] = container_watch.remember(prev.data if prev else None, prev.taken_at if prev else None, data, now)
                    results[source] = (True, None, data)
                except RemoteError as exc:
                    if exc.kind in ("auth", "tls", "key"):
                        raise
                    results[source] = (False, unraid.error_text(exc, key), None)
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    results[source] = (False, f"Unexpected reply: {type(exc).__name__}", None)
                if source == "unraid_docker" and stats_due:
                    # With the list just read (or the last good one), sample in the background while the rest is read.
                    fresh = results.get(source)
                    old = snaps.get(source)
                    docker = fresh[2] if fresh and fresh[0] else (old.data if old and old.data else None)
                    stats_task = asyncio.create_task(_sample_stats(graph, docker, key, now))
            if stats_due and stats_task is None:      # the container list was not due: use the last one
                old = snaps.get("unraid_docker")
                stats_task = asyncio.create_task(_sample_stats(graph, old.data if old and old.data else None, key, now))
            if stats_task is not None:
                results[unraid.STATS] = await stats_task
            await read_docker_storage(conn, cfg, row, net, now, results, snaps)
        finally:
            if stats_task is not None and not stats_task.done():
                stats_task.cancel()
            await graph.aclose()
    except RemoteError as exc:
        current = store.get(conn, host)
        if current is not None and current["enabled"]:
            _record_failure(conn, current, now, unraid.error_text(exc, key))
        return
    except Exception as exc:  # a bug here must not stop the other systems
        log.exception("Reading %s failed", host)
        current = store.get(conn, host)
        if current is not None:
            _record_failure(conn, current, now, f"Unexpected error: {type(exc).__name__}")
        return
    current = store.get(conn, host)
    if current is None or not current["enabled"]:   # removed or disabled while we waited
        return
    _add_traffic(conn, host, "unraid_network", results, now)
    array = results.get("unraid_array")
    if array and array[0]:
        db.add_metrics(conn, host, now, {"disk.array.percent": array[2]["capacity"].get("percent"),
                                         **{f"disk.{d['name']}.percent": d["percent"] for d in array[2]["disks"] if d["kind"] in ("data", "cache") and d["name"]}})
    for source, (ok, error, data) in results.items():
        _put_source(conn, host, source, now, ok, error, data)
    fresh = results.get("unraid_system")
    if fresh and fresh[0]:
        system = fresh[2]
        db.add_metrics(conn, host, now, {"cpu.percent": system["cpu"].get("percent"),
                                         "mem.percent": system["memory"].get("percent")})
        used = results.get(unraid.STATS)
        if used and used[0] and used[2]:
            usage.add_containers(conn, host, now, used[2]["containers"], system["cpu"].get("threads"))
    else:
        old = db.get_snapshot(conn, host, "unraid_system")
        system = old.data if old else None
    _record_success(conn, current, now, system, cfg)


async def poll_opnsense(conn, cfg: Config, row, net: Net, now: float) -> None:
    """One poll of one OPNsense firewall. Never raises. A source the user may not read stores "needs privilege X" and
    the rest go on; a refused key, a TLS failure, or a firewall that can't be reached at all ends the poll."""
    host = row["id"]
    creds = store.read_credentials(cfg.data_dir, host)
    if creds is None:
        if store.get(conn, host) is not None:
            _record_failure(conn, row, now, "The API key file is missing or unreadable. Edit the system and enter the key and secret again.")
        return
    key, secret = creds
    results: dict[str, tuple[bool, str | None, dict | None]] = {}
    try:
        rest = Rest(row["url"], key, secret, net.http(row["tls"], row["tls_cert"]), opnsense.ALLOWED)
    except RemoteError as exc:
        _record_failure(conn, row, now, opnsense.error_text(exc, key, secret))
        return
    try:
        try:
            snaps = db.get_snapshots(conn, host)
            for name, src in opnsense.SOURCES.items():
                prev = snaps.get(name)
                if not opnsense.due(now, prev.taken_at if prev else None, src.tier, row["interval"]):
                    continue
                try:
                    data = await opnsense.read_source(rest, src)
                    results[name] = (True, None, devices.remember(prev.data if prev else None, data, now) if name in opnsense.DEVICES else data)
                except RemoteError as exc:
                    if exc.kind in ("auth", "tls") or (exc.kind == "unreachable" and not any(r[0] for r in results.values())):
                        raise
                    if exc.kind == "forbidden":
                        results[name] = (False, f"Needs privilege {src.privilege}", opnsense.forbidden_data(src))
                    elif exc.kind == "missing" and src.optional:
                        results[name] = (True, None, opnsense.not_installed_data(src))
                    else:
                        results[name] = (False, opnsense.error_text(exc, key, secret), None)
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    results[name] = (False, f"Unexpected reply: {type(exc).__name__}", None)
            await read_crowdsec(conn, cfg, row, net, now, results, snaps)
        finally:
            await rest.aclose()
    except RemoteError as exc:
        current = store.get(conn, host)
        if current is not None and current["enabled"]:
            _record_failure(conn, current, now, opnsense.error_text(exc, key, secret))
        return
    except Exception as exc:  # a bug here must not stop the other systems
        log.exception("Reading %s failed", host)
        current = store.get(conn, host)
        if current is not None:
            _record_failure(conn, current, now, f"Unexpected error: {type(exc).__name__}")
        return
    current = store.get(conn, host)
    if current is None or not current["enabled"]:   # removed or disabled while we waited
        return
    fw = results.get("opnsense_firmware")
    if fw and fw[0] and fw[2] and fw[2].get("available") is not False:
        old = db.get_snapshot(conn, host, "opnsense_firmware")
        was = (old.data or {}).get("pending_since") if old and old.data else None
        fw[2]["pending_since"] = (was or now) if fw[2].get("count") else None
    _add_traffic(conn, host, "opnsense_interfaces", results, now)
    for name, (ok, error, data) in results.items():
        _put_source(conn, host, name, now, ok, error, data)
    snaps = db.get_snapshots(conn, host)
    if "opnsense_system" in results and results["opnsense_system"][0] and results["opnsense_system"][2].get("memory"):
        system = results["opnsense_system"][2]
        db.add_metrics(conn, host, now, {"cpu.percent": (system.get("cpu") or {}).get("percent"), "mem.percent": system["memory"].get("percent"),
                                         **{f"disk.{d['mount']}.percent": d["percent"] for d in system["disks"] if d["type"] not in ("tmpfs", "devfs", "msdosfs") and d["mount"]}})
    fwd = snaps.get("opnsense_firmware")
    version = fwd.data.get("version") if fwd and fwd.data and fwd.data.get("available") is not False else None
    _record_success(conn, current, now, {"version": version}, cfg)


async def poll_unifi(conn, cfg: Config, row, net: Net, now: float) -> None:
    """One poll of one UniFi controller. Never raises. A source the key's admin may not read stores why and the rest go on;
    a refused key, a TLS failure or a controller that can't be reached at all ends the poll."""
    host = row["id"]
    key = store.read_key(cfg.data_dir, host)
    if key is None:
        if store.get(conn, host) is not None:
            _record_failure(conn, row, now, "The API key file is missing or unreadable. Edit the system and enter the key again.")
        return
    try:
        rest = unifi.make_rest(row["url"], key, net.http(row["tls"], row["tls_cert"]))
    except RemoteError as exc:
        _record_failure(conn, row, now, unifi.error_text(exc, key))
        return
    try:
        try:
            results = await unifi.read_all(rest, db.get_snapshots(conn, host), now, row["interval"])
        finally:
            await rest.aclose()
    except RemoteError as exc:
        current = store.get(conn, host)
        if current is not None and current["enabled"]:
            _record_failure(conn, current, now, unifi.error_text(exc, key))
        return
    except Exception as exc:  # a bug here must not stop the other systems
        log.exception("Reading %s failed", host)
        current = store.get(conn, host)
        if current is not None:
            _record_failure(conn, current, now, f"Unexpected error: {type(exc).__name__}")
        return
    current = store.get(conn, host)
    if current is None or not current["enabled"]:   # removed or disabled while we waited
        return
    for name, (ok, error, data) in results.items():
        _put_source(conn, host, name, now, ok, error, data)
    info = db.get_snapshot(conn, host, "unifi_info")
    version = info.data.get("version") if info and info.data and info.data.get("available") is not False else None
    _record_success(conn, current, now, {"version": version}, cfg)


async def poll_github(conn, cfg: Config, row, net: Net, now: float) -> None:
    """One read of the open Dependabot alerts of a GitHub system's repositories. Never raises. A repository that can't be read keeps its
    last alerts and becomes a finding; a refused or missing token is one at once (`github.token`), since nothing is checked without it."""
    host = row["id"]
    snap = db.get_snapshot(conn, host, github.SNAPSHOT)
    old = snap.data if snap and snap.data else None
    if old and (old.get("until") or 0) > now:       # GitHub asked for a pause
        return
    token = store.read_key(cfg.data_dir, host)
    data, refused, error = None, None, None
    if token is None:
        refused = "The token file is missing or unreadable. Edit the system and enter the token again."
    else:
        api = github.Api(token, net.http())
        try:
            data = await github.read_all(api, [r["repo"] for r in store.repos(row)], old, now)
        except RemoteError as exc:
            error = github.error_text(exc, token)
            refused = error if exc.kind == "auth" else None
        except Exception as exc:  # a bug here must not stop the other systems
            log.exception("Reading %s failed", host)
            error = f"Unexpected error: {type(exc).__name__}"
        finally:
            await api.aclose()
    current = store.get(conn, host)
    if current is None or not current["enabled"]:   # removed or disabled while we waited
        return
    if data is not None:
        # A repository edited in or out while the read ran is left to the next one, which the edit already asked for.
        states = [e["state"] for e in data["repos"].values()]
        if states and all(s == github.ERROR for s in states):       # GitHub gave errors only: nothing was read
            error = next(iter(data["repos"].values()))["error"]
            _put_source(conn, host, github.SNAPSHOT, now, False, error, data)
            _record_failure(conn, current, now, error)
            reconcile(conn, host, "github", now, cfg)
        else:
            _put_source(conn, host, github.SNAPSHOT, now, True, None, data)
            _record_success(conn, current, now, None, cfg)
        if current["repos"] != row["repos"]:
            conn.execute("UPDATE remotes SET last_poll=NULL WHERE id=?", (host,))
        return
    if refused:
        _put_source(conn, host, github.SNAPSHOT, now, False, refused, {**(old or {"repos": {}, "until": None}), "refused": refused})
        _record_failure(conn, current, now, refused, unreachable=False)
    else:
        _record_failure(conn, current, now, error)
    reconcile(conn, host, "github", now, cfg)


async def run_once(conn, cfg: Config, net: Net, now: float | None = None, slow: bool | None = None) -> int:
    """Poll every enabled system that is due. Returns how many were polled. `slow` True: only the kinds that take long (`SLOW_KINDS`), False:
    only the others, None: all."""
    now = time.time() if now is None else now
    todo = [r for r in store.all_rows(conn)
            if r["enabled"] and (slow is None or slow == (r["kind"] in SLOW_KINDS)) and (r["last_poll"] is None or now - r["last_poll"] >= r["interval"] - 1)]
    sem = asyncio.Semaphore(MAX_PARALLEL)

    async def one(row):
        async with sem:
            await poll_one(conn, cfg, row, net, now)

    await asyncio.gather(*(one(r) for r in todo))
    return len(todo)


async def loop(cfg: Config, conn, net: Net | None = None) -> None:
    net = net or Net()
    await asyncio.sleep(3)     # let the web server finish starting
    slow: asyncio.Task | None = None

    async def read_slow() -> None:
        try:
            await run_once(conn, cfg, net, slow=True)
        except Exception:
            log.exception("Remote chore failed")
    try:
        while True:
            try:
                # Read the settings afresh: switching reading on or off applies on this pass.
                if settings.effective(cfg, conn).remote.enabled:
                    await release.refresh(conn, net)       # once a day, public page, nothing about the server is sent
                    if slow is None or slow.done():
                        slow = asyncio.create_task(read_slow())
                    await run_once(conn, cfg, net, slow=False)
            except Exception:
                log.exception("Remote chore failed")
            await asyncio.sleep(5)
    finally:
        if slow is not None:
            slow.cancel()
