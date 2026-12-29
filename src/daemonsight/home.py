"""The owner's home address: what it is now, kept up to date on the hub.

`home.addresses` (Settings, Security checks) holds host names, addresses and ranges. An address or a range is used as it is.
A name is looked up over DNS over HTTPS, never with the system's resolver: inside a home network the same name often answers
with the router's private address (split DNS), and what fail2ban and CrowdSec on another machine see is the public one.

Two resolvers are asked, the second only when the first gives no usable answer. Both serve the same JSON (fields `Status`,
`Answer` with `type` and `data`):
  Cloudflare  https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/
  Google      https://developers.google.com/speed/public-dns/docs/doh/json
Neither page says what a missing name or a CNAME looks like. Read live on 2026-12-29: a missing name has no `Answer`, and a
CNAME is a type 5 row before the address rows. Status numbers are the DNS response codes (IANA "DNS RCODEs": 0 no error, 3 no
such name). Only the name is sent.

A private, loopback, carrier-NAT or documentation address in an answer is never taken as the home address. When a lookup
fails, the last good answer stays in use, and `home.lookup` opens after an hour of failures.

The hub sends the current addresses to each collector in the upload reply (`for_host`); the collector does the checking
(homeban.py), because a host that blocks this address can't be asked about it from here.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from urllib.parse import urlsplit

import httpx

from . import __version__, db, settings
from .config import Config
from .findings import Finding

log = logging.getLogger("daemonsight.home")

RESOLVERS = (("Cloudflare", "https://cloudflare-dns.com/dns-query"), ("Google", "https://dns.google/resolve"))
RECORDS = (("A", 1), ("AAAA", 28))
LOOKUP_EVERY = 600
RETRY_EVERY = 120
WARN_AFTER = 3600
STALE_AFTER = 1800          # the firewall and the name may disagree this long: a new address takes time to reach DNS
MAX_ITEMS = 20
MAX_ANSWERS = 16
MAX_BODY = 64 << 10
OLD_KEPT = 5
# The widest range taken, as for the never-ban list (remote/store.py).
MIN_PREFIX = {4: 16, 6: 48}
META = "home.state"
LINK = "/settings/security#home"
NAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$")


class LookupFailed(Exception):
    pass


# --- what the setting may hold ---------------------------------------------------------

def net_of(text: object):
    """The address or range as a network, or None. A scoped address (`%eth0`) is refused: a value that passes here goes into a
    command to paste, and a scope may hold any text."""
    try:
        return None if "%" in str(text) else ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None


def is_public(net) -> bool:
    return net.network_address.is_global and net.broadcast_address.is_global and not net.is_multicast


def clean_item(raw: str) -> str:
    """One entry: a public address, a public range, or a host name. Raises ValueError."""
    item = raw.strip().lower().rstrip(".")
    net = net_of(item)
    if net is not None:
        if not is_public(net):
            raise ValueError(f"{item} is not a public address. Enter the address the internet sees, or a host name for it.")
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise ValueError(f"{item} is too wide. Use /{MIN_PREFIX[net.version]} or narrower.")
        return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    if not NAME_RE.match(item):
        raise ValueError(f"{raw.strip()[:60]} is not a host name, an address or a range (home.example.com, 203.0.113.7, 2001:db8::/56).")
    return item


def clean_items(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        if line.strip():
            item = clean_item(line)
            if item not in out:
                out.append(item)
    if len(out) > MAX_ITEMS:
        raise ValueError(f"At most {MAX_ITEMS} entries.")
    return out


def names_in(items: list[str]) -> list[str]:
    return [i for i in items if net_of(i) is None]


def covers(value: object, address: object) -> bool:
    """Whether two addresses or ranges share any address."""
    a, b = net_of(value), net_of(address)
    return a is not None and b is not None and a.version == b.version and a.overlaps(b)


# --- looking a name up ------------------------------------------------------------------

async def _ask(client: httpx.AsyncClient, url: str, name: str, kind: str) -> dict:
    body = bytearray()
    async with client.stream("GET", url, params={"name": name, "type": kind}, headers={"Accept": "application/dns-json"}) as r:
        if r.status_code != 200:
            raise LookupFailed(f"HTTP {r.status_code}")
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > MAX_BODY:
                raise LookupFailed("the answer is too large")
    data = json.loads(bytes(body))
    if not isinstance(data, dict) or not isinstance(data.get("Status"), int):
        raise LookupFailed("the answer is not in the expected form")
    return data


async def _resolve_with(client: httpx.AsyncClient, url: str, name: str) -> list[str]:
    found, refused = [], []
    for kind, number in RECORDS:
        data = await _ask(client, url, name, kind)
        if data["Status"] == 3:
            raise LookupFailed("the name does not exist")
        if data["Status"] != 0:
            raise LookupFailed(f"DNS error {data['Status']}")
        for a in (data.get("Answer") if isinstance(data.get("Answer"), list) else [])[:50]:
            if not isinstance(a, dict) or a.get("type") != number:
                continue
            net = net_of(a.get("data"))
            if net is None or net.prefixlen != net.max_prefixlen:
                continue
            (found if is_public(net) else refused).append(str(net.network_address))
    if not found:
        raise LookupFailed("it has only a private address" if refused else "it has no address")
    return sorted(set(found))[:MAX_ANSWERS]


async def resolve(client: httpx.AsyncClient, name: str) -> list[str]:
    """The public addresses of a name. Raises LookupFailed with what each resolver said."""
    said = []
    for who, url in RESOLVERS:
        try:
            return await _resolve_with(client, url, name)
        except LookupFailed as exc:
            said.append(f"{who}: {exc}")
        except httpx.TimeoutException:
            said.append(f"{who}: timed out")
        except (httpx.HTTPError, ValueError) as exc:
            said.append(f"{who}: {type(exc).__name__}")
    raise LookupFailed("; ".join(said))


def http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=httpx.Timeout(10.0), follow_redirects=False, trust_env=False,
                             headers={"User-Agent": f"DaemonSight/{__version__}"})


# --- what is known ----------------------------------------------------------------------

def load(conn) -> dict:
    """{"names": {name: {"addresses", "ok_at", "tried_at", "failing_since", "error"}}, "old": [address], "stale_since", "own": [channel names]}"""
    try:
        state = json.loads(db.get_meta(conn, META) or "{}")
    except ValueError:
        state = {}
    if not isinstance(state, dict):
        state = {}
    state.setdefault("names", {})
    state.setdefault("old", [])
    return state


def current(items: list[str], state: dict) -> dict:
    """What the collectors check for: every address and range, the addresses of each name, and the ones a name had before."""
    names = {n: list((state["names"].get(n) or {}).get("addresses") or []) for n in names_in(items)}
    addresses = [i for i in items if net_of(i) is not None]
    for found in names.values():
        addresses += [a for a in found if a not in addresses]
    old = [a for a in state["old"] if not any(covers(a, x) for x in addresses)]
    return {"addresses": addresses, "names": names, "old": old}


def is_remote(address: str | None, home: dict) -> bool:
    """Whether an upload came over the internet from somewhere else than home: the hosts a ban of the home address cuts off."""
    net = net_of(address or "")
    return net is not None and is_public(net) and not any(covers(address, a) for a in home["addresses"])


def for_host(conn, cfg: Config, address: str | None) -> dict:
    """The `home` field of an upload reply."""
    now = current(settings.effective(cfg, conn).home.addresses, load(conn))
    return {**now, "remote": is_remote(address, now)}


# --- the chore --------------------------------------------------------------------------

def _hours(seconds: float) -> str:
    h = int(seconds // 3600)
    return f"{h} hour{'' if h == 1 else 's'}" if h else f"{max(int(seconds // 60), 1)} minutes"


def wan_addresses(conn) -> list[tuple[str, str]]:
    """(firewall, public address) for each internet-facing interface of the OPNsense systems the hub reads."""
    from .remote import opnsense_rules, roles
    out = []
    for r in conn.execute("SELECT id FROM remotes WHERE kind = 'opnsense' AND enabled = 1 ORDER BY id").fetchall():
        snap = db.get_snapshot(conn, r["id"], "opnsense_interfaces")
        if snap is None or not snap.ok or not snap.data or snap.data.get("available") is False:
            continue
        rl = opnsense_rules.interface_roles({"interfaces": snap.data}, roles.load_overrides(conn, r["id"]))
        for i in snap.data.get("interfaces", []):
            if (rl.get(i.get("id") or "") or {}).get("role") != "wan":
                continue
            for a in i.get("addresses", []):
                try:
                    ip = ipaddress.ip_interface(str(a).split("%")[0]).ip
                except ValueError:
                    continue
                if ip.is_global:
                    out.append((r["id"], str(ip)))
    return out


def stale(home: dict, wan: list[tuple[str, str]]) -> dict | None:
    """The firewall's own public address when no home entry covers it, although a name answers with that kind of address."""
    for version in (4, 6):
        named = [(n, a) for n, found in home["names"].items() for a in found if net_of(a).version == version]
        own = [(fw, a) for fw, a in wan if net_of(a).version == version]
        if named and own and not any(covers(a, h) for _fw, a in own for h in home["addresses"]):
            return {"firewall": own[0][0], "address": own[0][1], "name": named[0][0], "says": named[0][1]}
    return None


def evaluate(items: list[str], state: dict, now: float) -> list[Finding]:
    out = []
    for name in names_in(items):
        s = state["names"].get(name) or {}
        since = s.get("failing_since")
        if since is None or now - since < WARN_AFTER:
            continue
        kept = s.get("addresses") or []
        using = (f"The last good answer, {', '.join(kept)}, is still used, and may be out of date." if kept else
                 "It has never been answered, so no host is checked for it.")
        out.append(Finding("home.lookup", name, "medium", f"Can't look up your home address {name}",
                           f"Lookups have failed for {_hours(now - since)}: {s.get('error') or 'no answer'}. {using}", LINK,
                           basis=name, howto="Check that the name still exists and that your dynamic DNS updater runs\n"
                           "Check that the hub can reach cloudflare-dns.com and dns.google over HTTPS\n"
                           "If the name is no longer used, change Home addresses under Settings, Security checks"))
    s = state.get("stale")
    if s and now - s["since"] >= STALE_AFTER:
        out.append(Finding("home.dns_stale", "dns", "medium", f"{s['name']} doesn't match your firewall's address",
                           f"{s['firewall']} has the public address {s['address']}, but {s['name']} answers {s['says']}. Hosts "
                           "are being checked for the wrong address, and anything else that uses the name goes there too.", LINK,
                           basis=f"{s['name']}|{s['address']}|{s['says']}",
                           howto="Check the dynamic DNS updater for this name\nThis goes away once the name answers with the firewall's address"))
    for name in state.get("own") or []:
        out.append(Finding("home.cutoff_channel", name, "medium", f"{name} can't warn you when a host is cut off",
                           "Hosts may use this channel when they can't reach the hub, but its server is at your home address. A host "
                           "that blocks your home can't reach it either.", "/settings/notifications#notify-channels", basis=name,
                           howto="Let hosts use a channel that is not hosted at home, such as Slack, Discord or ntfy.sh"))
    return out


def _carrier(conn) -> str | None:
    """The host the hub's own findings about the home address are shown on: the firewall, else the first collector."""
    r = conn.execute("SELECT id FROM remotes WHERE kind = 'opnsense' AND enabled = 1 ORDER BY id LIMIT 1").fetchone() \
        or conn.execute("SELECT id FROM hosts WHERE kind IS NULL ORDER BY id LIMIT 1").fetchone()
    return r["id"] if r else None


class Chore:
    def __init__(self, cfg: Config, conn, client: httpx.AsyncClient | None = None):
        self.base, self.conn, self.client = cfg, conn, client

    async def _lookup(self, client, names: list[str], state: dict, now: float) -> None:
        for name in names:
            s = state["names"].setdefault(name, {})
            wait = RETRY_EVERY if s.get("failing_since") is not None else LOOKUP_EVERY
            if 0 <= now - s.get("tried_at", 0) < wait:
                continue
            s["tried_at"] = now
            try:
                found = await resolve(client, name)
            except LookupFailed as exc:
                if s.get("failing_since") is None:
                    s["failing_since"] = now
                    log.warning("Looking up a home address failed: %s", exc)
                s["error"] = str(exc)[:300]
                continue
            gone = [a for a in s.get("addresses") or [] if a not in found]
            if gone:
                state["old"] = (gone + [a for a in state["old"] if a not in gone])[:OLD_KEPT]
                db.add_event(self.conn, db.HUB_HOST, now, "home_address", f"Home address changed: {name}",
                             detail=f"{', '.join(gone)} → {', '.join(found)}")
            s.update(addresses=found, ok_at=now, failing_since=None, error=None)
        state["old"] = [a for a in state["old"] if not any(a in (state["names"].get(n) or {}).get("addresses", []) for n in names)]

    async def _channels_at_home(self, client, home: dict, state: dict, now: float) -> list[str]:
        """The channels hosts may use themselves whose server is at the home address (an Ntfy at home)."""
        from .notify import channels
        seen = state.setdefault("servers", {})
        out, used = [], set()
        for ch in channels.all_channels(self.conn):
            if ch["kind"] != "ntfy" or not ch["host_use"]:
                continue
            host = urlsplit(ch["config"].get("server", "")).hostname or ""
            used.add(host)
            net = net_of(host)
            if net is not None:
                found = [host]
            else:
                s = seen.setdefault(host, {})
                if not 0 <= now - s.get("tried_at", 0) < LOOKUP_EVERY:
                    s["tried_at"] = now
                    try:
                        s["addresses"] = await resolve(client, host)
                    except LookupFailed:
                        pass                      # the last good answer stands
                found = s.get("addresses") or []
            if any(covers(a, h) for a in found for h in home["addresses"]):
                out.append(ch["name"])
        state["servers"] = {k: v for k, v in seen.items() if k in used}
        return out

    async def run_once(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        items = settings.effective(self.base, self.conn).home.addresses
        state = load(self.conn)
        if items:
            names = names_in(items)
            own = self.client is None
            client = self.client or http_client()
            try:
                await self._lookup(client, names, state, now)
                state["own"] = await self._channels_at_home(client, current(items, state), state, now)
            finally:
                if own:
                    await client.aclose()
            state["names"] = {n: state["names"][n] for n in names}
            found = stale(current(items, state), wan_addresses(self.conn))
            before = state.get("stale")
            state["stale"] = {**found, "since": before["since"] if before else now} if found else None
        else:
            state = {"names": {}, "old": []}
        db.set_meta(self.conn, {META: json.dumps(state, separators=(",", ":"))})
        self.report(evaluate(items, state, now), now)

    def report(self, findings: list[Finding], now: float) -> None:
        carrier = _carrier(self.conn)
        hosts = {r["host"] for r in self.conn.execute("SELECT DISTINCT host FROM findings WHERE rule LIKE 'home.%' AND resolved_at IS NULL")}
        for host in sorted(hosts | ({carrier} if carrier else set())):
            for change, f in db.reconcile_findings(self.conn, host, now, findings if host == carrier else [], only_prefix="home."):
                if change == "opened":
                    db.add_event(self.conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail, link=f.link)
                else:
                    db.add_event(self.conn, host, now, "finding_resolved", f"Resolved: {f['title']}", link=f["link"])


async def loop(cfg: Config, conn, client: httpx.AsyncClient | None = None) -> None:
    chore = Chore(cfg, conn, client)
    await asyncio.sleep(3)
    while True:
        try:
            await chore.run_once()
        except Exception:
            log.exception("The home address check failed")
        await asyncio.sleep(60)
