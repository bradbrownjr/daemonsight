"""CrowdSec on this host: its bans, whether anything enforces them, and whether one of the owner's home addresses is banned.

Is it working? CrowdSec only decides; a bouncer blocks. So this reads the state of `crowdsec.service` and of the firewall bouncer's
service, and `cscli bouncers list`, whose `last_pull` says when each bouncer last asked for the bans (moved at most once a minute:
pkg/apiserver/controllers/v1/decisions.go). That list needs the Local API's own database: on a machine that sends its alerts to a
Local API elsewhere, cscli says "local API is disabled" and the bouncers are unknown here, not missing.

For the home address, two readers, because neither shows everything (CrowdSec 1.8.3 and its firewall bouncer, read from their source):

* `nft get element` against the bouncer's sets says whether the firewall blocks an address now. The bouncer keeps one set per
  origin, `crowdsec-blacklists-<origin>` (cs-firewall-bouncer pkg/nftables), so the set's name says where the ban came from.
  It is cheap, so it runs on every pass.
* `cscli decisions list --ip X -o json` gives the scenario, the end and the id. Without `--all` it leaves out the bans that
  come from CrowdSec's shared blocklist or a subscribed list, and with `--all` the reply holds the whole list
  (pkg/database/alerts.go loads every decision of a matching alert), so `--all` is never used and those bans are seen only in
  the sets. It runs every few minutes, and at once when the sets' answer changes.

A ban on a range is not always enforced: for a decision on 192.0.2.0/24 this bouncer adds only 192.0.2.0 to its set
(`normalizedDecisions` drops the prefix length). So "banned" and "blocked by the firewall" are kept apart.

`cscli` runs as root with the host's own configuration, and only its `list` commands are used. The JSON was checked against the
source and CrowdSec's own tests (test/bats/90_decisions.bats, cscli-allowlists.bats), not yet against a live install.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import time
from datetime import datetime, timezone

from ...home import covers, net_of
from . import Source, SourceUnavailable
from .service import CommandFailed, Watch, run

log = logging.getLogger("daemonsight.crowdsec")

LIST_EVERY = 300
LIST_BUDGET = 40                # seconds for all of one pass's cscli commands: the runner gives the whole read 60
MAX_BANS = 50
LIST_LIMIT = 1000               # alerts asked for (cscli's own default is 100)
MAX_LISTED = 500                # bans kept for the page; the count is of all that were read
BOUNCER_IDLE = 3600             # a bouncer that hasn't asked for this long isn't working: `cscli bouncers prune` uses the same 60 minutes
NOT_LOCAL = "local API is disabled"
MAX_ALLOW = 500
_PART = re.compile(r"(\d+(?:\.\d+)?)(ms|us|µs|ns|h|m|s)")
_UNIT = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001, "us": 0.0, "µs": 0.0, "ns": 0.0}


def seconds(duration: object) -> float | None:
    """A Go duration ("3h59m12s", "-1h2m") in seconds."""
    text = str(duration or "")
    parts = _PART.findall(text)
    if not parts or "".join(a + b for a, b in parts) != text.lstrip("-"):
        return None
    total = sum(float(n) * _UNIT[u] for n, u in parts)
    return -total if text.startswith("-") else total


def parse_decisions(text: str, now: float, any_scope: bool = False) -> list[dict]:
    """`cscli decisions list -o json`: a list of alerts, each with its decisions. `any_scope` keeps bans that aren't of an address
    or a range (a country, an AS number)."""
    data = json.loads(text or "[]")
    if data is None:
        return []
    if not isinstance(data, list):
        raise CommandFailed("the ban list is not in the expected form")
    out = []
    for alert in data:
        for d in (alert.get("decisions") or []) if isinstance(alert, dict) else []:
            if not isinstance(d, dict) or d.get("simulated") is True or not d.get("value"):
                continue
            if net_of(d["value"]) is None and not any_scope:
                continue
            left = seconds(d.get("duration"))
            if left is not None and left <= 0:
                continue
            out.append({"value": str(d["value"])[:100], "type": str(d.get("type") or "")[:40], "origin": str(d.get("origin") or "")[:80],
                        "scenario": str(d.get("scenario") or "")[:200], "until": now + left if left is not None else None})
    return out


def parse_allowlists(text: str) -> list[dict]:
    """`cscli allowlists list -o json`: [{"name", "console_managed", "items": [{"value", "expiration"}]}]."""
    data = json.loads(text or "[]")
    if data is None:
        return []
    if not isinstance(data, list):
        raise CommandFailed("the allowlists are not in the expected form")
    out = []
    for lst in data:
        if not isinstance(lst, dict):
            continue
        items = []
        for i in (lst.get("items") or [])[:MAX_ALLOW]:
            if not isinstance(i, dict) or net_of(i.get("value")) is None:
                continue
            items.append({"value": str(i["value"]), "until": _when(i.get("expiration"))})      # Go's zero time means "never"
        out.append({"name": str(lst.get("name") or "")[:100], "console": lst.get("console_managed") is True, "items": items})
    return out


def _when(text: object) -> float | None:
    try:
        when = datetime.fromisoformat(str(text or "").replace("Z", "+00:00"))
        return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp() if when.year > 1970 else None
    except (ValueError, OverflowError):
        return None


def parse_bouncers(text: str) -> list[dict]:
    """`cscli bouncers list -o json` (cmd/crowdsec-cli/clibouncer/bouncers.go). `last_pull` is null until the first pull."""
    data = json.loads(text or "[]")
    if data is None:
        return []
    if not isinstance(data, list) or not all(isinstance(b, dict) for b in data):
        raise CommandFailed("the bouncers are not in the expected form")
    return [{"name": str(b.get("name") or "")[:100], "type": str(b.get("type") or "")[:100], "ip": str(b.get("ip_address") or "")[:60],
             "version": str(b.get("version") or "")[:60], "revoked": b.get("revoked") is True, "last_pull": _when(b.get("last_pull"))}
            for b in data[:100]]


def enforces(bouncer: dict, now: float) -> bool:
    """It asked for the bans lately and may have them. A key DaemonSight itself reads with blocks nothing."""
    return not bouncer["revoked"] and "daemonsight" not in (bouncer["name"] + bouncer["type"]).lower() \
        and bouncer["last_pull"] is not None and now - bouncer["last_pull"] <= BOUNCER_IDLE


class CrowdsecSource(Source):
    name = "crowdsec"

    def __init__(self, interval: int = 60, cscli: str = "cscli", nft: str = "nft"):
        self.interval = interval
        self.cscli, self.nft = cscli, nft
        self.home: dict | None = None           # set by the collector before each read (homeban.load)
        self._listed_at = 0.0
        self._asked: tuple = ()
        self._bans: list[dict] = []
        self._allow: list[dict] | None = None
        self._error: str | None = None
        self._fails = 0
        self.service, self.bouncer = Watch("crowdsec.service"), Watch("crowdsec-firewall-bouncer.service")
        self._all: dict = {"rows": [], "count": 0, "more": False}
        self._all_at: float | None = None
        self._bouncers: list[dict] | None = None
        self._remote_api = False
        self._list_error: str | None = None
        self._list_fails = 0
        self._health_at = 0.0
        self._health_asked: tuple = ()
        self._unguarded_since: float | None = None      # CrowdSec runs and no bouncer asks it for bans
        self._table_in: str | None = None               # the run of the bouncer's service in which its nftables table was seen
        self._table_gone: float | None = None

    def restore(self, data: dict | None) -> None:
        """After a restart, carry on from the last snapshot: a ban must not look ended because the first read failed."""
        if data and data.get("available") is not False:
            self._bans = list(data.get("bans") or [])
            self._allow = data.get("allowlists")
            self.service.restore(data.get("service"))
            self.bouncer.restore(data.get("firewall_bouncer"))
            self._all = data.get("all") or self._all
            self._all_at, self._bouncers = data.get("listed_at"), data.get("bouncers")
            self._unguarded_since = data.get("unguarded_since")
            self._table_in, self._table_gone = data.get("table_in"), data.get("table_gone")

    async def _blocked(self, addresses: list[str]) -> list[dict] | None:
        """[{"value", "origin"}] for the home addresses in the bouncer's firewall sets; None when there are no such sets."""
        nft = shutil.which(self.nft)
        if nft is None:
            return None
        code, out, _err = await run(nft, "-j", "-t", "list", "sets")
        if code != 0:
            return None
        sets = [s["set"] for s in json.loads(out).get("nftables", []) if isinstance(s, dict) and isinstance(s.get("set"), dict)]
        sets = [s for s in sets if "crowdsec" in str(s.get("name")) and s.get("type") in ("ipv4_addr", "ipv6_addr")]
        if not sets:
            return None
        found = []
        for a in addresses:
            net = net_of(a)
            if net is None or net.prefixlen != net.max_prefixlen:
                continue                        # a set can be asked about one address, not about a range
            for s in sets:
                if s["type"] != f"ipv{net.version}_addr":
                    continue
                code, _out, err = await run(nft, "get", "element", s["family"], s["table"], s["name"], f"{{ {a} }}")
                if code == 0:
                    found.append({"value": a, "origin": re.sub(r"^crowdsec6?-blacklists-?", "", s["name"])})
                elif "No such file or directory" not in err:
                    raise CommandFailed("nft could not read the bouncer's sets")
        return found

    async def _cscli(self, *argv: str) -> str:
        code, out, err = await run(shutil.which(self.cscli) or self.cscli, *argv, "-o", "json")
        if code != 0:
            line = next((x.strip() for x in reversed(err.splitlines()) if x.strip()), f"exit code {code}")
            raise CommandFailed(f"cscli {argv[0]} {argv[1]}: {line[:200]}")
        return out

    async def _health(self, now: float) -> None:
        """Every current ban of this CrowdSec's own, and its bouncers."""
        bans: dict[tuple, dict] = {}
        text = await self._cscli("decisions", "list", "--limit", str(LIST_LIMIT))
        for b in parse_decisions(text, now, any_scope=True):
            old = bans.get((b["value"], b["type"]))
            if old is None or (b["until"] or 0) > (old["until"] or 0):
                bans[(b["value"], b["type"])] = b
        rows = sorted(bans.values(), key=lambda b: -(b["until"] or 0))
        self._all, self._all_at = {"rows": rows[:MAX_LISTED], "count": len(rows), "more": len(json.loads(text or "[]") or []) >= LIST_LIMIT}, now
        try:
            self._bouncers, self._remote_api = parse_bouncers(await self._cscli("bouncers", "list")), False
        except CommandFailed as exc:
            if NOT_LOCAL not in str(exc):
                raise
            self._bouncers, self._remote_api = None, True

    async def _table(self, bouncer: dict | None, now: float) -> None:
        """Is the bouncer's nftables table still there? It is made when the bouncer starts, so one that was seen and has gone while
        the same process runs was wiped by something else (`nft flush ruleset`, a restart of nftables.service)."""
        nft = shutil.which(self.nft)
        if bouncer is None or not bouncer["up"] or nft is None:
            self._table_in = self._table_gone = None
            return
        code, out, _err = await run(nft, "-j", "list", "tables")
        if code != 0:
            return
        if any("crowdsec" in str((t.get("table") or {}).get("name")) for t in json.loads(out).get("nftables", []) if isinstance(t, dict)):
            self._table_in, self._table_gone = bouncer["entered"], None
        elif self._table_in == bouncer["entered"]:
            self._table_gone = self._table_gone or now
        else:                                   # never seen in this run: iptables, ipset or a table with another name
            self._table_in = self._table_gone = None

    async def _list(self, addresses: list[str], now: float) -> None:
        bans: dict[tuple, dict] = {}
        for a in addresses:
            flag = "--range" if "/" in a else "--ip"
            asks = [(flag, a)] + ([(flag, a, "--contained")] if "/" in a else [])
            for ask in asks:
                for b in parse_decisions(await self._cscli("decisions", "list", *ask), now):
                    if b["type"] == "ban" and covers(b["value"], a):
                        bans[(b["value"], b["scenario"])] = b
        allow = parse_allowlists(await self._cscli("allowlists", "list"))
        self._bans, self._allow = list(bans.values())[:MAX_BANS], allow

    async def collect(self) -> dict:
        if shutil.which(self.cscli) is None:
            raise SourceUnavailable("CrowdSec is not installed here.")
        now = time.time()
        addresses = list((self.home or {}).get("addresses") or [])
        service, firewall = await self.service.read(now), await self.bouncer.read(now)
        blocked, nft_error = None, None
        try:
            blocked = await self._blocked(addresses) if addresses else []
        except (CommandFailed, ValueError, KeyError, OSError) as exc:
            nft_error = str(exc)[:200]
        try:
            await self._table(firewall, now)
        except (CommandFailed, ValueError, AttributeError, OSError) as exc:
            log.warning("could not look for the bouncer's nftables table: %s", exc)
        asked = (tuple(addresses), json.dumps(blocked))
        states = (service and service["up"], firewall and firewall["up"])
        due = [asked != self._asked or not 0 <= now - self._listed_at < LIST_EVERY or self._error,
               states != self._health_asked or not 0 <= now - self._health_at < LIST_EVERY or self._list_error]
        try:
            async with asyncio.timeout(LIST_BUDGET):
                if addresses and due[0]:
                    self._asked, self._listed_at = asked, now
                    try:
                        await self._list(addresses, now)
                        self._error, self._fails = None, 0
                    except (CommandFailed, ValueError, OSError) as exc:
                        self._error, self._fails = str(exc)[:300], self._fails + 1
                if due[1]:
                    self._health_asked, self._health_at = states, now
                    try:
                        await self._health(now)
                        self._list_error, self._list_fails = None, 0
                    except (CommandFailed, ValueError, OSError) as exc:
                        self._list_error, self._list_fails = str(exc)[:300], self._list_fails + 1
        except TimeoutError:
            self._list_error, self._list_fails = "cscli took too long", self._list_fails + 1
            if addresses and due[0]:
                self._error, self._fails = self._list_error, self._fails + 1
        # A ban that could not be read again stands until its own end.
        self._bans = [b for b in self._bans if b["until"] is None or b["until"] > now] if addresses else []
        rows = [b for b in self._all["rows"] if b["until"] is None or b["until"] > now]
        self._all = {**self._all, "rows": rows, "count": self._all["count"] - len(self._all["rows"]) + len(rows)}
        down = service is not None and not service["up"]
        if self._bouncers is None or down or any(enforces(b, now) for b in self._bouncers):
            self._unguarded_since = None
        elif not self._list_error:
            self._unguarded_since = min(self._unguarded_since or now, now)
        return {"checked": addresses, "bans": self._bans, "blocked": blocked, "allowlists": self._allow,
                "error": self._error or nft_error, "fails": self._fails,
                "service": service, "firewall_bouncer": firewall, "bouncers": self._bouncers, "remote_api": self._remote_api,
                "all": self._all, "listed_at": self._all_at, "list_error": self._list_error, "list_fails": self._list_fails,
                "unguarded_since": self._unguarded_since, "table_in": self._table_in, "table_gone": self._table_gone}
