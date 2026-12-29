"""CrowdSec on this host: is one of the owner's home addresses banned, and is it on an allowlist?

Two readers, because neither shows everything (CrowdSec 1.8.3 and its firewall bouncer, read from their source):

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
import os
import re
import shutil
import time
from datetime import datetime, timezone

from ...home import covers, net_of
from . import Source, SourceUnavailable

LIST_EVERY = 300
COMMAND_TIMEOUT = 20
MAX_OUTPUT = 8 << 20
MAX_BANS = 50
MAX_ALLOW = 500
_PART = re.compile(r"(\d+(?:\.\d+)?)(ms|us|µs|ns|h|m|s)")
_UNIT = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001, "us": 0.0, "µs": 0.0, "ns": 0.0}


class CommandFailed(Exception):
    pass


async def run(*argv: str) -> tuple[int, str, str]:
    """(exit code, stdout, stderr). The process is killed when it takes too long, prints too much, or this read is cancelled."""
    proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, env={**os.environ, "LC_ALL": "C"})

    async def read(stream, limit: int) -> bytes:
        out = bytearray()
        while chunk := await stream.read(65536):
            out += chunk
            if len(out) > limit:
                raise CommandFailed("it printed too much")
        return bytes(out)

    try:
        async with asyncio.timeout(COMMAND_TIMEOUT):
            out, err = await asyncio.gather(read(proc.stdout, MAX_OUTPUT), read(proc.stderr, 1 << 20))
            await proc.wait()
    except TimeoutError:
        raise CommandFailed("it took too long") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def seconds(duration: object) -> float | None:
    """A Go duration ("3h59m12s", "-1h2m") in seconds."""
    text = str(duration or "")
    parts = _PART.findall(text)
    if not parts or "".join(a + b for a, b in parts) != text.lstrip("-"):
        return None
    total = sum(float(n) * _UNIT[u] for n, u in parts)
    return -total if text.startswith("-") else total


def parse_decisions(text: str, now: float) -> list[dict]:
    """`cscli decisions list -o json`: a list of alerts, each with its decisions."""
    data = json.loads(text or "[]")
    if data is None:
        return []
    if not isinstance(data, list):
        raise CommandFailed("the ban list is not in the expected form")
    out = []
    for alert in data:
        for d in (alert.get("decisions") or []) if isinstance(alert, dict) else []:
            if not isinstance(d, dict) or d.get("simulated") is True or net_of(d.get("value")) is None:
                continue
            left = seconds(d.get("duration"))
            if left is not None and left <= 0:
                continue
            out.append({"value": str(d["value"]), "type": str(d.get("type") or "")[:40], "origin": str(d.get("origin") or "")[:80],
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
            until = None
            try:
                when = datetime.fromisoformat(str(i.get("expiration") or "").replace("Z", "+00:00"))
                when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
                until = when.timestamp() if when.year > 1970 else None      # Go's zero time means "never"
            except (ValueError, OverflowError):
                pass
            items.append({"value": str(i["value"]), "until": until})
        out.append({"name": str(lst.get("name") or "")[:100], "console": lst.get("console_managed") is True, "items": items})
    return out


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

    def restore(self, data: dict | None) -> None:
        """After a restart, carry on from the last snapshot: a ban must not look ended because the first read failed."""
        if data and data.get("available") is not False:
            self._bans = list(data.get("bans") or [])
            self._allow = data.get("allowlists")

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
        blocked, nft_error = None, None
        try:
            blocked = await self._blocked(addresses) if addresses else []
        except (CommandFailed, ValueError, KeyError, OSError) as exc:
            nft_error = str(exc)[:200]
        asked = (tuple(addresses), json.dumps(blocked))
        if addresses and (asked != self._asked or not 0 <= now - self._listed_at < LIST_EVERY or self._error):
            try:
                await self._list(addresses, now)
                self._error, self._fails = None, 0
            except (CommandFailed, ValueError, OSError) as exc:
                self._error, self._fails = str(exc)[:300], self._fails + 1
            self._asked, self._listed_at = asked, now
        # A ban that could not be read again stands until its own end.
        self._bans = [b for b in self._bans if b["until"] is None or b["until"] > now] if addresses else []
        return {"checked": addresses, "bans": self._bans, "blocked": blocked, "allowlists": self._allow,
                "error": self._error or nft_error, "fails": self._fails}
