"""NIST's dates for encryption: which algorithm is fine, which is to be replaced and by when.

NIST publishes them on "Cryptographic Algorithm Transitions" (https://csrc.nist.gov/projects/crypto-transitions/timelines), which supersedes the
dates in SP 800-131A and IR 8547, and offers the same as JSON. Once a week the hub asks for that file:

  https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json

It is data only. It is fetched with a conditional GET over HTTPS from that host (a redirect elsewhere is refused), capped at 2 MB, and cut down
to the algorithms used here (`trim`). It is accepted only when every question below still has an answer in it; otherwise what is in force stays,
and the reason is shown on the page. A copy of the file of 2026-12-29 comes with DaemonSight, so a hub without internet access has dates too.
Kept in <data_dir>/nist/{table,state}.json.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from .cve.feeds import USER_AGENT

log = logging.getLogger("daemonsight.nist")

HOST = "csrc.nist.gov"
URL = f"https://{HOST}/csrc/media/Projects/crypto-transitions/data/crypto-status.json"
PAGE = f"https://{HOST}/projects/crypto-transitions/timelines"
BUNDLED = Path(__file__).parent / "data" / "nist.json"
MAX_BYTES = 2 << 20
EVERY, RETRY = 7 * 86400, 6 * 3600
MAX_HOPS = 3
STATUSES = ("acceptable", "deprecated", "disallowed", "legacy-use")
# What a name used here is in NIST's file: (record, use, parameter, value). Curve25519 isn't listed by name. Its group is 253 bits, and NIST's text gives
# curves "with subgroup orders from 224 bits to 383 bits long" the dates of P-256, so it takes those.
ASK = {
    "sign P-256": ("ecdsa", "sign", "curve", "P-256"), "sign P-384": ("ecdsa", "sign", "curve", "P-384"), "sign P-521": ("ecdsa", "sign", "curve", "P-521"),
    "sign Ed25519": ("eddsa", "sign", "curve", "edwards25519"), "sign Ed448": ("eddsa", "sign", "curve", "edwards448"),
    "sign RSA": ("rsassa-pss", "sign", "modulus_bits", 2048), "sign short RSA": ("rsassa-pss", "sign", "modulus_bits", 1024), "sign DSA": ("dsa", "sign", None, None),
    "agree P-256": ("ecdh", "ke-initiate", "curve", "P-256"), "agree X25519": ("ecdh", "ke-initiate", "curve", "P-256"), "agree P-384": ("ecdh", "ke-initiate", "curve", "P-384"),
    "agree DH": ("ffdh", "ke-initiate", "p_bits", 2048), "agree short DH": ("ffdh", "ke-initiate", "p_bits", 1024),
}
RECORDS = {a[0] for a in ASK.values()}


class TableError(ValueError):
    pass


def trim(doc: object) -> dict:
    """The records used here, with their status rows only."""
    if not isinstance(doc, dict) or not isinstance(doc.get("records"), list):
        raise TableError("it has no records")
    out = []
    for r in doc["records"]:
        if isinstance(r, dict) and r.get("id") in RECORDS:
            rows = [{k: s[k] for k in ("uses", "parameters", "timeline") if k in s} for s in r.get("status") or [] if isinstance(s, dict)]
            out.append({"id": r["id"], "status": rows})
    table = {"records": out}
    for name in ASK:
        timeline(table, name)
    return table


def _fits(want: object, value: object) -> bool:
    if isinstance(want, list):
        return value in want
    if isinstance(want, dict) and isinstance(value, int):
        tests = {"gte": lambda n: value >= n, "lt": lambda n: value < n, "gt": lambda n: value > n, "lte": lambda n: value <= n, "eq": lambda n: value == n}
        return all(k in tests and isinstance(n, int) and tests[k](n) for k, n in want.items())
    return False


def timeline(table: dict, name: str) -> list[dict]:
    """[{"status", "from", "until"}], oldest first. Raises TableError when the table has no single answer."""
    record, use, parameter, value = ASK[name]
    found = []
    for r in table.get("records", []):
        for s in r["status"] if r.get("id") == record else []:
            limits = s.get("parameters") or {}
            # DH comes in two kinds; the groups SSH names are all safe primes (RFC 3526, RFC 8268).
            if use in (s.get("uses") or []) and "safe-prime" in limits.get("domain_parameters", ["safe-prime"]) and (parameter is None or _fits(limits.get(parameter), value)):
                found.append(s.get("timeline"))
    if len(found) != 1 or not isinstance(found[0], list) or not found[0]:
        raise TableError(f"{len(found)} answers for {name}")
    out = []
    for step in found[0]:
        if not isinstance(step, dict) or step.get("status") not in STATUSES:
            raise TableError(f"an unknown status for {name}")
        try:
            out.append({"status": step["status"], **{k: date.fromisoformat(step[k]).isoformat() for k in ("from", "until") if step.get(k)}})
        except (TypeError, ValueError):
            raise TableError(f"a bad date for {name}") from None
    if any("from" not in s for s in out[1:]) or [s.get("from", "") for s in out] != sorted(s.get("from", "") for s in out):
        raise TableError(f"steps out of order for {name}")
    return out


def standing(table: dict, name: str, today: date) -> tuple[str, date | None]:
    """("ok" | "replace" | "gone", the last day it may be used): "replace" when NIST already advises against it."""
    steps = timeline(table, name)
    now = [s for s in steps if s.get("from", "") <= today.isoformat()][-1]["status"]
    end = next((date.fromordinal(date.fromisoformat(s["from"]).toordinal() - 1) for s in steps
                if s["status"] in ("disallowed", "legacy-use") and s.get("from", "") > today.isoformat()), None)
    return {"acceptable": "ok", "deprecated": "replace"}.get(now, "gone"), end


@lru_cache(maxsize=1)
def bundled() -> dict:
    return json.loads(BUNDLED.read_text(encoding="utf-8"))


def _dir(data_dir) -> Path:
    return Path(data_dir) / "nist"


def read_state(data_dir) -> dict:
    try:
        d = json.loads((_dir(data_dir) / "state.json").read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def load(data_dir) -> dict:
    """{"table", "published" (when NIST last changed it), "checked_at", "error", "fetched"}"""
    state = read_state(data_dir)
    error = state.get("error")
    try:
        table = trim(json.loads((_dir(data_dir) / "table.json").read_text(encoding="utf-8")))
        return {"table": table, "published": state.get("published"), "checked_at": state.get("ok_at"), "error": error, "fetched": True}
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        error = error or f"the saved copy is unreadable: {exc}"[:150]
    return {"table": bundled(), "published": bundled()["published"], "checked_at": state.get("ok_at"), "error": error, "fetched": False}


def _write(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    try:
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


async def _get(client: httpx.AsyncClient, modified: str | None) -> tuple[bytes, str | None] | None:
    """(body, Last-Modified), or None for "not modified". Each address is checked before it is asked."""
    url, headers = URL, {"User-Agent": USER_AGENT, **({"If-Modified-Since": modified} if modified else {})}
    for _ in range(MAX_HOPS + 1):
        p = urlsplit(url)
        if p.scheme != "https" or p.hostname != HOST or p.port not in (None, 443) or p.username:
            raise TableError(f"{p.hostname} is not a source for this file")
        async with client.stream("GET", url, headers=headers, follow_redirects=False) as r:
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                continue
            if r.status_code == 304 and modified:
                return None
            if r.status_code != 200:
                raise TableError(f"HTTP {r.status_code}")
            body = bytearray()
            async for chunk in r.aiter_bytes(1 << 16):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise TableError("it is larger than 2 MB")
            return bytes(body), r.headers.get("last-modified")
    raise TableError("too many redirects")


def _day(modified: str | None, now: float) -> str:
    try:
        return datetime.strptime(modified or "", "%a, %d %b %Y %H:%M:%S GMT").date().isoformat()
    except ValueError:
        return datetime.fromtimestamp(now, timezone.utc).date().isoformat()


async def refresh(data_dir, now: float | None = None, client: httpx.AsyncClient | None = None) -> bool:
    """Ask NIST when that is due. True when the dates in force changed. Never raises; a failure is kept for the page."""
    now = time.time() if now is None else now
    state = read_state(data_dir)
    if now - (state.get("tried_at") or 0) < (RETRY if state.get("error") else EVERY):
        return False
    own = client is None
    client = client or httpx.AsyncClient(timeout=httpx.Timeout(30.0), follow_redirects=False)
    state["tried_at"], changed = now, False
    path = _dir(data_dir) / "table.json"
    try:
        got = await _get(client, state.get("modified") if path.exists() else None)
        if got is not None:
            before = load(data_dir)["table"]["records"]
            table = trim(json.loads(got[0]))
            _write(path, table)
            state.update(modified=got[1], published=_day(got[1], now))
            changed = table["records"] != before
        state.update(ok_at=now, error=None)
    except Exception as exc:        # nothing here may stop the chore
        why = str(exc) if isinstance(exc, TableError) else "it isn't valid JSON" if isinstance(exc, ValueError) else type(exc).__name__
        log.warning("NIST's dates: %s", why)
        state["error"] = why[:150]
    finally:
        if own:
            await client.aclose()
        try:
            _write(_dir(data_dir) / "state.json", state)
        except OSError as exc:
            log.warning("Cannot save NIST's state: %s", type(exc).__name__)
    return changed
