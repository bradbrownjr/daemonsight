"""Ubiquiti's CVEs: which UniFi versions each one affects, matched against what a UniFi controller runs.

Ubiquiti announces its flaws in "Security Advisory Bulletins" on community.ui.com, pages with no feed. The CVE records behind them
are public and machine-readable, which is what this module reads (checked on 2026-12-30):

* Which CVEs exist. NVD's CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities) lists them by who filed them:
  `sourceIdentifier` "returns CVE where the exact value of {sourceIdentifier} appears as a data source in the CVE record". Ubiquiti
  files its own since May 2026 (`UBIQUITI`); before that HackerOne filed them, among many other vendors', so that list is also narrowed by
  the word "unifi" (`keywordSearch`). 66 and 97 CVEs. NVD's rules (https://nvd.nist.gov/developers/start-here): 5 requests in a rolling 30
  seconds without a key, six seconds between requests, "no more than once every two hours", at most 2,000 records in an answer, and a
  notice in the application (`NOTICE`), which the Vulnerabilities page shows.
* What each affects. NVD's own version data comes days later, if at all, so the CVE record itself is read from the CVE Services API,
  the way records.py does: `containers.cna.affected[]` with `vendor`, `product` and `versions[]`. Read again only when NVD says the CVE
  was modified.

How the records say a version (every record of the 163, read on 2026-12-30). Three shapes, all with "affected" as the status:
  {"version": "0", "lessThan": "6.0.27"}                 below 6.0.27 (Ubiquiti's own)
  {"version": "6.6.55", "lessThan": "6.6.55"}            the same number twice: below 6.6.55 (HackerOne's)
  {"version": "7.3.83", "lessThanOrEqual": "7.3.83"}     7.3.83 and below; the record does not name the fixed version
A `version` that is lower than the upper end is a real lower end ("6.1.79" to below "6.2.72"). Older records hold prose ("Fixed in
v1.17.1"): those are skipped, and so is everything else that is not a plain dotted number. "unaffected" rows are not read.

Products are named by family ("Dream Machines", "UniFi OS Server") and, for a while in 2026, by model ("UDM-Pro"). `names_for` lists the
names that stand for a console or device type; a type it does not know is not matched, and the page says so.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time

import httpx

from . import records, store

log = logging.getLogger("daemonsight.cve")

NAME = "ubiquiti"                       # the feed's row
TITLE = "Ubiquiti CVEs (NVD and CVE.org)"
NVD_HOST = "services.nvd.nist.gov"
NVD_URL = f"https://{NVD_HOST}/rest/json/cves/2.0"
NVD_DOCS = "https://nvd.nist.gov/developers/vulnerabilities"
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
UBIQUITI = "fe490ce8-0395-4072-90d8-2707e1bdf984"      # Ubiquiti's own id as a CVE filer (a CNA)
QUERIES = (f"sourceIdentifier={UBIQUITI}", "sourceIdentifier=support@hackerone.com&keywordSearch=unifi")
LIST_HOURS = 6.0                 # how often the two lists are read (never more often than [cve] refresh_hours asks, see `is_due`)
PAUSE = 6.0                      # seconds between two NVD requests, NVD's own advice
MAX_LIST_BYTES = 20 << 20        # the real answers are 0.2 and 0.3 MB
PAGE_MAX = 2000                  # NVD's page size; a longer list is refused rather than read in part
PER_PASS = 200
PASS_SECONDS = 45.0
RETRY_HOURS = 1.0                # a record that could not be read is asked for again after this long
PSEUDO = "unifi:"                # pseudo-host prefix in `match`: unifi:<system id>
STATE = "fix"

CVE_RE = records.CVE_RE
VERSION_RE = re.compile(r"^v?(\d{1,6}(?:\.\d{1,6}){1,4})$")
VENDOR_RE = re.compile(r"^ubiquiti\b", re.I)


class ListError(Exception):
    pass


def pseudo_host(system: str) -> str:
    return PSEUDO + system


def norm(name: str | None) -> str:
    """A product or model name for comparing: letters, digits and + only, lower case ("UDM-Pro" and "UDM Pro" are "udmpro")."""
    return re.sub(r"[^a-z0-9+]", "", str(name or "").casefold())


# --- versions -------------------------------------------------------------------------------------------------------------------

def vkey(version: str | None) -> tuple[int, ...] | None:
    """(6, 0, 27) of "6.0.27" or "v6.0.27"; None for anything that is not a plain dotted number."""
    m = VERSION_RE.match(str(version or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    """Compare on the parts both have when `a`, the installed version, is longer: a device reports "6.7.57.15632" where the
    record says "6.7.57". A shorter one is filled with zeros."""
    if len(a) > len(b):
        a = a[:len(b)]
    a = a + (0,) * (len(b) - len(a))
    return (a > b) - (a < b)


def is_affected(version: str, low: str | None, fixed: str | None, last: str | None) -> bool:
    """Whether `version` is in the record's range: from `low` (or the beginning) to below `fixed`, or up to and including `last`."""
    v = vkey(version)
    if v is None:
        return False
    if low and _cmp(v, vkey(low) or (0,)) < 0:
        return False
    if fixed:
        return _cmp(v, vkey(fixed)) < 0
    return bool(last) and _cmp(v, vkey(last)) <= 0


# --- parsing --------------------------------------------------------------------------------------------------------------------

def parse_list(doc) -> dict[str, dict]:
    """{cve: {"modified", "descr"}} from one NVD answer. Raises ListError when it is not a CVE list or holds only part of it. A
    CVE NVD marks Rejected is left out."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list) or not isinstance(doc.get("totalResults"), int):
        raise ListError("the answer is not a CVE list")
    if doc["totalResults"] > len(doc["vulnerabilities"]):
        raise ListError(f"the list has {doc['totalResults']} CVEs and only {len(doc['vulnerabilities'])} came")
    out = {}
    for v in doc["vulnerabilities"]:
        c = v.get("cve") if isinstance(v, dict) else None
        if not isinstance(c, dict) or not CVE_RE.match(str(c.get("id"))) or str(c.get("vulnStatus")).lower() == "rejected":
            continue
        descr = next((d.get("value") for d in c.get("descriptions") or [] if isinstance(d, dict) and d.get("lang") == "en"), "")
        out[c["id"]] = {"modified": str(c.get("lastModified") or "")[:40], "descr": records._short(descr, 400)}
    return out


def parse_affected(cve: str, doc) -> list[tuple[str, str | None, str | None, str | None]]:
    """[(product, low, fixed, last)] of one CVE record, for Ubiquiti's products and the version shapes in this module's text.
    Raises records.FetchError when the document is not that CVE's record."""
    records.parse(cve, doc)                       # checks that it is this CVE's record
    cna = (doc.get("containers") or {}).get("cna")
    out = []
    for a in (cna.get("affected") if isinstance(cna, dict) else None) or []:
        if not isinstance(a, dict) or not VENDOR_RE.match(str(a.get("vendor") or "")):
            continue
        product = records._short(a.get("product"), 80)
        for v in a.get("versions") or []:
            if not product or not isinstance(v, dict) or v.get("status") != "affected":
                continue
            low, fixed, last = v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual")
            top = fixed if vkey(fixed) else last if vkey(last) else None
            if top is None:
                continue
            low = low if vkey(low) and vkey(low) != vkey(top) and _cmp(vkey(low), vkey(top)) < 0 else None
            out.append((product, low, fixed if top is fixed else None, last if top is not fixed else None))
    return list(dict.fromkeys(out))[:200]


# --- reading --------------------------------------------------------------------------------------------------------------------

async def _get_list(client: httpx.AsyncClient, query: str) -> dict[str, dict]:
    try:
        async with client.stream("GET", f"{NVD_URL}?{query}", headers={"User-Agent": records.USER_AGENT, "Accept": "application/json"},
                                 follow_redirects=False) as r:
            u = r.request.url
            if u.scheme != "https" or u.host != NVD_HOST:
                raise ListError(f"answered by {u.host}, which is not the source")
            if r.status_code != 200:
                raise ListError(f"NVD answered HTTP {r.status_code}")
            body = bytearray()
            async for chunk in r.aiter_bytes(1 << 16):
                body += chunk
                if len(body) > MAX_LIST_BYTES:
                    raise ListError("the list is larger than the limit")
    except httpx.HTTPError as exc:
        raise ListError(f"{type(exc).__name__}"[:60]) from None
    try:
        doc = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise ListError("the answer is not JSON") from None
    return parse_list(doc)


def feed_row(conn):
    conn.execute("INSERT OR IGNORE INTO feed (name, url, first_try) VALUES (?, ?, ?)", (NAME, NVD_URL, time.time()))
    return conn.execute("SELECT * FROM feed WHERE name = ?", (NAME,)).fetchone()


def _feed(conn, **fields) -> None:
    conn.execute(f"UPDATE feed SET {', '.join(f'{k} = ?' for k in fields)} WHERE name = ?", (*fields.values(), NAME))


def is_due(row, now: float, refresh_hours: float) -> bool:
    if row["checked_at"] is None:
        return True
    wait = min(LIST_HOURS, max(refresh_hours, 2.0))        # NVD: no more than once every two hours
    return now - row["checked_at"] >= (RETRY_HOURS if row["status"] == "error" else wait) * 3600


def _store_list(conn, found: dict[str, dict]) -> bool:
    """Make `ui_cve` hold exactly these CVEs. Returns whether anything changed."""
    have = {r["cve"]: r["modified"] for r in conn.execute("SELECT cve, modified FROM ui_cve")}
    gone = set(have) - set(found)
    conn.execute("BEGIN IMMEDIATE")
    try:
        for cve in gone:
            conn.execute("DELETE FROM ui_cve WHERE cve = ?", (cve,))
            conn.execute("DELETE FROM ui_affected WHERE cve = ?", (cve,))
        conn.executemany("INSERT INTO ui_cve (cve, modified, descr) VALUES (?, ?, ?) ON CONFLICT (cve) DO UPDATE SET "
                         "modified = excluded.modified, descr = excluded.descr", [(c, d["modified"], d["descr"]) for c, d in found.items()])
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return bool(gone) or any(have.get(c) != d["modified"] for c, d in found.items())


def due_records(conn, now: float) -> list[str]:
    """The CVEs whose record was never read, or changed since, newest first; one that failed waits `RETRY_HOURS`."""
    return [r["cve"] for r in conn.execute(
        "SELECT cve FROM ui_cve WHERE (read_modified IS NULL OR read_modified <> modified) AND (tried_at IS NULL OR tried_at <= ?) "
        "ORDER BY modified DESC, cve DESC", (now - RETRY_HOURS * 3600,))]


def counts(conn) -> dict:
    """{"cves", "read", "failed"}: how many CVEs are listed, how many of their records have been read, and how many failed."""
    r = conn.execute("SELECT COUNT(*) AS n, COUNT(read_modified) AS k, "
                     "SUM(read_modified IS NULL AND tried_at IS NOT NULL) AS f FROM ui_cve").fetchone()
    return {"cves": r["n"], "read": r["k"], "failed": r["f"] or 0}


async def _read_records(conn, now: float, client, clock) -> int:
    try:
        until = float(store.get_meta(conn, records.UNTIL_KEY, "0") or 0)
    except ValueError:
        until = 0.0
    if now < until:
        return 0
    started, n = clock(), 0
    for i, cve in enumerate(due_records(conn, now)):
        if i >= PER_PASS or clock() - started >= PASS_SECONDS:
            break
        try:
            status, hdrs, body = await records._get(client, records.URL.format(id=cve))
            if status == 429 or status >= 500:
                store.set_meta(conn, records.UNTIL_KEY, str(records.wait_until(hdrs, now)))
                break
            if status != 200:
                raise records.FetchError(f"HTTP {status}")
            try:
                rows = parse_affected(cve, json.loads(body.decode("utf-8", "replace")))
            except ValueError:
                raise records.FetchError("the answer is not JSON") from None
        except records.FetchError as exc:
            conn.execute("UPDATE ui_cve SET tried_at = ?, detail = ? WHERE cve = ?", (now, str(exc)[:120], cve))
            continue
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM ui_affected WHERE cve = ?", (cve,))
            conn.executemany("INSERT OR IGNORE INTO ui_affected VALUES (?, ?, ?, ?, ?, ?)",
                             [(cve, norm(p), p, low or "", fixed or "", last or "") for p, low, fixed, last in rows])
            conn.execute("UPDATE ui_cve SET read_modified = modified, read_at = ?, tried_at = ?, detail = NULL WHERE cve = ?", (now, now, cve))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        n += 1
    return n


async def refresh(conn, now: float, refresh_hours: float, client: httpx.AsyncClient | None = None, clock=time.monotonic,
                  sleep=asyncio.sleep) -> bool:
    """Read the two lists when they are due, then the records that are new or changed. Returns whether the stored data changed.
    Never raises for an answer: a failure is kept on the feed's row (or the CVE's) and the last good data stays."""
    row = feed_row(conn)
    own = client is None
    if own:
        client = httpx.AsyncClient(timeout=httpx.Timeout(60.0), follow_redirects=False)
    changed = False
    try:
        if is_due(row, now, refresh_hours):
            try:
                found: dict[str, dict] = {}
                for i, query in enumerate(QUERIES):
                    if i:
                        await sleep(PAUSE)
                    got = await _get_list(client, query)
                    if not got:
                        # Neither list has ever been empty: an empty one means the question no longer fits, not that all is well.
                        raise ListError("NVD lists no CVE for " + ("Ubiquiti" if not i else "UniFi in HackerOne's records"))
                    found.update(got)
            except ListError as exc:
                log.warning("CVE feed %s: %s", NAME, exc)
                _feed(conn, checked_at=now, status="error", detail=str(exc)[:200])
            else:
                new = _store_list(conn, found)
                _feed(conn, checked_at=now, ok_at=now, status="ok" if new else "not modified", detail=None)
                if new:
                    _feed(conn, changed_at=now)
                    changed = True
        if await _read_records(conn, now, client, clock):
            changed = True
        c = counts(conn)
        rows = conn.execute("SELECT COUNT(*) FROM ui_affected").fetchone()[0]
        note = f"{c['cves']} CVEs" + (f", {c['cves'] - c['read']} records not read yet" if c["read"] < c["cves"] else "")
        _feed(conn, rows=rows, note=note)
    finally:
        if own:
            await client.aclose()
    return changed


def drop(conn) -> bool:
    """No UniFi system any more: forget the data. Returns whether there was any."""
    if conn.execute("SELECT 1 FROM feed WHERE name = ?", (NAME,)).fetchone() is None:
        return False
    conn.execute("DELETE FROM ui_affected")
    conn.execute("DELETE FROM ui_cve")
    conn.execute("DELETE FROM feed WHERE name = ?", (NAME,))
    return True


def generation(conn) -> str:
    r = conn.execute("SELECT COUNT(*) AS n, COUNT(read_modified) AS k, COALESCE(MAX(read_at), 0) AS t FROM ui_cve").fetchone()
    return f"ui:{r['n']}:{r['k']}:{r['t']:.0f}"


# --- what a type of device is called in the records ------------------------------------------------------------------------------

# (what the type or model name starts with, the family names the records use). The first that fits wins, so the longer ones come first.
FAMILIES = (
    (("uosserver",), "UniFi OS Server", ("UniFi OS Server",)),
    (("ux7", "express7", "unifiexpress7"), "Express 7", ("Express 7",)),
    (("uxg",), "UniFi gateway", ("UniFi Gateways",)),
    (("ux", "express", "unifiexpress"), "Express", ("Express", "UniFi Express")),
    (("udm", "dreammachine"), "Dream Machine", ("Dream Machines", "UniFi OS")),
    (("udr", "dreamrouter"), "Dream Router", ("Dream Routers", "UniFi OS")),
    (("udw", "dreamwall"), "Dream Wall", ("Dream Wall", "UniFi OS")),
    (("ucg", "cloudgateway"), "Cloud Gateway", ("Cloud Gateways", "UniFi OS")),
    (("efg", "enterprisefortress"), "Enterprise Fortress Gateway", ("Enterprise Fortress Gateway", "Enterprise Firewalls", "UniFi OS")),
    (("uck", "cloudkey"), "Cloud Key", ("Cloud Keys", "UniFi OS")),
    (("envr", "enterprisenvr"), "Enterprise NVR", ("Enterprise Network Video Recorders", "Enterprise Video Recorders", "UniFi OS")),
    (("unvr", "networkvideorecorder"), "Network Video Recorder", ("Network Video Recorders", "UniFi OS")),
    (("enas",), "Enterprise NAS", ("Enterprise Network Attached Storage", "UniFi OS")),
    (("unas",), "NAS", ("Network Attached Storage", "UniFi OS")),
)
NETWORK_NAMES = ("UniFi Network Application", "UniFi Network Server", "UniFi Network Controller")


def family(kind: str | None) -> tuple[str, tuple[str, ...]] | None:
    """(what to call it, the product names of the CVE records) for a console type ("UOSSERVER") or a gateway's model ("UCG-Max"),
    the model's own name included; None for a type that is not known here."""
    n = norm(kind)
    for starts, label, names in FAMILIES:
        if n and n.startswith(starts):
            return label, tuple(dict.fromkeys((*names, str(kind))))
    return None


def device_names(kind: str, model: str) -> tuple[str, ...]:
    """The product names that cover an access point or a switch: the family's, and the model's own where a record used it
    ("UniFi U6+ Access Point")."""
    if kind == "access point":
        return ("UniFi Access Points", f"UniFi {model} Access Point")
    return ("UniFi Switches", f"UniFi {model} Switch")


# --- matching -------------------------------------------------------------------------------------------------------------------

def plan_hash(items: list[dict]) -> str:
    """What the matches were made for: every checked item's key, names and version."""
    return json.dumps(sorted([i["key"], i["label"], i["version"], sorted(map(norm, i["names"]))] for i in items), separators=(",", ":"))


def find(conn, names, version: str) -> dict[str, str]:
    """{cve: the fixed version, or "" when the record does not name one} for one product at one version."""
    marks = [norm(n) for n in names]
    out: dict[str, str] = {}
    for r in conn.execute(f"SELECT cve, low, fixed, last FROM ui_affected WHERE name IN ({','.join('?' for _ in marks)})", marks):
        if not is_affected(version, r["low"], r["fixed"], r["last"]):
            continue
        old = out.get(r["cve"])
        # Two rows of one CVE (a family and a model): the higher fixed version is the one that surely has the fix.
        if old is None or (r["fixed"] and (not old or _cmp(vkey(r["fixed"]), vkey(old)) > 0)):
            out[r["cve"]] = r["fixed"]
    return out


def match_host(conn, host: str, items: list[dict], gen: str) -> int:
    """Replace the system's rows in `match` (`source` is the item's label, `installed` its version) and its `matched` row.
    `items` are remote/unifi_cves.py `installed` entries with a version: {"key", "label", "names", "version"}. Devices with one
    label and several versions share a row per CVE, at the lowest affected version. Returns the number of CVEs."""
    rows: dict[tuple[str, str], tuple[str, str]] = {}
    for i in items:
        for cve, fixed in find(conn, i["names"], i["version"]).items():
            old = rows.get((i["label"], cve))
            if old is None or _cmp(vkey(i["version"]), vkey(old[0])) < 0:
                rows[(i["label"], cve)] = (i["version"], fixed)
    ph = pseudo_host(host)
    c = counts(conn)
    note = f"{c['cves'] - c['read']} of {c['cves']} CVE records could not be read yet." if c["read"] < c["cves"] else ""
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM match WHERE host = ?", (ph,))
        conn.executemany("INSERT INTO match VALUES (?, ?, ?, ?, ?, ?, NULL)",
                         [(ph, label, cve, STATE, ver, fixed) for (label, cve), (ver, fixed) in sorted(rows.items())])
        conn.execute("INSERT OR REPLACE INTO matched VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (ph, plan_hash(items), 0.0, gen, time.time(), len(items), note))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return len({cve for _l, cve in rows})
