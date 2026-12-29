"""Open Dependabot alerts of the owner's GitHub repositories: the two requests the hub sends, what is kept, and the test.

Two endpoints, always a GET: `GET /repos/{owner}/{repo}/dependabot/alerts?state=open&per_page=100`
(https://docs.github.com/en/rest/dependabot/alerts, read 2026-12-29), and `GET /user/repos?affiliation=owner`
(https://docs.github.com/en/rest/repos/repos, needs only the Metadata permission) to notice a repository that is not on the list. Of
that second answer only the names are kept. Facts used, from GitHub's docs unless marked "seen":

* The token is a fine-grained personal access token (prefix `github_pat_`) with the repository permission "Dependabot alerts",
  read (https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens). A classic
  token (`ghp_`) can't be limited to that, so the form refuses it. No call says what a token may do, so the hub can't check
  that it is not allowed more.
* API versions 2022-11-28 and 2026-03-10 are supported; the second has no end date yet. Seen: both give the same values for
  every field used here.
* The list has pages of up to 100 with a cursor (`after`) in the `Link` header. The address in that header is never
  requested: only the cursor is taken from it, checked, and put in a path built here.
* `cve_id`, `first_patched_version` and `scope` can be null. "Only advisories reviewed by GitHub trigger alerts", so an alert
  can come days after a CVE is known to be exploited (CVE-2026-140097: CISA listed it on 2026-12-11, GitHub reviewed its
  advisory on 2026-12-16). No alert therefore never means "nothing is wrong", and the page says so.
* Failures. Seen: a refused token is 401 "Bad credentials"; a repository with alerts off is 403 "Dependabot alerts are
  disabled for this repository."; one that does not exist is 404. Documented: a private repository the token has no access to
  is 404 as well. A renamed repository is expected to be a redirect (not seen), which is not followed: the token would go along.
* Expiry: a reply to a token that expires carries `GitHub-Authentication-Token-Expiration`
  (https://github.blog/changelog/2021-07-26-expiration-options-for-personal-access-tokens/). The format of its value is not documented
  (seen: `2027-12-29 05:00:00 UTC`); `parse_expiry` takes a date, a time and a zone, and a value it can't read is shown as it came.
* Seen: `state=open` can return an alert whose own `state` is `fixed`. `read_repo` drops it.
* Which repositories `/user/repos` gives a token limited to chosen ones is not documented. A token for all the owner's repositories
  sees a new one without being edited, so that is what the form's steps ask for.
* Rate limits: `retry-after`, else `x-ratelimit-reset` when `x-ratelimit-remaining` is 0, else wait at least a minute
  (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). Requests go one at a time, as GitHub asks.

Each repository is read on its own, so one that fails keeps its last alerts, with the reason and its age, while the others go on.
Nothing that failed is ever shown as "no alerts".
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from dataclasses import dataclass, field
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from ..cve.advisories import gh_wait_until
from .client import USER_AGENT, Net, RemoteError, scrub
from .unraid import epoch, text

BASE = "https://api.github.com"
API_VERSION = "2026-03-10"
SNAPSHOT = "github_alerts"
INTERVAL = 3600                 # seconds between reads; not a setting (GitHub reviews advisories by the day, not the minute)
PER_PAGE = 100                  # the API's maximum
PAGES_MAX = 10                  # 1,000 open alerts per repository; more is said, not hidden
MAX_BYTES = 8 << 20             # one page; 86 real alerts were 660 KB
REPOS_MAX = 50
DOCS_URL = "https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository"

TOKEN_RE = re.compile(r"^github_pat_[A-Za-z0-9_]{20,180}$")
REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$")
PATH_RE = re.compile(r"/repos/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}/dependabot/alerts"
                     r"\?state=open&per_page=\d{1,3}(?:&after=[A-Za-z0-9%._~-]{1,600})?"
                     r"|/user/repos\?affiliation=owner&per_page=\d{1,3}&page=\d{1,2}")
EXPIRY_HEADER = "github-authentication-token-expiration"
EXPIRY_RE = re.compile(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d:\d\d)(?:\.\d+)?)? ?(UTC|GMT|Z|[+-]\d\d:?\d\d)?")
CURSOR_RE = re.compile(r"^[A-Za-z0-9+/=_-]{1,400}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,10}$")
GHSA_RE = re.compile(r"^GHSA(?:-[a-z0-9]{4}){3}$")
SEVERITIES = ("critical", "high", "medium", "low")

# What reading one repository came to. All but "ok" keep the last good alerts.
OK, DISABLED, MISSING, FORBIDDEN, LIMITED, ERROR = "ok", "disabled", "missing", "forbidden", "limited", "error"


class Limited(RemoteError):
    """GitHub asked for a pause. `until` is when it may be asked again."""

    def __init__(self, until: float):
        super().__init__(LIMITED, "GitHub's rate limit is reached. The hub asks again after the time GitHub gave.")
        self.until = until


def parse_expiry(raw: str | None) -> dict | None:
    """The token's expiry from the header: {"at": time or None when it can't be read, "said": the header's text}. None without a header."""
    said = text(raw, 60)
    if not said:
        return None
    m = EXPIRY_RE.fullmatch(said)
    try:
        zone = "+0000" if m[3] in (None, "UTC", "GMT", "Z") else m[3].replace(":", "")
        at = datetime.strptime(f"{m[1]} {m[2] or '00:00:00'} {zone}", "%Y-%m-%d %H:%M:%S %z").astimezone(timezone.utc).timestamp()
    except (TypeError, ValueError):
        at = None
    return {"at": at, "said": said}


# --- what the form takes ---------------------------------------------------------------------------------------------------

def clean_token(raw: str | None) -> str:
    token = (raw or "").strip()
    if token.startswith("ghp_"):
        raise ValueError("That is a classic token, which can't be limited to reading Dependabot alerts. Make a fine-grained token "
                         "(it starts with github_pat_).")
    if not TOKEN_RE.match(token):
        raise ValueError("The token is missing or isn't a fine-grained personal access token (those start with github_pat_).")
    return token


def clean_repos(raw) -> list[str]:
    """The repositories, one `owner/name` (or its github.com address) per line, each once, in the order given."""
    lines = raw.splitlines() if isinstance(raw, str) else list(raw or [])
    out: list[str] = []
    for line in lines:
        name = str(line).strip()
        if not name:
            continue
        name = re.sub(r"^https://github\.com/", "", name).rstrip("/").removesuffix(".git")
        if not REPO_RE.match(name):
            raise ValueError(f"{text(line, 80)!r} isn't a repository. Write owner/name, one per line.")
        if name.casefold() not in {x.casefold() for x in out}:
            out.append(name)
    if not out:
        raise ValueError("Enter at least one repository, as owner/name.")
    if len(out) > REPOS_MAX:
        raise ValueError(f"{REPOS_MAX} repositories at most.")
    return out


# --- the client --------------------------------------------------------------------------------------------------------------

def path_for(repo: str, cursor: str | None = None) -> str:
    if not REPO_RE.match(repo or ""):
        raise ValueError("not a repository name")
    if cursor is not None and not CURSOR_RE.match(cursor):
        raise ValueError("not a cursor")
    return (f"/repos/{repo}/dependabot/alerts?state=open&per_page={PER_PAGE}"
            + (f"&after={quote(cursor, safe='')}" if cursor else ""))


def next_cursor(link: str | None) -> str | None:
    """The `after` cursor of the `rel="next"` entry of a Link header, or None when there is no next page. A next page whose cursor
    can't be read raises: stopping there would drop alerts without saying so."""
    for url, params in re.findall(r"<([^<>]*)>([^<]*)", link or ""):     # RFC 8288: other parameters may come with rel, in any order
        rel = re.search(r""";\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,"]+))""", params, re.I)
        if not rel or "next" not in (rel[1] or rel[2] or "").lower().split():
            continue
        got = parse_qs(urlsplit(url).query).get("after", [""])[0]
        if not CURSOR_RE.match(got):
            raise RemoteError("http", "GitHub's answer has a next page this version can't ask for.")
        return got
    return None


class Api:
    """GitHub's REST API, two GETs. `alerts` and `owned` build the only paths there are, and `_get` refuses any other. No redirect is
    followed (the token would go to the new address), a reply is capped, the token is scrubbed from every message, and a reply that has the
    token in it is refused. `expires` is what the replies said about the token's expiry (`parse_expiry`), `answered` whether one was a 200."""

    def __init__(self, token: str, http: httpx.AsyncClient):
        self._token = token
        self._http = http
        self.expires: dict | None = None
        self.answered = False
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": API_VERSION, "User-Agent": USER_AGENT}

    async def aclose(self) -> None:
        await self._http.aclose()

    async def alerts(self, repo: str, now: float, cursor: str | None = None) -> tuple[list, str | None]:
        """One page of a repository's open alerts, and the next page's cursor. RemoteError kinds: auth, disabled, forbidden, missing,
        limited (`Limited`), http, unreachable, tls."""
        status, headers, body = await self._get(path_for(repo, cursor))
        if status == 200:
            try:
                rows = json.loads(body)
            except ValueError:
                raise RemoteError("http", "GitHub's answer was not JSON.") from None
            if not isinstance(rows, list):
                raise RemoteError("http", "GitHub's answer was not a list of alerts.")
            return rows, next_cursor(headers.get("link"))
        raise self._error(status, headers, body, now)

    async def owned(self, now: float) -> tuple[list[str], bool]:
        """The full names of the repositories the token's owner has and this token can see, archived ones and forks left out (Dependabot
        doesn't scan the first, and a fork's flaws are its source's), and whether that is all of them. RemoteError as for `alerts`, also
        for a repository that can't be read: a shorter list would pass for a complete one."""
        names: set[str] = set()
        for page in range(1, PAGES_MAX + 1):
            status, headers, body = await self._get(f"/user/repos?affiliation=owner&per_page={PER_PAGE}&page={page}")
            if status != 200:
                raise self._error(status, headers, body, now)
            try:
                rows = json.loads(body)
            except ValueError:
                raise RemoteError("http", "GitHub's answer was not JSON.") from None
            if not isinstance(rows, list):
                raise RemoteError("http", "GitHub's answer was not a list of repositories.")
            for r in map(_dict, rows):
                name = r.get("full_name")
                if not isinstance(name, str) or not REPO_RE.match(name):
                    raise RemoteError("http", "GitHub's list has a repository this version can't read.")
                if not r.get("archived") and not r.get("fork"):
                    names.add(name)
            if len(rows) < PER_PAGE:
                return sorted(names, key=str.casefold), True
        return sorted(names, key=str.casefold), False

    def _error(self, status: int, headers: httpx.Headers, body: bytes, now: float) -> RemoteError:
        """What a reply other than 200 means."""
        said = self._said(body)
        if status == 401:
            return RemoteError("auth", "GitHub refused the token (HTTP 401). It has expired, was revoked or was mistyped.")
        if status == 429 or (status == 403 and (headers.get("retry-after") or headers.get("x-ratelimit-remaining") == "0"
                                                or "rate limit" in said.lower())):
            return Limited(gh_wait_until(headers, now))
        if status == 403 and "alerts are disabled" in said.lower():
            return RemoteError(DISABLED, "Dependabot alerts are turned off for this repository on GitHub.")
        if status == 403:
            return RemoteError(FORBIDDEN, "GitHub won't let this token read the repository's Dependabot alerts (HTTP 403)"
                               + (f": {said}" if said else "."))
        if status == 404:
            return RemoteError(MISSING, "GitHub has no such repository for this token (HTTP 404). Its name may be wrong, or the token "
                                        "doesn't include it.")
        if 300 <= status < 400:
            return RemoteError(MISSING, "GitHub redirected the request, as it does for a renamed or moved repository. Redirects are "
                                        "not followed. Enter its present name.")
        return RemoteError("http", f"GitHub answered HTTP {status}.")

    async def _get(self, path: str) -> tuple[int, httpx.Headers, bytes]:
        if not PATH_RE.fullmatch(path):
            raise ValueError("only the Dependabot alerts and the list of repositories may be requested")
        try:
            async with self._http.stream("GET", BASE + path, headers=self._headers, follow_redirects=False) as r:
                body = bytearray()
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise RemoteError("http", "GitHub's answer was larger than 8 MiB; ignored.")
                if r.status_code == 200 and (self._token.encode() in body or any(self._token in v for v in r.headers.values())):
                    raise RemoteError("http", "GitHub's answer had the token in it; ignored.")
                self.expires = parse_expiry(scrub(r.headers.get(EXPIRY_HEADER) or "", self._token)) or self.expires
                self.answered = self.answered or r.status_code == 200
                return r.status_code, r.headers, bytes(body)
        except httpx.TimeoutException:
            raise RemoteError("unreachable", "GitHub did not answer in time.") from None
        except httpx.HTTPError as exc:
            why = text(scrub(str(exc), self._token), 160)
            tls = isinstance(exc, httpx.ConnectError) and "certificate" in why.lower()
            raise RemoteError("tls" if tls else "unreachable",
                              ("GitHub's certificate was not accepted: " if tls else "Could not reach GitHub: ") + why) from None

    def _said(self, body: bytes) -> str:
        """GitHub's own short message in an error reply."""
        try:
            doc = json.loads(body)
        except ValueError:
            return ""
        return text(scrub(str(doc.get("message") or ""), self._token), 160) if isinstance(doc, dict) else ""


# --- parsing ------------------------------------------------------------------------------------------------------------------

def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def parse_alert(a) -> dict | None:
    """What is kept of one open alert, or None when it can't be read (the caller counts those). Named fields only; the advisory's
    long description is not kept. An alert that is not open is not expected here and is dropped by the caller."""
    dep, adv, vul = (_dict(_dict(a).get(k)) for k in ("dependency", "security_advisory", "security_vulnerability"))
    pkg = _dict(dep.get("package")) or _dict(vul.get("package"))
    number, name = _dict(a).get("number"), text(pkg.get("name"), 214)
    ghsa, cve = adv.get("ghsa_id"), adv.get("cve_id")
    ghsa = ghsa if isinstance(ghsa, str) and GHSA_RE.match(ghsa) else ""
    cve = cve if isinstance(cve, str) and CVE_RE.match(cve) else ""
    if isinstance(number, bool) or not isinstance(number, int) or number < 1 or not name or not (ghsa or cve):
        return None
    # The advisory can cover several packages; the vulnerability entry's severity is this package's.
    sev = str(vul.get("severity") or adv.get("severity") or "").lower()
    scope, rel = str(dep.get("scope") or "").lower(), str(dep.get("relationship") or "").lower()
    return {"number": number, "ecosystem": text(pkg.get("ecosystem"), 20).lower(), "package": name,
            "manifest": text(dep.get("manifest_path"), 200), "scope": scope if scope in ("development", "runtime") else "",
            "relationship": rel if rel in ("direct", "transitive") else "", "ghsa": ghsa, "cve": cve,
            "severity": sev if sev in SEVERITIES else "", "malware": str(adv.get("classification") or "").lower() == "malware",
            "summary": text(adv.get("summary"), 200), "range": text(vul.get("vulnerable_version_range"), 80),
            "fixed": text(_dict(vul.get("first_patched_version")).get("identifier"), 60), "created": epoch(_dict(a).get("created_at")),
            "source": "dependabot"}


# --- reading ------------------------------------------------------------------------------------------------------------------

async def read_repo(api: Api, repo: str, prev: dict | None, now: float) -> dict:
    """Every open alert of one repository. `seen` on an alert is when the hub first saw it. An alert that was known and is not readable in
    this answer keeps its last reading: dropping it would close its finding. The same goes for all that are not in an answer that is cut
    short, or that has an alert without a number, since any of them may be the one missing."""
    rows, cursor, truncated = [], None, False
    for n in range(PAGES_MAX):
        page, nxt = await api.alerts(repo, now, cursor)
        rows += page
        if nxt is None:
            break
        if nxt == cursor or n == PAGES_MAX - 1:
            truncated = True
            break
        cursor = nxt
    known = {a["number"]: a for a in (prev or {}).get("alerts", [])}
    alerts, skipped, unread = {}, 0, set(known) if truncated else set()
    for r in rows:
        if _dict(r).get("state") not in (None, "open"):
            continue
        a = parse_alert(r)
        if a is None:
            skipped += 1
            number = _dict(r).get("number")
            unread |= {number} if isinstance(number, int) and not isinstance(number, bool) else set(known)
            continue
        a["seen"] = known.get(a["number"], {}).get("seen") or now
        alerts[a["number"]] = a
    alerts = {**{n: known[n] for n in unread if n in known}, **alerts}
    return {"state": OK, "error": None, "read_at": now, "tried_at": now, "fails": 0, "truncated": truncated, "skipped": skipped,
            "alerts": [alerts[n] for n in sorted(alerts)]}


def failed(prev: dict | None, state: str, error: str, now: float) -> dict:
    """A repository that could not be read: its last alerts stay, with the reason."""
    old = prev or {}
    return {"state": state, "error": error, "read_at": old.get("read_at"), "tried_at": now, "fails": (old.get("fails") or 0) + 1,
            "truncated": bool(old.get("truncated")), "skipped": old.get("skipped") or 0, "alerts": old.get("alerts") or []}


async def read_all(api: Api, repos: list[str], old: dict | None, now: float) -> dict:
    """The snapshot: {"repos": {name: entry}, "until", "refused", "expires", "owned"}. "expires" is `parse_expiry`'s; "owned" is {"names",
    "read_at", "error", "new", "new_at"}: every repository the token can see, or the last good list with the reason a new one could not be
    had, and which of them last appeared without being on `repos`, and when. A refused token or certificate, and a GitHub that can't be
    reached at all, end the read (RemoteError). A pause GitHub asks for ends it too, but keeps what was read: the repositories left are
    marked."""
    before = _dict(_dict(old).get("repos"))
    out: dict[str, dict] = {}
    until, stop = None, None
    for repo in repos:
        prev = before.get(repo)
        if stop is not None:
            out[repo] = failed(prev, *stop, now)
            continue
        try:
            out[repo] = await read_repo(api, repo, prev, now)
        except Limited as exc:
            until, stop = exc.until, (LIMITED, exc.message)
            out[repo] = failed(prev, *stop, now)
        except RemoteError as exc:
            if exc.kind in ("auth", "tls") or (exc.kind == "unreachable" and not any(e["state"] != ERROR for e in out.values())):
                raise
            state = exc.kind if exc.kind in (DISABLED, MISSING, FORBIDDEN) else ERROR
            if exc.kind == "unreachable":
                stop = (ERROR, exc.message)      # it answered a moment ago and does not now: don't wait out a timeout for each one
            out[repo] = failed(prev, state, exc.message, now)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            out[repo] = failed(prev, ERROR, f"Unexpected answer: {type(exc).__name__}", now)
    owned = {"names": [], "read_at": None, "new": [], "new_at": None, **_dict(_dict(old).get("owned")), "error": None}
    try:
        if stop is not None:
            raise RemoteError(*stop)
        names, whole = await api.owned(now)
        if owned["read_at"]:
            have = {n.casefold() for n in (*owned["names"], *repos)}
            if fresh := [n for n in names if n.casefold() not in have]:
                owned.update(new=fresh, new_at=now)
        owned.update(names=names, read_at=now, error=None if whole else f"Only the first {PAGES_MAX * PER_PAGE} repositories are read.")
    except RemoteError as exc:
        if exc.kind == "auth":
            raise
        until = exc.until if isinstance(exc, Limited) else until
        owned["error"] = "GitHub won't let this token list repositories (HTTP 403)." if exc.kind == FORBIDDEN else exc.message
    # A token without an expiry date sends no header; an answer that never came says nothing about the date known before.
    expires = api.expires if api.expires or api.answered else _dict(old).get("expires")
    return {"repos": out, "until": until, "refused": None, "expires": expires, "owned": owned}


# --- test connection -----------------------------------------------------------------------------------------------------------

TOKEN_NOTE = ("GitHub has no call that says what a token may do, so DaemonSight can't check that this one is limited to reading "
              "Dependabot alerts. It only ever reads those and the names of your repositories.")


@dataclass
class Probe:
    problem: str | None = None
    facts: list[tuple[str, str]] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)       # one per repository: {"title", "state", "note"}
    note: str = TOKEN_NOTE

    @property
    def ok(self) -> bool:
        return self.problem is None


async def probe(net: Net, token: str, repos: list[str], now: float) -> Probe:
    """Read each repository's open alerts once. Raises RemoteError when GitHub can't be reached or refuses the token. A repository that
    can't be read does not stop the save (its finding says why), unless none can."""
    api = Api(token, net.http())
    try:
        data = await read_all(api, repos, None, now)
    finally:
        await api.aclose()
    out = Probe()
    for repo, e in data["repos"].items():
        n = len(e["alerts"])
        out.sources.append({"title": repo, "state": e["state"],
                            "note": e["error"] or f"{n} open alert{'' if n == 1 else 's'}" + (" (more exist)" if e["truncated"] else "")})
    good = [e for e in data["repos"].values() if e["state"] == OK]
    out.facts = [("Repositories read", f"{len(good)} of {len(repos)}"), ("Open alerts", str(sum(len(e["alerts"]) for e in good))),
                 ("Token expires", expiry_text(data["expires"]))]
    chosen = {r.casefold() for r in repos}
    more = [n for n in data["owned"]["names"] if n.casefold() not in chosen]
    if more:
        out.facts.append(("Not on the list", ", ".join(more[:10]) + (f" and {len(more) - 10} more" if len(more) > 10 else "")))
    if not good:
        out.problem = "None of the repositories could be read. " + next(iter(data["repos"].values()))["error"]
    return out


def expiry_text(expires: dict | None) -> str:
    if not expires:
        return "GitHub gave no date"
    return expiry_date(expires["at"]) if expires["at"] else f"GitHub says {expires['said']}"


def expiry_date(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d")


def error_text(exc: Exception, token: str | None) -> str:
    msg = exc.message if isinstance(exc, RemoteError) else f"{type(exc).__name__}: {exc}"
    return scrub(msg, token)[:300]
