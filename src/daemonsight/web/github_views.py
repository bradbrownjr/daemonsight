"""What the pages show for a GitHub system: the open Dependabot alerts the hub reads (remote/github.py), ranked by
remote/github_rules.load. Same shapes as unifi_views.py (tables with data-label cells, row anchors that findings link to,
source panels naming the GET request).

Repository, package, summary and manifest text is untrusted: cut and cleaned by the parser, escaped by the templates, and
the only links are the https://github.com/ addresses built by the backend or from a checked repository name.

What was not read is never shown as zero or clear: a repository never read says "Not read", and nothing is called exploited
or not while the CVE data is missing."""

from __future__ import annotations

import time
from collections import Counter

from .. import db
from ..config import Config
from ..cve import priority
from ..findings import anchor
from ..remote import github, github_rules, store
from . import provenance as prov
from . import views
from .views import fmt_ago, status_of

PAGES = ("overview", "alerts")
ITEMS_SHOWN = 30
# Red is for what has a finding, orange for what someone chose or what passes by itself (docs/UI.md, Colour meaning).
STATE_BADGE = {github.OK: ("Read", "bg-green-lt"), github.DISABLED: ("Alerts are off", "bg-orange-lt"),
               github.MISSING: ("Not visible to the token", "bg-red-lt"), github.FORBIDDEN: ("Not allowed", "bg-red-lt"),
               github.LIMITED: ("Rate limited", "bg-orange-lt"), github.ERROR: ("Failed", "bg-red-lt")}
FIX_BADGE = {"critical": "bg-red-lt", "high": "bg-orange-lt", "medium": "bg-yellow-lt", "low": "bg-secondary-lt"}


def _repo_url(name: str) -> str:
    return f"https://github.com/{name}/security/dependabot"


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _read(conn, cfg: Config):
    snaps = db.get_snapshots(conn, cfg.host_id)
    s = snaps.get(github.SNAPSHOT)
    data = s.data if s and s.data else {}
    view = github_rules.load(cfg, conn, cfg.host_id, data, time.time())
    return snaps, data, view, store.get(conn, cfg.host_id)


def _read_now(repos: list[dict], refused) -> int:
    """How many repositories the last attempt read. A refused token reads none, whatever the stored entries say."""
    return 0 if refused else sum(r["state"] == github.OK for r in repos)


# --- Overview --------------------------------------------------------------------------------------------------

def overview(conn, cfg: Config) -> dict:
    host = cfg.host_id
    snaps, data, view, row = _read(conn, cfg)
    return {
        "host": views._host(cfg, snaps), "tiles": None, **views.findings_overview(conn, host),
        "events": views.events_list(conn, host), "glance": _glance(data, view, row),
        "sources": {}, "top": None, "firmware": None, "resources": None, "unifi": None,
        "src": {"findings": prov.section("findings", cfg), "events": prov.section("events", cfg)},
    }


def _glance(data: dict, view: dict, row) -> list[dict]:
    repos, groups = view["repos"], view["groups"]
    ok = _read_now(repos, data.get("refused"))
    known = [r for r in repos if r["alerts"] is not None]
    unread = len(repos) - ok
    out = [{"title": "Repositories read", "value": f"{ok} of {len(repos)}", "alert": f"{unread} not read" if unread else None,
            "link": "/alerts#repos"}]

    notes = []
    if known and len(known) < len(repos):
        notes.append(f"{_plural(len(repos) - len(known), 'repository', 'repositories')} never read, not counted")
    if len(known) > ok:
        notes.append("includes older readings")
    out.append({"title": "Open alerts", "value": str(sum(r["alerts"] for r in known)) if known else "Not read",
                "note": "; ".join(notes) or None, "link": "/alerts#packages"})

    # Without CISA's list loaded, "0 exploited" would be a guess.
    if not known:
        value, note, alert = "Not read", None, None
    elif view["cve_data"] != "ok":
        value, note, alert = "Not known", "needs the CVE data", None
    else:
        n = sum(1 for g in groups if g["kev"])
        waiting = sum(g["waiting"] for g in groups)
        value = _plural(n, "package", "packages")
        note = f"{_plural(waiting, 'advisory', 'advisories')} still waiting for CVE data" if waiting else None
        alert = "fix first" if n else None
    out.append({"title": "Exploited (CISA KEV)", "value": value, "note": note, "alert": alert, "link": "/alerts#packages"})

    if row:
        out.append({"title": "Last read", "value": fmt_ago(row["last_ok"]) if row["last_ok"] else "never",
                    "alert": (row["last_error"] or "")[:120] if row["fails"] else None})
    if not data.get("refused") and known:
        out.append({"title": "Token expires", **_expiry(data), "link": "/alerts#repos"})
    return out


def _expiry(data: dict) -> dict:
    e = data.get("expires")
    left = int((e["at"] - time.time()) // 86400) if e and e["at"] else None
    soon = left is not None and left <= github_rules.EXPIRY_DAYS
    return {"value": github.expiry_text(e), "alert": "replace it" if soon else None,
            "note": None if left is None or soon else f"in {_plural(left, 'day', 'days')}"}


# --- Alerts ----------------------------------------------------------------------------------------------------

def _fix(g: dict, f: dict | None, cve_data: str) -> dict:
    """The "Fix within" cell, in the same order as the finding's title (github_rules.title). `f` is the package's open finding: it is held as
    it was while the CVE data is missing, so the cell shows the finding's deadline then and not a rating made without the data."""
    if cve_data == "missing" and f is not None:
        days = f["deadline_days"]
        return {"text": f"{days} days" if days else "Waiting for CVE data", "badge": FIX_BADGE.get(f["severity"], "bg-secondary-lt") if days else None,
                "v": days or 100_000}
    w = g["worst"]
    if w is None:
        return {"text": "Waiting for CVE data", "badge": None, "v": 100_000}
    badge = FIX_BADGE.get(g["severity"], "bg-secondary-lt")
    if any(i["malware"] for i in g["ready"]):
        return {"text": "Remove now", "badge": badge, "v": 0}
    if g["days"] is not None:
        return {"text": f"{g['days']} days", "badge": badge, "v": g["days"]}
    if w["rating"] is not None:
        return {"text": "Next upgrade", "badge": badge, "v": 10_000}
    return {"text": f"GitHub: {w['github']}" if w["github"] else "Not ranked", "badge": badge, "v": 20_000}


def _item(i: dict, all_dev: bool) -> dict:
    """One advisory of a package, as a line of its fold."""
    facts = [", ".join(i["manifests"]), ", ".join(dict.fromkeys(r for r, _v in i["fixes"] if r)), github_rules.fixed_text(i)]
    if i["scope"] == "development" and not all_dev:
        facts.append("development only")
    if i["cve"] and i["epss"] is not None:
        facts.append(f"EPSS {priority.epss_text(i['epss'], i['pctile'])}")
    if not i["severity"]:
        facts.append("waiting for CVE data")
    elif i["rating"] is not None:
        facts.append(i["rating"].short)
    elif not i["malware"]:
        facts.append(f"GitHub: {i['github']}" if i["github"] else "not ranked")
    facts.append(", ".join(github_rules.SOURCES.get(s, s) for s in i["sources"]))
    return {"id": i["id"], "url": i["url"], "also": [x for x in i["ids"] if x != i["id"]], "kev": i["kev"], "malware": i["malware"],
            "summary": i["summary"], "facts": " · ".join(f for f in facts if f)}


def _empty(repos: list[dict], refused) -> str:
    """What stands in for the packages table. Never a bare "all clear"."""
    ok = _read_now(repos, refused)
    if not ok:
        if refused or any(r["state"] for r in repos):
            return "No repository could be read, so nothing is known about open alerts."
        return "No repository has been read yet."
    skipped = sum(r["skipped"] for r in repos)
    where = f"the {ok} {'repository that was' if ok == 1 else 'repositories that were'} read"
    out = f"No {'readable' if skipped else 'open'} alerts in {where}."
    if len(repos) > ok:
        out += f" {len(repos) - ok} {'was' if len(repos) - ok == 1 else 'were'} not read."
    if skipped:
        out += f" {_plural(skipped, 'alert', 'alerts')} could not be read by this version of DaemonSight."
    return out


def _repo_row(r: dict, refused, finding: dict | None) -> dict:
    row_anchor = anchor("repo", r["name"])
    reason = None
    if refused:
        state, badge = "Token refused", "bg-red-lt"
    elif r["state"] is None:
        state, badge = "Not read yet", "bg-secondary-lt"
    else:
        state, badge = STATE_BADGE.get(r["state"], (r["state"], "bg-secondary-lt"))
        reason = r["error"] if r["state"] != github.OK else None
    notes = []
    if r["skipped"]:
        notes.append(f"{r['skipped']} more could not be read")
    if r["truncated"]:
        notes.append("only the newest are read")
    return {"anchor": row_anchor, "name": r["name"], "url": _repo_url(r["name"]),
            "alerts": r["alerts"], "alerts_note": "; ".join(notes),
            "packages": r["packages"] if r["alerts"] is not None else None,
            "state": state, "badge": badge, "reason": reason,
            "age": f"Last read {fmt_ago(r['read_at'])}" if r["read_at"] else "Never read",
            "exposed": r["exposed"], "status": status_of(False, finding) if finding else None,
            "src": {**prov.github_repo(r["name"]), "finding": finding, "anchor": row_anchor}}


def alerts(conn, cfg: Config) -> dict:
    host = cfg.host_id
    snaps, data, view, row = _read(conn, cfg)
    active, held = views.findings_lists(conn, host)
    findings = {(f["rule"], f["key"]): f for f in active + held if f["rule"].startswith("github.")}
    refused = data.get("refused")
    repos = {r["name"]: r for r in view["repos"]}
    # Alerts as GitHub counts them (one per manifest), so this column, the repository's and the Overview's agree.
    raw = Counter((name, a["ecosystem"], a["package"]) for name, e in (data.get("repos") or {}).items() for a in e.get("alerts", []))

    groups = []
    for g in view["groups"]:
        f = findings.get(("github.alert", g["key"][:300]))
        r = repos[g["repo"]]
        all_dev = all(i["scope"] == "development" for i in g["items"])
        groups.append({
            "anchor": g["anchor"], "package": g["package"], "ecosystem": g["ecosystem"], "dev": all_dev,
            "repo": g["repo"], "repo_anchor": anchor("repo", g["repo"]), "repo_url": _repo_url(g["repo"]),
            "stale": fmt_ago(r["read_at"]) if refused or r["state"] != github.OK else None,
            "count": raw[(g["repo"], g["ecosystem"], g["package"])], "kev": bool(g["kev"]),
            "malware": any(i["malware"] for i in g["items"]), "fix": _fix(g, f, view["cve_data"]),
            "fixed": g["fixed"] or ("See each alert" if any(v for i in g["items"] for _r, v in i["fixes"]) else "No fix yet"),
            "status": status_of(False, f) if f else None,
            "advisories": _plural(len(g["items"]), "advisory", "advisories"),
            "items": [_item(i, all_dev) for i in g["items"][:ITEMS_SHOWN]], "more": max(0, len(g["items"]) - ITEMS_SHOWN),
            "src": {**prov.github_package(g, _repo_url(g["repo"]), view["cve_data"]), "finding": f, "anchor": g["anchor"]}})

    token = findings.get(("github.token", "token")) or findings.get(("github.token_expiry", "token"))
    owned = data.get("owned") or {}
    missing = findings.get(("github.unlisted", "repositories"))
    return {
        "host": views._host(cfg, snaps), "groups": groups, "empty": _empty(view["repos"], refused),
        "cve_data": view["cve_data"], "directive": priority.current().name,
        "refused": refused, "failed": row["last_error"][:200] if row and row["fails"] and row["last_error"] and not refused else None,
        "expiry": _expiry(data) if data.get("expires") and not refused else None,
        "unlisted": github_rules.unlisted(data, view["repos"]), "unlisted_status": status_of(False, missing) if missing else None,
        "owned_error": owned.get("error"), "owned_age": fmt_ago(owned["read_at"]) if owned.get("read_at") else None,
        "repos": [_repo_row(r, refused, findings.get(("github.repo", r["name"]))) for r in view["repos"]],
        "src": {"packages": prov.github_section("packages"),
                "repos": {**prov.github_section("repos"), "finding": token, "anchor": "repos"}},
    }


PAGE_FUNCS = {"overview": overview, "alerts": alerts}
