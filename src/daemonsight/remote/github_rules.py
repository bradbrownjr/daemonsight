"""Findings from the open Dependabot alerts of a GitHub system (remote/github.py), ranked like every other CVE (cve/priority.py).

One finding per repository and package, `github.alert`: its severity and deadline are those of the worst alert it holds, by CISA BOD
26-04's Table 1. The four inputs:

* Publicly exposed: a repository has no address to look at, so the owner says so per repository (the system's form), yes until
  changed. A package GitHub marks as development-only is not exposed whatever the repository is: it isn't part of what runs. The table
  still puts an exploited CVE at High or Critical there, which is what a flaw in a development server needs.
* KEV, Automatable and Technical impact: from the hub's own CVE data, by CVE id. The CVE chore (cve/run.py) lists the alerts' CVEs in
  `match` under the pseudo-host `github:<system id>` (`match_host`), so CISA's rating is fetched for them as for any other CVE.

An alert the table can't rank follows the interim rule OPNsense advisories have (docs/DESIGN.md, "The interim rule for advisories"): High
when GitHub rates it High or Critical, else Medium, with no deadline. That is an advisory with no CVE id, or any alert while CVE matching
is off. A package GitHub calls malware is Critical (own choice: it is not a flaw to schedule, the package is hostile).

Nothing is ranked on half the data. A new alert waits until its CVE's data is in, at most `WAIT_SECONDS`, so a message does not go out
with one severity and again with the next a minute later; past that it is reported with what is known. A failed request for a CVE's record
is not data, so it waits too. While the CVE data is missing altogether (cve.db being rebuilt) an open finding stays as it is, except for
what doesn't need that data: malware, and a new alert that has waited its hour (`_without_data`).

What could not be read is a finding of its own: `github.token` (refused or missing: no repository is read) and `github.repo` (one
repository). Both keep the last alerts' findings open.

Two reminders: `github.token_expiry` (High, from `EXPIRY_DAYS` before the date GitHub gives; its deadline is that date, so the messages' own
deadline reminder comes again a day before) and `github.unlisted` (Medium: repositories the token can see that are not on the list, one
finding for all of them). The second gets a new key when a repository appears that was not there before: a message goes out once per finding,
so the same one with one more name in it would tell nobody. Accepting it holds until then.

`source` on an alert says who reported it. Alerts of one package that name the same CVE or advisory are one entry with every source that
reported it, so a second source can overlap with Dependabot without a second finding.
"""

from __future__ import annotations

import time
from dataclasses import replace

from .. import settings
from ..cve import match, priority, records, store as cve_store
from ..findings import Finding, anchor, digest, held
from . import github, store

PSEUDO = "github:"               # no host id can hold a colon (hub.HOST_RE)
WAIT_SECONDS = 3600
SHOWN = 4                        # advisories named in a finding's text
MAX_FINDINGS = 400
EXPIRY_DAYS = 14
SOURCES = {"dependabot": "GitHub Dependabot"}
SEV = priority.SEV_ORDER

HOWTO_TOKEN = "\n".join((
    "On GitHub, open Settings → Developer settings → Personal access tokens → Fine-grained tokens and check the token's expiry date",
    "Regenerate it, or make a new one with the repository permission Dependabot alerts set to Read-only and nothing else",
    "Open Hosts and Edit this system, paste the new token, Test connection, then Save",
    "The finding goes away at the next good read"))
HOWTO_UNLISTED = "\n".join((
    "Open Hosts and Edit this system, add the repositories that should be checked, Test connection, then Save",
    "If the token is limited to chosen repositories, add them to it too: on GitHub, Settings → Developer settings → Personal access tokens → "
    "Fine-grained tokens",
    "Turn on Dependabot alerts in each: the repository → Settings → Advanced Security",
    "If the rest don't need checking, accept this finding. A new one opens when another repository appears"))
HOWTO_REPO = {
    github.DISABLED: ("On GitHub, open the repository → Settings → Advanced Security and enable Dependabot alerts",),
    github.MISSING: ("Check the repository's name in Hosts, Edit this system",
                     "On GitHub, open Settings → Developer settings → Personal access tokens → Fine-grained tokens, edit the token and add the "
                     "repository under Repository access"),
    github.FORBIDDEN: ("On GitHub, edit the token: under Repository permissions, Dependabot alerts must be Read-only",
                       "If the repository is archived, Dependabot doesn't scan it: remove it from the list in Hosts, Edit this system"),
}


def pseudo_host(system: str) -> str:
    return PSEUDO + system


def cves_of(data: dict | None) -> list[str]:
    """Every CVE id in a stored snapshot, sorted."""
    return sorted({a["cve"] for e in ((data or {}).get("repos") or {}).values() for a in e.get("alerts", []) if a.get("cve")})


def finding_key(g: dict) -> str:
    """The finding key of a group: its own, or cut with a hash when it is long, so two long package names can't share one."""
    k = g["key"]
    return k if len(k) <= 300 else f"{k[:280]} {digest([k])}"


def match_host(conn, system: str, cves: list[str], gen: str) -> None:
    """List the alerts' CVEs in cve.db, so that their KEV, EPSS and CISA data is kept and joined like any matched CVE's."""
    host = pseudo_host(system)
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM match WHERE host = ?", (host,))
        conn.executemany("INSERT INTO match (host, source, cve, state) VALUES (?, 'github', ?, 'fix')", [(host, c) for c in cves])
        conn.execute("INSERT OR REPLACE INTO matched VALUES (?, ?, ?, ?, ?, ?, ?)", (host, digest(cves), 0.0, gen, time.time(), len(cves), ""))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


# --- the ranked view, shared by the findings and the pages ------------------------------------------------------------------------

def load(cfg, conn, system: str, data: dict | None, now: float) -> dict:
    """What the stored alerts come to: {"cve_data": "ok" | "off" | "missing", "groups", "repos"}.

    `groups`: one per repository and package, most urgent first with exploited ones before all others: {"key", "repo", "short",
    "ecosystem", "package", "anchor", "items", "ready", "waiting", "severity", "worst", "kev", "days", "fixed", "manifests"}. An item is an
    alert with "ids", "sources", "exposed", "why", "kev", "epss", "pctile", "rating" (None when the table can't rank it), "severity" (None
    while it waits for its CVE's data), "github" (GitHub's own severity), "fixes" (its different (range, fixed version) pairs: an advisory has one
    per release branch, and two manifests can be on different branches) and "url". `repos`: one per configured repository: {"name", "exposed", "state", "error", "read_at",
    "alerts" (None: never read), "packages", "truncated", "skipped", "fails"}."""
    eff = settings.effective(cfg, conn)
    priority.use(eff.data_dir)
    row = store.get(conn, system)
    chosen = store.repos(row)
    state, known, recorded = "off", {}, set()
    if eff.cve.enabled:
        state = "missing"
        cdb = cve_store.connect_reader(cfg.cve_db_path)
        if cdb is not None:
            try:
                kev = cdb.execute("SELECT ok_at FROM feed WHERE name = 'kev'").fetchone()
                if kev is not None and kev["ok_at"] and cdb.execute("SELECT 1 FROM matched WHERE host = ?", (pseudo_host(system),)).fetchone():
                    state = "ok"
                    # Asked for by the ids in the alerts, not by what the chore listed last: a CVE that came since would look unexploited.
                    known = {c["cve"]: c for c in match.listed_cves(cdb, cves_of(data))}
                    recorded = {k for k, r in records.cached(cdb, set(known)).items() if r["status"] in ("ok", "absent")}
            finally:
                cdb.close()
    stored = (data or {}).get("repos") or {}
    groups: dict[tuple, dict] = {}
    repos = []
    for r in chosen:
        e = stored.get(r["repo"]) or {}
        repos.append({"name": r["repo"], "exposed": r["exposed"], "state": e.get("state"), "error": e.get("error"), "read_at": e.get("read_at"),
                      "alerts": len(e["alerts"]) if e.get("read_at") else None, "packages": len({(a["ecosystem"], a["package"]) for a in e.get("alerts", [])}),
                      "truncated": bool(e.get("truncated")), "skipped": e.get("skipped") or 0, "fails": e.get("fails") or 0})
        for a in e.get("alerts", []):
            g = groups.setdefault((r["repo"], a["ecosystem"], a["package"]), {
                "key": f"{r['repo']} {a['ecosystem']}:{a['package']}", "repo": r["repo"], "short": r["repo"].split("/")[1],
                "ecosystem": a["ecosystem"], "package": a["package"], "anchor": anchor("gh", r["repo"], a["ecosystem"], a["package"]), "items": []})
            _add(g["items"], _item(a, r, state, known, recorded, eff.cve.epss_automatable, now))
    out = [_group(g) for g in groups.values()]
    out.sort(key=lambda g: (not g["kev"], not g["malware"], SEV.index(g["severity"]) if g["severity"] else len(SEV), g["days"] or 10 ** 6, g["key"].casefold()))
    return {"cve_data": state, "groups": out, "repos": repos}


def _item(a: dict, repo: dict, state: str, known: dict, recorded: set, epss_auto: float, now: float) -> dict:
    dev = a["scope"] == "development"
    exposed = bool(repo["exposed"]) and not dev
    why = ("a development-only package, which isn't part of what runs" if dev else
           "this repository is marked as reachable from the internet" if exposed else "this repository is marked as not reachable from the internet")
    c = known.get(a["cve"]) if a["cve"] else None
    it = {**a, "ids": [x for x in (a["cve"], a["ghsa"]) if x], "id": a["cve"] or a["ghsa"], "sources": [a.get("source") or "dependabot"],
          "manifests": [a["manifest"]] if a["manifest"] else [], "fixes": [(a["range"], a["fixed"])], "exposed": exposed, "why": why, "kev": bool(c and c["kev"]),
          "epss": c["epss"] if c else None, "pctile": c["pctile"] if c else None, "rating": None, "cve_row": c, "github": a["severity"],
          "url": f"https://github.com/{repo['repo']}/security/dependabot/{a['number']}"}
    late = now - (a.get("seen") or 0) >= WAIT_SECONDS
    if a["malware"]:
        it["severity"] = "critical"
    elif a["cve"] and c is not None and (c["kev"] or a["cve"] in recorded or late):
        it["rating"] = priority.rate(c, exposed, epss_auto)
        it["severity"] = it["rating"].severity
    elif a["cve"] and state != "off" and not late:
        it["severity"] = None
    else:
        it["severity"] = "high" if a["severity"] in ("critical", "high") else "medium"
    return it


def _add(items: list[dict], new: dict) -> None:
    """Add an alert to its package. The same advisory again (another manifest, another source) is folded into one entry, which keeps the
    more urgent of the two and every manifest, source, version range and fixed version. It is development-only when both are, malware or
    exploited when one is."""
    for i, old in enumerate(items):
        if set(old["ids"]) & set(new["ids"]):
            a = min(old, new, key=lambda x: (*_urgency(x)[:-1], x["scope"] == "development"))
            items[i] = {**a, "malware": old["malware"] or new["malware"], "kev": old["kev"] or new["kev"], "scope": next((x["scope"] for x in (a, old, new) if x["scope"] != "development"), "development"),
                        "relationship": "direct" if "direct" in (old["relationship"], new["relationship"]) else a["relationship"],
                        "fixes": list(dict.fromkeys(old["fixes"] + new["fixes"])), "ids": list(dict.fromkeys(old["ids"] + new["ids"])), "sources": sorted({*old["sources"], *new["sources"]}),
                        "manifests": sorted({*old["manifests"], *new["manifests"]})}
            return
    items.append(new)


def _urgency(it: dict) -> tuple:
    """What sorts alerts, most urgent first. Malware is before all else: no update deadline fits a hostile package."""
    r = it["rating"]
    said = github.SEVERITIES.index(it["github"]) if r is None and it["github"] in github.SEVERITIES else len(github.SEVERITIES)
    return (not it["malware"], SEV.index(it["severity"]) if it["severity"] else len(SEV), r.order if r else (10 ** 6, True, 99), not it["kev"], said,
            -(it["epss"] or 0), it["id"])


def _group(g: dict) -> dict:
    g["items"].sort(key=_urgency)
    ready = [i for i in g["items"] if i["severity"]]
    days = [i["rating"].days for i in ready if i["rating"] and i["rating"].days is not None]
    malware = [i for i in ready if i["malware"]]
    return {**g, "ready": ready, "waiting": len(g["items"]) - len(ready), "worst": ready[0] if ready else None, "malware": malware,
            "severity": ready[0]["severity"] if ready else None, "kev": [i for i in ready if i["kev"]],
            "days": min(days) if days and not malware else None,
            "fixed": fixed_version(g["items"]), "manifests": sorted({m for i in g["items"] for m in i["manifests"]})}


def fixed_version(items: list[dict]) -> str:
    """The version that closes every alert, the ones still waiting for CVE data included: the highest of the first fixed versions. "" when an
    alert has no fix, or when they differ and one isn't plain numbers (the ecosystems order pre-releases differently, so those are not
    compared: the page lists each alert's own)."""
    best: tuple | None = None
    name = ""
    versions = list(dict.fromkeys(v for i in items for _range, v in i["fixes"]))
    for v in versions:
        parts = v.split(".")
        if not v or not all(p.isascii() and p.isdigit() for p in parts):
            return v if len(versions) == 1 else ""
        key = tuple(int(p) for p in parts)
        key += (0,) * (6 - len(key))
        if best is None or key > best:
            best, name = key, v
    return name


def fixed_text(i: dict) -> str:
    """One advisory's fix in words. On more than one release branch each has its own: "fixed in 6.4.2 (for >= 6.0.0, < 6.4.2) or 8.3.7 (for ...)"."""
    fixes = i["fixes"]
    versions = list(dict.fromkeys(v for _range, v in fixes))
    if versions == [""]:
        return "no fixed version yet"
    if len(versions) == 1:
        return f"fixed in {versions[0]}"
    known = " or ".join(f"{v} (for {r})" if r else v for r, v in fixes if v)
    none = ", ".join(r or "one range" for r, v in fixes if not v)
    return f"fixed in {known}" + (f"; no fixed version yet for {none}" if none else "")


# --- findings -----------------------------------------------------------------------------------------------------------------------

def _deadline(g: dict) -> str:
    """The end of a title: the group's deadline, or GitHub's word when the table does not rank it."""
    w = g["worst"]
    if g["days"] is not None:
        return f"fix within {g['days']} days"
    if w["rating"] is not None:
        return "fix at the next upgrade"
    return f"GitHub rates it {w['github']}" if w["github"] else "not ranked by CISA's table"


def title(g: dict) -> str:
    bad = g["malware"]
    head = f"{g['short']}: {g['package']}"
    if bad:
        return f"{head} is malware, says GitHub ({bad[0]['id']}); remove it now"
    n, kev = len(g["ready"]), g["kev"]
    if kev:
        what = f"has {kev[0]['id']}, which is being exploited (CISA KEV)" if len(kev) == 1 else f"has {len(kev)} flaws that are being exploited (CISA KEV)"
    else:
        what = f"has a known flaw, {g['ready'][0]['id']}" if n == 1 else f"has {n} known flaws"
    return f"{head} {what}; {_deadline(g)}"


def _describe(i: dict) -> str:
    bits = ["exploited, CISA KEV"] if i["kev"] else []
    if i["malware"]:
        bits.append("malware")
    elif i["rating"] is not None:
        bits += [f"EPSS {match.pct(i['epss'], i['pctile'])}" if i["epss"] is not None else match.pct(None), i["rating"].short.lower()]
    else:
        bits.append("no CVE id" if not i["cve"] else "not in the hub's CVE data")
    bits.append(fixed_text(i))
    return f"{i['id']} ({', '.join(bits)})"


def package_finding(g: dict) -> Finding:
    w, ready = g["worst"], g["ready"]
    rated = [i for i in ready if i["rating"] is not None]
    parts, steps = [], []
    if w["malware"]:
        parts.append(f"GitHub lists this package as malware ({w['id']}). CISA's table does not cover that; DaemonSight calls it Critical.")
        steps.append("Remove the package. Treat every machine that installed it as compromised: look for what it did and replace the passwords, "
                     "tokens and keys that machine could read")
    elif w["rating"] is not None:
        lead, lines = match.finding_text({**w["cve_row"], "rating": w["rating"]}, w["why"])
        parts.append(lead)
        steps += lines
    else:
        parts.append(f"{w['id']} can't be put in CISA's table ({'it has no CVE id' if not w['cve'] else 'the hub has no CVE data for it'}), so its "
                     f"severity follows GitHub's rating{' (' + w['github'] + ')' if w['github'] else ''}. This rule is DaemonSight's, not CISA's.")
        if rated:
            parts.append(f"The most urgent one with a CVE: {_describe(rated[0])}.")
    by = " and ".join(SOURCES.get(s, s) for s in sorted({s for i in ready for s in i["sources"]}))
    where = ", ".join(g["manifests"][:3]) + (f" and {len(g['manifests']) - 3} more files" if len(g["manifests"]) > 3 else "")
    parts.append(f"Reported by {by} for {g['repo']}" + (f" in {where}" if where else "") + ".")
    if all(i["scope"] == "development" for i in ready):
        parts.append("It is a development-only package.")
    if g["fixed"]:
        parts.append(f"Version {g['fixed']} fixes {'it' if len(ready) == 1 else 'all of them'}.")
    parts.append(("Alerts: " if len(ready) > 1 else "Alert: ") + ", ".join(_describe(i) for i in ready[:SHOWN])
                 + (f" and {len(ready) - SHOWN} more." if len(ready) > SHOWN else "."))
    if not w["malware"]:
        direct = any(i["relationship"] == "direct" for i in ready)
        steps.append(f"Update {g['package']} in {g['repo']}" + (f" to {g['fixed']} or later" if g["fixed"] else "; the page lists each alert's fixed version")
                     + ("" if direct else ". Another package may bring it in: update that one, or override the version"))
    steps.append("Then deploy. GitHub closes the alert when the repository changes, even if the running site still has the old version")
    return Finding("github.alert", finding_key(g), g["severity"], title(g)[:300], " ".join(parts)[:3900], f"/alerts#{g['anchor']}",
                   fix=None, basis=_basis(g), howto="\n".join(steps)[:3900], deadline_days=g["days"])


def _basis(g: dict) -> str:
    return "advisories:" + digest(i["id"] for i in g["ready"])


def _without_data(g: dict, old: Finding) -> Finding:
    """An open finding while the CVE data is missing. It stays as it was, rated with data that is gone for now, unless GitHub calls the
    package malware, or its alerts changed and none is still waiting: then it is at least as severe as GitHub's rating makes it, and its
    new basis brings it back if it was accepted."""
    if g["malware"]:
        return package_finding(g)
    if not g["ready"] or g["waiting"] or old.basis == _basis(g):
        return old
    note = " The alerts on this package have changed since, and the CVE data to rank them is missing: see the Alerts page."
    return replace(old, severity=min(old.severity, g["severity"], key=SEV.index), basis=_basis(g), detail=old.detail.removesuffix(note)[:3900 - len(note)] + note)


def repo_finding(r: dict) -> Finding | None:
    """`github.repo`: this repository's alerts are not (all) known. A passing failure is given one more read first."""
    short = r["name"].split("/")[1]
    state, detail = r["state"], None
    if state in (github.DISABLED, github.MISSING, github.FORBIDDEN) or (state in (github.ERROR, github.LIMITED) and r["fails"] >= 2):
        head = {github.DISABLED: f"{short}: Dependabot alerts are turned off", github.MISSING: f"{short}: the token can't see this repository"}.get(
            state, f"{short}: its Dependabot alerts can't be read")
        kept = (f"What is shown is from {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(r['read_at']))}." if r["read_at"]
                else "They have never been read, so nothing is known about this repository.")
        detail = f"{r['error']} {kept}"
    elif state == github.OK and (r["skipped"] or r["truncated"]):
        head = f"{short}: some Dependabot alerts are missing here"
        detail = " ".join(x for x in (
            f"{r['skipped']} could not be read by this version of DaemonSight. One that was read before is shown as it was then." if r["skipped"] else "",
            f"It has more than {github.PER_PAGE * github.PAGES_MAX} open alerts; only the newest are read." if r["truncated"] else "",
            "See the repository's Security tab on GitHub for all of them.") if x)
    else:
        return None
    return Finding("github.repo", r["name"], "medium", head, detail[:3900], f"/alerts#{anchor('repo', r['name'])}", None,
                   f"{state}:{bool(r['skipped'])}:{r['truncated']}", "\n".join(HOWTO_REPO.get(state, ())) or None)


def unlisted(data: dict | None, repos: list[dict]) -> list[str]:
    """Repositories the token can see that are not on the system's list. `repos`: `load`'s."""
    chosen = {r["name"].casefold() for r in repos}
    return [n for n in ((data or {}).get("owned") or {}).get("names", []) if n.casefold() not in chosen]


def expiry_finding(expires: dict | None, prior: dict | None, now: float) -> Finding | None:
    at = (expires or {}).get("at")
    if not at or at - now > EXPIRY_DAYS * 86400:
        return None
    day = github.expiry_date(at)
    # A date per finding, so another token that also ends soon is news. The deadline counts in whole days from when the finding opened: it is
    # up to a day before GitHub's time, never after it, and there is none on the last day.
    old = (prior or {}).get(("github.token_expiry", day))
    since = old["first_seen"] if old is not None else now
    return Finding("github.token_expiry", day, "high", f"The GitHub token expires on {day}",
                   "After that date GitHub refuses it and no repository is checked. Replace it before then.", "/alerts#repos", None, day, HOWTO_TOKEN,
                   max(0, int((at - since) // 86400)) or None)


def unlisted_finding(names: list[str], owned: dict) -> Finding | None:
    """`owned`: the snapshot's. Its "new_at" is when a repository last appeared, and makes the key."""
    if not names:
        return None
    n, new = len(names), [x.split("/")[1] for x in names if x in (owned.get("new") or [])]
    key = f"repositories:{int(owned.get('new_at') or 0)}"
    if new:
        head = (f"New repository, not checked for vulnerable packages: {new[0]}" if len(new) == 1 else
                f"{len(new)} new repositories, not checked for vulnerable packages: {', '.join(new[:3])}" + (f" and {len(new) - 3} more" if len(new) > 3 else ""))
    else:
        head = (f"{names[0].split('/')[1]} is not checked for vulnerable packages" if n == 1 else
                f"{n} of your GitHub repositories are not checked for vulnerable packages")
    return Finding("github.unlisted", key, "medium", head[:300],
                   (f"The token can see {'it, but it is' if n == 1 else 'them, but they are'} not on this system's list: {', '.join(names)}.")[:3900],
                   "/alerts#repos", None, key, HOWTO_UNLISTED)


def evaluate(cfg, conn, system: str, data: dict | None, prior: dict | None, now: float) -> list[Finding]:
    """Every `github.*` finding that holds now. `prior` is the open ones (poll.open_findings)."""
    view = load(cfg, conn, system, data, now)
    out: list[Finding] = []
    refused = (data or {}).get("refused")
    if refused:
        out.append(Finding("github.token", "token", "high", "GitHub refuses the token: no repository is being checked",
                           f"{refused} New alerts are not seen until this is fixed; the ones shown are from the last good read.", "/alerts#repos",
                           None, "token", HOWTO_TOKEN))
    elif f := expiry_finding((data or {}).get("expires"), prior, now):
        out.append(f)
    if f := unlisted_finding(unlisted(data, view["repos"]), (data or {}).get("owned") or {}):
        out.append(f)
    out += [f for r in view["repos"] if (f := repo_finding(r))]
    packages = []
    for g in view["groups"]:
        old = held(prior, "github.alert", finding_key(g))
        if old is not None and view["cve_data"] == "missing":
            packages.append(_without_data(g, old))
        elif old is not None and not g["ready"]:
            packages.append(old)               # can't be ranked at the moment: it stays as it was
        elif g["ready"]:
            packages.append(package_finding(g))
    # One that is open already stays, whatever else came before it: leaving it out would call it resolved.
    kept = packages[:MAX_FINDINGS] + [f for f in packages[MAX_FINDINGS:] if (f.rule, f.key) in (prior or {})]
    if left := len(packages) - len(kept):
        out.append(Finding("github.repo", "(limit)", "medium", f"{left} packages with alerts have no finding",
                           f"DaemonSight opens {MAX_FINDINGS} at most, the most urgent first. The Alerts page lists them all.", "/alerts", None, "limit"))
    return out + kept

