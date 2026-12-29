"""Open Dependabot alerts from GitHub (remote/github.py, remote/github_rules.py): the client, what a failure does, the ranking, and
that nothing unread is ever shown as clear."""

import asyncio
import json
import logging
import time

import httpx
import pytest

from daemonsight import db
from daemonsight.cve import priority, run, store as cve_store
from daemonsight.remote import github, github_rules, poll, store
from daemonsight.remote.client import Net, RemoteError

from .fake_github import TOKEN, FakeGitHub, alert

NOW = 1_798_500_000.0
WEB, API = "example-org/website", "example-org/api"


@pytest.fixture
def conn(cfg):
    c = db.connect_writer(cfg.db_path)
    yield c
    c.close()


def add(cfg, conn, repos=(WEB,), exposed=True, token=TOKEN):
    store.add(conn, cfg.data_dir, "github", "github", github.BASE, token, interval=github.INTERVAL,
              repos=[{"repo": r, "exposed": exposed} for r in repos], now=NOW - 60)


def read(cfg, conn, fake, now=NOW):
    asyncio.run(poll.poll_one(conn, cfg, store.get(conn, "github"), Net(transport=fake), now))
    s = db.get_snapshot(conn, "github", github.SNAPSHOT)
    return s.data if s else None


def feed(cfg, conn, kev=(), ssvc=None, epss=None, records=True):
    """What the CVE chore keeps: the alerts' CVEs listed, KEV loaded, and each CVE's record."""
    c = cve_store.connect(cfg.cve_db_path)
    c.execute("INSERT OR REPLACE INTO feed (name, url, ok_at) VALUES ('kev', 'x', ?)", (NOW,))
    c.execute("DELETE FROM kev")
    c.executemany("INSERT INTO kev (cve) VALUES (?)", [(k,) for k in kev])
    snap = db.get_snapshot(conn, "github", github.SNAPSHOT)
    cves = github_rules.cves_of(snap.data)
    github_rules.match_host(c, "github", cves, "t")
    for cve in cves:
        if records:
            auto, impact = (ssvc or {}).get(cve, ("no", "partial"))
            c.execute("INSERT OR REPLACE INTO cve_record (cve, status, automatable, impact) VALUES (?, 'ok', ?, ?)", (cve, auto, impact))
        if (epss or {}).get(cve) is not None:
            c.execute("INSERT OR REPLACE INTO epss VALUES (?, ?, 0.9)", (cve, epss[cve]))
    c.close()


def findings(conn, rule="github.alert"):
    return conn.execute("SELECT * FROM findings WHERE host = 'github' AND rule = ? AND resolved_at IS NULL ORDER BY key", (rule,)).fetchall()


def rank(cfg, conn, now=NOW):
    poll.reconcile(conn, "github", "github", now, cfg)
    return findings(conn)


# --- what the form takes ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "ghp_" + "a" * 36, "github_pat_short", "github_pat_" + "a" * 30 + "\n x", "x" * 60])
def test_only_a_fine_grained_token_is_taken(bad):
    with pytest.raises(ValueError):
        github.clean_token(bad)
    assert github.clean_token(f" {TOKEN}\n") == TOKEN


def test_repositories_are_cleaned_and_each_listed_once():
    assert github.clean_repos(f"{WEB}\n\n https://github.com/{API}/ \nExample-Org/Website\nexample-org/x.git") == [WEB, API, "example-org/x"]
    for bad in ("", "website", "a/b/c", "example-org/..", "../x", "a b/c", "example-org/web?state=all", "https://evil.example/a/b", "-a/b"):
        with pytest.raises(ValueError):
            github.clean_repos(bad)
    with pytest.raises(ValueError):
        github.clean_repos([f"o/r{i}" for i in range(github.REPOS_MAX + 1)])


# --- the client ------------------------------------------------------------------------------------------------------------------

def test_the_client_can_ask_for_nothing_but_the_alerts_and_the_repository_names():
    api = github.Api(TOKEN, httpx.AsyncClient(transport=FakeGitHub({})))
    for path in ("/user", "/user/repos", "/user/repos?affiliation=owner&per_page=100&page=1&visibility=all", "/user/repos/1", "/repos/a/b", "/repos/a/b/dependabot/alerts", "/repos/a/b/dependabot/alerts/1", "/repos/a/b/contents/x",
                 "/repos/a/b/dependabot/alerts?state=open&per_page=100&after=x&state=all", "/repos/a/b/dependabot/alerts?state=open&per_page=100#x"):
        with pytest.raises(ValueError):
            asyncio.run(api._get(path))
    assert [m for m in dir(api) if not m.startswith("_")] == ["aclose", "alerts", "expires", "owned"]


# --- the token's expiry and repositories not on the list -----------------------------------------------------------------------------

@pytest.mark.parametrize("said, at", [
    ("2027-01-12 05:00:00 UTC", 1799730000), ("2027-01-12 00:00:00 -0500", 1799730000), ("2027-01-12T05:00:00Z", 1799730000),
    ("2027-01-12", 1799712000), ("next Tuesday", None), ("2027-13-45 05:00:00 UTC", None)])
def test_the_expiry_header_is_read_or_kept_as_it_came(said, at):
    assert github.parse_expiry(said) == {"at": at, "said": said}
    assert github.parse_expiry(None) is None and github.parse_expiry("") is None


def expiring(days):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(NOW + days * 86400, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def test_an_expiring_token_is_reported_two_weeks_before(cfg, conn):
    fake = FakeGitHub({WEB: []})
    add(cfg, conn)
    fake.expires = expiring(15)
    assert read(cfg, conn, fake)["expires"]["at"] and not findings(conn, "github.token_expiry")
    read(cfg, conn, fake, NOW + 86400 + 60)
    (f,) = findings(conn, "github.token_expiry")
    assert f["severity"] == "high" and f["deadline_days"] == 13 and expiring(15)[:10] in f["title"] and "Read-only" in f["howto"]
    read(cfg, conn, fake, NOW + 6 * 86400)
    (g,) = findings(conn, "github.token_expiry")
    assert (g["id"], g["title"], g["deadline_days"]) == (f["id"], f["title"], 13)        # the same finding and date, not a new message
    fake.token = "github_pat_" + "z" * 40                                                 # it ran out: the refused token takes over
    read(cfg, conn, fake, NOW + 16 * 86400)
    assert findings(conn, "github.token") and not findings(conn, "github.token_expiry")


def test_a_replaced_token_ends_the_reminder(cfg, conn):
    fake = FakeGitHub({WEB: []})
    add(cfg, conn)
    fake.expires = expiring(3)
    read(cfg, conn, fake)
    assert findings(conn, "github.token_expiry")
    fake.expires = expiring(300)
    read(cfg, conn, fake, NOW + 3600)
    assert not findings(conn, "github.token_expiry")


def test_the_expiry_reminder_reaches_a_default_channel(cfg, conn):
    from daemonsight.notify import engine
    conn.execute("INSERT INTO notify_channels (name, kind, created_at) VALUES ('Ops', 'discord', ?)", (NOW - 60,))
    fake = FakeGitHub({WEB: []})
    fake.expires = expiring(10)
    add(cfg, conn)
    read(cfg, conn, fake)
    kinds = []
    for at in (NOW + 1, NOW + 5 * 86400, NOW + 9.5 * 86400):
        engine.scan(conn, at)
        kinds.append([r["kind"] for r in conn.execute("SELECT kind FROM notify_events ORDER BY id")])
    assert kinds == [["opened"], ["opened"], ["opened", "deadline_soon"]]


def row_of(name, **kw):
    return {"full_name": name, "archived": False, "fork": False, "private": True, "description": "secret plans", **kw}


def test_a_repository_not_on_the_list_is_one_finding_that_returns_when_the_set_changes(cfg, conn):
    fake = FakeGitHub({WEB: []})
    fake.owned = [row_of("Example-Org/Website"), row_of("example-org/new-app"), row_of("example-org/old", archived=True),
                  row_of("example-org/copy", fork=True), row_of("../etc"), "junk"]
    add(cfg, conn)
    data = read(cfg, conn, fake)
    assert data["owned"]["names"] == ["example-org/new-app", "Example-Org/Website"] and "secret plans" not in json.dumps(data)
    (f,) = findings(conn, "github.unlisted")
    assert f["severity"] == "medium" and f["title"].startswith("new-app is not checked") and "website" not in f["detail"].lower()
    fake.owned.append(row_of("example-org/newer"))
    read(cfg, conn, fake, NOW + 3600)
    (g,) = findings(conn, "github.unlisted")
    assert g["title"].startswith("2 of your") and g["basis"] != f["basis"]
    store.set_repos(conn, "github", [{"repo": r, "exposed": True} for r in (WEB, "example-org/new-app", "example-org/newer")])
    poll.reconcile(conn, "github", "github", NOW + 3700, cfg)
    assert not findings(conn, "github.unlisted")


def test_the_list_of_repositories_has_pages(cfg, conn):
    fake = FakeGitHub({WEB: []})
    fake.owned = [row_of(f"example-org/r{i:03d}") for i in range(230)]
    add(cfg, conn)
    assert len(read(cfg, conn, fake)["owned"]["names"]) == 230


@pytest.mark.parametrize("status", [403, 500])
def test_a_list_of_repositories_that_cant_be_read_keeps_the_last_one_and_the_alerts(cfg, conn, status):
    fake = FakeGitHub({WEB: [alert(1)]})
    fake.owned = [row_of(WEB), row_of("example-org/new-app")]
    add(cfg, conn)
    read(cfg, conn, fake)
    fake.owned = status
    data = read(cfg, conn, fake, NOW + 3600)
    assert data["owned"]["names"] == ["example-org/new-app", WEB] and data["owned"]["read_at"] == NOW and f"HTTP {status}" in data["owned"]["error"]
    assert data["repos"][WEB]["state"] == "ok" and findings(conn, "github.unlisted")


def test_every_page_is_read(cfg, conn):
    add(cfg, conn)
    fake = FakeGitHub({WEB: [alert(i, f"p{i}") for i in range(1, 251)]})
    e = read(cfg, conn, fake)["repos"][WEB]
    assert len(e["alerts"]) == 250 and len(fake.reads) == 3 and not e["truncated"]


def test_more_pages_than_the_cap_is_said(cfg, conn, monkeypatch):
    monkeypatch.setattr(github, "PAGES_MAX", 2)
    add(cfg, conn)
    e = read(cfg, conn, FakeGitHub({WEB: [alert(i, f"p{i}") for i in range(1, 251)]}))["repos"][WEB]
    assert e["truncated"] and len(e["alerts"]) == 200
    assert "some Dependabot alerts are missing" in findings(conn, "github.repo")[0]["title"]


def test_the_next_page_is_built_here_and_never_taken_from_the_header():
    assert github.next_cursor('<https://evil.example/x?after=abc%3D>; rel="next", <https://api.github.com/y>; rel="last"') == "abc="
    assert github.next_cursor('<https://api.github.com/y?after=abc>; rel="prev"') is None and github.next_cursor(None) is None
    with pytest.raises(RemoteError):         # stopping quietly would drop alerts
        github.next_cursor('<https://api.github.com/y?page=2>; rel="next"')
    with pytest.raises(ValueError):
        github.path_for(WEB, "a&state=closed")


def test_a_redirect_is_not_followed(cfg, conn):
    add(cfg, conn)
    fake = FakeGitHub({WEB: "moved"})
    assert read(cfg, conn, fake)["repos"][WEB]["state"] == github.MISSING
    assert len(fake.reads) == 1


def test_an_alert_that_cannot_be_read_is_counted_and_reported(cfg, conn):
    add(cfg, conn)
    e = read(cfg, conn, FakeGitHub({WEB: [alert(1), {"number": 2, "state": "open"}, "junk", alert(3, state="fixed")]}))["repos"][WEB]
    assert [a["number"] for a in e["alerts"]] == [1] and e["skipped"] == 2
    assert "2 could not be read" in findings(conn, "github.repo")[0]["detail"]


# --- failures: never "all clear" ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("how, state, title", [("disabled", "disabled", "turned off"), ("missing", "missing", "can't see"),
                                               ("forbidden", "forbidden", "can't be read")])
def test_a_repository_that_cannot_be_read_is_a_finding_at_once_and_the_others_go_on(cfg, conn, how, state, title):
    add(cfg, conn, (WEB, API))
    data = read(cfg, conn, FakeGitHub({WEB: how, API: [alert(1)]}))
    assert data["repos"][WEB]["state"] == state and data["repos"][WEB]["read_at"] is None and data["repos"][API]["state"] == "ok"
    (f,) = findings(conn, "github.repo")
    assert f["key"] == WEB and title in f["title"] and "never been read" in f["detail"] and f["severity"] == "medium"
    view = github_rules.load(cfg, conn, "github", data, NOW)
    assert [r["alerts"] for r in view["repos"]] == [None, 1]


def test_a_repository_that_stops_being_readable_keeps_its_findings_with_their_age(cfg, conn):
    add(cfg, conn)
    fake = FakeGitHub({WEB: [alert(1)]})
    read(cfg, conn, fake)
    feed(cfg, conn, kev=["CVE-2026-140097"])
    assert len(rank(cfg, conn)) == 1
    fake.repos[WEB] = "disabled"
    data = read(cfg, conn, fake, NOW + 3600)
    assert data["repos"][WEB]["read_at"] == NOW and len(findings(conn)) == 1
    assert "What is shown is from 2026-12-2" in findings(conn, "github.repo")[0]["detail"]
    fake.repos[WEB] = []
    read(cfg, conn, fake, NOW + 7200)
    assert not findings(conn) and not findings(conn, "github.repo")


def test_a_passing_failure_is_a_finding_the_second_time(cfg, conn):
    add(cfg, conn, (API, WEB))
    fake = FakeGitHub({API: [], WEB: "error"})
    read(cfg, conn, fake)
    assert not findings(conn, "github.repo")
    read(cfg, conn, fake, NOW + 3600)
    assert "can't be read" in findings(conn, "github.repo")[0]["title"]


def test_a_refused_token_is_a_high_finding_at_once_and_keeps_the_alerts(cfg, conn):
    add(cfg, conn)
    fake = FakeGitHub({WEB: [alert(1)]})
    read(cfg, conn, fake)
    feed(cfg, conn)
    rank(cfg, conn)
    fake.token = "github_pat_another_one_entirely_0123456789"
    read(cfg, conn, fake, NOW + 3600)
    (f,) = findings(conn, "github.token")
    assert f["severity"] == "high" and "401" in f["detail"] and len(findings(conn)) == 1
    read(cfg, conn, fake, NOW + 9 * 3600)
    assert not findings(conn, "remote.unreachable")          # one finding for it, not two
    fake.token = TOKEN
    read(cfg, conn, fake, NOW + 10 * 3600)
    assert not findings(conn, "github.token") and len(findings(conn)) == 1


def test_a_missing_token_file_is_the_same_finding(cfg, conn):
    add(cfg, conn)
    store.delete_key(cfg.data_dir, "github")
    fake = FakeGitHub({WEB: []})
    read(cfg, conn, fake)
    assert findings(conn, "github.token") and not fake.requests


def test_github_out_of_reach_is_unreachable_and_keeps_the_alerts(cfg, conn):
    add(cfg, conn, (WEB, API))
    fake = FakeGitHub({WEB: [alert(1)], API: []})
    read(cfg, conn, fake)
    feed(cfg, conn)
    rank(cfg, conn)
    fake.repos = {WEB: "down", API: "down"}
    n = len(fake.reads)
    for h in range(1, 5):
        read(cfg, conn, fake, NOW + h * 3600)
    assert len(fake.reads) == n + 4                        # it stops at the first repository
    assert findings(conn, "remote.unreachable") and len(findings(conn)) == 1


def test_a_rate_limit_pauses_until_the_time_github_gave(cfg, conn):
    add(cfg, conn, (WEB, API))
    fake = FakeGitHub({WEB: "limited", API: [alert(1)]})
    data = read(cfg, conn, fake)
    assert data["until"] == NOW + 120 and len(fake.reads) == 1
    assert {e["state"] for e in data["repos"].values()} == {"limited"} and all(e["read_at"] is None for e in data["repos"].values())
    read(cfg, conn, fake, NOW + 60)
    assert len(fake.reads) == 1                            # still paused: nothing is sent
    fake.repos[WEB] = []
    data = read(cfg, conn, fake, NOW + 121)
    assert {e["state"] for e in data["repos"].values()} == {"ok"}


def test_the_token_is_in_no_log_event_finding_or_snapshot(cfg, conn, caplog):
    caplog.set_level(logging.DEBUG)
    add(cfg, conn, (WEB, API))
    for repos in ({WEB: [alert(1)], API: "down"}, {WEB: "down", API: "down"}, {WEB: "forbidden", API: "error"}):
        read(cfg, conn, FakeGitHub(repos), NOW)
    read(cfg, conn, FakeGitHub({WEB: []}, token="github_pat_another_one_entirely_0123456789"), NOW)
    dump = "\n".join(conn.iterdump()) + caplog.text
    assert TOKEN not in dump and TOKEN[:24] not in dump
    assert store.key_path(cfg.data_dir, "github").stat().st_mode & 0o777 == 0o600


# --- ranking -----------------------------------------------------------------------------------------------------------------------

def ranked(cfg, conn, alerts, exposed=True, repos=None, **data):
    add(cfg, conn, exposed=exposed)
    read(cfg, conn, FakeGitHub(repos or {WEB: alerts}))
    feed(cfg, conn, **data)
    return rank(cfg, conn)


@pytest.mark.parametrize("exposed, scope, kev, ssvc, severity, days", [
    (True, "runtime", True, ("yes", "total"), "critical", 3), (True, "runtime", False, ("yes", "total"), "critical", 3),
    (True, "runtime", False, ("no", "partial"), "medium", 60), (False, "runtime", False, ("yes", "total"), "medium", 60),
    (False, "runtime", False, ("no", "partial"), "low", None), (True, "development", False, ("yes", "total"), "medium", 60),
    (True, "development", True, ("yes", "total"), "critical", 3), (False, "development", True, ("no", "partial"), "high", 14),
    (True, None, False, ("no", "total"), "high", 14)])
def test_the_table_decides_with_the_repositorys_exposure(cfg, conn, exposed, scope, kev, ssvc, severity, days):
    cve = "CVE-2026-140097"
    (f,) = ranked(cfg, conn, [alert(1, scope=scope)], exposed, kev=[cve] if kev else [], ssvc={cve: ssvc})
    assert (f["severity"], f["deadline_days"]) == (severity, days)


def test_an_exploited_flaw_is_always_high_or_critical():
    t = priority.bundled()
    assert {t.severity[r.days] for (e, k, a, i), r in t.rows.items() if k} == {"critical", "high"}


def test_an_exploited_flaw_says_so_and_comes_first(cfg, conn):
    fs = ranked(cfg, conn, [alert(1, "aaa", cve="CVE-2026-1111", ghsa="GHSA-aaaa-aaaa-aaaa"), alert(2, "vite", scope="development")],
                kev=["CVE-2026-140097"], ssvc={"CVE-2026-1111": ("yes", "total"), "CVE-2026-140097": ("no", "partial")})
    view = github_rules.load(cfg, conn, "github", db.get_snapshot(conn, "github", github.SNAPSHOT).data, NOW)
    assert [(g["package"], g["severity"]) for g in view["groups"]] == [("vite", "high"), ("aaa", "critical")]
    vite = next(f for f in fs if "vite" in f["key"])
    assert vite["title"] == "website: vite has CVE-2026-140097, which is being exploited (CISA KEV); fix within 14 days"
    assert "development-only" in vite["detail"] and "GitHub Dependabot" in vite["detail"]


@pytest.mark.parametrize("said, severity", [("critical", "high"), ("high", "high"), ("medium", "medium"), ("low", "medium")])
def test_an_advisory_with_no_cve_follows_githubs_rating(cfg, conn, said, severity):
    (f,) = ranked(cfg, conn, [alert(1, cve=None, severity=said)])
    assert f["severity"] == severity and f["deadline_days"] is None and f"GitHub rates it {said}" in f["title"] and "not CISA's" in f["detail"]


def test_malware_is_critical_and_says_to_remove_it(cfg, conn):
    (f,) = ranked(cfg, conn, [alert(1, "evil-pkg", cve=None, classification="malware", severity="low", fixed=None)])
    assert f["severity"] == "critical" and "malware" in f["title"] and "Remove the package" in f["howto"]


def test_one_finding_per_package_with_the_version_that_fixes_all(cfg, conn):
    (f,) = ranked(cfg, conn, [alert(1, cve="CVE-2026-0001", ghsa="GHSA-aaaa-aaaa-aaaa", fixed="8.3.7"),
                              alert(2, cve="CVE-2026-0002", ghsa="GHSA-bbbb-bbbb-bbbb", fixed="8.10.0"),
                              alert(3, cve="CVE-2026-0002", ghsa="GHSA-bbbb-bbbb-bbbb", fixed="8.10.0", manifest="docs/package-lock.json")])
    assert "2 known flaws" in f["title"] and "8.10.0 fixes all of them" in f["detail"] and "docs/package-lock.json" in f["detail"]


@pytest.mark.parametrize("newest_first", [False, True])
def test_two_release_branches_of_one_advisory_keep_their_own_fix(cfg, conn, newest_first):
    """An advisory has a fixed version per branch. The lower one alone would leave the other manifest open."""
    pair = [alert(1, fixed="6.4.2", vrange=">= 6.0.0, < 6.4.2", scope="development"),
            alert(2, fixed="8.3.7", vrange=">= 8.3.0, < 8.3.7", manifest="docs/package-lock.json")]
    cve = "CVE-2026-140097"
    (f,) = ranked(cfg, conn, pair[::-1] if newest_first else pair, kev=[cve], ssvc={cve: ("yes", "total")})
    assert "Version 8.3.7 fixes it" in f["detail"] and "to 8.3.7 or later" in f["howto"]
    assert "6.4.2 (for >= 6.0.0, < 6.4.2)" in f["detail"] and "8.3.7 (for >= 8.3.0, < 8.3.7)" in f["detail"]
    assert "development-only" not in f["detail"] and f["deadline_days"] == 3


def test_a_branch_without_a_fix_is_said():
    text = github_rules.fixed_text({"fixes": [("< 2", "2.0.0"), (">= 3", "")]})
    assert text == "fixed in 2.0.0 (for < 2); no fixed version yet for >= 3"


def test_the_worst_unranked_alert_gives_the_title(cfg, conn):
    (f,) = ranked(cfg, conn, [alert(1, cve=None, ghsa="GHSA-aaaa-aaaa-aaaa", severity="high"),
                              alert(2, cve=None, ghsa="GHSA-bbbb-bbbb-bbbb", severity="critical")])
    assert f["title"].endswith("GitHub rates it critical") and f["severity"] == "high"


def test_versions_that_are_not_plain_numbers_are_not_compared():
    v = lambda *x: github_rules.fixed_version([{"fixes": [("", i)]} for i in x])  # noqa: E731
    assert v("1.2.0", "1.10") == "1.10" and v("2.0.0-rc.1") == "2.0.0-rc.1" and v("2.0.0-rc.1", "1.9.0") == "" and v("1.0.0", "") == ""


def test_the_same_flaw_from_two_sources_is_one_entry():
    base = {"ids": ["CVE-2026-1"], "id": "CVE-2026-1", "manifests": ["a"], "sources": ["dependabot"], "kev": False, "epss": None, "rating": None, "severity": "medium",
            "github": "medium", "scope": "runtime", "relationship": "", "fixes": [("< 2", "2.0.0")]}
    items = [dict(base)]
    github_rules._add(items, {**base, "ids": ["CVE-2026-1", "GHSA-x"], "sources": ["osv"], "manifests": ["b"], "severity": "high"})
    assert len(items) == 1 and items[0]["severity"] == "high" and items[0]["sources"] == ["dependabot", "osv"] and items[0]["manifests"] == ["a", "b"]


# --- no half-ranked messages ----------------------------------------------------------------------------------------------------------

def test_a_new_alert_waits_for_its_cve_data_but_not_for_long(cfg, conn):
    add(cfg, conn)
    data = read(cfg, conn, FakeGitHub({WEB: [alert(1)]}))
    assert not findings(conn)
    assert github_rules.load(cfg, conn, "github", data, NOW)["groups"][0]["waiting"] == 1
    feed(cfg, conn, records=False)
    assert not rank(cfg, conn, NOW + 60)
    feed(cfg, conn)
    assert rank(cfg, conn, NOW + 120)


def test_an_alert_is_reported_after_an_hour_with_what_is_known(cfg, conn):
    add(cfg, conn)
    read(cfg, conn, FakeGitHub({WEB: [alert(1)]}))
    (f,) = rank(cfg, conn, NOW + github_rules.WAIT_SECONDS)
    assert f["severity"] == "high" and "no CVE data" in f["detail"]


def test_an_exploited_flaw_does_not_wait_for_its_record(cfg, conn):
    add(cfg, conn)
    read(cfg, conn, FakeGitHub({WEB: [alert(1)]}))
    feed(cfg, conn, kev=["CVE-2026-140097"], records=False)
    assert rank(cfg, conn)[0]["severity"] in ("high", "critical")


def test_losing_the_cve_data_leaves_the_findings_as_they_are(cfg, conn):
    (before,) = ranked(cfg, conn, [alert(1)], kev=["CVE-2026-140097"], ssvc={"CVE-2026-140097": ("yes", "total")})
    cfg.cve_db_path.unlink()
    (after,) = rank(cfg, conn, NOW + 5 * 3600)
    assert (after["title"], after["severity"], after["first_seen"]) == (before["title"], before["severity"], before["first_seen"])


def test_with_cve_matching_off_githubs_ratings_are_used(cfg, conn):
    cfg.cve.enabled = False
    add(cfg, conn)
    read(cfg, conn, FakeGitHub({WEB: [alert(1, severity="medium")]}))
    assert findings(conn)[0]["severity"] == "medium"


def test_an_accepted_finding_returns_for_a_new_advisory_and_not_for_a_new_rating(cfg, conn):
    fake = FakeGitHub({WEB: [alert(1)]})
    add(cfg, conn)
    read(cfg, conn, fake)
    feed(cfg, conn)
    basis = rank(cfg, conn)[0]["basis"]
    feed(cfg, conn, kev=["CVE-2026-140097"])
    assert rank(cfg, conn)[0]["basis"] == basis
    fake.repos[WEB].append(alert(2, cve="CVE-2026-0002", ghsa="GHSA-bbbb-bbbb-bbbb"))
    read(cfg, conn, fake, NOW + 3600)
    assert findings(conn)[0]["basis"] == basis               # the new one still waits for its data
    feed(cfg, conn)
    assert rank(cfg, conn, NOW + 3660)[0]["basis"] != basis


def test_an_exploited_flaw_is_first_in_a_message_that_is_cut(cfg, conn):
    from datetime import timezone

    from daemonsight.notify import channels, engine, render
    conn.execute("INSERT INTO notify_channels (name, kind, created_at) VALUES ('Ops', 'discord', ?)", (NOW - 60,))
    many = [alert(i, f"a-package-{i}", cve=f"CVE-2026-{1000 + i}", ghsa=f"GHSA-aaaa-aaaa-{i:04d}") for i in range(1, 60)]
    ranked(cfg, conn, [*many, alert(99, "zzz", scope="development")], kev=["CVE-2026-140097"],
           ssvc={**{a["security_advisory"]["cve_id"]: ("yes", "total") for a in many}, "CVE-2026-140097": ("no", "partial")})
    engine.scan(conn, NOW + 1)
    rows = conn.execute("SELECT * FROM notify_events").fetchall()
    note = engine.build_alert_note(rows, channels.all_channels(conn)[0], "https://hub.example.com", NOW + 1, timezone.utc)
    text = render.discord_payload(note)["embeds"][0]["description"]
    assert "more" in text and "zzz" in text.splitlines()[1] and "**High**" in text.splitlines()[1]


# --- the chore ------------------------------------------------------------------------------------------------------------------------

def test_the_cve_chore_lists_the_alerts_cves_and_ranks_them(cfg, conn, monkeypatch):
    async def none(*a, **k):
        return False
    for name in ("_refresh", "_refresh_alpine", "_refresh_ubuntu", "_refresh_opnsense"):
        monkeypatch.setattr(run.Chore, name, none)

    async def fetched(self, now):
        c = self.factory()
        got = [r["cve"] for r in run.records.wanted(c)]
        c.executemany("INSERT OR REPLACE INTO cve_record (cve, status, automatable, impact) VALUES (?, 'ok', 'yes', 'total')", [(x,) for x in got])
        c.close()
    monkeypatch.setattr(run.Chore, "_fetch_records", fetched)
    add(cfg, conn)
    fake = FakeGitHub({WEB: [alert(1), alert(2, "left-pad", cve=None, ghsa="GHSA-cccc-cccc-cccc")]})
    read(cfg, conn, fake)
    c = cve_store.connect(cfg.cve_db_path)
    c.execute("INSERT INTO feed (name, url, ok_at) VALUES ('kev', 'x', ?)", (NOW,))
    c.close()
    chore = run.Chore(cfg, conn)
    asyncio.run(chore.run_once(NOW + 60))
    assert {(f["key"].split(":")[1], f["severity"]) for f in findings(conn)} == {("vite", "critical"), ("left-pad", "high")}
    asyncio.run(chore.run_once(NOW + 120))                    # `_forget` leaves the listed CVEs alone
    c = cve_store.connect(cfg.cve_db_path)
    assert c.execute("SELECT COUNT(*) FROM match WHERE host = 'github:github'").fetchone()[0] == 1
    c.close()
    store.remove(conn, cfg.data_dir, "github")
    asyncio.run(chore.run_once(NOW + 180))
    c = cve_store.connect(cfg.cve_db_path)
    assert c.execute("SELECT COUNT(*) FROM match").fetchone()[0] == 0
    c.close()


# --- storage ----------------------------------------------------------------------------------------------------------------------------

def test_repositories_are_kept_only_for_github(cfg, conn):
    add(cfg, conn, (WEB, API))
    assert store.repos(store.get(conn, "github")) == [{"repo": WEB, "exposed": True}, {"repo": API, "exposed": True}]
    with pytest.raises(ValueError):
        store.add(conn, cfg.data_dir, "g2", "github", github.BASE, TOKEN)
    with pytest.raises(ValueError):
        store.add(conn, cfg.data_dir, "tower", "unraid", "https://t", "k" * 20, repos=[{"repo": WEB, "exposed": True}])


def test_an_older_database_gets_the_repos_column(cfg):
    c = db.connect_writer(cfg.db_path)
    c.execute("ALTER TABLE remotes DROP COLUMN repos")
    c.execute("PRAGMA user_version=12")
    db.migrate(c)
    assert "repos" in {r[1] for r in c.execute("PRAGMA table_info(remotes)")} and c.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    c.close()


def test_the_test_button_reports_each_repository():
    async def go(repos):
        return await github.probe(Net(transport=FakeGitHub(repos)), TOKEN, list(repos), time.time())
    p = asyncio.run(go({WEB: [alert(1)], API: "disabled"}))
    assert p.ok and [s["state"] for s in p.sources] == ["ok", "disabled"] and ("Open alerts", "1") in p.facts
    assert not asyncio.run(go({WEB: "disabled"})).ok
