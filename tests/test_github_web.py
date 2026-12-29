"""The pages of a GitHub system (web/github_views.py): Overview, Alerts, the exposure form and the Hosts row. Nothing unread may
show as zero or clear, the text from GitHub is escaped, and the token is in no page."""

import asyncio
import html as htmllib
import logging
import re
import time
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient

from daemonsight import db
from daemonsight.findings import anchor
from daemonsight.remote import github, poll, store
from daemonsight.remote.client import Net
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .fake_github import TOKEN, FakeGitHub, alert
from .test_github import add, feed, read
from .test_hub import hub_cfg  # noqa: F401 (fixture)
from .test_provenance import check_panels

WEB, API = "example-org/website", "example-org/api"
KEV, OTHER = "CVE-2026-140097", "CVE-2026-1111"
EXPLOITED = alert(1, "vite")
QUIET = alert(2, "left-pad", cve=OTHER, ghsa="GHSA-aaaa-aaaa-aaaa", severity="low", fixed="1.3.0", scope="development")


@pytest.fixture
def cfg(hub_cfg):
    hub_cfg.cve.enabled = True
    return hub_cfg


@pytest.fixture
def conn(cfg):
    c = db.connect_writer(cfg.db_path)
    yield c
    c.close()


@pytest.fixture
def fake():
    return FakeGitHub({WEB: [EXPLOITED, QUIET], API: []})


def browser(cfg, fake, signed_in=True) -> TestClient:
    c = TestClient(create_app(cfg, remote_net=Net(transport=fake)), follow_redirects=False)
    if signed_in:
        assert c.post("/login", data={"password": PASSWORD, "next": "/"}).status_code == 303
    return c


def seed(cfg, conn, fake, repos=(WEB, API), ranked=True):
    """Add the system, read it once and, when `ranked`, give the hub the CVE data as the chore would."""
    add(cfg, conn, repos)
    read(cfg, conn, fake, time.time())
    if ranked:
        feed(cfg, conn, kev=[KEV], ssvc={KEV: ("yes", "total"), OTHER: ("no", "partial")})
        poll.reconcile(conn, "github", "github", time.time(), cfg)


def row(page: str, row_id: str) -> str:
    """The markup of one table row, or of one row's fold and cells."""
    m = re.search(r'<tr id="' + re.escape(row_id) + r'" data-row>(.*?)</tr>', page, re.S)
    assert m, row_id
    return m.group(1)


def cell(markup: str, label: str) -> str:
    """One cell's visible words, without its source panel."""
    m = re.search(r'<td[^>]*data-label="' + label + r'"[^>]*>(.*?)</td>', markup, re.S)
    assert m, label
    body = re.sub(r"<div popover.*?</dl>.*?</div>\s*(</div>)?", " ", m.group(1), flags=re.S)
    return " ".join(htmllib.unescape(re.sub(r"<[^>]+>", " ", body)).split())


def card(page: str, card_id: str) -> str:
    return page.split(f'id="{card_id}"', 1)[1].split("</section>")[0]


VITE, PAD = anchor("gh", WEB, "npm", "vite"), anchor("gh", WEB, "npm", "left-pad")


def test_the_pages_render_the_ranked_alerts(cfg, conn, fake):
    seed(cfg, conn, fake)
    c = browser(cfg, fake)
    page = c.get("/h/github/alerts").text
    check_panels(page)
    assert page.index(f'id="{VITE}"') < page.index(f'id="{PAD}"')             # exploited first, as load() orders them
    vite = row(page, VITE)
    assert cell(vite, "Fix within") == "3 days" and cell(vite, "Fixed in") == "8.3.7" and cell(vite, "Status") == "Unexpected"
    assert cell(vite, "Alerts") == "1 Exploited" and "1 advisory" in vite and "GitHub Dependabot" in vite and "package-lock.json" in vite
    assert 'href="https://github.com/example-org/website/security/dependabot/1"' in vite
    pad = row(page, PAD)
    assert "development only" in pad and "Exploited" not in pad and cell(pad, "Fix within") == "Next upgrade"
    assert "ranked by CISA BOD 26-04" in page and "Publicly exposed" in vite and "a development-only package" in pad
    assert "no alerts does not mean no risk" in page and "even if the running site has not been updated" in page
    assert cell(row(page, anchor("repo", WEB)), "Open alerts") == "2" and cell(row(page, anchor("repo", API)), "Open alerts") == "0"
    assert "Read" in cell(row(page, anchor("repo", WEB)), "State")

    home = c.get("/h/github/").text
    check_panels(home)
    for word in ("2 of 2", "Exploited (CISA KEV)", "1 package", "website: vite has CVE-2026-140097", "Last read"):
        assert word in home, word
    assert f'href="/h/github/alerts#{VITE}"' in home and 'href="/h/github/alerts"' in home and 'href="/h/github/report"' in home
    assert c.get("/h/github/report").status_code == 200
    partial = c.get("/h/github/partials/alerts").text
    assert f'id="{VITE}"' in partial and 'id="repos"' not in partial          # the form is outside the live part
    assert c.get("/h/github/partials/overview").status_code == 200
    for other in ("devices", "exposure", "disks", "firewall"):
        assert c.get(f"/h/github/{other}").status_code == 404, other
    assert c.get("/h/hub/alerts").status_code == 404


def test_the_hosts_page_row(cfg, conn, fake):
    seed(cfg, conn, fake)
    hosts = browser(cfg, fake).get("/").text
    assert "GitHub · API" in hosts and "api.github.com" in hosts and 'href="/remotes/github/edit"' in hosts and "Reachable" in hosts
    assert "Unraid · API" not in hosts


def test_every_listed_section_is_in_its_page(cfg, conn, fake):
    from .test_sections import check_registry
    add(cfg, conn, (WEB, API))
    c = browser(cfg, fake)
    check_registry(c, "/h/github", "github")          # never read: the cards are there all the same
    read(cfg, conn, fake, time.time())
    check_registry(c, "/h/github", "github")


def test_every_finding_links_to_something_on_the_page(cfg, conn, fake):
    fake.repos[API] = "disabled"
    seed(cfg, conn, fake)
    page = browser(cfg, fake).get("/h/github/alerts").text
    links = [r["link"] for r in conn.execute("SELECT link FROM findings WHERE host='github' AND resolved_at IS NULL")]
    assert len(links) == 3
    for link in links:
        assert f'id="{link.split("#")[1]}"' in page, link


def test_every_cell_is_labelled_for_a_phone(cfg, conn, fake):
    seed(cfg, conn, fake)
    page = browser(cfg, fake).get("/h/github/alerts").text
    rows = re.findall(r"<tr[^>]*data-row[^>]*>(.*?)</tr>", page, re.S)
    assert len(rows) == 4
    for tr in rows:
        for td in re.findall(r"<td\b([^>]*)>", tr):
            assert "data-label=" in td


def test_no_open_alerts_names_what_was_read(cfg, conn, fake):
    fake.repos = {WEB: [], API: []}
    seed(cfg, conn, fake)
    c = browser(cfg, fake)
    assert "No open alerts in the 2 repositories that were read." in c.get("/h/github/alerts").text
    fake.repos[API] = "forbidden"
    read(cfg, conn, fake, time.time())
    page = c.get("/h/github/alerts").text
    assert "No open alerts in the 1 repository that was read. 1 was not read." in page and "all clear" not in page.lower()
    assert "Not allowed" in cell(row(page, anchor("repo", API)), "State")


def test_alerts_that_could_not_be_parsed_are_not_reported_as_none(cfg, conn, fake):
    fake.repos = {WEB: [{"number": 2, "state": "open"}], API: []}
    seed(cfg, conn, fake)
    page = browser(cfg, fake).get("/h/github/alerts").text
    assert "No readable alerts" in page and "1 alert could not be read" in page
    assert "1 could not be read" in cell(row(page, anchor("repo", WEB)), "Open alerts")


def test_a_system_never_read_shows_no_zero(cfg, conn, fake):
    add(cfg, conn, (WEB, API))
    c = browser(cfg, fake)
    page = c.get("/h/github/alerts").text
    assert "No repository has been read yet." in page and "No open alerts" not in page and "0 total" not in page
    for name in (WEB, API):
        r = row(page, anchor("repo", name))
        assert cell(r, "Open alerts") == "Not read" and cell(r, "Packages") == "—" and cell(r, "State") == "Not read yet Never read"
    home = c.get("/h/github/").text
    glance = card(home, "glance")
    assert "0 of 2" in glance and "Not read" in glance and ">0<" not in glance and "Not read yet" in home


def test_a_repository_with_alerts_off_is_not_shown_as_zero(cfg, conn, fake):
    fake.repos[API] = "disabled"
    seed(cfg, conn, fake)
    c = browser(cfg, fake)
    r = row(c.get("/h/github/alerts").text, anchor("repo", API))
    assert cell(r, "Open alerts") == "Not read"
    state = cell(r, "State")
    assert state.startswith("Alerts are off Unexpected") and "turned off for this repository" in state and state.endswith("Never read")
    glance = card(c.get("/h/github/").text, "glance")
    assert "1 of 2" in glance and "1 not read" in glance and "1 repository never read, not counted" in glance
    fake.repos[WEB] = "disabled"
    store.update(conn, cfg.data_dir, "github", url=github.BASE, tls="verify", pin=None, cert=None, interval=github.INTERVAL, enabled=True,
                 repos=[{"repo": API, "exposed": True}])
    conn.execute("DELETE FROM snapshots WHERE host='github'")
    read(cfg, conn, fake, time.time())
    assert "No repository read" in c.get("/h/github/").text


def test_a_repository_that_stops_being_readable_shows_its_age(cfg, conn, fake):
    add(cfg, conn, (WEB, API))
    read(cfg, conn, fake, time.time() - 2 * 86400)
    feed(cfg, conn, kev=[KEV])
    fake.repos[WEB] = "disabled"
    read(cfg, conn, fake, time.time())
    page = browser(cfg, fake).get("/h/github/alerts").text
    assert "last read 2 d ago" in cell(row(page, VITE), "Repository")
    r = row(page, anchor("repo", WEB))
    assert cell(r, "Open alerts") == "2" and "Last read 2 d ago" in cell(r, "State")


def test_a_refused_token(cfg, conn, fake):
    seed(cfg, conn, fake)
    fake.token = "github_pat_another_one_entirely_0123456789"
    read(cfg, conn, fake, time.time())
    c = browser(cfg, fake)
    page = c.get("/h/github/alerts").text
    check_panels(page)
    assert "GitHub refused the token (HTTP 401)" in page and "Token refused · last read" in page
    for name in (WEB, API):
        assert cell(row(page, anchor("repo", name)), "State").startswith("Token refused Last read")
    assert cell(row(page, VITE), "Status") == "Unexpected"                     # the last alerts stay
    assert 'name="rule" value="github.token"' in page                          # and it can be accepted from the card's panel
    assert "0 of 2" in card(c.get("/h/github/").text, "glance")


def test_an_unreachable_github_is_said(cfg, conn, fake):
    seed(cfg, conn, fake)
    fake.repos = {WEB: "down", API: "down"}
    read(cfg, conn, fake, time.time())
    page = browser(cfg, fake).get("/h/github/alerts").text
    assert "The last read failed: Could not reach GitHub" in page and f'id="{VITE}"' in page


def test_with_cve_matching_off_nothing_is_called_exploited_or_clear_of_it(cfg, conn, fake):
    cfg.cve.enabled = False
    fake.repos[WEB] = [alert(1, severity="high")]
    seed(cfg, conn, fake, ranked=False)
    c = browser(cfg, fake)
    page = c.get("/h/github/alerts").text
    assert "CVE matching is off, so the alerts follow GitHub's own ratings." in page
    assert "read hourly." in page and "ranked by CISA BOD" not in page
    assert cell(row(page, VITE), "Fix within") == "GitHub: high"
    glance = card(c.get("/h/github/").text, "glance")
    assert "Not known" in glance and "0 packages" not in glance


def test_before_the_cve_data_is_in(cfg, conn, fake):
    seed(cfg, conn, fake, ranked=False)
    c = browser(cfg, fake)
    page = c.get("/h/github/alerts").text
    assert "The CVE data is not in yet" in page
    vite = row(page, VITE)
    assert cell(vite, "Fix within") == "Waiting for CVE data" and cell(vite, "Status") == "—" and "waiting for CVE data" in vite
    assert "Not known" in card(c.get("/h/github/").text, "glance")


def test_malware_and_a_package_without_a_fix(cfg, conn, fake):
    fake.repos[WEB] = [alert(1, "evil-pkg", cve=None, classification="malware", severity="low", fixed=None)]
    seed(cfg, conn, fake)
    r = row(browser(cfg, fake).get("/h/github/alerts").text, anchor("gh", WEB, "npm", "evil-pkg"))
    assert cell(r, "Fix within") == "Remove now" and cell(r, "Fixed in") == "No fix yet" and cell(r, "Alerts") == "1 Malware"


def test_one_advisory_in_two_manifests_is_counted_as_github_counts_it(cfg, conn, fake):
    fake.repos[WEB] = [alert(1), alert(2, manifest="docs/package-lock.json")]
    seed(cfg, conn, fake)
    page = browser(cfg, fake).get("/h/github/alerts").text
    r = row(page, VITE)
    assert cell(r, "Alerts").startswith("2") and "1 advisory" in r and "docs/package-lock.json, package-lock.json" in r
    assert cell(row(page, anchor("repo", WEB)), "Open alerts") == "2"


def test_an_advisory_with_a_fix_per_branch_shows_both(cfg, conn, fake):
    fake.repos[WEB] = [alert(1, fixed="6.4.2", vrange=">= 6.0.0, < 6.4.2"), alert(2, manifest="docs/package-lock.json")]
    seed(cfg, conn, fake)
    r = htmllib.unescape(row(browser(cfg, fake).get("/h/github/alerts").text, VITE))
    assert cell(r, "Fixed in") == "8.3.7" and "fixed in 6.4.2 (for >= 6.0.0, < 6.4.2) or 8.3.7" in r


def test_while_the_cve_data_is_rebuilt_the_row_keeps_the_findings_deadline(cfg, conn, fake):
    seed(cfg, conn, fake)
    cfg.cve_db_path.unlink()
    conn.execute("UPDATE snapshots SET data = replace(data, '\"seen\"', '\"was\"') WHERE host = 'github'")       # past the one-hour wait
    poll.reconcile(conn, "github", "github", time.time(), cfg)
    page = browser(cfg, fake).get("/h/github/alerts").text
    assert cell(row(page, VITE), "Fix within") == "3 days" and cell(row(page, PAD), "Fix within") == "Waiting for CVE data"


def test_a_long_list_of_advisories_is_cut_and_says_so(cfg, conn, fake):
    fake.repos[WEB] = [alert(i, cve=f"CVE-2026-{1000 + i}", ghsa=f"GHSA-aaaa-aaaa-{i:04d}") for i in range(1, 36)]
    seed(cfg, conn, fake, ranked=False)
    r = row(browser(cfg, fake).get("/h/github/alerts").text, VITE)
    assert r.count("<li>") == 30 and "5 more:" in r and "35 advisories" in r


def test_the_page_says_when_the_token_expires_and_what_is_not_on_the_list(cfg, conn, fake):
    from datetime import datetime, timedelta, timezone
    fake.expires = (datetime.now(timezone.utc) + timedelta(days=60, hours=1)).strftime("%Y-%m-%d %H:%M:%S UTC")
    fake.owned = [{"full_name": n} for n in (WEB, API, "example-org/new-app")]
    seed(cfg, conn, fake)
    c = browser(cfg, fake)
    repos = card(c.get("/h/github/alerts").text, "repos")
    assert f"Token expires: {fake.expires[:10]}" in repos and "(in 60 days)" in repos and "1 not on the list" in repos and "example-org/new-app" in repos
    assert fake.expires[:10] in card(c.get("/h/github/").text, "glance")
    fake.expires = (datetime.now(timezone.utc) + timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S UTC")
    fake.owned = 403
    read(cfg, conn, fake, time.time())
    page = c.get("/h/github/alerts").text
    check_panels(page)
    repos = card(page, "repos")
    assert "replace it" in repos and 'name="rule" value="github.token_expiry"' in repos and Forms(page).deepest == 1
    assert "Could not check for new repositories: GitHub won&#39;t let this token list repositories (HTTP 403)." in repos
    fake.expires = None
    read(cfg, conn, fake, time.time())
    assert "GitHub gave no date" in card(c.get("/h/github/").text, "glance")


def test_text_from_github_is_escaped(cfg, conn, fake):
    evil = "<script>alert(1)</script>"
    fake.repos[WEB] = [alert(1, evil, summary="[x](javascript:alert(2)) <img src=x onerror=alert(3)>", manifest='"><script>m()</script>')]
    seed(cfg, conn, fake)
    c = browser(cfg, fake)
    for path in ("/h/github/alerts", "/h/github/", "/h/github/report", "/h/github/partials/alerts"):
        page = c.get(path).text
        assert "<script>alert" not in page and "<script>m()" not in page and "<img src=x" not in page, path
        assert not re.search(r'href="\s*javascript:', page), path
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in c.get("/h/github/alerts").text
    report = c.get("/h/github/report.md").text
    assert "<script>" not in report.replace("\\<script\\>", "")


class Forms(HTMLParser):
    """How deep the page's forms nest. A browser drops a form inside a form, and the inner end tag closes the outer one."""

    def __init__(self, page: str):
        super().__init__()
        self.depth = self.deepest = 0
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        if tag == "form":
            self.depth += 1
            self.deepest = max(self.deepest, self.depth)

    def handle_endtag(self, tag):
        if tag == "form":
            self.depth -= 1


def test_no_form_is_inside_another_and_every_exposure_field_names_its_form(cfg, conn, fake):
    fake.repos[API] = "disabled"                  # its row gets a finding, so its panel holds an Accept form
    seed(cfg, conn, fake)
    page = browser(cfg, fake).get("/h/github/alerts").text
    assert 'name="rule" value="github.repo"' in page and Forms(page).deepest == 1
    fields = re.findall(r'<(?:input|select|button)\b[^>]*(?:name="(?:repo|exposed)-\d"|class="btn btn-primary")[^>]*>', card(page, "repos"))
    assert len(fields) == 5 and all('form="gh-exposure"' in f for f in fields)


def test_the_exposure_form_changes_the_ranking(cfg, conn, fake):
    fake.repos[WEB] = [alert(1, cve=OTHER)]
    add(cfg, conn, (WEB, API))
    read(cfg, conn, fake, time.time())
    feed(cfg, conn, ssvc={OTHER: ("yes", "total")})
    poll.reconcile(conn, "github", "github", time.time(), cfg)
    c = browser(cfg, fake)
    page = c.get("/h/github/alerts").text
    assert 'action="/h/github/repos"' in page and f'name="repo-0" value="{WEB}"' in page and 'name="exposed-1"' in page
    before = cell(row(page, VITE), "Fix within")
    data = {"repo-0": WEB, "exposed-0": "no", "repo-1": API, "exposed-1": "yes"}

    assert c.post("/h/github/repos", data=data, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    nobody = browser(cfg, fake, signed_in=False).post("/h/github/repos", data=data)
    assert nobody.status_code == 303 and nobody.headers["location"].startswith("/login")
    assert all(r["exposed"] for r in store.repos(store.get(conn, "github")))

    r = c.post("/h/github/repos", data=data)
    assert r.status_code == 303 and r.headers["location"] == "/h/github/alerts#repos"
    assert [x["exposed"] for x in store.repos(store.get(conn, "github"))] == [False, True]
    page = c.get("/h/github/alerts").text
    assert cell(row(page, VITE), "Fix within") != before and "marked as not reachable from the internet" in row(page, VITE)
    assert re.search(r'name="exposed-0".*?<option value="no" selected>', row(page, anchor("repo", WEB)), re.S)
    assert conn.execute("SELECT 1 FROM events WHERE host='github' AND title='Reachable from the internet changed'").fetchone()


def test_accepting_from_a_row_panel_comes_back_to_the_page(cfg, conn, fake):
    seed(cfg, conn, fake)
    c = browser(cfg, fake)
    for path in ("/h/github/alerts", "/h/github/partials/alerts"):
        assert f'name="next" value="/h/github/alerts#{VITE}"' in c.get(path).text, path
    r = c.post("/h/github/findings/accept", data={"rule": "github.alert", "key": f"{WEB} npm:vite", "note": "build tool only",
                                                  "next": f"/h/github/alerts#{VITE}"})
    assert r.status_code == 303
    status = cell(row(c.get("/h/github/alerts").text, VITE), "Status")
    assert status.startswith("Accepted") and "build tool only" in status


def test_the_token_is_in_no_page_log_or_event(cfg, conn, fake, caplog):
    caplog.set_level(logging.DEBUG)
    c = browser(cfg, fake)
    form = {"kind": "github", "name": "github", "repos": f"{WEB}\n{API}", "key": TOKEN, "action": "save"}
    tested = c.post("/remotes/new", data={**form, "action": "test"})
    assert tested.status_code == 200 and "Connected. The token is accepted." in tested.text
    assert c.post("/remotes/new", data=form).status_code == 303
    asyncio.run(poll.run_once(conn, cfg, Net(transport=fake), time.time()))
    feed(cfg, conn, kev=[KEV])
    pages = [tested.text]
    fine = ("/", "/h/github/", "/h/github/alerts", "/h/github/partials/alerts", "/h/github/partials/overview", "/h/github/report",
            "/h/github/report.md", "/remotes/github/edit", "/settings/changes")
    pages += [c.get(p).text for p in fine]
    for broken in ({WEB: "down", API: "down"}, {WEB: "forbidden", API: "error"}):
        fake.repos = broken
        asyncio.run(poll.poll_one(conn, cfg, store.get(conn, "github"), Net(transport=fake), time.time()))
        pages += [c.get(p).text for p in fine]
    seen = "\n".join(pages) + "\n".join(conn.iterdump()) + caplog.text
    assert TOKEN not in seen and TOKEN[:24] not in seen
    assert "Authorization: Bearer $TOKEN" in htmllib.unescape(c.get("/h/github/alerts").text)
    assert github.DOCS_URL in c.get("/h/github/alerts").text


def test_a_key_typed_for_one_kind_is_not_used_for_another(cfg, conn, fake):
    c = browser(cfg, fake)
    tested = c.post("/remotes/new", data={"kind": "github", "name": "github", "repos": WEB, "key": TOKEN, "action": "test"}).text
    held = re.search(r'name="pending" value="([^"]+)"', tested).group(1)
    sent = len(fake.requests)
    for kind in ("unraid", "unifi", "opnsense"):               # the fake fails on a request to another address
        page = c.post("/remotes/new", data={"kind": kind, "name": "x", "url": "https://other.example", "pending": held, "action": "test"}).text
        assert "enter" in page and len(fake.requests) == sent
    other = c.post("/remotes/new", data={"kind": "unifi", "name": "x", "url": "not an address", "key": "k" * 40, "action": "test"}).text
    held = re.search(r'name="pending" value="([^"]+)"', other).group(1)
    page = c.post("/remotes/new", data={"kind": "github", "name": "github", "repos": WEB, "pending": held, "action": "test"}).text
    assert "Token: enter the token." in page and len(fake.requests) == sent


def test_a_repository_typed_in_another_case_keeps_its_alerts(cfg, conn, fake):
    seed(cfg, conn, fake)
    ids = {r["id"] for r in conn.execute("SELECT id FROM findings WHERE rule = 'github.alert' AND resolved_at IS NULL")}
    c = browser(cfg, fake)
    data = {"kind": "github", "name": "github", "repos": f"{WEB.upper()}\n{API}", "enabled": "1", "action": "save"}
    assert ids and c.post("/remotes/github/edit", data=data).status_code == 303
    asyncio.run(poll.run_once(conn, cfg, Net(transport=fake), time.time()))
    assert [r["repo"] for r in store.repos(store.get(conn, "github"))] == [WEB, API]
    assert ids == {r["id"] for r in conn.execute("SELECT id FROM findings WHERE rule = 'github.alert' AND resolved_at IS NULL")}
