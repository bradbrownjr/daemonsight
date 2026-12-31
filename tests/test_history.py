"""The History page: the numbers behind its charts, its drill-downs, and days on the hub's clock."""

import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hub, settings
from daemonsight.web import history
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)

DAY = 86400


@pytest.fixture(autouse=True)
def zone(monkeypatch):
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture
def now():
    return time.mktime((2026, 12, 20, 15, 0, 0, 0, 0, -1))


@pytest.fixture
def conn(hub_cfg):  # noqa: F811
    with closing(db.connect_writer(hub_cfg.db_path)) as c:
        hub.add_host(c, "web1")
        hub.add_host(c, "nas")
        yield c


def finding(conn, host, rule, key, sev, title, a, b=None):
    conn.execute("INSERT INTO findings (host,rule,key,severity,title,detail,link,first_seen,last_seen,resolved_at) VALUES (?,?,?,?,?,'d','/x',?,?,?)", (host, rule, key, sev, title, a, b or a, b))
    return conn.execute("SELECT last_insert_rowid()").fetchone()[0]


def page(cfg, conn, now, **q):
    return history.page(cfg, conn, {k: str(v) for k, v in q.items()}, now)


def numbers(chart):
    return [int(b["n"].replace(",", "")) for b in chart["bars"]]


def test_open_findings_at_the_end_of_each_day(hub_cfg, conn, now):  # noqa: F811
    today = history.midnight(now)
    finding(conn, "web1", "sys.disk", "/", "high", "Disk is full", today - 40 * DAY)                            # before the first bar, still open
    finding(conn, "web1", "sys.memory", "m", "high", "Memory", today - 40 * DAY, today - 3 * DAY + 60)         # cleared in the period
    finding(conn, "web1", "svc.failed", "a", "high", "a failed", today - 2 * DAY + 60, today - 2 * DAY + 120)   # opened and cleared in one day
    finding(conn, "nas", "svc.failed", "b", "critical", "b failed", today + 60)
    v = page(hub_cfg, conn, now, period="7d")
    rows = {r["label"]: r for r in v["open"]["rows"]}
    assert numbers(rows["High"]["chart"]) == [2, 2, 2, 1, 1, 1, 1] and numbers(rows["Critical"]["chart"]) == [0] * 6 + [1]
    assert rows["High"]["change"] == "1 fewer than Dec 14" and rows["Medium"]["change"] == "same as Dec 14" and "Info" not in rows
    assert v["open"]["total"] == 2 and v["open"]["table"][-1] == {"day": "Dec 20", "n": [1, 1, 0, 0, 0]}
    assert rows["High"]["chart"]["top"] == rows["Critical"]["chart"]["top"]        # one scale, so the rows can be compared
    one = page(hub_cfg, conn, now, period="7d", host="nas")
    assert one["open"]["total"] == 1 and one["chosen"] == "nas"


def test_accepted_findings_are_counted_and_said(hub_cfg, conn, now):  # noqa: F811
    finding(conn, "web1", "sys.disk", "/", "high", "Disk is full", now - DAY)
    db.accept_finding(conn, "web1", "sys.disk", "/", "known", "admin", now)
    v = page(hub_cfg, conn, now)
    assert v["open"]["total"] == 1 and v["open"]["held"] == 1


def test_days_are_the_hubs_and_a_day_can_have_23_or_25_hours(hub_cfg, conn):  # noqa: F811
    for month, day, hours in ((3, 8, 23), (11, 1, 25)):
        at = time.mktime((2026, month, day + 1, 12, 0, 0, 0, 0, -1))
        conn.execute("DELETE FROM events")
        db.add_event(conn, "web1", at - 20 * DAY, "port_new", "New listener 1/tcp")
        late = time.mktime((2026, month, day, 23, 50, 0, 0, 0, -1))
        db.add_event(conn, "web1", late, "port_new", "New listener 2/tcp")
        ask = history.Ask(conn, {"period": "7d"}, at)
        assert ask.edges[-2] - ask.edges[-3] == hours * 3600 and len(ask.slots) == 7
        assert all(time.localtime(t)[3:5] == (0, 0) for t in ask.edges)
        assert numbers(page(hub_cfg, conn, at, period="7d", kind="port")["k"]["chart"]) == [0, 0, 0, 0, 0, 1, 0]


def test_a_long_time_is_drawn_in_weeks_that_end_today(hub_cfg, conn, now):  # noqa: F811
    finding(conn, "web1", "sys.disk", "/", "high", "Disk is full", now - 200 * DAY)
    ask = history.Ask(conn, {"period": "all"}, now)
    assert ask.step == 7 and ask.edges[-1] == history.midnight(now, 1) and ask.slots[0] <= now - 200 * DAY
    assert {round((b - a) / DAY) for a, b in zip(ask.edges, ask.edges[1:])} == {7}
    assert ask.label(len(ask.slots) - 1) == "Dec 14 to Dec 20"
    assert history.Ask(conn, {"period": "90d"}, now).step == 1


def test_findings_that_keep_coming_back(hub_cfg, conn, now):  # noqa: F811
    # Three addresses of one site go down together: that is one time, not three.
    for i in range(4):
        for key in ("x", "y", "z"):
            finding(conn, "nas", "opnsense.caddy_dead_upstream", key, "medium", "Site points at nothing", now - (i + 1) * DAY, now - (i + 1) * DAY + 60)
    for i in range(6):
        finding(conn, "web1", "pkg.updates", "u", "low", f"{i} updates waiting", now - (i + 1) * DAY, now - (i + 1) * DAY + 3600)
    for i in range(2):
        finding(conn, "web1", "svc.failed", "s", "high", "s failed", now - (i + 1) * DAY, now - (i + 1) * DAY + 60)
    for i, title in enumerate(("Cache is 1 GB", "Cache is 2 GB", "Cache is 3 GB")):                              # one key, a title that changes
        last = finding(conn, "nas", "unraid.disk_temp", "c", "low", title, now - (3 - i) * DAY, now - (3 - i) * DAY + 7200 if i < 2 else None)
    rows = page(hub_cfg, conn, now)["again"]["rows"]
    assert [(r["title"], r["times"], r["usually"], r["sum"], r["open"]) for r in rows] == [
        ("Site points at nothing", 4, "1 min", "4 min", False), ("Cache is 3 GB", 3, "2 h", "28 h", True)]
    f = page(hub_cfg, conn, now, f=last)
    assert f["mode"] == "finding" and f["finding"]["times"] == 3 and f["finding"]["title"] == "Cache is 3 GB" and f["finding"]["now"].startswith("/h/nas/#")
    assert f["finding"]["rows"][0]["to"] is None and sum(numbers(f["finding"]["chart"])) == 3
    old = page(hub_cfg, conn, now, f=last, period="7d", win=f"{history.midnight(now)}-{history.midnight(now, 1)}")["finding"]
    assert old["rows"] == [] and old["times"] == 3
    assert page(hub_cfg, conn, now, f=999999)["finding"] is None


def test_overlapping_times_are_one():
    assert history.merge([(5, 9), (1, 3), (2, 4), (9, 10)]) == [(1, 4), (5, 9), (9, 10)]
    assert history.merge([(1, None), (3, 4)]) == [(1, None)] and history.merge([(1, 5), (1, None)]) == [(1, None)] and history.merge([(1, 2), (1, 5)]) == [(1, 5)]


def test_events_count_addresses_and_lead_to_their_list(hub_cfg, conn, now):  # noqa: F811
    today = history.midnight(now)
    db.add_event(conn, "web1", today - DAY + 100, "ban", "sshd banned 3 addresses")
    db.add_event(conn, "web1", today + 100, "ban", "sshd banned 1 address")
    db.add_event(conn, "web1", today + 200, "ban", "caddy@x banned 2 addresses", detail="one\ntwo")
    db.add_event(conn, "nas", today - 5 * DAY, "remote_error", "Could not read this system")
    db.add_event(conn, db.HUB_HOST, today, "setting", "A setting")
    v = page(hub_cfg, conn, now, period="7d")
    ban, restart, _port, silent = v["events"]
    assert numbers(ban["chart"])[-2:] == [3, 3] and ban["total"] == "6" and ban["top"]["text"] == "sshd on web1" and ban["top"]["share"] == "Most" and ban["since"] is None
    assert restart["chart"] is None and silent["since"] == "Dec 15"
    k = page(hub_cfg, conn, now, period="7d", kind="ban", what="caddy@x@web1")
    assert k["k"]["total"] == "2" and [r["title"] for r in k["latest"]["rows"]] == ["caddy@x banned 2 addresses"] and k["latest"]["rows"][0]["detail"] == "one"
    day = page(hub_cfg, conn, now, period="7d", kind="ban", win=f"{today - DAY}-{today}")
    assert day["k"]["inside"] == "3" and day["k"]["total"] == "6" and len(day["latest"]["rows"]) == 1
    assert [b["out"] for b in day["k"]["chart"]["bars"]] == [True] * 4 + [False, True]        # it starts with the first event


def test_a_chosen_day_lists_what_opened_and_cleared(hub_cfg, conn, now):  # noqa: F811
    today = history.midnight(now)
    finding(conn, "web1", "svc.failed", "s", "high", "s failed", today - 5 * DAY, today - DAY + 60)
    for i in range(3):
        finding(conn, "nas", "ctr.down", "c", "medium", "c is down", today - DAY + 100 * (i + 1), today - DAY + 100 * (i + 1) + 50)
    v = page(hub_cfg, conn, now, win=f"{today - DAY}-{today}")
    opened, cleared = v["day"]["lists"]
    assert (opened["n"], opened["of"], cleared["n"], cleared["of"]) == (3, 1, 4, 2) and opened["rows"][0]["times"] == 3
    assert v["day"]["title"] == "Dec 19" and v["chips"][0]["text"] == "Dec 19"
    assert "win=" not in v["chips"][0]["off"]


def test_a_group_lists_the_findings_of_one_rule(hub_cfg, conn, now):  # noqa: F811
    finding(conn, "nas", "docker.image_cves", "a", "medium", "a has CVEs", now - DAY)
    finding(conn, "nas", "docker.image_cves", "b", "critical", "b has CVEs", now - DAY)
    finding(conn, "nas", "ups.weird", "1", "low", "One", now - DAY)
    finding(conn, "nas", "ups.weird", "2", "low", "Two", now - DAY)
    v = page(hub_cfg, conn, now)
    assert [(g["text"], g["n"]) for g in v["open"]["groups"]] == [("Container images with fixable CVEs", 2), ("One, and 1 more like it", 2)] and v["open"]["others"] == 0
    g = page(hub_cfg, conn, now, rule="docker.image_cves", on="nas")
    assert [r["title"] for r in g["group"]["rows"]] == ["b has CVEs", "a has CVEs"]


def test_it_says_when_older_days_are_not_kept(hub_cfg, conn, now):  # noqa: F811
    finding(conn, "web1", "sys.disk", "/", "high", "Disk is full", now - 60 * DAY)
    keep = settings.effective(hub_cfg, conn).retention
    assert (page(hub_cfg, conn, now)["note"] != []) == bool(0 < keep.events_days < 30 or 0 < keep.resolved_findings_days < 30)
    hub_cfg.retention.resolved_findings_days = 10
    assert page(hub_cfg, conn, now)["note"] == ["Cleared findings are kept for 10 days, so the days before Dec 10 show too few."]
    assert page(hub_cfg, conn, now, period="7d")["note"] == []


def test_addresses_it_cannot_use_count_as_not_given(hub_cfg, conn, now):  # noqa: F811
    for q in ({"period": "x"}, {"host": "nobody"}, {"kind": "x"}, {"win": "9-1"}, {"win": "1-2"}, {"win": "x"}, {"f": "x"}, {"rule": "docker.image_cves"}, {"rule": "x'--", "on": "nas"}):
        v = page(hub_cfg, conn, now, **q)
        assert v["mode"] == "all" and v["period"] == "30d" and not v["chips"]


def test_a_link_to_the_log_lines_only_where_there_are_some(hub_cfg, conn, now):  # noqa: F811
    from daemonsight.logs import senders
    senders.keep(conn, "192.0.2.9", "nas", now)
    old = finding(conn, "nas", "ctr.down", "c", "medium", "c is down", now - 9 * DAY, now - 9 * DAY + 60)
    new = finding(conn, "nas", "ctr.down", "c", "medium", "c is down", now - DAY, now - DAY + 60)
    other = finding(conn, "web1", "svc.failed", "s", "high", "s failed", now - DAY)
    logs = {"sources": [{"name": "tower", "address": "192.0.2.9"}], "oldest_day": time.strftime("%Y-%m-%d", time.gmtime(now - 3 * DAY))}
    rows = history.page(hub_cfg, conn, {"f": str(new)}, now, logs)["finding"]["rows"]
    assert rows[0]["logs"] == f"/logs?from=nas&view={int(now - DAY) - 600}-{int(now - DAY) + 900}#activity" and rows[1]["logs"] is None and old
    assert history.page(hub_cfg, conn, {"f": str(other)}, now, logs)["finding"]["rows"][0]["logs"] is None


def test_the_page_in_every_form(hub_cfg, conn):  # noqa: F811
    at = time.time()
    f = [finding(conn, "nas", "ctr.down", "c", "medium", "<b>c</b> is down", at - i * DAY - 60, at - i * DAY) for i in range(4)][0]
    db.add_event(conn, "nas", at - 60, "ctr_restart", "c restarted")
    win = f"{history.midnight(at)}-{history.midnight(at, 1)}"
    with TestClient(create_app(hub_cfg), follow_redirects=False) as c:
        assert c.get("/history").status_code == 303 and "/login" in c.get("/history").headers["location"]
        c.post("/login", data={"password": PASSWORD})
        for q in ("", "?period=all", "?period=7d&host=nas", f"?win={win}", f"?f={f}", "?f=99999", "?kind=restart", f"?kind=restart&win={win}", "?kind=ban", "?rule=ctr.down&on=nas", "?all=1"):
            r = c.get("/history" + q)
            assert r.status_code == 200 and "<b>c</b>" not in r.text and ' style="' not in r.text and "onclick" not in r.text, q
        html = c.get("/history").text
        assert "Findings that keep coming back" in html and "&lt;b&gt;c&lt;/b&gt; is down" in html and 'aria-current="page"' in html
        assert 'href="/history?host=nas"' in c.get("/h/nas/").text
