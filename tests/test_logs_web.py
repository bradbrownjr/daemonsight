"""The Logs page, whose syslog is kept, and the findings about senders."""

import re
import socket
import time
from collections import Counter
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hub
from daemonsight.logs import journal, receiver, senders, store, syslog
from daemonsight.remote import store as remotes
from daemonsight.web import log_views
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)

NOW = time.time()
FW, NAS, STRANGER = "192.0.2.1", "192.0.2.9", "192.0.2.40"
CROSS = {"Sec-Fetch-Site": "cross-site"}


def line(msg, ts=None, address=FW, source="router", app="caddy", pri=14):
    got = syslog.parse(f"<{pri}>1 - {source} {app} 1 - - {msg}".encode(), address, NOW if ts is None else ts)
    assert got
    return got


def write(cfg, *lines):
    with closing(store.Store(cfg.logs_dir, 0)) as s:
        s.write(store.Batch(list(lines), Counter()))


@pytest.fixture
def cfg(hub_cfg, monkeypatch):  # noqa: F811
    hub_cfg.cve.enabled = False
    hub_cfg.logs.enabled, hub_cfg.logs.listen, hub_cfg.logs.port, hub_cfg.logs.min_free_gb = True, "127.0.0.1", 0, 0

    async def idle(*_a):
        return
    monkeypatch.setattr("daemonsight.logs.threats.loop", idle)
    monkeypatch.setattr("daemonsight.logs.senders.loop", idle)
    return hub_cfg


@pytest.fixture
def conn(cfg):
    with closing(db.connect_writer(cfg.db_path)) as c:
        remotes.add(c, cfg.data_dir, "firewall", "opnsense", f"https://{FW}:8443", "k" * 80, secret="s" * 80)
        remotes.add(c, cfg.data_dir, "tower", "unraid", "https://tower.example.lan", "k" * 64)
        hub.add_host(c, "web1")
        yield c


@pytest.fixture
def c(cfg, conn):
    with TestClient(create_app(cfg), follow_redirects=False) as client:
        client.post("/login", data={"password": PASSWORD, "next": "/"})
        yield client


def stranger(c, address=STRANGER, name="nas2", app="smbd", n=3):
    for _ in range(n):
        c.app.state.logs.receiver.accept(f"<14>1 - {name} {app} 1 - - hello".encode(), address)


def rows(html):
    return [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r)).strip() for r in re.findall(r"<tr[^>]*>(.*?)</tr>", html.split('id="log-box"')[-1].split("</table>")[0], re.S)[1:]]


# --- the page -----------------------------------------------------------------------------------------------------------------

def test_search_and_filters(c, cfg, conn):
    senders.keep(conn, FW, "firewall", NOW)
    write(cfg, line("GET /weather <script>alert(1)</script>"), line("disk failing", app="kernel", pri=3, address=NAS, source="Tower"),
          line("old one", ts=NOW - 3 * 86400), *[line(f"row {n}", ts=NOW - 100 - n) for n in range(150)])
    page = c.get("/logs").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)" in page and "old one" not in page
    assert "firewall" in rows(page)[0] or "Tower" in rows(page)[0]
    assert len(rows(page)) == 100 and "Older lines" in page
    older = re.search(r'href="(/logs\?[^"]*before=[^"]*)"', page)[1].replace("&amp;", "&")
    assert len(rows(c.get(older).text)) == 52 and "Newest" in c.get(older).text
    assert [("weather" in r) for r in rows(c.get("/logs?q=weath").text)] == [True]
    assert len(rows(c.get("/logs?period=7d&q=old+one").text)) == 1 and "No lines match in this period" in c.get("/logs?q=old+one").text
    assert "Error" in rows(c.get("/logs?level=error").text)[0] and len(rows(c.get("/logs?level=error").text)) == 1
    assert len(rows(c.get("/logs?from=Tower").text)) == 1 and len(rows(c.get("/logs?kind=kernel").text)) == 1
    near = c.get(f"/logs?at={NOW:.3f}").text
    assert "Every system around" in near and len(rows(near)) == 100 and "ds-logline-here" in near


@pytest.mark.parametrize("query", ["at=x", "until=nan", "before=1~2~3", "before=x", "period=zz&level=q&kind=q&from=nobody", "at=9e99", "q=%22%27*", "q=" + "a" * 500, "at=-1"])
def test_odd_queries_never_fail(c, cfg, query):
    write(cfg, line("hello"))
    assert c.get("/logs?" + query).status_code == 200


def test_an_unfinished_search_says_so_and_goes_on(c, cfg, monkeypatch):
    real = store.search
    monkeypatch.setattr(store, "search", lambda *a, **k: {**real(*a, **k), "rows": [], "cursor": None, "timed_out": True, "reached": "2026-01-05", "errors": ["2026-01-09"]})
    page = c.get("/logs?period=all&q=x").text
    assert "stopped after three seconds, at 2026-01-05" in page and "until=1767657600" in page and "2026-01-09" in page and "No lines match" not in page
    today = store.day(time.time())
    monkeypatch.setattr(store, "search", lambda *a, **k: {**real(*a, **k), "rows": [], "cursor": None, "timed_out": True, "reached": today, "errors": []})
    assert "Keep looking" not in c.get("/logs?q=x").text


def test_a_real_timeout_names_the_day(cfg, monkeypatch):
    write(cfg, *[line(f"row {n}") for n in range(5000)])
    monkeypatch.setattr(store, "SEARCH_SECONDS", 0.0)
    got = store.search(cfg.logs_dir, "row")
    assert got["timed_out"] and got["reached"] == store.day(NOW)


def test_problems_are_on_the_page(c, cfg):
    (cfg.logs_dir / "2026-01-01.db.damaged").write_bytes(b"x")
    c.app.state.logs.receiver.writer.store.full = True
    page = c.get("/logs").text
    assert "nearly full" in page and "2026-01-01.db.damaged" in page
    c.app.state.logs.stop()
    assert "not running" in c.get("/logs").text


def test_no_page_without_logs(hub_cfg):  # noqa: F811
    client = TestClient(create_app(hub_cfg), follow_redirects=False)
    client.post("/login", data={"password": PASSWORD, "next": "/"})
    assert client.get("/logs").status_code == 404 and 'href="/logs"' not in client.get("/").text
    assert "logs-option" not in client.get("/remotes/new?kind=opnsense").text


def test_sign_in_is_needed(cfg, conn):
    with TestClient(create_app(cfg), follow_redirects=False) as client:
        assert client.get("/logs").status_code == 303
        assert client.post("/logs/senders", data={"action": "keep", "address": STRANGER}).status_code == 303
        assert not senders.load(conn)["kept"]


# --- senders ------------------------------------------------------------------------------------------------------------------

def test_a_new_sender_is_asked_about_and_kept_only_after_a_click(c, cfg, conn):
    stranger(c)
    for path in ("/", "/logs"):
        page = c.get(path).text
        assert f"{STRANGER}</strong> is sending logs that are not kept" in page and "It calls itself nas2" in page and "3 lines" in page
    assert "/hosts/new?name=nas2" in page
    data = {"action": "keep", "address": STRANGER}
    assert c.post("/logs/senders", data=data, headers=CROSS).status_code == 403 and not senders.load(conn)["kept"]
    assert c.post("/logs/senders", data=data).headers["location"] == "/logs"
    stranger(c, n=1)
    assert "New log sender" not in c.get("/logs").text and STRANGER in c.get("/logs").text
    assert db.recent_events(conn, db.HUB_HOST, 1)[0]["title"] == f"Logs kept from {STRANGER}"
    c.app.state.logs.stop()
    got = store.search(cfg.logs_dir)["rows"]
    assert len(got) == 1                                               # nothing from before the click, and no restart


def test_ignore_and_stop(c, cfg, conn):
    stranger(c)
    c.post("/logs/senders", data={"action": "ignore", "address": STRANGER, "back": "/"})
    assert "New log sender" not in c.get("/").text and "Ignored senders (1)" in c.get("/logs").text
    c.post("/logs/senders", data={"action": "keep", "address": STRANGER})
    assert not senders.load(conn)["ignored"]
    c.post("/logs/senders", data={"action": "stop", "address": STRANGER})
    assert not senders.load(conn)["kept"] and not c.app.state.logs.receiver.allowed(STRANGER, NOW)
    assert "New log sender" not in c.get("/logs").text                 # stopping is an answer too


@pytest.mark.parametrize("address", ["", "nonsense", "192.0.2.0/24", "0.0.0.0", "224.0.0.1", "fe80::1%eth0"])
def test_bad_addresses(c, conn, address):
    c.post("/logs/senders", data={"action": "keep", "address": address})
    assert not senders.load(conn)["kept"]


def test_the_way_back_stays_on_the_hub(c):
    for back in ("//evil.example", "https://evil.example", "/logs/../x", "/remotes/a/edit/x"):
        assert c.post("/logs/senders", data={"action": "ignore", "address": STRANGER, "back": back}).headers["location"] == "/logs"
    assert c.post("/logs/senders", data={"action": "keep", "address": STRANGER, "system": "nobody"}).status_code == 404
    assert c.post("/logs/senders", data={"action": "x", "address": STRANGER}).status_code == 400


def test_a_flood_of_strangers_stays_small(cfg):
    r = receiver.Receiver(cfg)
    for n in range(400):
        r.accept(b"<14>1 - x" + str(n).encode() + b" app 1 - - m", f"198.51.{n // 200}.{n % 200 + 1}")
    for n in range(200):
        r.accept(f"<14>1 - {'n' * 500}{n} a{n} 1 - - m".encode(), "198.51.0.1")
    got = r.refusals()
    assert len(got) == 200 and len(got[0]["apps"]) == 5 and len(got[0]["name"]) <= 64 and got[0]["count"] == 201


def test_the_guess_only_fills_in_a_form(c):
    stranger(c, "192.0.2.50", "router.example.lan", "filterlog")
    page = c.get("/logs").text
    link = re.search(r'href="(/remotes/new\?[^"]+)"', page.split("new-senders")[-1])[1].replace("&amp;", "&")
    form = c.get(link).text
    assert 'value="router"' in form and 'value="https://192.0.2.50"' in form and 'name="logs_from" value="192.0.2.50"' in form
    assert re.search(r'id="logs-on"[^>]*checked', form)
    assert 'value=""' in c.get("/remotes/new?kind=opnsense&name=%22%3E%3Cscript%3E&sender=x").text
    assert 'value="nas2"' in c.get("/hosts/new?name=nas2").text and "<script>" not in c.get("/hosts/new?name=%3Cscript%3E").text.split("<main")[1]


# --- on a system's own page ---------------------------------------------------------------------------------------------------

def test_a_systems_page_manages_its_logs(c, cfg, conn):
    page = c.get("/remotes/firewall/edit").text
    assert "The logs of firewall are not kept" in page and f'value="{FW}"' in page and "Facilities" in page
    stranger(c, "172.18.0.1", "Tower", "emhttpd")
    assert "Keep as tower" in c.get("/remotes/tower/edit").text
    r = c.post("/logs/senders", data={"action": "keep", "address": "172.18.0.1", "system": "tower", "back": "/remotes/tower/edit"})
    assert r.headers["location"] == "/remotes/tower/edit#logs" and senders.owners(conn)["172.18.0.1"] == "tower"
    write(cfg, line("up", address="172.18.0.1", source="Tower"))
    page = c.get("/remotes/tower/edit").text
    assert "Kept from" in page and "1 line, last" in page and "/logs?from=tower" in page
    assert "tower" in rows(c.get("/logs?from=tower").text)[0]
    c.post("/remotes/tower/remove", data={"confirm": "tower"})
    assert "172.18.0.1" not in senders.load(conn)["kept"] and not c.app.state.logs.receiver.allowed("172.18.0.1", NOW)


def test_a_firewall_that_sends_no_block_lines_is_told(c, cfg, conn):
    senders.keep(conn, FW, "firewall", NOW)
    write(cfg, *[line(f"n{n}") for n in range(1001)])
    assert "No block lines from this firewall" in c.get("/remotes/firewall/edit").text
    write(cfg, line("10,,,0,re0,match,block,in", app="filterlog"))
    assert "No block lines" not in c.get("/remotes/firewall/edit").text


def test_the_config_file_and_the_address_in_a_url(c, cfg, conn):
    cfg.logs.allow = [FW]
    write(cfg, line("hello"))
    got = log_views.sender_rows(cfg, conn, store.state(cfg.logs_dir), NOW)
    assert [(r["who"], r["on"], r["config"], r["stop"], r["manage"]) for r in got] == [("firewall", True, True, False, "/remotes/firewall/edit#logs")]
    assert senders.names(conn, store.state(cfg.logs_dir)["sources"]) == {"router": "firewall"}


def test_one_name_from_two_systems_is_not_given_to_either(cfg, conn):
    senders.keep(conn, NAS, "tower", NOW)
    write(cfg, line("a"), line("b", address=NAS))
    assert senders.names(conn, store.state(cfg.logs_dir)["sources"]) == {"router": "router"}


# --- findings -----------------------------------------------------------------------------------------------------------------

def st(**kw):
    return {"running": True, "sources": [], "strangers": [], **kw}


def who(n, first=NOW - 600, last=NOW, name="nas2"):
    return {"address": f"192.0.2.{n}", "name": name, "apps": ["smbd"], "first": first, "last": last, "count": 312}


def titles(found):
    return {h: [(f.severity, f.title) for f in v] for h, v in found.items()}


def test_findings_about_new_senders(cfg, conn):
    found = senders.evaluate(conn, cfg, st(strangers=[who(40), who(41, first=NOW - 5), who(42, last=NOW - 90000)]), NOW)
    assert titles(found) == {"firewall": [("medium", "192.0.2.40 is sending logs that are not kept")]}
    assert "312 lines" in found["firewall"][0].detail and "It calls itself nas2." in found["firewall"][0].detail
    many = senders.evaluate(conn, cfg, st(strangers=[who(n) for n in range(40, 60)]), NOW)
    assert titles(many)["firewall"] == [("medium", "20 addresses are sending logs that are not kept")]
    senders.report(conn, found, NOW)
    db.reconcile_findings(conn, "firewall", NOW, [], keep_prefix=hub.HUB_RULES)
    assert conn.execute("SELECT count(*) FROM findings WHERE rule='logs.new_sender' AND resolved_at IS NULL").fetchone()[0] == 1
    senders.ignore(conn, "192.0.2.40", NOW)
    senders.report(conn, senders.evaluate(conn, cfg, st(strangers=[who(40)]), NOW), NOW)
    assert conn.execute("SELECT count(*) FROM findings WHERE rule='logs.new_sender' AND resolved_at IS NULL").fetchone()[0] == 0


@pytest.mark.parametrize("state,text", [({"running": False, "start_error": "port in use"}, "port in use"), ({"disk_full": True}, "nearly full"),
                                        ({"failing_since": NOW - 700, "last_write_error": "disk I/O error"}, "disk I/O error")])
def test_not_storing_is_a_high_finding(cfg, conn, state, text):
    f = senders.evaluate(conn, cfg, st(**state), NOW)["firewall"][0]
    assert (f.rule, f.severity) == ("logs.stopped", "high") and text in f.detail
    assert not senders.evaluate(conn, cfg, st(failing_since=NOW - 60), NOW)


def test_silence_is_a_finding(cfg, conn):
    senders.keep(conn, FW, "firewall", NOW - 90000)
    assert titles(senders.evaluate(conn, cfg, st(), NOW)) == {"firewall": [("medium", "No logs from firewall for a day")]}
    seen = [{"name": "router", "address": FW, "last_seen": NOW - 60}]
    assert not senders.evaluate(conn, cfg, st(sources=seen), NOW)
    assert not titles(senders.evaluate(conn, cfg, st(running=False), NOW)).get("web1")
    journal._save(conn, "web1", {"on": True, "since": NOW - 90000, "error": "journalctl failed"})
    got = senders.evaluate(conn, cfg, st(sources=seen), NOW)
    assert titles(got) == {"web1": [("medium", "No logs from web1 for a day")]} and "journalctl failed" in got["web1"][0].detail
    journal._save(conn, "web1", {"on": True, "since": NOW - 90000, "stored_at": NOW - 10})
    assert not senders.evaluate(conn, cfg, st(sources=seen), NOW)


def test_a_kept_address_works_over_the_network(c, conn):
    r = c.app.state.logs.receiver
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"<14>1 - box app 1 - - one", ("127.0.0.1", r.port))
        for _ in range(50):
            if r.refusals():
                break
            time.sleep(0.05)
        assert r.refusals()[0]["name"] == "box"
        c.post("/logs/senders", data={"action": "keep", "address": "127.0.0.1"})
        assert not r.refusals()
        s.sendto(b"<14>1 - box app 1 - - two", ("127.0.0.1", r.port))
        for _ in range(50):
            if r.writer.queue:
                break
            time.sleep(0.05)
        assert [x.msg for x in r.writer.queue] == ["two"]


# --- in words, and refreshed ---------------------------------------------------------------------------------------------------

def test_lines_are_in_words_with_the_raw_line_behind_a_button(c, cfg, conn):
    db.put_snapshot(conn, "firewall", "opnsense_rules", NOW, True, None, {"rules": [], "names": {"r1": "Default <deny>"}})
    db.put_snapshot(conn, "firewall", "opnsense_interfaces", NOW, True, None, {"interfaces": [{"device": "re0", "name": "WAN"}]})
    raw = "91,,,r1,re0,match,block,in,4,0x0,,52,4100,0,DF,6,tcp,60,203.0.113.9,192.0.2.1,40000,22,0,S"
    write(cfg, line(raw, app="filterlog"), line("just text"))
    page = c.get("/logs").text
    assert "Blocked: 203.0.113.9 to 192.0.2.1 port 22 (TCP), arriving on WAN. Rule: Default &lt;deny&gt;" in page
    assert f"<summary>Raw</summary><code>{raw}</code>" in page and page.count("<summary>Raw") == 1 and "Show raw lines" in page
    page = c.get("/logs?raw=1").text
    assert "Blocked:" not in page and raw in page and "Show in words" in page and 'name="raw" value="1"' in page
    assert "Blocked:" not in c.get("/logs?q=igb0+nothing").text
    page = c.get("/logs?q=0x0").text                                    # found in the line, not in the sentence
    assert raw in page and "Blocked:" not in page


def test_a_line_that_breaks_the_translator_is_shown_as_it_is(c, cfg, monkeypatch):
    monkeypatch.setattr("daemonsight.logs.explain.explain", lambda *_a: 1 / 0)
    write(cfg, line("hello there"))
    assert "hello there" in c.get("/logs").text


def test_only_the_newest_lines_refresh(c, cfg, monkeypatch):
    write(cfg, *[line(f"row {n}", ts=NOW - n) for n in range(150)])
    page = c.get("/logs?q=row&from=firewall&period=7d").text
    url = re.search(r'hx-get="(/logs/lines\?[^"]*)" hx-trigger="every 5s"', page)[1].replace("&amp;", "&")
    assert "q=row" in url and "from=firewall" in url and "period=7d" in url and "#" not in url
    part = c.get(url).text
    assert len(rows(part)) == 100 and "<html" not in part and part.count('id="log-live"') == 1 and "/logs/lines?" in part and 'href="/logs?' in part
    older = re.search(r'href="(/logs\?[^"]*before=[^"]*)"', page)[1].replace("&amp;", "&")
    for q in (older, f"/logs?at={NOW}"):
        assert "hx-trigger" not in c.get(q).text.split('id="lines"')[1].split("</section>")[0] and 'id="log-pause"' not in c.get(q).text
    real = store.search
    monkeypatch.setattr(store, "search", lambda *a, **k: time.sleep(0.6) or real(*a, **k))
    assert 'hx-trigger="every 30s"' in c.get("/logs").text              # a search that costs a lot is repeated less often


def test_the_refresh_needs_a_sign_in(cfg, conn):
    with TestClient(create_app(cfg), follow_redirects=False) as client:
        assert client.get("/logs/lines").status_code == 303


def test_sources_come_first_with_their_type_and_address(c, cfg, conn):
    conn.execute("UPDATE hosts SET address='192.0.2.77' WHERE id='web1'")
    journal.switch(conn, "web1", True)
    senders.keep(conn, FW, "firewall", NOW)
    write(cfg, line("x"))
    page = c.get("/logs").text
    assert page.index('id="sources"') < page.index('id="lines"') and "Who sends" not in page
    cells = [re.sub(r"<[^>]+>|\s+", " ", x).split() for x in re.findall(r"<tr[^>]*>(.*?)</tr>", page.split('id="sources"')[1].split("</table>")[0], re.S)[1:]]
    assert ["firewall", "Calls", "itself", "router", "Syslog", FW] == cells[0][:6] and ["web1", "Journal", "192.0.2.77"] == cells[1][:3]


def test_devices_have_their_names(c, cfg, conn):
    from daemonsight.logs import counts
    c.post("/login", data={"password": PASSWORD})
    row = {"ip": "10.20.0.5", "mac": "02:00:00:00:00:05", "name": "<i>studio</i>", "note": "Radio room", "maker": "Example", "fixed": True, "seen": NOW - 7200}
    db.put_snapshot(conn, "firewall", "opnsense_leases", NOW, True, None, {"devices": [row]})
    write(cfg, *(line(f"[1:0] info: 10.20.0.{i} example.com. A IN", NOW - 60 - i, app="unbound", pri=30) for i in (5, 5, 6)))
    counts.scan(cfg, NOW)
    html = c.get("/logs").text
    card = html[html.index('id="devices"'):html.index('id="dns"')]
    assert "&lt;i&gt;studio&lt;/i&gt;" in card and "<i>studio" not in html and "02:00:00:00:00:05" in card and "10.20.0.5 · Radio room" in card and "DHCP reservation" in card
    assert "Last there 2 h" in card
    assert ">10.20.0.6</a>" in card and card.index("10.20.0.5 ·") < card.index(">10.20.0.6<")       # the busiest first, also one nobody has a name for
    assert "&lt;i&gt;studio&lt;/i&gt; (10.20.0.5) looked up example.com" in html                      # in the lines
    assert "(10.20.0.5)" not in c.get("/logs?raw=1").text[html.index('id="lines"'):].split('id="devices"')[0]     # a raw line is as it came
    counts_db = counts._path(cfg)
    for suffix in ("-wal", "-shm"):
        counts_db.with_name("counts.db" + suffix).unlink(missing_ok=True)
    counts_db.write_bytes(b"not a database" * 100)
    assert "The number of DNS lookups can&#39;t be read" in c.get("/logs").text.replace("can't", "can&#39;t")
