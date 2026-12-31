"""The counts behind the Logs page's charts: from the totals and from the lines themselves, which have to agree."""

import json
import re
import time
from collections import Counter
from contextlib import closing
from dataclasses import replace

import pytest

from daemonsight import db
from daemonsight.logs import counts, senders, store
from daemonsight.web import log_charts

from .test_hub import hub_cfg  # noqa: F401 (fixture)
from .test_logs_web import FW, NAS, c, cfg, conn, line, rows, write  # noqa: F401 (fixtures)

NOW = time.time()
HOUR = 3600


def block(src="203.0.114.9", port=22, proto="tcp", flags="S", action="block", way="in"):
    tail = f"40000,{port},0,{flags}" if proto == "tcp" else f"5353,{port},40"
    return f"91,,,r1,re0,match,{action},{way},4,0x0,,52,4100,0,DF,6,{proto},60,{src},192.0.2.1,{tail}"


def request(host="shop.example.com", status=502, client="192.168.1.7", msg="handled request"):
    return json.dumps({"level": "error", "msg": msg, "request": {"client_ip": client, "method": "GET", "host": host, "uri": "/x?token=abc"}, "status": status})


def dns(client="192.168.1.20", name="api.example.com"):
    return f"[512:1] info: {client} {name}. A IN"


def fill(cfg):
    """Six hours of lines with a bit of everything."""
    out = []
    for n in range(300):
        t = NOW - n * 70
        out.append(line(dns(f"192.168.1.{20 + n % 3}", ("a.example.com", "b.example.com")[n % 5 == 0]), ts=t, app="unbound"))
        if n % 2:
            out.append(line(block(f"203.0.114.{n % 9}", (22, 443)[n % 7 == 0]), ts=t + 1, app="filterlog"))
        if n % 10 == 0:
            out += [line(request(), ts=t + 2, pri=11), line(request(msg="dial tcp 192.168.1.2:80: connect: connection refused"), ts=t + 2, pri=11)]
        if n % 50 == 0:
            out.append(line(f"disk {n} is getting warm", ts=t + 3, app="kernel", pri=4, address=NAS, source="Tower"))
    write(cfg, *out)
    counts.scan(cfg, NOW)
    return out


# --- what a line counts as ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("msg,want", [
    (block(), ("22/tcp", "203.0.114.9")), (block(proto="udp", port=43856), ("43856/udp", "203.0.114.9")), (block(action="reject"), ("22/tcp", "203.0.114.9")),
    (block(src="192.168.1.4"), None), (block(src="100.64.0.9"), None), (block(action="pass"), None), (block(way="out"), None), (block(flags="A"), None),
    (block(src="nonsense"), None), ("", None), ("91,,,r1", None),
    ("91,,,r1,re0,match,block,in,6,0x00,0x0,64,tcp,6,40,2a00:1450::1,2a00:1450::2,52780,443,0,S", ("443/tcp", "2a00:1450::1")),
])
def test_what_was_blocked_from_outside(msg, want):
    assert counts.knock(msg) == want


@pytest.mark.parametrize("app,one,two", [
    ("sshd", "error: kex_exchange_identification: read: Connection reset by 203.0.114.9 port 4711", "error: kex_exchange_identification: read: Connection reset by 198.41.0.4 port 5"),
    ("kernel", "[123.456] sda1: error at 0x7f12ab99c3", "[99.1] sda1: error at 0x7f12ab99c4"),
    ("app", "job 12 of 2026-12-30 failed at 10:11:12", "job 7 of 2026-12-31 failed at 09:01:59"),
    ("app", "run 6ba7b810-9dad-11d1-80b4-00c04fd430c8 failed\nTraceback 1", "run 7ba7b810-9dad-11d1-80b4-00c04fd430c9 failed\nTraceback 2"),
    ("caddy", request(client="192.168.1.7"), request(client="192.168.1.8", msg="dial tcp 192.168.1.2:80: connect: connection refused")),
])
def test_the_same_problem_is_one(app, one, two):
    assert counts.problem(app, one)[0] == counts.problem(app, two)[0]


@pytest.mark.parametrize("app,one,two", [
    ("dhcpd", "Dynamic and static leases present for 192.168.1.117.", "Dynamic and static leases present for 192.168.1.118."),
    ("dhcpd", "from the pool for 10.0.0.0/8", "from the pool for 10.0.0.0/24"), ("kernel", "sda1 failed", "sdb1 failed"),
    ("caddy", request("a.example.com"), request("b.example.com")), ("caddy", request(status=502), request(status=500)),
])
def test_different_problems_stay_apart(app, one, two):
    assert counts.problem(app, one)[0] != counts.problem(app, two)[0]


def test_a_problem_never_shows_a_token():
    assert counts.problem("caddy", request(msg="no answer")) == ("shop.example.com answered 502, Bad Gateway", "no answer")
    for app, msg in (("cron", "curl https://example.com/hook/s3cretvalue failed"), ("x", "login with password=s3cretvalue failed"), ("caddy", request().replace("abc", "s3cretvalue"))):
        assert "s3cretvalue" not in " ".join(counts.problem(app, msg))
    for odd in ("", "{", "[]", '{"request": 1, "status": 502}', '{"request": {"host": 5}, "status": 502}', '{"request": {"host": "a"}, "status": 999}', "\x00"):
        assert counts.problem("caddy", odd)[0]


@pytest.mark.parametrize("app,msg,want", [
    ("caddy", request(client="192.168.1.7", msg="dial tcp 192.168.1.2:80: refused"), "192.168.1.7"), ("filterlog", block(), "203.0.114.9"),
    ("sshd", "Connection closed by 203.0.114.9 port 5 at 10:11:12", "203.0.114.9"), ("x", "at 10:11:12", None), ("x", "{", None), ("x", '{"request": 4}', None), ("x", "", None),
])
def test_the_address_in_a_line(app, msg, want):
    assert counts.address_in(app, msg) == want


# --- the pass a minute -----------------------------------------------------------------------------------------------------------

def total(cfg, table="volume"):
    with closing(store._reader(counts._path(cfg))) as c:  # noqa: F811
        return c.execute(f"SELECT sum(n) FROM {table}").fetchone()[0] or 0


def test_lines_are_counted_once(cfg, monkeypatch):  # noqa: F811
    lines = fill(cfg)
    assert total(cfg) == total(cfg, "hourly") == len(lines)
    counts.scan(cfg, NOW)
    assert total(cfg) == len(lines)
    write(cfg, line("one more"), line("a day late", ts=NOW - 86400))
    counts.scan(cfg, NOW)
    assert total(cfg) == len(lines) + 2
    monkeypatch.setattr(counts, "SLICE", 7)
    counts._path(cfg).unlink()
    counts.scan(cfg, NOW)
    assert total(cfg) == len(lines) + 2 == total(cfg, "hourly")


def test_a_pass_cut_short_goes_on_where_it_stopped(cfg, monkeypatch):  # noqa: F811
    write(cfg, *[line(f"row {n}") for n in range(50)])
    monkeypatch.setattr(counts, "SLICE", 20)
    calls = []
    counts.scan(cfg, NOW, lambda: calls.append(1) or len(calls) > 1)
    assert total(cfg) == 20 and counts.state(cfg)["checked"] is None and counts.state(cfg)["first"] is not None
    counts.scan(cfg, NOW)
    assert total(cfg) == 50 and counts.state(cfg)["checked"] == NOW


def test_damaged_and_old_counts_are_made_again(cfg):  # noqa: F811
    lines = fill(cfg)
    counts._path(cfg).write_bytes(b"not a database" * 100)
    for suffix in ("-wal", "-shm"):
        counts._path(cfg).with_name(f"counts.db{suffix}").unlink(missing_ok=True)
    counts.scan(cfg, NOW)
    assert total(cfg) == len(lines)
    with closing(counts._open(counts._path(cfg))) as c, c:  # noqa: F811
        c.execute("PRAGMA user_version=99")
    counts.scan(cfg, NOW)
    assert total(cfg) == len(lines)


def test_a_day_that_cannot_be_read_is_said(cfg):  # noqa: F811
    fill(cfg)
    (cfg.logs_dir / f"{store.day(NOW - 86400 * 3)}.db").write_bytes(b"junk" * 500)
    counts.scan(cfg, NOW)
    assert store.day(NOW - 86400 * 3) in counts.state(cfg)["error"]


def test_old_counts_go(cfg):  # noqa: F811
    cfg.logs.keep_days = 30
    fill(cfg)
    counts.scan(cfg, NOW + 12 * 86400)
    assert total(cfg) == total(cfg, "knock") == total(cfg, "lookup") == 0 and total(cfg, "hourly") and total(cfg, "problem") and total(cfg, "port")
    counts.scan(cfg, NOW + 40 * 86400)
    assert not any(total(cfg, t) for t in ("hourly", "problem", "port"))


# --- both ways of counting agree ----------------------------------------------------------------------------------------------------

def slow(want, monkeypatch, fn, *args):
    """The same question answered from the lines."""
    with monkeypatch.context() as m:
        real = counts._from_lines
        used = []
        m.setattr(counts, "_from_lines", lambda *a: used.append(1) or real(*a))
        got = fn(*args)
    return got, bool(used)


@pytest.mark.parametrize("kw", [{}, {"severity": 4}, {"severity": 3}, {"kinds": ("dns",)}, {"kinds": ("traffic",)}, {"sources": ("Tower",)}, {"sources": ("router",), "app": "caddy"},
                                {"port": "22/tcp"}, {"client": "192.168.1.20", "name": "a.example.com"}, {"problem": "caddy"}])
def test_totals_and_lines_agree(cfg, monkeypatch, kw):  # noqa: F811
    fill(cfg)
    if kw.get("problem"):
        text = "shop.example.com answered 502, Bad Gateway"
        kw = {"sources": ("router",), "app": "caddy", "problem": counts.problem_id("router", "caddy", text), "said": text}
    end = (int(NOW) // 1800 + 1) * 1800
    want = counts.Want(end - 8 * HOUR, end, **kw)
    quick, read = slow(want, monkeypatch, counts.bars, cfg, want, 1800, 0, NOW)
    t, status = counts._from_lines(cfg, want, 1800, 0)
    direct = {}
    for (slot, *_r, lv), n in t.volume.items():
        a = direct.setdefault(slot, [0, 0])
        a[0] += n
        a[1] += n if lv < 7 else 0
    assert not read and quick["bars"] == direct and sum(n for n, _b in direct.values()) > 0 and not status["reached"]
    got = store.search(cfg.logs_dir, since=want.start, until=want.end, limit=5000, **want.search())
    assert len(got["rows"]) == sum(n for n, _b in direct.values())          # and the list of lines has just as many
    a = counts.lists(cfg, want, 1800, 0, NOW)
    b = counts.lists(cfg, replace(want, end=want.end + 60), 1800, 0, NOW)   # not a whole step, so from the lines
    keep = ("id", "n", "text", "detail", "level", "bars", "source", "app")
    assert [{k: p[k] for k in keep} for p in a["problems"]] == [{k: p[k] for k in keep} for p in b["problems"]]
    assert sorted(a["apps"]) == sorted(b["apps"])
    if not kw:
        assert sorted(a["ports"]) == sorted(b["ports"]) and sorted(a["lookups"]) == sorted(b["lookups"]) and a["ports"][0][0] == "22/tcp" and a["ports"][0][2] == 9


def test_who_is_behind_it(cfg):  # noqa: F811
    fill(cfg)
    end = (int(NOW) // 1800 + 1) * 1800
    want = counts.Want(end - 8 * HOUR, end, port="443/tcp")
    quick = counts.who(cfg, want, NOW)
    assert sorted(quick["rows"]) == sorted(counts.who(cfg, replace(want, end=end + 60), NOW)["rows"]) and quick["of"] is None
    want = counts.Want(end - 8 * HOUR, end, client="192.168.1.20", name="a.example.com")
    assert {a for a, _n in counts.who(cfg, want, NOW)["rows"]} == {"192.168.1.20", "192.168.1.21", "192.168.1.22"}     # everybody who asked for that name
    assert sorted(counts.who(cfg, want, NOW)["rows"]) == sorted(counts.who(cfg, replace(want, end=end + 60), NOW)["rows"])


# --- the page -----------------------------------------------------------------------------------------------------------------

def links(html, cls):
    return [u.replace("&amp;", "&") for u in re.findall(r'<a [^>]*href="([^"]*)"[^>]*class="' + cls + '"', html)]


def test_the_page_drills_down(c, cfg, conn):  # noqa: F811
    senders.keep(conn, FW, "firewall", NOW)
    assert "being counted" in c.get("/logs").text
    fill(cfg)
    page = c.get("/logs").text
    order = [page.index(f'id="{x}"') for x in ("sources", "activity", "problems", "busiest", "lines")]
    assert order == sorted(order) and "All lines" in page and "Errors and warnings</strong>" in page
    assert "shop.example.com answered 502, Bad Gateway" in page and "connection refused" in page and "from 9 addresses" in page
    problem = re.search(r'href="(/logs\?[^"]*p=[0-9a-f]{12}[^"]*)"', page)[1].replace("&amp;", "&")
    got = c.get(problem).text
    assert "Lines about this" in got and "192.168.1.7" in got.split('id="busiest"')[1].split("</section>")[0] and 'id="problems"' not in got
    assert len(rows(got)) == 60 and all("shop.example.com" in r for r in rows(got)) and 'name="p"' in got
    bar = links(page, "ds-bar")[-1]
    part = c.get(bar).text
    assert "ds-bar-out" in part and "Zoom in" in part and " of " in part.split("<figcaption>")[1].split("</figcaption>")[0] and 'hx-get="/logs/charts' not in part
    a, b = map(int, re.search(r"win=(\d+)-(\d+)", bar).groups())
    assert b - a == 1800
    zoom = re.search(r'href="([^"]*view=[^"]*)">Zoom in', part)[1].replace("&amp;", "&")
    fine = c.get(zoom).text
    assert int(re.search(r'data-b="(\d+)"', fine)[1]) - int(re.search(r'data-a="(\d+)"', fine)[1]) == 60 and "ds-bar-out" not in fine
    for u in links(page, "ds-rank"):
        assert c.get(u).status_code == 200 and rows(c.get(u).text)
    assert "192.168.1.21" in c.get("/logs?dev=192.168.1.20&name=a.example.com").text.split('id="busiest"')[1]


@pytest.mark.parametrize("query", ["q=disk", "level=error", "level=warning&kind=kernel", "period=1h", "period=7d", "period=30d", "period=all", f"at={NOW:.2f}", "all=1", "q=nothinglikeit",
                                   "from=Tower&app=caddy&src=router", "period=30d&dev=192.168.1.20&name=a.example.com", "period=30d&port=22/tcp", "period=7d&kind=dns"])
def test_every_choice_draws(c, cfg, conn, query):  # noqa: F811
    fill(cfg)
    page = c.get(f"/logs?{query}")
    part = c.get(f"/logs/charts?{query}").text
    assert page.status_code == 200 and "<html" not in part and part.count('id="log-charts"') == 1
    shown = [int(n.replace(",", "")) for n in re.findall(r'data-n="([\d,]+)"', part.split("</figure>")[0])]
    assert len(shown) <= 97 and (sum(shown) > 0) == (query not in ("q=nothinglikeit", "from=Tower&app=caddy&src=router")), query


@pytest.mark.parametrize("zone", ["America/New_York", "Asia/Tokyo", "Asia/Kolkata"])
def test_any_time_zone(c, cfg, conn, monkeypatch, zone):  # noqa: F811
    lines = fill(cfg)
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        for period in ("24h", "7d", "30d", "all"):
            part = c.get(f"/logs/charts?period={period}").text
            assert "can&#39;t be read" not in part and re.search(r"All lines</strong> <span[^>]*>([\d,]+)", part)[1] == f"{len(lines):,}", period
            assert "answered 502" in part and "192.168.1.20" in part
    finally:
        monkeypatch.undo()
        time.tzset()


def test_only_a_problem_never_seen_before_is_new(c, cfg, conn):  # noqa: F811
    write(cfg, *[line("disk warm", ts=NOW - 80000 - n, pri=4, app="kernel") for n in range(3)], *[line("disk warm", ts=NOW - 4000 - n, pri=4, app="kernel") for n in range(3)],
          *[line("disk on fire", ts=NOW - 4000 - n, pri=2, app="kernel") for n in range(3)], line("long ago", ts=NOW - 86400))
    with closing(store.Store(cfg.logs_dir, 0)) as s:
        old = line("older", ts=NOW)
        s.write(store.Batch([replace(old, ts=NOW - 3 * 86400, original=NOW - 3 * 86400)], Counter()))
    counts.scan(cfg, NOW)
    slot = int(NOW - 4000) // 1800 * 1800
    page = c.get(f"/logs?win={slot - 1800}-{slot + 1860}").text                       # from the lines
    assert re.search(r"disk on fire</a> <span[^>]*>New", page) and not re.search(r"disk warm</a> <span[^>]*>New", page) and "disk warm" in page
    page = c.get(f"/logs?win={slot - 3600}-{slot + 3600}").text                       # from the totals
    assert re.search(r"disk on fire</a> <span[^>]*>New", page) and not re.search(r"disk warm</a> <span[^>]*>New", page) and "disk warm" in page


def test_an_old_half_hour_is_read_from_the_lines(cfg):  # noqa: F811
    fill(cfg)
    later = NOW + 9 * 86400
    counts.scan(cfg, later)
    start = int(NOW - 5 * HOUR) // 3600 * 3600 + 1800
    want = counts.Want(start, start + 5400)
    old, new = counts.lists(cfg, want, 1800, 0, later), counts.lists(cfg, want, 1800, 0, NOW)
    assert old["apps"] and sorted(old["apps"]) == sorted(counts.lists(cfg, replace(want, end=want.end - 1), 1800, 0, NOW)["apps"]) and new["errors"] == []


@pytest.mark.parametrize("query", ["win=5-1", "win=x", "win=1-99999999999", "view=0-9999999999", "view=5-6&win=7-8", "p=zzz", "p=" + "a" * 12, "port=99", "port=443/tcp%27", "dev=a", "dev=%00&name=%27",
                                   "app=%22&src=%22", "app=&src=x", "all=9", "win=1-2&at=5", "view=4000000000-4100000000"])
def test_odd_choices_never_fail(c, cfg, query):  # noqa: F811
    write(cfg, line("hello"))
    counts.scan(cfg, NOW)
    assert c.get("/logs?" + query).status_code == 200 and c.get("/logs/charts?" + query).status_code == 200


def test_names_from_a_line_are_text(c, cfg):  # noqa: F811
    evil = "<script>alert(1)</script>"
    write(cfg, *[line(f"{evil} failed", ts=NOW - n, pri=3, app="x") for n in range(3)], *[line(dns(name=evil), ts=NOW - n, app="unbound") for n in range(3)])
    counts.scan(cfg, NOW)
    page = c.get("/logs").text
    assert evil not in page and "&lt;script&gt;alert(#)" in page.split('id="problems"')[1].split("</section>")[0]


def test_trouble_is_said(c, cfg, monkeypatch):  # noqa: F811
    fill(cfg)
    with closing(counts._open(counts._path(cfg))) as k, k:
        k.execute("UPDATE checked SET at=?, error='2026-01-01: broken'", (NOW - 7200,))
    assert "2026-01-01: broken" in c.get("/logs").text
    with closing(counts._open(counts._path(cfg))) as k, k:
        k.execute("UPDATE checked SET error=NULL")
    assert "last counted 2" in c.get("/logs").text
    monkeypatch.setattr(store, "SEARCH_SECONDS", -1.0)
    assert "stopped after three seconds" in c.get("/logs/charts?q=info").text
    counts._path(cfg).write_bytes(b"junk" * 2000)
    page = c.get("/logs")
    assert page.status_code == 200 and "not complete" in page.text


def test_the_charts_need_a_sign_in(cfg, conn):  # noqa: F811
    from fastapi.testclient import TestClient
    from daemonsight.web.app import create_app
    with TestClient(create_app(cfg), follow_redirects=False) as client:
        assert client.get("/logs/charts").status_code == 303


@pytest.mark.parametrize("most,top", [(0, 1), (1, 1), (3, 4), (7, 8), (9, 10), (11, 20), (36869, 40000), (298, 400), (1_600_000, 2_000_000)])
def test_the_axis_is_a_round_number(most, top):
    assert log_charts.nice(most) == top and log_charts.short(1_500_000) == "1.5M" and log_charts.short(40000) == "40,000"


# --- marked as resolved ---------------------------------------------------------------------------------------------------------

def _problems(c, **q):
    page = c.get("/logs", params=q).text
    part = page.split('id="problems"')[1].split("</section>")[0] if 'id="problems"' in page else ""
    return re.findall(r'<td data-label="Problem"><a href="[^"]*">([^<]*)', part), part


def _id(cfg, text):
    with closing(store._reader(counts._path(cfg))) as conn:
        return conn.execute("SELECT id FROM problem_name WHERE text LIKE ?", (f"%{text}%",)).fetchone()[0]


def _down(cfg, *minutes_ago, host="shop.example.com"):
    write(cfg, *(line(request(host), ts=NOW - m * 60, pri=11) for m in minutes_ago))


def test_a_resolved_problem_is_gone_until_it_happens_again(c, cfg, conn):
    _down(cfg, 60, 50, 40)
    _down(cfg, 60, 50, 40, host="wiki.example.com")
    counts.scan(cfg, NOW)
    shop, back = _id(cfg, "shop"), "/logs?period=24h#problems"
    _down(cfg, 30)                                              # not counted yet when the button is pressed
    r = c.post("/logs/resolved", data={"p": shop, "action": "resolve", "back": back})
    assert r.status_code == 303 and r.headers["location"] == back
    counts.scan(cfg, NOW)
    names, part = _problems(c)
    assert names == ["wiki.example.com answered 502, Bad Gateway"] and "1 marked resolved." in part and "Mark resolved" in part
    names, part = _problems(c, resolved="1")
    assert names == ["shop.example.com answered 502, Bad Gateway"] and "It has not happened since." in part and ">Undo<" in part
    assert _problems(c, q="shop.example.com")[0] == []          # a search reads the lines themselves
    assert "It has not happened since." in c.get(f"/logs?p={shop}").text
    assert "Log problem marked resolved: shop.example.com" in "".join(e["title"] for e in db.recent_events(conn, db.HUB_HOST))

    _down(cfg, 5)                                               # once is enough
    counts.scan(cfg, NOW)
    names, part = _problems(c)
    assert names[0].startswith("shop") and len(names) == 2 and ">Back<" in part and "it happened again" in part and "marked resolved." not in part
    assert _problems(c, resolved="1")[0] == []
    c.post("/logs/resolved", data={"p": shop, "action": "resolve", "back": back})
    assert len(_problems(c)[0]) == 1                            # it can be marked again
    c.post("/logs/resolved", data={"p": shop, "action": "undo", "back": back})
    names, part = _problems(c)
    assert len(names) == 2 and ">Back<" not in part


def test_one_new_line_brings_it_back_when_the_old_ones_are_out_of_the_period(c, cfg):
    _down(cfg, 26 * 60, 27 * 60)
    _down(cfg, *range(100, 104), host="wiki.example.com")
    counts.scan(cfg, NOW)
    c.post("/logs/resolved", data={"p": _id(cfg, "shop"), "action": "resolve"})
    _down(cfg, 1)
    counts.scan(cfg, NOW)
    assert _problems(c, period="1h")[0] == ["shop.example.com answered 502, Bad Gateway"]
    assert _problems(c, period="24h")[0][0].startswith("shop")      # before the one with more lines


def test_a_sender_with_a_slow_clock_cannot_hide_a_problem(c, cfg):
    _down(cfg, 300, 299)                                        # its clock is almost five hours behind
    counts.scan(cfg, NOW)
    c.post("/logs/resolved", data={"p": _id(cfg, "shop"), "action": "resolve"})
    assert _problems(c)[0] == []
    _down(cfg, 298)
    counts.scan(cfg, NOW)
    assert _problems(c)[0] == ["shop.example.com answered 502, Bad Gateway"]


def test_marks_outlive_the_counts(c, cfg):
    _down(cfg, 60, 50)
    counts.scan(cfg, NOW)
    c.post("/logs/resolved", data={"p": _id(cfg, "shop"), "action": "resolve"})
    for suffix in ("", "-wal", "-shm"):
        counts._path(cfg).with_name("counts.db" + suffix).unlink(missing_ok=True)
    counts.scan(cfg, NOW)
    assert _problems(c)[0] == []


def test_who_may_mark_and_what(c, cfg, conn):
    _down(cfg, 60, 50)
    counts.scan(cfg, NOW)
    shop = _id(cfg, "shop")
    assert c.post("/logs/resolved", data={"p": shop, "action": "resolve"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert c.post("/logs/resolved", data={"p": shop, "action": "delete"}).status_code == 400
    for p in ("0" * 12, "x", "' OR 1=1"):
        assert c.post("/logs/resolved", data={"p": p, "action": "resolve"}).status_code == 303
    for back in ("https://evil.example", "//evil.example", "/logs\\evil", "/logs?x#a b", "/settings"):
        assert c.post("/logs/resolved", data={"p": "x", "action": "undo", "back": back}).headers["location"] == "/logs"
    assert conn.execute("SELECT count(*) FROM log_resolved").fetchone()[0] == 0
    c.get("/logout")
    c.cookies.clear()
    c.post("/logs/resolved", data={"p": shop, "action": "resolve"})
    assert conn.execute("SELECT count(*) FROM log_resolved").fetchone()[0] == 0


def test_two_passes_never_run_at_once(cfg):
    _down(cfg, 60, 50)
    with counts._SCANNING:
        assert counts.scan(cfg, NOW, wait=0.05) is False
    assert counts.scan(cfg, NOW, wait=0.05) is True
