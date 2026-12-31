"""CPU, memory, disk and network over time: the averages, the containers behind them, a container's own use, and the Usage page."""

import json
import re
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hub, usage
from daemonsight.collector.sources import system
from daemonsight.config import Config
from daemonsight.findings import sys_memory
from daemonsight.remote import opnsense, poll, store, unraid
from daemonsight.remote.client import RemoteError, Rest
from daemonsight.web import usage_views
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .fake_opnsense import KEY, SECRET, FakeOpnsense
from .fake_unraid import FakeUnraid
from .test_hub import hub_cfg  # noqa: F401 (fixture)

NOW = 1_798_632_000 // 3600 * 3600        # a whole hour, in December 2026


@pytest.fixture
def conn(hub_cfg):  # noqa: F811
    with closing(db.connect_writer(hub_cfg.db_path)) as c:
        yield c


def host(conn, name="web1", **system_):
    hub.add_host(conn, name)
    if system_:
        db.put_snapshot(conn, name, "system", NOW, True, None, system_)


def points(conn, name, start, values, h="web1", every=60):
    for i, v in enumerate(values):
        db.add_metrics(conn, h, start + i * every, {name: v})


def rows(conn, name="cpu.percent", step=600, h="web1"):
    return [tuple(r) for r in conn.execute("SELECT ts,avg,high,n FROM usage WHERE host=? AND name=? AND step=? ORDER BY ts", (h, name, step))]


def page(conn, now=NOW, **q):
    return usage_views.page(Config(), conn, q, now)


# --- the averages ---------------------------------------------------------------------------------------------------------------

def test_averages_of_ten_minutes_and_an_hour(conn):
    host(conn)
    points(conn, "cpu.percent", NOW, [10] * 10 + [30] * 9 + [90])
    points(conn, "f2b.sshd.banned", NOW, [1])
    usage.roll(conn)
    assert rows(conn) == [(NOW, 10, 10, 10), (NOW + 600, 36, 90, 10)]
    assert rows(conn, step=3600) == [(NOW, 23, 90, 20)]
    assert {r[0] for r in conn.execute("SELECT name FROM usage")} == {"cpu.percent"}      # only what the page shows
    assert usage.roll(conn) == 0


def test_points_that_come_late_are_counted(conn):
    host(conn)
    points(conn, "mem.percent", NOW + 1800, [50] * 10)
    usage.roll(conn)
    points(conn, "mem.percent", NOW, [20] * 10)                 # an upload held back by a broken connection
    points(conn, "mem.percent", NOW + 2370, [70])
    usage.roll(conn)
    assert rows(conn, "mem.percent") == [(NOW, 20, 20, 10), (NOW + 1800, pytest.approx(50 + 20 / 11), 70, 11)]
    assert rows(conn, "mem.percent", 3600)[0][3] == 21


def test_pruned_points_do_not_spoil_an_average(conn):
    host(conn)
    points(conn, "cpu.percent", NOW, [40] * 10)
    usage.roll(conn)
    conn.execute("DELETE FROM metrics WHERE ts < ?", (NOW + 540,))
    points(conn, "cpu.percent", NOW + 590, [100])
    usage.roll(conn)
    assert rows(conn) == [(NOW, 40, 40, 10)]


def test_an_emptied_table_starts_over(conn):
    host(conn)
    points(conn, "cpu.percent", NOW, [1] * 5)
    usage.roll(conn)
    conn.execute("DELETE FROM metrics")
    points(conn, "cpu.percent", NOW + 3600, [7])
    usage.roll(conn)
    assert rows(conn)[-1] == (NOW + 3600, 7, 7, 1)


def test_a_container_counts_from_when_it_reports_its_own_use(conn):
    host(conn, virt="lxc")
    points(conn, "cpu.percent", NOW, [95] * 10)
    points(conn, "disk./.percent", NOW, [30] * 10)
    usage.roll(conn)
    assert rows(conn) == [] and len(rows(conn, "disk./.percent")) == 1                    # the disk was its own all along
    db.put_snapshot(conn, "web1", "system", NOW + 900, True, None, {"virt": "lxc", "own": True})
    points(conn, "cpu.percent", NOW + 600, [95] * 5 + [8] * 5)
    usage.roll(conn)
    assert rows(conn) == [(NOW + 600, 8, 8, 5)]
    db.put_snapshot(conn, "web1", "system", NOW + 9000, True, None, {"virt": "lxc", "own": True})
    points(conn, "cpu.percent", NOW + 1200, [9])
    usage.roll(conn)
    assert rows(conn)[-1] == (NOW + 1200, 9, 9, 1)              # the first time stays


def test_what_is_kept(conn):
    host(conn)
    for days in (1, 40, 400):
        for step in (600, 3600):
            conn.execute("INSERT INTO usage VALUES ('web1','cpu.percent',?,?,1,1,1)", (step, NOW - days * 86400))
            conn.execute("INSERT INTO usage_top VALUES ('web1',?,?,'',1,1,1)", (step, NOW - days * 86400))

    def left(table):
        return sorted((s, round((NOW - t) / 86400)) for s, t in conn.execute(f"SELECT step, ts FROM {table}"))  # noqa: S608
    usage.prune(conn, NOW, 365)
    assert left("usage") == left("usage_top") == [(600, 1), (3600, 1), (3600, 40)]
    usage.prune(conn, NOW, 0)
    assert len(left("usage")) == 3
    usage.prune(conn, NOW, 7)
    assert left("usage") == [(600, 1), (3600, 1)]


# --- containers -----------------------------------------------------------------------------------------------------------------

def test_the_containers_that_used_the_most(conn):
    many = {f"small-{i:02}": {"cpu": 1.2, "mem_used": 1000 + i} for i in range(30)}
    for minute in range(10):
        now = NOW + minute * 60
        usage.add_containers(conn, "tower", now, {**many, "busy": {"cpu": 480, "mem_used": 10}, **({"half": {"cpu": 240, "mem_used": 9e9}} if minute < 5 else {})}, 12)
    usage.trim_containers(conn, NOW + 300)                      # not over yet
    assert conn.execute("SELECT count(*) FROM usage_top").fetchone()[0] == 33
    usage.trim_containers(conn, NOW + 600)
    left = {r["name"]: r for r in conn.execute("SELECT * FROM usage_top WHERE step=600")}
    assert usage.TOP + 1 < len(left) <= 2 * usage.TOP + 1 and {"", "busy", "half"} <= set(left)
    got = usage_views._containers(conn, "tower", NOW, NOW + 600, 600, 90)
    assert got["cpu"][0] == {"text": "busy", "n": "40%", "w": "100.0"} and got["cpu"][1]["n"] == "10%"   # half: 20% for half of the time
    assert got["all"] == "53%" and got["rest"] == "37%" and got["mem"][0]["text"] == "half"
    usage.add_containers(conn, "tower", NOW + 3700, {"busy": {"cpu": 12, "mem_used": 1}}, 12)
    usage.trim_containers(conn, NOW + 4300)
    hour = [r[0] for r in conn.execute("SELECT name FROM usage_top WHERE step=3600 AND ts=?", (NOW,))]
    assert "busy" in hour and len(hour) <= 2 * usage.TOP + 1
    usage.add_containers(conn, "tower", NOW, {"x": {"cpu": 1}}, None)      # how many threads is not known: no share either
    assert not conn.execute("SELECT 1 FROM usage_top WHERE name='x'").fetchone()


# --- a container's own use ------------------------------------------------------------------------------------------------------

def group(tmp_path, usec=1_000_000, current=900, inactive=300, most="max", quota="max 100000"):
    for name, text in {"cpu.stat": f"usage_usec {usec}\nuser_usec 1\n", "memory.current": str(current), "memory.stat": f"anon 5\ninactive_file {inactive}\n",
                       "memory.max": most, "cpu.max": quota}.items():
        (tmp_path / name).write_text(text + "\n")
    return tmp_path


def test_cgroup_figures(tmp_path):
    assert system.cgroup_usage(group(tmp_path), 12, 10000) == {"cpu_usec": 1_000_000, "threads": 12, "used": 600, "total": 10000}
    got = system.cgroup_usage(group(tmp_path, most="2000", quota="150000 100000"), 12, 10000)
    assert got["threads"] == 1.5 and got["total"] == 2000
    (tmp_path / "memory.current").unlink()                      # the root group of a server has none
    assert system.cgroup_usage(tmp_path, 12, 10000) is None


async def test_a_container_reports_its_own_use(tmp_path, monkeypatch):
    async def virt():
        return "lxc"
    monkeypatch.setattr(system, "detect_virt", virt)
    monkeypatch.setattr(system, "CGROUP", group(tmp_path, current=5_000_000, inactive=1_000_000))
    monkeypatch.setattr(system.os, "sched_getaffinity", lambda _pid: range(4))
    src = system.SystemSource()
    first = await src.collect()
    assert first["own"] and first["cpu"]["percent"] == 0 and first["cpu"]["load"] == []
    clock = src._last_cpu[0] + 10
    monkeypatch.setattr(system.time, "monotonic", lambda: clock)
    group(tmp_path, usec=1_000_000 + 8_000_000, current=5_000_000, inactive=1_000_000)
    got = await src.collect()
    assert got["cpu"] == {"percent": 20.0, "count": 4, "load": []}      # 8 of 40 seconds
    assert got["memory"]["total"] - got["memory"]["available"] == 4_000_000
    assert src.metrics(got)["server.mem.percent"] == got["server"]["memory"]
    group(tmp_path, most="8000000", current=5_000_000, inactive=1_000_000)
    got = await src.collect()
    assert got["memory"]["percent"] == 50 and "server.mem.percent" not in src.metrics(got)


async def test_a_server_is_read_as_before(tmp_path, monkeypatch):
    async def virt():
        return "kvm"
    monkeypatch.setattr(system, "detect_virt", virt)
    monkeypatch.setattr(system, "CGROUP", group(tmp_path))
    got = await system.SystemSource().collect()
    assert "own" not in got and len(got["cpu"]["load"]) == 3 and got["memory"]["total"] > 10**8


def test_a_full_server_is_a_finding_for_a_container_without_a_limit():
    cfg = Config()
    assert sys_memory({}, cfg, {"mem_avg": 20, "server_mem_avg": 50}) == [] == sys_memory({}, cfg, {"mem_avg": 20})
    (f,) = sys_memory({}, cfg, {"mem_avg": 20, "server_mem_avg": 95})
    assert f.key == "mem" and "server this container runs on" in f.title
    (f,) = sys_memory({}, cfg, {"mem_avg": 95, "server_mem_avg": 96})
    assert f.title.startswith("Memory has averaged 95%")


# --- traffic and CPU of systems the hub reads -----------------------------------------------------------------------------------

def test_speed_from_counters():
    old = {"interfaces": [{"name": "br0", "rx_bytes": 1000, "tx_bytes": 500}, {"name": "reset", "rx_bytes": 900, "tx_bytes": None}]}
    new = {"interfaces": [{"name": "br0", "rx_bytes": 8500, "tx_bytes": 500}, {"name": "reset", "rx_bytes": 5, "tx_bytes": 7}, {"name": "new", "rx_bytes": 5, "tx_bytes": 7}]}
    assert usage.rates(old, new, 60) == {"net.br0.rx_bps": 1000, "net.br0.tx_bps": 0}
    assert usage.rates(old, new, 0) == usage.rates(old, new, 7200) == usage.rates(None, new, 60) == {}


def names(conn, h):
    return {r["name"]: r["value"] for r in conn.execute("SELECT name, value FROM metrics WHERE host=? ORDER BY ts", (h,))}


async def test_unraid_network_and_disks(conn, hub_cfg):  # noqa: F811
    fake = FakeUnraid()
    store.add(conn, hub_cfg.data_dir, "tower", "unraid", "https://tower.test", fake.key)
    await poll.poll_one(conn, hub_cfg, store.get(conn, "tower"), fake.net(), NOW)
    assert db.get_snapshot(conn, "tower", "unraid_network").data == {"interfaces": [{"name": "br0", "up": True, "rx_bytes": 5000000, "tx_bytes": 1000000}]}
    fake.set(unraid.Q_NETWORK, lambda d: d["metrics"]["network"][1].update(bytesReceived="8000000"))
    await poll.poll_one(conn, hub_cfg, store.get(conn, "tower"), fake.net(), NOW + 300)
    got = names(conn, "tower")
    assert got["net.br0.rx_bps"] == 80000 and got["net.br0.tx_bps"] == 0 and "disk.array.percent" in got
    assert not any(n.startswith(("disk.parity", "disk.flash", "net.docker")) for n in got)
    assert conn.execute("SELECT max(n) FROM usage_top WHERE host='tower' AND name=''").fetchone()[0] == 2


async def test_an_older_unraid_has_no_network_numbers(conn, hub_cfg):  # noqa: F811
    fake = FakeUnraid()
    del fake.replies[unraid.Q_NETWORK]
    store.add(conn, hub_cfg.data_dir, "tower", "unraid", "https://tower.test", fake.key)
    await poll.poll_one(conn, hub_cfg, store.get(conn, "tower"), fake.net(), NOW)
    assert not db.get_snapshot(conn, "tower", "unraid_network").ok and "cpu.percent" in names(conn, "tower")
    assert not conn.execute("SELECT 1 FROM findings WHERE title LIKE '%etwork%'").fetchone()


async def test_firewall_cpu_and_traffic(conn, hub_cfg):  # noqa: F811
    fake = FakeOpnsense()
    store.add(conn, hub_cfg.data_dir, "fw", "opnsense", "https://fw.test", KEY, secret=SECRET)
    await poll.poll_one(conn, hub_cfg, store.get(conn, "fw"), fake.net(), NOW)
    fake.edit("interfaces", lambda d: d[0]["statistics"].update({"bytes received": "1750000"}))
    fake.absent.add(opnsense.PATHS["cpu"])                      # an older OPNsense: the rest is still read
    await poll.poll_one(conn, hub_cfg, store.get(conn, "fw"), fake.net(), NOW + 60)
    got = names(conn, "fw")
    assert got["cpu.percent"] == 15 and got["net.WAN.rx_bps"] == 100000 and got["net.LAN.tx_bps"] == 0
    assert conn.execute("SELECT count(*) FROM metrics WHERE name='cpu.percent'").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM metrics WHERE name='mem.percent'").fetchone()[0] == 2
    assert "disk./.percent" in got and not any("wg1" in n or "enc0" in n or "tmp" in n for n in got)


async def test_event_streams_have_the_same_limits_as_any_request():
    fake = FakeOpnsense()
    rest = Rest("https://fw.test", KEY, SECRET, fake.net().http(), opnsense.ALLOWED)
    assert [e["total"] for e in await rest.events(opnsense.PATHS["cpu"], 2)] == [90, 10]
    with pytest.raises(ValueError):
        await rest.events("/api/core/system/reboot", 1)
    fake.deny.add(opnsense.PATHS["cpu"])
    with pytest.raises(RemoteError) as e:
        await rest.events(opnsense.PATHS["cpu"], 2)
    assert e.value.kind == "forbidden"
    await rest.aclose()


# --- the page -------------------------------------------------------------------------------------------------------------------

def fill(conn, h="web1", hours=48, busy=()):
    """An average of 20% and peaks of 40%, with 95% in the slots of `busy` (numbers of 10 minutes before NOW)."""
    for i in range(hours * 6):
        at, v = NOW - (i + 1) * 600, 95 if i in busy else 20
        for name, avg, high in (("cpu.percent", v, max(40, v + 2)), ("mem.percent", 50, 51), ("disk./.percent", 60 - i / 100, 60), ("disk./data.percent", 81, 81),
                                ("net.eth0.rx_bps", 2e6, 9e6), ("net.eth0.tx_bps", 1e6, 1e6), ("net.wg0.rx_bps", 10, 10)):
            conn.execute("INSERT INTO usage VALUES (?,?,600,?,?,?,10)", (h, name, at, avg, high))
    conn.execute("INSERT INTO usage SELECT host,name,3600,ts/3600*3600,avg(avg),max(high),sum(n) FROM usage WHERE step=600 GROUP BY host,name,ts/3600")


def test_all_systems(conn):
    host(conn, virt="kvm")
    host(conn, "box", virt="lxc")
    host(conn, "quiet")
    fill(conn)
    v = page(conn)
    old, row = v["rows"]
    cells = dict(row["cells"])
    assert cells["CPU"]["big"] == "20%" and cells["CPU"]["small"] == "average, highest 40%" and row["what"] == "Server"
    assert cells["Disk"]["big"] == "60%" and "up 2.9 points" in cells["Disk"]["small"] and "/data is fullest, 81%" in cells["Disk"]["small"]
    assert cells["Network, in and out"]["big"] == "3.0 Mbit/s" and "eth0" in cells["Network, in and out"]["small"]
    assert old["host"] == "box" and old["what"] == "Container" and "newest DaemonSight" in dict(old["cells"])["CPU"]["none"]
    assert v["without"] == ["quiet"]


@pytest.mark.parametrize("period, step", [("48h", 600), ("7d", 1800), ("30d", 7200), ("1y", 86400), ("nonsense", 600)])
def test_periods_have_a_step_that_fits(conn, period, step):
    host(conn)
    conn.execute("INSERT INTO usage VALUES ('web1','cpu.percent',3600,?,5,5,1)", (NOW - 400 * 86400,))
    ask = usage_views.Ask(conn, {"period": period}, NOW + 5)
    assert ask.step == step and len(ask.slots) <= usage_views.BARS and ask.start <= NOW - 86400 and ask.end > NOW


def test_a_new_history_is_not_drawn_as_a_year(conn):
    host(conn)
    fill(conn)
    v = page(conn, period="1y")
    assert v["slots"] <= 289 and v["first"]


def test_the_scale_of_a_traffic_chart():
    top = usage_views._round_up(53.4e6)
    assert top == 60e6 and usage_views._round_up(900) == 1000 and usage_views._round_up(9e9) == 1e10
    assert [a["text"] for a in usage_views._chart("t", "", [(1, 1, 1)], top, "bps")["axis"]] == ["60M", "30M", "0"]


def test_a_gap_is_a_gap():
    s = [(10, 20, 1), (10, 20, 1), None, (50, 60, 1), None]
    got = usage_views._paths(s, 100)
    assert got["lines"] == ["0.5,90.00 1.5,90.00", "3.1,50.00 3.9,50.00"] and len(got["areas"]) == 2


def test_busiest_times(conn):
    host(conn)
    fill(conn, busy=(5, 6, 8, 100))                             # 5, 6 and 8 are one time: only one step between them is quiet
    db.add_event(conn, "web1", NOW - 9 * 600 + 60, "update", "Updated to abc1234")
    db.add_event(conn, "web1", NOW - 9 * 600 + 90, "port_new", "New listener")
    db.add_event(conn, "web1", NOW - 200 * 600, "update", "Updated to abc1234")      # the same thing earlier is a dot of its own
    o = page(conn, host="web1")["one"]
    first, second = o["busy"]["rows"]
    assert first["lasted"] == "40 min" and first["avg"] == "95%" and first["high"] == "97%" and second["lasted"] == "10 min"
    assert [e["title"] for e in first["changed"]] == ["Updated to abc1234"] and second["changed"] == []
    assert "over 80%" in o["charts"][0]["sub"] and len(o["marks"]) == 2
    assert not o["busy"]["containers"] and o["containers"] is None


def test_never_busy_lists_the_most_there_was(conn):
    host(conn)
    fill(conn)
    busy = page(conn, host="web1")["one"]["busy"]
    assert busy["never"] and len(busy["rows"]) == usage_views.LEAST and busy["rows"][0]["avg"] == "20%"


def test_zooming_in(conn):
    host(conn)
    fill(conn, busy=(30,))
    a, b = NOW - 31 * 600, NOW - 30 * 600
    for at in (a, NOW - 600):
        usage.add_containers(conn, "web1", at, {"job": {"cpu": 300, "mem_used": 5}, "idle": {"cpu": 0, "mem_used": 5}}, 4)
    db.add_event(conn, "web1", a + 30, "update", "Updated to abc1234")
    v = page(conn, host="web1", view=f"{a - 3600}-{b + 3600}")
    assert v["view"] and not any(p["on"] for p in v["periods"]) and v["slots"] == 13
    assert [e["title"] for e in v["one"]["changed"]] == ["Updated to abc1234"]
    assert v["one"]["containers"]["cpu"] == [{"text": "job", "n": "75%", "w": "100.0"}] and v["one"]["busy"]["containers"]
    assert page(conn, host="web1")["one"]["containers"]["all"] == "75%"
    assert page(conn, host="web1", view=f"{a}-{a + 60}")["slots"] >= 3              # never less than half an hour
    for bad in ("5-4", "x", f"{NOW + 99}-{NOW + 999}", "1-2"):
        assert page(conn, host="web1", view=bad)["view"] is None


def test_a_firewall_shows_its_wan(conn):
    host(conn, "fw")
    for nic, v in (("LAN", 9e6), ("WAN", 5e6), ("Unused", 0)):
        for way in ("rx", "tx"):
            conn.execute("INSERT INTO usage VALUES ('fw',?,3600,?,?,?,1)", (f"net.{nic}.{way}_bps", NOW - 3600, v, v))
    assert usage_views._nics(conn, usage_views.Ask(conn, {}, NOW), "fw") == ["WAN", "LAN"]


def test_the_page_in_a_browser(hub_cfg, conn, monkeypatch):  # noqa: F811
    monkeypatch.setattr(usage_views.time, "time", lambda: NOW)
    app = create_app(hub_cfg)
    c = TestClient(app, follow_redirects=False)
    assert c.get("/usage").status_code == 303                   # not without the password
    c.post("/login", data={"password": PASSWORD, "next": "/"})
    assert "There are no averages yet" in c.get("/usage").text
    host(conn, "a1", virt="kvm")
    fill(conn, "a1", busy=(3,))
    usage.add_containers(conn, "a1", NOW - 60, {"<i>evil</i>": {"cpu": 100, "mem_used": 10}}, 4)
    db.add_event(conn, "a1", NOW - 900, "update", "Updated <b>now</b>")
    text = c.get("/usage").text
    assert ">a1</a>" in text and "/usage?period=48h&amp;host=a1" in text and "highest 97%" in text
    one = c.get("/usage?host=a1").text
    assert "Busiest times" in one and "<i>evil" not in one and "&lt;i&gt;evil" in one and "<b>now" not in one
    assert " style=" not in one                                 # the content security policy would drop it
    data = json.loads(re.search(r'data-ds-points="([^"]*)"', one)[1])
    edges = json.loads(re.search(r'data-ds-edges="([^"]*)"', one)[1])
    assert len(data) == len(edges) - 1 and data[-1] in ([20, 40], None)
    assert c.get("/usage?host=nobody&period=x&view=1").status_code == 200


def test_hub_chores_keep_the_averages(conn, hub_cfg):  # noqa: F811
    import asyncio
    from daemonsight.web import app as web
    host(conn)
    db.add_metrics(conn, "web1", time.time() - 5, {"cpu.percent": 5})

    async def once():
        t = asyncio.create_task(web._hub_chores(conn, hub_cfg, None))
        await asyncio.sleep(.3)
        t.cancel()
    asyncio.run(once())
    assert conn.execute("SELECT count(*) FROM usage").fetchone()[0] == 2


async def test_the_first_reading_after_a_start_is_no_peak():
    src = system.SystemSource()
    first, second = await src.collect(), await src.collect()
    assert "cpu.percent" not in src.metrics(first) and "mem.percent" in src.metrics(first)
    assert "cpu.percent" in src.metrics(second)
