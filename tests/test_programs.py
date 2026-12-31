"""Which services and programs used the CPU and memory: counted on a host, taken over by the hub, shown on the Usage page."""

import asyncio
import json
import os
import re
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hub, usage
from daemonsight.collector import upload
from daemonsight.collector.sources import SourceUnavailable, programs
from daemonsight.web import usage_views
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)
from .test_usage import NOW, conn, fill, host, page  # noqa: F401 (fixture)

TICK, GB = programs.TICK, 2**30
APP = "/user.slice/user-1000.slice/user@1000.service/app.slice/tool.service"


class Machine:
    """A made-up /sys/fs/cgroup and /proc."""

    def __init__(self, tmp):
        self.root, self.proc = tmp / "cgroup", tmp / "proc"
        self.root.mkdir()
        self.proc.mkdir()
        self.total(0)

    def total(self, seconds):
        (self.root / "cpu.stat").write_text(f"usage_usec {int(seconds * 1e6)}\nuser_usec 1\n")

    def group(self, path, seconds, anon=0, shmem=0, active=0, idle=0):
        d = self.root / path.strip("/")
        d.mkdir(parents=True, exist_ok=True)
        (d / "cpu.stat").write_text(f"usage_usec {int(seconds * 1e6)}\n")
        (d / "memory.stat").write_text(f"anon {anon}\nshmem {shmem}\nactive_file {active}\ninactive_file {idle}\n")
        (d / "memory.current").write_text(str(anon + shmem + active + idle))

    def process(self, pid, comm, path, seconds, start=1, args=()):
        d = self.proc / str(pid)
        d.mkdir(exist_ok=True)
        f = ["S"] + ["0"] * 10 + [str(int(seconds * TICK)), "0"] + ["0"] * 6 + [str(start), "0", "0"]
        (d / "stat").write_text(f"{pid} ({comm}) {' '.join(f)}")
        (d / "cgroup").write_text(f"0::{path}\n")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in args))

    def end(self, pid):
        for f in (self.proc / str(pid)).iterdir():
            f.unlink()
        (self.proc / str(pid)).rmdir()


@pytest.fixture
def m(tmp_path, monkeypatch):
    monkeypatch.setattr(programs.psutil, "cpu_count", lambda: 4)
    return Machine(tmp_path)


# --- names ----------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path,want", [
    ("/system.slice/caddy.service", ("/system.slice/caddy.service", "caddy.service")),
    ("/system.slice/caddy.service/sub/x.scope", ("/system.slice/caddy.service", "caddy.service")),
    (APP, (APP, "tool.service")), ("/init.scope", ("/init.scope", "systemd")), ("/", None), ("/system.slice", None), ("/user.slice/user-1000.slice/user@1000.service", None),
    ("/system.slice/docker-" + "ab" * 32 + ".scope", ("/system.slice/docker-" + "ab" * 32 + ".scope", "container abababababab")),
    ("/docker/" + "cd" * 32, ("/docker/" + "cd" * 32, "container cdcdcdcdcdcd")),
    ("/lxc.payload.web/system.slice/x.service", ("/lxc.payload.web", "container web")),
    ("/user.slice/user-99999.slice/session-12.scope", ("/user.slice/user-99999.slice/session-12.scope", "sessions of 99999")),
    ("/user.slice/app-org.chromium.Chromium-1247287.scope", ("/user.slice/app-org.chromium.Chromium-1247287.scope", "app-org.chromium.Chromium")),
    ("/system.slice/getty@tty1.service", ("/system.slice/getty@tty1.service", "getty@tty1.service")),
])
def test_what_a_control_group_is_called(path, want):
    assert programs.unit_of(path) == want


@pytest.mark.parametrize("runs,args,want", [
    ("python", ["python3", "-m", "pytest", "-q"], "pytest"), ("python", ["python3", "-u", "/srv/app/run.py", "--key", "s3cret"], "run.py"),
    ("python", ["python3", "/venv/bin/uvicorn", "app:app"], "uvicorn"), ("python", ["python3", "-c", "print('s3cret')"], None), ("python", ["python3", "-m"], None),
    ("bash", ["bash", "-lc", "curl -u me:s3cret x"], None), ("bash", ["bash", "-c", "/bin/s3cret.sh"], None), ("bash", ["bash", "backup.sh", "s3cret"], "backup.sh"),
    ("node", ["node", "--max-old-space-size=99", "server.mjs"], "server.mjs"), ("node", ["node", "-e", "/s3cret.js"], None), ("node", ["node", "s3cret"], None),
    ("java", ["java", "-Dkey=s3cret", "-jar", "/opt/a.jar"], "a.jar"), ("java", ["java", "-cp", "/s3cret", "Main"], None),
    ("perl", ["perl", "-ne", "/s3cret.pl"], None), ("bash", ["bash"], None),
])
def test_only_the_name_of_a_script_is_kept(runs, args, want):
    assert programs.script(args, runs) == want


# --- counting -------------------------------------------------------------------------------------------------------------------

def test_a_service_is_counted_with_what_ended_in_between(m):
    m.group("/system.slice/web.service", 100, anon=GB, idle=GB)
    m.group(APP, 50, anon=GB, shmem=3 * GB, active=GB)
    m.process(10, "uvicorn", "/system.slice/web.service", 90)
    m.process(20, "python3", APP, 5, args=["python3", "-m", "pytest"])
    m.process(21, "odd) name", APP, 0)
    m.process(2, "kworker/0:1-events", "/", 7)
    r = programs.Reader(m.root, m.proc)
    r.read(NOW, 1000)
    assert r.data() == {"slots": []}                            # one reading says nothing yet
    m.total(40)
    m.group("/system.slice/web.service", 104, anon=GB, idle=GB)
    m.group(APP, 80, anon=GB, shmem=3 * GB, active=GB)
    m.process(10, "uvicorn", "/system.slice/web.service", 94)
    m.process(20, "python3", APP, 15, args=["python3", "-m", "pytest"])
    m.process(20 + 2, "cc1", APP, 8, start=5)
    m.process(2, "kworker/0:1-events", "/", 8)
    r.read(NOW + 15, 1015)
    (slot,) = r.data()["slots"]
    assert slot["at"] == NOW and slot["n"] == 1 and slot["s"] == 60 and slot["all"] == 40       # 15 seconds of 4 threads
    tool = slot["units"]["tool.service"]
    assert tool["cpu"] == 30 and tool["programs"] == {"pytest (python)": 10, "cc1": 8} and tool["mem"] == [GB, 3 * GB, GB, 5 * GB]
    assert slot["units"]["web.service"] == {"cpu": 4, "mem": [GB, 0, 0, GB], "programs": {"uvicorn": 4}}     # without the cache that can go
    assert slot["units"]["kernel"]["programs"] == {"kworker": 1}
    assert slot["high"]["cpu"] == pytest.approx(66.67) and [x[:2] for x in slot["high"]["top"]] == [["tool.service", None], ["tool.service", "pytest (python)"], ["tool.service", "cc1"]]


def test_restarts_and_reused_numbers(m):
    m.group("/system.slice/a.service", 500)
    m.process(10, "a", "/system.slice/a.service", 400)
    r = programs.Reader(m.root, m.proc)
    r.read(NOW, 0)
    m.end(10)
    m.total(9)
    m.group("/system.slice/a.service", 3)                       # started again: its counter as well
    m.process(10, "a", "/system.slice/a.service", 2, start=77)
    r.read(NOW + 15, 15)
    u = r.data()["slots"][0]["units"]["a.service"]
    assert u["cpu"] == 3 and u["programs"] == {"a": 2}
    r.read(NOW + 9000, 9000)                                    # the system was asleep
    assert len(r.data()["slots"]) == 1


def test_a_long_run_stays_small(m):
    r = programs.Reader(m.root, m.proc)
    for i in range(60):
        m.group(f"/system.slice/s{i}.service", 0)
    for step in range(20):
        m.total(step * 100)
        for i in range(60):
            m.group(f"/system.slice/s{i}.service", step * i / 60, anon=(60 - i) * 1000)
        r.read(NOW + step * 600, step * 600)
    slots = r.data()["slots"]
    assert len(slots) == usage.KEEP and all(len(s["units"]) == 2 * usage.UNITS for s in slots)
    assert "s59.service" in slots[0]["units"] and "s0.service" in slots[0]["units"]


async def test_the_source(m, monkeypatch):
    src = programs.ProgramsSource(15)
    src.reader = programs.Reader(m.root, m.proc)
    assert await src.collect() == {"slots": []}
    src._failed = OSError("gone")
    with pytest.raises(OSError):                                # a reading that failed in between is said
        await src.collect()
    assert await src.collect() == {"slots": []}
    await src.close()
    old = programs.ProgramsSource()
    old.reader = programs.Reader(m.root / "nothing", m.proc)
    with pytest.raises(SourceUnavailable, match="cgroup v2"):
        await old.collect()


@pytest.mark.skipif(not os.path.exists("/sys/fs/cgroup/cpu.stat"), reason="needs cgroup v2")
def test_this_machine():
    r = programs.Reader()
    r.read(NOW, 0)
    r.read(NOW + 15, 15)
    assert r.data()["slots"][0]["n"] == 1


# --- on the way -----------------------------------------------------------------------------------------------------------------

def test_an_upload_has_only_what_changed(hub_cfg, conn):  # noqa: F811
    hub_cfg.host_id = "web1"
    data = {"slots": [{"at": NOW - i * 600} for i in range(12, -1, -1)]}
    db.put_snapshot(conn, "web1", "programs", NOW + 100, True, None, data)

    def sent():
        up, cursors, _more = upload.build(conn, hub_cfg, (1, 2), 60)
        return next((len(s["data"]["slots"]) for s in up["snapshots"] if s["source"] == "programs"), None), cursors
    assert sent()[0] is None                                    # an older hub does not know it
    db.set_meta(conn, {"upload.takes": "access,logs,programs"})
    n, cursors = sent()
    assert n == 13
    db.set_meta(conn, cursors)
    db.put_snapshot(conn, "web1", "programs", NOW + 160, True, None, data)
    assert sent()[0] == 2                                       # the running 10 minutes, and the ones before


# --- on the hub -----------------------------------------------------------------------------------------------------------------

def slot(at=NOW - 600, part=5, n=40, **units):
    units = units or {"tool.service": {"cpu": 240, "mem": [2 * GB * n, 9 * GB * n, 4 * GB * n, 15 * GB * n], "programs": {"pytest (python)": 180, "claude": 12, "(other)": 1}},
                      "web.service": {"cpu": 24, "mem": [GB * n, 0, 0, GB * n], "programs": {"uvicorn": 24}}}
    return {"at": at, "part": part, "n": n, "s": 2400, "all": 288, "units": units, "high": {"at": at + 90, "cpu": 55.5, "top": [["tool.service", "pytest (python)", 40.0]]}}


def give(conn, *slots, at=NOW, h="web1"):
    db.put_snapshot(conn, h, "programs", at, True, None, {"slots": list(slots)})
    usage.add_programs(conn, NOW)


def test_the_hub_keeps_the_sums(conn):
    host(conn)
    give(conn, slot(n=20), at=NOW - 60)
    give(conn, slot())                                          # the same 10 minutes, later
    give(conn, slot(), at=NOW + 1)                              # and once more
    assert len(usage.programs(conn, "web1", 600, 0, NOW)) == 1
    give(conn, slot(part=6, n=2), at=NOW + 2)                   # the collector started again in the middle of it
    got = usage.merge(usage.programs(conn, "web1", 3600, 0, NOW))
    assert got["n"] == 42 and got["units"]["web.service"]["cpu"] == 48
    usage.prune(conn, NOW + 40 * 86400, 365)
    assert not usage.programs(conn, "web1", 600, 0, NOW) and usage.programs(conn, "web1", 3600, 0, NOW)
    assert "usage_programs" in hub.PURGE_TABLES and ("Services and programs in the usage history", 1) in hub.data_counts(conn, "web1")


@pytest.mark.parametrize("change", [
    {"at": NOW - 601}, {"at": NOW + 99 * 600}, {"at": 0}, {"n": 0}, {"n": True}, {"s": -1}, {"all": float("inf")}, {"units": []}, {"units": {"x": {}}}, {"high": None}, {"part": "x"},
    {"units": {"a\nb": {"cpu": 1, "mem": [0] * 4, "programs": {}}}}, {"units": {"a": {"cpu": 1, "mem": [0] * 3, "programs": {}}}},
    {"units": {str(i): {"cpu": 1, "mem": [0] * 4, "programs": {}} for i in range(50)}}, {"high": {"at": 1, "cpu": 1, "top": [["a"]]}},
])
def test_what_cannot_be_right_is_left_out(conn, change, caplog):
    host(conn)
    give(conn, {**slot(), **change}, slot(at=NOW - 1200))
    assert [s["at"] for s in usage.programs(conn, "web1", 600, 0, NOW * 2)] == [NOW - 1200] and "was left out" in caplog.text


def test_containers_get_their_names(conn):
    host(conn)
    db.put_snapshot(conn, "web1", "docker", NOW, True, None, {"containers": [{"id": "ab" * 32, "name": "shop"}]})
    u = {"cpu": 100, "mem": [0] * 4, "programs": {}}
    give(conn, slot(**{"container abababababab": u, "container 123": u}))
    assert {*usage.programs(conn, "web1", 600, 0, NOW)[0]["units"]} == {"container shop", "container 123"}


def test_the_figures_of_a_page(conn):
    host(conn)
    fill(conn)
    conn.execute("UPDATE usage SET avg=50 WHERE ts=?", (NOW - 600,))
    give(conn, slot())
    o = page(conn, host="web1")["one"]
    first, second = o["programs"]["cpu"]
    assert first["text"] == "tool.service" and first["n"] == "10%" and second == {"text": "web.service", "n": "1.0%", "w": "10.0", "inside": []}
    assert [(x["text"], x["n"]) for x in first["inside"]] == [("pytest (python)", "7.5%"), ("claude", "0.5%"), (usage_views.GONE, "2.0%")]
    assert o["programs"]["all"] == "12%" and o["programs"]["rest"] == "1.0%"
    memory = o["programs"]["mem"]
    assert [x["text"] for x in memory[0]["inside"]] == ["its programs", "files in memory, such as /tmp", "disk cache"] and memory[1]["inside"] == []
    busy = next(r for r in o["busy"]["rows"] if r["programs"])
    assert [x["text"] for x in busy["programs"]["top"]] == ["pytest (python) in tool.service", f"{usage_views.GONE} in tool.service", "web.service"]
    assert busy["programs"]["high"]["who"] == "pytest (python) in tool.service"


def test_the_page(hub_cfg, conn, monkeypatch):  # noqa: F811
    monkeypatch.setattr(usage_views.time, "time", lambda: NOW)
    c = TestClient(create_app(hub_cfg), follow_redirects=False)
    c.post("/login", data={"password": PASSWORD, "next": "/"})
    host(conn)
    fill(conn)
    conn.execute("UPDATE usage SET avg=50 WHERE ts=?", (NOW - 600,))
    text = c.get("/usage?host=web1").text
    assert "Not recorded yet then" not in text and 'id="programs"' not in text
    db.put_snapshot(conn, "web1", "programs", NOW - 5, True, None, {"available": False, "reason": "no cgroup v2"})
    assert "Which programs use the most is not known: no cgroup v2" in c.get("/usage?host=web1").text
    u = {"cpu": 100, "mem": [GB] * 4, "programs": {"<i>evil</i>": 60}}
    give(conn, slot(**{"<b>x</b>": u}))
    text = c.get("/usage?host=web1").text
    assert "Using the most now" in text and "&lt;b&gt;x" in text and "<b>x" not in text and "<i>evil" not in text and " style=" not in text and "Never at 85% CPU. The busiest first" in text
    assert "Not recorded yet then" in text and "Highest at" in text
