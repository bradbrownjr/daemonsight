"""The sockets and writer run only for the life of an enabled hub."""

import asyncio
import socket
import sqlite3
import threading
import time
from contextlib import asynccontextmanager, closing

import pytest
from fastapi.testclient import TestClient

from daemonsight.config import Config
from daemonsight.logs import receiver, store, syslog
from daemonsight.web.app import create_app

LOCAL = "127.0.0.1"
ADDRESS = "192.0.2.1"
QUERY = b"<14>1 - router.example.com unbound 1 - - [35373:3] info: 192.0.2.10 api.example.com. AAAA IN"
REPEAT = b"<14>1 - router.example.com unbound 1 - - Last message '[35373:3] info: 192.' repeated 3 times, suppressed by syslog-ng on router.example.com"


@pytest.fixture
def cfg(tmp_path):
    cfg = Config(data_dir=str(tmp_path))
    cfg.hub.enabled = True
    cfg.cve.enabled = False
    cfg.logs.enabled = True
    cfg.logs.listen = LOCAL
    cfg.logs.port = 0
    cfg.logs.min_free_gb = 0
    cfg.logs.allow = [LOCAL, "192.0.2.0/24"]
    return cfg


@asynccontextmanager
async def running(cfg):
    service = receiver.Receiver(cfg)
    await service.start()
    try:
        yield service
    finally:
        await service.stop()
        assert not service.writer.thread.is_alive()
        assert not service.clients


@pytest.mark.parametrize("hub,enabled", [(True, False), (False, True)])
def test_disabled(cfg, hub, enabled, monkeypatch):
    cfg.hub.enabled = hub
    cfg.logs.enabled = enabled
    monkeypatch.setattr(receiver, "Service", lambda _: pytest.fail("receiver constructed"))
    with TestClient(create_app(cfg, secret="a" * 64)) as client:
        assert not hasattr(client.app.state, "logs")
    assert not cfg.logs_dir.exists()


def test_lifespan_flush(cfg):
    with TestClient(create_app(cfg, secret="a" * 64)) as client:
        service = client.app.state.logs
        assert service.state()["running"] and service.receiver.writer.thread.is_alive()
        service.receiver.accept(QUERY, ADDRESS)
    assert not service.receiver.writer.thread.is_alive() and not service.thread.is_alive() and not service.state()["running"]
    assert len(store.search(cfg.logs_dir)["rows"]) == 1


async def test_repeats_and_shutdown(cfg):
    async with running(cfg) as service:
        service.accept(QUERY, ADDRESS)
        service.accept(b"kernel: other", ADDRESS)
        service.accept(REPEAT, ADDRESS)
        service.accept(REPEAT, "192.0.2.2")
        service.accept(REPEAT.replace(b"unbound", b"other"), ADDRESS)
        service.accept(b"audit: action allowed system.status for user test", ADDRESS)
        service.accept(b"configd.py: checking", ADDRESS)
        service.accept(b"configd.py: action failed", ADDRESS)
        service.accept(b"", ADDRESS)
        service.accept(b"message", ADDRESS)
        service.accept(b"message", ADDRESS)
    state = service.state()
    assert state["queue"] == 0 and state["size"] > 0
    assert state["drops"] == {"empty": 1, "repeat-unknown": 6, "housekeeping": 2}
    assert sum(r["lines"] for r in state["sources"]) == len(store.search(cfg.logs_dir)["rows"]) == 5   # the same line twice is two lines
    with closing(store._reader(cfg.logs_dir / "index.db")) as db:
        assert tuple(db.execute("SELECT client,name,qtype,count FROM dns").fetchone()) == ("192.0.2.10", "api.example.com", "AAAA", 4)
        assert db.execute("SELECT sum(count) FROM hourly WHERE kind='dns'").fetchone()[0] == 4


async def test_no_allowed_senders(cfg):
    cfg.logs.allow = []
    async with running(cfg) as service:
        for i in range(1, 204):
            service.accept(QUERY, f"198.51.100.{i}")
    state = service.state()
    assert state["drops"] == {"not-allowed": 203}
    assert len(state["by_address"]) == 201
    assert dict(address="other", reason="not-allowed", count=3) in state["by_address"]
    assert not state["sources"] and state["oldest_day"] is None


async def test_queue_full(cfg, monkeypatch):
    monkeypatch.setattr(receiver, "QUEUE_SIZE", 1)
    async with running(cfg) as service:
        service.accept(QUERY, ADDRESS)
        service.accept(QUERY, ADDRESS)
    assert service.state()["drops"] == {"queue-full": 1}
    assert len(store.search(cfg.logs_dir)["rows"]) == 1


async def test_kernel_counter(cfg, tmp_path):
    path = tmp_path / "udp"
    async with running(cfg) as service:
        service.proc = path
        for n in (8, 8, 13):
            path.write_text("sl address inode ref pointer drops\n"
                            "0: a b c d e f g h 0 2 0 444\n"
                            f"1: a b c d e f g h {service.inode} 2 0 {n}\n")
            service._sample()
    assert service.state()["drops"] == {"kernel": 13}


async def test_retry_after_day_commit(cfg, monkeypatch):
    real = store._index
    attempts = []

    def fail_once(conn, batch):
        attempts.append(threading.get_ident())
        if len(attempts) == 1:
            raise sqlite3.OperationalError("disk error")
        real(conn, batch)

    monkeypatch.setattr(store, "_index", fail_once)
    monkeypatch.setattr(receiver, "FLUSH_SECONDS", 0.05)
    async with running(cfg) as service:
        service.accept(QUERY, ADDRESS)
        service.accept(REPEAT, ADDRESS)
        async with asyncio.timeout(5):
            while len(attempts) < 2:
                await asyncio.sleep(0.01)
    assert service.state()["last_write_error"] == "disk error"
    assert set(attempts) == {service.writer.thread.ident}
    assert len(store.search(cfg.logs_dir)["rows"]) == 1
    with closing(store._reader(cfg.logs_dir / "index.db")) as db:
        assert db.execute("SELECT count FROM dns").fetchone()[0] == 4


async def test_tcp(cfg):
    counted = b"sshd: line\ninside"
    long = b"kernel: " + b"x" * 40000
    async with running(cfg) as service:
        reader, writer = await asyncio.open_connection(LOCAL, service.port)
        try:
            for part in [b"1", b"7 ", counted[:6], counted[6:] + b"ca", b"ddy: test\r", b"\n",
                         str(len(long)).encode() + b" " + long, long + b"\x00last\n"]:
                writer.write(part)
                await writer.drain()
                await asyncio.sleep(0.01)
            writer.write_eof()
            assert await asyncio.wait_for(reader.read(), 2) == b""
        finally:
            writer.close()
            await writer.wait_closed()
    rows = store.search(cfg.logs_dir)["rows"][::-1]
    assert [r["msg"] for r in rows[:2]] == ["lineinside", "test"]
    assert len(rows) == 5 and rows[4]["msg"] == "last"
    assert all(r["msg"].endswith(syslog.CUT) for r in rows[2:4])


async def test_udp_20000(cfg):
    async with running(cfg) as service:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for n in range(20_000):
                sender.sendto(f"<14>Dec 30 12:00:00 host.example.com kernel: line {n}".encode(), (LOCAL, service.port))
                if n % 256 == 0:
                    await asyncio.sleep(0)
    status = service.state()
    assert status["kernel_error"] is None
    stored = 0
    for path in cfg.logs_dir.glob("????-??-??.db"):
        with closing(store._reader(path)) as db:
            stored += db.execute("SELECT count(*) FROM line").fetchone()[0]
    assert stored > 0
    assert stored == sum(s["lines"] for s in status["sources"])
    assert stored + sum(status["drops"].values()) == 20_000


async def test_idle_and_connection_limit(cfg, monkeypatch):
    monkeypatch.setattr(receiver, "MAX_CLIENTS", 1)
    monkeypatch.setattr(receiver, "IDLE_SECONDS", 0.5)
    async with running(cfg) as service:
        first, client = await asyncio.open_connection(LOCAL, service.port)
        try:
            client.write(b"100 unfinished")
            await client.drain()
            second, excess = await asyncio.open_connection(LOCAL, service.port)
            try:
                assert await asyncio.wait_for(second.read(), 2) == b""
                assert await asyncio.wait_for(first.read(), 2) == b""
            finally:
                excess.close()
                await excess.wait_closed()
        finally:
            client.close()
            await client.wait_closed()
    assert service.state()["drops"] == {"incomplete": 1, "connection-limit": 1}


async def test_refusal_cap_after_restart(cfg):
    async with running(cfg) as service:
        for i in range(1, 201):
            service.accept(QUERY, f"198.51.100.{i}")
    async with running(cfg) as service:
        service.accept(QUERY, "198.51.100.201")
    assert dict(address="other", reason="not-allowed", count=1) in service.state()["by_address"]


async def test_shutdown_when_writes_never_recover(cfg, monkeypatch, caplog):
    def failed(*args):
        raise OSError("unavailable")

    monkeypatch.setattr(store.Store, "write", failed)
    monkeypatch.setattr(receiver, "SHUTDOWN_SECONDS", 0.4)
    async with running(cfg) as service:
        service.accept(QUERY, ADDRESS)
        service.accept(QUERY, "192.0.2.2")
        service.accept(b"", ADDRESS)
    assert service.state()["drops"] == {"empty": 1, "shutdown": 2}
    assert "unavailable" in caplog.text and "192.0.2.2" in caplog.text


async def test_a_folded_line_that_stands_for_a_lost_one_is_not_put_on_the_wrong_name(cfg):
    async with running(cfg) as service:
        service.accept(QUERY, ADDRESS)
        service.accept(REPEAT.replace(b"info: 192.'", b"info: 198.'"), ADDRESS)
    assert service.state()["drops"] == {"repeat-unknown": 3}


async def test_a_stranger_cannot_hold_a_connection(cfg):
    cfg.logs.allow = ["192.0.2.0/24"]
    async with running(cfg) as service:
        reader, writer = await asyncio.open_connection(LOCAL, service.port)
        assert await asyncio.wait_for(reader.read(1), 5) == b""
        assert not service.clients
        writer.close()
    assert service.state()["drops"] == {"not-allowed": 1}


@pytest.mark.parametrize("breakage", ["port", "allow"])
def test_the_hub_starts_when_the_receiver_cannot(cfg, breakage):
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as taken:
        taken.bind((LOCAL, 0))
        if breakage == "port":
            cfg.logs.port = taken.getsockname()[1]
        else:
            cfg.logs.allow = ["not-an-address"]
        with TestClient(create_app(cfg, secret="a" * 64)) as client:
            assert client.get("/healthz").status_code == 200
            state = client.app.state.logs.state()
            assert not state["running"] and ("in use" in state["start_error"] or "not-an-address" in state["start_error"])


def test_lines_are_read_while_the_web_app_is_busy(cfg):
    """The web loop is blocked for two seconds, as by a slow page, and the lines sent meanwhile are already in the queue."""
    async def go():
        service = receiver.Service(cfg)
        await asyncio.to_thread(service.start)
        try:
            with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as out:
                for i in range(500):
                    out.sendto(b"<14>1 - host app 1 - - line %d" % i, (LOCAL, service.receiver.port))
            time.sleep(2)                                   # on purpose: this loop does nothing else now
            queue = len(service.receiver.writer.queue)
            seen = sum(r["lines"] for r in service.state()["sources"])
            assert queue + seen == 500
        finally:
            await asyncio.to_thread(service.stop)
    asyncio.run(go())
    assert len(store.search(cfg.logs_dir, limit=1000)["rows"]) == 500


async def test_a_write_error_shows_as_current_only_while_it_lasts(cfg, monkeypatch):
    monkeypatch.setattr(receiver, "FLUSH_SECONDS", 0.05)
    real, broken = store.Store.write, True

    def write(self, batch):
        if broken:
            raise OSError("disk gone")
        return real(self, batch)
    monkeypatch.setattr(store.Store, "write", write)
    async with running(cfg) as service:
        service.accept(QUERY, ADDRESS)
        for _ in range(100):
            if service.state()["failing_since"]:
                break
            await asyncio.sleep(0.05)
        assert service.state()["failing_since"] and service.state()["last_write_error"] == "disk gone"
        broken = False
        for _ in range(100):
            if not service.state()["failing_since"]:
                break
            await asyncio.sleep(0.05)
        assert service.state()["failing_since"] is None and service.state()["last_write_error"] == "disk gone"
    assert len(store.search(cfg.logs_dir)["rows"]) == 1


async def test_the_start_of_a_word_is_found(cfg):
    async with running(cfg) as service:
        service.accept(QUERY.replace(b"api.example", b"weatherapi.example"), ADDRESS)
    found = lambda text: len(store.search(cfg.logs_dir, text)["rows"])  # noqa: E731
    assert found("weather") == found("weatherapi.exa") == found("192.0.2.1") == 1
    assert found("weatherx") == found("weather.") == found("NEAR(") == found('"') == 0
