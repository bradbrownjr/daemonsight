"""A host's journal, from journalctl to the day files: reading, skipping, and never confirming what is not stored."""

import asyncio
import json
import sqlite3
import threading
import time
from collections import Counter
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from daemonsight import config as config_mod
from daemonsight import db, hub
from daemonsight.collector import journal as sender
from daemonsight.logs import JOURNAL_TYPE, journal, receiver, store
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import body, hub_cfg, post, token, uploader_for  # noqa: F401 (fixtures)

NOW = float(int(time.time()))
UNIT = "shop.service"
SQL = "sqlalchemy.engine"
FAKE = '''#!/usr/bin/env python3
"""journalctl as far as the collector uses it, over a list of entries in a file."""
import json, sys, time
where = sys.argv[-1]
with open({calls!r}, "a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
data = json.load(open({data!r}))
if data.get("fail"): sys.stderr.write(data["fail"] + "\\n"); sys.exit(1)
if data.get("hang"): time.sleep(60)
e = data["entries"]
if where.startswith("--cursor="):
    at = [i for i, x in enumerate(e) if x["__CURSOR"] == where[9:]]
    e = e[at[0]:] if at else e          # as systemd does: somewhere else, and exit 0
elif where.startswith("--since=@"):
    e = [x for x in e if int(x["__REALTIME_TIMESTAMP"]) >= float(where[9:]) * 1e6 - 1]
for x in e: sys.stdout.write(x.get("raw") or json.dumps(x)); sys.stdout.write("\\n")
'''


def entry(n, text="hello", ts=None, unit=UNIT, pid="7", **extra):
    ts = NOW - 1000 + n if ts is None else ts
    return {"__CURSOR": f"c{n}", "__REALTIME_TIMESTAMP": str(round(ts * 1e6)), "MESSAGE": text, "PRIORITY": "6",
            "SYSLOG_IDENTIFIER": "shop", "_SYSTEMD_UNIT": unit, "_TRANSPORT": "stdout", "_PID": pid, **extra}


class Journal:
    def __init__(self, tmp_path):
        self.data, self.calls_file = tmp_path / "entries.json", tmp_path / "calls"
        self.command = tmp_path / "journalctl"
        self.command.write_text(FAKE.format(calls=str(self.calls_file), data=str(self.data)))
        self.command.chmod(0o755)
        self.set()

    def set(self, *entries, **extra):
        self.data.write_text(json.dumps({"entries": entries, **extra}))

    @property
    def calls(self):
        return [json.loads(line) for line in self.calls_file.read_text().splitlines()] if self.calls_file.exists() else []


@pytest.fixture
def fake(tmp_path, monkeypatch):
    j = Journal(tmp_path)
    monkeypatch.setattr(sender, "COMMAND", str(j.command))
    return j


async def read(cursor=None, last=None, **kw):
    return await sender.read(cursor, last, NOW, **kw)


def texts(batch):
    return [row[5] for row in batch.lines]


# --- reading ------------------------------------------------------------------------------------------------------------------

async def test_the_first_read_goes_a_day_back_and_the_next_goes_on(fake):
    fake.set(entry(1, "old", ts=NOW - 90000), entry(2), entry(3, "two"))
    b = await read()
    assert texts(b) == ["hello", "two"] and b.end == "c3" and b.gap is None and not b.more
    assert b.lines[0] == [NOW - 998, "shop", UNIT, 6, "stdout", "hello"]
    b = await read("c2", NOW - 998)
    assert texts(b) == ["two"] and b.gap is None and "--cursor=c2" in fake.calls[-1]
    b = await read("c3", NOW - 997)
    assert b.end is None and not b.lines and b.gap is None


async def test_a_lost_place_is_a_gap_and_nothing_is_sent_twice(fake):
    fake.set(entry(5), entry(9, "nine"))
    b = await read("c2", NOW - 995)                       # c2 is gone; entry 5 has the time of the last line sent
    assert texts(b) == ["nine"] and b.gap == (NOW - 995, NOW - 991)
    fake.set()
    b = await read("c2", NOW - 995)
    assert b.end is None and b.gap is None                 # nothing newer yet, so the gap is told with the next line


async def test_switched_on_again_it_goes_on_from_the_last_time(fake):
    fake.set(entry(1), entry(2, "two"))
    b = await read(None, NOW - 999)
    assert texts(b) == ["two"] and b.gap is None


async def test_every_shape_of_message(fake, monkeypatch):
    monkeypatch.setattr(sender, "MAX_ENTRY", 60000)
    fake.set(entry(1, list("caf\xe9 \x1b[0m".encode("latin-1"))), entry(2, None), entry(3, ["one", "two"]), entry(4, "x" * 9000),
             entry(5, "y" * 70000), {"raw": "{broken", "__CURSOR": "c6", "__REALTIME_TIMESTAMP": str(int(NOW * 1e6))},
             entry(7, "last", PRIORITY="junk", SYSLOG_IDENTIFIER=None, _COMM="prog"))
    b = await read()
    assert texts(b)[:3] == ["caf\ufffd \x1b[0m", "", "one"] and len(texts(b)[3]) == 8193
    assert texts(b)[4] == "last" and b.lines[4][1] == "prog" and b.lines[4][3] is None
    assert b.unreadable == 2 and b.end == "c7"


async def test_an_unreadable_last_entry_waits_for_the_next_good_one(fake):
    broken = {"raw": "{broken", "__CURSOR": "x", "__REALTIME_TIMESTAMP": str(int(NOW * 1e6))}
    fake.set(entry(1), broken)
    b = await read()
    assert b.end == "c1" and b.unreadable == 0
    fake.set(entry(1), broken, entry(2))
    assert (await read("c1", NOW - 999)).unreadable == 1


async def test_batches_have_limits(fake, monkeypatch):
    monkeypatch.setattr(sender, "MAX_LINES", 3)
    fake.set(*[entry(n, str(n)) for n in range(1, 8)])
    b = await read()
    assert texts(b) == ["1", "2", "3"] and b.more and b.end == "c3"
    monkeypatch.setattr(sender, "MAX_LINES", 5000)
    monkeypatch.setattr(sender, "MAX_BYTES", 200)
    b = await read("c3", NOW - 997)
    assert b.more and 0 < len(b.lines) < 4 and b.end == b"c%d".decode() % (3 + len(b.lines))


@pytest.mark.parametrize("extra,message", [({"fail": "Failed to open"}, "exit 1.*Failed to open"), ({"hang": True}, "did not finish")])
async def test_a_failing_journalctl_is_an_error(fake, monkeypatch, extra, message):
    monkeypatch.setattr(sender, "READ_SECONDS", 1)
    fake.set(**extra)
    with pytest.raises(sender.JournalError, match=message):
        await read()
    with pytest.raises(sender.JournalError):
        await read("c1", NOW)


async def test_a_missing_journalctl_is_an_error(monkeypatch):
    monkeypatch.setattr(sender, "COMMAND", "/nonexistent/journalctl")
    with pytest.raises(sender.JournalError, match="No such file"):
        await read()


# --- leaving lines out --------------------------------------------------------------------------------------------------------

async def test_a_skip_rule_takes_the_whole_statement_and_nothing_else(fake):
    t = NOW - 500
    stamp = "2026-01-01 10:00:00,192 "
    fake.set(entry(1, f"{stamp}INFO {SQL}.Engine SELECT a", ts=t), entry(2, "FROM b", ts=t + .001), entry(3, "other program", ts=t + .001, pid="8"),
             entry(4, "WHERE b.id = ?", ts=t + .002), entry(5, f"{stamp}INFO shop order saved", ts=t + .003), entry(6, "of 3 parts", ts=t + .004),
             entry(7, f"{stamp}INFO {SQL}.Engine COMMIT", ts=t + 1), entry(8, "Backup failed", ts=t + 2),
             entry(9, f"{stamp}ERROR {SQL}.Engine lost connection", ts=t + 3), entry(10, "at line 4", ts=t + 3.001),
             entry(11, f"{stamp}INFO {SQL}.Engine ROLLBACK", ts=t + 4), entry(12, "Traceback (most recent call last):", ts=t + 4.001),
             entry(13, '  File "shop.py", line 1', ts=t + 4.002), entry(14, f"{SQL} disk", ts=t + 5, PRIORITY="3"),
             entry(15, f"{SQL} in another unit", ts=t + 6, unit="other.service"))
    b = await read(rules=[(UNIT, SQL)])
    assert texts(b) == ["other program", f"{stamp}INFO shop order saved", "of 3 parts", "Backup failed", f"{stamp}ERROR {SQL}.Engine lost connection",
                        "at line 4", "Traceback (most recent call last):", '  File "shop.py", line 1', f"{SQL} disk", f"{SQL} in another unit"]
    assert b.skipped == 5 and b.end == "c15"


async def test_a_statement_cut_by_the_end_of_a_batch_stays_out(fake):
    fake.set(entry(1, f"INFO {SQL} SELECT a", ts=NOW - 500))
    b = await read(rules=[(UNIT, SQL)])
    assert not b.lines and b.skipped == 1 and b.end == "c1"
    fake.set(entry(1, f"INFO {SQL} SELECT a", ts=NOW - 500), entry(2, "FROM b", ts=NOW - 499.99))
    assert (await read("c1", NOW - 500, rules=[(UNIT, SQL)], carry=b.carry)).skipped == 1
    assert texts(await read("c1", NOW - 500, rules=[(UNIT, SQL)])) == ["FROM b"]          # not sure, so it is sent


def test_rules_from_the_hub_are_checked():
    good = {"unit": UNIT, "contains": SQL}
    assert sender.clean_rules([good, {"unit": UNIT}, {"unit": UNIT, "contains": ""}, "x", {"unit": 1, "contains": "a"}]) == [(UNIT, SQL)]
    assert sender.clean_rules(None) == [] and len(sender.clean_rules([good] * 50)) == 20


@pytest.mark.parametrize("skip", ["x", [{"host": "a", "unit": "b"}], [{"host": "a", "unit": "b", "contains": ""}],
                                  [{"host": "a", "unit": "b", "contains": "c", "more": "d"}], [{"host": "a", "unit": "b", "contains": "c"}] * 21])
def test_a_wrong_rule_in_the_config_is_an_error_not_silence(hub_cfg, skip):  # noqa: F811
    hub_cfg.logs.skip = skip
    with pytest.raises(ValueError, match="skip"):
        receiver.Receiver(hub_cfg)


def test_the_config_file(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('[logs]\nskip = [{host = "web1", unit = "a.service", contains = "b"}]\n[collector]\njournal = false\n')
    cfg = config_mod.load(p)
    assert journal.rules(cfg)[0]["host"] == "web1" and cfg.collector.journal is False
    p.write_text('[collector]\njournal = "false"\n')
    with pytest.raises(ValueError, match="journal"):
        config_mod.load(p)


# --- host and hub -------------------------------------------------------------------------------------------------------------

@pytest.fixture
def logs_cfg(hub_cfg):  # noqa: F811
    hub_cfg.cve.enabled = False
    hub_cfg.logs.enabled = True
    hub_cfg.logs.listen, hub_cfg.logs.port, hub_cfg.logs.min_free_gb = "127.0.0.1", 0, 0
    return hub_cfg


class Pair:
    """A hub with its receiver running, and a host that uploads to it."""

    def __init__(self, hub_cfg, cfg, token, tmp_path):  # noqa: F811
        self.cfg, self.hub_cfg = cfg, hub_cfg
        cfg.upload.token_file = str(tmp_path / "t")
        (tmp_path / "t").write_text(token)
        self.app = create_app(hub_cfg)
        self.service = self.app.state.logs = receiver.Service(hub_cfg)
        self.service.start()
        self.hub = db.connect_writer(hub_cfg.db_path)
        self.conn = db.connect_writer(cfg.db_path)
        self.up = uploader_for(cfg, self.app, self.conn)
        self.writer = self.service.receiver.writer

    def restart_host(self):
        self.up = uploader_for(self.cfg, self.app, self.conn)

    async def ask(self):
        await self.up.upload_once()

    def rows(self):
        return [r["msg"] for r in reversed(store.search(self.hub_cfg.logs_dir)["rows"])]

    def meta(self, key):
        return db.get_meta(self.conn, f"journal.{key}")

    def setting(self):
        return journal.setting(self.hub, "testhost")

    def drops(self):
        with closing(sqlite3.connect(self.hub_cfg.logs_dir / "index.db")) as c:
            return dict(c.execute("SELECT reason, sum(count) FROM dropped GROUP BY reason"))

    def events(self):
        return [e["title"] for e in db.recent_events(self.hub, "testhost", 20)]


@pytest.fixture
def pair(logs_cfg, token, tmp_path, fake):  # noqa: F811
    host_dir = tmp_path / "host"
    host_dir.mkdir()
    cfg = config_mod.Config(host_id="testhost", data_dir=str(host_dir))
    p = Pair(logs_cfg, cfg, token, tmp_path)
    yield p
    p.service.stop()
    p.hub.close()
    p.conn.close()


async def test_off_nothing_changes_and_journalctl_never_runs(pair, fake):
    sent = []
    real = pair.up.client.post

    async def spy(url, **kw):
        sent.append(kw)
        return await real(url, **kw)
    pair.up.client.post = spy
    await pair.ask()
    assert pair.up.journal.wanted is None and not fake.calls and pair.meta("cursor") is None
    stop = asyncio.Event()
    pair.cfg.upload.interval = 0.05
    task = asyncio.create_task(pair.up.journal.run(stop))
    await asyncio.sleep(0.3)
    stop.set()
    await task
    assert len(sent) == 1 and sent[0]["headers"]["Content-Type"] == "application/json" and not fake.calls
    assert not pair.conn.execute("SELECT 1 FROM meta WHERE key LIKE 'journal.%'").fetchone()


async def test_from_the_switch_to_the_day_file(pair, fake):
    pair.hub_cfg.logs.skip = [{"host": "testhost", "unit": UNIT, "contains": SQL}, {"host": "other", "unit": UNIT, "contains": "hello"}]
    assert journal.switch(pair.hub, "testhost", True) and not journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    assert pair.up.journal.wanted == [(UNIT, SQL)]
    fake.set(entry(1), entry(2, f"INFO {SQL} SELECT"), entry(3, "kernel says", _TRANSPORT="kernel", SYSLOG_IDENTIFIER="kernel"),
             entry(4, "\x1b[31mred\ttext\u202e", SYSLOG_IDENTIFIER="bash"), entry(5, "pam_unix(sudo:session): opened", SYSLOG_IDENTIFIER="sudo"))
    assert await pair.up.journal.once() is False
    assert pair.rows() == ["hello", "kernel says", "[31mred text", "pam_unix(sudo:session): opened"]
    got = list(reversed(store.search(pair.hub_cfg.logs_dir)["rows"]))
    assert {r["source"] for r in got} == {"testhost"} and [r["kind"] for r in got] == ["system", "kernel", "system", "signin"]
    assert got[2]["app"] == "shop" and got[0]["ts"] == NOW - 999
    assert pair.drops() == {"skipped": 1} and pair.meta("cursor") == "c5" and pair.meta("sending") is None
    assert "Last lines stored" in journal.status(pair.hub, "testhost", lambda t: "now")["text"]
    assert await pair.up.journal.once() is False and len(pair.rows()) == 4


async def test_a_lost_answer_stores_a_batch_once_even_after_a_restart(pair, fake, monkeypatch):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    fake.set(entry(1), entry(2, "two"))
    real = sender.Sender._post

    async def lost(self, part):
        await real(self, part)
        raise sender.NotStored("connection lost")
    monkeypatch.setattr(sender.Sender, "_post", lost)
    with pytest.raises(sender.NotStored):
        await pair.up.journal.once()
    assert pair.rows() == ["hello", "two"] and pair.meta("cursor") is None and pair.meta("sending") == "c2"
    monkeypatch.setattr(sender.Sender, "_post", real)
    pair.restart_host()
    fake.set(entry(1), entry(2, "two"), entry(3, "three"))       # new lines meanwhile must not change the batch
    await pair.ask()
    assert await pair.up.journal.once() is True and pair.rows() == ["hello", "two"] and pair.meta("cursor") == "c2"
    await pair.up.journal.once()
    assert pair.rows() == ["hello", "two", "three"]


async def test_nothing_is_confirmed_before_it_is_written(pair, fake, monkeypatch):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    fake.set(entry(1))
    monkeypatch.setattr(journal, "WAIT_SECONDS", 0.2)
    gate, real = threading.Event(), store.Store.write

    def slow(self, batch):
        gate.wait(10)
        return real(self, batch)
    monkeypatch.setattr(store.Store, "write", slow)
    with pytest.raises(sender.NotStored, match="slow"):
        await pair.up.journal.once()
    assert pair.meta("cursor") is None and pair.setting()["why"] == "slow"
    with pytest.raises(sender.NotStored, match="slow"):                  # the same batch waits for the same write
        await pair.up.journal.once()
    assert len(pair.writer.jobs) == 1
    other = journal.job(pair.hub_cfg, "testhost", journal.BatchIn(id="f" * 32, lines=[]), NOW)
    assert pair.writer.submit(other) is None
    gate.set()
    monkeypatch.setattr(journal, "WAIT_SECONDS", 10)
    await pair.up.journal.once()
    assert pair.rows() == ["hello"] and pair.meta("cursor") == "c1" and "why" not in pair.setting() and not pair.writer.jobs


async def test_a_failing_disk_is_retried_and_stored_once(pair, fake, monkeypatch):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    fake.set(entry(1))
    real, failures = store._index, [2]

    def index(conn, batch):
        if isinstance(batch, store.Job) and failures[0]:
            failures[0] -= 1
            raise sqlite3.OperationalError("disk I/O error")
        real(conn, batch)
    monkeypatch.setattr(store, "_index", index)
    await pair.up.journal.once()
    assert pair.rows() == ["hello"] and failures == [0]


async def test_full_disk_daily_limit_and_a_stopped_receiver_lose_nothing(pair, fake, monkeypatch):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    fake.set(entry(1))
    pair.writer.store.minimum = 1 << 60
    with pytest.raises(sender.NotStored, match="disk-full"):
        await pair.up.journal.once()
    assert "low on disk space" in journal.status(pair.hub, "testhost", str)["text"]
    pair.writer.store.minimum = 0
    monkeypatch.setattr(store, "DAILY_LINES", 1)
    await pair.up.journal.once()
    fake.set(entry(1), entry(2, "two"))
    for _ in range(2):
        with pytest.raises(sender.NotStored, match="daily-limit"):
            await pair.up.journal.once()
    assert pair.events().count("Too many log lines today") == 1 and pair.drops() == {} and pair.rows() == ["hello"]
    monkeypatch.setattr(store, "DAILY_LINES", 10)
    pair.app.state.logs = None
    with pytest.raises(sender.NotStored, match="not-running"):
        await pair.up.journal.once()
    pair.app.state.logs = pair.service
    await pair.up.journal.once()
    assert pair.rows() == ["hello", "two"]


async def test_a_batch_that_can_never_be_stored_does_not_block_the_others(pair, monkeypatch):
    real = store.Store.write

    def write(self, batch):
        if isinstance(batch, store.Job) and batch.host == "bad":
            raise UnicodeEncodeError("utf-8", "x", 0, 1, "surrogates")
        return real(self, batch)
    monkeypatch.setattr(store.Store, "write", write)
    futures = [pair.writer.submit(journal.job(pair.hub_cfg, h, journal.BatchIn(id="a" * 32, lines=[[NOW, "a", "", 6, "", h]]), NOW)) for h in ("bad", "good")]
    assert [await asyncio.to_thread(f.result, 5) for f in futures] == ["invalid", "stored"] and pair.rows() == ["good"]


async def test_a_gap_is_an_event_and_a_count(pair, fake):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    db.set_meta(pair.conn, {"journal.cursor": "gone", "journal.ts": NOW - 5000})
    fake.set(entry(1))
    await pair.up.journal.once()
    assert pair.events()[0] == "Part of the journal is missing" and pair.drops() == {"journal-gap": 1}


async def test_the_host_can_refuse(pair, fake):
    journal.switch(pair.hub, "testhost", True)
    pair.cfg.collector.journal = False
    fake.set(entry(1))
    await pair.ask()
    await pair.up.journal.once()
    assert not fake.calls and "refuses" in journal.status(pair.hub, "testhost", str)["text"] and pair.meta("cursor") is None


async def test_a_broken_journalctl_shows_on_the_hub_and_clears(pair, fake):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    fake.set(fail="Failed to open")
    with pytest.raises(sender.JournalError):
        await pair.up.journal.once()
    assert "could not read its journal: journalctl failed (exit 1): Failed to open." in journal.status(pair.hub, "testhost", str)["text"]
    fake.set()
    await pair.up.journal.once()
    assert "had nothing to send" in journal.status(pair.hub, "testhost", str)["text"]


async def test_switching_off_stops_it_and_on_again_repeats_nothing(pair, fake):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    fake.set(entry(1))
    await pair.up.journal.once()
    journal.switch(pair.hub, "testhost", False)
    fake.set(entry(1), entry(2, "while off"))
    assert await pair.up.journal.once() is False and pair.up.journal.wanted is None          # told so by the answer to a batch
    await pair.ask()
    assert pair.meta("cursor") is None and pair.meta("ts") and pair.rows() == ["hello"]
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    await pair.up.journal.once()
    assert pair.rows() == ["hello", "while off"] and pair.events() == []


async def test_the_loop_drains_a_backlog_and_survives_errors(pair, fake, monkeypatch):
    journal.switch(pair.hub, "testhost", True)
    await pair.ask()
    monkeypatch.setattr(sender, "MAX_LINES", 2)
    pair.cfg.upload.interval = 0.05
    fake.set(*[entry(n, str(n)) for n in range(1, 6)])
    stop = asyncio.Event()
    task = asyncio.create_task(pair.up.journal.run(stop))
    for _ in range(100):
        await asyncio.sleep(0.1)
        if pair.meta("cursor") == "c5":
            break
    stop.set()
    await asyncio.wait_for(task, 5)
    assert pair.rows() == ["1", "2", "3", "4", "5"]


# --- the hub's door -----------------------------------------------------------------------------------------------------------

def send(c, part, token, host="testhost"):  # noqa: F811
    return post(c, body(host, **part), token, **{"Content-Type": JOURNAL_TYPE})


def batch(*lines, ident="a" * 32, **extra):
    return {"batch": {"id": ident, "lines": list(lines), **extra}}


def test_only_the_host_itself_and_only_when_on(logs_cfg, token):  # noqa: F811
    good = [NOW, "app", UNIT, 6, "stdout", "from=other host=other"]
    with TestClient(create_app(logs_cfg)) as c, closing(db.connect_writer(logs_cfg.db_path)) as conn:
        assert send(c, batch(good), token).json() == {"off": True}
        journal.switch(conn, "testhost", True)
        assert send(c, batch(good), "wrong").status_code == 401 and send(c, batch(good), token, host="other").status_code == 403
        assert send(c, {"batch": {"id": "x", "lines": []}}, token).status_code == 422
        assert send(c, batch(*[good] * 5001), token).status_code == 422
        odd = [["x"], [1e400 if False else -1, "a", "", 6, "", "m"], [NOW, "a", "", 9, "", "m"], [NOW, "a", "", 6, "", 5], "no", [True, "a", "", 6, "", "m"],
               [NOW - 400 * 86400, "a", "", 6, "", "ancient"], [NOW, "a", "", 6, "", "\x00"], [NOW + 9e6, "a", "", None, "", "z" * 9000 + "\ud800"]]
        assert send(c, batch(good, *odd, skipped=4), token).json() == {"stored": True}
        assert send(c, batch(good), token).json() == {"stored": True}                          # the same id again
        rows = store.search(logs_cfg.logs_dir)["rows"]
        assert len(rows) == 2 and {r["source"] for r in rows} == {"testhost"} and max(r["ts"] for r in rows) <= time.time()
        assert any(r["msg"].endswith("[truncated]") for r in rows)
        assert send(c, {}, token).json() == {}
        with closing(sqlite3.connect(logs_cfg.logs_dir / "index.db")) as i:
            assert dict(i.execute("SELECT reason,count FROM dropped")) == {"unreadable": 6, "skipped": 4, "empty": 1, "expired": 1}
            assert i.execute("SELECT address FROM source").fetchall() == [("host:testhost",)]


def test_late_lines_go_to_their_own_day(logs_cfg):
    late = NOW - 5 * 86400
    with closing(store.Store(logs_cfg.logs_dir, 0)) as s:
        s.write(journal.job(logs_cfg, "h", journal.BatchIn(id="a" * 32, lines=[[late, "a", "", 6, "", "late"], [NOW, "a", "", 6, "", "now"]]), NOW))
    assert store._days(logs_cfg.logs_dir) == [store.day(NOW), store.day(late)]
    assert [r["msg"] for r in store.search(logs_cfg.logs_dir, since=late - 60, until=late + 60)["rows"]] == ["late"]


def test_a_crash_between_the_files_repeats_one_batch_at_most(logs_cfg, monkeypatch):
    def make():
        return journal.job(logs_cfg, "h", journal.BatchIn(id="a" * 32, lines=[[NOW, "a", "", 6, "", "one"]]), NOW)
    with closing(store.Store(logs_cfg.logs_dir, 0)) as s, monkeypatch.context() as m:
        m.setattr(store, "_index", lambda *a: (_ for _ in ()).throw(sqlite3.OperationalError("killed")))
        with pytest.raises(sqlite3.OperationalError):
            s.write(make())
    with closing(store.Store(logs_cfg.logs_dir, 0)) as s:
        assert s.write(make()) is True and s.write(make()) is False
    assert len(store.search(logs_cfg.logs_dir)["rows"]) == 2


def test_syslog_and_journals_take_turns(logs_cfg):
    w = receiver.Writer(logs_cfg)
    w.drops = Counter({(1, "a", "x"): 1})
    for h in ("a", "b"):
        w.submit(journal.job(logs_cfg, h, journal.BatchIn(id="a" * 32, lines=[]), NOW))
    past = time.monotonic() - 1
    kinds = [isinstance(w._take(past), store.Job) for _ in range(3)]
    assert kinds == [True, False, True] and w._take(past) is None


def test_logs_off_on_the_hub_asks_for_nothing(hub_cfg, token):  # noqa: F811
    c = TestClient(create_app(hub_cfg))
    with closing(db.connect_writer(hub_cfg.db_path)) as conn:
        journal.switch(conn, "testhost", True)
    assert "journal" not in post(c, body(), token).json() and send(c, batch(), token).json() == {"off": True}


# --- the page -----------------------------------------------------------------------------------------------------------------

def test_the_manage_page(logs_cfg, token):  # noqa: F811
    with TestClient(create_app(logs_cfg), follow_redirects=False) as c, closing(db.connect_writer(logs_cfg.db_path)) as conn:
        url = "/hosts/testhost/journal"
        assert c.post(url, data={"action": "on"}).status_code in (303, 401, 403) and not journal.setting(conn, "testhost")
        c.post("/login", data={"password": PASSWORD, "next": "/"})
        assert c.post(url, data={"action": "on"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
        assert not journal.setting(conn, "testhost")
        page = c.get("/hosts/testhost/manage").text
        assert "Send this host&#39;s journal" in page and "private text" in page
        assert c.post(url, data={"action": "maybe"}).status_code == 400
        assert c.post(url, data={"action": "on"}).status_code == 303 and journal.setting(conn, "testhost")["on"]
        assert "Waiting for the host" in c.get("/hosts/testhost/manage").text
        assert db.recent_events(conn, db.HUB_HOST, 1)[0]["title"] == "Journal switched on: testhost"
        assert "They go when they are 365 days old" in c.get("/hosts/testhost/manage/remove").text
        hub.revoke_host(conn, "testhost")
        assert not journal.setting(conn, "testhost")


def test_no_switch_without_logs(hub_cfg, token):  # noqa: F811
    c = TestClient(create_app(hub_cfg), follow_redirects=False)
    c.post("/login", data={"password": PASSWORD, "next": "/"})
    assert "manage-journal" not in c.get("/hosts/testhost/manage").text
    assert c.post("/hosts/testhost/journal", data={"action": "on"}).status_code == 404
