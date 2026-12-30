"""Day boundaries, retries, expiry and read-only queries."""

import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime

import pytest

from daemonsight.logs import store, syslog

MIDNIGHT = datetime.fromisoformat("2026-12-30T00:00:00Z").timestamp()
ADDRESS = "192.0.2.1"
QUERY = "[35373:3] info: 192.0.2.10 api.example.com. AAAA IN"


def line(msg, when=MIDNIGHT, stamp="-", app="unbound", pri=14):
    return syslog.parse(f"<{pri}>1 {stamp} router.example.com {app} 12 - - {msg}".encode(), ADDRESS, when)


def batch(*lines):
    return store.Batch(list(lines), Counter())


def test_midnight_and_cursor(tmp_path):
    with closing(store.Store(tmp_path, 0)) as db:
        db.write(batch(line("first", MIDNIGHT - 1, "2026-12-30T00:00:01Z"), line("second", MIDNIGHT),
                       line("third", MIDNIGHT, "2026-12-29T23:59:58Z"), line("fourth", MIDNIGHT)))
        assert not (tmp_path / "2026-12-29.db-wal").exists()
        with closing(store._reader(tmp_path / "2026-12-29.db")) as old:
            assert old.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
            assert old.execute("SELECT msg FROM line").fetchone()[0] == "first"
            with pytest.raises(sqlite3.OperationalError):
                old.execute("DELETE FROM line")
        page = store.search(tmp_path, limit=2)
        assert [r["msg"] for r in page["rows"]] == ["first", "fourth"]
        rest = store.search(tmp_path, limit=2, before=page["cursor"])
        assert [r["msg"] for r in rest["rows"]] == ["second", "third"]
        assert len(store.search(tmp_path, since=MIDNIGHT, until=MIDNIGHT + 1)["rows"]) == 2
        assert store.state(tmp_path)["oldest_day"] == "2026-12-29"
    assert not (tmp_path / "2026-12-30.db-wal").exists()


def test_disk_full(tmp_path, monkeypatch, caplog):
    with closing(store.Store(tmp_path, 2)) as db:
        with monkeypatch.context() as patch:
            patch.setattr(store.shutil, "disk_usage", lambda path: type("Usage", (), {"free": 42}))
            db.write(batch(line(QUERY), line("other")))
        assert db.full and "disk-full" in caplog.text
        assert store.state(tmp_path, MIDNIGHT)["drops"] == {"disk-full": 2}
        assert not (tmp_path / "2026-12-30.db").exists()
        db.minimum = 0
        db.write(batch(line("recovered")))
        assert not db.full
        assert [r["msg"] for r in store.search(tmp_path)["rows"]] == ["recovered"]


def test_damaged_day(tmp_path):
    path = tmp_path / "2026-12-30.db"
    path.write_bytes(b"damaged file")
    with closing(store.Store(tmp_path, 0)) as db:
        work = batch(line("new"))
        with pytest.raises(sqlite3.DatabaseError):
            db.write(work)
        db.write(work)
        assert ".damaged" in db.error
        assert store.state(tmp_path)["damaged"] == [path.name + ".damaged"]
        assert (tmp_path / (path.name + ".damaged")).read_bytes() == b"damaged file"
        assert store.search(tmp_path)["rows"][0]["msg"] == "new"


def test_expiry_and_rolling_drops(tmp_path):
    old = MIDNIGHT - 86400
    with closing(store.Store(tmp_path, 0)) as db:
        work = batch(line(QUERY, old), line(QUERY))
        work.drops.update({(old, ADDRESS, "empty"): 2, (old + 1, ADDRESS, "empty"): 3, (MIDNIGHT, ADDRESS, "empty"): 4})
        db.write(work)
        assert store.state(tmp_path, MIDNIGHT)["drops"] == {"empty": 7}
        keep = ["prefix-2025-01-01.db", "2025-01-01.db.damaged", "2025-01-01Xdb", "2025-01-01.db.bak", "2025-1-1.db"]
        for name in keep:
            (tmp_path / name).touch()
        for suffix in ("-wal", "-shm"):
            (tmp_path / ("2026-12-29.db" + suffix)).touch()
        db.prune(MIDNIGHT, 1)
        assert all((tmp_path / name).exists() for name in keep)
        assert not list(tmp_path.glob("2026-12-29.db*"))
        assert (tmp_path / "2026-12-30.db").exists()
        for table in ("hourly", "dns", "dropped"):
            assert db.index.execute(f"SELECT count(*) FROM {table}").fetchone() == (1,)


@pytest.mark.parametrize("word", ['"', "*", "NEAR", "-x", "OR", "api.example.com", "two words"])
def test_literal_search(tmp_path, word):
    with closing(store.Store(tmp_path, 0)) as db:
        db.write(batch(line(f"match {word}!"), line("x two other words api example com"), line(word, app="kernel", pri=15)))
        result = store.search(tmp_path, word, None, None, ["router.example.com"], ["system"], 6, 10, None)
        assert [r["msg"] for r in result["rows"]] == [f"match {word}!"]
        assert not result["stopped_early"]
        assert not store.search(tmp_path, word, sources=["other.example.com"])["rows"]
        assert not store.search(tmp_path, word, max_severity=0)["rows"]


def test_budget_inside_query(tmp_path, monkeypatch):
    with closing(store.Store(tmp_path, 0)) as db:
        db.write(batch(*[line("aaa")] * 2000))
        ticks = iter([0, 0])
        monkeypatch.setattr(store.time, "monotonic", lambda: next(ticks, 4))
        result = store.search(tmp_path, "*")
        assert result["timed_out"] and result["stopped_early"] and not result["errors"]


def test_interrupted_day(tmp_path):
    path = tmp_path / "2026-12-29.db"
    wal = tmp_path / "2026-12-29.db-wal"
    with closing(store._open(path, store.DAY)) as conn:
        with conn:
            conn.execute("INSERT INTO line(msg) VALUES ('committed')")
        # Preserve the two files as they were before SQLite could checkpoint on close.
        main, changes = path.read_bytes(), wal.read_bytes()
    path.write_bytes(main)
    wal.write_bytes(changes)
    with closing(store.Store(tmp_path, 0)) as db:
        db.prune(MIDNIGHT, 365)
    assert not wal.exists()
    with closing(store._reader(path)) as reader:
        assert reader.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert reader.execute("SELECT msg FROM line").fetchone()[0] == "committed"


def test_fts_appends_and_rolls_back(tmp_path):
    with closing(store.Store(tmp_path, 0)) as db:
        db.write(batch(line("first")))
        db.current.execute("CREATE TRIGGER fail BEFORE INSERT ON line WHEN new.msg='second' BEGIN SELECT raise(ABORT,'test'); END")
        work = batch(line("extra"), line("second"))
        with pytest.raises(sqlite3.IntegrityError):
            db.write(work)
        db.current.execute("DROP TRIGGER fail")
        db.write(work)
        for word in ("first", "extra", "second"):
            assert len(store.search(tmp_path, word)["rows"]) == 1
        db.current.execute("INSERT INTO words(words,rank) VALUES('integrity-check',1)")
        db.current.commit()
