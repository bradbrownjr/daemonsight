"""Opening the databases (daemonsight.db)."""

import sqlite3
import threading

import pytest

from daemonsight import db
from daemonsight.logs import store, traffic


def test_several_parts_can_open_a_new_database_at_once(tmp_path):
    """SQLite says "database is locked" at once when two connections turn on write-ahead logging together, without waiting."""
    failed = []

    def go(barrier, opener, path):
        barrier.wait()
        try:
            opener(path).close()
        except sqlite3.OperationalError as exc:
            failed.append(str(exc))
    for n in range(60):
        for opener in (db.connect_writer, traffic._open, lambda p: store._open(p, store.INDEX)):
            path, barrier = tmp_path / f"{n}-{len(list(tmp_path.glob('*.db')))}.db", threading.Barrier(4)
            threads = [threading.Thread(target=go, args=(barrier, opener, path)) for _ in range(4)]
            [t.start() for t in threads]
            [t.join() for t in threads]
    assert failed == []


def test_a_database_that_stays_locked_is_still_an_error(tmp_path):
    path = tmp_path / "held.db"
    holder, late = sqlite3.connect(path, isolation_level=None), sqlite3.connect(path, timeout=0)
    holder.execute("CREATE TABLE x (a)")
    holder.execute("BEGIN EXCLUSIVE")
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        db.use_wal(late, wait=.05)
    holder.execute("ROLLBACK")
    db.use_wal(late)
    assert late.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    holder.close()
    late.close()
