"""One writer, one file per UTC receipt day. Pages open their own read-only connections."""

from __future__ import annotations

import logging
import re
import shutil
import sqlite3
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import Future
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .syslog import Line

log = logging.getLogger("daemonsight.logs")
DAY_FILE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})\.db")
SEARCH_SECONDS = 3.0
NEWEST = 20_000                 # lines of a day looked at one by one, newest first, before anything that collects every match
COMMON = 2000                   # a word in more lines of a day than this is looked for among the newest first
WORTH_A_LOOK = 4                # warning: these have an index of their own
DAILY_LINES = 2_000_000          # of one host's journal

# SQLite FTS5 sections 4.4.3, 4.5 and 4.6. The writer adds each batch to
# both tables in one transaction. No positions or word counts on disk.
DAY = """
CREATE TABLE IF NOT EXISTS line (
    id INTEGER PRIMARY KEY, ts REAL, received REAL, source TEXT, kind TEXT, severity INTEGER, app TEXT, msg TEXT
);
CREATE INDEX IF NOT EXISTS line_ts ON line(ts);
CREATE INDEX IF NOT EXISTS line_severe ON line(ts, severity) WHERE severity <= 4;
CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(msg, content='line', content_rowid='id', detail='none', columnsize=0);
"""

INDEX = """
CREATE TABLE IF NOT EXISTS source (
    name TEXT, address TEXT, first_seen REAL, last_seen REAL, lines INTEGER, bytes INTEGER, PRIMARY KEY(name, address)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dropped (
    day TEXT, address TEXT, reason TEXT, count INTEGER, PRIMARY KEY(day, address, reason)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hourly (
    hour INTEGER, source TEXT, kind TEXT, count INTEGER, PRIMARY KEY(hour, source, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dns (
    day TEXT, source TEXT, client TEXT, name TEXT, qtype TEXT, count INTEGER, first_seen REAL, last_seen REAL,
    PRIMARY KEY(day, source, client, name, qtype)
) WITHOUT ROWID;
-- Daily totals alone can't answer "in the last 24 hours". Keep just one day of seconds.
CREATE TABLE IF NOT EXISTS recent_drop (
    second INTEGER, address TEXT, reason TEXT, count INTEGER, PRIMARY KEY(second, address, reason)
) WITHOUT ROWID;
-- The last batch of each host's journal, so one that is sent again is not stored twice.
CREATE TABLE IF NOT EXISTS journal (host TEXT PRIMARY KEY, batch TEXT, day TEXT, lines INTEGER) WITHOUT ROWID;
"""


def day(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).date().isoformat()


def _days(directory: Path) -> list[str]:
    if not directory.is_dir():
        return []
    return sorted((m[1] for p in directory.iterdir() if (m := DAY_FILE.fullmatch(p.name))
                   and not p.is_symlink() and p.is_file()), reverse=True)


def _open(path: Path, schema: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=0.25)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(schema)
        return conn
    except Exception:
        conn.close()
        raise


def _reader(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.1)
    conn.row_factory = sqlite3.Row
    return conn


class Batch:
    """Keep the work still due in each database across retries."""

    def __init__(self, lines: list[Line], drops: Counter):
        self.lines = lines
        self.drops = drops
        self.rows = defaultdict(list)
        self.sources = {}
        self.hours = Counter()
        self.queries = {}
        self.prepared = False

    def prepare(self, full: bool) -> None:
        for line in self.lines:
            when = line.received
            if full:
                self.drops[int(when), line.address, "disk-full"] += line.repeat or 1
                continue
            origin = when if line.original is None else line.original
            date = day(origin)
            if not line.repeat:
                self.rows[date].append((line.ts, when, line.source, line.kind, line.severity, line.app, line.msg))
            key = line.source, line.address
            first, last, count, size = self.sources.get(key, (when, when, 0, 0))
            self.sources[key] = min(first, when), max(last, when), count + int(not line.repeat), size + line.size
            n = line.repeat or 1
            self.hours[int(origin // 3600) * 3600, line.source, line.kind] += n
            if line.dns:
                key = date, line.source, *line.dns
                total, first, last = self.queries.get(key, (0, when, when))
                self.queries[key] = total + n, min(first, when), max(last, when)
        self.prepared = True


class Refused(Exception):
    """A host's batch that is not stored now. The host still has the lines, so nothing is counted as dropped."""


class Job(Batch):
    """One batch of a host's journal. `future` gets "stored", "again" (it was stored before) or why not."""

    def __init__(self, host: str, batch_id: str, lines: list[Line], drops: Counter):
        super().__init__(lines, drops)
        self.host = host
        self.id = batch_id
        self.future = Future()


def _index(conn, batch: Batch) -> None:
    daily = Counter()
    for (second, address, reason), count in batch.drops.items():
        daily[day(second), address, reason] += count
    with conn:
        conn.executemany("""INSERT INTO source VALUES (?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
            first_seen=min(first_seen,excluded.first_seen), last_seen=max(last_seen,excluded.last_seen),
            lines=lines+excluded.lines, bytes=bytes+excluded.bytes""", ((*k, *v) for k, v in batch.sources.items()))
        conn.executemany("""INSERT INTO hourly VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET count=count+excluded.count""",
                         ((*k, v) for k, v in batch.hours.items()))
        conn.executemany("""INSERT INTO dns VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
            count=count+excluded.count, first_seen=min(first_seen,excluded.first_seen), last_seen=max(last_seen,excluded.last_seen)""",
                         ((*k, *v) for k, v in batch.queries.items()))
        conn.executemany("""INSERT INTO dropped VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET count=count+excluded.count""",
                         ((*k, v) for k, v in daily.items()))
        conn.executemany("""INSERT INTO recent_drop VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET count=count+excluded.count""",
                         ((*k, v) for k, v in batch.drops.items()))
        if isinstance(batch, Job):
            conn.execute("""INSERT INTO journal VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET batch=excluded.batch, day=excluded.day,
                lines=excluded.lines + CASE WHEN day=excluded.day THEN lines ELSE 0 END""",
                         (batch.host, batch.id, day(time.time()), len(batch.lines)))


class Store:
    def __init__(self, directory: Path, min_free_gb: float):
        self.dir = directory
        self.minimum = min_free_gb * 1024**3
        self.index = None
        self.current = None
        self.date = None
        self.full = False
        self.error = None
        self.refused = None

    def _connect(self):
        if self.index is None:
            self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.index = _open(self.dir / "index.db", INDEX)
        return self.index

    @staticmethod
    def _checkpoint(conn) -> None:
        # SQLite PRAGMA wal_checkpoint. A reader can block TRUNCATE. Retry
        # after the reader goes, without removing any side files by hand.
        if conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            raise sqlite3.OperationalError("log day still in use")
        conn.execute("PRAGMA journal_mode=DELETE").fetchone()

    def finish(self) -> None:
        if self.current is not None:
            self._checkpoint(self.current)
            self.current.close()
            self.current = None
            self.date = None

    def _finish_interrupted(self, today):
        # A crash before midnight may have left yesterday's WAL. Only open
        # files with a side file, and never create a missing day during recovery.
        for wal in self.dir.glob("*.db-wal"):
            path = wal.with_name(wal.name.removesuffix("-wal"))
            match = DAY_FILE.fullmatch(path.name)
            if match and match[1] < today and path.is_file() and not path.is_symlink():
                with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True, timeout=0.25)) as conn:
                    self._checkpoint(conn)

    def close(self) -> None:
        try:
            self.finish()
        finally:
            if self.current is not None:
                self.current.close()
            if self.index is not None:
                self.index.close()

    def _append(self, date, rows):
        if self.date != date:
            self.finish()
        path = self.dir / f"{date}.db"
        try:
            if self.current is None:
                self.current = _open(path, DAY)
                self.date = date
            with self.current:
                # Only this thread inserts, and rows never change. Index the whole
                # new range in one pass instead of running a trigger for each row.
                last = self.current.execute("SELECT coalesce(max(id),0) FROM line").fetchone()[0]
                self.current.executemany("INSERT INTO line(ts,received,source,kind,severity,app,msg) VALUES (?,?,?,?,?,?,?)", rows)
                self.current.execute("INSERT INTO words(rowid,msg) SELECT id,msg FROM line WHERE id > ?", (last,))
        except sqlite3.DatabaseError as exc:
            # SQLITE_BUSY, IOERR and FULL are reasons to retry, never to move a good file.
            if getattr(exc, "sqlite_errorcode", 0) & 255 not in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
                raise
            if self.current is not None:
                self.current.close()
                self.current = self.date = None
            target = Path(f"{path}.damaged")
            if target.exists():
                target = Path(f"{path}.{time.time_ns()}.damaged")
            self.error = f"{exc}: moving unreadable log day to {target.name}"
            log.error("%s", self.error)
            for suffix in ("-wal", "-shm", ""):
                part = Path(f"{path}{suffix}")
                if part.exists():
                    part.rename(f"{target}{suffix}")
            raise

    def _limit_addresses(self, batch):
        # Retain the cap across hub restarts. The receiver also limits the
        # in-memory set before the first database write.
        for key in list(batch.drops):
            second, address, reason = key
            if reason != "not-allowed" or address == "other":
                continue
            if self.refused is None:
                self.refused = {r[0] for r in self.index.execute(
                    "SELECT DISTINCT address FROM dropped WHERE reason='not-allowed' AND address!='other' LIMIT 200")}
            if len(self.refused) < 200:
                self.refused.add(address)
            if address not in self.refused:
                batch.drops[second, "other", reason] += batch.drops.pop(key)

    def write(self, batch: Batch) -> bool:
        """False when this host's batch was stored before."""
        conn = self._connect()
        if not batch.prepared:
            full = shutil.disk_usage(self.dir).free < self.minimum
            if full and not self.full:
                self.error = "Low disk space, counting disk-full drops instead of storing logs"
                log.error("%s", self.error)
            elif self.full and not full:
                log.info("Free space recovered, storing logs again")
            self.full = full
            if isinstance(batch, Job):
                last = conn.execute("SELECT batch, day, lines FROM journal WHERE host=?", (batch.host,)).fetchone()
                if last and last[0] == batch.id:
                    return False
                if full:
                    raise Refused("disk-full")
                if last and last[1] == day(time.time()) and last[2] + len(batch.lines) > DAILY_LINES:
                    raise Refused("daily-limit")
            self._limit_addresses(batch)
            batch.prepare(full)
        # SQLite wal.html section 1. WAL commits to separate files are independent.
        # If the index fails, retry just the index, never append these rows again.
        while batch.rows:
            date = next(iter(batch.rows))
            self._append(date, batch.rows[date])
            del batch.rows[date]
        _index(conn, batch)
        return True

    def prune(self, now: float, keep_days: int) -> None:
        conn = self._connect()
        if self.date and self.date < day(now):
            self.finish()
        start = (int(now // 86400) + 1 - keep_days) * 86400
        if keep_days > 0:
            cutoff = day(start)
            for date in _days(self.dir):
                if date < cutoff:
                    for suffix in ("-wal", "-shm", ""):
                        (self.dir / f"{date}.db{suffix}").unlink(missing_ok=True)
        with conn:
            if keep_days > 0:
                conn.execute("DELETE FROM dns WHERE day < ?", (cutoff,))
                conn.execute("DELETE FROM dropped WHERE day < ?", (cutoff,))
                conn.execute("DELETE FROM hourly WHERE hour < ?", (start,))
                conn.execute("DELETE FROM source WHERE last_seen < ?", (start,))
            conn.execute("DELETE FROM recent_drop WHERE second < ?", (int(now) - 86400,))
        self._finish_interrupted(day(now))


def state(dir: Path, now: float | None = None) -> dict:
    """Persisted counts. Receiver.state adds the live queue and writer status."""
    now = time.time() if now is None else now
    directory = Path(dir)
    days = _days(directory)
    result = dict(sources=[], drops={}, by_address=[], size=0, oldest_day=days[-1] if days else None,
                  queue=0, last_write_error=None, damaged=[])
    if directory.is_dir():
        for path in directory.iterdir():
            if not re.fullmatch(r"(?:index|[0-9]{4}-[0-9]{2}-[0-9]{2})\.db(?:\.[0-9]+)?(?:\.damaged)?(?:-wal|-shm)?", path.name):
                continue
            if path.name.endswith(".damaged"):
                result["damaged"].append(path.name)
            try:
                result["size"] += path.stat().st_size
            except FileNotFoundError:
                pass  # WAL closed during the count
    path = directory / "index.db"
    if path.exists():
        try:
            with closing(_reader(path)) as conn:
                result["sources"] = [dict(r) for r in conn.execute("SELECT * FROM source ORDER BY name,address")]
                rows = conn.execute("""SELECT address,reason,sum(count) AS count FROM recent_drop
                                       WHERE second > ? AND second <= ? GROUP BY address,reason""", (int(now) - 86400, int(now)))
                for r in rows:
                    result["by_address"].append(dict(r))
                    result["drops"][r["reason"]] = result["drops"].get(r["reason"], 0) + r["count"]
        except sqlite3.DatabaseError as exc:
            result["read_error"] = str(exc)
    return result


class _Where:
    """Conditions and their values, added together so they stay in step."""

    def __init__(self):
        self.clauses, self.args = [], []

    def add(self, clause, *args):
        self.clauses.append(clause)
        self.args.extend(args)

    def __str__(self):
        return " AND ".join(self.clauses) or "1"


@dataclass(frozen=True)
class Only:
    """A choice that the other filters can't express: `test` gets a line's program and message.
    `words` are in every line that passes, so the word index can narrow the search."""
    app: str | None = None
    words: str = ""
    test: Callable[[str, str], bool] | None = None


def _filters(text, sources, kinds, max_severity, only=None):
    """(what each line must satisfy, the condition for the word index, the same condition as a function of a message)"""
    plain, indexed, check = _Where(), _Where(), None
    only = only or Only()
    for field, values in (("source", sources), ("kind", kinds)):
        if values:
            plain.add(f"{field} IN ({','.join('?' for _ in values)})", *values)
    if max_severity is not None:
        plain.add("severity <= ?", max_severity)
    if only.app is not None:
        plain.add("app = ?", only.app)
    whole, last = re.findall(r"[^\W_]+", only.words), None
    if text:
        plain.add("instr(lower(msg), lower(?)) > 0", text)
        words = re.findall(r"[^\W_]+", text)
        if words and text[-1].isalnum():
            # The last word may be the start of one ("weather" for weatherapi): FTS5 section 3.3, a prefix query.
            last = words.pop()
        whole += words
    if whole or last:
        # SQLite FTS5 sections 3.1 and 4.6. No phrase positions. Intersect
        # quoted words, then check the literal text, including punctuation.
        indexed.add("id IN (SELECT rowid FROM words WHERE words MATCH ?)",
                    " AND ".join([f'"{w}"' for w in whole] + ([f'"{last}"*'] if last else [])))
        need, start = {w.lower() for w in whole}, last.lower() if last else None

        def check(msg):
            got = {w.lower() for w in re.findall(r"[^\W_]+", msg)}
            return got.issuperset(need) and (start is None or any(w.startswith(start) for w in got))
    if only.test is not None:
        plain.add("wanted(app, msg)")
    return plain, indexed, check


def _teach(conn, only) -> None:
    """Give SQLite the test of `only`. A line that breaks it is not a match."""
    if only is None or only.test is None:
        return

    def wanted(app, msg):
        try:
            return bool(only.test(app, msg))
        except Exception:
            return False
    conn.create_function("wanted", 2, wanted, deterministic=True)


def _in_day(conn, when: _Where, plain: _Where, indexed: _Where, check, severe: bool, limit: int):
    """The newest matching lines of one day file. Common matches are among the newest lines, and looking there first avoids
    collecting every match of the day only to sort it. What is rare is then found through the word index or by reading the file
    in its own order, which costs far less a line than going through the time index."""
    order = "ORDER BY ts DESC, id DESC LIMIT ?"
    same = ""
    if check is not None:
        # The same words as the index would find: "or" is not in "words".
        conn.create_function("has_words", 1, check, deterministic=True)
        same = " AND has_words(msg)"
    if severe:
        # Partial index (SQLite "Partial Indexes", section 3.1): the query has to repeat its condition as written.
        return conn.execute(f"SELECT * FROM line INDEXED BY line_severe WHERE severity <= {WORTH_A_LOOK} AND {when} AND {plain}{same} {order}",
                            (*when.args, *plain.args, limit)).fetchall()
    if not plain.clauses:
        return conn.execute(f"SELECT * FROM line WHERE {when} {order}", (*when.args, limit)).fetchall()
    rare = indexed.clauses and conn.execute("SELECT count(*) FROM (SELECT rowid FROM words WHERE words MATCH ? LIMIT ?)",
                                            (*indexed.args, COMMON + 1)).fetchone()[0] <= COMMON
    rows = [] if rare else conn.execute(f"SELECT * FROM (SELECT * FROM line WHERE {when} {order}) WHERE {plain}{same} {order}",
                                        (*when.args, NEWEST, *plain.args, limit)).fetchall()
    if rare:
        pass
    elif len(rows) == limit or conn.execute(f"SELECT count(*) FROM (SELECT 1 FROM line WHERE {when} LIMIT ?)",
                                          (*when.args, NEWEST + 1)).fetchone()[0] <= NEWEST:
        return rows
    how, first = ("", f"{indexed} AND ") if indexed.clauses else ("NOT INDEXED", "")
    # The + keeps SQLite from walking the time index for the order, one lookup a line.
    return conn.execute(f"SELECT * FROM line {how} WHERE {first}{plain} AND {when} ORDER BY +ts DESC, +id DESC LIMIT ?",
                        (*indexed.args, *plain.args, *when.args, limit)).fetchall()


def _with_lines(directory: Path, sources, kinds) -> set[str] | None:
    """The days that have lines from these sources and of these kinds, or None when that isn't known."""
    if not sources and not kinds:
        return None
    where = _Where()
    for field, values in (("source", sources), ("kind", kinds)):
        if values:
            where.add(f"{field} IN ({','.join('?' for _ in values)})", *values)
    try:
        with closing(_reader(directory / "index.db")) as conn:
            return {day(d * 86400) for (d,) in conn.execute(f"SELECT DISTINCT hour / 86400 FROM hourly WHERE {where}", where.args)}
    except sqlite3.Error:
        return None


def search(dir: Path, text="", since=None, until=None, sources=(), kinds=(), max_severity=None,
           limit=100, before=None, only: Only | None = None) -> dict:
    """Search [since, until) by sender time. Pass the returned cursor as before.
    A timeout or unreadable day means results may be incomplete."""
    deadline = time.monotonic() + SEARCH_SECONDS
    plain, indexed, check = _filters(text.strip(), sources, kinds, max_severity, only)
    present = _with_lines(Path(dir), sources, kinds)
    rows = []
    errors = []
    timed_out = False
    limit = max(1, limit)

    def key(row):
        return row["ts"], row["day"], row["id"]

    def expired():
        return time.monotonic() >= deadline

    for date in _days(Path(dir)):
        if expired():
            timed_out = True
            break
        # A sender can be a day out in either direction. Merge the overlapping
        # days before returning a cursor, including ties across midnight.
        try:
            start = datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            errors.append(date)
            continue
        if (until is not None and start - 86400 >= until) or (before and start - 86400 > before[0]):
            continue
        if (since is not None and start + 172800 <= since) or (len(rows) == limit and start + 172800 <= rows[-1]["ts"]):
            break
        if present is not None and date not in present:
            continue
        when = _Where()
        if since is not None:
            when.add("ts >= ?", since)
        if until is not None:
            when.add("ts < ?", until)
        if before:
            when.add("ts <= ? AND (ts, ?, id) < (?, ?, ?)", before[0], date, *before)
        try:
            with closing(_reader(Path(dir) / f"{date}.db")) as conn:
                conn.set_progress_handler(expired, 1000)
                _teach(conn, only)
                severe = max_severity is not None and max_severity <= WORTH_A_LOOK and conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='line_severe'").fetchone() is not None
                rows.extend(dict(row, day=date) for row in _in_day(conn, when, plain, indexed, check, severe, limit))
        except sqlite3.DatabaseError as exc:
            if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT or expired():
                timed_out = True
            else:
                errors.append(date)
        rows.sort(key=key, reverse=True)
        del rows[limit:]
        if timed_out:
            break
    cursor = key(rows[-1]) if len(rows) == limit else None
    return dict(rows=rows, cursor=cursor, timed_out=timed_out, reached=date if timed_out else None, errors=errors, stopped_early=timed_out or bool(errors))


def each(dir: Path, status: dict, since: float, until: float, text="", sources=(), kinds=(), max_severity=None, only: Only | None = None):
    """Every matching line in [since, until), day by day from the newest, for counting. `status` gets `reached`, the day it had
    to stop in after SEARCH_SECONDS, and `errors`, the days that can't be read."""
    deadline = time.monotonic() + SEARCH_SECONDS
    plain, indexed, check = _filters(text.strip(), sources, kinds, max_severity, only)
    present = _with_lines(Path(dir), sources, kinds)
    status.update(reached=None, errors=[])
    for date in _days(Path(dir)):
        try:
            start = datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            status["errors"].append(date)
            continue
        if start - 86400 >= until or (present is not None and date not in present):
            continue
        if start + 172800 <= since:
            break
        try:
            with closing(_reader(Path(dir) / f"{date}.db")) as conn:
                conn.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
                _teach(conn, only)
                # With a word to look up, the + keeps SQLite off the time index: one lookup a line of the whole period.
                first, when = (f"{indexed} AND ", "+ts") if indexed.clauses else ("", "ts")
                if max_severity is not None and max_severity <= WORTH_A_LOOK:
                    first = f"severity <= {WORTH_A_LOOK} AND {first}"           # lets SQLite use line_severe
                n = 0
                for row in conn.execute(f"SELECT ts,source,kind,app,severity,msg FROM line WHERE {first}{plain} AND {when} >= ? AND {when} < ?",
                                        (*indexed.args, *plain.args, since, until)):
                    n += 1
                    if n % 1000 == 0 and time.monotonic() >= deadline:
                        status["reached"] = date
                        return
                    yield row
        except sqlite3.DatabaseError as exc:
            if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT or time.monotonic() >= deadline:
                status["reached"] = date
                return
            status["errors"].append(date)
