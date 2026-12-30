"""Send this host's systemd journal to the hub, only while the hub asks for it and `[collector] journal` allows it.

Reading is `journalctl` with fixed arguments. The place in the journal moves only when the hub says the lines are stored, so
nothing is lost while the hub is away, as long as the host's own journal still has it. What it no longer has is reported as a gap.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field

import httpx

from .. import db
from ..logs import JOURNAL_TYPE

log = logging.getLogger("daemonsight.journal")

COMMAND = "journalctl"
FIELDS = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_SYSTEMD_UNIT,_TRANSPORT,_PID"      # _PID stays here, for the skip rules
FIRST = 86400                   # how far back the first read goes
MAX_LINES = 5000
MAX_BYTES = 2**20               # of JSON in one request
MAX_MESSAGE = 8192              # as the hub keeps of a syslog message
MAX_ENTRY = 256 * 1024          # of journalctl's output for one entry: a message that isn't UTF-8 takes four characters a byte
READ_SECONDS = 20
HEARTBEAT = 600                 # with nothing to send, say so this often: silence would look the same as a broken reader
REFUSAL_EVERY = 3600
MAX_BACKOFF = 300
MAX_RULES, MAX_RULE = 20, 200


class JournalError(Exception):
    """The journal could not be read."""


class NotStored(Exception):
    """The hub did not confirm the lines. They are sent again."""


def clean_rules(raw: object) -> list[tuple[str, str]]:
    """The skip rules from the hub's reply, as (unit, text). One that isn't two short texts is left out, so its lines are sent."""
    out = []
    for r in raw[:MAX_RULES] if isinstance(raw, list) else []:
        if isinstance(r, dict) and all(isinstance(r.get(k), str) and 0 < len(r[k]) <= MAX_RULE for k in ("unit", "contains")):
            out.append((r["unit"], r["contains"]))
    return out


_LEVEL = re.compile(r"\b(?:WARN|WARNING|ERROR|CRITICAL|FATAL)\b")
# How a line that starts a message of its own begins: a date, a time, a level, JSON, or a part of a Python traceback.
_STARTS = re.compile(r"\s*(?:\d{4}-\d\d-\d\d|\d\d:\d\d:\d\d|[A-Z][a-z]{2} +\d|\[?(?:TRACE|DEBUG|INFO|NOTICE)\b|\{|Traceback|File \"|[\w.]+(?:Error|Exception)\b)")


class Skipper:
    """Which lines a rule leaves out. A program that logs a text of several lines makes an entry of each, so the lines that go on
    from a skipped one go too: same unit and process, within a tenth of a second, and not the start of a message of its own.
    A warning or an error is always sent."""
    WITHIN = 0.1

    def __init__(self, rules, carry=None):
        self.rules = rules
        self.last = dict(carry or {})                      # (unit, pid) of a skipped line -> its time

    def skips(self, unit: str, pid: str, priority: int | None, text: str, ts: float) -> bool:
        contains = [c for u, c in self.rules if u == unit]
        if not contains:
            return False
        key = unit, pid
        before = self.last.pop(key, None)
        if (priority is not None and priority <= 4) or _LEVEL.search(text[:120]):
            return False
        if any(c in text for c in contains) or (before is not None and 0 <= ts - before <= self.WITHIN and not _STARTS.match(text)):
            self.last[key] = ts
            return True
        return False


@dataclass
class Batch:
    lines: list = field(default_factory=list)
    end: str | None = None              # the cursor of the last entry read, sent or skipped
    end_ts: float = 0.0
    skipped: int = 0
    unreadable: int = 0
    gap: tuple[float, float] | None = None
    more: bool = False
    carry: dict = field(default_factory=dict)


def _text(value: object) -> str:
    """A journal field. systemd's "Journal JSON Format": text, null when it is too large, an array of byte values when it isn't
    UTF-8, or an array of those when the entry has the field more than once."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value:
        if all(type(b) is int and 0 <= b < 256 for b in value):
            return bytes(value).decode("utf-8", "replace")
        return _text(value[0]) if isinstance(value[0], (str, list)) else ""
    return ""


async def _entries(where: str):
    """journalctl's output from `where` on, oldest first: a dict for each entry, None for one that can't be read. The caller
    stops when it has enough."""
    try:
        # --all: without it a field over 4096 bytes comes as null. -q: no "-- No entries --" and no hint about permissions.
        proc = await asyncio.create_subprocess_exec(
            COMMAND, "--output=json", "--all", "--no-pager", "--quiet", f"--output-fields={FIELDS}", where,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"})
    except OSError as exc:
        raise JournalError(f"can't start journalctl: {exc.strerror}") from None
    errors = asyncio.create_task(proc.stderr.read(2000))
    deadline = time.monotonic() + READ_SECONDS
    buffer = bytearray()
    too_long = False
    try:
        while True:
            try:
                chunk = await asyncio.wait_for(proc.stdout.read(65536), max(0.01, deadline - time.monotonic()))
            except TimeoutError:
                raise JournalError(f"journalctl did not finish within {READ_SECONDS} seconds") from None
            if not chunk:
                break
            buffer += chunk
            *whole, rest = buffer.split(b"\n")
            for raw in whole:
                if too_long or len(raw) > MAX_ENTRY:
                    too_long = False
                    yield None
                    continue
                try:
                    entry = json.loads(raw)
                    int(entry["__REALTIME_TIMESTAMP"])
                    yield entry if isinstance(entry["__CURSOR"], str) and entry["__CURSOR"] else None
                except (ValueError, KeyError, TypeError, RecursionError):
                    yield None
            buffer = bytearray(rest)
            if len(buffer) > MAX_ENTRY:                    # drop the start of it now, and the rest up to the line's end
                buffer.clear()
                too_long = True
        code = await asyncio.wait_for(proc.wait(), 5)
        if code != 0:
            said = (await errors).decode("utf-8", "replace").strip().partition("\n")[0]
            raise JournalError(f"journalctl failed (exit {code}){': ' + said[:200] if said else ''}")
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
        errors.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await errors


async def read(cursor: str | None, last: float | None, now: float, *, stop_at: str | None = None, rules=(), carry=None) -> Batch:
    """The next lines after `cursor`, or after the time `last` when there is no cursor. `stop_at` ends the batch at that entry."""
    if cursor is not None:
        # journalctl(1): --after-cursor with an entry the journal no longer has starts somewhere near it and still exits 0.
        # --cursor includes the entry itself, so the first one that comes back tells whether the place is still there.
        got = await _batch(f"--cursor={cursor}", cursor, None, stop_at, rules, carry)
        if got is not None:
            return got
        got = await _batch(f"--since=@{last or 0:.6f}", None, last, stop_at, rules, None)
        if got.end is not None:
            got.gap = (last or 0.0, got.gap[1])
        return got
    since = now - FIRST if last is None else max(last, now - FIRST)
    got = await _batch(f"--since=@{since:.6f}", None, last, stop_at, rules, None)
    got.gap = None
    return got


async def _batch(where, cursor, after, stop_at, rules, carry) -> Batch | None:
    """None when the first entry is not `cursor`. Otherwise `gap[1]` is the time of the first entry."""
    out = Batch()
    skipper = Skipper(rules, carry)
    first, size, bad = True, 0, 0
    entries = _entries(where)
    try:
        async for entry in entries:
            if entry is None:
                bad += 1                                   # counted with the next good entry, which moves the cursor past it
                continue
            if first and cursor is not None:
                first = False
                if entry["__CURSOR"] != cursor:
                    return None
                bad = 0
                continue
            ts = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
            if after is not None and ts <= after:
                continue
            unit, message = _text(entry.get("_SYSTEMD_UNIT"))[:200], _text(entry.get("MESSAGE"))
            priority = _text(entry.get("PRIORITY"))
            priority = int(priority) if re.fullmatch("[0-7]", priority) else None
            row = None
            if not skipper.skips(unit, _text(entry.get("_PID")), priority, message, ts):
                if len(message.encode("utf-8", "replace")) > MAX_MESSAGE:
                    message = message.encode("utf-8", "replace")[:MAX_MESSAGE + 1].decode("utf-8", "ignore")   # one more: the hub marks the cut
                row = [ts, (_text(entry.get("SYSLOG_IDENTIFIER")) or _text(entry.get("_COMM")))[:100], unit, priority,
                       _text(entry.get("_TRANSPORT"))[:20], message]
                size += len(json.dumps(row, separators=(",", ":"))) + 1
                if out.lines and size > MAX_BYTES:
                    out.more = True
                    break
            if row is None:
                out.skipped += 1
            else:
                out.lines.append(row)
            if out.gap is None:
                out.gap = (0.0, ts)
            out.unreadable += bad
            bad = 0
            out.end, out.end_ts, out.carry = entry["__CURSOR"], ts, dict(skipper.last)
            if out.end == stop_at:
                out.more = True
                break
            if len(out.lines) + out.skipped // 10 >= MAX_LINES:      # a skipped entry costs only the reading
                out.more = True
                break
        else:
            if first and cursor is not None:
                return None
    except JournalError:
        if out.end is None:
            raise
        out.more = True                                    # slow, but there is something to send
    finally:
        await entries.aclose()
    if cursor is not None:
        out.gap = None
    return out


class Sender:
    """Runs beside the uploader, with its address, token and connection. A request of its own, so a backlog of logs can't hold up
    or spoil the upload that carries findings and metrics."""

    def __init__(self, uploader):
        self.up = uploader
        self.cfg = uploader.cfg
        self.wanted: list[tuple[str, str]] | None = None   # the skip rules while the hub asks for the journal
        self.told = 0.0
        self.carry: tuple[str, dict] | None = None

    def asked(self, value: object) -> None:
        """`journal` in the hub's reply to an upload. Called with the database lock held."""
        if isinstance(value, dict):
            self.wanted = clean_rules(value.get("skip"))
            return
        self.wanted = None
        self.told = 0.0
        if db.get_meta(self.up.conn, "journal.cursor") or db.get_meta(self.up.conn, "journal.sending"):
            # Keep the time: switched on again, it goes on from there, a day back at most, and sends nothing twice.
            db.delete_meta(self.up.conn, "journal.cursor", "journal.sending")

    async def _post(self, part: dict) -> dict:
        body = json.dumps({"v": 1, "host": self.cfg.host_id, **part}, separators=(",", ":")).encode()
        body = await asyncio.to_thread(gzip.compress, body, 6)
        try:
            r = await self.up.client.post(self.cfg.upload.url, content=body, headers={
                "Authorization": f"Bearer {self.up._token()}", "Content-Type": JOURNAL_TYPE, "Content-Encoding": "gzip"})
        except httpx.HTTPError as exc:
            raise NotStored(f"{type(exc).__name__}: {exc}") from None
        if r.status_code != 200:
            raise NotStored(f"HTTP {r.status_code}")
        try:
            reply = r.json()
        except ValueError:
            reply = None
        if not isinstance(reply, dict):
            raise NotStored("the hub's reply is not JSON")
        if reply.get("off"):
            self.wanted = None
        return reply

    async def once(self) -> bool:
        """Send one batch. True when more is waiting."""
        now = time.time()
        if self.cfg.collector.journal is not True:
            if now - self.told >= REFUSAL_EVERY:
                await self._post({"refused": True})
                self.told = now
            return False
        async with self.up.lock:
            cursor, last, sending = (db.get_meta(self.up.conn, f"journal.{k}") for k in ("cursor", "ts", "sending"))
        carry = self.carry[1] if self.carry and self.carry[0] == cursor else None
        try:
            batch = await read(cursor, float(last) if last else None, now, stop_at=sending, rules=self.wanted or (), carry=carry)
        except JournalError as exc:
            await self._post({"error": str(exc)[:300]})
            self.told = 0.0                                # so the first good read clears it at once, also with nothing to send
            raise
        if batch.end is None:
            if now - self.told >= HEARTBEAT:
                await self._post({})
                self.told = now
            return False
        # The same entries always make the same id. The end is saved before sending, so a batch whose answer got lost is read
        # again with the same end, also after a restart, and the hub knows it.
        ident = hashlib.sha256(f"{cursor or last or ''}\n{batch.end}".encode()).hexdigest()[:32]
        async with self.up.lock:
            db.set_meta(self.up.conn, {"journal.sending": batch.end})
        reply = await self._post({"batch": {"id": ident, "lines": batch.lines, "skipped": batch.skipped,
                                            "unreadable": batch.unreadable, "gap": batch.gap}})
        if self.wanted is None:
            return False
        if reply.get("stored") is not True:
            raise NotStored(str(reply.get("why") or "no reason given")[:100])
        async with self.up.lock:
            db.set_meta(self.up.conn, {"journal.cursor": batch.end, "journal.ts": repr(batch.end_ts)})
            db.delete_meta(self.up.conn, "journal.sending")
        self.carry = batch.end, batch.carry
        self.told = now
        return batch.more

    async def run(self, stop: asyncio.Event) -> None:
        backoff, said = 0, None
        while not stop.is_set():
            delay = self.cfg.upload.interval
            if self.wanted is not None:
                try:
                    if await self.once():
                        delay = 1
                    if said:
                        log.info("sending the journal works again")
                    backoff, said = 0, None
                except Exception as exc:
                    # Whatever it was, the lines stay in the journal and the next round tries again.
                    backoff = min(max(backoff * 2, self.cfg.upload.interval), MAX_BACKOFF)
                    delay = backoff
                    expected = isinstance(exc, (JournalError, NotStored)) or type(exc).__name__ == "UploadError"
                    text = f"{exc}" if expected else f"{type(exc).__name__}: {exc}"
                    if text != said:
                        log.warning("the journal was not sent: %s", text, exc_info=not expected)
                    said = text
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=delay)
