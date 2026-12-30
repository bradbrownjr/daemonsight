"""Hub syslog sockets on the event loop and a single SQLite writer thread."""

from __future__ import annotations

import asyncio
import logging
import math
import os
import re
import socket
import sqlite3
import threading
import time
from collections import Counter, OrderedDict, deque
from dataclasses import replace
from ipaddress import ip_address, ip_network
from pathlib import Path

from ..config import Config
from . import journal, store, syslog

log = logging.getLogger("daemonsight.logs")
QUEUE_SIZE = 100_000
BATCH_SIZE = 5000
FLUSH_SECONDS = 5
SHUTDOWN_SECONDS = 10
IDLE_SECONDS = 60
MAX_CLIENTS = 32
PREFIX = 64                 # of a message, kept to check that a folded line stands for it


def kernel_drops(inode: int, path: Path = Path("/proc/net/udp")) -> int:
    # Linux net/ipv4/udp.c, udp4_format_sock. The two queues and the two
    # timer fields each share a column. A port alone can match another socket.
    with path.open() as file:
        for row in file:
            fields = row.split()
            if len(fields) >= 13 and fields[9] == str(inode):
                return int(fields[-1])
    raise OSError(f"socket inode {inode} missing from {path}")


class Writer:
    def __init__(self, cfg: Config):
        self.store = store.Store(cfg.logs_dir, cfg.logs.min_free_gb)
        self.keep_days = cfg.logs.keep_days
        self.queue = deque()
        self.jobs = {}                   # host -> its journal batch, until it is answered
        self.waiting = deque()
        self.job_was_last = False
        self.drops = Counter()
        self.condition = threading.Condition()
        self.stop_at = None
        self.thread = threading.Thread(target=self.run, name="syslog-writer", daemon=True)
        self.pending = None
        self.failing_since = None        # set while a batch can't be written; the store's `error` stays after a recovery
        self.unwritten = Counter()

    def drop(self, now, address, reason, count=1):
        with self.condition:
            self.drops[int(now), address, reason] += count

    def put(self, line):
        with self.condition:
            if len(self.queue) >= QUEUE_SIZE:
                self.drops[int(line.received), line.address, "queue-full"] += line.repeat or 1
                return False
            self.queue.append(line)
            if len(self.queue) == BATCH_SIZE:
                self.condition.notify()
            return True

    def submit(self, job):
        """Store a host's batch. Returns a future with the answer, the same one when that batch is already here, or None while
        another batch of the host is (so a host can't fill the memory while the disk is slow)."""
        with self.condition:
            present = self.jobs.get(job.host)
            if present is not None:
                return present.future if present.id == job.id else None
            self.jobs[job.host] = job
            self.waiting.append(job)
            self.condition.notify()
            return job.future

    def _answer(self, job, text):
        with self.condition:
            self.jobs.pop(job.host, None)
        job.future.set_result(text)

    def stop(self, deadline):
        with self.condition:
            self.stop_at = deadline
            self.condition.notify()

    def _take(self, until):
        with self.condition:
            while self.stop_at is None and len(self.queue) < BATCH_SIZE and not self.waiting:
                left = until - time.monotonic()
                if left <= 0:
                    break
                self.condition.wait(left)
            # Take turns when both are due, so neither waits for the other's backlog.
            due = len(self.queue) >= BATCH_SIZE or ((self.queue or self.drops) and time.monotonic() >= until)
            if self.waiting and not (due and self.job_was_last):
                self.job_was_last = True
                return self.waiting.popleft()
            self.job_was_last = False
            if not self.queue and not self.drops:
                return None
            lines = [self.queue.popleft() for _ in range(min(BATCH_SIZE, len(self.queue)))]
            drops, self.drops = self.drops, Counter()
        return store.Batch(lines, drops)

    def _failed(self, exc):
        self.store.error = str(exc)
        self.failing_since = self.failing_since or time.time()
        log.exception("Syslog writer: %s", exc)

    def run(self):
        retry = 0.1
        prune_at = 0
        flush_at = time.monotonic() + FLUSH_SECONDS
        try:
            while self.stop_at is None or time.monotonic() < self.stop_at:
                # Expiry can free the space needed to retry a failed batch.
                try:
                    if time.monotonic() >= prune_at:
                        self.store.prune(time.time(), self.keep_days)
                        prune_at = time.monotonic() + 3600
                    if self.store.date and self.store.date < store.day(time.time()):
                        self.store.finish()
                except Exception as exc:
                    self._failed(exc)
                    prune_at = time.monotonic() + 60
                if self.pending is None:
                    self.pending = self._take(flush_at)
                    if not isinstance(self.pending, store.Job):
                        flush_at = time.monotonic() + FLUSH_SECONDS
                    if self.pending is None:
                        if self.stop_at is not None:
                            break
                        continue
                try:
                    new = self.store.write(self.pending)
                except store.Refused as exc:
                    self._answer(self.pending, str(exc))
                    self.pending = None
                except Exception as exc:
                    self._failed(exc)
                    if isinstance(self.pending, store.Job) and not isinstance(exc, (sqlite3.Error, OSError)):
                        # Not the disk, so it is the batch, and trying again would hold up every other sender.
                        self._answer(self.pending, "invalid")
                        self.pending = None
                        continue
                    with self.condition:
                        if self.stop_at is None:
                            self.condition.wait(retry)
                        else:
                            left = self.stop_at - time.monotonic()
                            if left <= 0.1:
                                break
                            self.condition.wait(min(retry, 0.25, left - 0.1))
                    retry = min(30, retry * 2)
                else:
                    if isinstance(self.pending, store.Job):
                        self._answer(self.pending, "stored" if new else "again")
                    self.pending = None
                    self.failing_since = None
                    retry = 0.1
        finally:
            try:
                self.store.close()
            except Exception as exc:
                self._failed(exc)

    def outstanding(self):
        """If even the counters can't be written, report them in the hub log."""
        with self.condition:
            lost = self.drops.copy()
            lines = list(self.queue)
            pending = self.pending
            if pending and not isinstance(pending, store.Job):      # a host keeps what was not confirmed
                lost.update(pending.drops)
                if not pending.prepared:
                    lines.extend(pending.lines)
                elif pending.sources:
                    lines.extend(line for line in pending.lines if store.day(line.received) in pending.rows)
                    log.error("Syslog index update unfinished for %s", pending.sources)
            for line in lines:
                lost[int(line.received), line.address, "shutdown"] += line.repeat or 1
            return lost


_TRAILER = re.compile(b"[\n\x00]")


class Frames:
    """RFC 6587 sections 3.4.1 and 3.4.2. Count bytes before decoding, or
    consume through LF, CRLF or NUL. Discard excess bytes within this frame."""

    def __init__(self):
        self.prefix = b""
        self.data = bytearray()
        self.size = 0
        self.remaining = None

    def feed(self, chunk):
        chunk = self.prefix + chunk
        self.prefix = b""
        pos = 0
        while pos < len(chunk):
            if not self.size and self.remaining is None and 49 <= chunk[pos] <= 57:
                digits = re.match(rb"[0-9]{1,10}", chunk[pos:pos + 10])[0]
                end = pos + len(digits)
                if end == len(chunk):
                    self.prefix = digits
                    return
                if chunk[end] == 32:
                    self.remaining = int(digits)
                    pos = end + 1
            if self.remaining is not None:
                end = min(pos + self.remaining, len(chunk))
                self.remaining -= end - pos
                done = not self.remaining
                following = end
            else:
                trailer = _TRAILER.search(chunk, pos)
                done = trailer is not None
                end = trailer.start() if done else len(chunk)
                following = end + 1
            self.data.extend(chunk[pos:min(end, pos + syslog.MAX_BYTES - len(self.data))])
            self.size += end - pos
            pos = following
            if done:
                yield bytes(self.data), self.size
                self.data.clear()
                self.remaining = None
                self.size = 0


class Receiver:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        # A typo must not turn retention into a one-day purge or silently disable the free space check.
        if type(cfg.logs.keep_days) is not int or cfg.logs.keep_days < 0:
            raise ValueError("[logs] keep_days must be a non-negative integer")
        if not math.isfinite(cfg.logs.min_free_gb) or cfg.logs.min_free_gb < 0:
            raise ValueError("[logs] min_free_gb must be non-negative and finite")
        journal.rules(cfg)
        self.networks = [ip_network(entry) for entry in cfg.logs.allow]
        self.writer = Writer(cfg)
        self.kept = frozenset()          # addresses an administrator chose; replaced whole, from another thread
        self.refused = set()
        self.strangers = {}              # refused address -> what it says about itself
        self.previous = OrderedDict()
        self.clients = {}
        self.kernel_count = 0
        self.kernel_error = None

    def allowed(self, address, now, raw=None):
        """Whether this address may send; one that may not is counted, and what it calls itself is remembered to ask about it."""
        peer = ip_address(address)
        if peer in self.kept or any(peer in network for network in self.networks):
            return True
        if len(self.refused) < 200:
            self.refused.add(address)
        self.writer.drop(now, address if address in self.refused else "other", "not-allowed")
        if address in self.refused:
            seen = self.strangers.setdefault(address, dict(address=address, name="", apps=[], first=now, last=now, count=0))
            seen["last"] = now
            seen["count"] += 1
            # Reading a refused message is work a stranger can cause, so only the first few are read.
            if raw is not None and seen["count"] <= 50 and (line := syslog.parse(raw, address, now)) is not None:
                if line.source != address:
                    seen["name"] = line.source
                if line.app and line.app not in seen["apps"] and len(seen["apps"]) < 5:
                    seen["apps"].append(line.app)
        return False

    def accept(self, raw, address, *, size=None):
        # Two identical lines in a row are two lines: a sender can log the same thing twice in a second, and dropping one would
        # hide it.
        now = time.time()
        if not self.allowed(address, now, raw):
            return
        line = syslog.parse(raw, address, now, size)
        if line is None:
            self.writer.drop(now, address, "empty")
            return
        key = address, line.app
        if line.repeat:
            prior = self.previous.get(key)
            if prior is None or not prior.msg.startswith(line.folded[:PREFIX]):    # the line it stands for never arrived
                self.writer.drop(now, address, "repeat-unknown", line.repeat)
                return
            line = replace(prior, repeat=line.repeat, size=line.size, received=now, original=prior.received)
        if line.kind == "housekeeping":
            self.writer.drop(now, address, "housekeeping", line.repeat or 1)
        elif not self.writer.put(line):
            self.previous.pop(key, None)
            return
        if not line.repeat:
            # Bound sender-controlled app names, and keep only the start of a message, to compare a folded line with.
            self.previous[key] = replace(line, msg=line.msg[:PREFIX])
            self.previous.move_to_end(key)
            if len(self.previous) > 4096:
                self.previous.popitem(last=False)

    def _udp(self, limit=256):
        for _ in range(limit):
            try:
                data, addr = self.udp.recvfrom(65536)
            except BlockingIOError:
                break
            self.accept(data, addr[0])

    def _sample(self):
        try:
            count = kernel_drops(self.inode, self.proc)
            if count != self.kernel_count:
                # Linux provides a socket total only. No peer address survived the drop.
                self.writer.drop(time.time(), "unknown", "kernel", (count - self.kernel_count) % 2**32)
                self.kernel_count = count
            self.kernel_error = None
        except (OSError, ValueError) as exc:
            if self.kernel_error is None:
                log.warning("Cannot count UDP kernel drops: %s", exc)
            self.kernel_error = str(exc)

    async def _poll(self):
        while True:
            self._sample()
            await asyncio.sleep(1)

    def _connected(self, reader, writer):
        # Refuse a stranger at once, or it could hold every connection open and keep the real senders out.
        if not self.allowed(writer.get_extra_info("peername")[0], time.time()):
            writer.close()
            return
        if len(self.clients) >= MAX_CLIENTS:
            self.writer.drop(time.time(), writer.get_extra_info("peername")[0], "connection-limit")
            writer.close()
            return
        self.clients[writer] = asyncio.create_task(self._tcp(reader, writer))

    async def _tcp(self, reader, writer):
        address = writer.get_extra_info("peername")[0]
        frames = Frames()
        try:
            while data := await asyncio.wait_for(reader.read(16384), IDLE_SECONDS):
                for raw, size in frames.feed(data):
                    self.accept(raw, address, size=size)
        except (TimeoutError, OSError):
            pass
        finally:
            if frames.prefix or frames.size or frames.remaining:
                self.writer.drop(time.time(), address, "incomplete")
            writer.close()
            self.clients.pop(writer, None)

    async def start(self):
        cfg = self.cfg.logs
        family = socket.AF_INET6 if ":" in cfg.listen else socket.AF_INET
        self.proc = Path("/proc/net/udp6" if family == socket.AF_INET6 else "/proc/net/udp")
        self.udp = socket.socket(family, socket.SOCK_DGRAM)
        try:
            self.udp.setblocking(False)
            self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024**2)
            self.udp.bind((cfg.listen, cfg.port))
            self.inode = os.fstat(self.udp.fileno()).st_ino
            self.port = self.udp.getsockname()[1]
            log.info("Syslog UDP and TCP on %s port %d, UDP SO_RCVBUF %d bytes",
                     cfg.listen, self.port, self.udp.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
            self.server = await asyncio.start_server(self._connected, cfg.listen, self.port, family=family)
            asyncio.get_running_loop().add_reader(self.udp, self._udp)
            self.writer.thread.start()
            self.poll = asyncio.create_task(self._poll())
        except BaseException:
            if hasattr(self, "server"):
                self.server.close()
                asyncio.get_running_loop().remove_reader(self.udp)
            self.udp.close()
            raise

    async def stop(self):
        deadline = time.monotonic() + SHUTDOWN_SECONDS
        self.server.close()
        asyncio.get_running_loop().remove_reader(self.udp)
        self.poll.cancel()
        await asyncio.gather(self.poll, return_exceptions=True)
        self._udp(QUEUE_SIZE)
        self._sample()
        self.udp.close()
        for client in self.clients:
            client.close()
        await asyncio.gather(*self.clients.values(), return_exceptions=True)
        await self.server.wait_closed()
        self.writer.stop(deadline)
        while self.writer.thread.is_alive() and time.monotonic() < self.writer.stop_at:
            await asyncio.sleep(0.01)
        lost = self.writer.outstanding()
        self.writer.unwritten = lost
        if lost or self.writer.thread.is_alive():
            log.error("Syslog shutdown timeout, unconfirmed counts by second, address and reason: %s", lost)

    def refusals(self):
        # Copies: this runs on the web app's threads while the receiver goes on.
        return [dict(x, apps=list(x["apps"])) for x in list(self.strangers.values()) if ip_address(x["address"]) not in self.kept]

    def state(self):
        result = store.state(self.cfg.logs_dir)
        for (_, address, reason), count in self.writer.unwritten.items():
            result["by_address"].append(dict(address=address, reason=reason, count=count))
            result["drops"][reason] = result["drops"].get(reason, 0) + count
        result["strangers"] = self.refusals()
        result.update(queue=len(self.writer.queue), last_write_error=self.writer.store.error,
                      failing_since=self.writer.failing_since, disk_full=self.writer.store.full, kernel_error=self.kernel_error)
        return result


class Service:
    """The receiver on a thread and event loop of its own. The web app's loop also draws pages and can be busy for longer than the
    kernel buffers UDP, and what does not fit in that buffer is lost. A receiver that can't start (the port is taken, a wrong
    address in `allow`) is an error in the log and in `state`; the hub starts without it."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.receiver = None
        self.kept = frozenset()
        self.error = None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, name="syslog-receiver", daemon=True)

    def _run(self):
        try:
            asyncio.run(self._main())
        except Exception as exc:
            self.error = self.error or f"{type(exc).__name__}: {exc}"
            log.exception("The syslog receiver stopped")
        finally:
            self.ready.set()

    async def _main(self):
        self.loop = asyncio.get_running_loop()
        self.done = asyncio.Event()
        try:
            receiver = Receiver(self.cfg)
            receiver.kept = self.kept
            await receiver.start()
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            log.error("The syslog receiver did not start, so no logs are collected: %s", self.error)
            return
        self.receiver = receiver
        self.ready.set()
        await self.done.wait()
        await receiver.stop()

    def keep(self, addresses):
        """The addresses to keep from now on, beside `[logs] allow`."""
        self.kept = frozenset(ip_address(a) for a in addresses)
        if self.receiver is not None:
            self.receiver.kept = self.kept

    def start(self):
        """Blocks until it listens or has failed."""
        self.thread.start()
        self.ready.wait(15)

    def stop(self):
        if self.receiver is not None and self.thread.is_alive():
            self.loop.call_soon_threadsafe(self.done.set)
        self.thread.join(SHUTDOWN_SECONDS + 3)

    def state(self):
        result = self.receiver.state() if self.receiver is not None else store.state(self.cfg.logs_dir)
        result.update(running=self.receiver is not None and self.thread.is_alive(), start_error=self.error)
        return result
