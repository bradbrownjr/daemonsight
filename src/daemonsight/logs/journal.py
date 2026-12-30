"""The hub's side of a host's journal: the switch, the skip rules, and storing a batch before confirming it."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from collections import Counter
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .. import db
from ..config import Config
from . import store, syslog

log = logging.getLogger("daemonsight.logs")

MAX_RULES, MAX_RULE = 20, 200
MAX_LINES = 5000
MAX_UNPACKED = 8 * 2**20
WAIT_SECONDS = 10
# An identifier that names the interpreter, not the program. The unit says more.
GENERIC = {"bash", "sh", "dash", "env", "python", "python3", "node", "java", "ruby", "perl", "php"}


class BatchIn(BaseModel):
    model_config = ConfigDict(extra="ignore", allow_inf_nan=False)
    id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    lines: list[Any] = Field(max_length=MAX_LINES)          # checked one by one, so one odd line can't hold up the rest forever
    skipped: int = Field(default=0, ge=0, le=10**7)
    unreadable: int = Field(default=0, ge=0, le=10**7)
    gap: tuple[Annotated[float, Field(ge=0, le=4e9)], Annotated[float, Field(ge=0, le=4e9)]] | None = None


class JournalIn(BaseModel):
    model_config = ConfigDict(extra="ignore", allow_inf_nan=False)
    v: Literal[1]
    host: Annotated[str, Field(max_length=63)]
    batch: BatchIn | None = None
    error: Annotated[str, Field(max_length=300)] | None = None
    refused: bool = False


# --- the switch ---------------------------------------------------------------------------------------------------------------

def setting(conn, host: str) -> dict:
    """{"on": bool} and what the host last said: since, at, stored_at, error, refused, why, limit_day."""
    try:
        got = json.loads(db.get_meta(conn, f"journal.{host}") or "{}")
    except ValueError:
        got = {}
    return got if isinstance(got, dict) else {}


def _save(conn, host: str, value: dict) -> None:
    db.set_meta(conn, {f"journal.{host}": json.dumps(value, separators=(",", ":"))})


def switch(conn, host: str, on: bool) -> bool:
    """False when it was that way already."""
    if bool(setting(conn, host).get("on")) == on:
        return False
    if on:
        _save(conn, host, {"on": True, "since": time.time()})
    else:
        forget(conn, host)
    return True


def forget(conn, host: str) -> None:
    db.delete_meta(conn, f"journal.{host}")


def rules(cfg: Config) -> list[dict]:
    """`[logs] skip`, checked. A wrong rule is an error, not a rule that quietly does nothing."""
    raw = cfg.logs.skip
    if not isinstance(raw, list) or len(raw) > MAX_RULES:
        raise ValueError(f"[logs] skip must be a list of at most {MAX_RULES} rules")
    for r in raw:
        if not isinstance(r, dict) or set(r) != {"host", "unit", "contains"} \
                or not all(isinstance(v, str) and 0 < len(v) <= MAX_RULE for v in r.values()):
            raise ValueError(f"[logs] skip: each rule needs host, unit and contains, each a text of at most {MAX_RULE} characters")
    return raw


def for_host(cfg: Config, conn, host: str) -> dict | None:
    """What the reply to an upload asks of this host, or None."""
    if not cfg.logs.enabled or not setting(conn, host).get("on"):
        return None
    try:
        skip = rules(cfg)
    except ValueError:                # the receiver did not start over it, and says so
        skip = []
    return {"skip": [{"unit": r["unit"], "contains": r["contains"]} for r in skip if r["host"] == host]}


# --- storing ------------------------------------------------------------------------------------------------------------------

def _line(row: object, host: str, now: float) -> syslog.Line | None:
    if not isinstance(row, list) or len(row) != 6:
        return None
    ts, app, unit, severity, transport, text = row
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts) or not 0 <= ts <= 4e9 \
            or not all(isinstance(v, str) for v in (app, unit, transport, text)) \
            or not (severity is None or (type(severity) is int and 0 <= severity <= 7)):
        return None
    size = len(text.encode("utf-8", "replace"))
    msg = syslog.clean(text)
    if size > syslog.MAX_BYTES:
        msg = syslog.cut(msg)
    app, unit = syslog.clean(app), syslog.clean(unit)
    if (not app or app.lower() in GENERIC) and unit.endswith(".service") and not unit.startswith("user@"):
        app = unit.removesuffix(".service")
    app = app[:48]
    kind, dns = ("kernel", None) if transport == "kernel" else syslog.classify(app, msg)
    if kind == "housekeeping":        # that rule is about a firewall's routine messages
        kind = "system"
    # The sender's clock may be ahead. A line from the future would never leave the top of the page.
    ts = min(float(ts), now)
    return syslog.Line(f"host:{host}", now, size, ts, host, app, severity, msg, kind, dns, original=ts)


def job(cfg: Config, host: str, batch: BatchIn, now: float) -> store.Job:
    """Only the token says which host it is. Nothing in a line can."""
    address, drops, lines = f"host:{host}", Counter(), []
    oldest = (int(now // 86400) + 1 - cfg.logs.keep_days) * 86400 if cfg.logs.keep_days else 0

    def drop(reason, n=1):
        if n:
            drops[int(now), address, reason] += n

    drop("skipped", batch.skipped)
    drop("unreadable", batch.unreadable)
    drop("journal-gap", int(batch.gap is not None))
    for row in batch.lines:
        line = _line(row, host, now)
        if line is None:
            drop("unreadable")
        elif not line.msg:
            drop("empty")
        elif line.ts < oldest:
            drop("expired")
        else:
            lines.append(line)
    return store.Job(host, batch.id, lines, drops)


def _stamp(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


async def take(cfg: Config, conn, service, host: str, part: JournalIn, now: float) -> dict:
    """Answer one request. `stored` is true only after the lines are on disk."""
    st = setting(conn, host)
    if not cfg.logs.enabled or not st.get("on"):
        return {"off": True}
    if part.refused or part.error or part.batch is None:
        st = {k: v for k, v in st.items() if k not in ("refused", "error")}
        st["at"] = now
        if part.refused:
            st["refused"] = True
        elif part.error:
            st["error"] = syslog.clean(part.error)
        _save(conn, host, st)
        return {}

    receiver = getattr(service, "receiver", None)
    if receiver is None or not receiver.writer.thread.is_alive():
        answer = "not-running"
    else:
        work = await asyncio.to_thread(job, cfg, host, part.batch, now)
        future = receiver.writer.submit(work)
        if future is None:
            answer = "busy"
        else:
            # asyncio.wait leaves the write going when the time is up. The host sends the batch again and gets this answer then.
            done, _ = await asyncio.wait({asyncio.wrap_future(future)}, timeout=WAIT_SECONDS)
            answer = done.pop().result() if done else "slow"

    st = setting(conn, host)                               # it may have been switched off meanwhile
    stored = answer in ("stored", "again")
    if st.get("on"):
        st = {k: v for k, v in st.items() if k not in ("refused", "error", "why")}
        st["at"] = now
        if stored:
            st["stored_at"] = now
        else:
            st["why"] = answer
            today = store.day(now)
            if answer == "daily-limit" and st.get("limit_day") != today:
                st["limit_day"] = today
                db.add_event(conn, host, now, "logs", "Too many log lines today",
                             detail=f"The hub stores {store.DAILY_LINES:,} lines a day from one host. The rest waits in the host's journal until midnight UTC.")
        _save(conn, host, st)
    if answer == "stored" and part.batch.gap is not None:
        start, end = part.batch.gap
        db.add_event(conn, host, now, "logs", "Part of the journal is missing",
                     detail=f"The host deleted log lines before the hub had them, somewhere between {_stamp(start)} and {_stamp(end)}.")
    return {"stored": True} if stored else {"stored": False, "why": answer}


WHY = {
    "not-running": "The hub's log receiver is not running, so nothing is stored.",
    "disk-full": "The hub is low on disk space, so nothing is stored.",
    "daily-limit": f"The hub has stored {store.DAILY_LINES:,} lines from this host today. The rest follows after midnight UTC.",
    "busy": "The hub is still storing earlier lines.",
    "slow": "The hub is slow to store the lines.",
    "invalid": "The hub could not store the last lines.",
}


def status(conn, host: str, ago) -> dict:
    """For the Manage page: is it on, and one or two sentences on how it goes."""
    st = setting(conn, host)
    if not st.get("on"):
        return {"on": False, "text": "Off."}
    if st.get("refused"):
        text = "This host refuses: its config has journal = false under [collector]."
    elif st.get("error"):
        text = f"The host could not read its journal: {st['error'].rstrip('.')}."
    elif st.get("why"):
        text = WHY.get(st["why"], "The hub did not store the last lines.") + " The host keeps them and tries again."
    elif st.get("stored_at"):
        text = f"On. Last lines stored {ago(st['stored_at'])}."
    elif st.get("at"):
        text = f"On. The host answered {ago(st['at'])} and had nothing to send."
    else:
        text = "On. Waiting for the host's first lines. A host on an older version needs an update first."
    return {"on": True, "text": text}
