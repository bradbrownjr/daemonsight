"""The Logs page, and the choice of whose syslog is kept."""

from __future__ import annotations

import asyncio
import re
import sqlite3
import time

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from ..config import Config
from ..logs import counts, senders
from ..remote import devices
from ..remote import store as remote_store
from . import log_charts, log_views

PROBLEMS = re.compile(r"/logs(?:\?[^\s\\#]*)?(?:#[a-z]+)?")
BACK = re.compile(r"/(?:logs)?|/remotes/[A-Za-z0-9][A-Za-z0-9._-]{0,62}/edit")


def add_log_routes(app: FastAPI, cfg: Config, conn, *, render, require_login, flash) -> None:
    searching = asyncio.Semaphore(2)        # a search may read for three seconds: not a dozen at once on one disk

    @app.get("/logs", response_class=HTMLResponse)
    async def logs_page(request: Request):
        require_login(request)
        now = time.time()
        st, found, drawn = await _find(request, now, True, True)
        there = devices.known(conn)
        return render(request, "logs.html", {
            "page": "logs", "v": {"host": None, "no_filter": True}, "r": found, "g": drawn, "new_senders": log_views.new_senders(app, cfg, conn),
            "senders": log_views.sender_rows(cfg, conn, st, now), "s": log_views.summary(cfg, st), "dns": await asyncio.to_thread(log_views.dns, cfg, there), "w": log_views.watch(cfg, conn, st, there),
            "d": await asyncio.to_thread(log_views.device_card, cfg, there, now),
            "ignored": [{"address": a, "seen": log_views._views().fmt_ago(t, now)} for a, t in sorted(senders.load(conn)["ignored"].items())],
            "PERIODS": log_views.PERIODS, "LEVELS": log_views.LEVELS, "KINDS": log_views.KINDS})

    @app.get("/logs/lines", response_class=HTMLResponse)
    async def lines_only(request: Request):
        """The table by itself, for the page to refresh."""
        require_login(request)
        _st, found, _drawn = await _find(request, time.time(), True, False)
        return render(request, "partials/log_lines.html", {"r": found})

    @app.get("/logs/charts", response_class=HTMLResponse)
    async def charts_only(request: Request):
        require_login(request)
        _st, asked, drawn = await _find(request, time.time(), False, True)
        return render(request, "partials/log_charts.html", {"r": asked, "g": drawn, "PERIODS": log_views.PERIODS, "LEVELS": log_views.LEVELS, "KINDS": log_views.KINDS})

    async def _find(request, now, lines: bool, charts: bool):
        """The log state, one page of lines (or only what was asked for), and the charts."""
        st = await asyncio.to_thread(log_views.state, app, cfg)
        q = dict(request.query_params)
        async with searching:
            found, took = await asyncio.to_thread(_search, q, st, now, lines)
        # A search that costs a lot is repeated less often, so an open page does not keep the disk busy.
        found["every"] = 5 if took < 0.5 else 30
        drawn = None
        if charts:
            async with searching:
                start = time.monotonic()
                drawn = await asyncio.to_thread(log_charts.charts, cfg, found.pop("ask"), q.get("all") == "1", q.get("resolved") == "1")
                drawn["every"] = max(drawn["every"], round(30 * (time.monotonic() - start)))
        return st, found, drawn

    def _search(q, st, now, lines):
        from .. import db
        start = time.monotonic()
        own = db.connect_reader(cfg.db_path)
        try:
            ask = log_views.Ask(cfg, own, st, q, now)
            return {**(log_views.lines(cfg, own, ask) if lines else log_views.asked(ask)), "ask": ask}, time.monotonic() - start
        finally:
            own.close()

    @app.get("/h/{host}/logs")
    async def host_logs(request: Request, host: str):
        """Findings link to pages of the host they are on. The lines are on one page for all."""
        require_login(request)
        return RedirectResponse("/logs", status_code=303)

    @app.post("/logs/resolved")
    async def resolve(request: Request, p: str = Form(""), action: str = Form(""), back: str = Form("")):
        """Take a problem off the list until it happens again, or put it back."""
        require_login(request)
        if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return PlainTextResponse("cross-site request refused", status_code=403)
        to = RedirectResponse(back if PROBLEMS.fullmatch(back) else "/logs", status_code=303)
        if action not in ("resolve", "undo"):
            raise HTTPException(400, "unknown action")
        if action == "resolve":
            # Count what came in during the last minute first: those lines are older than this click and must not bring it back. The
            # newest line's own time is what later ones are compared with, so a sender whose clock is behind can't hide one.
            try:
                await asyncio.to_thread(counts.scan, cfg, time.time(), wait=5)
            except sqlite3.Error as exc:
                log_views.log.warning("Counting before a problem was marked resolved failed: %s", exc)
        found = await asyncio.to_thread(counts.problem_named, cfg, p) if re.fullmatch(r"[0-9a-f]{12}", p) else None
        if found is None:
            flash(request, "That problem is no longer in the logs.", error=True)
            return to
        title = devices.in_text(found["text"], devices.known(conn))
        if action == "resolve":
            by = str(request.session.get("user") or "admin")
            conn.execute("INSERT OR REPLACE INTO log_resolved (id,newest,marked_at,marked_by,title) VALUES (?,?,?,?,?)", (p, found["last"], time.time(), by, found["text"]))
            log_views.event(request, conn, f"Log problem marked resolved: {title}")
            flash(request, f"Marked resolved: {title}. It is listed again if it happens again.")
        elif conn.execute("DELETE FROM log_resolved WHERE id=?", (p,)).rowcount:
            log_views.event(request, conn, f"Log problem no longer marked resolved: {title}")
            flash(request, f"Listed again: {title}.")
        return to

    @app.post("/logs/senders")
    async def decide(request: Request, action: str = Form(""), address: str = Form(""), system: str = Form(""), back: str = Form("/logs")):
        require_login(request)
        if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return PlainTextResponse("cross-site request refused", status_code=403)
        back = back if BACK.fullmatch(back) else "/logs"
        to = RedirectResponse(back + ("#logs" if back.endswith("/edit") else ""), status_code=303)
        try:
            address = senders.clean_address(address)
        except ValueError as exc:
            flash(request, str(exc), error=True)
            return to
        if system and remote_store.get(conn, system) is None:
            raise HTTPException(404)
        if action == "keep":
            # The address may belong to a system already, by the address in its URL.
            system = system or senders.owners(conn).get(address) or ""
            log_views.keep(request, cfg, conn, address, system or None)
            flash(request, f"Logs from {address} are kept from now on{f', as {system}' if system else ''}.")
        elif action == "ignore":
            senders.ignore(conn, address, time.time())
            log_views.event(request, conn, f"Logs from {address} ignored")
            flash(request, f"{address} is ignored. DaemonSight won't ask about it again.")
        elif action == "stop":
            if senders.stop(conn, address):
                log_views.apply(app, conn)
                senders.ignore(conn, address, time.time())
                log_views.event(request, conn, f"Logs from {address} no longer kept", "lines already stored are kept")
                flash(request, f"New logs from {address} are not kept any more. Lines already stored stay.")
            else:
                flash(request, f"{address} is not on the list" + (": it is allowed in the hub's config file." if senders.in_config(cfg, address) else "."), error=True)
        else:
            raise HTTPException(400, "unknown action")
        return to
