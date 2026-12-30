"""The Logs page, and the choice of whose syslog is kept."""

from __future__ import annotations

import asyncio
import re
import time

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from ..config import Config
from ..logs import senders
from ..remote import store as remote_store
from . import log_views

BACK = re.compile(r"/(?:logs)?|/remotes/[A-Za-z0-9][A-Za-z0-9._-]{0,62}/edit")


def add_log_routes(app: FastAPI, cfg: Config, conn, *, render, require_login, flash) -> None:
    searching = asyncio.Semaphore(2)        # a search may read for three seconds: not a dozen at once on one disk

    @app.get("/logs", response_class=HTMLResponse)
    async def logs_page(request: Request):
        require_login(request)
        now = time.time()
        st, found = await _find(request, now)
        return render(request, "logs.html", {
            "page": "logs", "v": {"host": None, "no_filter": True}, "r": found, "new_senders": log_views.new_senders(app, cfg, conn),
            "senders": log_views.sender_rows(cfg, conn, st, now), "s": log_views.summary(cfg, st), "dns": await asyncio.to_thread(log_views.dns, cfg), "w": log_views.watch(cfg, conn, st),
            "ignored": [{"address": a, "seen": log_views._views().fmt_ago(t, now)} for a, t in sorted(senders.load(conn)["ignored"].items())],
            "PERIODS": log_views.PERIODS, "LEVELS": log_views.LEVELS, "KINDS": log_views.KINDS})

    @app.get("/logs/lines", response_class=HTMLResponse)
    async def lines_only(request: Request):
        """The table by itself, for the page to refresh."""
        require_login(request)
        _st, found = await _find(request, time.time())
        return render(request, "partials/log_lines.html", {"r": found})

    async def _find(request, now):
        st = await asyncio.to_thread(log_views.state, app, cfg)
        async with searching:
            start = time.monotonic()
            found = await asyncio.to_thread(_search, dict(request.query_params), st, now)
            took = time.monotonic() - start
        # A search that costs a lot is repeated less often, so an open page does not keep the disk busy.
        found["every"] = 5 if took < 0.5 else 30
        return st, found

    def _search(q, st, now):
        from .. import db
        own = db.connect_reader(cfg.db_path)
        try:
            return log_views.lines(cfg, own, st, q, now)
        finally:
            own.close()

    @app.get("/h/{host}/logs")
    async def host_logs(request: Request, host: str):
        """Findings link to pages of the host they are on. The lines are on one page for all."""
        require_login(request)
        return RedirectResponse("/logs", status_code=303)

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
