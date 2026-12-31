"""The chat in the corner of every page: a summary of what the hub knows, the exact text before the first question, and the answers."""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import sqlite3
import time
from collections import Counter
from urllib.parse import urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from .. import db
from ..ai import ask, chat, providers
from ..ai.private import Hider
from ..collector.sources.docker import mask_secrets
from ..config import Config
from ..logs import counts, senders
from ..notify.engine import deadline_of
from . import history, log_views, views

log = logging.getLogger("daemonsight.ai")

DAY, FINDINGS, PROBLEMS, AGAIN, LATELY = 86400, 20, 8, 5, 10        # how much of each the summary has
ALIKE = 3                                       # findings of one kind on one system that are named
SAYS_ALL = ("docker.image_cves",)                 # the title has what matters, the details repeat the rule for its deadline
SUGGESTED = ("What should I worry about most?", "What changed this week?", "What keeps coming back?")
SHELF, SHELF_SECONDS = 20, 6 * 3600


def _days(seconds: float) -> str:
    n = round(seconds / DAY)
    return "today" if n < 1 else f"{n} day{'s' if n != 1 else ''}"


def _due(f: dict, now: float) -> str:
    at = deadline_of(f)
    return "" if at is None else f", deadline passed {_days(now - at)} ago" if at < now - DAY / 2 else ", deadline today" if at < now + DAY / 2 else f", deadline in {_days(at - now)}"


def _since(f: dict, now: float) -> str:
    days = _days(now - f["first_seen"])
    return days if days == "today" else f"{days} ago"


def finding_link(f: dict) -> str:
    return f"/h/{f['host']}/#{views.rules.anchor('finding', f['rule'], f['key'])}"


def summary(conn, cfg: Config, sources: list, now: float) -> tuple[str, dict[str, dict]]:
    """(the text, mark -> {"title", "url"}). Every list says what it leaves out, and a part that can't be read says that."""
    marks: dict[str, dict] = {}
    out = [f"Summary of a small network by DaemonSight, {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(now))}.", "", "Systems:"]
    hosts = views.hosts_list(conn, cfg)["hosts"]
    for h in hosts:
        found = ", ".join(f"{n} {label.lower()}" for label, _badge, n in h["findings"]) or "no open findings"
        out.append(f"- {h['id']} ({' '.join(str(h.get('os') or h['kind'] or 'Linux').split())}): {h['state']}, last heard from {h['seen']}; {found}")
    if not hosts:
        out.append("- none")

    rank = db.SEVERITY_ORDER
    active = sorted((f for x in db.active_findings_by_host(conn).values() for f in x), key=lambda f: (rank.get(f["severity"], 9), deadline_of(f) or float("inf"), f["first_seen"]))
    groups: dict[tuple, list[dict]] = {}
    left: Counter = Counter()
    for f in active:
        groups.setdefault((f["host"], f["rule"], f["title"]), []).append(f)
    out += ["", "Open findings, in order of importance:"]
    # Thirty images with old packages are one worry, not thirty: a few of a kind are named and the rest counted, so that others are seen too.
    kinds: dict[tuple, list[list[dict]]] = {}
    for g in groups.values():
        kinds.setdefault((g[0]["host"], g[0]["rule"], g[0]["severity"]), []).append(g)
    named = 0
    for (host, _rule, severity), found in kinds.items():
        some = found[:min(ALIKE, FINDINGS - named)]
        for g in some:
            f, named = g[0], named + 1
            marks[f"F{named}"] = {"title": f["title"], "url": finding_link(f)}
            why = " ".join((f["detail"] or "").split())[:160] if severity in ("critical", "high") and f["rule"] not in SAYS_ALL else ""
            out.append(f"- [F{named}] {severity}, {host}: {f['title']}{f' ({len(g)} times)' if len(g) > 1 else ''} (open since {_since(f, now)}{_due(f, now)}){f'. {why}' if why else ''}")
        if some and len(found) > len(some):
            n = len(found) - len(some)
            out.append(f"- and {n} more {severity} one{'s' if n != 1 else ''} of this kind on {host}")
        elif not some:
            left[severity] += len(found)
    if left:
        out.append(f"- and {sum(left.values())} more of other kinds that are not listed here: {', '.join(f'{left[s]} {s}' for s in rank if left[s])}")
    if not groups:
        out.append("- none")
    held = conn.execute("SELECT count(*) FROM findings WHERE resolved_at IS NULL").fetchone()[0] - len(active)
    if held:
        out.append(f"- {held} the owner accepted as known are left out")

    out += ["", "Repeated errors and warnings in the logs, last 24 hours:"]
    if not cfg.logs.enabled:
        out.append("- not known: this hub collects no logs")
    else:
        try:
            names = senders.names(conn, sources)
            end = (int(now) // counts.SLOT + 1) * counts.SLOT
            newest = {r["id"]: r["newest"] for r in conn.execute("SELECT id,newest FROM log_resolved")}
            got = counts.lists(cfg, counts.Want(end - DAY, end), counts.SLOT, 0, now, PROBLEMS, None, newest)
            for n, p in enumerate(got["problems"], 1):
                marks[f"L{n}"] = {"title": p["text"], "url": "/logs?" + urlencode({"p": p["id"]}) + "#means"}
                out.append(f"- [L{n}] {names.get(p['source'], p['source'])}, {p['app'] or 'unknown program'}: {p['text'][:300]} ({p['n']:,} times)")
            if (more := got["problems_total"] - len(got["problems"])) > 0:
                out.append(f"- and {more} more that are not listed here")
            if not got["problems"]:
                out.append("- none")
        except (sqlite3.Error, OSError) as exc:
            log.warning("The chat's summary has no log problems: %s", type(exc).__name__)
            out.append("- not known: the counts could not be read")

    out += ["", "Findings that keep coming back, last 30 days:"]
    month = history.Ask(conn, {"period": "30d"}, now)
    rows = history._again(month, history._findings(conn, month))["rows"][:AGAIN]
    for n, r in enumerate(rows, 1):
        marks[f"R{n}"] = {"title": r["title"], "url": r["url"]}
        out.append(f"- [R{n}] {r['host']}: {r['title']} (opened {r['times']} times, usually for {r['usually']}{', open now' if r['open'] else ''})")
    out += [] if rows else ["- none"]

    week, shown = now - 7 * DAY, {(f["host"], f["rule"], f["key"]) for f in active}
    for what, col in (("New", "first_seen"), ("Cleared", "resolved_at")):
        rows = conn.execute(f"SELECT host,rule,key,title,severity,resolved_at FROM findings WHERE {col}>=? ORDER BY {col} DESC", (week,)).fetchall()     # noqa: S608
        rows = [r for r in rows if r["resolved_at"] is not None or (r["host"], r["rule"], r["key"]) in shown]       # not what the owner accepted
        seen = Counter((r["host"], r["title"], r["severity"]) for r in rows)
        first = sorted(seen, key=lambda k: rank.get(k[2], 9))[:LATELY]
        out += ["", f"{what} findings in the last 7 days: {len(rows)}{', the most severe of them:' if len(seen) > LATELY else ':' if rows else ''}"]
        out += [f"- {sev}, {host}: {title}{f' ({seen[host, title, sev]} times)' if seen[host, title, sev] > 1 else ''}" for host, title, sev in first]
    out += ["", "Not in this summary: single log lines, processor and memory use (page Usage), and what the lists above only count."]
    return "\n".join(out), marks


def add_chat_routes(app: FastAPI, cfg: Config, conn, *, render, require_login, chosen, refuse, known_names, goes_to) -> None:
    desk = app.state.ai
    shelf: dict[str, chat.Talk] = {}                # first messages shown and not sent yet
    now_open: dict[str, chat.Talk] = {}             # the chat, under chat.ABOUT

    def turns() -> list[dict]:
        out = []
        for r in conn.execute("SELECT * FROM ai_answers WHERE about=? ORDER BY id", (chat.ABOUT,)):
            out.append({**dict(r), "answer": json.loads(r["answer"]) if r["answer"] else None, "waiting": r["done_at"] is None, "seconds": round(time.time() - r["asked_at"]),
                        "name": providers.NAMES.get(r["provider"], r["provider"])})
        return out

    def panel(request: Request, error: str | None = None, look: tuple[str, chat.Talk] | None = None, typed: str = "") -> HTMLResponse:
        ai, said, talk = chosen(), turns(), now_open.get(chat.ABOUT)
        stuck = None
        if said and not said[-1]["waiting"]:
            if talk is None:
                stuck = "The hub was restarted since. Start over to ask more."
            elif talk.to != goes_to(ai):
                stuck = "The AI settings changed since this chat began. Start over to ask more."
        return render(request, "partials/chat.html", {
            "error": error, "said": said, "look": {"id": look[0], "text": look[1].text, "title": look[1].title} if look else None, "typed": typed, "stuck": stuck,
            "suggested": SUGGESTED, "longest": chat.LONGEST, "full": chat.FULL, "system": chat.SYSTEM, "left": max(0, ai.daily_limit - ask.used(conn, time.time())),
            "ai": {"on": ai.provider != "off", "ready": providers.ready(ai, cfg.data_dir), "name": providers.NAMES.get(ai.provider, ""), "model": providers.model_of(ai), "cloud": providers.is_cloud(ai),
                   "plain": not providers.is_cloud(ai) and ai.ollama_names}})

    @app.get("/chat", response_class=HTMLResponse)
    async def see(request: Request):
        require_login(request)
        return panel(request)

    def first(ai, question: str, names: list[str]) -> chat.Talk:
        sources = log_views.state(app, cfg)["sources"] if cfg.logs.enabled else []
        text, marks = summary(conn, cfg, sources, time.time())
        plain = not providers.is_cloud(ai) and ai.ollama_names
        hider = Hider(() if plain else names)
        text = chat.compose(text, question)
        return chat.Talk((mask_secrets(text) if plain else hider.hide(text))[:chat.FULL // 2], marks, hider, goes_to(ai), question)

    @app.post("/chat", response_class=HTMLResponse)
    async def say(request: Request, action: str = Form(""), question: str = Form(""), draft: str = Form("")):
        require_login(request)
        if no := refuse(request):
            return no
        ai, said, question = chosen(), turns(), question.replace("\r", "").strip()
        if action == "over":
            if said and said[-1]["waiting"]:
                return panel(request, "Wait for the answer first.")
            ask.forget(conn, chat.ABOUT)
            now_open.clear()
            return panel(request)
        if action not in ("look", "send", "more"):
            return panel(request)
        if not providers.ready(ai, cfg.data_dir):
            return panel(request, "No AI is set up. Choose one under Settings, AI.")
        if said and said[-1]["waiting"]:
            return panel(request)
        if action in ("look", "more") and not 0 < len(question) <= chat.LONGEST:
            return panel(request, f"A question has 1 to {chat.LONGEST:,} characters.", typed=question)
        if action == "look":
            if said:
                return panel(request)                       # another window began a chat
            names, _there = await asyncio.to_thread(known_names)
            talk = await asyncio.to_thread(first, ai, question, names)
            for old in [k for k, t in shelf.items() if t.at < time.time() - SHELF_SECONDS] + list(shelf)[:max(0, len(shelf) - SHELF + 1)]:
                shelf.pop(old, None)
            key = secrets.token_urlsafe(12)
            shelf[key] = talk
            return panel(request, look=(key, talk))
        if action == "send":
            talk = shelf.get(draft)
            if said or talk is None:
                return panel(request, None if said else "This was open for too long, or the hub was restarted. Ask again.")
            if talk.to != goes_to(ai):                      # a text for the owner's own Ollama can have real names in it
                shelf.pop(draft, None)
                return panel(request, "The AI settings changed since this text was made, so it was not sent. Ask again.", typed=talk.title)
            if not 0 < len(question) <= chat.FULL:
                return panel(request, "The text can't be empty.", look=(draft, talk))
            talk.text, text, typed = question, question, ""
        else:
            talk = now_open.get(chat.ABOUT)
            if not said or talk is None or talk.to != goes_to(ai):
                return panel(request)                       # it says why
            typed = mask_secrets(question) if ai.provider == "ollama" and ai.ollama_names and not providers.is_cloud(ai) else talk.hider.hide(question)
            text = chat.more(talk, typed)
            if len(text) > chat.FULL:
                return panel(request, "This chat has become too long to send. Start over to ask more.", typed=question)

        def read(answer: str) -> dict:
            got = chat.parse(answer)
            talk.turns.append((typed, chat.as_text(got)))
            return chat.shown(got, talk)
        try:
            desk.send(ai, chat.ABOUT, talk.title if action == "send" else question, text, str(request.session.get("user") or "admin"), talk.hider,
                      system=chat.SYSTEM, schema=chat.SCHEMA, read=read)
        except providers.Failed as exc:
            return panel(request, str(exc), look=(draft, talk) if action == "send" else None, typed=question if action == "more" else "")
        shelf.pop(draft, None)
        now_open[chat.ABOUT] = talk
        return panel(request)
