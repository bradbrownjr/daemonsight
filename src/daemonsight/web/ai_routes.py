"""The Ask AI page: the documented guidance first, the exact text of a question before it is sent, and the answer."""

from __future__ import annotations

import asyncio
import re
import secrets
import time
from dataclasses import replace
from urllib.parse import quote_plus, urlencode

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from .. import db, guidance, settings
from ..ai import ask, keys, providers
from ..ai.private import Hider
from ..collector.sources.docker import mask_secrets
from ..config import Config
from ..logs import counts, guide, senders, store
from ..remote import devices

SYSTEMS = {"unraid": "Unraid", "opnsense": "OPNsense firewall", "unifi": "UniFi Network controller", "github": "GitHub repositories"}
DRAFTS, DRAFT_SECONDS = 50, 6 * 3600        # questions shown and not sent yet: what their words stand for is kept in memory only


def about_problem(key: str) -> str:
    return f"problem:{key}"


def about_finding(host: str, rule: str, key: str) -> str:
    return f"finding:{host}|{rule}|{key}"


def problem_url(key: str) -> str:
    return "/ask?" + urlencode({"p": key})


def finding_url(host: str, rule: str, key: str) -> str:
    return "/ask?" + urlencode({"host": host, "rule": rule, "key": key})


def add_ai_routes(app: FastAPI, cfg: Config, conn, *, render, require_login, flash, net=None) -> None:
    app.state.ai = desk = ask.Desk(cfg.data_dir, conn, net)
    ask.interrupted(conn, time.time())
    drafts: dict[str, tuple[str, Hider, float, tuple]] = {}      # what it is about, its hidden words, when, and whom the page named

    def chosen():
        return settings.effective(cfg, conn).ai

    def refuse(request: Request):
        return PlainTextResponse("cross-site request refused", status_code=403) if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none") else None

    def subject(p: str, host: str, rule: str, key: str) -> dict:
        """What the question is about, from the ids in the address. 404 when it isn't there (any more)."""
        if p:
            found = counts.problem_named(cfg, p) if cfg.logs.enabled and re.fullmatch(r"[0-9a-f]{12}", p) else None
            if found is None:
                raise HTTPException(404, "That problem is no longer in the logs.")
            return {"about": about_problem(p), "url": problem_url(p), "ids": {"p": p}, "problem": found}
        row = conn.execute("SELECT * FROM findings WHERE host=? AND rule=? AND key=? ORDER BY resolved_at IS NOT NULL, id DESC LIMIT 1", (host, rule, key)).fetchone()
        if row is None:
            raise HTTPException(404, "That finding is not kept any more.")
        return {"about": about_finding(host, rule, key), "url": finding_url(host, rule, key), "ids": {"host": host, "rule": rule, "key": key}, "finding": dict(row)}

    def known_names() -> tuple[list[str], dict]:
        """The owner's names of systems, devices, accounts and repositories, and the devices by address."""
        from . import log_views
        there = devices.known(conn)
        out = [r["id"] for r in conn.execute("SELECT id FROM hosts UNION SELECT host FROM findings")] + [x for d in there.values() for x in (d["name"], d["note"])] + log_views._people(conn)
        for r in conn.execute("SELECT id, repos FROM remotes"):
            out += [r["id"], *(x for repo in re.findall(r"[\w.-]+/[\w.-]+", r["repos"] or "") for x in (repo, *repo.split("/")))]
        if cfg.logs.enabled:
            out += list(senders.names(conn, log_views.state(app, cfg)["sources"]))
        return out, there

    def system_of(host: str) -> str:
        row = conn.execute("SELECT kind FROM hosts WHERE id=?", (host,)).fetchone()
        if row and row["kind"]:
            return SYSTEMS.get(row["kind"], row["kind"])
        snap = db.get_snapshot(conn, host, "system") if row else None
        return f"Linux server, {snap.data['os']}" if snap and snap.data and snap.data.get("os") else ""

    def newest_lines(found: dict) -> list[str]:
        want = counts.Want(found["last"] - 86400, found["last"] + 1, sources=(found["source"],), app=found["app"], problem=found["id"], said=found["text"])
        got = store.search(cfg.logs_dir, since=want.start, until=want.end, limit=3, **want.search())
        return list(dict.fromkeys(r["msg"] for r in got["rows"]))

    def describe(s: dict, there: dict) -> None:
        """Title, documented guidance and question of a subject."""
        if x := s.get("problem"):
            from . import log_views
            system = senders.names(conn, log_views.state(app, cfg)["sources"]).get(x["source"], x["source"])
            s.update(title=devices.in_text(x["text"], there), where=" · ".join(filter(None, (system, x["app"]))), back="/logs?" + urlencode({"p": x["id"]}) + "#means",
                     help=guide.find(x["app"], x["text"], x["detail"], there))
            s["text"] = ask.compose("repeated log problem", [("System", system_of(system)), ("Program", x["app"]), ("Message", x["text"]), ("Reason given", x["detail"])],
                                    s["help"], newest_lines(x))
        else:
            f = s["finding"]
            steps = [x.strip() for x in (f["howto"] or "").split("\n") if x.strip()] or guidance.steps(f["rule"], f["key"], f["title"])
            s.update(title=f["title"], where=f["host"], back=f"/h/{f['host']}/#findings", help={"what": None, "steps": steps} if steps else None)
            s["text"] = ask.compose("security or health finding of a monitoring program", [
                ("System", system_of(f["host"])), ("Finding", f["title"]), ("Severity", f["severity"]), ("Details", f["detail"]),
                ("Command it suggests", (f["fix"] or "").replace("\n", " ; ")), ("Open", "no, it has cleared" if f["resolved_at"] else "yes")], s["help"])

    def shown_answer(about: str) -> dict | None:
        a = ask.latest(conn, about)
        if a is None:
            return None
        at = a["done_at"] or a["asked_at"]
        if a["answer"]:
            a["read"] = [{"text": r, "url": "https://duckduckgo.com/?q=" + quote_plus(r)} for r in a["answer"]["read"]]
        return {**a, "name": providers.NAMES.get(a["provider"], a["provider"]), "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)),
                "when": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(at)), "waiting": a["done_at"] is None, "seconds": round(time.time() - a["asked_at"])}

    def goes_to(ai) -> tuple:
        return ai.provider, providers.model_of(ai), ai.ollama_url if ai.provider == "ollama" else ""

    @app.get("/ask", response_class=HTMLResponse)
    async def ask_page(request: Request, p: str = "", host: str = "", rule: str = "", key: str = ""):
        require_login(request)
        ai, s = chosen(), subject(p, host, rule, key)
        names, there = await asyncio.to_thread(known_names)
        await asyncio.to_thread(describe, s, there)
        s["answer"] = shown_answer(s["about"])
        cloud = providers.is_cloud(ai)
        plain = not cloud and ai.ollama_names
        hider = Hider(() if plain else names)
        draft = secrets.token_urlsafe(12)
        s["text"] = mask_secrets(s["text"]) if plain else hider.hide(s["text"])
        for old in [k for k, d in drafts.items() if d[2] < time.time() - DRAFT_SECONDS] + list(drafts)[:max(0, len(drafts) - DRAFTS + 1)]:
            drafts.pop(old, None)
        drafts[draft] = (s["about"], hider, time.time(), goes_to(ai))
        left = max(0, ai.daily_limit - ask.used(conn, time.time()))
        return render(request, "ask.html", {"page": "ask", "v": {"host": None, "no_filter": True}, "s": s, "draft": draft, "system": ask.SYSTEM, "longest": ask.LONGEST, "left": left, "plain": plain,
                                            "ai": {"on": ai.provider != "off", "name": providers.NAMES.get(ai.provider, ""), "model": providers.model_of(ai), "cloud": cloud,
                                                   "ready": providers.ready(ai, cfg.data_dir)}})

    @app.get("/ask/answer", response_class=HTMLResponse)
    async def answer_only(request: Request, p: str = "", host: str = "", rule: str = "", key: str = ""):
        """The answer by itself, for the page to ask for until it is there."""
        require_login(request)
        about = about_problem(p) if p else about_finding(host, rule, key)
        ids = {"p": p} if p else {"host": host, "rule": rule, "key": key}
        got = shown_answer(about)
        out = render(request, "partials/ask_answer.html", {"s": {"answer": got, "ids": ids}})
        if request.headers.get("HX-Request") and not (got and got["waiting"]):
            out.headers["HX-Refresh"] = "true"          # it is there: the rest of the page changes with it
        return out

    @app.post("/ask")
    async def send(request: Request, p: str = Form(""), host: str = Form(""), rule: str = Form(""), key: str = Form(""), draft: str = Form(""), question: str = Form(""), action: str = Form("")):
        require_login(request)
        if no := refuse(request):
            return no
        ai, s = chosen(), subject(p, host, rule, key)
        to = RedirectResponse(s["url"] + "#answer", status_code=303)
        if action == "forget":
            flash(request, "The answer is deleted." if ask.forget(conn, s["about"]) else "There was no answer to delete.")
            return RedirectResponse(s["url"], status_code=303)
        question = question.replace("\r", "").strip()
        about, hider, _at, named = drafts.get(draft, (None, None, 0, None))
        if action != "send" or about != s["about"]:
            flash(request, "This question was open for too long, or the hub was restarted. Look at it again, then send it.", error=True)
        elif not question or len(question) > ask.LONGEST:
            flash(request, f"The question has to have 1 to {ask.LONGEST:,} characters.", error=True)
        elif ai.provider == "off":
            flash(request, "AI is turned off in Settings.", error=True)
        elif named != goes_to(ai):          # a question for the owner's own Ollama can have real names in it
            flash(request, "The AI settings changed since this question was opened, so it was not sent. Look at it again, then send it.", error=True)
        else:
            title = s["problem"]["text"] if "problem" in s else s["finding"]["title"]
            try:
                desk.send(ai, s["about"], title, question, str(request.session.get("user") or "admin"), hider)
                drafts.pop(draft, None)
            except providers.Failed as exc:
                flash(request, str(exc), error=True)
        return to

    @app.post("/settings/ai-key")
    async def key_or_test(request: Request):
        """Test or remove a key, or test Ollama. A test uses what is typed in the form, saved or not."""
        require_login(request)
        if no := refuse(request):
            return no
        form = await request.form()
        action, _, provider = str(form.get("action") or "").partition("-")
        back = RedirectResponse("/settings/ai", status_code=303)
        if provider not in providers.NAMES or action not in ("test", "remove"):
            raise HTTPException(400, "unknown action")
        by, ai = str(request.session.get("user") or "admin"), chosen()
        if action == "remove":
            if provider == ai.provider:
                flash(request, f"{providers.NAMES[provider]} is the chosen provider. Choose another one or Off, and save, before you remove its key.", error=True)
            elif provider in keys.NAMES and keys.delete(cfg.data_dir, provider):
                db.add_event(conn, db.HUB_HOST, time.time(), "setting", f"{providers.NAMES[provider]} API key removed", detail=f"by {by}")
                flash(request, f"{providers.NAMES[provider]} API key removed. The file is deleted.")
            else:
                flash(request, "No key was saved.", error=True)
            return back
        typed = {}
        try:
            for f in settings.FIELDS:
                if f.group == "ai" and f.key in form:
                    typed[f.attr] = settings.parse(f, form[f.key])
            ai = replace(ai, **typed)
            text = str(form.get(f"ai_key_{provider}") or "").strip()
            key = None if provider == "ollama" else keys.clean(text) if text else keys.read(cfg.data_dir, provider)
            if provider != "ollama" and not key:
                raise ValueError("Paste a key to test, or save one first.")
            said = await providers.test(ai, provider, key, desk.net)
        except (ValueError, providers.Failed) as exc:           # settings.Invalid is a ValueError
            flash(request, str(exc), error=True)
            return back
        # The page is loaded again, without what was typed.
        unsaved = text or any(v != getattr(chosen(), k) for k, v in typed.items())
        flash(request, said + (" Nothing is saved yet: enter it again and press Save AI." if unsaved else ""))
        return back

    from .chat_routes import add_chat_routes
    add_chat_routes(app, cfg, conn, render=render, require_login=require_login, chosen=chosen, refuse=refuse, known_names=known_names, goes_to=goes_to)
