"""Asking an AI: what is hidden, what each provider is sent, what comes back, the page, the settings and the keys."""

import json
import re
import time
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import httpx
import httpx2
import pytest
from fastapi.testclient import TestClient

from daemonsight import backup, db, settings
from daemonsight.ai import ask, keys, providers
from daemonsight.ai.private import Hider
from daemonsight.config import AiConfig, load
from daemonsight.logs import counts
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)
from .test_logs_web import FW, NOW, cfg, conn, line, write  # noqa: F401 (fixtures)

KEY = "sk-test-0123456789abcdefghij"
CROSS = {"Sec-Fetch-Site": "cross-site"}
GOOD = {"meaning": "The program behind SITE_1 is not running.", "steps": ["1. Look: docker ps -a", "Start it"], "unsure": "Whether the port changed.", "read": ["Caddy, reverse_proxy", "SITE_1 manual"]}


# --- hiding private details -------------------------------------------------------------------------------------------------------

NAMES = ["attic-pi", "maples-laptop", "Living Room TV", "caddy", "root", "sam"]


@pytest.mark.parametrize("text, want", [
    ("photos.example.com answered 502 (dial tcp 192.168.1.20:8443: connect: connection refused)", "SITE_1 answered 502 (dial tcp LOCAL_ADDRESS_1:8443: connect: connection refused)"),
    ("https://photos.example.com/api?token=abc&x=1 failed, see /home/jane/.config/app.conf", "https://SITE_1/api?... failed, see /home/ACCOUNT_1/.config/app.conf"),
    ("Failed password for invalid user maple from 8.8.4.4 port 4022 ssh2", "Failed password for invalid user ACCOUNT_1 from INTERNET_ADDRESS_1 port 4022 ssh2"),
    ("Failed password for root from fd00::5 port 22", "Failed password for root from LOCAL_ADDRESS_1 port 22"),
    ("jane : TTY=pts/0 ; COMMAND=/usr/bin/id; bye jane", "ACCOUNT_1 : TTY=pts/0 ; COMMAND=/usr/bin/id; bye ACCOUNT_1"),
    ("container 4f5e6d7c8b9a on Attic-Pi: password=hunter2 mac aa:bb:cc:dd:ee:ff mail jo@example.org", "container ID_1 on NAME_1: password=*** mac HARDWARE_ADDRESS_1 mail EMAIL_1"),
    ("lease for maples-laptop, maples, attic", "lease for NAME_1, NAME_2, NAME_3"),
])
def test_private_details_are_replaced(text, want):
    assert Hider(NAMES).hide(text) == want


@pytest.mark.parametrize("text", [
    "caddy.service: Main process exited, code=exited, status=1/FAILURE at 12:30:45", "listening on [::]:80, 0.0.0.0:80 and 127.0.0.1:53",
    'Get "https://acme-v02.api.letsencrypt.org/directory" in reverseproxy.go:123: i/o timeout', "session opened for user root(uid=0) by (uid=0)",
    "user not found; login failed; Python 3.13.5 nginx/1.26.3 std::string", "error, dev sda, sector 12345678"])
def test_what_explains_the_message_stays(text):
    assert Hider(NAMES).hide(text) == text


def test_a_name_that_is_one_of_the_words_put_in_doesnt_change_them():
    h = Hider(["site-tools", "local", "maple", "address-book", "hardware"])
    text = h.hide("photos.example.com at 10.0.0.7, aa:bb:cc:dd:ee:ff, hardware of maple")
    assert text == "SITE_1 at LOCAL_ADDRESS_1, HARDWARE_ADDRESS_1, NAME_1 of NAME_2"
    assert h.show(text) == "photos.example.com at 10.0.0.7, aa:bb:cc:dd:ee:ff, hardware of maple"


def test_the_same_thing_is_the_same_word_and_the_answer_gets_it_back():
    h = Hider(["photos"])
    text = h.hide("photos.example.com, photos and PHOTOS.example.com at 10.0.0.7, 10.0.0.8, 10.0.0.7")
    assert text == "SITE_1, NAME_1 and SITE_1 at LOCAL_ADDRESS_1, LOCAL_ADDRESS_2, LOCAL_ADDRESS_1"
    assert h.show("SITE_1 on LOCAL_ADDRESS_2, not SITE_9") == "photos.example.com on 10.0.0.8, not SITE_9"


# --- what comes back --------------------------------------------------------------------------------------------------------------

def test_an_answer_is_checked_and_cleaned():
    h = Hider()
    h.hide("photos.example.com is down")
    got = ask.parse("```json\n" + json.dumps({**GOOD, "meaning": "SITE_1\u202e is\x1b[31m\ndown"}) + "\n```", h)
    assert got["meaning"] == "photos.example.com is [31m down"
    assert got["steps"] == ["Look: docker ps -a", "Start it"] and got["read"] == ["Caddy, reverse_proxy"]      # not the one with a hidden name
    assert ask.parse("It means nothing bad.") == {"meaning": "It means nothing bad.", "steps": [], "unsure": "", "read": []}
    assert ask.parse(json.dumps({"meaning": "x", "steps": "rm -rf /", "unsure": 5})) == {"meaning": "x", "steps": [], "unsure": "", "read": []}


@pytest.mark.parametrize("text", ["", "  ", '{"meaning": "cut of', "[]", '{"meaning": ""}', '{"steps": ["x"]}', "null"])
def test_no_usable_answer_is_an_error(text):
    with pytest.raises(providers.Failed):
        ask.parse(text)


# --- the providers ----------------------------------------------------------------------------------------------------------------

class Fake:
    """Answers for every provider, and what was sent to it."""

    def __init__(self, status=200, body=None, says=GOOD):
        self.status, self.body, self.says, self.sent = status, body, says, []

    def _answer(self, url: str) -> dict:
        text = json.dumps(self.says)
        if "anthropic" in url:
            return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "stop_reason": "end_turn", "stop_sequence": None,
                    "content": [{"type": "thinking", "thinking": "", "signature": "s"}, {"type": "text", "text": text}], "usage": {"input_tokens": 900, "output_tokens": 300}}
        if "openai" in url:
            return {"model": "gpt-6.2-sol", "status": "completed", "output": [{"type": "reasoning"}, {"type": "message", "content": [{"type": "output_text", "text": text}]}],
                    "usage": {"input_tokens": 900, "output_tokens": 300}}
        if "googleapis" in url:
            return {"modelVersion": "gemini-helium", "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "hm", "thought": True}, {"text": text}]}}],
                    "usageMetadata": {"promptTokenCount": 900, "candidatesTokenCount": 200, "thoughtsTokenCount": 100}}
        if url.endswith("/api/version"):
            return {"version": "0.40.26"}
        if url.endswith("/api/show"):
            return {"capabilities": ["completion", "thinking"]}
        return {"model": "qwen3.5:9b", "message": {"content": text, "thinking": "hm"}, "done_reason": "stop", "prompt_eval_count": 900, "eval_count": 300}

    def _handle(self, lib):
        def go(request):
            self.sent.append((request.method, str(request.url), dict(request.headers), json.loads(request.content) if request.content else None))
            return lib.Response(self.status, json=self.body if self.body is not None else self._answer(str(request.url)))
        return go

    def net(self) -> providers.Net:
        return providers.Net(httpx.MockTransport(self._handle(httpx)), lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(self._handle(httpx2))))


def an(provider, **kw) -> AiConfig:
    return replace(AiConfig(provider=provider, ollama_url="http://192.0.2.20:11434"), **kw)


async def put(tmp_path, ai, fake):
    if ai.provider in keys.NAMES:
        keys.write(tmp_path, ai.provider, KEY)
    return await providers.ask(ai, tmp_path, "Be careful.", "What is this?", ask.SCHEMA, fake.net())


@pytest.mark.parametrize("provider, url, header", [
    ("claude", "https://api.anthropic.com/v1/messages", ("authorization", f"Bearer {KEY}")), ("openai", "https://api.openai.com/v1/responses", ("authorization", f"Bearer {KEY}")),
    ("gemini", "https://generativelanguage.googleapis.com/v1beta/models/gemini-helium:generateContent", ("x-goog-api-key", KEY)), ("ollama", "http://192.0.2.20:11434/api/chat", None)])
async def test_each_provider_gets_the_question_and_its_answer_is_read(tmp_path, monkeypatch, provider, url, header):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://elsewhere.example.com")
    fake = Fake()
    got = await put(tmp_path, an(provider), fake)
    assert ask.parse(got.text)["meaning"] == GOOD["meaning"] and (got.tokens_in, got.tokens_out) == (900, 300)
    (method, where, headers, body), = fake.sent
    assert (method, where) == ("POST", url) and "What is this?" in json.dumps(body) and "Be careful." in json.dumps(body)
    if header:
        assert headers[header[0]] == header[1] and KEY not in where and KEY not in json.dumps(body)


async def test_the_settings_of_each_request(tmp_path):
    async def body(ai):
        fake = Fake()
        await put(tmp_path, ai, fake)
        return fake.sent[0][3]
    claude = await body(an("claude"))
    assert claude["fallbacks"] == "default" and claude["output_config"]["format"]["type"] == "json_schema" and "tools" not in claude and "temperature" not in claude
    haiku = await body(an("claude", claude_model="claude-haiku-5-5"))
    assert "fallbacks" not in haiku and haiku["output_config"]["effort"] == "medium"
    gpt = await body(an("openai"))
    assert gpt["store"] is False and gpt["text"]["format"]["strict"] is True and gpt["reasoning"] == {"effort": "medium"}
    assert "reasoning" not in await body(an("openai", openai_model="gpt-4.1"))
    local = await body(an("ollama"))
    assert "think" not in local and local["options"] == {"num_ctx": 16384} and local["keep_alive"] == "5m" and local["stream"] is False
    assert (await body(an("ollama", ollama_thinking="off")))["think"] is False and (await body(an("ollama", ollama_thinking="on")))["think"] is True


ERR = {"error": {"message": f"Bad key {KEY}", "code": "invalid_api_key"}}


@pytest.mark.parametrize("provider, status, body, says", [
    ("openai", 401, ERR, "refused the API key"), ("openai", 429, {"error": {"code": "credit_balance_exhausted", "message": "x"}}, "no credit left"),
    ("openai", 429, {"error": {"code": "rate_limit_exceeded", "message": "x"}}, "too many requests"), ("openai", 404, {"error": {"code": "model_not_found"}}, "doesn't know this model"),
    ("openai", 200, {"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}, "output": []}, "cut off"),
    ("openai", 200, {"status": "completed", "output": [{"type": "message", "content": [{"type": "refusal", "refusal": "no"}]}]}, "declined"),
    ("gemini", 400, {"error": {"message": "API key not valid.", "details": [{"reason": "API_KEY_INVALID"}]}}, "refused the API key"), ("gemini", 402, {"error": {"message": "x"}}, "no credit left"),
    ("gemini", 200, {"promptFeedback": {"blockReason": "SAFETY"}}, "declined"), ("gemini", 200, {"candidates": [{"finishReason": "MAX_TOKENS"}]}, "cut off"),
    ("claude", 401, {"type": "error", "error": {"type": "authentication_error", "message": f"invalid {KEY}"}}, "refused the API key"),
    ("claude", 400, {"type": "error", "error": {"type": "invalid_request_error", "message": "Your credit balance is too low to access the Anthropic API."}}, "no credit left"),
    ("claude", 404, {"type": "error", "error": {"type": "not_found_error", "message": "model: x"}}, "doesn't know this model"),
    ("claude", 200, {"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "stop_reason": "refusal", "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}, "declined"),
    ("claude", 200, {"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "stop_reason": "schema_enforcement_failed", "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}, "form"),
    ("ollama", 404, {"error": "model 'qwen3.5:9b' not found"}, "ollama pull qwen3.5:9b"), ("ollama", 400, {"error": '"x" does not support thinking'}, "can't think"),
    ("ollama", 200, {"message": {"content": ""}, "done_reason": "length"}, "context is too small"), ("ollama", 200, [], "something other than an answer"),
])
async def test_every_failure_says_why_and_never_shows_the_key(tmp_path, provider, status, body, says):
    with pytest.raises(providers.Failed) as exc:
        await put(tmp_path, an(provider), Fake(status, body))
    assert says in str(exc.value) and KEY not in str(exc.value)


async def test_no_key_no_address_and_nobody_there(tmp_path):
    for ai, says in ((an("claude"), "No Claude API key"), (an("ollama", ollama_url=""), "No address"), (an("off"), "No AI provider")):
        with pytest.raises(providers.Failed, match=says):
            await providers.ask(ai, tmp_path, "", "", ask.SCHEMA, Fake().net())

    def down(request):
        raise httpx.ConnectError("no")
    with pytest.raises(providers.Failed, match="Could not reach Ollama"):
        await providers.ask(an("ollama"), tmp_path, "", "", ask.SCHEMA, providers.Net(httpx.MockTransport(down)))


async def test_the_test_button(tmp_path):
    for p in ("claude", "openai", "gemini"):
        fake = Fake(body={"id": getattr(AiConfig(), f"{p}_model"), "type": "model", "display_name": "x", "created_at": "2026-12-01T00:00:00Z"})
        assert "accepted the key" in await providers.test(an(p), p, KEY, fake.net())
        assert fake.sent[0][0] == "GET" and KEY not in fake.sent[0][1]
    assert "0.40.26 answers and has the model" in await providers.test(an("ollama"), "ollama", None, Fake().net())
    old = Fake(body={"version": "0.16.2", "capabilities": ["completion"]})
    assert "This version is old" in (said := await providers.test(an("ollama", ollama_thinking="on"), "ollama", None, old.net())) and "can't think" in said


@pytest.mark.parametrize("raw, want", [("192.0.2.20:11434", "http://192.0.2.20:11434"), ("http://attic-pi:11434/", "http://attic-pi:11434"), ("https://ollama.example.com", "https://ollama.example.com"), ("", ""),
                                       ("http://8.8.8.8:11434", None), ("ftp://x", None), ("http://u:p@192.0.2.20", None), ("http://192.0.2.20/?a=1", None), ("http://", None), ("http://a b", None)])
def test_ollamas_address(raw, want):
    if want is None:
        with pytest.raises(ValueError):
            providers.clean_server(raw)
    else:
        assert providers.clean_server(raw) == want


def test_a_model_in_ollamas_cloud_counts_as_outside():
    assert not providers.is_cloud(an("ollama")) and providers.is_cloud(an("ollama", ollama_model="gpt-oss:120b-cloud")) and providers.is_cloud(an("claude"))


# --- keys, config, database -------------------------------------------------------------------------------------------------------

def test_keys_are_private_files_and_part_of_a_backup(hub_cfg, tmp_path):  # noqa: F811
    db.connect_writer(hub_cfg.db_path).close()
    keys.write(hub_cfg.data_dir, "claude", f"  {KEY}\n")
    f = keys.path(hub_cfg.data_dir, "claude")
    assert keys.read(hub_cfg.data_dir, "claude") == KEY and f.stat().st_mode & 0o777 == 0o600 and f.parent.stat().st_mode & 0o777 == 0o700
    conf = tmp_path / "config.toml"
    conf.write_text("")
    made = backup.create(hub_cfg, conf, tmp_path / "b")
    assert "ai/claude.key" in backup.inspect(made)["files"]
    assert keys.delete(hub_cfg.data_dir, "claude") and keys.read(hub_cfg.data_dir, "claude") is None and not keys.delete(hub_cfg.data_dir, "claude")
    backup.restore(hub_cfg, made, conf)
    assert keys.read(hub_cfg.data_dir, "claude") == KEY and f.stat().st_mode & 0o777 == 0o600
    for bad in ("short", "has a space in the middle", "x" * 500, "naïve-key-0123456789"):
        with pytest.raises(ValueError):
            keys.write(hub_cfg.data_dir, "claude", bad)
    with pytest.raises(ValueError):
        keys.path(hub_cfg.data_dir, "../secret")


def test_an_unknown_provider_in_the_config_file_is_off(tmp_path):
    (tmp_path / "c.toml").write_text('[ai]\nprovider = "skynet"\n')
    assert load(tmp_path / "c.toml").ai.provider == "off"


def test_a_database_of_version_18_gets_the_table(tmp_path):
    with closing(db.connect_writer(tmp_path / "state.db")) as c:
        c.executescript("DROP TABLE ai_answers; PRAGMA user_version=18")
    with closing(db.connect_writer(tmp_path / "state.db")) as c:
        assert ask.used(c, time.time()) == 0 and c.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION


# --- the pages --------------------------------------------------------------------------------------------------------------------

@pytest.fixture
def fake():
    return Fake()


@pytest.fixture
def c(cfg, conn, fake):  # noqa: F811
    with TestClient(create_app(cfg, ai_net=fake.net()), follow_redirects=False) as client:
        client.post("/login", data={"password": PASSWORD, "next": "/"})
        yield client


def turn_on(cfg, conn, **kw):  # noqa: F811
    keys.write(cfg.data_dir, "claude", KEY)
    settings.save(conn, cfg, {"ai.provider": "claude", **{f"ai.{k}": v for k, v in kw.items()}}, "admin")


def problem(cfg) -> str:  # noqa: F811
    msg = json.dumps({"level": "error", "logger": "http.log.error", "msg": "dial tcp 192.0.2.9:8443: connect: connection refused", "status": 502, "request": {"host": "photos.example.com", "uri": "/"}})
    write(cfg, *(line(msg, NOW - 600 + n, pri=11) for n in range(4)))
    counts.scan(cfg, time.time())
    with closing(counts.store._reader(counts._path(cfg))) as db_:
        return db_.execute("SELECT id FROM problem_name ORDER BY last DESC").fetchone()[0]


def wait(c, url):
    for _ in range(100):
        html = c.get(url.replace("/ask?", "/ask/answer?")).text
        if "Waiting for" not in html:
            return html
        time.sleep(.02)
    raise AssertionError("no answer")


def fields(html) -> dict:
    form = html.split('id="question"')[1]
    from html import unescape
    return {**{k: unescape(v) for k, v in re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', form)}, "question": unescape(re.search(r"<textarea[^>]*>(.*?)</textarea>", form, re.S)[1])}


def test_off_there_is_no_button_and_nothing_is_sent(c, cfg, fake):  # noqa: F811
    p = problem(cfg)
    assert "Ask AI" not in c.get("/logs?period=24h").text
    page = c.get(f"/ask?p={p}").text
    assert "AI is off" in page and "<textarea" not in page
    assert c.post("/ask", data={"p": p, "action": "send", "question": "x"}).status_code == 303
    assert not fake.sent


def test_a_problem_from_the_button_to_the_answer(c, cfg, conn, fake):  # noqa: F811
    p = problem(cfg)
    turn_on(cfg, conn)
    logs = c.get("/logs?period=24h").text
    assert f'href="/ask?p={p}"' in logs and logs.index("What to do") < logs.index("Ask AI</a>")
    page = c.get(f"/ask?p={p}").text
    assert page.index("Documented guidance") < page.index("Your question") and "photos.example.com" in page.split('id="question"')[0]
    form = fields(page)
    assert "photos.example.com" not in form["question"] and "192.0.2.9" not in form["question"] and "SITE_1" in form["question"] and "Guidance the owner already has" in form["question"]
    assert not fake.sent                                             # looking sends nothing
    r = c.post("/ask", data={**form, "question": form["question"] + "\nIt began today.", "action": "send"})
    assert r.headers["location"] == f"/ask?p={p}#answer"
    html = wait(c, f"/ask?p={p}")
    assert "photos.example.com is not running" in html.replace("The program behind ", "") and "Not checked" in html and "duckduckgo.com/?q=Caddy%2C+reverse_proxy" in html and "SITE_1 manual" not in html
    assert len(fake.sent) == 1 and "It began today." in json.dumps(fake.sent[0][3])
    assert "Show the AI answer" in c.get("/logs?period=24h").text
    row = conn.execute("SELECT * FROM ai_answers").fetchone()
    assert KEY not in json.dumps(dict(row)) and row["asked_by"] and row["tokens_in"] == 900
    c.post("/ask", data={"p": p, "action": "forget"})
    assert "AI answer" not in c.get(f"/ask?p={p}").text and ask.used(conn, time.time()) == 1      # still counts for the limit
    assert not [r for r in conn.execute("SELECT question, answer FROM ai_answers") if r["question"] or r["answer"]]


def test_a_finding(c, cfg, conn, fake):  # noqa: F811
    turn_on(cfg, conn)
    conn.execute("INSERT INTO findings (host,rule,key,severity,title,detail,first_seen,last_seen) VALUES ('web1','unit.failed','x.service','high','x.service failed on web1','Since <b>today</b>',?,?)", (NOW, NOW))
    assert "/ask?host=web1&amp;rule=unit.failed&amp;key=x.service" in c.get("/h/web1/").text
    assert "/ask?host=web1&amp;rule=unit.failed&amp;key=x.service" in c.get(f"/history?f={conn.execute('SELECT id FROM findings').fetchone()[0]}").text
    page = c.get("/ask?host=web1&rule=unit.failed&key=x.service").text
    form = fields(page)
    assert "x.service failed on NAME_1" in form["question"] and "<b>today" not in page
    c.post("/ask", data={**form, "action": "send"})
    assert "AI answer" in wait(c, "/ask?host=web1&rule=unit.failed&key=x.service")
    assert c.get("/ask?host=web1&rule=unit.failed&key=nope").status_code == 404 and c.get("/ask?p=zzz").status_code == 404


def test_a_failure_is_shown_and_the_limit_holds(c, cfg, conn, fake):  # noqa: F811
    p = problem(cfg)
    turn_on(cfg, conn, daily_limit=2)
    fake.status, fake.body = 401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}}
    for _ in range(2):
        c.post("/ask", data={**fields(c.get(f"/ask?p={p}").text), "action": "send"})
        assert "No answer." in (html := wait(c, f"/ask?p={p}")) and "refused the API key" in html
    page = c.get(f"/ask?p={p}").text
    assert "0 questions left" in page
    c.post("/ask", data={**fields(page), "action": "send"})
    assert "The limit of 2 questions" in c.get(f"/ask?p={p}").text and len(fake.sent) == 2


def test_a_question_needs_the_page_it_was_shown_on(c, cfg, conn, fake):  # noqa: F811
    p = problem(cfg)
    turn_on(cfg, conn)
    form = fields(c.get(f"/ask?p={p}").text)
    c.post("/ask", data={**form, "draft": "made-up", "action": "send"})
    assert "open for too long" in c.get(f"/ask?p={p}").text
    c.post("/ask", data={**form, "question": "x" * 12001, "action": "send"})
    assert not fake.sent
    assert c.post("/ask", data={**form, "action": "send"}, headers=CROSS).status_code == 403
    assert c.post("/settings/ai-key", data={"action": "remove-claude"}, headers=CROSS).status_code == 403
    c.get("/logout"), c.post("/logout")
    c.cookies.clear()
    for r in (c.get(f"/ask?p={p}"), c.get(f"/ask/answer?p={p}"), c.post("/ask", data=form), c.post("/settings/ai-key", data={"action": "test-claude"})):
        assert r.status_code == 303 and "/login" in r.headers["location"]
    assert not fake.sent


def test_names_go_to_ollama_only_when_allowed_and_never_to_its_cloud(c, cfg, conn):  # noqa: F811
    p = problem(cfg)
    settings.save(conn, cfg, {"ai.provider": "ollama", "ai.ollama_url": "http://192.0.2.20:11434"}, "admin")
    assert "photos.example.com" not in fields(c.get(f"/ask?p={p}").text)["question"]
    settings.save(conn, cfg, {"ai.ollama_names": True}, "admin")
    assert "photos.example.com" in fields(c.get(f"/ask?p={p}").text)["question"]
    settings.save(conn, cfg, {"ai.ollama_model": "gpt-oss:120b-cloud"}, "admin")
    assert "photos.example.com" not in fields(c.get(f"/ask?p={p}").text)["question"]


def test_a_question_goes_only_where_its_page_said(c, cfg, conn, fake):  # noqa: F811
    p = problem(cfg)
    turn_on(cfg, conn, provider="ollama", ollama_url="http://192.0.2.20:11434", ollama_names=True)
    form = fields(c.get(f"/ask?p={p}").text)
    assert "photos.example.com" in form["question"]
    for change in ({"ai.provider": "claude"}, {"ai.provider": "ollama", "ai.ollama_model": "gpt-oss:120b-cloud"}, {"ai.ollama_model": "qwen3.5:9b", "ai.ollama_url": "http://192.0.2.21:11434"}):
        settings.save(conn, cfg, change, "admin")
        assert "so it was not sent" in c.post("/ask", data={**form, "action": "send"}).text or "so it was not sent" in c.get(f"/ask?p={p}").text
    assert not fake.sent and not conn.execute("SELECT count(*) FROM ai_answers").fetchone()[0]


def test_a_question_the_hub_was_stopped_during(cfg, conn):  # noqa: F811
    conn.execute("INSERT INTO ai_answers (about,title,provider,model,question,asked_at,asked_by) VALUES ('problem:x','t','claude','m','q',?,'admin')", (NOW,))
    create_app(cfg)
    assert "restarted" in ask.latest(conn, "problem:x")["error"]


# --- the settings -----------------------------------------------------------------------------------------------------------------

def test_the_settings_page_saves_a_key_and_never_shows_it(c, cfg, conn, caplog):  # noqa: F811
    page = c.get("/settings/ai").text
    assert 'data-ds-when="f-ai-provider=ollama"' in page and "No key saved" in page
    assert "No Claude API key is saved" in c.post("/settings", data={"group": "ai", "tab": "ai", "ai.provider": "claude"}).text
    assert "does not look like an API key" in c.post("/settings", data={"group": "ai", "tab": "ai", "ai.provider": "claude", "ai_key_claude": "abc"}).text
    assert "Enter the address" in c.post("/settings", data={"group": "ai", "tab": "ai", "ai.provider": "ollama", "ai.ollama_url": ""}).text
    assert settings.effective(cfg, conn).ai.provider == "off"
    r = c.post("/settings", data={"group": "ai", "tab": "ai", "ai.provider": "claude", "ai_key_claude": KEY, "ai.claude_model": "claude-haiku-5-5"})
    assert r.headers["location"] == "/settings/ai#ai" and keys.read(cfg.data_dir, "claude") == KEY
    page = c.get("/settings/ai").text
    assert "Claude API key" in page and "A key is saved" in page and KEY not in page and settings.effective(cfg, conn).ai.claude_model == "claude-haiku-5-5"
    dump = json.dumps([list(r) for t in ("settings", "events") for r in conn.execute(f"SELECT * FROM {t}")])
    assert "Claude API key saved" in dump and KEY not in dump and KEY not in caplog.text
    c.post("/settings/ai-key", data={"action": "remove-claude"})
    assert "is the chosen provider" in c.get("/settings/ai").text and keys.read(cfg.data_dir, "claude")
    c.post("/settings", data={"group": "ai", "tab": "ai", "ai.provider": "off"})
    c.post("/settings/ai-key", data={"action": "remove-claude"})
    assert keys.read(cfg.data_dir, "claude") is None


def test_testing_a_key_does_not_save_it(c, cfg, fake):  # noqa: F811
    fake.body = {"id": "gpt-6.2-sol", "object": "model"}
    c.post("/settings/ai-key", data={"action": "test-openai", "ai_key_openai": KEY, "ai.openai_model": "gpt-6-luna"})
    assert "Nothing is saved yet" in c.get("/settings/ai").text and keys.read(cfg.data_dir, "openai") is None
    assert fake.sent[0][1].endswith("/v1/models/gpt-6-luna")
    c.post("/settings/ai-key", data={"action": "test-gemini"})
    assert "Paste a key to test" in c.get("/settings/ai").text
    assert c.post("/settings/ai-key", data={"action": "test-skynet"}).status_code == 400


@pytest.mark.parametrize("key, bad", [("ai.claude_model", "a b"), ("ai.claude_model", "../x"), ("ai.ollama_url", "http://8.8.8.8"), ("ai.ollama_context", "100"), ("ai.daily_limit", "0"), ("ai.provider", "skynet")])
def test_bad_values_are_refused(key, bad):
    with pytest.raises(settings.Invalid):
        settings.parse(settings.BY_KEY[key], bad)


def test_the_defaults_fit_their_own_fields():
    for f in settings.FIELDS:
        if f.group == "ai":
            assert settings.valid_stored(f, settings.default_of(f)) == settings.default_of(f)
            assert not f.suggest or settings.default_of(f) in f.suggest


def test_the_image_gets_the_package_and_a_host_does_not():
    root = Path(__file__).parents[1]
    pinned = re.search(r"^anthropic==(\S+)$", (root / "requirements-ai.txt").read_text(), re.M)[1]
    assert pinned.startswith("2.") and "anthropic" not in (root / "requirements.txt").read_text()
    docker, let_in = (root / "Dockerfile").read_text(), (root / ".dockerignore").read_text().split("\n")
    for name in re.search(r"^COPY (requirements.*) /tmp/$", docker, re.M)[1].split():
        assert f"-r /tmp/{name}" in docker and f"!{name}" in let_in, name
