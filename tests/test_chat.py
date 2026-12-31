"""The chat in the corner: the summary, what is sent and when, further questions, links, and starting over."""

import json
import re
import time
from html import unescape

import pytest

from daemonsight import db, settings
from daemonsight.ai import ask, chat
from daemonsight.ai.private import Hider
from daemonsight.web import chat_routes

from .test_ai import KEY, c, fake, problem, turn_on  # noqa: F401 (fixtures)
from .test_hub import hub_cfg  # noqa: F401 (fixture)
from .test_logs_web import cfg, conn  # noqa: F401 (fixtures)

DAY = 86400
SAYS = {"answer": "Look at NAME_1 first.", "points": [{"text": "The disk of NAME_1 is nearly full.", "about": "F1"}, {"text": "SITE_1 is down.", "about": "[L1]"},
                                                     {"text": "Something else.", "about": "F99"}], "unsure": "Whether backups run."}
CROSS = {"Sec-Fetch-Site": "cross-site"}


def finding(conn, host, rule, key, sev, title, ago=3, cleared=None, days=None):  # noqa: F811
    now = time.time()
    if not conn.execute("SELECT 1 FROM hosts WHERE id=?", (host,)).fetchone():
        conn.execute("INSERT INTO hosts (id, token_hash, created_at, last_seen) VALUES (?, ?, 0, ?)", (host, host, now))
    conn.execute("INSERT INTO findings (host,rule,key,severity,title,detail,first_seen,last_seen,resolved_at,deadline_days) VALUES (?,?,?,?,?,'It matters.',?,?,?,?)",
                 (host, rule, key, sev, title, now - ago * DAY, now, now - cleared * DAY if cleared is not None else None, days))


@pytest.fixture
def ready(c, cfg, conn, fake):  # noqa: F811
    fake.says = SAYS
    turn_on(cfg, conn)
    finding(conn, "attic-pi", "sys.disk", "/", "high", "Disk / is 93% full on attic-pi", days=14)
    problem(cfg)
    return c


def look(c, question="What should I worry about most?"):  # noqa: F811
    html = c.post("/chat", data={"action": "look", "question": question}).text
    return {"draft": re.search(r'name="draft" value="([^"]+)"', html)[1], "question": unescape(re.search(r"<textarea[^>]*>(.*?)</textarea>", html, re.S)[1])}


def wait(c):  # noqa: F811
    for _ in range(200):
        html = c.get("/chat").text
        if "Waiting for" not in html:
            return html
        time.sleep(.02)
    raise AssertionError("no answer")


def test_the_button_is_there_only_when_an_ai_is_set_up(c, cfg, conn):  # noqa: F811
    assert "ds-chat" not in c.get("/").text
    settings.save(conn, cfg, {"ai.provider": "claude"}, "admin")
    assert "ds-chat" not in c.get("/").text                          # chosen, but without a key
    turn_on(cfg, conn)
    for page in ("/", "/logs", "/history", "/usage", "/settings/ai"):
        assert 'id="ds-chat"' in c.get(page).text, page
    c.post("/logout")
    assert "ds-chat" not in c.get("/login").text and c.get("/chat", headers={"HX-Request": "true"}).headers["hx-redirect"] == "/login"


def test_from_the_question_to_the_answer(ready, fake, conn):  # noqa: F811
    form = look(ready)
    text = form["question"]
    assert not fake.sent and "[F1] high, NAME_" in text and "deadline in 11 days" in text and "[L1]" in text and text.endswith("Question: What should I worry about most?")
    assert "attic-pi" not in text and "photos.example.com" not in text and "192.0.2.9" not in text
    ready.post("/chat", data={**form, "question": text + " Be short.", "action": "send"})
    html = wait(ready)
    assert len(fake.sent) == 1 and "Be short." in json.dumps(fake.sent[0][3])
    assert "Look at attic-pi first." in html and "photos.example.com is down." in html and "F99" not in html
    assert 'href="/h/attic-pi/#' in html and re.search(r'href="/logs\?p=[0-9a-f]{12}#means"', html)
    row = conn.execute("SELECT * FROM ai_answers").fetchone()
    assert row["about"] == "chat" and KEY not in json.dumps(dict(row)) and ask.used(conn, time.time()) == 1


def test_a_further_question_has_the_chat_so_far_and_no_names(ready, fake):  # noqa: F811
    ready.post("/chat", data={**look(ready), "action": "send"})
    wait(ready)
    ready.post("/chat", data={"action": "more", "question": "Is attic-pi or photos.example.com worse?"})
    html = wait(ready)
    sent = json.dumps(fake.sent[1][3])
    assert len(fake.sent) == 2 and "attic-pi" not in sent and "photos.example.com" not in sent
    assert "Your answer: Look at NAME_" in sent and "What should I worry about most?" in sent and "SITE_1 worse?" in sent
    assert html.count('class="ds-chat-me"') == 2 and "Is attic-pi or photos.example.com worse?" in html


def test_a_chat_ends_when_the_settings_change_or_the_hub_restarts(ready, cfg, conn, fake):  # noqa: F811
    settings.save(conn, cfg, {"ai.provider": "ollama", "ai.ollama_url": "http://192.0.2.20:11434", "ai.ollama_names": True}, "admin")
    form = look(ready)
    assert "attic-pi" in form["question"]                            # allowed for the owner's own Ollama
    settings.save(conn, cfg, {"ai.provider": "claude"}, "admin")
    assert "so it was not sent" in ready.post("/chat", data={**form, "action": "send"}).text and not fake.sent
    ready.post("/chat", data={**look(ready), "action": "send"})
    wait(ready)
    settings.save(conn, cfg, {"ai.claude_model": "claude-haiku-5-5"}, "admin")
    assert "settings changed since this chat began" in ready.post("/chat", data={"action": "more", "question": "And now?"}).text and len(fake.sent) == 1


def test_a_chat_from_before_a_restart_can_be_read_and_not_continued(ready, conn, fake):  # noqa: F811
    conn.execute("INSERT INTO ai_answers (about,title,provider,model,question,answer,asked_at,asked_by,done_at) VALUES ('chat','Old one','claude','m','q',?,?,'admin',?)",
                 (json.dumps({"answer": "It was fine.", "points": [], "unsure": ""}), time.time() - 60, time.time() - 50))
    html = ready.post("/chat", data={"action": "more", "question": "And now?"}).text
    assert "It was fine." in html and "The hub was restarted since" in html and not fake.sent


def test_starting_over_deletes_the_chat_and_still_counts(ready, conn, fake):  # noqa: F811
    ready.post("/chat", data={**look(ready), "action": "send"})
    wait(ready)
    html = ready.post("/chat", data={"action": "over"}).text
    assert "What changed this week?" in html and "Look at" not in html and ask.used(conn, time.time()) == 1
    assert not conn.execute("SELECT 1 FROM ai_answers WHERE question<>'' OR answer IS NOT NULL").fetchone()


def test_limits_failures_and_strangers(ready, cfg, conn, fake):  # noqa: F811
    assert "1 to 1,000 characters" in ready.post("/chat", data={"action": "look", "question": "x" * 1001}).text
    assert "open for too long" in ready.post("/chat", data={"action": "send", "question": "x", "draft": "nope"}).text
    assert ready.post("/chat", data={"action": "over"}, headers=CROSS).status_code == 403
    fake.status, fake.body = 401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}}
    ready.post("/chat", data={**look(ready), "action": "send"})
    html = wait(ready)
    assert "No answer." in html and "refused the API key" in html
    fake.status, fake.body = 200, None
    ready.post("/chat", data={"action": "more", "question": "Try again"})
    assert "Look at attic-pi first." in wait(ready)                  # the first text goes along although it had no answer
    settings.save(conn, cfg, {"ai.daily_limit": ask.used(conn, time.time())}, "admin")
    n = len(fake.sent)
    assert "limit of" in ready.post("/chat", data={"action": "more", "question": "One more"}).text and len(fake.sent) == n


# --- the summary ------------------------------------------------------------------------------------------------------------------

def test_the_summary_keeps_the_order_and_says_what_it_leaves_out(conn, cfg):  # noqa: F811
    for n in range(30):
        finding(conn, "web1", "sec.x", f"k{n}", "medium", f"Medium {n}")
    finding(conn, "web1", "cve.a", "a", "critical", "Later deadline", days=30)
    finding(conn, "web1", "cve.b", "b", "critical", "Deadline passed", ago=20, days=14)
    finding(conn, "web1", "sec.gone", "g", "high", "Was open", ago=6, cleared=2)
    finding(conn, "web1", "sec.ok", "o", "high", "Known and fine")
    db.accept_finding(conn, "web1", "sec.ok", "o", "known", "admin", time.time())
    text, marks = chat_routes.summary(conn, cfg, [], time.time())
    assert marks["F1"]["title"] == "Deadline passed" and "deadline passed 6 days ago" in text and marks["F2"]["title"] == "Later deadline"
    assert "and 27 more medium ones of this kind on web1" in text and len([m for m in marks if m[0] == "F"]) == 5 and "1 the owner accepted" in text and "Known and fine" not in text
    assert "Cleared findings in the last 7 days: 1" in text and len(text) < chat.FULL // 2


def test_many_of_one_kind_leave_room_for_the_others(conn, cfg):  # noqa: F811
    for n in range(30):
        finding(conn, "nas", "docker.image_cves", f"i{n}", "critical", f"Image {n} has fixable CVEs", ago=30, days=3)
    for n in range(25):
        finding(conn, "nas", f"other.rule{n}", "x", "high", f"Other {n}")
    text, marks = chat_routes.summary(conn, cfg, [], time.time())
    titles = [m["title"] for k, m in marks.items() if k[0] == "F"]
    assert sum(t.startswith("Image") for t in titles) == 3 and len(titles) == chat_routes.FINDINGS and "Other 0" in titles
    assert "and 27 more critical ones of this kind on nas" in text and "and 8 more of other kinds that are not listed here: 8 high" in text


def test_a_silent_system_and_unreadable_logs_are_said(conn, cfg, monkeypatch):  # noqa: F811
    finding(conn, "web9", "host.silent", "web9", "high", "Not reporting for 3 hours")
    monkeypatch.setattr(chat_routes.counts, "lists", lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    text, _marks = chat_routes.summary(conn, cfg, [], time.time())
    assert re.search(r"- web9 \([^\n]*\): Not reporting", text) and "not known: the counts could not be read" in text
    cfg.logs.enabled = False
    assert "this hub collects no logs" in chat_routes.summary(conn, cfg, [], time.time())[0]


@pytest.mark.parametrize("text", ["", "null", "[]", '{"points": []}', '{"answer": 3}', '{"answer": " "}', "{broken"])
def test_an_answer_that_is_none(text):
    with pytest.raises(chat.providers.Failed):
        chat.parse(text)


def test_a_system_that_was_removed_is_hidden_too(ready, conn):  # noqa: F811
    finding(conn, "maple-box", "sys.disk", "/", "high", "Disk / is full on maple-box")
    conn.execute("DELETE FROM hosts WHERE id='maple-box'")
    assert "maple-box" not in look(ready)["question"]


def test_an_answer_cannot_bring_its_own_link_or_characters():
    talk = chat.Talk("t", {"F1": {"title": "Disk", "url": "/h/a/"}}, Hider(), ())
    got = chat.shown(chat.parse(json.dumps({"answer": "a\u202eb\x00c", "points": [{"text": "x", "about": "f1", "url": "https://evil.example.com"}, {"text": "y", "about": "https://evil.example.com"}, "z"], "unsure": 1})), talk)
    assert got == {"answer": "a b c", "unsure": "", "points": [{"text": "x", "title": "Disk", "url": "/h/a/"}, {"text": "y", "title": "", "url": ""}]}
