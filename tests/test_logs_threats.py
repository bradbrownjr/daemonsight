"""Known-bad domains. Every DNS query here goes through the syslog parser and writer."""

import asyncio
import socket
import sqlite3
import time
from collections import Counter
from contextlib import closing
from dataclasses import replace
from datetime import datetime

import httpx
import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hub
from daemonsight.findings import Finding
from daemonsight.logs import store, syslog, threats
from daemonsight.notify import engine
from daemonsight.remote import store as remote
from daemonsight.web import entry
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)

NOW = datetime.fromisoformat("2026-12-30T14:05:00Z").timestamp()
DAY = 86400
CLIENT = "192.0.2.20"
SENDER = "192.0.2.1"
SOURCE = "router.example.com"


def tif(*names, count=None):
    n = len(names) if count is None else count
    return (f"# Title: Test\n# Number of entries: {n}\n#\n" + "\n".join(names)).encode()


def sigma(*names):
    return ("detection:\n    selection:\n        DestinationHostname:\n" +
            "".join(f"            - '{n}'\n" for n in names) + "    condition: selection\nlevel: high\n").encode()


class Lists:
    def __init__(self):
        self.answers = {"tif": tif("bad.test", "other.test", "third.test"),
                        "miners": sigma("pool.example", "second.example")}
        self.requests = []

    def handler(self, request):
        assert request.method == "GET" and request.headers["user-agent"] == threats.USER_AGENT
        assert not request.content and CLIENT not in str(request.headers) and SOURCE not in str(request.headers)
        key = next(k for k, f in threats.FEEDS.items() if str(request.url) == f.url)
        self.requests.append((key, request))
        answer = self.answers[key]
        if isinstance(answer, httpx.Response):
            return answer
        if isinstance(answer, int):
            return httpx.Response(answer)
        return httpx.Response(200, content=answer, headers={"etag": '"v1"', "last-modified": "Wed, 30 Dec 2026 00:00:00 GMT"})

    async def check(self, cfg, conn, now=NOW):
        async with httpx.AsyncClient(transport=httpx.MockTransport(self.handler), follow_redirects=True) as client:
            await threats.run_once(cfg, conn, now, client)
        return threats.state(cfg, now)


@pytest.fixture
def lists(monkeypatch):
    for key, feed in threats.FEEDS.items():
        monkeypatch.setitem(threats.FEEDS, key, replace(feed, minimum=2))
    return Lists()


@pytest.fixture
def conn(hub_cfg):
    hub_cfg.logs.enabled = True
    with closing(db.connect_writer(hub_cfg.db_path)) as conn:
        hub.add_host(conn, "box")
        yield conn


def query(name, when=NOW, client=CLIENT, source=SOURCE, address=SENDER, kind="A"):
    return syslog.parse(f"<14>1 - {source} unbound 1 - - info: {client} {name} {kind} IN".encode(), address, when)


def write(cfg, *lines):
    with closing(store.Store(cfg.logs_dir, 0)) as writer:
        writer.write(store.Batch(list(lines), Counter()))


def findings(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM findings WHERE rule LIKE 'dns.%' AND resolved_at IS NULL ORDER BY rule,key")]


def test_formats():
    junk = ["# skipped.test", "*.bad.test", "no", "https://bad.test", "a..test", "192.0.2.2", "-bad.test",
            "bad-.test", "<b>.test", "a.test..", "a" * 64 + ".test", "two words.test"]
    assert list(threats.parse("tif", tif("BÜCHER.test.", "3bad.test # comment", *junk))) == ["xn--bcher-kva.test", "3bad.test"]
    rule = (b"tags:\n  - 'ignore.test'\n" + sigma("Pool.Example.", *junk).replace(b"    condition:", b"""
            # - 'ignored.test'
            - "xn--bcher-kva.test" # ok
            - unquoted.test
    condition:""") + b"  - 'after.test'\n")
    assert list(threats.parse("miners", rule)) == ["pool.example", "xn--bcher-kva.test"]
    assert threats.FEEDS["tif"].minimum == 100_000 and threats.FEEDS["miners"].minimum == 100
    assert threats.FEEDS["tif"].limit == 40 << 20 and threats.FEEDS["miners"].limit == 1 << 20


async def test_suffix_and_both_lists(hub_cfg, conn, lists):
    lists.answers["tif"] = tif("bücher.test", "pool.example", "sub.pool.example")
    write(hub_cfg, query("unlisted.test"))
    s = await lists.check(hub_cfg, conn)
    assert s["checked"] and s["checked_24h"] == 1 and s["hits"] == []
    assert s["lists"]["miners"]["entries"] == 4
    with closing(store._reader(hub_cfg.db_path.with_name("threats.db"))) as c:
        assert threats.match(c, "A.b.BÜCHER.test.") == {"tif": "xn--bcher-kva.test"}
        assert threats.match(c, "a.sub.pool.example") == {"miners": "pool.example", "tif": "sub.pool.example"}
        assert not threats.match(c, "notpool.example") and not threats.match(c, "example")
        for name in threats.EXTRA:
            assert threats.match(c, name) == {"miners": name}


@pytest.mark.parametrize("key,answer,message", [
    ("tif", tif("one.test", "ONE.test.", "<b>.test"), "only 1"),
    ("tif", tif("one.test", "two.test", count=3), "expected at least 3"),
    ("tif", b"one.test\ntwo.test", "header"),
    ("miners", sigma("one.test"), "only 1"),
    ("miners", 503, "HTTP 503"),
    ("tif", 404, "HTTP 404"),
    ("miners", httpx.Response(302, headers={"location": "https://example.com/other"}), "redirect"),
    ("miners", httpx.Response(200, content=b"x" * (1 + (1 << 20)), headers={"content-length": "10"}), "limit"),
    ("tif", httpx.Response(200, headers={"content-length": str(41 << 20)}), "limit"),
])
async def test_bad_update_keeps_good_copy_and_validators(hub_cfg, conn, lists, key, answer, message):
    write(hub_cfg, query("clean.test"))
    await lists.check(hub_cfg, conn)
    lists.answers = {"tif": 304, "miners": 304, key: answer}
    s = await lists.check(hub_cfg, conn, NOW + 7 * DAY)
    row = s["lists"][key]
    assert row["ok_at"] == NOW and message in row["error"] and "Kept" in row["error"]
    assert findings(conn)[0]["rule"] == "dns.list_stale" and findings(conn)[0]["severity"] == "low"
    with closing(store._reader(hub_cfg.db_path.with_name("threats.db"))) as c:
        assert threats.match(c, "bad.test") and threats.match(c, "pool.example")
        assert not threats.match(c, "one.test")
    lists.answers[key] = 304
    await lists.check(hub_cfg, conn, NOW + 7 * DAY + 3600)
    assert not findings(conn)
    assert len(lists.requests) == 5
    for _, request in lists.requests[2:]:
        assert request.headers["if-none-match"] == '"v1"' and "if-modified-since" in request.headers


async def test_new_listing_rechecks_after_index_is_back(hub_cfg, conn, lists):
    write(hub_cfg, query("sub.later.test", NOW - 20 * DAY), query("later.test", NOW - 30 * DAY))
    assert not (await lists.check(hub_cfg, conn))["hits"]
    index = hub_cfg.logs_dir / "index.db"
    index.rename(index.with_suffix(".away"))
    lists.answers["tif"] = tif("later.test", "other.test")
    s = await lists.check(hub_cfg, conn, NOW + DAY)
    assert not s["checked"] and s["read_error"] and not index.exists()
    index.with_suffix(".away").rename(index)
    s = await lists.check(hub_cfg, conn, NOW + DAY + 60)
    assert len(lists.requests) == 3 and lists.requests[-1][0] == "tif"
    assert s["checked"] and s["hits"][0]["names"] == ["sub.later.test"] and s["hits"][0]["count"] == 1
    assert findings(conn)[0]["title"] == f"{CLIENT} looked up a known-bad domain: {threats.state(hub_cfg)['hits'][0]['domain']}"


async def test_acceptance_counts_and_summary(hub_cfg, conn, lists, monkeypatch):
    monkeypatch.setattr(threats, "SLICE", 1)
    write(hub_cfg, query("pool.example", NOW - DAY), query("pool.example", kind="AAAA"), *[query("pool.example")] * 10)
    s = await lists.check(hub_cfg, conn)
    f, = findings(conn)
    assert f["rule"] == "dns.miner" and f["severity"] == "high" and f["title"].startswith(f"{CLIENT} looked up a crypto-mining pool: ")
    assert "Florian Roth" in f["detail"] and "Nasreddine Bencherchali" in f["detail"]
    assert entry.layout(f["detail"])["summary"] == "It asked for pool.example 12 times, last on Dec 30 at 14:05 UTC."
    assert CLIENT in f["howto"] and "DHCP" in f["howto"] and "CPU" in f["howto"]
    assert s["hits"][0]["first_seen"] == NOW - DAY
    db.accept_finding(conn, "box", f["rule"], f["key"], "expected", "owner", NOW)
    write(hub_cfg, query("pool.example", NOW + 1), query("another.pool.example", NOW + 2))
    s = await lists.check(hub_cfg, conn, NOW + 60)
    assert s["hits"][0]["count"] == 14 and not engine.open_state(conn)[0]["active"]
    s = await lists.check(hub_cfg, conn, NOW + DAY)
    assert s["hits"][0]["count"] == 14 and not db.findings_state(conn, "box")[0]
    write(hub_cfg, query("second.example", NOW + DAY + 1))
    await lists.check(hub_cfg, conn, NOW + DAY + 60)
    active, accepted = db.findings_state(conn, "box")
    assert not accepted and active[0]["accepted"]["changed"] and engine.open_state(conn)[0]["active"]


async def test_incremental_and_grouping(hub_cfg, conn, lists, monkeypatch):
    write(hub_cfg, query("bad.test", NOW - 5), query("other.test", NOW - 4))
    await lists.check(hub_cfg, conn)
    seen = []
    match = threats.match

    def record(c, name):
        seen.append(name)
        return match(c, name)

    monkeypatch.setattr(threats, "match", record)
    # The writer flushed this batch after the check, though it arrived before it.
    write(hub_cfg, query("third.test", NOW - 1), query("bad.test", NOW + 1, client="192.0.2.21"),
          query("bad.test", NOW + 2, source="other.example.com"))
    s = await lists.check(hub_cfg, conn, NOW + 60)
    assert sorted(seen) == ["bad.test", "bad.test", "third.test"]
    assert len(findings(conn)) == 3 and s["checked_24h"] == 5
    assert any(f["title"] == f"{CLIENT} looked up 3 known-bad domains" and "phishing" in f["detail"] for f in findings(conn))
    lists.answers["tif"] = 304
    assert (await lists.check(hub_cfg, conn, NOW + DAY + 60))["checked_24h"] == 0


async def test_folded_repeat_updates_older_day(hub_cfg, conn, lists):
    original = query("bad.test", NOW - 2 * DAY)
    write(hub_cfg, original, query("unlisted.test"))
    await lists.check(hub_cfg, conn)
    write(hub_cfg, replace(original, received=NOW + 1, original=original.received, repeat=3))
    result = await lists.check(hub_cfg, conn, NOW + 60)
    hit, = result["hits"]
    assert hit["count"] == 4 and hit["last_seen"] == NOW + 1
    assert result["checked_24h"] == 3


@pytest.mark.parametrize("failure", ["index", "list"])
async def test_expiry_waits_for_a_good_check(hub_cfg, conn, lists, failure):
    write(hub_cfg, query("bad.test"))
    await lists.check(hub_cfg, conn)
    lists.answers["tif"] = tif("removed.test", "other.test")
    await lists.check(hub_cfg, conn, NOW + 30 * DAY - 1)
    before, = findings(conn)
    index = hub_cfg.logs_dir / "index.db"
    if failure == "index":
        index.rename(index.with_suffix(".away"))
    else:
        lists.answers["tif"] = 503
    await lists.check(hub_cfg, conn, NOW + 31 * DAY)
    after, = findings(conn)
    assert after["id"] == before["id"] and after["detail"] == before["detail"]
    if failure == "index":
        index.with_suffix(".away").rename(index)
    lists.answers["tif"] = 304
    await lists.check(hub_cfg, conn, NOW + 31 * DAY + 3600)
    assert not findings(conn)


async def test_exact_expiry(hub_cfg, conn, lists):
    write(hub_cfg, query("bad.test"))
    await lists.check(hub_cfg, conn)
    assert not (await lists.check(hub_cfg, conn, NOW + 30 * DAY))["hits"]
    assert not findings(conn)


async def test_never_downloaded(hub_cfg, conn, lists):
    write(hub_cfg, query("bad.test"))
    assert not threats.state(hub_cfg)["checked"]
    lists.answers = {"tif": 500, "miners": 500}
    s = await lists.check(hub_cfg, conn)
    assert not s["checked"] and s["checked_24h"] is None and not findings(conn)
    await lists.check(hub_cfg, conn, NOW + DAY)
    assert len(findings(conn)) == 2
    assert all(f["rule"] == "dns.list_stale" and "not checked" in f["detail"] for f in findings(conn))
    lists.answers["tif"] = tif("bad.test", "second.test")
    s = await lists.check(hub_cfg, conn, NOW + DAY + 3600)
    assert s["lists"]["miners"]["ok_at"] is None and s["lists"]["tif"]["ok_at"]
    assert s["checked"] and len(s["hits"]) == 1 and not s["lists"]["miners"]["checked"]


async def test_sender_and_fallback(hub_cfg, conn, lists):
    write(hub_cfg, query("bad.test"))
    await lists.check(hub_cfg, conn)
    db.reconcile_findings(conn, "box", NOW, [], keep_prefix=hub.HUB_RULES)
    assert findings(conn)[0]["host"] == "box"
    remote.add(conn, hub_cfg.data_dir, "firewall", "opnsense", "https://192.0.2.2", "test-key", secret="test-secret")
    await lists.check(hub_cfg, conn, NOW + 60)
    assert findings(conn)[0]["host"] == "box"               # an open finding does not move to another fallback and alert again
    remote.add(conn, hub_cfg.data_dir, "sender", "unraid", f"https://{SENDER}:8443", "test-key")
    await lists.check(hub_cfg, conn, NOW + 120)
    assert [f["host"] for f in findings(conn)] == ["sender"]


async def test_only_configured_system_names_are_resolved(hub_cfg, conn, lists, monkeypatch):
    remote.add(conn, hub_cfg.data_dir, "sender", "unraid", "https://fw.example.com:8443", "test-key")
    write(hub_cfg, query("bad.test"))
    asked = []

    def resolve(name, port, **kwargs):
        asked.append((name, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (SENDER, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    await lists.check(hub_cfg, conn)
    assert asked == [("fw.example.com", 8443)]
    assert findings(conn)[0]["host"] == "sender"


def test_disabled_at_startup(hub_cfg, conn, monkeypatch):
    hub_cfg.logs.enabled = False
    db.reconcile_findings(conn, "box", NOW, [Finding(r, "key", "low", "title", "detail") for r in ("dns.miner", "home.lookup")])
    monkeypatch.setattr(threats, "loop", lambda *_: pytest.fail("started"))
    with TestClient(create_app(hub_cfg)):
        assert not findings(conn)
        assert db.open_findings(conn, "box")[0]["rule"] == "home.lookup"
    assert not threats.state(hub_cfg)["checked"] and not hub_cfg.db_path.with_name("threats.db").exists()
    assert not hub_cfg.logs_dir.exists()


@pytest.mark.parametrize("name", ["<b>.bad.test", ("x" * 60 + ".") * 4 + "bad.test"])
def test_summary_and_html(hub_cfg, conn, lists, name):
    write(hub_cfg, query(name))
    asyncio.run(lists.check(hub_cfg, conn))
    f, = findings(conn)
    summary = f["detail"].splitlines()[0]
    assert len(summary) <= 170 and entry.layout(f["detail"])["summary"] == summary and "14:05 UTC" in summary
    assert name in f["detail"] and name not in f["title"]
    c = TestClient(create_app(hub_cfg))
    c.post("/login", data={"password": PASSWORD, "next": "/"})
    page = c.get("/h/box/").text
    assert name.replace("<b>", "&lt;b&gt;") in page and "<b>.bad.test" not in page


def test_speed(tmp_path, capsys):
    path = tmp_path / "threats.db"
    threats._prepare(path, NOW)
    body = b"# Number of entries: 869000\n" + b"".join(b"n%06d.test\n" % i for i in range(869_000))
    start = time.perf_counter()
    threats._save(path, "tif", NOW, (body, None, None))
    loaded = time.perf_counter()
    with closing(store._reader(path)) as c:
        c.execute("BEGIN")
        for i in range(3000):
            threats.match(c, f"sub.n{i * 300:06d}.test")
    end = time.perf_counter()
    with capsys.disabled():
        print(f"\nDNS lists: import 869,000 in {loaded - start:.3f} s, check 3,000 in {end - loaded:.3f} s")


async def test_a_finding_stays_where_it_is_while_a_system_name_does_not_resolve(hub_cfg, conn, lists, monkeypatch):
    remote.add(conn, hub_cfg.data_dir, "sender", "unraid", "https://fw.example.com:8443", "test-key")
    write(hub_cfg, query("bad.test"))
    works = True

    def resolve(name, port, **kwargs):
        if not works:
            raise socket.gaierror("no answer")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (SENDER, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    await lists.check(hub_cfg, conn)
    first = findings(conn)
    works = False
    await lists.check(hub_cfg, conn, NOW + 60)
    assert [(f["host"], f["first_seen"]) for f in findings(conn)] == [("sender", first[0]["first_seen"])]


async def test_a_damaged_list_database_is_downloaded_again(hub_cfg, conn, lists):
    write(hub_cfg, query("bad.test"))
    await lists.check(hub_cfg, conn)
    assert findings(conn)
    path = threats._path(hub_cfg)
    for suffix in ("-wal", "-shm"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)
    path.write_bytes(b"not a database " * 1000)
    state = await lists.check(hub_cfg, conn, NOW + 60)
    assert state["checked"] and state["hits"] and all(row["entries"] for row in state["lists"].values())
    assert findings(conn)
