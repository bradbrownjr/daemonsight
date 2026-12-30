"""Devices stopped on the way to a listed address, failed sign-ins from inside, and CrowdSec's own bans."""

import asyncio
import os
import stat
import subprocess
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hub
from daemonsight.logs import senders, store, syslog, traffic
from daemonsight.remote import opnsense, store as remotes
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)

NOW = time.time()
LAN, WAN = "5b72eae1-0000-4000-8000-000000000001", "96e906db00000000000000000000aaaa"
RULES = {LAN: {"label": LAN, "direction": "in", "log": True}, WAN: {"label": WAN, "direction": "out", "log": True}}
LISTED = "198.51.100.7"


def v4(src="192.168.1.40", dst=LISTED, label=LAN, action="block", flags="S", port=443, proto="tcp"):
    tail = f"52780,{port},0,{flags},4129008419,,64240,,mss" if proto == "tcp" else f"5353,{port},40" if proto == "udp" else "datalength=8"
    return f"100,,,{label},re1,match,{action},in,4,0x0,,64,59748,0,DF,6,{proto},60,{src},{dst},{tail}"


def v6(src="fd00::5", dst="2001:db8:9::1", label=LAN):
    return f"101,,,{label},re1,match,block,in,6,0x00,0x00000,64,tcp,6,40,{src},{dst},52780,443,0,S,1,,64240,,"


@pytest.mark.parametrize("msg,want", [
    (v4(), ("192.168.1.40", LISTED, "443", "tcp")),
    (v4(proto="udp", port=53), ("192.168.1.40", LISTED, "53", "udp")),
    (v4(proto="icmp"), ("192.168.1.40", LISTED, "", "icmp")),
    (v4(src="100.64.3.2"), ("100.64.3.2", LISTED, "443", "tcp")),
    (v4(src="203.0.114.9", label=WAN), ("", LISTED, "443", "tcp")),              # after address translation
    (v6(), ("fd00::5", "2001:db8:9::1", "443", "tcp")),
    (v4(label="02f4bab031b57d1e30553ce08e0ec131"), None),                       # another rule
    (v4(action="pass"), None), (v4(flags="FPA"), None), (v4(flags="SA"), None),
    ("100,,," + LAN, None), ("", None), (v4(dst="nonsense"), None), (v4()[:60], None),
])
def test_blocked(msg, want):
    assert traffic.blocked(msg, RULES) == want


@pytest.mark.parametrize("msg,client", [
    ("Failed password for root from 192.168.1.40 port 51544 ssh2", "192.168.1.40"),
    ("Failed password for invalid user admin from 192.168.1.40 port 51544 ssh2", "192.168.1.40"),
    ("Invalid user admin from 192.168.1.40 port 51544", "192.168.1.40"),
    ("Connection closed by authenticating user root 192.168.1.40 port 51544 [preauth]", "192.168.1.40"),
    ("Connection closed by invalid user  192.168.1.40 port 51544 [preauth]", "192.168.1.40"),
    ("error: maximum authentication attempts exceeded for root from 192.168.1.40 port 51544 ssh2 [preauth]", "192.168.1.40"),
    ("/index.php: Web GUI authentication error for 'root' from 192.168.1.40", "192.168.1.40"),
    ("Web GUI authentication error for 'root' from 192.168.1.40", "192.168.1.40"),
    ("Unsuccessful login user root from 192.168.1.40. ", "192.168.1.40"),
    ("Unsuccessful login user root from 192.168.1.40. Try again in 15 minutes.", "192.168.1.40"),
    # A name chosen to look like an address does not blame somebody else.
    ("Invalid user x from 192.168.1.2 port 1 from 203.0.114.9 port 51544", None),
    ("Failed password for invalid user x from 192.168.1.2 port 9 ssh2 from 192.168.1.40 port 51544 ssh2", "192.168.1.40"),
    ("Failed password for root from 203.0.114.9 port 51544 ssh2", None),          # from the internet: CrowdSec's and fail2ban's work
    ("Failed password for root from 127.0.0.1 port 51544 ssh2", None),
    ("Accepted publickey for root from 192.168.1.40 port 51544 ssh2", None),
    ("Failed password for root from ::ffff:192.168.1.40 port 51544 ssh2", "192.168.1.40"),
])
def test_failed(msg, client):
    got = traffic.failed(msg, NOW)
    assert (got and got[0]) == client


def test_one_ssh_try_counts_once():
    keys = {traffic.failed(m, NOW)[1] for m in ("Invalid user admin from 192.168.1.40 port 51544", "Failed password for invalid user admin from 192.168.1.40 port 51544 ssh2",
                                               "Connection closed by invalid user admin 192.168.1.40 port 51544 [preauth]")}
    assert len(keys) == 1


def test_unraid_sign_ins_are_sign_ins():
    assert syslog.classify("webgui", "Unsuccessful login user root from 192.168.1.40. ")[0] == "signin"
    assert syslog.classify("webgui", "Array started")[0] == "system"


# --- which rules --------------------------------------------------------------------------------------------------------------

def rule(**kw):
    return {"uuid": "a" * 32, "enabled": "1", "action": "block", "destination_net": "crowdsec_blocklists", "direction": "out", "log": True, "is_automatic": True, **kw}


def test_the_rules_are_known_by_what_they_do():
    rows = [rule(), rule(uuid="b" * 36, direction="in", log="0", is_automatic=None), rule(uuid="c", destination_net="crowdsec6_blocklists", action="reject"),
            rule(uuid="x1", source_net="crowdsec_blocklists", destination_net=""), rule(uuid="x2", action="pass"), rule(uuid="x3", enabled="0"),
            rule(uuid="x4", destination_not="1"), rule(uuid="", ), rule(uuid="x5", destination_net="any")]
    got = opnsense.parse_rules({"rows": rows, "total": len(rows)})
    assert [(r["label"][:1], r["direction"], r["log"]) for r in got["to_listed"]] == [("a", "out", True), ("b", "in", False), ("c", "out", True)]
    assert len(got["rules"]) == 1 and got["automatic"] == 8


# --- the whole way ------------------------------------------------------------------------------------------------------------

@pytest.fixture
def cfg(hub_cfg):  # noqa: F811
    hub_cfg.cve.enabled = False
    hub_cfg.logs.enabled, hub_cfg.logs.listen, hub_cfg.logs.port, hub_cfg.logs.min_free_gb = True, "127.0.0.1", 0, 0
    return hub_cfg


@pytest.fixture
def conn(cfg):
    with closing(db.connect_writer(cfg.db_path)) as c:
        remotes.add(c, cfg.data_dir, "firewall", "opnsense", "https://192.168.1.1", "k" * 80, secret="s" * 80)
        remotes.add(c, cfg.data_dir, "tower", "unraid", "https://192.168.1.2", "k" * 64)
        hub.add_host(c, "web1")
        c.execute("UPDATE remotes SET crowdsec_url='http://192.168.1.1:8080' WHERE id='firewall'")
        db.put_snapshot(c, "firewall", "opnsense_rules", NOW, True, None, {"rules": [], "to_listed": list(RULES.values())})
        yield c


def write(cfg, *lines):
    """(address, name, app, message, seconds ago)"""
    got = [syslog.parse(f"<14>1 - {name} {app} 1 - - {msg}".encode(), address, NOW - ago) for address, name, app, msg, ago in lines]
    with closing(store.Store(cfg.logs_dir, 0)) as s:
        s.write(store.Batch(got, Counter()))


def fw(msg, ago=60):
    return ("192.168.1.1", "router", "filterlog", msg, ago)


def once(cfg, conn, now=NOW):
    asyncio.run(traffic.run_once(cfg, conn, now))
    return {(r["host"], r["rule"], r["key"]): r for r in conn.execute("SELECT * FROM findings WHERE rule LIKE 'traffic.%' AND resolved_at IS NULL")}


def test_one_try_is_medium_and_repeated_tries_are_high(cfg, conn):
    write(cfg, *[fw(v4(), 900 + n) for n in (0, 1, 3, 7)])                      # one connection, its first packet sent four times
    got = once(cfg, conn)
    f = got["firewall", "traffic.listed", "192.168.1.40"]
    assert f["severity"] == "medium" and f["title"] == f"192.168.1.40 tried to reach {LISTED}, on CrowdSec's list" and "port 443" in f["detail"]
    write(cfg, *[fw(v4(), ago) for ago in (3600, 7200, 10800)])
    f = once(cfg, conn)["firewall", "traffic.listed", "192.168.1.40"]
    assert f["severity"] == "high"
    db.reconcile_findings(conn, "firewall", NOW, [], keep_prefix=hub.HUB_RULES)
    assert once(cfg, conn) and not once(cfg, conn, NOW + 8 * 86400)             # quiet for a week


def test_several_addresses_are_one_finding(cfg, conn):
    write(cfg, *[fw(v4(dst=f"198.51.100.{n}")) for n in range(1, 40)], fw(v6()))
    got = once(cfg, conn)
    assert len(got) == 2 and "39 addresses" in got["firewall", "traffic.listed", "192.168.1.40"]["title"]
    assert "and 19 more" in got["firewall", "traffic.listed", "192.168.1.40"]["detail"]


def test_the_wan_rule_cannot_name_the_device(cfg, conn):
    write(cfg, fw(v4(src="203.0.114.9", label=WAN)))
    f = once(cfg, conn)["firewall", "traffic.listed", "firewall"]
    assert f["title"].startswith("Something on your network tried") and "203.0.114.9" not in f["detail"] + f["title"]


def ssh(host, port, ago, client="192.168.1.40"):
    return (f"host:{host}" if host == "web1" else {"tower": "192.168.1.2"}[host], host, "sshd", f"Failed password for root from {client} port {port} ssh2", ago)


def test_failed_sign_ins_from_inside(cfg, conn):
    write(cfg, *[ssh("web1", 5000 + n, 1000 - n * 30) for n in range(9)])
    assert not once(cfg, conn)
    write(cfg, ssh("web1", 6000, 1000 - 270))
    f = once(cfg, conn)["web1", "traffic.signins", "192.168.1.40"]
    assert f["severity"] == "high" and f["title"] == "192.168.1.40 failed to sign in 10 times on web1"


def test_slow_failures_are_not_a_burst_but_many_systems_are(cfg, conn):
    write(cfg, *[ssh("web1", 5000 + n, 80000 - n * 700) for n in range(60)])
    assert not once(cfg, conn)
    write(cfg, ssh("web1", 1, 50), ssh("tower", 2, 40), ("192.168.1.1", "router", "audit", "/index.php: Web GUI authentication error for 'root' from 192.168.1.40", 30))
    f = once(cfg, conn)["firewall", "traffic.signins", "192.168.1.40"]
    assert "on 3 systems" in f["title"] and "firewall, tower, web1" in f["detail"]


def test_each_line_is_read_once_and_a_restart_goes_on(cfg, conn, monkeypatch):
    write(cfg, *[fw(v4(), 50) for _ in range(5)])
    seen = []
    real = traffic.blocked
    monkeypatch.setattr(traffic, "blocked", lambda m, r: seen.append(m) or real(m, r))
    monkeypatch.setattr(traffic, "SLICE", 2)
    once(cfg, conn)
    once(cfg, conn)
    write(cfg, fw(v4(), 40))
    once(cfg, conn)
    assert len(seen) == 6


def test_lines_stored_before_the_rule_was_known_are_found(cfg, conn):
    write(cfg, fw(v4(), 900))
    rules = traffic.labels(conn)
    traffic.scan(cfg, {}, NOW)                                                   # the hub starts before it has read the firewall
    assert not traffic.state(cfg, NOW)["blocked"]
    for _ in range(2):
        traffic.scan(cfg, rules, NOW)
        assert [b["tries"] for b in traffic.state(cfg, NOW)["blocked"]] == [1]
    traffic.scan(cfg, rules | {"another": {"label": "another"}}, NOW)            # read again, not counted again
    assert [b["tries"] for b in traffic.state(cfg, NOW)["blocked"]] == [1]


def test_a_failed_read_keeps_the_findings(cfg, conn, monkeypatch):
    write(cfg, fw(v4()))
    assert once(cfg, conn)
    day = cfg.logs_dir / f"{store.day(NOW - 60)}.db"
    for p in cfg.logs_dir.glob(day.name + "-*"):
        p.unlink()
    day.write_bytes(b"not a database" * 1000)
    assert once(cfg, conn, NOW + 9 * 3600 if store.day(NOW + 9 * 3600) == store.day(NOW) else NOW)
    assert traffic.state(cfg)["error"]


def test_a_damaged_file_is_set_aside(cfg):
    Path(cfg.data_dir).mkdir(parents=True, exist_ok=True)
    (Path(cfg.data_dir) / "watch.db").write_bytes(b"not a database" * 1000)
    traffic.remember(cfg, "firewall", [{"id": 1, "value": "203.0.114.9", "scenario": "x"}], NOW)
    assert traffic.state(cfg, NOW)["attacks"] == 1 and (Path(cfg.data_dir) / "watch.db.damaged").exists()


# --- CrowdSec's own bans ------------------------------------------------------------------------------------------------------

def ban(n, value="203.0.114.9", scenario="crowdsecurity/http-probing"):
    return {"id": n, "value": value, "scenario": scenario}


def test_bans_are_written_down_once(cfg, conn):
    traffic.remember(cfg, "firewall", [ban(1), ban(2), ban(3, "203.0.114.10", "crowdsecurity/ssh-bf"), ban(None)], NOW - 100)
    traffic.remember(cfg, "firewall", [ban(1), ban(2)], NOW)
    traffic.remember(cfg, "firewall", [ban(9)], NOW - 400 * 86400)
    traffic.scan(cfg, {}, NOW)
    got = traffic.state(cfg, NOW)
    assert got["attacks"] == 3 and [(t["scenario"], t["n"], t["addresses"]) for t in got["types"]] == [("crowdsecurity/http-probing", 2, 1), ("crowdsecurity/ssh-bf", 1, 1)]
    assert got["attackers"][0]["value"] == "203.0.114.9" and got["attackers"][0]["last"] == NOW - 100
    assert not once(cfg, conn)                                                   # a stopped attack is not a finding
    traffic.remember(cfg, "firewall", [ban(1, "203.0.113.77")], NOW)             # CrowdSec's database was made anew
    assert traffic.state(cfg, NOW)["attacks"] == 4


# --- the page -----------------------------------------------------------------------------------------------------------------

@pytest.fixture
def page(cfg, conn, monkeypatch):
    async def idle(*_a):
        return
    for m in ("threats", "senders", "traffic"):
        monkeypatch.setattr(f"daemonsight.logs.{m}.loop", idle)
    with TestClient(create_app(cfg), follow_redirects=False) as c:
        c.post("/login", data={"password": PASSWORD, "next": "/"})
        yield lambda: c.get("/logs").text


def test_the_page(page, cfg, conn):
    assert "Not checked yet" in page() and "No bans since the hub started" in page()
    once(cfg, conn)
    assert "None in the last 30 days" in page()
    write(cfg, fw(v4()), *[ssh("web1", 5000 + n, 100) for n in range(12)])
    traffic.remember(cfg, "firewall", [ban(1, scenario="<b>x</b>")], NOW)
    once(cfg, conn)
    html = page()
    assert "1 blocked address, 1 device with many failed sign-ins" in html and LISTED in html and "&lt;b&gt;x" in html and "<b>x</b>" not in html


@pytest.mark.parametrize("rules,text", [([], "has no rule that blocks"), ([dict(RULES[LAN], log=False)], "does not log"), ([RULES[WAN]], "say which device was blocked"), ([RULES[LAN], RULES[WAN]], None)])
def test_the_page_says_what_it_cannot_see(page, conn, rules, text):
    db.put_snapshot(conn, "firewall", "opnsense_rules", NOW, True, None, {"rules": [], "to_listed": rules})
    html = page()
    for t in ("has no rule that blocks", "does not log", "say which device was blocked"):
        assert (t in html) == (t == text)


def test_no_firewall_no_card(page, conn):
    remotes.remove(conn, str(conn.execute("PRAGMA database_list").fetchone()["file"]).rsplit("/", 1)[0], "firewall", purge=True)
    assert 'id="stopped"' not in page() and 'id="attacks"' not in page()


# --- the update script's cleanup ----------------------------------------------------------------------------------------------

def test_old_images_go_and_the_previous_one_stays(tmp_path):
    text = (Path(__file__).parent.parent / "deploy/unraid/update-hub.sh").read_text()
    part = text[text.index("# 8. Old images."):text.index('say "Done.')]
    source = next(x for x in text.splitlines() if x.startswith("SOURCE="))
    fake = tmp_path / "docker"
    fake.write_text('#!/bin/bash\necho "$*" >> "$LOG"\nif [[ $1 == images ]]; then printf "sha256:old1\\nsha256:prev\\nsha256:used\\n"; fi\n'
                    'if [[ $1 == rmi && $2 == sha256:used ]]; then echo "in use" >&2; exit 1; fi\nexit 0\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    out = subprocess.run(["bash", "-uc", f'set -o pipefail; say() {{ echo "==> $*"; }}; WORK="{tmp_path}"; BEFORE=sha256:prev; {source}\n{part}'],
                         env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "LOG": str(tmp_path / "log")}, capture_output=True, text=True, check=True)
    calls = (tmp_path / "log").read_text()
    assert "rmi sha256:old1" in calls and "sha256:prev" not in calls and "removed 1" in out.stdout and "in use" in out.stdout
    assert "label=org.opencontainers.image.source=https://github.com/bradbrownjr/daemonsight" in calls and "dangling=true" in calls and " -f" not in calls


def test_names_helper_is_shared(cfg, conn):
    write(cfg, fw("x"))
    assert senders.names(conn, store.state(cfg.logs_dir)["sources"]) == {"router": "firewall"}
