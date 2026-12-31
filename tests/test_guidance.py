"""What it means and what to do: for problems in the logs, and for findings."""

import ast
import json
import re
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, guidance, hub
from daemonsight.logs import counts, guide, senders, store, syslog
from daemonsight.web import history
from daemonsight.web.app import create_app
from daemonsight.web.views import finding_item

from .conftest import PASSWORD
from .test_hub import hub_cfg  # noqa: F401 (fixture)

SRC = Path(__file__).parents[1] / "src" / "daemonsight"
NAMES = {"10.0.0.5": {"name": "NAS"}, "10.0.0.6": {"name": ""}}


def caddy(status, why):
    return counts.problem("caddy", json.dumps({"level": "error", "msg": why, "status": status, "request": {"host": "app.example.com", "uri": "/", "method": "GET"}}))


@pytest.mark.parametrize("status,why,said", [
    (502, "dial tcp 10.0.0.5:5120: connect: connection refused", "NAS (10.0.0.5:5120), and nothing there accepted"),
    (502, "dial tcp 10.0.0.6:80: connect: connection refused", "on to 10.0.0.6:80, and nothing"),
    (502, "dial tcp [fd00::5]:80: connect: connection refused", "[fd00::5]:80"),
    (502, "dial tcp: lookup app on 127.0.0.11:53: no such host", "couldn't find an address for app,"),
    (504, "dial tcp 10.0.0.5:80: i/o timeout", "got no reply from NAS (10.0.0.5:80)"),
    (502, "dial tcp 10.0.0.5:80: connect: no route to host", "got no reply"),
    (502, "http: server gave HTTP response to HTTPS client", "answers with plain HTTP"),
    (502, "tls: failed to verify certificate: x509: certificate signed by unknown authority", "a certificate Caddy doesn't trust"),
    (502, "remote error: tls: internal error", "reported on its side"),
    (502, "EOF", "closed the connection without a full answer"),
    (502, "something new", "couldn't get a valid answer"),
    (503, "no upstreams available", "can't take requests"), (504, "handled request", "took too long"), (500, "handled request", "failed while it worked"),
])
def test_a_site_that_fails(status, why, said):
    text, detail = caddy(status, why)
    got = guide.find("caddy", text, detail, NAMES)
    assert said in got["what"] and got["steps"] and got["url"].startswith("https://")


@pytest.mark.parametrize("app,line,said", [
    ("dhcpd", "Dynamic and static leases present for 10.0.0.5.", "NAS (10.0.0.5) has a DHCP reservation"),
    ("dhcpd", "Remove host declaration s_lan_6 or remove 10.0.0.6", "10.0.0.6 has a DHCP reservation"),
    ("dhcpd", "from the dynamic address pool for 10.0.0.0/24", "An address has a DHCP reservation"),
    ("dhcpd", "uid lease 10.0.0.5 for client 02:00:00:00:00:05 is duplicate on 10.0.0.0/24", "two addresses on its list for one device"),
    ("sshd", "error: kex_exchange_identification: Connection closed by remote host", "before it tried to sign in"),
    ("sshd-session", "error: Protocol major versions differ: 2 vs. 1", "before it tried to sign in"),
    ("sshd", "error: maximum authentication attempts exceeded for invalid user bob from 203.0.113.9 port 4000 ssh2 [preauth]", "MaxAuthTries"),
    ("kernel", "VFS: Mount too revealing", "refused a new mount"),
    ("kernel", "Out of memory: Killed process 4242 (python3) total-vm:1kB", "stopped python3 because the machine"),
    ("kernel", "Memory cgroup out of memory: Killed process 4242 (java) total-vm:1kB", "stopped java because its container"),
    ("kernel", "I/O error, dev sdb, sector 1234 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2", "read from or write to sdb"),
    ("sudo", "  bob : a password is required ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true", "ran sudo -n"),
    ("sudo", "  bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true", "typed a wrong password"),
    ("sudo", "  bob : command not allowed ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true", "may not run this command"),
    ("systemd", "app.service: Failed with result 'oom-kill'.", "app.service failed: the kernel stopped it"),
    ("systemd", "app.service: Main process exited, code=exited, status=1/FAILURE", "app.service didn't start, or stopped"),
    ("systemd", "Failed to start wg-quick@wg0.service - WireGuard via wg-quick(8) for wg0.", "wg-quick@wg0.service didn't start"),
    ("monit", "Ping response for 10.0.0.5 1/3 timed out -- no response within 5 s", "sent a ping to NAS (10.0.0.5)"),
    ("lighttpd", "(mod_openssl.c.4844) SSL: addr:10.0.0.5 ssl_err:1 error:0A000415:SSL routines::ssl/tls alert certificate expired", "has expired"),
    ("lighttpd", "(mod_openssl.c.4844) SSL: addr:10.0.0.5 ssl_err:1 error:0A000416:SSL routines::ssl/tls alert certificate unknown", "doesn't trust"),
])
def test_the_other_programs(app, line, said):
    text, detail = counts.problem(app, line)                # as the page has it: numbers and outside addresses are gone
    got = guide.find(app, text, detail, NAMES)
    assert got and said in got["what"] and got["steps"]


def test_no_entry_means_no_explanation():
    for app, text in (("nginx", "app.example.com answered 502, Bad Gateway"), ("caddy", "app.example.com answered 404, Not Found"), ("kernel", "something else"), (None, ""), ("sudo", "bob ran as root: true")):
        assert guide.find(app, text) is None


def test_every_entry_reads_well():
    texts = [s for _a, _p, e in guide.ENTRIES if e is not guide._site for m in [re.search(r"(?P<unit>x)(?P<result>x)?()()", "xx")] if e not in (guide._oom,) for h in [e(m, "", {})] for s in (h["what"], *h["steps"])]
    texts += [s for rule in guidance.STEPS for s in guidance.steps(rule, "22/tcp", "Debian 12")]
    for s in texts:
        assert "\n" not in s and "—" not in s and ";" not in s.partition(": ")[0] and "None" not in s, s


def test_the_search_has_no_names_or_addresses():
    hide = guide.private_words(["tower", "Bobs-Laptop", "my vps", "bob", None, ""])
    got = guide.search("mydaemon", "error: tower could not reach laptop at 10.0.0.5:80 (secret-host) for alice 'my file' /srv/data/x a@b.example 02:00:00:00:00:05 app.example.com bob: write timed out", hide)
    assert got["words"] == "mydaemon error could not reach at for write timed out"
    assert got["url"] == "https://duckduckgo.com/?q=mydaemon+error+could+not+reach+at+for+write+timed+out"
    assert guide.search("x", "10.0.0.5 failed", hide) is None and guide.search("tower", "disk write failed", hide)["words"] == "disk write failed"


def test_every_finding_says_what_to_do():
    """A rule needs steps, a command, or an entry in guidance.STEPS."""
    lacking = set()
    for p in SRC.rglob("*.py"):
        tree = ast.parse(p.read_text())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "Finding" and n.args and isinstance(n.args[0], ast.Constant):
                given = {k.arg for k in n.keywords if not (isinstance(k.value, ast.Constant) and k.value.value is None)}
                has = len(n.args) > 8 or "howto" in given or "fix" in given or (len(n.args) > 6 and not (isinstance(n.args[6], ast.Constant) and n.args[6].value is None))
                if not has and n.args[0].value not in guidance.STEPS:
                    lacking.add(f"{n.args[0].value} ({p.name}:{n.lineno})")
    assert not lacking


def test_steps_name_the_thing_and_stored_ones_win():
    r = {"rule": "svc.failed", "key": "app.service", "severity": "high", "title": "app.service failed", "detail": "x", "link": None, "fix": None, "howto": None, "first_seen": time.time(), "accepted": None}
    assert "sudo systemctl restart app.service" in finding_item(r)["entry"]["steps"][1]
    assert finding_item({**r, "howto": "Do this"})["entry"]["steps"] == ["Do this"] and finding_item({**r, "rule": "no.such"})["entry"]["steps"] == []
    assert any("do-release-upgrade" in s for s in guidance.steps("os.eol", "os", "Ubuntu 20.04 no longer gets security updates"))
    assert "docker inspect --format '{{json .State.Health}}' web" in " ".join(guidance.steps("ctr.down", "web", "Container web is unhealthy"))


def test_the_pages_show_it(hub_cfg):  # noqa: F811
    hub_cfg.logs.enabled, hub_cfg.logs.listen, hub_cfg.logs.port, hub_cfg.logs.min_free_gb = True, "127.0.0.1", 0, 0
    now = time.time()
    with closing(db.connect_writer(hub_cfg.db_path)) as conn:
        hub.add_host(conn, "web1")
        senders.keep(conn, "192.0.2.1", "web1", now)
        conn.execute("INSERT INTO findings (host,rule,key,severity,title,detail,link,first_seen,last_seen) VALUES ('web1','sys.disk','/','high','Disk / is 97% full','Threshold is 90%.','/#system',?,?)", (now - 60, now))
        fid = conn.execute("SELECT id FROM findings").fetchone()[0]
        assert any("sudo du -xh" in s for s in history.page(hub_cfg, conn, {"f": str(fid)}, now)["finding"]["entry"]["steps"])
    lines = [syslog.parse(f"<27>1 - web1 {app} 1 - - {msg}".encode(), "192.0.2.1", now - 60 - i) for i in range(3) for app, msg in (
        ("kernel", "VFS: Mount too revealing"), ("strange", "web1 <b>pump</b> pressure is too low"))]
    with closing(store.Store(hub_cfg.logs_dir, 0)) as s:
        s.write(store.Batch(lines, Counter()))
    counts.scan(hub_cfg, now)
    with TestClient(create_app(hub_cfg), follow_redirects=False) as c:
        c.post("/login", data={"password": PASSWORD})
        html = c.get("/logs").text
        assert "The kernel refused a new mount" in html and 'href="https://access.redhat.com/solutions/3744111" target="_blank" rel="noopener noreferrer"' in html
        assert "There is no guidance for this message yet." in html and ">strange pressure is too low</a>" in html and "<b>pump" not in html
        key = re.search(r'href="(/logs\?[^"]*\bp=[0-9a-f]{12}[^"]*)#activity">VFS', html)[1].replace("&amp;", "&")
        chosen = c.get(key).text
        assert 'id="means"' in chosen and "The kernel refused a new mount" in chosen
        assert "sudo du -xh --max-depth=2 / " in c.get(f"/history?f={fid}").text and "What to do" in c.get("/h/web1/").text
