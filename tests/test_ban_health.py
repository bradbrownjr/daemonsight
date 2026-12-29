"""Do fail2ban and CrowdSec work here: the readers against stand-in programs, the rules, and the page."""

import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient

from daemonsight import banhealth, db, findings, homeban
from daemonsight.collector.runner import collect_once
from daemonsight.collector.sources import crowdsec as cs, service
from daemonsight.collector.sources.fail2ban import Fail2banSource
from daemonsight.config import Config
from daemonsight.web.app import create_app

from .test_home import HOME, OTHER, Box, alert, run, snap, told
from .test_hub import hub_cfg, token, uploader_for  # noqa: F401 (fixtures)
from .test_web import client, login, seeded  # noqa: F401 (fixture)

TABLES = [{"metainfo": {"version": "1.1.3"}}, {"table": {"family": "ip", "name": "crowdsec", "handle": 5}}]


def stamp(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def bouncer(name="cs-firewall-bouncer-1", ago=20, type="crowdsec-firewall-bouncer", revoked=False):
    """An entry as `bouncerInfo` marshals it (cmd/crowdsec-cli/clibouncer/bouncers.go)."""
    return {"created_at": stamp(time.time() - 86400), "updated_at": stamp(time.time()), "name": name, "revoked": revoked, "ip_address": "127.0.0.1",
            "type": type, "version": "v0.0.38", "last_pull": None if ago is None else stamp(time.time() - ago), "auth_type": "api-key"}


class Host(Box):
    """Box, with `cscli bouncers list`, `nft -j list tables` and `systemctl show`."""

    def __init__(self, tmp_path, monkeypatch):
        super().__init__(tmp_path, monkeypatch)
        self.bouncers([bouncer()])
        self.tables()
        for u in ("crowdsec", "crowdsec-firewall-bouncer", "fail2ban"):
            self.unit(u)
        self._program("cscli", f'''echo "cscli $*" >> {self.log}
[ -f {self.dir}/broken ] && {{ echo 'level=fatal msg="unable to retrieve decisions: connection refused"' >&2; exit 1; }}
[ "$1" = bouncers ] && [ -f {self.dir}/remote ] && {{ echo 'Error: local API is disabled -- this command must be run on the local API machine' >&2; exit 1; }}
case "$1 $2" in "decisions list") cat {self.dir}/decisions;; "allowlists list") cat {self.dir}/allow;; "bouncers list") cat {self.dir}/bouncers;; *) exit 9;; esac''')
        self._program("nft", f'''echo "nft $*" >> {self.log}
[ "$*" = "-j list tables" ] && {{ cat {self.dir}/tables; exit 0; }}
[ "$1" = "-j" ] && {{ cat {self.dir}/sets; exit 0; }}
exit 1''')
        self._program("systemctl", f'''echo "systemctl $*" >> {self.log}
[ "$1" = show ] || exit 9
cat {self.dir}/unit-$2''')

    def unit(self, name, active="active", sub="running", load="loaded", enabled="enabled", entered=1000):
        (self.dir / f"unit-{name}.service").write_text(f"LoadState={load}\nActiveState={active}\nSubState={sub}\nUnitFileState={enabled}\n"
                                                       f"ActiveEnterTimestampMonotonic={entered}\n")

    def bouncers(self, rows):
        (self.dir / "bouncers").write_text(json.dumps(rows))

    def tables(self, on=True):
        (self.dir / "tables").write_text(json.dumps({"nftables": TABLES if on else TABLES[:1]}))


@pytest.fixture
def host(tmp_path, monkeypatch):
    return Host(tmp_path, monkeypatch)


@pytest.fixture
def clock(monkeypatch):
    """time.time() that moves when told to."""
    real, shift = time.time, [0.0]
    monkeypatch.setattr(time, "time", lambda: real() + shift[0])
    return lambda seconds: shift.__setitem__(0, shift[0] + seconds)


def judge(data, source="crowdsec", **more):
    return banhealth.rule({**snap(source, data), **more}, Config(), {"now": time.time()})


# --- the readers ------------------------------------------------------------------------

def test_a_working_crowdsec_is_read_in_full_and_raises_nothing(host):
    host.decisions([alert(OTHER), alert(OTHER, duration="1h", scenario="older"), alert("CN", scenario="geo"), alert("9.9.9.9", simulated=True)])
    data = run(cs.CrowdsecSource().collect())
    assert data["service"]["up"] and data["firewall_bouncer"]["up"] and data["table_in"] == "1000"
    assert [b["value"] for b in data["all"]["rows"]] == [OTHER, "CN"] and data["all"]["count"] == 2 and not data["all"]["more"]
    assert [b["name"] for b in data["bouncers"]] == ["cs-firewall-bouncer-1"] and data["unguarded_since"] is None and data["list_error"] is None
    assert judge(data) == []
    asked = host.calls() + host.calls("nft") + host.calls("systemctl")
    assert all(c.split()[1:3] in (["decisions", "list"], ["bouncers", "list"]) for c in host.calls()) and not any("--all" in c for c in asked)
    assert all(c.split()[1] == "show" for c in host.calls("systemctl")) and not any("flush" in c or "add" in c for c in host.calls("nft"))


def test_cscli_is_asked_every_five_minutes_and_at_once_when_a_service_changes(host, clock):
    s = cs.CrowdsecSource()
    run(s.collect()), clock(60), run(s.collect())
    assert len(host.calls("cscli bouncers")) == 1
    host.unit("crowdsec-firewall-bouncer", active="inactive", sub="dead")
    clock(60), run(s.collect())
    assert len(host.calls("cscli bouncers")) == 2
    clock(301), run(s.collect())
    assert len(host.calls("cscli bouncers")) == 3


@pytest.mark.parametrize("unit,key,name", [("crowdsec", "crowdsec", "CrowdSec"), ("crowdsec-firewall-bouncer", "firewall_bouncer", "CrowdSec's firewall bouncer")])
def test_a_stopped_service_is_one_finding_after_three_minutes(host, clock, unit, key, name):
    s = cs.CrowdsecSource()
    run(s.collect())
    host.unit(unit, active="inactive", sub="dead")
    if unit == "crowdsec":
        host.broken()                                                       # cscli can't reach the Local API either
        host.unit("crowdsec-firewall-bouncer", active="activating", sub="auto-restart")
    clock(60)
    assert judge(run(s.collect())) == []                                    # a restart or an update
    for _ in range(4):
        clock(60)
        data = run(s.collect())
    (f,) = judge(data)
    assert (f.rule, f.key, f.severity, f.title) == ("ban.stopped", key, "high", f"{name} is installed but stopped")
    assert f.fix == f"sudo systemctl start {unit}.service"
    clock(4000)                                                             # the bouncer's last request is over an hour old by now
    assert [x.rule for x in judge(run(s.collect()))] == ["ban.stopped"]
    host.unit(unit), host.unit("crowdsec-firewall-bouncer"), host.bouncers([bouncer(ago=-4300)])
    (host.dir / "broken").unlink(missing_ok=True)
    clock(60)
    assert judge(run(s.collect())) == []


def test_a_restart_of_the_collector_keeps_the_time_a_service_went_down(host, clock):
    s = cs.CrowdsecSource()
    host.unit("crowdsec", active="failed", sub="failed")
    before = run(s.collect())
    clock(100)
    again = cs.CrowdsecSource()
    again.restore(before)
    assert run(again.collect())["service"]["down_since"] == before["service"]["down_since"]


def test_a_failed_unit_is_left_to_svc_failed(host, clock):
    host.unit("crowdsec", active="failed", sub="failed")
    s = cs.CrowdsecSource()
    run(s.collect()), clock(200)
    data = run(s.collect())
    units = snap("systemd", {"units": [{"name": "crowdsec.service", "active": "failed", "result": "exit-code"}]})
    assert judge(data, **units) == [] and [f.key for f in findings.svc_failed(units, Config(), {})] == ["crowdsec.service"]
    assert [f.rule for f in judge(data)] == ["ban.stopped"]                 # the unit list couldn't be read, or is narrowed in the config


@pytest.mark.parametrize("state,severity,title,fix", [
    ({"active": "inactive", "enabled": "disabled"}, "medium", "turned off", "sudo systemctl enable --now crowdsec.service"),
    ({"active": "inactive", "enabled": "masked", "load": "masked"}, "medium", "turned off",
     "sudo systemctl unmask crowdsec.service\nsudo systemctl enable --now crowdsec.service"),
    ({"active": "activating", "sub": "auto-restart"}, "high", "keeps trying to start", "sudo systemctl restart crowdsec.service")])
def test_how_it_is_down_changes_the_finding(host, clock, state, severity, title, fix):
    host.unit("crowdsec", **state)
    s = cs.CrowdsecSource()
    run(s.collect()), clock(200)
    (f,) = judge(run(s.collect()))
    assert f.severity == severity and title in f.title and f.fix == fix


# --- bouncers ---------------------------------------------------------------------------

@pytest.mark.parametrize("rows,severity,text", [
    ([], "high", "No bouncer is registered"),
    ([bouncer(revoked=True)], "high", "revoked, or only reads"),
    ([bouncer("daemonsight-hub", type="")], "high", "revoked, or only reads"),       # DaemonSight's own key blocks nothing
    ([bouncer(ago=7300)], "high", "no request in 2 hours"),
    ([bouncer("web", ago=7300, type="crowdsec-nginx-bouncer")], "medium", "no visitor came"),
    ([bouncer(ago=None)], "high", "no request yet"),
    ([bouncer(ago=7300), bouncer("web", type="crowdsec-nginx-bouncer")], None, "")])
def test_no_working_bouncer(host, clock, rows, severity, text):
    host.unit("crowdsec-firewall-bouncer", load="not-found", active="inactive", enabled="")
    host.bouncers(rows)
    s = cs.CrowdsecSource()
    data = run(s.collect())
    assert data["firewall_bouncer"] is None and judge(data) == []           # not at once
    clock(601)
    got = judge(run(s.collect()))
    if severity is None:
        assert got == []
    else:
        (f,) = got
        assert (f.rule, f.severity) == ("ban.no_bouncer", severity) and text in f.detail


def test_a_local_api_elsewhere_is_unknown_not_missing(host, clock):
    (host.dir / "remote").touch()
    s = cs.CrowdsecSource()
    run(s.collect()), clock(5000)
    data = run(s.collect())
    assert data["bouncers"] is None and data["remote_api"] and data["list_error"] is None and judge(data) == []


def test_bouncers_that_cannot_be_read_are_said_so(host, clock):
    s = cs.CrowdsecSource()
    run(s.collect())
    (host.dir / "bouncers").write_text('{"unexpected": 1}')
    clock(301)
    for _ in range(3):
        data = run(s.collect())
    (f,) = judge(data)
    assert (f.rule, f.key, f.severity) == ("ban.unread", "crowdsec-list", "low") and "not in the expected form" in f.detail
    assert data["bouncers"]                                                 # the last good answer stays


def test_the_home_check_does_not_repeat_that_crowdsec_is_down(host, clock):
    host.unit("crowdsec", active="inactive", sub="dead"), host.broken()
    s = cs.CrowdsecSource()
    s.home = told()
    for _ in range(4):
        data = run(s.collect())
        clock(60)
    assert data["fails"] >= 3
    ctx = {"home": told(), "now": time.time()}
    assert not [f for f in homeban.rule(snap("crowdsec", data), Config(), ctx) if f.rule == "ban.unread"]
    assert [f.rule for f in judge(data)] == ["ban.stopped"]


# --- the firewall table -----------------------------------------------------------------

def test_a_table_wiped_under_a_running_bouncer(host, clock):
    s = cs.CrowdsecSource()
    run(s.collect())
    host.tables(False)
    clock(60)
    assert judge(run(s.collect())) == []
    clock(181)
    (f,) = judge(run(s.collect()))
    assert (f.rule, f.key, f.severity) == ("ban.no_bouncer", "firewall", "high") and f.fix.endswith("restart crowdsec-firewall-bouncer.service")
    host.unit("crowdsec-firewall-bouncer", entered=2000)                    # restarted as iptables: no table expected
    clock(60)
    assert judge(run(s.collect())) == []


def test_a_table_never_seen_is_not_missing(host, clock):
    host.tables(False)
    s = cs.CrowdsecSource()
    run(s.collect()), clock(900)
    assert judge(run(s.collect())) == []


# --- fail2ban ---------------------------------------------------------------------------

def test_fail2ban_stopped_or_not_installed(host, clock, tmp_path):
    source = Fail2banSource(socket_path=str(tmp_path / "none.sock"))
    host.unit("fail2ban", active="inactive", sub="dead")
    ok, _err, data = run(collect_once(source, 15))
    assert ok and data["available"] is False and data["reason"] == "fail2ban is installed but not running."
    assert judge(data, "fail2ban") == []
    clock(200)
    (f,) = judge(run(collect_once(source, 15))[2], "fail2ban")
    assert (f.key, f.severity, f.fix) == ("fail2ban", "high", "sudo systemctl start fail2ban.service")
    host.unit("fail2ban", load="not-found", active="inactive", enabled="")
    data = run(collect_once(source, 15))[2]
    assert data == {"available": False, "reason": "fail2ban is not running (no control socket)"} and judge(data, "fail2ban") == []


def test_a_socket_left_by_a_dead_server(host, tmp_path):
    import socket
    path = str(tmp_path / "dead.sock")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(path)
    host.unit("fail2ban", active="failed", sub="failed")
    ok, err, data = run(collect_once(Fail2banSource(socket_path=path), 15))
    assert ok and data["service"]["active"] == "failed", err


def test_without_systemd_nothing_is_claimed(host):
    (host.dir / "systemctl").write_text("#!/bin/sh\necho 'System has not been booted with systemd' >&2\nexit 1\n")
    assert run(service.unit_state("crowdsec.service")) is None
    data = run(cs.CrowdsecSource().collect())
    assert data["service"] is None and judge(data) == []


# --- the page ---------------------------------------------------------------------------

def test_the_page_lists_what_bans_the_bouncers_and_both_kinds_of_bans(host, seeded):  # noqa: F811
    host.decisions([alert(OTHER), alert("CN", scenario="geo")])
    host.bouncers([bouncer(), bouncer("old<b>", ago=90000), bouncer("daemonsight-hub", type="")])
    host.unit("crowdsec-firewall-bouncer", active="inactive", sub="dead")
    data = run(cs.CrowdsecSource().collect())
    c = login(client(seeded))
    conn, hid = db.connect_writer(seeded.db_path), seeded.host_id
    db.put_snapshot(conn, hid, "crowdsec", time.time(), True, None, data)
    html = c.get("/fail2ban").text
    assert "What bans here" in html and "Stopped, seen since" in html and "Only reads" in html and "No request for over an hour" in html
    assert OTHER in html and "CrowdSec, crowdsecurity/ssh-bf" in html and "old&lt;b&gt;" in html and "old<b>" not in html
    assert "shared blocklist aren&#39;t listed" in html or "shared blocklist aren't listed" in html
    db.put_snapshot(conn, hid, "crowdsec", time.time(), True, None, {"checked": [], "bans": [], "blocked": [], "allowlists": None, "error": None, "fails": 0})
    assert "too old to read" in c.get("/fail2ban").text                     # a collector from before this
    conn.close()


def test_times_with_nine_decimals_are_read():
    """As a live CrowdSec 1.8.3 prints them (read 2026-12-29), and "never" as null."""
    row = {"name": "cs-firewall-bouncer-1", "revoked": False, "ip_address": "127.0.0.1", "type": "crowdsec-firewall-bouncer",
           "version": "v0.0.38-debian-pragmatic-amd64-a09363eebbd5ba90e8aea205728bf26194d11bf2", "last_pull": "2026-12-29T18:34:30.886970622Z",
           "auth_type": "api-key", "os": "debian/12.15", "auto_created": False}
    (b, never) = cs.parse_bouncers(json.dumps([row, {**row, "last_pull": None}]))
    assert int(b["last_pull"]) == 1798569270 and cs.enforces(b, 1798569300) and never["last_pull"] is None


@pytest.mark.parametrize("state", ["fine", "home banned", "stopped", "no bouncer", "api elsewhere", "unreadable", "not installed", "fail2ban down"])
def test_the_hub_takes_what_the_collector_really_sends(host, seeded, hub_cfg, token, tmp_path, clock, state):  # noqa: F811
    """With a home address set, from the readers' own output to the hub's page. A refused snapshot refuses the whole upload."""
    source = cs.CrowdsecSource()
    source.home = told(names={"home.example.com": [HOME]})
    f2b = Fail2banSource(socket_path=str(tmp_path / "none.sock"))
    host.decisions([alert(HOME)] if state == "home banned" else [alert(OTHER)])
    host.unit("fail2ban", **({"active": "inactive", "sub": "dead"} if state == "fail2ban down" else {"load": "not-found", "active": "inactive"}))
    if state == "stopped":
        host.unit("crowdsec", active="inactive", sub="dead"), host.broken()
    elif state == "no bouncer":
        host.bouncers([])
    elif state == "api elsewhere":
        (host.dir / "remote").touch()
    elif state == "unreadable":
        host.broken()
    elif state == "not installed":
        (host.dir / "cscli").unlink()
    run(collect_once(source, 15)), run(collect_once(f2b, 15)), clock(700)
    seeded.upload.token_file = str(tmp_path / "hub.token")
    (tmp_path / "hub.token").write_text(token + "\n")
    conn = db.connect_writer(seeded.db_path)
    homeban.save(conn, source.home)
    for s in (source, f2b):
        ok, err, data = run(collect_once(s, 15))
        assert ok, err
        db.put_snapshot(conn, "testhost", s.name, time.time(), True, None, data)
    if state not in ("not installed", "fail2ban down"):
        assert db.get_snapshot(conn, "testhost", "crowdsec").data["checked"] == [HOME]
    hub_app = create_app(hub_cfg)
    run(uploader_for(seeded, hub_app, conn).upload_once())
    h = db.connect_writer(hub_cfg.db_path)
    for name in ("crowdsec", "fail2ban"):
        assert db.get_snapshot(h, "testhost", name).data == db.get_snapshot(conn, "testhost", name).data
    page = login(TestClient(hub_app, follow_redirects=False)).get("/h/testhost/fail2ban")
    assert page.status_code == 200 and "What bans here" in page.text
    conn.close(), h.close()
