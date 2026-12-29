"""The home address: looking it up (home.py), finding bans of it on a host (homeban.py, collector/sources/crowdsec.py), the
cut-off message (collector/cutoff.py) and the way between hub and host. The addresses are public ones nothing here connects to."""
import asyncio
import json
import os
import stat
import time

import httpx
import pytest

from daemonsight import db, home, homeban, hub, settings
from daemonsight.collector import cutoff, upload
from daemonsight.collector.runner import Collector
from daemonsight.collector.sources import SourceUnavailable
from daemonsight.collector.sources import crowdsec as cs
from daemonsight.config import Config
from daemonsight.notify import channels
from daemonsight.remote import crowdsec as remote_crowdsec
from daemonsight.web.app import create_app
from tests.test_hub import hub_cfg, token, uploader_for  # noqa: F401

HOME, OLD, OTHER = "1.2.3.4", "1.2.9.9", "5.6.7.8"
V6 = "2a00:1450::5"
NAME = "home.example.com"
NOW = 1_798_560_000.0
HOOK = "https://hooks.slack.com/services/T000/B000/XXXXsecretXXXX"


def run(coro):
    return asyncio.run(coro)


# --- the setting ---------------------------------------------------------------------------

def test_the_setting_takes_names_addresses_and_ranges():
    assert home.clean_items(["Home.Example.com.", "", " 1.2.3.4 ", "1.2.3.4/32", "2a00:1450::/56", "1.2.0.0/16"]) == \
        [NAME, HOME, "2a00:1450::/56", "1.2.0.0/16"]


@pytest.mark.parametrize("bad", ["10.0.0.1", "192.168.0.0/24", "127.0.0.1", "100.64.0.1", "fe80::1", "fd00::/48", "0.0.0.0/0", "1.0.0.0/8",
                                 "2a00::/32", "224.0.0.1", "localhost", "a b.example.com", "x;rm.example.com", "1.2.3", "1.2.3.4%eth0", "https://a.example.com"])
def test_the_setting_refuses(bad):
    with pytest.raises(ValueError):
        home.clean_items([bad])


def test_a_scoped_address_never_reaches_a_command():
    assert home.net_of("2a00::1%$(reboot)") is None


# --- looking it up -------------------------------------------------------------------------

class Dns:
    """Both resolvers. `answers[resolver][type]` is a list of (record type, data), an int (a DNS status), or an exception."""

    def __init__(self):
        self.asked = []
        self.answers = {"cloudflare-dns.com": {}, "dns.google": {}}

    def both(self, a=None, aaaa=None):
        for v in self.answers.values():
            v.update({"A": a, "AAAA": aaaa})

    def client(self):
        def handle(req: httpx.Request):
            kind = req.url.params["type"]
            self.asked.append((req.url.host, req.url.params["name"], kind))
            got = self.answers[req.url.host].get(kind)
            if isinstance(got, Exception):
                raise got
            if isinstance(got, httpx.Response):
                return got
            if isinstance(got, int):
                return httpx.Response(200, json={"Status": got, "Question": []})
            body = {"Status": 0, "TC": False, "Question": [{"name": "x", "type": 1}]}
            if got:
                body["Answer"] = [{"name": "x", "type": t, "TTL": 300, "data": d} for t, d in got]
            return httpx.Response(200, json=body)
        return httpx.AsyncClient(transport=httpx.MockTransport(handle))


def test_an_answer_through_a_cname_and_both_kinds_of_address():
    d = Dns()
    d.both([(5, "router.example.net."), (1, HOME)], [(5, "router.example.net."), (28, V6)])
    assert run(home.resolve(d.client(), NAME)) == [HOME, V6]
    assert {h for h, _n, _t in d.asked} == {"cloudflare-dns.com"}            # the second is not asked when the first answers


@pytest.mark.parametrize("first", [httpx.ConnectError("no"), httpx.ReadTimeout("slow"), httpx.Response(503), httpx.Response(200, text="<html>"),
                                   httpx.Response(200, json=[1]), 2, 3, None, [(1, "10.6.0.1")]])
def test_the_second_resolver_is_asked_when_the_first_is_no_use(first):
    d = Dns()
    d.answers["cloudflare-dns.com"] = {"A": first}
    d.answers["dns.google"] = {"A": [(1, HOME)]}
    assert run(home.resolve(d.client(), NAME)) == [HOME]


def test_a_private_answer_is_never_the_home_address():
    d = Dns()
    d.both([(1, "10.6.0.1"), (1, "100.64.3.2"), (1, "127.0.0.1")], [(28, "fd00::1")])
    with pytest.raises(home.LookupFailed, match="only a private address"):
        run(home.resolve(d.client(), NAME))


@pytest.fixture
def hubdb(hub_cfg, token):  # noqa: F811
    conn = db.connect_writer(hub_cfg.db_path)
    settings.save(conn, hub_cfg, {"home.addresses": [NAME]}, "t")
    return conn


def rules(conn, host="testhost"):
    return {f["rule"]: f for f in db.open_findings(conn, host)}


def test_a_changed_address_is_followed_and_a_failed_lookup_keeps_the_last(hub_cfg, hubdb):  # noqa: F811
    d = Dns()
    d.both([(1, OLD)])
    chore = home.Chore(hub_cfg, hubdb, d.client())
    now = lambda: home.current([NAME], home.load(hubdb))      # noqa: E731
    run(chore.run_once(NOW))
    assert now() == {"addresses": [OLD], "names": {NAME: [OLD]}, "old": []}
    asked = len(d.asked)
    run(chore.run_once(NOW + 60))
    assert len(d.asked) == asked                                             # every ten minutes, not every pass
    d.both([(1, HOME)])
    run(chore.run_once(NOW + 700))
    assert now() == {"addresses": [HOME], "names": {NAME: [HOME]}, "old": [OLD]}
    d.both(httpx.ConnectError("down"))
    for t in range(1400, 1400 + 3500, 120):
        run(chore.run_once(NOW + t))
    assert now()["addresses"] == [HOME] and "home.lookup" not in rules(hubdb)
    run(chore.run_once(NOW + 1400 + 3700))
    f = rules(hubdb)["home.lookup"]
    assert f["severity"] == "medium" and HOME in f["detail"] and "last good answer" in f["detail"]
    d.both([(1, HOME)])
    run(chore.run_once(NOW + 1400 + 4000))
    assert "home.lookup" not in rules(hubdb)
    settings.save(hubdb, hub_cfg, {"home.addresses": []}, "t")
    run(chore.run_once(NOW + 9000))
    assert home.load(hubdb)["names"] == {}


def test_a_name_that_never_answered_says_nothing_is_checked(hub_cfg, hubdb):  # noqa: F811
    d = Dns()
    d.both(3)
    chore = home.Chore(hub_cfg, hubdb, d.client())
    run(chore.run_once(NOW))
    run(chore.run_once(NOW + 3700))
    assert "no host is checked" in rules(hubdb)["home.lookup"]["detail"]


def test_the_name_disagrees_with_the_firewall():
    h = {"addresses": [OLD], "names": {NAME: [OLD]}, "old": []}
    assert home.stale(h, [("fw", HOME)]) == {"firewall": "fw", "address": HOME, "name": NAME, "says": OLD}
    assert home.stale(h, [("fw", HOME), ("fw", OLD)]) is None                 # two lines, one of them matches
    assert home.stale(h, [("fw", V6)]) is None                                # the name has no IPv6 address: nothing to compare
    assert home.stale({**h, "addresses": [OLD, "1.2.0.0/16"]}, [("fw", HOME)]) is None
    s = {"names": {NAME: {}}, "stale": {"firewall": "fw", "address": HOME, "name": NAME, "says": OLD, "since": NOW}}
    assert home.evaluate([NAME], s, NOW + 60) == []
    assert [f.rule for f in home.evaluate([NAME], s, NOW + 1801)] == ["home.dns_stale"]


def test_who_is_remote():
    h = {"addresses": [HOME, "2a00:1450::/56"]}
    assert home.is_remote(OTHER, h)
    assert not any(home.is_remote(a, h) for a in (HOME, "2a00:1450::9", "10.6.0.3", "100.64.0.9", None, "unknown", "testclient"))


# --- CrowdSec on a host --------------------------------------------------------------------

def alert(value, *, origin="crowdsec", scenario="crowdsecurity/ssh-bf", dur="3h59m58s", kind="ban", **extra):
    """One alert as `cscli decisions list -o json` prints it (pkg/models/alert.go and decision.go, v1.8.3)."""
    scope = "Range" if "/" in value else "Ip"
    return {"capacity": 5, "created_at": "2026-12-29T15:04:58Z", "events": [], "events_count": 6, "id": 86, "labels": None, "message": "m",
            "scenario": scenario, "simulated": False, "source": {"ip": value, "scope": scope, "value": value},
            "decisions": [{"duration": dur, "id": 7, "origin": origin, "scenario": scenario, "scope": scope, "type": kind, "value": value,
                           "simulated": False, **extra}]}


SETS = {"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}},
                     {"set": {"family": "ip", "name": "crowdsec-blacklists-CAPI", "table": "crowdsec", "type": "ipv4_addr", "handle": 3, "flags": ["timeout"]}},
                     {"set": {"family": "ip6", "name": "crowdsec6-blacklists-CAPI", "table": "crowdsec6", "type": "ipv6_addr", "handle": 3, "flags": ["timeout"]}},
                     {"set": {"family": "ip", "name": "addr-set-sshd", "table": "f2b-table", "type": "ipv4_addr", "handle": 9}}]}


class Box:
    """cscli and nft as programs on PATH: each answers from files, and logs how it was called."""

    def __init__(self, tmp_path, monkeypatch, nft=True):
        self.dir = tmp_path / "bin"
        self.dir.mkdir()
        self.log = self.dir / "log"
        self.log.write_text("")
        self.decisions([])
        self.allow([])
        self.blocked()
        (self.dir / "sets").write_text(json.dumps(SETS))
        self._program("cscli", f'''echo "cscli $*" >> {self.log}
[ -f {self.dir}/broken ] && {{ echo 'level=fatal msg="unable to retrieve decisions: connection refused"' >&2; exit 1; }}
case "$1 $2" in "decisions list") cat {self.dir}/decisions;; "allowlists list") cat {self.dir}/allow;; "bouncers list") echo "[]";; *) exit 9;; esac''')
        if nft:
            self._program("nft", f'''echo "nft $*" >> {self.log}
[ "$1" = "-j" ] && {{ cat {self.dir}/sets; exit 0; }}
grep -qxF "$5 $6" {self.dir}/blocked && exit 0
echo "Error: Could not process rule: No such file or directory" >&2; exit 1''')
        monkeypatch.setenv("PATH", f"{self.dir}:/usr/bin:/bin")

    def _program(self, name, body):
        p = self.dir / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)

    def decisions(self, alerts):
        (self.dir / "decisions").write_text(json.dumps(alerts))

    def allow(self, lists):
        (self.dir / "allow").write_text(json.dumps(lists))

    def blocked(self, *pairs):
        (self.dir / "blocked").write_text("".join(f"{s} {{ {a} }}\n" for s, a in pairs))

    def broken(self, on=True):
        (self.dir / "broken").touch() if on else (self.dir / "broken").unlink()

    def calls(self, start="cscli"):
        return [x for x in self.log.read_text().splitlines() if x.startswith(start)]


def told(*addresses, remote=True, names=None, old=()):
    return {"addresses": list(addresses) or [HOME], "names": names or {}, "old": list(old), "remote": remote}


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


def snap(source, data):
    return {source: db.Snapshot(source=source, taken_at=NOW, ok=True, error=None, data=data)}


def bans(data, h=None, now=None):
    return [f for f in homeban.rule(snap("crowdsec", data), Config(), {"home": h or told(), "now": now or time.time()}) if f.rule == "ban.home"]


def test_a_local_ban_that_the_firewall_enforces(box):
    box.decisions([alert(HOME), alert(HOME, scenario="x", simulated=True), alert(OTHER)])
    box.blocked(("crowdsec-blacklists-CAPI", HOME))
    s = cs.CrowdsecSource()
    s.home = told()
    data = run(s.collect())
    (f,) = bans(data)
    assert f.severity == "high" and f.fix == f"sudo cscli decisions delete --ip {HOME}"
    assert "dropping everything" in f.detail and "crowdsecurity/ssh-bf" in f.detail and "Until 20" in f.detail
    assert not any("--all" in c or "-a " in c or "delete" in c or " add" in c for c in box.calls())       # only list, never the whole blocklist


def test_a_range_ban_that_covers_home_but_is_not_enforced(box):
    box.decisions([alert("1.2.3.0/24", origin="cscli", scenario="manual")])
    s = cs.CrowdsecSource()
    s.home = told()
    (f,) = bans(run(s.collect()))
    assert "1.2.3.0/24, which covers your home address 1.2.3.4" in f.title
    assert f.fix == "sudo cscli decisions delete --range 1.2.3.0/24" and "isn't blocking it at the moment" in f.detail


def test_a_shared_blocklist_ban_shows_only_in_the_firewall(box):
    box.blocked(("crowdsec-blacklists-CAPI", HOME))
    s = cs.CrowdsecSource()
    s.home = told()
    (f,) = bans(run(s.collect()))
    assert "firewall bouncer is blocking" in f.title and "CAPI" in f.detail
    assert f.fix.splitlines() == [f"sudo cscli decisions delete --ip {HOME}", "sudo cscli allowlists create home -d 'Addresses that must never be banned'",
                                  f"sudo cscli allowlists add home {HOME} -d 'My home address'"]


def test_home_ranges_are_asked_both_ways(box):
    s = cs.CrowdsecSource()
    s.home = told("1.2.0.0/16")
    box.decisions([alert(HOME)])
    (f,) = bans(run(s.collect()), told("1.2.0.0/16"))
    assert HOME in f.title and "can't tell" in f.detail
    assert [c for c in box.calls() if "--range" in c] == ["cscli decisions list --range 1.2.0.0/16 -o json",
                                                          "cscli decisions list --range 1.2.0.0/16 --contained -o json"]


def test_cscli_runs_rarely_and_at_once_when_the_firewall_changes(box):
    s = cs.CrowdsecSource()
    s.home = told()
    run(s.collect())
    n = len(box.calls())
    run(s.collect())
    assert len(box.calls()) == n == 4 and len(box.calls("nft")) > 2
    box.blocked(("crowdsec-blacklists-CAPI", HOME))
    run(s.collect())
    assert len(box.calls()) == n + 2                    # the home address and the allowlists again; not every ban and the bouncers


def test_a_failed_read_does_not_end_a_ban(box):
    box.decisions([alert(HOME, dur="1h")])
    s = cs.CrowdsecSource()
    s.home = told()
    first = run(s.collect())
    box.broken()
    s._listed_at = 0
    for _ in range(3):
        data = run(s.collect())
    assert len(bans(data)) == 1 and "connection refused" in data["error"]
    assert "ban.unread" in {f.rule for f in homeban.rule(snap("crowdsec", data), Config(), {"home": told()})}
    assert bans(data, now=time.time() + 3700) == []                            # it stands until its own end, not longer
    again = cs.CrowdsecSource()                                                # the collector restarts while cscli is still broken
    again.restore(first)
    again.home = told()
    assert len(bans(run(again.collect()))) == 1


def test_no_crowdsec_and_no_nft(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SourceUnavailable):
        run(cs.CrowdsecSource().collect())
    b = Box(tmp_path, monkeypatch, nft=False)
    monkeypatch.setenv("PATH", f"{b.dir}:/bin")
    s = cs.CrowdsecSource(nft="nft-not-here")
    s.home = told()
    b.decisions([alert(HOME)])
    data = run(s.collect())
    assert data["blocked"] is None and "can't tell" in bans(data)[0].detail


def test_go_durations():
    assert cs.seconds("3h59m58s") == 14398 and cs.seconds("59.5s") == 59.5 and cs.seconds("-1h") == -3600 and cs.seconds("120ms") == 0.12
    assert cs.seconds("soon") is None and cs.seconds("") is None


def test_unexpected_output_is_an_error_not_an_all_clear():
    for bad in ('{"a": 1}', "not json"):
        with pytest.raises((cs.CommandFailed, ValueError)):
            cs.parse_decisions(bad, NOW)
    assert cs.parse_decisions("null", NOW) == [] == cs.parse_decisions("[]", NOW)


# --- fail2ban on a host --------------------------------------------------------------------

def jail(name="sshd", ips=(), ignore=(), actions=("iptables-multiport",)):
    return {"name": name, "ignoreip": list(ignore), "actions": list(actions), "logpaths": [], "units": [],
            "bans": [{"ip": i, "banned_at": "2026-12-29 10:05:00", "seconds": 600, "until": "2026-12-29 10:15:00"} for i in ips]}


def f2b(*jails, h=None):
    return homeban.rule(snap("fail2ban", {"jails": list(jails)}), Config(), {"home": h or told(), "now": NOW})


def test_fail2ban_bans():
    out = [f for f in f2b(jail(ips=[OTHER, HOME]), jail("web", ips=["1.2.3.0/24"], actions=["iptables-allports"])) if f.rule == "ban.home"]
    assert [f.fix for f in out] == [f"sudo fail2ban-client set sshd unbanip {HOME}", "sudo fail2ban-client set web unbanip 1.2.3.0/24"]
    assert "only this jail's ports" in out[0].detail and "every port" in out[1].detail and "covers your home address" in out[1].title


def test_fail2ban_prevention():
    named = told(names={NAME: [HOME]})
    lines = [f for f in f2b(jail(), jail("web", ignore=["127.0.0.1/8", HOME])) if f.rule == "ban.home_unlisted"]
    assert len(lines) == 1 and lines[0].severity == "medium" and "1 jail (sshd)" in lines[0].detail
    assert f2b(jail(ignore=[NAME]), h=named) == [] == f2b(jail(ignore=["1.2.0.0/16"]))
    (f,) = f2b(jail(ignore=[OLD]), h=told(names={NAME: [HOME]}, old=[OLD]))
    assert "old home address" in f.title and OLD in f.detail and f"::1 {NAME}." in f.detail
    assert f2b(jail(), h=told(remote=False)) == []                              # a host at home isn't reached from that address


def test_nothing_without_a_home_address():
    snaps = snap("fail2ban", {"jails": [jail(ips=[HOME])]})
    for h in (None, {"addresses": [], "names": {}, "old": [], "remote": True}):
        assert homeban.rule(snaps, Config(), {"home": h}) == []


def test_crowdsec_prevention():
    def f(lists, h=None):
        data = {"checked": [HOME], "bans": [], "blocked": [], "allowlists": lists, "error": None, "fails": 0}
        return homeban.rule(snap("crowdsec", data), Config(), {"home": h or told(), "now": NOW})

    lst = lambda *v, **k: {"name": "mine", "console": False, "items": [{"value": x, "until": k.get("until")} for x in v]}      # noqa: E731
    assert f(None) == []                                                        # not read yet: not known to be missing
    assert f([lst("1.2.0.0/16")]) == [] == f([lst(HOME)])
    (x,) = f([lst(HOME, until=NOW - 5)])                                        # an entry that has run out
    assert x.fix == f"sudo cscli allowlists add mine {HOME} -d 'My home address'"
    (x,) = f([lst(OLD)], told(old=[OLD]))
    assert "old home address" in x.title and x.fix.splitlines()[-1] == f"sudo cscli allowlists remove mine {OLD}"


def test_allowlist_reading():
    text = json.dumps([{"name": "a", "description": "", "items": [{"value": HOME, "expiration": "0001-01-01T00:00:00.000Z"},
                                                                  {"value": OLD, "expiration": "2026-12-30T00:00:00.000Z"}, {"value": "x"}]},
                       {"name": "org", "console_managed": True, "items": []}])
    a, org = cs.parse_allowlists(text)
    assert [i["until"] for i in a["items"]] == [None, 1798588800.0] and org["console"] is True


# --- between hub and host -------------------------------------------------------------------

@pytest.fixture
def pair(hub_cfg, token, tmp_path, monkeypatch):  # noqa: F811
    """A hub that knows the home address, and a collector's uploader that reaches it from OTHER."""
    hc = db.connect_writer(hub_cfg.db_path)
    settings.save(hc, hub_cfg, {"home.addresses": [NAME, V6]}, "t")
    db.set_meta(hc, {home.META: json.dumps({"names": {NAME: {"addresses": [HOME], "ok_at": time.time(), "tried_at": time.time()}}, "old": []})})
    cfg = Config(host_id="testhost", data_dir=str(tmp_path / "data"))
    (tmp_path / "data").mkdir()
    cfg.upload.token_file = str(tmp_path / "hub.token")
    (tmp_path / "hub.token").write_text(token)
    conn = db.connect_writer(cfg.db_path)
    up = uploader_for(cfg, create_app(hub_cfg), conn)

    def reach(ip=OTHER):
        up.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(hub_cfg), client=(ip, 1)), base_url="https://hub.test")
    reach()
    return hub_cfg, hc, cfg, conn, up, reach


def channel(hc, hub_cfg, name="Phone", host_use=True, kind="slack", config=None, secret=HOOK):  # noqa: F811
    v = {"kind": kind, "name": name, "config": config or {}, "severities": ["critical", "high"], "mode": "immediate", "send_resolved": False,
         "deadline_reminders": True, "skip_empty": True, "digest_freq": "daily", "digest_time": "08:00", "digest_weekday": 0, "digest_day": 1,
         "host_use": host_use}
    return channels.create(hc, hub_cfg.data_dir, v, secret, "t")


def test_the_host_learns_the_address_and_only_the_channels_it_may_use(pair):
    hub_cfg, hc, cfg, conn, up, reach = pair  # noqa: F811
    channel(hc, hub_cfg)
    channel(hc, hub_cfg, "Not for hosts", host_use=False)
    run(up.upload_once())
    assert homeban.load(conn) == {"addresses": [V6, HOME], "names": {NAME: [HOME]}, "old": [], "remote": True}
    p = cutoff.path(cfg.data_dir)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert [c["name"] for c in cutoff.load(cfg.data_dir)] == ["Phone"]
    reach("10.0.0.5")                                                           # the same host, now seen from inside the network
    run(up.upload_once())
    assert homeban.load(conn)["remote"] is False and not p.exists()


def test_turning_the_choice_off_takes_the_secret_back(pair):
    hub_cfg, hc, cfg, conn, up, _ = pair  # noqa: F811
    cid = channel(hc, hub_cfg)
    run(up.upload_once())
    ch = channels.get(hc, cid)
    channels.update(hc, hub_cfg.data_dir, cid, {**ch, "host_use": False}, None, False, "t")
    run(up.upload_once())
    assert not cutoff.path(cfg.data_dir).exists()


def test_an_older_hub_gets_no_crowdsec_snapshot(pair):
    _h, hc, cfg, conn, up, _ = pair
    db.put_snapshot(conn, "testhost", "crowdsec", time.time(), True, None, {"checked": [], "bans": []})
    sources = lambda: [s["source"] for s in upload.build(conn, cfg, (1, 2), 60)[0]["snapshots"]]      # noqa: E731
    assert sources() == []
    run(up.upload_once())
    assert sources() == ["crowdsec"]
    run(up.upload_once())
    assert db.get_snapshot(hc, "testhost", "crowdsec").data == {"checked": [], "bans": []}


def test_a_host_may_not_claim_the_hubs_findings():
    with pytest.raises(ValueError):
        hub.FindingIn(rule="home.lookup", key="k", severity="low", title="t", detail="d")
    hub.FindingIn(rule="ban.home", key="k", severity="high", title="t", detail="d")


def test_a_reply_is_checked_before_it_is_kept():
    ok = {"id": 1, "name": "Phone", "kind": "slack", "secret": HOOK}
    bad = [{**ok, "secret": "https://evil.example/x"}, {**ok, "kind": "email"}, {**ok, "name": "<b>"}, "x", {},
           {"id": 2, "name": "n", "kind": "ntfy", "config": {"server": "http://127.0.0.1", "topic": "t"}}]
    assert [c["id"] for c in cutoff.clean(bad + [ok])] == [1] and cutoff.clean({"a": 1}) == []
    assert homeban.clean({"addresses": ["x; reboot", HOME, 5], "names": [], "old": None}) == \
        {"addresses": [HOME], "names": {}, "old": [], "remote": False}
    assert homeban.clean(None) is None


# --- the ban on a running collector, and the message --------------------------------------

class Fixed:
    name, interval = "fail2ban", 60

    def __init__(self):
        self.ips = []

    async def collect(self):
        return {"jails": [jail(ips=self.ips, ignore=[HOME])]}

    def metrics(self, _d):
        return {}


def test_bans_are_recorded_uploaded_and_never_pruned(pair):
    hub_cfg, hc, cfg, _conn, up, _ = pair  # noqa: F811
    c = Collector(cfg, [Fixed()])
    homeban.save(c.conn, told())
    src = c.sources[0]
    src.ips = [HOME]
    run(c.step(src))
    src.ips = []
    run(c.step(src))
    kinds = lambda conn: [r["kind"] for r in conn.execute("SELECT kind FROM events WHERE host='testhost' AND kind LIKE 'home%' ORDER BY id")]    # noqa: E731
    assert kinds(c.conn) == ["home_ban", "home_unban"]
    run(up.upload_once())                                                       # the host was cut off for the whole ban: the hub still learns of it
    assert kinds(hc) == ["home_ban", "home_unban"]
    for conn in (c.conn, hc):
        db.prune(conn, time.time() + 10 * 365 * 86400, 1, 1, 1)
    assert kinds(hc) == kinds(c.conn) == ["home_ban", "home_unban"]


class Net:
    def __init__(self, status=200):
        self.sent, self.status = [], status
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, req):
        self.sent.append((str(req.url), json.loads(req.content)))
        return httpx.Response(self.status, text="ok")


def cut(tmp_path, *, ban=True):
    cfg = Config(host_id="vps", data_dir=str(tmp_path / "d"))
    (tmp_path / "d").mkdir()
    cfg.upload.url = "https://hub.test/api/v1/ingest"
    conn = db.connect_writer(cfg.db_path)
    db.set_meta(conn, {"upload.last_ok": NOW})
    cutoff.save(cfg.data_dir, cutoff.clean([{"id": 1, "name": "Phone", "kind": "slack", "secret": HOOK}]))
    if ban:
        db.reconcile_findings(conn, "vps", NOW, f2b(jail(ips=[HOME], ignore=[HOME])))
    return conn, cfg


def test_one_message_per_cut_off(tmp_path):
    conn, cfg = cut(tmp_path)
    net = Net()
    late = 3 * cfg.upload.interval + 200
    assert run(cutoff.check(conn, cfg, NOW + 60, net)) == 0                      # not cut off yet
    assert run(cutoff.check(conn, cfg, NOW + late, net)) == 1
    assert run(cutoff.check(conn, cfg, NOW + late + 600, net)) == 0 and len(net.sent) == 1
    url, body = net.sent[0]
    text = json.dumps(body)
    assert url == HOOK and "vps is cut off from DaemonSight" in text and f"unbanip {HOME}" in text and "secret" not in text
    assert [r["kind"] for r in conn.execute("SELECT kind FROM events")] == ["cutoff_sent"]
    db.set_meta(conn, {"upload.last_ok": NOW + 5000})                            # it came back, and was cut off again
    assert run(cutoff.check(conn, cfg, NOW + 5000 + late, net)) == 1


def test_a_failed_message_is_tried_again(tmp_path):
    conn, cfg = cut(tmp_path)
    net = Net(500)
    late = NOW + 3 * cfg.upload.interval + 200
    assert run(cutoff.check(conn, cfg, late, net)) == 0 and run(cutoff.check(conn, cfg, late + 60, net)) == 0 and len(net.sent) == 1
    net.status = 200
    assert run(cutoff.check(conn, cfg, late + 301, net)) == 1


def test_no_message_when_the_hub_is_only_down(tmp_path):
    conn, cfg = cut(tmp_path, ban=False)
    net = Net()
    assert run(cutoff.check(conn, cfg, NOW + 9999, net)) == 0 and net.sent == []


# --- what the hub shows --------------------------------------------------------------------

def test_a_channel_hosted_at_home_is_flagged(hub_cfg, hubdb):  # noqa: F811
    channel(hubdb, hub_cfg, "Own ntfy", kind="ntfy", config={"server": "https://ntfy.example.com", "topic": "t", "auth": "none"}, secret=None)
    d = Dns()
    d.both([(1, HOME)])
    run(home.Chore(hub_cfg, hubdb, d.client()).run_once(NOW))
    assert "Own ntfy" in rules(hubdb)["home.cutoff_channel"]["title"]


def test_a_quiet_remote_host_names_a_ban_as_a_cause(hub_cfg, hubdb):  # noqa: F811
    db.set_meta(hubdb, {home.META: json.dumps({"names": {NAME: {"addresses": [HOME]}}, "old": []})})
    for address, said in ((OTHER, True), ("10.0.0.4", False)):
        hubdb.execute("UPDATE hosts SET last_seen=?, max_interval=60, address=? WHERE id='testhost'", (NOW, address))
        hub.check_silent(hubdb, NOW + 1000, home_items=[NAME])
        f = rules(hubdb)["host.silent"]
        assert ("banning your home address" in f["detail"]) is said and bool(f["howto"]) is said


def test_opnsense_is_asked_about_the_home_address():
    entries, _ = remote_crowdsec.protected(None, {}, [], ["5.6.7.0/24"], "fw", [HOME])
    assert {e["value"]: e["whys"] for e in entries} == {"5.6.7.0/24": ["your never-ban list"], HOME: ["your home address"]}
