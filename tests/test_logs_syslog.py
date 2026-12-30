"""Wire formats and the rules for messages we keep."""

from datetime import datetime

import pytest

from daemonsight.logs import syslog

NOW = datetime.fromisoformat("2026-12-30T12:00:00Z").timestamp()
ADDRESS = "192.0.2.1"


def parse(text):
    return syslog.parse(text.encode(), ADDRESS, NOW)


def test_structured_data():
    line = parse(r'<165>1 2026-12-30T12:10:00.5+01:00 router.example.com sshd 12 - [meta s="a\]b\"c"][tag x="y"] accepted')
    assert (line.ts, line.received, line.severity) == (NOW - 2999.5, NOW, 5)
    assert (line.source, line.app, line.msg) == ("router.example.com", "sshd", "accepted")
    assert parse("<0>1 - - - - - - hello").source == ADDRESS
    assert parse("<0>1 - - - - - - hello").severity == 0


@pytest.mark.parametrize("stamp", ["Dec  3 04:05:06", "Dec 30 2026 04:05:06", "Dec 30 04:05:06 2026",
                                   "2026-12-30T04:05:06", "2022-01-01T00:00:00Z"])
def test_legacy_and_unusable_clocks(stamp):
    line = parse(f"<13>{stamp} host.example.com sudo[23]: test")
    assert (line.ts, line.source, line.app, line.msg, line.severity) == (NOW, "host.example.com", "sudo", "test", 5)


def test_missing_pri_junk_and_cut():
    line = parse("Dec 30 12:12:12 host.example.com kernel: notice")
    assert line.severity is None and line.kind == "kernel"
    assert parse("sshd: message").source == ADDRESS
    junk = syslog.parse(b"\xff\x1babc\tde\x00f\n", ADDRESS, NOW)
    assert junk.msg == "\ufffdabc def" and junk.source == ADDRESS and junk.kind == "system"
    assert parse("\x00\t") is None
    line = parse("1 - " + "s" * 120 + " " + "a" * 90 + " 1 - - " + "t" * 9000)
    assert len(line.source) == 64 and len(line.app) == 48 and len(line.msg) <= 8192
    assert line.msg.endswith(syslog.CUT)
    assert not parse("x" * 8192).msg.endswith(syslog.CUT)


@pytest.mark.parametrize("app,msg,kind", [
    ("filterlog", "1,2,3", "traffic"),
    ("unbound", "[35373:3] info: 192.0.2.10 api.example.com. AAAA IN", "dns"),
    ("unbound", "info: starting", "system"),
    ("caddy", "GET /", "web"),
    ("kernel", "boot", "kernel"),
    ("sshd", "Accepted", "signin"),
    ("sudo", "command", "signin"),
    ("login", "failed", "signin"),
    ("su", "session", "signin"),
    ("daemon", "pam_unix(login:session): opened", "signin"),
    ("audit", "Successful login from 192.0.2.1", "signin"),
    ("audit", "web sign-in failed", "signin"),
    ("audit", "action allowed system.status for user test", "housekeeping"),
    ("configd.py", "checking status", "housekeeping"),
    ("configd.py", "action failed", "system"),
    ("audit", "action not allowed", "system"),
    ("audit", "action allowed but failed", "system"),
    ("audit", "action allowed login", "signin"),
    ("audit", "configuration changed", "system"),
])
def test_rules(app, msg, kind):
    assert parse(f"<14>1 - host.example.com {app} - - - {msg}").kind == kind
