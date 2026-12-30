"""Who can get into a host: the readers (against the real sshd, ssh-keygen and cvtsudoers where they are installed), the rules and the page."""

import asyncio
import base64
import json
import os
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from daemonsight import access, db, hub
from daemonsight.collector import upload
from daemonsight.collector.sources import access as src
from daemonsight.config import Config
from daemonsight.web.app import create_app

from .test_exposure import FW_IP
from .test_hub import body, hub_cfg, post, token, uploader_for  # noqa: F401 (fixtures)
from .test_opnsense import _added, app_client, c, conn_of, fake  # noqa: F401 (fixtures)
from .test_web import client, login, seeded  # noqa: F401 (fixture)

SBIN = src.SBIN
SSHD = shutil.which("sshd", path=SBIN)
DAY = 86400
run = asyncio.run


def blob(n, kind="ssh-ed25519"):
    raw = len(kind).to_bytes(4, "big") + kind.encode() + (32).to_bytes(4, "big") + bytes([n]) * 32
    return base64.b64encode(raw).decode()


def fp(n):
    return src.parse_key(f"ssh-ed25519 {blob(n)}")["fp"]


# --- SSH settings ------------------------------------------------------------------------------------------------------------

@pytest.fixture
def sshd_config(tmp_path):
    """A main file that says no and an included file that says yes, as cloud-init leaves them."""
    if SSHD is None or shutil.which("ssh-keygen") is None:
        pytest.skip("no OpenSSH here")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", tmp_path / "hostkey"], check=True)
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "50-cloud-init.conf").write_text("PasswordAuthentication yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"HostKey {tmp_path}/hostkey\nInclude {tmp_path}/conf.d/*.conf\n# PermitRootLogin no\nPasswordAuthentication no\nPermitRootLogin yes\n"
                    "Match User guest\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n")
    return main


def settings(path, user=None):
    try:
        return run(src.AccessSource(sshd_config=str(path))._settings(SSHD, user))
    except src.CommandFailed as exc:
        if "privilege separation" in str(exc).lower():
            pytest.skip(str(exc))
        raise


def test_the_settings_in_effect_are_read_not_one_file(sshd_config, tmp_path):
    s = settings(sshd_config)
    assert s["passwordauthentication"] == "yes" and s["permitrootlogin"] == "yes" and s["port"] == ["22"]
    assert src.password_alone(s)
    assert src.set_in("passwordauthentication", str(sshd_config)) == {"file": f"{tmp_path}/conf.d/50-cloud-init.conf", "line": 1, "value": "yes"}
    assert src.set_in("permitrootlogin", str(sshd_config))["line"] == 5            # the commented one doesn't count
    assert src.set_in("kbdinteractiveauthentication", str(sshd_config)) is None     # only inside a Match block


def test_a_match_block_counts_for_its_account(sshd_config):
    assert src.password_alone(settings(sshd_config, "root")) and not src.password_alone(settings(sshd_config, "guest"))


def test_a_broken_config_is_an_error_not_an_empty_result(sshd_config):
    sshd_config.write_text(sshd_config.read_text() + "NoSuchOption yes\n")
    with pytest.raises(src.CommandFailed):
        run(src.AccessSource(sshd_config=str(sshd_config))._settings(SSHD, None))


@pytest.mark.parametrize("s, alone", [
    ({"passwordauthentication": "yes"}, True),
    ({"passwordauthentication": "no", "kbdinteractiveauthentication": "yes", "usepam": "yes"}, True),
    ({"passwordauthentication": "no", "kbdinteractiveauthentication": "yes", "usepam": "no"}, False),
    ({"passwordauthentication": "yes", "authenticationmethods": "publickey,password"}, False),
    ({"passwordauthentication": "yes", "authenticationmethods": "publickey password"}, True),
    ({"passwordauthentication": "yes", "authenticationmethods": "any"}, True),
    ({"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "usepam": "yes"}, False)])
def test_when_a_password_alone_is_enough(s, alone):
    assert src.password_alone(s) is alone


@pytest.mark.parametrize("s, ok", [
    ({}, True), ({"allowusers": ["bob", "al*"]}, True), ({"allowusers": ["bob"]}, False), ({"allowusers": ["alice@10.0.0.0/8"]}, True),
    ({"denyusers": ["alice"]}, False), ({"allowusers": ["*", "!alice"]}, False), ({"allowgroups": ["ops"]}, True), ({"allowgroups": ["wheel"]}, False),
    ({"denygroups": ["o?s"]}, False)])
def test_allow_and_deny_lists(s, ok):
    assert src.admitted(s, "alice", ["alice", "ops"]) is ok


# --- keys --------------------------------------------------------------------------------------------------------------------

def test_each_key_keeps_its_own_label(tmp_path):
    path = tmp_path / "authorized_keys"
    path.write_text(f"# mine\nssh-ed25519 {blob(1)} laptop of alice\n\nssh-ed25519 {blob(2)}\nnot a key\n"
                    f'command="echo \\"a b\\" # x",from="10.0.0.0/8" ssh-ed25519 {blob(3)} backup\nrestrict,cert-authority ssh-ed25519 {blob(4)} ca\n'
                    f"ssh-rsa {blob(5)} wrong type\n")
    keys, bad = src.read_keys(str(path))
    assert [(k["label"], k["line"]) for k in keys] == [("laptop of alice", 2), ("", 4), ("backup", 6), ("ca", 7)] and bad == 2
    assert keys[2]["limits"] == ["runs one command", "only from set addresses"] and keys[3]["limits"] == ["signs keys", "restricted"]
    assert "echo" not in json.dumps(keys)                   # an option's text can hold a secret
    if shutil.which("ssh-keygen"):
        for n in (1, 2):
            out = subprocess.run(["ssh-keygen", "-lf", "-"], input=f"ssh-ed25519 {blob(n)}\n", capture_output=True, text=True, check=True).stdout
            assert out.split()[1] == fp(n) == keys[n - 1]["fp"]


def test_a_key_file_that_is_not_one_leaks_nothing(tmp_path):
    (tmp_path / "secret").write_text("root:$6$hash:19000:0:99999:7:::\n")
    (tmp_path / "keys").symlink_to(tmp_path / "secret")
    assert src.read_keys(str(tmp_path / "keys")) == ([], 1)
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(OSError, match="not a regular file"):
        src.read_keys(str(tmp_path / "pipe"))
    (tmp_path / "big").write_bytes(b"x" * (src.MAX_FILE + 1))
    with pytest.raises(OSError, match="too large"):
        src.read_keys(str(tmp_path / "big"))
    assert src.parse_key(f"ssh-ed25519 {blob(1)} a\x1b[31mb\u202ec")["label"] == "a[31mbc"


def test_key_file_paths():
    a = {"user": "bob", "uid": 1001, "home": "/home/bob"}
    assert src.key_files(".ssh/authorized_keys /etc/keys/%u-%U %h/k 100%%", a) == \
        ["/home/bob/.ssh/authorized_keys", "/etc/keys/bob-1001", "/home/bob/k", "/home/bob/100%"]
    assert src.key_files("none", a) == []


def journal(*rows):
    return "\n".join(json.dumps({"__REALTIME_TIMESTAMP": str(int(at * 1e6)), "MESSAGE": msg}) for at, msg in rows)


def test_sign_ins_from_the_journal():
    s = src.AccessSource()
    s._add(journal((100, f"Accepted publickey for bob from 198.51.100.7 port 50000 ssh2: ED25519 {fp(1)}"),
                   (300, f"Accepted publickey for bob from 2001:db8::1 port 50000 ssh2: ED25519 {fp(1)}"),
                   (200, f"Accepted publickey for bob from 198.51.100.7 port 50000 ssh2: ED25519 {fp(1)}"),
                   (150, "Accepted password for amy from 198.51.100.8 port 50001 ssh2"),
                   (160, "Accepted keyboard-interactive/pam for amy from 198.51.100.8 port 50001 ssh2"),
                   (170, f"Accepted publickey for amy from 198.51.100.8 port 1 ssh2: ED25519-CERT {fp(2)} ID x CA ED25519 {fp(9)} (serial 5) CA ED25519 {fp(3)}"),
                   (180, "Accepted nonsense"), (190, ["binary"])) + "\nnot json")
    got = {(u["account"], u["method"], u["fp"]): (u["at"], u["from"]) for u in s._uses.values()}
    assert got == {("bob", "publickey", fp(1)): (300.0, "2001:db8::1"), ("amy", "password", ""): (150.0, "198.51.100.8"),
                   ("amy", "keyboard-interactive", ""): (160.0, "198.51.100.8"), ("amy", "publickey", fp(2)): (170.0, "198.51.100.8"),
                   ("amy", "publickey", fp(3)): (170.0, "198.51.100.8")}


def test_the_journal_read_continues_and_shows_its_errors(tmp_path, monkeypatch):
    tool = tmp_path / "journalctl"
    tool.write_text(f'#!/bin/sh\necho "$*" >> {tmp_path}/log\ncat {tmp_path}/err >&2 2>/dev/null\nexit 1\n')
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    s = src.AccessSource()
    assert run(s._sign_ins(1_000_000_000)) is None and s._read_to == 1_000_000_000     # exit 1 and no message: no such entries
    assert run(s._sign_ins(1_000_000_300)) is None
    since = [next(w for w in line.split() if w.startswith("--since")) for line in (tmp_path / "log").read_text().splitlines()]
    assert since == [f"--since=@{1_000_000_000 - 180 * DAY}", "--since=@999999940"]
    (tmp_path / "err").write_text("Failed to open journal: Permission denied\n")
    assert "Permission denied" in run(s._sign_ins(1_000_000_600)) and s._read_to == 1_000_000_300      # the gap is read next time


# --- sudo --------------------------------------------------------------------------------------------------------------------

def person(user, uid, *groups, gids=()):
    return {"user": user, "uid": uid, "groups": list(groups), "gids": set(gids), "shell": True}


SUDOERS = """Defaults env_reset
User_Alias OPS = bob, !eve
Cmnd_Alias WEB = /usr/bin/systemctl restart web, /usr/bin/journalctl -u web
%sudo ALL=(ALL:ALL) ALL
OPS ALL=(root) WEB
#1005 ALL=NOPASSWD: ALL, !/usr/bin/passwd
%ops otherhost=(ALL) ALL
db ALL=(postgres) /usr/bin/psql, (root) NOPASSWD: /usr/bin/id
sh ALL=(root) /bin/bash
ALL ALL=(root) /usr/bin/uptime
"""


@pytest.fixture
def doc(tmp_path):
    if shutil.which("cvtsudoers") is None:
        pytest.skip("no sudo here")
    (tmp_path / "sudoers").write_text(SUDOERS)
    return json.loads(subprocess.run(["cvtsudoers", "-e", "-f", "json", tmp_path / "sudoers"], capture_output=True, text=True, check=True).stdout)


def test_what_sudo_allows(doc):
    def rights(*a, **k):
        got = src.sudo_rights(doc, person(*a, **k), {"web01"})
        return got and (got["full"], got["via"], got["nopasswd"], got["commands"])
    assert rights("alice", 1000, "alice", "sudo") == (True, "group sudo", False, [])
    assert rights("bob", 1001, "bob") == (False, "a sudoers rule", False, ["/usr/bin/systemctl restart web", "/usr/bin/journalctl -u web"])
    assert rights("svc", 1005) == (True, "a sudoers rule", True, [])          # an excluded command doesn't make it limited
    assert rights("carl", 1002, "ops") is None                              # a rule for another host
    assert rights("db", 1003) == (False, "a sudoers rule", True, ["postgres: /usr/bin/psql", "/usr/bin/id"])
    assert rights("sh", 1004) == (True, "a sudoers rule", False, [])          # a root shell is everything
    assert rights("eve", 1006) is None
    everyone = src.sudo_rights(doc, src.EVERYONE, {"web01"})
    assert not everyone["full"] and everyone["commands"] == ["/usr/bin/uptime"]


@pytest.mark.parametrize("rules, free", [
    ("%sudo ALL=(ALL:ALL) ALL\nal ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart web", False),      # everything else still asks
    ("%sudo ALL=(ALL:ALL) ALL\nal ALL=(ALL) NOPASSWD: ALL", True),
    ("al ALL=(ALL) NOPASSWD: ALL\n%sudo ALL=(ALL:ALL) ALL", False),                                  # the last rule that matches wins
    ("%sudo ALL=(ALL:ALL) ALL\nal ALL=(root) NOPASSWD: /bin/bash", True),                            # a root shell without a password
    ("al ALL=(ALL) NOPASSWD: ALL\nal ALL=(root) /bin/bash", True),
])
def test_whether_full_rights_ask_for_a_password(tmp_path, rules, free):
    if shutil.which("cvtsudoers") is None:
        pytest.skip("no sudo here")
    (tmp_path / "sudoers").write_text(rules + "\n")
    doc = json.loads(subprocess.run(["cvtsudoers", "-e", "-f", "json", tmp_path / "sudoers"], capture_output=True, text=True, check=True).stdout)
    got = src.sudo_rights(doc, person("al", 1000, "sudo"), {"web01"})
    assert got["full"] and got["nopasswd"] is free


def test_a_skipped_include_makes_the_read_incomplete(tmp_path, monkeypatch):
    if shutil.which("cvtsudoers") is None:
        pytest.skip("no sudo here")
    (tmp_path / "d").mkdir()
    os.chmod(tmp_path / "d", 0o777)                         # sudo ignores a directory anyone can write to
    (tmp_path / "d" / "x").write_text("mallory ALL=(ALL) ALL\n")
    (tmp_path / "sudoers").write_text(f"root ALL=(ALL) ALL\n@includedir {tmp_path}/d\n")
    roots, error, read = run(src.AccessSource(sudoers=str(tmp_path / "sudoers"))._roots([person("root", 0), person("dock", 1000, "docker")]))
    assert error and str(tmp_path / "d") in error and read
    assert [(r["account"], r["via"]) for r in roots] == [("root", "the root account"), ("dock", "group docker")]
    (tmp_path / "sudoers").write_text("bad bad\n")
    _roots, error, read = run(src.AccessSource(sudoers=str(tmp_path / "sudoers"))._roots([person("root", 0)]))
    assert error and not read


# --- rules -------------------------------------------------------------------------------------------------------------------

def key(n, account="bob", label="", line=1):
    return {"account": account, "fp": fp(n), "type": "ssh-ed25519", "label": label, "limits": [], "file": f"/home/{account}/.ssh/authorized_keys", "line": line}


def root(account, full=True, via="group sudo", commands=()):
    return {"account": account, "full": full, "via": via, "nopasswd": False, "shell": True, "commands": list(commands)}


def reading(keys=(), roots=(), uses=(), passwords=(), root_password=False, **extra):
    accounts = [{"user": "root", "uid": 0, "password_set": True, "password": root_password, "key": True}] + \
        [{"user": u, "uid": 1000 + i, "password_set": True, "password": True, "key": True} for i, u in enumerate(passwords)]
    return {"available": True, "accounts": accounts, "keys": list(keys), "key_errors": [], "bad_lines": 0, "uses": list(uses), "uses_from": 1.0, "read_to": 2.0,
            "uses_error": None, "roots": [root("root", via="the root account"), *roots], "sudo_error": None, "sudo_read": True,
            "ssh": {"installed": True, "error": None, "unchecked": 0, "unit": "ssh", "settings": {"port": ["22"], "passwordauthentication": "yes" if passwords else "no"},
                    "set_in": {"passwordauthentication": {"file": "/etc/ssh/sshd_config.d/50-cloud-init.conf", "line": 1, "value": "yes"}, "permitrootlogin": None}}, **extra}


class Box:
    def __init__(self, tmp_path):
        self.cfg = Config(host_id="web01", data_dir=str(tmp_path))
        self.conn, self.now = db.connect_writer(self.cfg.db_path), time.time()

    def ports(self, public):
        ip = "203.0.113.9" if public else "10.0.0.9"
        db.put_snapshot(self.conn, "web01", "ports", self.now, True, None, {
            "addresses": [{"ip": ip, "iface": "eth0", "scope": "public" if public else "private"}],
            "listeners": [{"proto": "tcp", "port": 22, "addresses": ["0.0.0.0"], "scope": "all", "process": "sshd", "owner": {"kind": "unit", "id": "ssh.service"}}]})

    def read(self, data=None, ok=True, error=None):
        if data is not None:
            db.put_snapshot(self.conn, "web01", "access", self.now, ok, error, data)
        access.check(self.conn, self.cfg, "web01", self.now)
        return {(r["rule"].removeprefix("access."), r["key"]): r["severity"] for r in db.open_findings(self.conn, "web01")}

    def finding(self, rule):
        return next(r for r in db.open_findings(self.conn, "web01") if r["rule"] == f"access.{rule}")

    def events(self):
        return [e["title"] for e in db.recent_events(self.conn, "web01")]


@pytest.fixture
def box(tmp_path):
    b = Box(tmp_path)
    yield b
    b.conn.close()


def test_the_first_read_is_not_news(box):
    assert box.read(reading([key(1), key(2)], [root("bob")])) == {}
    assert box.read(reading([key(1), key(2)], [root("bob")])) == {}


def test_a_new_key_is_reported_until_it_is_named_or_gone(box):
    box.read(reading([key(1)], [root("bob")]))
    got = box.read(reading([key(1), key(2, label="laptop", line=2), key(3, "amy")], [root("bob")]))
    assert got == {("new_key", f"bob:{fp(2)}"): "high", ("new_key", f"amy:{fp(3)}"): "medium"}      # bob can act as root, amy can't
    f = next(r for r in db.open_findings(box.conn, "web01") if r["severity"] == "high")
    assert f["title"] == 'New SSH key for bob: "laptop"' and "line 2 of /home/bob/.ssh/authorized_keys" in f["detail"] and f["fix"] == "sudoedit /home/bob/.ssh/authorized_keys"
    access.set_name(box.conn, fp(2), "Bob's laptop", box.now)
    assert box.read() == {("new_key", f"amy:{fp(3)}"): "medium"}
    assert box.read(reading([key(1), key(2)], [root("bob")])) == {} and f"SSH key {fp(3)[:15]}… no longer opens amy" in box.events()
    assert box.read(reading([key(1), key(2), key(3, "amy")], [root("bob")])) == {("new_key", f"amy:{fp(3)}"): "medium"}      # back again is news again


def test_a_named_key_is_known_wherever_it_turns_up(box):
    access.set_name(box.conn, fp(7), "Phone", box.now)
    box.read(reading([key(1)]))
    assert box.read(reading([key(1), key(7)])) == {}


def test_an_unreadable_file_neither_forgets_nor_hides_keys(box):
    box.read(reading([key(1), key(2)], key_errors=["/home/x/.ssh/authorized_keys: Input/output error"]))
    assert box.read(reading([key(1)], key_errors=["/home/bob/.ssh/authorized_keys: Input/output error"])) == {("unread", "keys"): "low"}
    assert box.read(reading([key(1), key(2)])) == {}                                    # it was never gone
    assert box.read(reading([key(1), key(2), key(3)], key_errors=["x: no"])) == {("unread", "keys"): "low", ("new_key", f"bob:{fp(3)}"): "medium"}


def test_unused_keys_after_ninety_days_of_watching(box):
    use = {"account": "bob", "method": "publickey", "fp": fp(1), "at": box.now, "from": "198.51.100.7"}
    data = reading([key(1), key(2)], uses=[use])
    box.read(data)
    box.now += 89 * DAY
    assert box.read(data) == {}
    box.now += 1.5 * DAY
    assert box.read(data) == {("unused_key", f"bob:{fp(1)}"): "low", ("unused_key", f"bob:{fp(2)}"): "low"}
    details = {r["key"][-43:]: r["detail"] for r in db.open_findings(box.conn, "web01")}
    assert any("It last signed in 90 days ago" in d for d in details.values()) and any("No sign-in with it was seen in the 90 days" in d for d in details.values())
    assert box.read({**data, "uses": [{**use, "at": box.now - DAY}]}) == {("unused_key", f"bob:{fp(2)}"): "low"}
    assert box.read({**data, "uses_error": "journalctl: no"}) == {("unread", "uses"): "low"}      # without sign-ins nothing can be called unused


def test_new_root_rights(box):
    few = ["/usr/bin/systemctl restart webapp"]
    box.read(reading(roots=[root("bob")]))
    assert box.read(reading(roots=[root("bob"), root("webapp", False, "a sudoers rule", few)])) == {("new_root", "webapp:limited"): "low"}
    assert box.read(reading(roots=[root("bob"), root("webapp")])) == {("new_root", "webapp:full"): "high"}      # a few commands became everything
    f = box.finding("new_root")
    assert f["title"] == "webapp can now act as root" and f["fix"] == "sudo gpasswd -d webapp sudo"
    assert not any("webapp can no longer" in e for e in box.events())
    db.accept_finding(box.conn, "web01", "access.new_root", "webapp:full", "meant it", "admin", box.now)
    box.read()
    assert box.finding("new_root")["title"]                                 # accepted, so it stays with its note
    assert box.read(reading(roots=[root("bob"), root("webapp", False, commands=few)])) == {}      # cut down again: an event, not a finding
    assert "webapp can no longer act as root" in box.events() and box.read(reading(roots=[root("bob")])) == {} and "webapp can no longer use sudo" in box.events()


def test_sudo_that_could_not_be_read_at_first_is_not_news_later(box):
    broken = reading(sudo_error="cvtsudoers: syntax error", sudo_read=False)
    assert box.read(broken) == {("unread", "sudo"): "low"}
    assert box.read(reading(roots=[root("bob")])) == {}                     # the first time its rules were read
    assert box.read(broken) == {("unread", "sudo"): "low"} and box.read(reading(roots=[root("bob")])) == {}
    assert box.read(reading(roots=[root("bob"), root("eve")])) == {("new_root", "eve:full"): "high"}


def test_password_sign_in_is_rated_by_reach(box):
    data = reading([key(1, "amy")], passwords=["amy", "bob"], root_password=True)
    box.ports(public=False)
    assert box.read(data) == {("ssh_password", "ssh"): "low", ("ssh_root", "root"): "medium"}
    box.ports(public=True)
    assert box.read(data) == {("ssh_password", "ssh"): "high", ("ssh_root", "root"): "high"}
    f = box.finding("ssh_password")
    assert "/etc/ssh/sshd_config.d/50-cloud-init.conf, line 1" in f["detail"] and "It works for amy and bob" in f["detail"]
    assert "Add a key for bob first" in f["howto"] and "sshd_config.d/00-passwords.conf" in f["fix"] and "sudo sshd -t && sudo systemctl reload ssh" in f["fix"]
    assert box.read(reading([key(1, "amy")])) == {}
    data["accounts"] = [{**a, "password_set": False} for a in data["accounts"]]
    assert box.read(data) == {}                                             # no account has a password to guess
    data["accounts"] = [{**a, "password_set": None} for a in data["accounts"]]
    assert len(box.read(data)) == 2                                         # not known: say so rather than stay quiet
    db.put_snapshot(box.conn, "web01", "ports", box.now, True, None, {"addresses": [], "listeners": []})
    assert box.read(data) == {}                                             # the SSH server isn't running


def test_a_forward_on_the_firewall_makes_a_lan_host_reachable(c, hub_cfg, fake, tmp_path):  # noqa: F811
    from daemonsight.cve import exposure
    conn = conn_of(hub_cfg)
    db.put_snapshot(conn, "lan", "ports", time.time(), True, None, {
        "addresses": [{"ip": FW_IP, "iface": "eth0", "scope": "private"}],
        "listeners": [{"proto": "tcp", "port": 80, "addresses": ["0.0.0.0"], "scope": "all", "process": "sshd", "owner": None}]})
    assert exposure.port_reach(conn, hub_cfg, "lan", {80}) is None
    _added(c, hub_cfg, fake)
    assert exposure.port_reach(conn, hub_cfg, "lan", {80}) == "port 80 is reached through forward 'Web server' on fw1"
    assert exposure.port_reach(conn, hub_cfg, "lan", {22}) is None


@pytest.mark.parametrize("data", [
    {"available": True, "ssh": {}, "accounts": [], "keys": [], "roots": []}, {"available": True, "ssh": {"installed": True}, "accounts": ["x"], "keys": [], "roots": []},
    reading([{**key(1), "fp": "<script>"}]), reading([{**key(1), "file": "/a\nrm -rf /"}]), reading(uses_from=float("nan"))])
def test_data_in_another_shape_is_said_to_be_unreadable(box, data):
    assert box.read(data) == {("unread", "data"): "low"}


def test_a_failed_read_or_check_is_a_finding(box, monkeypatch):
    box.read(reading([key(1)]))
    assert box.read(reading([key(1)]), ok=False, error="TimeoutError: ") == {("unread", "read"): "low"}
    monkeypatch.setattr(access, "remember", lambda *a: 1 / 0)
    assert ("unread", "check") in box.read(reading([key(1)]))
    monkeypatch.undo()
    assert box.read() == {}


# --- between the collector and the hub -----------------------------------------------------------------------------------------

def collected(cfg, tok, tmp_path, data):
    cfg.upload.token_file = str(tmp_path / "hub.token")
    (tmp_path / "hub.token").write_text(tok + "\n")
    conn = db.connect_writer(cfg.db_path)
    db.put_snapshot(conn, "testhost", "access", time.time(), True, None, data)
    return conn


def test_the_hub_takes_what_the_collector_really_reads(seeded, hub_cfg, token, tmp_path):  # noqa: F811
    """This machine, read by the real reader, through a real upload to the page. A refused snapshot would refuse the whole upload."""
    data = run(src.AccessSource().collect())
    assert access.parse(data) is not None
    conn, hub_app = collected(seeded, token, tmp_path, data), create_app(hub_cfg)
    up, h = uploader_for(seeded, hub_app, conn), db.connect_writer(hub_cfg.db_path)
    run(up.upload_once())
    assert db.get_snapshot(h, "testhost", "access") is None and db.get_snapshot(h, "testhost", "system")      # not before the hub asks
    up = uploader_for(seeded, hub_app, conn)
    run(up.upload_once())
    assert db.get_snapshot(h, "testhost", "access").data == db.get_snapshot(conn, "testhost", "access").data
    page = login(TestClient(hub_app, follow_redirects=False)).get("/h/testhost/access")
    assert page.status_code == 200 and "the root account" in page.text
    conn.close(), h.close()


def test_an_older_hub_is_never_sent_the_new_source(seeded, hub_cfg, token, tmp_path, monkeypatch):  # noqa: F811
    conn, hub_app = collected(seeded, token, tmp_path, reading([key(1)])), create_app(hub_cfg)
    monkeypatch.setattr(hub, "TAKES", ())
    for _ in range(2):
        run(uploader_for(seeded, hub_app, conn).upload_once())
    assert db.get_meta(conn, "upload.takes") == ""
    db.set_meta(conn, {"upload.takes": "access"})               # the hub was newer once, and went back a version
    monkeypatch.setitem(hub.SOURCE_SHAPE, "access", {"no_such_field": list})
    with pytest.raises(upload.UploadError, match="422"):
        run(uploader_for(seeded, hub_app, conn).upload_once())
    run(uploader_for(seeded, hub_app, conn).upload_once())       # the next one goes through without it
    conn.close()


def test_a_host_cannot_make_these_findings_itself(hub_cfg, token):  # noqa: F811
    f = {"rule": "access.new_key", "key": "x", "severity": "low", "title": "t", "detail": "d"}
    assert post(TestClient(create_app(hub_cfg)), body(findings=[f]), token).status_code == 422


def test_removing_a_host_forgets_its_keys(hub_cfg, token):  # noqa: F811
    conn = db.connect_writer(hub_cfg.db_path)
    db.put_snapshot(conn, "testhost", "access", time.time(), True, None, reading([key(1)]))
    access.check(conn, hub_cfg, "testhost", time.time())
    assert conn.execute("SELECT COUNT(*) FROM access_seen").fetchone()[0]
    hub.revoke_host(conn, "testhost", purge=True)
    assert not conn.execute("SELECT COUNT(*) FROM access_seen").fetchone()[0]
    conn.close()


def test_a_database_from_before(tmp_path):
    path = tmp_path / "state.db"
    conn = db.connect_writer(path)
    conn.executescript("DROP TABLE access_seen; DROP TABLE key_names; PRAGMA user_version=14")
    conn.close()
    conn = db.connect_writer(path)
    assert access.names(conn) == {} and conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    conn.close()


# --- the page ----------------------------------------------------------------------------------------------------------------

@pytest.fixture
def site(hub_cfg, token):  # noqa: F811
    conn = db.connect_writer(hub_cfg.db_path)

    def read(data):
        db.put_snapshot(conn, "testhost", "access", time.time(), True, None, data)
        access.check(conn, hub_cfg, "testhost", time.time())
    read(reading([key(1, label="<b>x</b>")], [root("bob")], passwords=["bob"]))
    read(reading([key(1, label="<b>x</b>"), key(2)], [root("bob")], passwords=["bob"]))
    yield login(TestClient(create_app(hub_cfg), follow_redirects=False)), conn, read
    conn.close()


def test_naming_a_key_on_the_page(site):
    c, conn, _read = site
    page = c.get("/h/testhost/access").text
    assert "&lt;b&gt;x" in page and "<b>x" not in page and fp(2) in page and ">New<" in page and "50-cloud-init.conf" in page
    assert [r["rule"] for r in db.open_findings(conn, "testhost") if "key" in r["rule"]] == ["access.new_key"]
    r = c.post("/h/testhost/keys/name", data={"fp": fp(2), "name": "  Work   laptop ", "row": "key-bob-x"})
    assert r.status_code == 303 and r.headers["location"] == "/h/testhost/access#key-bob-x"
    page = c.get("/h/testhost/access").text
    assert "Named the key Work laptop." in page and ">New<" not in page
    assert not [r for r in db.open_findings(conn, "testhost") if "key" in r["rule"]]
    c.post("/h/testhost/keys/name", data={"fp": fp(2), "name": ""})
    assert access.names(conn) == {} and not [r for r in db.open_findings(conn, "testhost") if "key" in r["rule"]]      # still known


@pytest.mark.parametrize("data, headers, status", [
    ({"fp": "nope", "name": "x"}, {}, 303), ({"fp": fp(8), "name": "x"}, {}, 303), ({"fp": fp(2), "name": "x" * 61}, {}, 303), ({"fp": fp(2), "name": "a\u202eb"}, {}, 303),
    ({"fp": fp(2), "name": "x"}, {"Sec-Fetch-Site": "cross-site"}, 403), ({"fp": fp(2), "name": "x", "row": "//evil.example"}, {}, 303)])
def test_names_that_are_refused(site, data, headers, status):
    c, conn, _read = site
    r = c.post("/h/testhost/keys/name", data=data, headers=headers)
    assert r.status_code == status and bool(access.names(conn)) == ("row" in data)
    if status == 303:
        assert r.headers["location"] == "/h/testhost/access#keys"


def test_naming_needs_a_login(hub_cfg, token):  # noqa: F811
    r = TestClient(create_app(hub_cfg), follow_redirects=False).post("/h/testhost/keys/name", data={"fp": fp(2), "name": "x"})
    assert r.status_code in (303, 401) and "/login" in r.headers.get("location", "/login")


def test_a_single_host_has_the_page_without_the_form(seeded):  # noqa: F811
    conn = db.connect_writer(seeded.db_path)
    db.put_snapshot(conn, "testhost", "access", time.time(), True, None, reading([key(1)]))
    conn.close()
    page = login(client(seeded)).get("/access")
    assert page.status_code == 200 and fp(1) in page.text and "Name this key" not in page.text
