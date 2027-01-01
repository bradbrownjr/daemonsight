"""Services running as root on a public port, forwards that hide a local service, packages automatic updates leave out, and logs nothing rotates.
The live cases these come from were fixed before this was built, so they are rebuilt here."""

import asyncio
import json
import os
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from daemonsight import db, hostchecks, hub
from daemonsight.collector import upload
from daemonsight.collector.sources import apt_repos as ar
from daemonsight.collector.sources import firewall, logs, ports
from daemonsight.config import Config
from daemonsight.web.app import create_app

from .test_exposure import FW_IP
from .test_hub import body, hub_cfg, post, token, uploader_for  # noqa: F401 (fixtures)
from .test_opnsense import _added, app_client, c, conn_of, fake  # noqa: F401 (fixtures)
from .test_web import client, login, seeded  # noqa: F401 (fixture)

run = asyncio.run
DAY = 86400
GB = 1024 ** 3


def listener(port, process="python3", user="root", unit="receiver.service", proto="tcp", addresses=("0.0.0.0",), scope="all", **extra):
    return {"proto": proto, "port": port, "addresses": list(addresses), "scope": scope, "process": process, "user": user,
            "owner": {"kind": "unit", "id": unit} if unit else {"kind": "unknown", "id": None}, "workers": None, **extra}


class Box:
    def __init__(self, tmp_path):
        self.cfg = Config(host_id="web01", data_dir=str(tmp_path))
        self.conn, self.now = db.connect_writer(self.cfg.db_path), time.time()
        self.put("systemd", {"units": [{"name": "receiver.service", "fragment": "/etc/systemd/system/receiver.service"},
                                       {"name": "ssh.service", "fragment": "/usr/lib/systemd/system/ssh.service"}]})

    def put(self, source, data):
        db.put_snapshot(self.conn, "web01", source, self.now, True, None, data)

    def listen(self, *listeners, public=True):
        self.put("ports", {"listeners": list(listeners), "addresses": [
            {"ip": "203.0.113.9" if public else "10.0.0.9", "nic": "eth0", "scope": "public" if public else "private"},
            {"ip": "10.99.0.1", "nic": "wg0", "scope": "private"}, {"ip": "127.0.0.1", "nic": "lo", "scope": "loopback"}]})
        return self.check()

    def forward(self, *rules):
        """Rules as iptables-save prints them, read by the real parser."""
        text = "*nat\n:PREROUTING ACCEPT [0:0]\n" + "".join(f"-A PREROUTING {r}\n" for r in rules) + "COMMIT\n"
        self.put("firewall", firewall.summarize_parts([firewall.parse_iptables_save(text, "ip")], "iptables"))
        return self.check()

    def check(self):
        hostchecks.check(self.conn, self.cfg, "web01", self.now)
        return {(r["rule"], r["key"]): r["severity"] for r in db.open_findings(self.conn, "web01")}

    def one(self):
        (row,) = db.open_findings(self.conn, "web01")
        return row


@pytest.fixture
def box(tmp_path):
    b = Box(tmp_path)
    yield b
    b.conn.close()


# --- services running as root --------------------------------------------------------------------------------------------------

def test_your_own_service_running_as_root_on_a_public_port(box):
    assert box.listen(listener(8000), listener(8001)) == {("expose.root_service", "receiver.service"): "high"}
    f = box.one()
    assert f["title"] == "receiver.service runs as root and is open to the internet" and f["detail"].startswith("It listens on 8000/tcp, 8001/tcp. Port 8000 listens on a public address. Anyone")
    assert "sudo systemctl edit receiver.service" in f["howto"] and f["fix"] is None
    box.cfg.exposure.expected_public = ["8000/tcp", "8001/tcp"]
    assert box.check()                                                     # a port that is meant to be public still shouldn't be root's
    assert box.listen(listener(8000, user="receiver")) == {}


@pytest.mark.parametrize("row", [
    listener(22, "sshd", unit="ssh.service"),                                       # from a package, which knows what needs root
    listener(80, "nginx", workers="www-data"),                                      # opened by root, served by another account
    listener(8000, scope="loopback", addresses=["127.0.0.1"]),
    listener(8000, scope="private", addresses=["10.99.0.1"]),
    listener(8080, "docker-proxy"), listener(8000, None, None, None),               # nobody known: a kernel socket such as WireGuard's
    listener(8000, owner={"kind": "container", "id": "ab" * 32}), listener(8000, "systemd", owner={"kind": "init", "id": "init.scope"})])
def test_what_is_not_reported_as_root(box, row):
    assert box.listen(row) == {}


def test_a_script_started_by_cron_or_by_hand_counts(box):
    assert box.listen(listener(9000, "relay", unit="cron.service"), listener(9001, "shell", owner={"kind": "session", "id": "session-3.scope"})) == {
        ("expose.root_service", "relay"): "high", ("expose.root_service", "shell"): "high"}
    assert "Run it from a systemd service" in db.open_findings(box.conn, "web01")[0]["howto"]


def test_a_provider_firewall_or_a_lan_address_keeps_it_quiet(box):
    box.cfg.exposure.upstream_allow = ["443/tcp"]
    assert box.listen(listener(8000)) == {}
    box.cfg.exposure.upstream_allow = []
    assert box.listen(listener(8000), public=False) == {}


def test_a_forward_on_the_firewall_makes_it_public(c, hub_cfg, fake):  # noqa: F811
    conn = conn_of(hub_cfg)
    db.put_snapshot(conn, "lan", "ports", time.time(), True, None, {"addresses": [{"ip": FW_IP, "nic": "eth0", "scope": "private"}],
                                                                    "listeners": [listener(80)]})
    hostchecks.check(conn, hub_cfg, "lan", time.time())
    assert not db.open_findings(conn, "lan")
    _added(c, hub_cfg, fake)
    hostchecks.check(conn, hub_cfg, "lan", time.time())
    (f,) = db.open_findings(conn, "lan")
    assert f["rule"] == "expose.root_service" and "Port 80 is reached through forward 'Web server' on fw1" in f["detail"]


def test_the_collector_sees_who_serves_the_connections():
    child = subprocess.Popen(["sleep", "30"])
    try:
        assert ports._proc_info(os.getpid())["workers"] is None              # only looked up for root
        real = ports._safe

        def as_root(fn):
            name = getattr(fn, "__name__", "")
            return ("root" if fn.__self__.pid == os.getpid() else "www-data") if name == "username" else real(fn)
        ports._safe = as_root
        try:
            assert ports._proc_info(os.getpid())["workers"] == "www-data"
        finally:
            ports._safe = real
    finally:
        child.kill(), child.wait()


# --- forwards that hide a service ----------------------------------------------------------------------------------------------

EXCEPT = "-i eth0 -p tcp -m multiport ! --dports 22,80,443 -j DNAT --to-destination 10.99.0.2"


def test_a_rule_that_sends_a_local_services_port_elsewhere(box):
    box.listen(listener(8000, user="receiver"), listener(443, "caddy", "caddy"))
    assert box.forward("-i eth0 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2:8000") == {("expose.forward_hides", "8000/tcp"): "low"}
    f = box.one()
    assert f["title"] == "Port 8000/tcp is forwarded past receiver.service" and "TCP connections for port 8000 that arrive on eth0 to 10.99.0.2." in f["detail"] and "The rule covers" not in f["detail"]
    got = box.forward(EXCEPT)                                                # the real case: every port but a few, and the service's wasn't among them
    assert got == {("expose.forward_hides", "8000/tcp"): "low"} and "all except 22,80,443" in box.one()["detail"]
    assert box.forward(EXCEPT.replace("443 ", "443,8000 ")) == {}


@pytest.mark.parametrize("row", [
    listener(41641, "tailscaled", proto="udp"), listener(443, "caddy", "caddy", proto="udp"), listener(5355, "systemd-resolved", "systemd-resolve"),
    listener(8000, scope="loopback", addresses=["127.0.0.1"]), listener(8000, scope="private", addresses=["10.99.0.1"]), listener(8080, "docker-proxy")])
def test_what_a_wide_rule_does_not_hide(box, row):
    box.listen({**row, "user": "x"})
    assert box.forward(EXCEPT, EXCEPT.replace("-p tcp", "-p udp")) == {}


@pytest.mark.parametrize("rule, hidden", [
    ("-p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2", True), ("-d 203.0.113.9/32 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2", True),
    ("-d 198.51.100.7/32 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2", False),               # an address that isn't this host's
    ("-s 192.0.2.0/24 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2", False),                   # only some visitors: may be on purpose
    ("! -i eth0 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2", False),
    ("-i tun9 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.2", False),                           # an interface without an address
    ("-i eth0 -p tcp --dport 8000 -j DNAT --to-destination 127.0.0.1:9000", False), ("-i eth0 -p tcp --dport 8000 -j DNAT --to-destination 10.99.0.1:8000", False),
    ("-i eth0 -p udp --dport 8000 -j DNAT --to-destination 10.99.0.2", False)])
def test_which_rules_count(box, rule, hidden):
    box.listen(listener(8000, user="x"))
    assert bool(box.forward(rule)) is hidden


def test_a_published_container_port_or_a_closed_provider_port_is_not_hidden(box):
    box.listen(listener(8000, user="x"))
    box.put("docker", {"containers": [{"id": "ab" * 32, "name": "web", "ports": [{"proto": "tcp", "host_port": 8000, "host_ip": "0.0.0.0"}]}]})
    assert box.forward(EXCEPT) == {}
    box.put("docker", {"available": False})
    assert box.check()
    box.cfg.exposure.upstream_allow = ["443/tcp"]
    assert box.check() == {}


# --- automatic updates ---------------------------------------------------------------------------------------------------------

def t(origin, uri, suite="stable", codename="bookworm", label=None, component="main"):
    return {"origin": origin, "label": origin if label is None else label, "suite": suite, "codename": codename, "uri": uri, "component": component, "file": "/l", "signed_by": ""}


DEB = t("Debian", "http://deb.debian.org/debian/")
CADDY = t("cloudsmith/caddy/stable", "https://dl.cloudsmith.io/public/caddy/stable/deb/debian/", "any-version", "any-version")
NODE = t(". nodistro", "https://deb.nodesource.com/node_22.x/", "nodistro", "nodistro")
BACK = t("Debian Backports", "http://deb.debian.org/debian/", "stable-backports", "bookworm-backports")
OUTSIDE = {("caddy", "2.10"): ("dl.cloudsmith.io/public/caddy/stable/deb/debian", "other"), ("nodejs", "22"): ("deb.nodesource.com/node_22.x", "other"),
           ("git", "9"): ("Debian backports", "backports"), ("mine", "1"): ("", "unknown")}
DUMP = """APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade "";
Unattended-Upgrade::Origins-Pattern "";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
Unattended-Upgrade::Package-Blacklist "";
"""


def skips(extra="", targets=(DEB, CADDY, NODE, BACK), outside=OUTSIDE):
    return ar.skipped(list(targets), outside, *ar.parse_patterns(DUMP + extra), "debian", "bookworm")


def test_what_unattended_upgrades_leaves_out():
    got = {s["from"]: (s["packages"], s["pattern"]) for s in skips()}
    assert got == {"Debian backports": (["git"], "origin=Debian Backports,codename=bookworm-backports,site=deb.debian.org"),
                   "deb.nodesource.com/node_22.x": (["nodejs"], "origin=. nodistro,site=deb.nodesource.com"),
                   "dl.cloudsmith.io/public/caddy/stable/deb/debian": (["caddy"], "origin=cloudsmith/caddy/stable,site=dl.cloudsmith.io")}
    lines = "".join(f'Unattended-Upgrade::Origins-Pattern:: "{p}";\n' for _, p in got.values())
    assert skips(lines) == []                                              # the lines it suggests do what they say


@pytest.mark.parametrize("line, left", [
    ('Unattended-Upgrade::Origins-Pattern:: "origin=*";', set()), ('Unattended-Upgrade::Allowed-Origins:: "Debian Backports:stable-backports";', {"caddy", "nodejs"}),
    ('Unattended-Upgrade::Allowed-Origins:: ". nodistro";', {"caddy", "nodejs", "git"}), ('Unattended-Upgrade::Origins-Pattern:: "nonsense";', {"caddy", "nodejs", "git"}),
    ('Unattended-Upgrade::Package-Blacklist:: "node";', {"caddy", "git"}), ('Unattended-Upgrade::Package-Blacklist:: "(";', {"caddy", "nodejs", "git"})])
def test_settings_that_change_it(line, left):
    assert {p for s in skips(line + "\n") for p in s["packages"]} == left


def test_a_password_in_a_repository_address_goes_nowhere():
    private = t("Corp", "https://bob:s3cret@apt.example.com/x/")
    assert "s3cret" not in json.dumps(skips(targets=[DEB, private], outside={("tool", "1"): (ar.source_label(private, "debian")[0], "other")}))
    assert ar._bare(private["uri"]) == "https://apt.example.com/x/"


def packages(skip, on=True):
    return {"updates": [], "backend": "apt", "auto_updates": {"tool": "unattended-upgrades", "installed": True, "known": True, "on": on, "unattended": "1", "lists": "1",
                                                               "timer": "enabled", "skips": skip}}


def test_the_finding_about_them(box):
    box.put("packages", packages(skips()))
    assert box.check() == {("pkg.auto_uncovered", "auto"): "low"}
    f = box.one()
    assert f["title"] == "Automatic updates leave out 3 packages" and "nodejs (deb.nodesource.com/node_22.x)" in f["detail"] and f["fix"] is None
    more = {**OUTSIDE, ("nodejs-doc", "22"): OUTSIDE[("nodejs", "22")]}
    box.put("packages", packages(skips(outside=more)))
    box.check()
    assert box.one()["basis"] == f["basis"]                               # accepted once, another package from the same place stays accepted
    box.put("packages", packages(skips(), on=False))
    assert box.check() == {}                                               # pkg.auto_updates_off says it
    old = packages([])
    del old["auto_updates"]["skips"]
    box.put("packages", old)
    assert box.check() == {}                                               # a collector from before this


# --- logs ------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, old", [
    ("btmp", False), ("app.log", False), ("btmp.1", True), ("app.log.12.gz", True), ("app.log-20261201", True), ("app-20261201.log", True), ("app-20261201.gz", True),
    ("app.1.log", True), ("app.log-2026-12-01", True), ("app.log-20261201-1766600000", True), ("web2", False), ("dovecot-info.log", False), ("Xorg.0.log", False),
    ("redis-6379.log", False), ("php8.2-fpm.log", False)])
def test_older_copies(name, old):
    assert logs.is_old_copy(name) is old


def test_logrotates_own_file():
    text = ('logrotate state -- version 2\n"/var/log/btmp" 2026-11-2-0:0:0\n"/var/log/b \\"q.log" 2026-12-30-3:57:26\n"/var/log/old" 2026-1-9\nrubbish\n"/x" 2026-99-99-1:1:1\n')
    got = logs.parse_state(text)
    assert time.localtime(got["/var/log/btmp"])[:3] == (2026, 11, 2) and '/var/log/b "q.log' in got and "/var/log/old" in got and "rubbish" not in got


def write(path, size, days_ago=0.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    os.utime(path, (time.time() - days_ago * DAY,) * 2)


def test_reading_the_log_folder(tmp_path):
    root, dock, cid = tmp_path / "log", tmp_path / "containers", "ab" * 32
    write(root / "btmp", 60_000)
    write(root / "app" / "app.log", 50_000)
    write(root / "app" / "app.log.1", 50_000, days_ago=3)
    write(root / "journal" / "m" / "system.journal", 90_000)
    write(root / "small.log", 10)
    write(dock / cid / f"{cid}-json.log", 70_000)
    with open(root / "lastlog", "wb") as fh:
        fh.truncate(50 * GB)                                                 # sparse: long, but almost nothing on disk
    (root / "loop").symlink_to(root)
    (tmp_path / "status").write_text(f'logrotate state -- version 2\n"{root}/btmp" 2026-1-2-0:0:0\n')
    got = logs.LogsSource(root=str(root), docker=str(dock), states=(str(tmp_path / "status"), "/none"), min_size=40_000).read()
    by = {f["path"].removeprefix(str(tmp_path)): f for f in got["files"]}
    assert set(by) == {"/log/btmp", "/log/app/app.log", f"/containers/{cid}/{cid}-json.log"} and got["errors"] == []
    assert time.localtime(by["/log/btmp"]["rotated_at"])[:3] == (2026, 1, 2) and by[f"/containers/{cid}/{cid}-json.log"]["container"] == cid
    assert abs(time.time() - 3 * DAY - by["/log/app/app.log"]["rotated_at"]) < 60


def test_a_folder_that_cannot_be_read_is_said(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can read it")
    (tmp_path / "log" / "shut").mkdir(parents=True)
    (tmp_path / "log" / "shut").chmod(0)
    try:
        got = logs.LogsSource(root=str(tmp_path / "log"), docker="/none", states=()).read()
    finally:
        (tmp_path / "log" / "shut").chmod(0o700)
    assert got["errors"] == [f"{tmp_path}/log/shut: Permission denied"]


def logfile(path="/var/log/btmp", size=1.1, written=0.1, rotated=None, container=None):
    now = time.time()
    return {"path": path, "size": int(size * GB), "written_at": now - written * DAY, "rotated_at": now - rotated * DAY if rotated else None, "container": container}


def read_logs(box, *files, logrotate=True, errors=()):
    box.put("logs", {"available": True, "files": list(files), "logrotate": logrotate, "errors": list(errors)})
    return box.check()


def test_a_log_nothing_rotates(box):
    assert read_logs(box, logfile()) == {("log.unrotated", "/var/log/btmp"): "low"}
    f = box.one()
    assert f["title"] == "/var/log/btmp is 1.1 GB and nothing rotates it" and "failed sign-in" in f["detail"] and f["fix"] is None
    basis = f["basis"]
    read_logs(box, logfile(size=2.3, rotated=90))
    assert "2.3 GB and hasn't been rotated since" in box.one()["title"] and box.one()["basis"] == basis
    read_logs(box, logfile(), logrotate=False)
    assert box.one()["fix"] == "sudo apt install logrotate" and "logrotate isn't installed here" in box.one()["detail"]


@pytest.mark.parametrize("f", [logfile(size=0.4), logfile(written=30), logfile(rotated=20)])
def test_logs_that_are_fine(box, f):
    assert read_logs(box, f) == {}


def test_a_containers_log(box):
    box.put("docker", {"containers": [{"id": "ab" * 32, "name": "web", "ports": []}]})
    assert read_logs(box, logfile(f"/var/lib/docker/containers/{'ab' * 32}/x-json.log", container="ab" * 32)) == {("log.unrotated", "container web"): "low"}
    assert "daemon.json" in box.one()["howto"] and "logrotate" not in box.one()["howto"]


def test_unreadable_folders_are_a_finding(box):
    assert read_logs(box, errors=["/var/log/x: Permission denied"]) == {("log.unread", "read"): "low"}


# --- together --------------------------------------------------------------------------------------------------------------------

def test_missing_data_leaves_what_was_found(box):
    box.listen(listener(8000))
    assert read_logs(box, logfile()) == {("log.unrotated", "/var/log/btmp"): "low", ("expose.root_service", "receiver.service"): "high"}
    box.put("logs", {"available": False})
    box.put("ports", {"available": False})
    assert len(box.check()) == 2


def test_a_failed_check_is_a_finding_and_clears(box, monkeypatch):
    box.listen(listener(8000))
    box.put("logs", {"files": [{"path": "/x"}]})
    assert box.check() == {("host.checks", "check"): "low", ("expose.root_service", "receiver.service"): "high"}
    assert read_logs(box) == {("expose.root_service", "receiver.service"): "high"}


@pytest.mark.parametrize("rule", ["expose.root_service", "expose.forward_hides", "pkg.auto_uncovered", "log.unrotated"])
def test_a_host_cannot_make_these_findings_itself(hub_cfg, token, rule):  # noqa: F811
    f = {"rule": rule, "key": "x", "severity": "low", "title": "t", "detail": "d"}
    assert post(TestClient(create_app(hub_cfg)), body(findings=[f]), token).status_code == 422


def test_the_findings_a_host_does_send_are_still_its_own(hub_cfg, token):  # noqa: F811
    for rule in ("expose.unexpected", "pkg.updates"):
        assert not rule.startswith(hub.HUB_RULES)


def test_from_the_collector_to_the_page(seeded, hub_cfg, token, tmp_path):  # noqa: F811
    """The real readers of this machine, through a real upload. The hub asks for the new source first; an older one never does."""
    seeded.upload.token_file = str(tmp_path / "hub.token")
    (tmp_path / "hub.token").write_text(token + "\n")
    conn, hub_app = db.connect_writer(seeded.db_path), create_app(hub_cfg)
    now = time.time()
    db.put_snapshot(conn, "testhost", "logs", now, True, None, logs.LogsSource().read())
    db.put_snapshot(conn, "testhost", "ports", now, True, None, run(ports.PortsSource().collect()))
    db.put_snapshot(conn, "testhost", "packages", now, True, None, packages(skips()))
    run(uploader_for(seeded, hub_app, conn).upload_once())
    h = db.connect_writer(hub_cfg.db_path)
    assert db.get_snapshot(h, "testhost", "logs") is None and set(upload._takes(conn)) == {"access", "logs", "programs", "encryption"}
    run(uploader_for(seeded, hub_app, conn).upload_once())
    assert db.get_snapshot(h, "testhost", "logs").data["files"] is not None
    assert [r["key"] for r in db.open_findings(h, "testhost") if r["rule"] == "pkg.auto_uncovered"] == ["auto"]
    assert not [r for r in db.open_findings(h, "testhost") if r["rule"] == "host.checks"]
    site = login(TestClient(hub_app, follow_redirects=False))
    page = site.get("/h/testhost/packages").text
    assert "origin=. nodistro,site=deb.nodesource.com" in page and "52unattended-upgrades-local" in page
    assert "Automatic updates leave out 3 packages" in site.get("/h/testhost/").text
    conn.close(), h.close()
