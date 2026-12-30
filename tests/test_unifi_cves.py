"""Ubiquiti's CVEs: the list from NVD and the records from CVE.org (cve/ubiquiti.py), what a controller runs (remote/unifi_cves.py), the
`unifi.cves` finding and the Overview card. The answers here have the shapes of the real ones read on 2026-12-30, with made-up
numbers (CVE-2099-...)."""

import asyncio
import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from daemonsight import db
from daemonsight.cve import records, run as chore, store as cve_store, ubiquiti as ui
from daemonsight.remote import poll, store, unifi, unifi_cves, unifi_rules
from daemonsight.web.app import create_app

from .conftest import PASSWORD
from .fake_unifi import KEY, FakeUnifi
from .test_hub import hub_cfg  # noqa: F401 (fixture)
from .test_provenance import check_panels

NOW = 1_798_600_000.0
URL = "https://192.0.2.2:11443"
SERVER, OLD, NET, APS, HUGE = (f"CVE-2099-{n}" for n in (10001, 10002, 10003, 10004, 10005))


def run(coro):
    return asyncio.run(coro)


def affected(product, version="0", vendor="Ubiquiti Inc", status="affected", **top):
    return {"vendor": vendor, "product": product, "defaultStatus": "unaffected", "versions": [{"version": version, "status": status, "versionType": "semver", **top}]}


def record(cve, *aff, cvss=7.1, ssvc=None):
    r = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"}, "containers": {"cna": {
        "affected": list(aff), "metrics": [{"cvssV3_1": {"baseScore": cvss, "vectorString": "CVSS:3.1/AV:N"}}]}}}
    if ssvc:
        r["containers"]["adp"] = [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": {"type": "ssvc", "content": {
            "options": [{"Exploitation": "none"}, {"Automatable": ssvc[0]}, {"Technical Impact": ssvc[1]}]}}}]}]
    return r


class FakeSources:
    """NVD's two lists and CVE.org's records behind one httpx client."""

    def __init__(self):
        self.records = {
            SERVER: record(SERVER, affected("UniFi OS Server", lessThan="6.0.27"), affected("Dream Machines", lessThan="6.1.13"), cvss=9.6),
            OLD: record(OLD, affected("UniFi OS Server", lessThan="5.1.37"), cvss=10.0, ssvc=("yes", "total")),
            NET: record(NET, affected("UniFi Network Application", lessThan="10.5.67")),
            APS: record(APS, affected("UniFi Access Points", "6.6.55", lessThan="6.6.55"), cvss=5.0),
        }
        self.mine = [SERVER, OLD, NET]
        self.hackerone = [APS]
        self.modified = {}
        self.asked: list[str] = []
        self.status: dict[str, int] = {}
        self.total = None

    def _list(self, ids):
        return {"totalResults": len(ids) if self.total is None else self.total, "vulnerabilities": [{"cve": {
            "id": i, "lastModified": self.modified.get(i, "2099-01-01T00:00:00.000"), "vulnStatus": "Received",
            "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": f"A malicious actor could exploit flaw {i[-5:]}."}]}} for i in ids]}

    def handler(self, request):
        assert request.method == "GET" and request.url.scheme == "https"
        host = request.url.host
        if host in self.status:
            return httpx.Response(self.status[host], text="no")
        if host == ui.NVD_HOST:
            q = dict(request.url.params)
            self.asked.append("list")
            return httpx.Response(200, json=self._list(self.mine if q["sourceIdentifier"] == ui.UBIQUITI else self.hackerone))
        assert host == records.HOST, host
        cve = request.url.path.rsplit("/", 1)[1]
        self.asked.append(cve)
        return httpx.Response(200, json=self.records[cve]) if cve in self.records else httpx.Response(404, json={})

    def client(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


async def no_sleep(_s):
    return None


def refresh(cdb, src, now=NOW, hours=24):
    async def go():
        async with src.client() as c:
            return await ui.refresh(cdb, now, hours, c, sleep=no_sleep)
    return run(go())


@pytest.fixture
def src():
    return FakeSources()


@pytest.fixture
def cdb(tmp_path):
    c = cve_store.connect(tmp_path / "cve.db")
    yield c
    c.close()


@pytest.fixture
def conn(hub_cfg):  # noqa: F811
    hub_cfg.cve.enabled = True          # the chore is run by hand here, with FakeSources; no test starts the hub's own
    c = db.connect_writer(hub_cfg.db_path)
    yield c
    c.close()


def feed(cdb):
    return dict(cdb.execute("SELECT * FROM feed WHERE name = 'ubiquiti'").fetchone())


# --- versions and record shapes ----------------------------------------------------------------------------------

@pytest.mark.parametrize("version, low, fixed, last, hit", [
    ("5.1.21", None, "6.0.27", None, True), ("6.0.27", None, "6.0.27", None, False), ("6.0.26", None, "6.0.27", None, True),
    ("6.1", None, "6.0.27", None, False), ("6.0", None, "6.0.27", None, True), ("v6.0.24", None, "6.0.27", None, True),
    ("10.6.109", None, "10.5.67", None, False), ("9.9.9", None, "10.0.0", None, True),       # numbers, not text
    ("6.6.55.15632", None, "6.6.55", None, False), ("6.6.54.99999", None, "6.6.55", None, True),   # a device adds its build number
    ("7.3.83", None, None, "7.3.83", True), ("7.3.83.1", None, None, "7.3.83", True), ("7.3.84", None, None, "7.3.83", False),
    ("6.1.78", "6.1.79", "6.2.72", None, False), ("6.1.79", "6.1.79", "6.2.72", None, True),
    ("5.1.117-pre+rev.2", None, "6.0.27", None, False), ("", None, "6.0.27", None, False),
])
def test_a_version_is_compared_with_the_records_range(version, low, fixed, last, hit):
    assert ui.is_affected(version, low, fixed, last) is hit


def test_the_three_shapes_of_a_record_and_what_is_skipped():
    doc = record(SERVER, affected("UniFi OS Server", lessThan="6.0.27"), affected("UniFi Access Points", "6.6.55", lessThan="6.6.55"),
                 affected("UniFi Network Application", "7.3.83", lessThanOrEqual="7.3.83"), affected("UniFi Protect Application", "6.1.79", lessThan="6.2.72"),
                 affected("Other", lessThan="9.0.0", vendor="Someone Else"), affected("UniFi iOS App", "10.18.0", status="unaffected", lessThan="10.18.0"),
                 affected("EdgeMAX", "EdgeSwitch X prior to v1.1.1"), affected("UniFi Protect", "Fixed in v1.17.1"))
    assert ui.parse_affected(SERVER, doc) == [
        ("UniFi OS Server", None, "6.0.27", None), ("UniFi Access Points", None, "6.6.55", None),
        ("UniFi Network Application", None, None, "7.3.83"), ("UniFi Protect Application", "6.1.79", "6.2.72", None)]
    with pytest.raises(records.FetchError):
        ui.parse_affected(OLD, doc)                   # another CVE's record


@pytest.mark.parametrize("kind, label, name", [
    ("UOSSERVER", "UniFi OS Server", "UniFi OS Server"), ("UDMPRO", "Dream Machine", "Dream Machines"), ("UCG-Max", "Cloud Gateway", "Cloud Gateways"),
    ("UXG-Pro", "UniFi gateway", "UniFi Gateways"), ("UX7", "Express 7", "Express 7"), ("UX", "Express", "Express"), ("UCKP", "Cloud Key", "Cloud Keys"),
    ("UNVR", "Network Video Recorder", "Network Video Recorders"), ("ENVR", "Enterprise NVR", "Enterprise Network Video Recorders"),
    ("EFG", "Enterprise Fortress Gateway", "Enterprise Firewalls"), ("Dream Router 7", "Dream Router", "Dream Routers"),
])
def test_a_console_type_maps_to_the_records_product(kind, label, name):
    got = ui.family(kind)
    assert got[0] == label and name in got[1]


@pytest.mark.parametrize("kind", ["", None, "TOASTER", "HX-1"])
def test_an_unknown_type_is_not_guessed(kind):
    assert ui.family(kind) is None


# --- reading the lists and records -------------------------------------------------------------------------------

def test_the_lists_and_records_are_read_once_and_again_only_when_changed(cdb, src):
    assert refresh(cdb, src) is True
    assert src.asked.count("list") == 2 and sorted(a for a in src.asked if a != "list") == sorted([SERVER, OLD, NET, APS])
    assert feed(cdb)["status"] == "ok" and feed(cdb)["note"] == "4 CVEs"
    src.asked.clear()
    assert refresh(cdb, src, NOW + 3600) is False and src.asked == []                 # not due
    assert refresh(cdb, src, NOW + 7 * 3600) is False and src.asked == ["list", "list"]     # due: nothing changed, no record asked for
    src.asked.clear()
    src.modified[SERVER] = "2099-02-02T00:00:00.000"
    src.records[SERVER] = record(SERVER, affected("UniFi OS Server", lessThan="6.0.28"))
    assert refresh(cdb, src, NOW + 14 * 3600) is True and src.asked == ["list", "list", SERVER]
    assert ui.find(cdb, ["UniFi OS Server"], "6.0.27") == {SERVER: "6.0.28"}
    src.mine.remove(OLD)                                                              # withdrawn: its rows go
    assert refresh(cdb, src, NOW + 21 * 3600) is True
    assert set(ui.find(cdb, ["UniFi OS Server"], "5.1.21")) == {SERVER}


@pytest.mark.parametrize("breakage, says", [("status", "HTTP 503"), ("empty", "lists no CVE"), ("part", "only"), ("gone", "NVD answered HTTP 403")])
def test_a_list_that_fails_is_an_error_and_the_old_data_stays(cdb, src, caplog, breakage, says):
    refresh(cdb, src)
    before = ui.find(cdb, ["UniFi OS Server"], "5.1.21")
    if breakage == "status":
        src.status[ui.NVD_HOST] = 503
    elif breakage == "gone":
        src.status[ui.NVD_HOST] = 403
    elif breakage == "empty":
        src.mine = []
    else:
        src.total = 5000
    with caplog.at_level(logging.WARNING):
        assert refresh(cdb, src, NOW + 7 * 3600) is False
    f = feed(cdb)
    assert f["status"] == "error" and says in f["detail"] and f["ok_at"] == NOW
    assert ui.find(cdb, ["UniFi OS Server"], "5.1.21") == before and len(before) == 2
    assert ui.is_due(f, NOW + 8 * 3600, 24)                                           # tried again after an hour


def test_a_record_that_cannot_be_read_is_said_and_tried_again(cdb, src):
    keep = src.records.pop(NET)
    refresh(cdb, src)
    assert ui.counts(cdb) == {"cves": 4, "read": 3, "failed": 1} and "1 records not read yet" in feed(cdb)["note"]
    ui.match_host(cdb, "net1", [{"key": "os", "label": "UniFi OS Server", "names": ["UniFi OS Server"], "version": "5.1.21"}], "g")
    assert cdb.execute("SELECT note FROM matched").fetchone()[0].startswith("1 of 4 CVE records could not be read")
    src.records[NET] = keep
    src.asked.clear()
    refresh(cdb, src, NOW + 1800)
    assert src.asked == []                                                            # waits an hour
    refresh(cdb, src, NOW + 3700)
    assert src.asked == [NET] and ui.counts(cdb)["read"] == 4


def test_cve_org_asking_for_a_pause_is_obeyed(cdb, src):
    src.status[records.HOST] = 429
    refresh(cdb, src)
    assert ui.counts(cdb)["read"] == 0 and ui.counts(cdb)["failed"] == 0
    src.status.clear()
    src.asked.clear()
    refresh(cdb, src, NOW + 5)
    assert src.asked == []
    refresh(cdb, src, NOW + 120)
    assert ui.counts(cdb)["read"] == 4


# --- what a controller runs ---------------------------------------------------------------------------------------

IMAGE = "sha256:" + "a" * 64


def add_unifi(conn, cfg, url=URL):
    store.add(conn, cfg.data_dir, "net1", "unifi", url, KEY, interval=60, now=NOW - 1000)
    snap(conn, "net1", "unifi_info", {"version": "10.6.109", "sites": [], "clients": {}})
    snap(conn, "net1", "unifi_console", {"type": "UOSSERVER", "version": ""})
    snap(conn, "net1", "unifi_devices", {"devices": [device("AP-Lobby", "Nano HD", "6.7.63"), device("AP-Hall", "Nano HD", "6.7.63")], "pending": [], "sites": {}})


def device(name, model, firmware, features=("accessPoint",)):
    return {"id": name, "site": "", "name": name, "model": model, "mac": "", "ip": "", "state": "ONLINE", "firmware": firmware, "updatable": False,
            "supported": True, "features": list(features), "heartbeat": None, "down_since": None, "update_since": None}


def snap(conn, host, source, data, ok=True):
    db.put_snapshot(conn, host, source, NOW, ok, None, data)


def add_unraid(conn, cfg, label="5.1.21", image="giiibates/unifi-os-server:latest", port=11443, url="https://192.0.2.2:4443", reader=True, state="RUNNING"):
    store.add(conn, cfg.data_dir, "nas", "unraid", url, "SYNTHETICUNRAIDKEY0123456789", interval=60, now=NOW - 1000)
    snap(conn, "nas", "unraid_docker", {"containers": [
        {"name": "web", "image": "nginx", "state": "RUNNING", "ports": [{"private": 80, "public": 80, "type": "TCP"}]},
        {"name": "uos", "image": image, "state": state, "ports": [{"private": 443, "public": port, "type": "TCP"}]}]})
    if reader:
        labels = {unifi_cves.VERSION_LABEL: label} if label else {}
        snap(conn, "nas", "unraid_docker_storage", {
            "containers": [{"name": "uos", "image": image, "image_id": IMAGE, "state": "running"}],
            "images": [{"id": "sha256:" + "b" * 64, "tags": [image], "digests": [], "labels": {unifi_cves.VERSION_LABEL: "6.0.27"}},
                       {"id": IMAGE, "tags": [], "digests": [image.split(":")[0] + "@" + IMAGE], "labels": labels}]})


def os_item(conn):
    return next(i for i in unifi_cves.installed(conn, "net1", URL) if i["key"] == "os")


def test_the_server_version_comes_from_the_image_the_container_runs(conn, hub_cfg):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    i = os_item(conn)
    assert i["version"] == "5.1.21" and "container uos on nas" in i["source"]         # not 6.0.27: pulled under the same tag, not running


@pytest.mark.parametrize("kw, why", [
    (dict(url="https://192.0.2.9:4443"), "no Unraid system at its address"), (dict(port=8443), "no running container on nas answers at port 11443"),
    (dict(state="EXITED"), "no running container"), (dict(reader=False), "Docker reader"),
    (dict(image="lemker/unifi-os-server:v2", label="2.0.0"), "doesn't say which UniFi OS version"), (dict(label=""), "no readable version label"),
    (dict(label="latest"), "no readable version label"),
])
def test_a_version_that_cannot_be_told_is_not_guessed(conn, hub_cfg, kw, why):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg, **kw)
    i = os_item(conn)
    assert i["version"] == "" and why in i["why"]


def test_consoles_gateways_and_devices(conn, hub_cfg):  # noqa: F811
    add_unifi(conn, hub_cfg)
    snap(conn, "net1", "unifi_console", {"type": "UDMPRO", "version": "6.1.12"})
    snap(conn, "net1", "unifi_devices", {"devices": [device("Gate", "UDM-Pro", "6.1.12", ("gateway",)), device("Remote", "UXG-Lite", "5.1.20", ("gateway",)),
                                                     device("Odd", "Mystery Box", "1.2.3", ("gateway",)), device("Sw", "USW-24", "7.0.50", ("switching",)),
                                                     device("Quiet", "U6-Lite", "")]})
    got = {(i["key"], i["label"]): i for i in unifi_cves.installed(conn, "net1", URL)}
    assert got[("os", "UniFi OS on Dream Machine")]["version"] == "6.1.12"
    assert ("gateway", "Dream Machine") not in got                                    # the console itself: once is enough
    assert got[("gateway", "UniFi gateway")]["version"] == "5.1.20"
    assert got[("gateway", "Gateway (Mystery Box)")]["version"] == "" and "doesn't know" in got[("gateway", "Gateway (Mystery Box)")]["why"]
    assert got[("switch", "UniFi switches")]["version"] == "7.0.50"
    assert got[("ap", "UniFi access points")]["version"] == "" and "no firmware version" in got[("ap", "UniFi access points")]["why"]


def test_a_self_hosted_network_application_has_no_unifi_os(conn, hub_cfg):  # noqa: F811
    add_unifi(conn, hub_cfg)
    snap(conn, "net1", "unifi_console", {"type": "", "version": ""})
    assert [i["key"] for i in unifi_cves.installed(conn, "net1", URL)] == ["network", "ap"]


# --- the chore, the finding and what keeps it open ---------------------------------------------------------------

def matched(conn, cfg, src, now=NOW):
    """One pass of what the chore does for UniFi: read, match, rate, then the poller's findings."""
    async def go():
        async with src.client() as c:
            cdb = cve_store.connect(cfg.cve_db_path)
            try:
                await ui.refresh(cdb, now, 24, c, sleep=no_sleep)
                for h, items in unifi_cves.plans(conn).items():
                    ui.match_host(cdb, h, items, "g")
                await records.resolve(cdb, now, c)
            finally:
                cdb.close()
    run(go())
    poll.reconcile(conn, "net1", "unifi", now, cfg)


def found(conn, rule="unifi.cves"):
    return {r["key"]: r for r in conn.execute("SELECT * FROM findings WHERE host='net1' AND rule=? AND resolved_at IS NULL", (rule,))}


def test_the_finding_names_the_version_the_count_and_each_step(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    matched(conn, hub_cfg, src)
    f = found(conn)
    assert set(f) == {"os"}                                                           # Network 10.6.109 and the access points are past the fixes
    f = f["os"]
    assert f["title"] == "UniFi OS Server 5.1.21 has 2 CVEs, fixed in 6.0.27"
    assert f["severity"] == "critical" and f["deadline_days"] == 3                    # OLD: automatable, total, exposed
    assert "Updating to 5.1.37 fixes 1 of them; 6.0.27 fixes all 2." in f["detail"] and f["link"] == "/#versions"
    assert "before you change the tag" in f["howto"]
    assert not found(conn, "unifi.os_unchecked")


def test_a_new_critical_cisa_has_not_rated_is_high_until_it_does(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg, label="6.0.24")
    matched(conn, hub_cfg, src)
    f = found(conn)["os"]
    assert (f["severity"], f["deadline_days"]) == ("high", 14)
    assert "Ubiquiti rates it Critical (CVSS 9.6) and CISA hasn't rated it yet" in f["detail"]
    src.records[SERVER] = record(SERVER, affected("UniFi OS Server", lessThan="6.0.27"), cvss=9.6, ssvc=("no", "partial"))
    matched(conn, hub_cfg, src, NOW + 8 * 86400)                                      # CISA has: its table decides
    f = found(conn)["os"]
    assert (f["severity"], f["deadline_days"]) == ("medium", 60) and "Ubiquiti rates it" not in f["detail"]


def test_an_unrated_flaw_below_critical_follows_the_table(conn, hub_cfg, src):  # noqa: F811
    src.records[SERVER] = record(SERVER, affected("UniFi OS Server", lessThan="6.0.27"), cvss=8.9)
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg, label="6.0.24")
    matched(conn, hub_cfg, src)
    assert found(conn)["os"]["severity"] == "medium"


def test_an_unknown_version_is_a_finding_and_not_an_all_clear(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    matched(conn, hub_cfg, src)
    assert not found(conn)
    f = found(conn, "unifi.os_unchecked")["os"]
    assert f["severity"] == "low" and "aren't checked" in f["title"] and "doesn't report its version" in f["detail"]


def test_the_finding_goes_after_the_update_and_only_then(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    matched(conn, hub_cfg, src)
    first = dict(found(conn)["os"])
    # The container was updated: until the chore has matched the new version nothing is known, so the finding stays as it was.
    snap(conn, "nas", "unraid_docker_storage", {"containers": [{"name": "uos", "image_id": IMAGE}], "images": [
        {"id": IMAGE, "tags": ["giiibates/unifi-os-server:latest"], "digests": [], "labels": {unifi_cves.VERSION_LABEL: "6.0.27"}}]})
    poll.reconcile(conn, "net1", "unifi", NOW + 60, hub_cfg)
    assert {k: v for k, v in dict(found(conn)["os"]).items() if k != "last_seen"} == {k: v for k, v in first.items() if k != "last_seen"}
    # The console page can't be read, or the CVE database is gone: the same.
    db.put_snapshot(conn, "net1", "unifi_console", NOW, False, "x", {"available": False})
    matched(conn, hub_cfg, src, NOW + 120)
    assert found(conn)
    snap(conn, "net1", "unifi_console", {"type": "UOSSERVER", "version": ""})
    hub_cfg.cve_db_path.rename(hub_cfg.cve_db_path.with_suffix(".away"))
    poll.reconcile(conn, "net1", "unifi", NOW + 180, hub_cfg)
    assert found(conn)
    hub_cfg.cve_db_path.with_suffix(".away").rename(hub_cfg.cve_db_path)
    matched(conn, hub_cfg, src, NOW + 240)
    assert not found(conn) and not found(conn, "unifi.os_unchecked")


def test_with_cve_checks_off_there_is_no_cve_finding(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    matched(conn, hub_cfg, src)
    assert found(conn)
    hub_cfg.cve.enabled = False
    poll.reconcile(conn, "net1", "unifi", NOW + 60, hub_cfg)
    assert not found(conn) and not found(conn, "unifi.os_unchecked")


def test_an_accepted_finding_comes_back_for_a_new_cve(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    matched(conn, hub_cfg, src)
    basis = found(conn)["os"]["basis"]
    src.records[HUGE] = record(HUGE, affected("UniFi OS Server", lessThan="6.0.30"))
    src.mine.append(HUGE)
    matched(conn, hub_cfg, src, NOW + 7 * 3600)
    f = found(conn)["os"]
    assert f["basis"] != basis and "3 CVEs, fixed in 6.0.30" in f["title"]


def test_a_known_exploited_cve_says_so_in_the_title(conn, hub_cfg, src):  # noqa: F811
    from daemonsight.notify import engine
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    cdb = cve_store.connect(hub_cfg.cve_db_path)
    cdb.execute("INSERT INTO kev (cve, name) VALUES (?, 'x')", (SERVER,))
    cdb.close()
    matched(conn, hub_cfg, src)
    assert "(1 known exploited)" in found(conn)["os"]["title"] and any("unifi.cves".startswith(r) for r in engine.KEV_RULES)


def test_the_chore_reads_matches_and_forgets(conn, hub_cfg, src, monkeypatch):  # noqa: F811
    """The chore's own pass, with every other feed switched off: it matches a UniFi system, leaves its rows alone while it exists,
    and drops Ubiquiti's data when the last one is gone."""
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)

    async def nothing(*a, **k):
        return False
    monkeypatch.setattr(chore.feeds, "refresh", nothing)
    monkeypatch.setattr(chore.Chore, "_fetch_priority", nothing)
    monkeypatch.setattr(ui, "PAUSE", 0)

    async def go():
        async with src.client() as c:
            ch = chore.Chore(hub_cfg, conn, c)
            await ch.run_once(NOW)
            await ch.run_once(NOW + 60)
            cdb = cve_store.connect(hub_cfg.cve_db_path)
            rows = cdb.execute("SELECT cve FROM match WHERE host = 'unifi:net1' ORDER BY cve").fetchall()
            assert [r[0] for r in rows] == [SERVER, OLD]
            assert src.asked.count("list") == 2
            store.remove(conn, hub_cfg.data_dir, "net1")
            await ch.run_once(NOW + 120)
            assert cdb.execute("SELECT COUNT(*) FROM match WHERE host = 'unifi:net1'").fetchone()[0] == 0
            assert cdb.execute("SELECT COUNT(*) FROM ui_cve").fetchone()[0] == 0
            assert cdb.execute("SELECT COUNT(*) FROM feed WHERE name = 'ubiquiti'").fetchone()[0] == 0
            cdb.close()
    run(go())


# --- reading the console ------------------------------------------------------------------------------------------

def test_only_the_type_and_version_of_the_console_are_kept(conn, hub_cfg):  # noqa: F811
    fake = FakeUnifi()
    fake.replies["system"] = {"hardware": {"shortname": "UDMPRO"}, "name": "SECRET-NAME", "mac": "00005E005301"}
    fake.replies["sysinfo"] = {"console_display_version": "6.1.12", "hostname": "SECRET-HOST", "ip_addrs": ["192.0.2.1"], "version": "10.6.109"}
    store.add(conn, hub_cfg.data_dir, "net1", "unifi", "https://unifi.test", KEY, interval=60, now=NOW - 1000)
    run(poll.run_once(conn, hub_cfg, fake.net(), NOW))
    s = db.get_snapshot(conn, "net1", "unifi_console")
    assert s.ok and s.data == {"type": "UDMPRO", "version": "6.1.12"} and "SECRET" not in json.dumps(s.data)


@pytest.mark.parametrize("refuse, kind", [({"system"}, ""), ({"sysinfo"}, "UOSSERVER"), ({"system", "sysinfo"}, "")])
def test_a_console_page_that_refuses_the_key_does_not_end_the_poll(conn, hub_cfg, refuse, kind):  # noqa: F811
    fake = FakeUnifi()
    fake.replies["system"] = {"hardware": {"shortname": "UOSSERVER"}}
    fake.refuse = refuse
    store.add(conn, hub_cfg.data_dir, "net1", "unifi", "https://unifi.test", KEY, interval=60, now=NOW - 1000)
    run(poll.run_once(conn, hub_cfg, fake.net(), NOW))
    assert store.get(conn, "net1")["last_error"] is None
    assert db.get_snapshot(conn, "net1", "unifi_console").data["type"] == kind
    assert db.get_snapshot(conn, "net1", "unifi_devices").ok


def test_the_new_paths_are_the_only_ones_added():
    rest = unifi.make_rest("https://unifi.test", KEY, FakeUnifi().net().http())
    for ok in ("/api/system", "/proxy/network/api/s/default/stat/sysinfo"):
        rest.check_allowed(ok)
    for bad in ("/api/system/reboot", "/api/system?x=1", "/api/users", "/proxy/network/api/s/default/cmd/sitemgr", "/proxy/network/api/s/../stat/sysinfo",
                "/proxy/network/api/s/default/stat/sysinfo/x", "/proxy/network/api/s/a/b/stat/sysinfo"):
        with pytest.raises(ValueError):
            rest.check_allowed(bad)


# --- the page -----------------------------------------------------------------------------------------------------

def page(cfg):
    """A signed-in client, not entered as a context manager: that would start the hub's own chores, which download."""
    c = TestClient(create_app(cfg), follow_redirects=False)
    assert c.post("/login", data={"password": PASSWORD, "next": "/"}).status_code == 303
    return c


def test_the_card_lists_versions_cves_and_what_is_not_checked(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    src.records[SERVER]["containers"]["cna"]["affected"][0]["product"] = "UniFi OS Server"
    matched(conn, hub_cfg, src)
    c = page(hub_cfg)
    html = c.get("/h/net1/").text
    check_panels(html)
    card = html[html.index('id="versions"'):html.index('id="updates"')]
    assert "5.1.21" in card and "2 CVEs" in card and "5.1.37 fixes 1" in card and "No known CVEs" in card
    assert SERVER in card and "not rated by CISA yet" in card and ui.NOTICE in card and "AP-Hall, AP-Lobby" in card
    assert "publishes no feed" not in html
    snap(conn, "nas", "unraid_docker_storage", {"containers": [], "images": []})
    html = c.get("/h/net1/").text
    assert "Not checked" in html and "hasn&#39;t compared these versions" in html.replace("hasn't", "hasn&#39;t")
    matched(conn, hub_cfg, src, NOW + 60)
    html = c.get("/h/net1/").text
    assert "1 not checked" in html and "the hub can&#39;t read the image" in html.lower()


def test_text_from_a_record_is_escaped(conn, hub_cfg, src):  # noqa: F811
    add_unifi(conn, hub_cfg)
    add_unraid(conn, hub_cfg)
    real = src._list
    src._list = lambda ids: json.loads(json.dumps(real(ids)).replace("A malicious actor", "<script>alert(1)</script>"))
    matched(conn, hub_cfg, src)
    html = page(hub_cfg).get("/h/net1/").text
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html
