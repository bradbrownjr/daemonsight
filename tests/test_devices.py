"""Names for local addresses: what is kept of each list, which name wins, and where it is shown."""

from contextlib import closing

import pytest

from daemonsight import db, hub
from daemonsight.findings import Finding
from daemonsight.remote import devices, opnsense, store

from .fake_opnsense import load
from .test_hub import hub_cfg  # noqa: F401 (fixture)

NOW = 1_795_000_000.0


def dev(ip, name="", mac="", fixed=False, seen=NOW, **kw):
    return {"ip": ip, "mac": mac, "name": name, "note": "", "maker": "", "fixed": fixed, "seen": seen, **kw}


@pytest.fixture
def conn(hub_cfg):  # noqa: F811
    with closing(db.connect_writer(hub_cfg.db_path)) as c:
        store.add(c, hub_cfg.data_dir, "fw", "opnsense", "https://10.20.0.1:8443", "k" * 80, secret="s" * 80)
        store.add(c, hub_cfg.data_dir, "wifi", "unifi", "https://wifi.example.lan", "k" * 32)
        hub.add_host(c, "web1")
        yield c


def put(conn, host, source, *rows):
    db.put_snapshot(conn, host, source, NOW, True, None, {"devices": list(rows)})


def test_what_is_kept_of_the_leases_and_the_arp_table():
    got = {d["ip"]: d for d in opnsense.parse_leases(load("leases"))["devices"]}
    assert set(got) == {"10.20.0.20", "10.20.0.21", "10.20.0.22"}                       # no public address
    assert got["10.20.0.20"] == {"ip": "10.20.0.20", "mac": "02:00:00:00:00:20", "name": "studio-pc", "note": "Radio room", "maker": "Example Computers", "fixed": True}
    assert got["10.20.0.22"]["name"] == "Hall phone" and got["10.20.0.22"]["note"] == "" and not got["10.20.0.21"]["fixed"]
    arp = {d["ip"]: d for d in opnsense.parse_arp(load("arp"))["devices"]}
    assert set(arp) == {"10.20.0.20", "10.20.0.21", "10.20.0.30"} and arp["10.20.0.30"]["maker"] == "Example Printers"      # neither the provider's router nor an expired entry
    for parse, bad in ((opnsense.parse_leases, {}), (opnsense.parse_leases, []), (opnsense.parse_arp, {"rows": []})):
        with pytest.raises(ValueError):
            parse(bad)


def test_two_leases_for_one_address():
    rows = [{"address": "10.0.0.5", "hostname": "old", "state": "free", "type": "dynamic", "mac": "02:00:00:00:00:01"}, {"address": "10.0.0.5", "hostname": "new", "state": "active", "type": "dynamic", "mac": "02:00:00:00:00:02"}]
    assert [d["name"] for d in opnsense.parse_leases({"rows": rows})["devices"]] == ["new"]


def test_which_name_wins(conn):
    m = "02:00:00:00:00:0"
    put(conn, "fw", "opnsense_leases", dev("10.20.0.2", "reserved", m + "2", True), dev("10.20.0.3", "plug", m + "3"), dev("10.20.0.4", "leased", m + "4"))
    put(conn, "fw", "opnsense_arp", *(dev(f"10.20.0.{i}", "", m + str(i), maker="Maker") for i in range(1, 6)))
    put(conn, "wifi", "unifi_clients", dev("10.20.0.2", "wifi-2", m + "2"), dev("10.20.0.3", "plug 00:03", m + "3"), dev("10.20.0.4", "", m + "4"))
    got = devices.known(conn)
    assert {a: (d["name"], d["via"]) for a, d in got.items()} == {
        "10.20.0.1": ("fw", "This hub"), "10.20.0.2": ("reserved", "DHCP reservation"), "10.20.0.3": ("plug 00:03", "UniFi"), "10.20.0.4": ("leased", "DHCP lease"), "10.20.0.5": ("", "ARP table")}
    assert all(d["maker"] == "Maker" and d["mac"] for d in got.values())


def test_an_address_that_went_to_another_device_loses_the_old_name(conn):
    put(conn, "fw", "opnsense_leases", dev("10.20.0.9", "old-laptop", "02:00:00:00:00:01", seen=NOW - 86400))
    put(conn, "fw", "opnsense_arp", dev("10.20.0.9", "", "02:00:00:00:00:02", maker="Example"))
    d = devices.known(conn)["10.20.0.9"]
    assert (d["name"], d["mac"], d["maker"]) == ("", "02:00:00:00:00:02", "Example")


def test_an_address_two_hosts_have_names_neither(conn):
    hub.add_host(conn, "web2")
    for h, own in (("web1", "10.20.0.7"), ("web2", "10.20.0.8")):
        db.put_snapshot(conn, h, "ports", NOW, True, None, {"addresses": [{"ip": "172.17.0.1"}, {"ip": own}, {"ip": "127.0.0.1"}, {"ip": "198.51.100.7"}], "listeners": []})
    got = devices.known(conn)
    assert got["10.20.0.7"]["name"] == "web1" and got["10.20.0.8"]["system"] == "web2" and not {"172.17.0.1", "127.0.0.1", "198.51.100.7"} & set(got)


def test_a_device_that_left_is_remembered_for_a_month():
    first = devices.remember(None, {"devices": [dev("10.0.0.1", "a"), dev("10.0.0.2", "b")]}, NOW)
    later = devices.remember(first, {"devices": [dev("10.0.0.2", "c")]}, NOW + 86400)
    assert [(d["ip"], d["name"], d["seen"]) for d in later["devices"]] == [("10.0.0.2", "c", NOW + 86400), ("10.0.0.1", "a", NOW)]
    assert [d["ip"] for d in devices.remember(later, {"devices": []}, NOW + 30 * 86400 + 60)["devices"]] == ["10.0.0.2"]
    assert devices.remember({"available": False}, {"devices": []}, NOW) == {"devices": []}


def test_names_in_text():
    names = {"10.0.0.5": {"name": "NAS"}, "10.0.0.6": {"name": ""}}
    for text, want in (("10.0.0.5 looked up x", "NAS (10.0.0.5) looked up x"), ("dial tcp 10.0.0.5:445: refused", "dial tcp NAS (10.0.0.5:445): refused"), ("for 10.0.0.5.", "for NAS (10.0.0.5)."),
                       ("10.0.0.6 and 10.0.0.55", "10.0.0.6 and 10.0.0.55"), ("10.0.0.5/24", "10.0.0.5/24"), ("http://10.0.0.5/x", "http://10.0.0.5/x"), ("110.0.0.5", "110.0.0.5"), ("10.0.0.5.example.com", "10.0.0.5.example.com"),
                       ("NAS at 10.0.0.5", "NAS at 10.0.0.5"), ("NASA to 10.0.0.5", "NASA to NAS (10.0.0.5)")):
        assert devices.in_text(text, names) == want
    assert devices.name("02:00:00:00:00:42") == "" and devices.name(" a\n b ") == "a b" and devices.mac("02-00-00-00-00-AA") == "02:00:00:00:00:aa" and devices.private("8.8.8.8") == ""


def test_a_named_finding_stays_accepted_when_the_name_changes():
    f = Finding("traffic.listed", "10.0.0.5", "high", "10.0.0.5 tried to reach x", "10.0.0.5 tried x", "/logs", basis="10.0.0.5 abc")
    g = devices.named(f, {"10.0.0.5": {"name": "NAS"}})
    assert g.title == "NAS (10.0.0.5) tried to reach x" and (g.key, g.basis) == (f.key, f.basis)
