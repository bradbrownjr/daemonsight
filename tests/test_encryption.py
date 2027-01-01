"""What encryption a system uses, NIST's dates, and the rules over both."""

import asyncio
import json
from datetime import date, datetime, timezone

import httpx
import pytest

from daemonsight import access, db, encryption, nist, tlsprobe
from daemonsight.collector.sources import encryption as source
from daemonsight.collector.sources.access import parse_key

from .test_hub import hub_cfg, seeded, token, uploader_for  # noqa: F401 (fixtures)

DAY1 = date(2027, 1, 1)
NOW = datetime(2027, 1, 1, 12, tzinfo=timezone.utc).timestamp()
NEW = """Certificate chain
 0 s:CN=shop.example.com
   i:C=US, O=Example CA, CN=E1
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA384
 1 s:C=US, O=Example CA, CN=E1
   a:PKEY: EC, (secp384r1); sigalg: ecdsa-with-SHA384
---
Verify return code: 0 (ok)
"""
OLD = """ 0 s:CN = shop.example.com
   a:PKEY: rsaEncryption, 2048 (bit); sigalg: RSA-SHA256
 1 s:CN = Example CA
   a:PKEY: id-ecPublicKey, 256 (bit); sigalg: ecdsa-with-SHA384
Verify return code: 18 (self-signed certificate)
"""


def site(name="shop.example.com", keys=("P-256", "P-384"), public=True, hybrid=True, error=None):
    return {"name": name, "keys": list(keys), "public": public, "hybrid": hybrid, "error": error}


def sent(**over):
    d = {"available": True, "ssh": {"installed": True, "error": None, "kex": ["sntrup761x25519-sha512", "curve25519-sha256"], "hostkeys": [{"type": "ecdsa-sha2-nistp384", "bits": None}], "accepts_dsa": False},
         "web": {"server": True, "sites": [], "skipped": 0, "error": None}, "wireguard": {"installed": False}, "tailscale": {"installed": False}}
    for k, v in over.items():
        d[k] = {**d[k], **v}
    return d


def signer(kind, fp="A", bits=None):
    return access.KeyIn(account="ada", fp="SHA256:" + fp * 43, type=kind, bits=bits, file="/home/ada/.ssh/authorized_keys", line=1)


def judge(data, signers=(), today=DAY1):
    s = encryption.parse(data)
    got = encryption.rows(s, list(signers), nist.bundled(), today)
    return got, {f.rule: f for f in encryption.evaluate_rows(got, encryption.unread(s, None), today, s.ssh is None)}


# --- a site ------------------------------------------------------------------------------------------------------------------

def test_the_chain_is_read_as_old_and_new_openssl_print_it():
    assert tlsprobe.parse_chain(NEW) == {"keys": ["P-256", "P-384"], "public": True}
    assert tlsprobe.parse_chain(OLD) == {"keys": ["RSA 2048", "P-256"], "public": False}
    with pytest.raises(tlsprobe.ProbeFailed):
        tlsprobe.parse_chain("connect:errno=111")


async def test_an_answer_that_comes_in_pieces_is_read_whole(tmp_path, monkeypatch):
    """A chain read by half looked like one that no public authority vouches for, which hid Chrome's date."""
    (tmp_path / "text").write_text(NEW)
    tool = tmp_path / "openssl"
    tool.write_text(f"#!/bin/sh\nhead -n 4 {tmp_path}/text\nsleep 0.2\ntail -n +5 {tmp_path}/text\n")
    tool.chmod(0o755)
    monkeypatch.setattr(tlsprobe.shutil, "which", lambda _name: str(tool))
    assert await tlsprobe.chain("127.0.0.1", 443, "shop.example.com") == {"keys": ["P-256", "P-384"], "public": True}
    with pytest.raises(tlsprobe.ProbeFailed, match="cut short"):
        tlsprobe.parse_chain(NEW.partition("---")[0])


@pytest.mark.parametrize("reply,want", [(b"\x16\x03\x03\x00\x58\x02\x00", True), (b"\x15\x03\x03\x00\x02\x02\x28", False), (b"SSH-2.0-x", None), (b"", None)])
async def test_the_greeting_tells_who_has_post_quantum_key_exchange(reply, want):
    asked = []

    async def serve(reader, writer):
        head = await reader.readexactly(5)
        asked.append(head + await reader.readexactly(int.from_bytes(head[3:], "big")))
        writer.write(reply)
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        if want is None:
            with pytest.raises(tlsprobe.ProbeFailed):
                await tlsprobe.has_hybrid("127.0.0.1", port, "shop.example.com")
        else:
            assert await tlsprobe.has_hybrid("127.0.0.1", port, "shop.example.com") is want
    finally:
        server.close()
    assert b"shop.example.com" in asked[0] and b"\x00\x0a\x00\x04\x00\x02\x11\xec" in asked[0]


async def test_a_site_that_does_not_answer_says_so():
    got = await tlsprobe.probe("127.0.0.1", 1, "shop.example.com")
    assert got["error"] and got["keys"] == [] and got["hybrid"] is None


# --- what a host sends ---------------------------------------------------------------------------------------------------------

def test_only_named_https_sites_are_tried_and_at_this_host():
    data = {"sites": [{"host": "shop.example.com", "listen": [":443"]}, {"host": "shop.example.com", "listen": [":80"]}, {"host": "*.example.com", "listen": [":443"]},
                      {"host": "*", "listen": [":443"]}, {"host": "192.0.2.4", "listen": [":443"]}, {"host": "-oops", "listen": [":443"]},
                      {"host": "lab.example.com", "listen": ["192.0.2.9:8443"]}, {"host": "sock.example.com", "listen": ["unix//run/x.sock"]}]}
    got, skipped = source.https_sites(data)
    assert got == [("192.0.2.9", 8443, "lab.example.com"), ("127.0.0.1", 443, "shop.example.com")] and skipped == 4


def test_a_preshared_key_is_never_kept():
    secret = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="
    got = source.parse_wg(f"wg0\tAAAABBBBCCCC=\t{secret}\nwg0\tDDDDEEEEFFFF=\t(none)\n")
    assert got == [{"iface": "wg0", "peer": "AAAABBBB", "psk": True}, {"iface": "wg0", "peer": "DDDDEEEE", "psk": False}]
    assert secret not in json.dumps(got)


async def test_the_source_reads_ssh_and_says_what_it_could_not(tmp_path, monkeypatch):
    (tmp_path / "ed.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGWcSh9MSWV1Zk7cZx8h2Ge0V4sF6sdUxQGkqS7g1b2K root@web1\n")
    text = f"kexalgorithms curve25519-sha256,diffie-hellman-group1-sha1\nhostkeyalgorithms ssh-ed25519\nhostkey {tmp_path}/ed\nhostkey {tmp_path}/gone\npubkeyacceptedalgorithms ssh-ed25519,ssh-dss\n"

    async def run(tool, *args):
        if "sshd" in tool:
            return 0, text, ""
        return (1, "", "Unable to access interface: Operation not permitted") if "wg" in tool else (1, "", "failed to connect to local tailscaled")
    monkeypatch.setattr(source, "run", run)
    monkeypatch.setattr(source, "which", lambda name: f"/usr/bin/{name}")
    got = await source.EncryptionSource(caddy_admin="127.0.0.1:1").collect()
    assert got["ssh"] == {"installed": True, "error": None, "kex": ["curve25519-sha256", "diffie-hellman-group1-sha1"], "hostkeys": [{"type": "ssh-ed25519", "bits": None}], "accepts_dsa": True}
    assert "not permitted" in got["wireguard"]["error"] and got["tailscale"] == {"installed": True, "version": "", "state": "Stopped", "error": None}
    assert got["web"] == {"server": False, "sites": [], "skipped": 0, "error": None} and encryption.parse(got)


def test_the_size_of_an_rsa_key():
    import base64
    import struct
    n = (1 << 2047) + 5
    part = [b"ssh-rsa", b"\x01\x00\x01", b"\x00" + n.to_bytes(256, "big")]
    line = "ssh-rsa " + base64.b64encode(b"".join(struct.pack(">I", len(p)) + p for p in part)).decode()
    assert parse_key(line)["bits"] == 2048 and encryption.ssh_key("ssh-rsa", 2048) == "RSA 2048"


@pytest.mark.parametrize("kind,want", [("ssh-ed25519", "Ed25519"), ("sk-ssh-ed25519@openssh.com", "Ed25519"), ("ssh-ed25519-cert-v01@openssh.com", "Ed25519"), ("ecdsa-sha2-nistp256", "P-256"),
                                       ("sk-ecdsa-sha2-nistp256@openssh.com", "P-256"), ("ssh-mldsa44-ed25519", "ML-DSA"), ("ssh-mldsa87-p384", "ML-DSA"), ("ssh-dss", "DSA"), ("ssh-rsa", "RSA"), ("ssh-new", "ssh-new")])
def test_names_of_ssh_keys(kind, want):
    assert encryption.ssh_key(kind) == want


# --- NIST's dates --------------------------------------------------------------------------------------------------------------

def test_the_dates_that_come_with_it():
    t, end = nist.bundled(), date(2027, 12, 31)
    assert nist.standing(t, "sign P-256", DAY1) == nist.standing(t, "sign Ed25519", DAY1) == nist.standing(t, "agree X25519", DAY1) == ("replace", end)
    assert nist.standing(t, "sign P-384", DAY1) == nist.standing(t, "sign RSA", DAY1) == ("ok", date(2032, 12, 31))
    assert nist.standing(t, "sign DSA", DAY1) == nist.standing(t, "agree short DH", DAY1) == ("gone", None)
    assert nist.standing(t, "sign P-256", end)[0] == "replace" and nist.standing(t, "sign P-256", date(2028, 1, 1))[0] == "gone"


def full(until="2027-12-31", after="2028-01-01"):
    """NIST's file, as far as it is used, with another date for the small curves."""
    return json.loads(json.dumps(nist.bundled()).replace("2027-12-31", until).replace("2028-01-01", after))


def client(replies, asked=None):
    def go(request):
        if asked is not None:
            asked.append(request)
        return replies.pop(0)
    return httpx.AsyncClient(transport=httpx.MockTransport(go))


async def test_new_dates_are_fetched_kept_and_not_asked_for_again_too_soon(tmp_path):
    asked = []
    when = {"last-modified": "Tue, 02 Mar 2027 20:00:19 GMT"}
    c = client([httpx.Response(200, json=full("2026-12-31", "2027-01-01"), headers=when), httpx.Response(304)], asked)
    assert await nist.refresh(tmp_path, NOW, c) is True
    got = nist.load(tmp_path)
    assert got["fetched"] and got["published"] == "2027-03-02" and nist.standing(got["table"], "sign P-256", DAY1)[0] == "gone"
    assert await nist.refresh(tmp_path, NOW + 86400, c) is False and len(asked) == 1
    assert await nist.refresh(tmp_path, NOW + 8 * 86400, c) is False and asked[1].headers["if-modified-since"] == when["last-modified"]
    assert "brad" not in str(asked[0].headers).lower() and asked[0].url.host == "csrc.nist.gov"


@pytest.mark.parametrize("reply,why", [
    (lambda: httpx.Response(500), "HTTP 500"), (lambda: httpx.Response(200, text="<html>"), "valid JSON"), (lambda: httpx.Response(200, json={"records": []}), "0 answers"),
    (lambda: httpx.Response(200, json=json.loads(json.dumps(nist.bundled()).replace("deprecated", "broken"))), "unknown status"),
    (lambda: httpx.Response(302, headers={"location": "https://evil.example.com/x.json"}), "not a source"), (lambda: httpx.Response(200, content=b"x" * (nist.MAX_BYTES + 1)), "larger"),
    (lambda: httpx.Response(302, headers={"location": "http://csrc.nist.gov/x.json"}), "not a source")])
async def test_a_bad_answer_changes_nothing_and_is_shown(tmp_path, reply, why):
    assert await nist.refresh(tmp_path, NOW, client([reply()])) is False
    got = nist.load(tmp_path)
    assert why in got["error"] and got["table"] == nist.bundled() and not got["fetched"]


# --- rules ---------------------------------------------------------------------------------------------------------------------

def test_nothing_to_say_when_everything_is_new():
    data = sent(web={"sites": [site(keys=("P-384", "P-384"))]}, wireguard={"installed": True, "peers": [{"iface": "wg0", "peer": "a", "psk": True}], "error": None},
                tailscale={"installed": True, "version": "1.106.6-t1", "state": "Running", "error": None})
    got, found = judge(data, [signer("ssh-mldsa44-ed25519")])
    assert found == {} and {r["state"] for r in got} == {"ok"}


def test_one_quiet_finding_for_everything_with_a_date():
    data = sent(ssh={"kex": ["curve25519-sha256"], "hostkeys": [{"type": "ssh-ed25519"}, {"type": "ssh-rsa", "bits": 3072}]}, web={"sites": [site(), site("b.example.com", hybrid=False)]},
                wireguard={"installed": True, "peers": [{"iface": "wg0", "peer": "a", "psk": False}, {"iface": "wg0", "peer": "b", "psk": True}], "error": None},
                tailscale={"installed": True, "version": "1.104.5", "state": "Running", "error": None})
    _got, found = judge(data, [signer("ssh-ed25519"), signer("ssh-ed25519", "B"), signer("ssh-rsa", "C", 4096)])
    f = found["crypto.aging"]
    assert set(found) == {"crypto.aging"} and f.severity == "low" and f.title == "Encryption to replace by Dec 31, 2027" and f.link == "/access#encryption"
    for text in ("SSH key exchange", "SSH host keys (Ed25519, RSA 3072)", "2 SSH keys that sign in (Ed25519)", "2 sites", "WireGuard without a preshared key (wg0)", "Tailscale before 1.106"):
        assert text in f.detail
    assert "wg genpsk" in f.howto and "key_type p384" in f.howto and len(f.howto.split("\n")) == 5


def test_it_gets_louder_near_the_date_and_comes_back_when_accepted():
    data = sent(web={"sites": [site()]})
    at = {d: judge(data, today=d)[1]["crypto.aging"] for d in (DAY1, date(2027, 7, 5), date(2028, 1, 2))}
    assert [f.severity for f in at.values()] == ["low", "medium", "medium"] and len({f.basis for f in at.values()}) == 3
    assert at[date(2028, 1, 2)].title == "Encryption past NIST's date"


def test_what_the_agencies_say_to_fix_now():
    data = sent(ssh={"kex": ["curve25519-sha256", "sntrup761x25519-sha512", "diffie-hellman-group1-sha1"], "hostkeys": [{"type": "ssh-dss"}, {"type": "ecdsa-sha2-nistp384"}]})
    f = judge(data)[1]["crypto.broken"]
    assert f.severity == "high" and "diffie-hellman-group1-sha1" in f.detail and "DSA" in f.detail
    assert [r["state"] for r in judge(sent(), [signer("ssh-dss")])[0] if r["tag"] == "signers"] == ["off"]           # sshd refuses it
    assert "crypto.broken" in judge(sent(ssh={"accepts_dsa": True}), [signer("ssh-dss")])[1]
    assert "crypto.broken" in judge(sent(), [signer("ssh-rsa", bits=1024)])[1]


def test_a_site_chrome_will_refuse():
    data = sent(web={"sites": [site(keys=("RSA 2048", "P-256")), site("home.example.com", keys=("P-384", "P-256"), public=False), site("own.example.com", keys=("P-256", "P-384"))]})
    _got, found = judge(data)
    f = found["crypto.site_ca"]
    assert f.key == "shop.example.com" and f.severity == "high" and f.title == "Chrome will stop trusting shop.example.com on Mar 15, 2027"
    assert "no longer trusts" in judge(data, today=date(2027, 3, 15))[1]["crypto.site_ca"].title
    assert sum(r["state"] == "chrome" for r in _got) == 1        # a private authority isn't Chrome's business, a site's own key neither


def test_what_could_not_be_read_is_never_all_clear():
    data = sent(ssh={"error": "sshd -T: no", "kex": [], "hostkeys": []}, web={"sites": [site(keys=(), error="no answer")]}, wireguard={"installed": True, "peers": [], "error": "wg: no"})
    _got, found = judge(data)
    f = found["crypto.unread"]
    assert set(found) == {"crypto.unread"} and "sshd -T: no" in f.detail and "shop.example.com" in f.detail and "wg: no" in f.detail


@pytest.mark.parametrize("bad", [{"ssh": {"kex": "x"}}, {"web": {"sites": [{"name": "a\nb"}]}}, {"wireguard": {"installed": True, "peers": [{"iface": "w"}]}}])
def test_a_strange_answer_is_refused(bad):
    assert encryption.parse(sent(**bad)) is None


# --- in the hub ----------------------------------------------------------------------------------------------------------------

@pytest.fixture
def conn(cfg):
    c = db.connect_writer(cfg.db_path)
    yield c
    c.close()


def open_rules(conn, host):
    return {r["rule"]: dict(r) for r in db.open_findings(conn, host)}


def test_a_failed_or_strange_read_is_a_finding_and_off_closes_them(conn, cfg):
    db.put_snapshot(conn, "web1", "encryption", NOW, True, None, sent(web={"sites": [site()]}))
    encryption.check(conn, cfg, "web1", NOW)
    assert set(open_rules(conn, "web1")) == {"crypto.aging"}
    db.put_snapshot(conn, "web1", "encryption", NOW, False, "TimeoutError: ", sent(web={"sites": [site()]}))
    encryption.check(conn, cfg, "web1", NOW)
    assert set(open_rules(conn, "web1")) == {"crypto.aging", "crypto.unread"}
    db.put_snapshot(conn, "web1", "encryption", NOW, True, None, {"ssh": 1})
    encryption.check(conn, cfg, "web1", NOW)
    assert "form the hub knows" in open_rules(conn, "web1")["crypto.unread"]["detail"]
    cfg.encryption.enabled = False
    encryption.check(conn, cfg, "web1", NOW)
    assert open_rules(conn, "web1") == {}


def test_a_broken_check_is_a_finding(conn, cfg, monkeypatch):
    monkeypatch.setattr(encryption, "evaluate", lambda *a: 1 / 0)
    encryption.check(conn, cfg, "web1", NOW)
    assert open_rules(conn, "web1")["crypto.unread"]["title"] == "The encryption check failed"


async def test_a_firewall_is_asked_at_its_own_address(conn, cfg):
    conn.execute("INSERT INTO hosts (id, token_hash, created_at, kind) VALUES ('fw', '', ?, 'opnsense')", (NOW,))
    conn.execute("INSERT INTO remotes (id, kind, url, tls, interval, enabled, created_at) VALUES ('fw', 'opnsense', 'https://192.0.2.1:8443', 'verify', 60, 1, ?)", (NOW,))
    db.put_snapshot(conn, "fw", "opnsense_firmware", NOW, True, None, {"version": "26.7"})
    sites = [{"domain": "shop.example.com", "enabled": True, "tls": "on", "port": ""}, {"domain": "off.example.com", "enabled": False, "tls": "on", "port": ""},
             {"domain": "plain.example.com", "enabled": True, "tls": "off", "port": ""}, {"domain": "*.example.com", "enabled": True, "tls": "on", "port": ""}]
    db.put_snapshot(conn, "fw", "opnsense_caddy", NOW, True, None, {"sites": sites})
    db.put_snapshot(conn, "fw", "opnsense_wireguard", NOW, True, None, {"instances": [{"if": "wg1", "name": "Road", "peers": [{"name": "laptop"}]}]})
    db.put_snapshot(conn, "fw", "opnsense_tailscale", NOW, True, None, {"enabled": True, "version": "1.104.5", "state": "Running"})
    asked = []

    async def probe(targets):
        asked.append(targets)
        return [site(n) for _a, _p, n in targets]
    cfg.encryption.enabled = True
    none = lambda: client([httpx.Response(200, json=full())])       # noqa: E731
    await encryption.run_once(conn, cfg, NOW, none(), probe)
    await encryption.run_once(conn, cfg, NOW + 3600, none(), probe)
    assert asked == [[("192.0.2.1", 443, "shop.example.com")]]
    f = open_rules(conn, "fw")["crypto.aging"]
    assert f["link"] == "/vpn#encryption" and "1 site" in f["detail"] and "Tailscale before 1.106" in f["detail"] and "WireGuard" not in f["detail"]
    from daemonsight.web import encryption_views
    cfg.host_id = "fw"
    v = encryption_views.card(conn, cfg)
    assert next(r for r in v["rows"] if r["part"] == "WireGuard")["label"] == "Not checked" and "1 site can't be checked" in " ".join(v["notes"])
    assert "SSH server isn't checked" in " ".join(v["notes"])


async def test_it_travels_to_the_hub_and_shows_on_the_access_page(seeded, hub_cfg, token, tmp_path):  # noqa: F811
    from fastapi.testclient import TestClient

    from daemonsight.web.app import create_app

    from .conftest import PASSWORD
    seeded.upload.token_file = str(tmp_path / "hub.token")
    (tmp_path / "hub.token").write_text(token + "\n")
    mine = db.connect_writer(seeded.db_path)
    db.put_snapshot(mine, "testhost", "encryption", db.now(), True, None, sent(ssh={"hostkeys": [{"type": "ssh-ed25519"}]}, web={"sites": [site()], "skipped": 1}))
    app = create_app(hub_cfg)
    up = uploader_for(seeded, app, mine)
    await up.upload_once()          # the first reply says what the hub takes
    db.put_snapshot(mine, "testhost", "encryption", db.now() + 1, True, None, sent(ssh={"hostkeys": [{"type": "ssh-ed25519"}]}, web={"sites": [site()], "skipped": 1}))
    await up.upload_once()
    hub_db = db.connect_writer(hub_cfg.db_path)
    assert "crypto.aging" in open_rules(hub_db, "testhost")
    c = TestClient(app, base_url="https://testserver")
    c.post("/login", data={"password": PASSWORD})
    html = c.get("/h/testhost/access").text
    card = html[html.index('id="encryption"'):]
    assert "shop.example.com" in card and "Key P-256, signed with P-384" in card and "Replace by Dec 31, 2027" in card and "1 site can" in card
    assert "2 to replace" in card and "csrc.nist.gov" in card
    assert "Encryption to replace by Dec 31, 2027" in c.get("/h/testhost/").text
    mine.close()
    hub_db.close()
