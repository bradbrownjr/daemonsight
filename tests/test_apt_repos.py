"""Where installed packages came from, and repositories that stop updating. The apt messages, change times and gpgv lines are what apt 2.4.5,
2.6.1, 2.8.4 and 3.0.4 and GnuPG did on 2026-12-29 against a test repository (see docs/DESIGN.md)."""
import base64
import subprocess
import time
from pathlib import Path

import pytest

from daemonsight import findings, hub
from daemonsight.collector.sources import apt_repos as ar
from daemonsight.collector.sources import inventory as inv
from daemonsight.config import Config
from daemonsight.cve import feeds, match, store, ubuntu
from daemonsight.db import Snapshot

from .test_hub import hub_cfg, token  # noqa: F401

DAY = 86400
NOW = time.time()


def target(origin="Debian", suite="stable", codename="bookworm", uri="http://deb.debian.org/debian/", file="/l/d", signed_by=""):
    return {"origin": origin, "suite": suite, "codename": codename, "uri": uri, "file": file, "signed_by": signed_by}


CADDY = target("cloudsmith/caddy/stable", "any-version", "any-version", "https://dl.cloudsmith.io/public/caddy/stable/deb/debian/")
SECURITY = target(suite="stable-security", codename="bookworm-security")
BACKPORTS = target("Debian Backports", "stable-backports", "bookworm-backports")
M = "Debian Go Packaging Team <team+pkg-go@tracker.debian.org>"


# ---- reading apt ----------------------------------------------------------------

def test_targets_with_unset_fields_and_a_key_written_in_the_source_file():
    text = ("Debian\tstable\ttrixie\thttp://deb.debian.org/debian/\t/l/a_Packages\tDebian\tmain\t$(SIGNED_BY)\n"
            "Tailscale\t$(SUITE)\ttrixie\thttps://user:pw@pkgs.tailscale.com/stable/debian/\t/l/b_Packages\t$(LABEL)\tmain\t\n"
            " -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n bURF\n -----END PGP PUBLIC KEY BLOCK-----\n")
    a, b = ar.parse_targets(text)
    assert a["signed_by"] == "" and a["origin"] == "Debian" and b["suite"] == "" and (a["label"], b["label"], b["component"]) == ("Debian", "", "main")
    assert "BEGIN PGP" in b["signed_by"] and "END PGP" in b["signed_by"] and b["file"] == "/l/b_Packages"


@pytest.mark.parametrize("uri,name", [
    ("https://dl.cloudsmith.io/public/caddy/stable/deb/debian/", "dl.cloudsmith.io/public/caddy/stable/deb/debian"),
    ("https://bearer:s3cret@esm.ubuntu.com/apps/ubuntu/", "esm.ubuntu.com/apps/ubuntu"),
    ("https://apt.example.com:8443/x?token=s3cret", "apt.example.com:8443/x"), ("file:/srv/repo/", "srv/repo"), ("", "local folder")])
def test_a_repository_name_never_holds_a_password(uri, name):
    assert ar.repo_name(uri) == name


def test_release_files_match_their_own_package_lists(tmp_path):
    for n in ("h_dists_trixie_InRelease", "h_dists_trixie-updates_InRelease", "flat_._Release", "flat_._InRelease", "old_dists_x_Release"):
        (tmp_path / n).write_text("")
    r = ar.release_files(str(tmp_path))
    assert r[ar._release_of(f"{tmp_path}/h_dists_trixie_main_binary-amd64_Packages", r)].endswith("h_dists_trixie_InRelease")
    assert r[ar._release_of(f"{tmp_path}/h_dists_trixie-updates_main_binary-amd64_Packages", r)].endswith("trixie-updates_InRelease")
    assert r[ar._release_of(f"{tmp_path}/flat_._Packages", r)].endswith("flat_._InRelease")
    assert r[ar._release_of(f"{tmp_path}/old_dists_x_main_binary-amd64_Packages", r)].endswith("old_dists_x_Release")
    assert ar._release_of("/elsewhere_Packages", r) is None


EXPIRED = """[GNUPG:] NEWSIG
[GNUPG:] KEYEXPIRED 1766956560
[GNUPG:] KEY_CONSIDERED F54FEF9F9C79CC59F44ECE3A3F9F71A15FCFE43C 0
[GNUPG:] KEYEXPIRED 1766956560
[GNUPG:] EXPKEYSIG ABA1F9B8875A6661 Caddy Web Server <contact@caddyserver.com>
[GNUPG:] VALIDSIG 51045583668225EC43BC24D7295FFD39F045A4CC 2025-11-01 1761955200 0 4 0 22 10 01 F54FEF9F9C79CC59F44ECE3A3F9F71A15FCFE43C
"""


def test_gpgv_lines():
    assert ar.parse_gpgv(EXPIRED) == 1766956560
    assert ar.parse_gpgv("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1 x\n") is None
    assert ar.parse_gpgv("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 1 1 10 01 1 9 -\n[GNUPG:] NO_PUBKEY EE3A39510F03DF44\n") is None
    # Debian signs with several keys: one that has expired doesn't matter while another is good.
    assert ar.parse_gpgv(EXPIRED + "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 2 Debian Archive\n") is None
    assert ar.parse_gpgv("") is None


def test_dearmor():
    raw = bytes(range(200))
    armored = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n\n" + base64.encodebytes(raw) + b"=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
    assert ar.dearmor(armored) == raw and ar.dearmor(raw) == raw and ar.dearmor(armored * 2) == raw * 2
    inline = b"\n".join(b" " + (ln or b".") for ln in armored.splitlines())        # as Signed-By holds it
    assert ar.dearmor(inline) == raw


# ---- where a package came from ------------------------------------------------------

def test_own_archives():
    own = lambda t, os_id="debian", cn="bookworm": ar.is_own(t, os_id, cn)
    assert own(target()) and own(SECURITY) and own(target(suite="stable-updates", codename="bookworm-updates"))
    assert not own(CADDY) and not own(BACKPORTS) and not own(target(suite="unstable", codename="sid"))
    assert not own(target(suite="testing", codename="bookwormish"))
    noble = lambda origin, suite, cn="noble": own(target(origin, suite, cn), "ubuntu", "noble")
    assert noble("Ubuntu", "noble") and noble("Ubuntu", "noble-security") and noble("UbuntuESM", "noble-infra-security") and noble("UbuntuESMApps", "noble-apps-security")
    assert not noble("Ubuntu", "noble-backports") and not noble("LP-PPA-deadsnakes", "noble")
    assert not own(target("Raspberry Pi Foundation"), "debian") and own(target("Raspbian"), "raspbian")
    assert ar.source_label(BACKPORTS, "debian") == ("Debian backports", "backports")
    assert ar.source_label(target(suite="unstable", codename="sid"), "debian") == ("Debian sid", "release")
    assert ar.source_label(CADDY, "debian") == ("dl.cloudsmith.io/public/caddy/stable/deb/debian", "other")


def test_read_list_keeps_what_the_host_has():
    text = ("Package: linux-image-6.1.0-41-amd64\nSource: linux-signed-amd64 (6.1.158+1)\nVersion: 6.1.158-1\n\n"
            "Package: caddy\nVersion: 2.6.2-5+deb12u1\n\nPackage: other\nVersion: 1\n\nPackage: libssl3\nSource: openssl\nVersion: 3.0.17-1")
    got = list(ar.read_list(text.splitlines(keepends=True), {"caddy", "libssl3"}, {"linux-signed-amd64"}))
    assert got == [("linux-image-6.1.0-41-amd64", "6.1.158-1", "linux-signed-amd64", "6.1.158+1"),
                   ("caddy", "2.6.2-5+deb12u1", "caddy", "2.6.2-5+deb12u1"), ("libssl3", "3.0.17-1", "openssl", "3.0.17-1")]


def test_classify():
    lists = [(target(), True, [("caddy", "2.6.2-5", "caddy", "2.6.2-5"), ("bash", "5.2-1", "bash", "5.2-1"),
                               ("linux-image-6.1.0-41", "6.1.158-1", "linux-signed-amd64", "6.1.158+1"), ("same", "1-1", "same", "1-1")]),
             (SECURITY, True, [("caddy", "2.6.2-5+deb12u1", "caddy", "2.6.2-5+deb12u1")]),
             (CADDY, False, [("caddy", "2.10.2", "caddy", "2.10.2"), ("caddy", "2.11.9", "caddy", "2.11.9"), ("same", "1-1", "same", "1-1"),
                             ("vendor-tool", "3", "vendor-tool", "3")]),
             (BACKPORTS, False, [("golang", "2:1.25~bpo12+1", "golang", "2:1.25~bpo12+1")])]
    cloudsmith, vendor = ar.source_label(CADDY, "debian"), "Someone <x@example.com>"

    def one(pkg, ver, src=None, src_ver=None, maint=M):
        return ar.classify([(pkg, ver, src or pkg, src_ver or ver, maint)], lists, "debian").get((pkg, ver))
    assert one("caddy", "2.10.2") == cloudsmith                         # a version only the vendor has
    assert one("caddy", "2.10.0") == cloudsmith                         # superseded there too: still newer than all of Debian's
    assert one("caddy", "2.6.2-5+deb12u1") is None and one("caddy", "2.6.2-5") is None
    assert one("caddy", "2.6.2-4") is None                              # an old Debian version: matched, its fixes are missing
    assert one("bash", "9.9") == ("", "unknown")                        # from a file, newer than Debian's
    assert one("same", "1-1") is None                                   # both have it: the distribution's
    assert one("vendor-tool", "2") == cloudsmith
    assert one("golang", "2:1.25~bpo12+1") == ("Debian backports", "backports")
    # The running kernel after an update: its package is in no list any more, its source is and has a newer version there.
    assert one("linux-image-6.1.0-37", "6.1.140-1", "linux-signed-amd64", "6.1.140+1") is None
    assert one("libold1", "1.0-1", maint=M) is None                     # left from the release before: still Debian's
    assert one("hand-made", "1.0", maint=vendor) == ("", "unknown")


# ---- the whole scan against files -------------------------------------------------------

@pytest.fixture
def apt(tmp_path, monkeypatch):
    lists = tmp_path / "lists"
    lists.mkdir()
    deb, cad = lists / "deb_dists_bookworm_", lists / "caddy_dists_any-version_"
    Path(f"{deb}InRelease").write_text("d")
    Path(f"{deb}main_binary-amd64_Packages").write_text("Package: caddy\nVersion: 2.6.2-5+deb12u1\n\nPackage: bash\nVersion: 5.2-1\n\n")
    Path(f"{cad}InRelease").write_text("c")
    Path(f"{cad}main_binary-amd64_Packages").write_text("Package: caddy\nVersion: 2.10.2\n\n")
    calls = []
    installed = f"ii \tcaddy\t2.10.2\tcaddy\t2.10.2\tM <a@caddyserver.com>\nii \tbash\t5.2-1\tbash\t5.2-1\t{M}\nrc \tgone\t1\tgone\t1\t{M}\n"

    def run(argv):
        calls.append(argv[0])
        if argv[0] == "dpkg-query":
            return installed
        return "".join("\t".join(r) + "\n" for r in (
            ("Debian", "stable", "bookworm", "http://deb.debian.org/debian/", f"{deb}main_binary-amd64_Packages", "Debian", "main", "$(SIGNED_BY)"),
            ("Debian", "stable", "bookworm", "http://deb.debian.org/debian/", f"{deb}contrib_binary-amd64_Packages", "Debian", "contrib", "$(SIGNED_BY)"),
            ("cloudsmith", "any-version", "any-version", "https://u:p@dl.cloudsmith.io/caddy/", f"{cad}main_binary-amd64_Packages", "cloudsmith", "main", "/k.gpg")))
    monkeypatch.setattr(ar, "run", run)
    monkeypatch.setattr(ar, "LISTS_DIR", str(lists))
    monkeypatch.setattr(ar, "DPKG_STATUS", str(tmp_path / "status"))
    monkeypatch.setattr(ar, "key_expired", lambda path, signed_by: 1766956560.0 if "caddy" in path else None)
    ar._cache.clear()
    yield type("A", (), {"lists": lists, "calls": calls, "deb": deb, "cad": cad})
    ar._cache.clear()


def test_scan(apt):
    got = ar.scan("debian", "bookworm")
    assert got["outside"] == {("caddy", "2.10.2"): ("dl.cloudsmith.io/caddy", "other")}
    d, c = got["repos"]
    assert (d["name"], d["packages"], d["key_expired"]) == ("deb.debian.org/debian", [], None)
    assert (c["name"], c["packages"], c["key_expired"]) == ("dl.cloudsmith.io/caddy", ["caddy"], 1766956560.0)
    assert d["refreshed_at"] == Path(f"{apt.deb}InRelease").stat().st_ctime and "u:p" not in str(got)
    ar.scan("debian", "bookworm")
    assert apt.calls.count("dpkg-query") == 1                           # nothing changed: the lists are not read again
    Path(f"{apt.cad}main_binary-amd64_Packages").write_text("Package: caddy\nVersion: 2.11.9\n\n")
    ar.scan("debian", "bookworm")
    assert apt.calls.count("dpkg-query") == 2


def test_without_the_distributions_lists_nothing_is_called_outside(apt):
    Path(f"{apt.deb}main_binary-amd64_Packages").unlink()
    assert ar.scan("debian", "bookworm")["outside"] is None
    assert ar.scan("debian", None)["outside"] is None


def test_an_unreadable_key_leaves_the_change_time(apt, monkeypatch):
    def boom(*a):
        raise FileNotFoundError("gpgv")
    monkeypatch.setattr(ar, "key_expired", boom)
    assert all(r["refreshed_at"] and r["key_expired"] is None for r in ar.scan("debian", "bookworm")["repos"])


def test_only_reading_commands():
    src = Path(ar.__file__).read_text()
    assert "timeout=TIMEOUT" in src and '"update"' not in src and ar.TARGETS[:2] == ["apt-get", "indextargets"]


# ---- the inventory and the hub ------------------------------------------------------------

DPKG = ("ii \tcaddy\t2.10.2\tcaddy\t2.10.2\nii \topenssl\t3.0.17-1\topenssl\t3.0.17-1\nii \topenssl\t3.0.17-1\tlibssl3\t3.0.17-1\n"
        "ii \tlinux-signed-amd64\t6.1.158+1\tlinux-image-6.1.0-41-amd64\t6.1.158-1\n")
OSR = {"ID": "debian", "VERSION_ID": "12", "VERSION_CODENAME": "bookworm"}


def test_inventory_names_the_outside_packages():
    base = inv.inventory_apt(DPKG, OSR, "6.1.0-41-amd64")
    assert "outside" not in base
    lab = ("dl.cloudsmith.io/caddy", "other")
    got = inv.inventory_apt(DPKG, OSR, "6.1.0-41-amd64", None, {("caddy", "2.10.2"): lab, ("libssl3", "3.0.17-1"): lab})
    assert got["outside"] == [["caddy", "2.10.2", *lab]]                # openssl's other package is Debian's: matched
    assert got["sources"] == base["sources"] and got["hash"] != base["hash"]
    kern = inv.inventory_apt(DPKG, OSR, "6.1.0-41-amd64", None, {("linux-image-6.1.0-41-amd64", "6.1.158-1"): ("Debian backports", "backports")})
    assert kern["outside"] == [["linux", "6.1.158-1", "Debian backports", "backports"]]      # under the name the hub matches
    none = inv.inventory_apt(DPKG, OSR, "6.1.0-41-amd64", None, {})
    assert none["outside"] == [] and none["hash"] != got["hash"]


def test_the_hub_takes_the_field_and_does_without_it():
    body = {"v": 1, "taken_at": NOW, "backend": "apt", "hash": "ab", "sources": [["caddy", "2.10.2", []]]}
    assert hub.InventoryIn.model_validate(body).outside is None
    m = hub.InventoryIn.model_validate({**body, "outside": [["caddy", "2.10.2", "", "unknown"]]})
    assert match.outside_sources(m.model_dump()) == {("caddy", "2.10.2")}
    assert '"outside":[]' in hub.InventoryIn.model_validate({**body, "outside": []}).model_dump_json(exclude_defaults=True)
    with pytest.raises(ValueError):
        hub.InventoryIn.model_validate({**body, "outside": [["caddy", "2.10.2", "a\nb", "other"]]})


def test_a_vendors_version_is_not_compared_with_debians(tmp_path):
    """CVE-2026-27590 as the tracker had it on 2026-12-29: fixed in Debian by a backport into 2.6.2, upstream only in 2.11.1."""
    c = store.connect(tmp_path / "cve.db")
    c.execute("INSERT INTO deb VALUES ('bookworm','caddy','CVE-2026-27590','resolved','2.6.2-5+deb12u1','not yet assigned',NULL)")
    c.execute("INSERT INTO deb VALUES ('bookworm','caddy','CVE-2026-55458','open',NULL,'not yet assigned',NULL)")
    host = lambda ver, **kw: (match.match_host(c, "h", {"backend": "apt", "os_id": "debian", "codename": "bookworm", "sources": [["caddy", ver, []]], **kw}, "g"),
                              [r["cve"] for r in c.execute("SELECT cve FROM match ORDER BY cve")])[1]
    assert host("2.6.2-5", outside=[]) == ["CVE-2026-27590", "CVE-2026-55458"]
    assert host("2.10.2") == ["CVE-2026-55458"]                         # an older collector: as before, and the page says so
    assert host("2.10.2", outside=[["caddy", "2.10.2", "x", "other"]]) == []


def test_ubuntu_leaves_them_out_too(tmp_path):
    c = store.connect(tmp_path / "cve.db")
    cols = [r[1] for r in c.execute("PRAGMA table_info(ubu)")]
    row = {"release": "noble", "source": "caddy", "cve": "CVE-2026-27590", "pocket": "", "state": "open", "fixed": None, "priority": "medium", "kernel": 0}
    c.execute(f"INSERT INTO ubu ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", [row[k] for k in cols])
    inv_ = {"backend": "apt", "os_id": "ubuntu", "codename": "noble", "sources": [["caddy", "2.10.2", []]]}
    assert ubuntu.match_host(c, "h", inv_, "g")["cves"] == 1
    assert ubuntu.match_host(c, "h", {**inv_, "outside": [["caddy", "2.10.2", "x", "other"]]}, "g")["cves"] == 0


# ---- the alert ------------------------------------------------------------------------------

def repo(name, refreshed=0.0, expired=None, suite="stable", packages=()):
    return {"name": name, "suite": suite, "refreshed_at": NOW - refreshed * DAY, "key_expired": expired, "packages": list(packages)}


def stuck(*repos):
    snap = Snapshot("packages", NOW, True, None, {"available": True, "backend": "apt", "updates": [], "lists_age": NOW, "repos": list(repos)})
    return [f for f in findings.evaluate({"packages": snap}, Config()) if f.rule == "pkg.repo_stuck"]


def test_an_expired_key_is_reported_even_when_apt_touched_the_file():
    (f,) = stuck(repo("deb.debian.org/debian"), repo("dl.cloudsmith.io/caddy", 0, NOW - 366 * DAY, packages=["caddy"]))
    assert f.severity == "medium" and f.title.startswith("Updates from dl.cloudsmith.io/caddy are blocked: its signing key expired on ")
    assert "Installed from it: caddy." in f.detail and f.fix == "sudo apt update" and f.link == "/packages#lists"
    assert not stuck(repo("a"), repo("b", 0, NOW + DAY))                # not yet


def test_a_repository_that_falls_behind_is_reported_and_a_quiet_one_is_not():
    (f,) = stuck(repo("deb.debian.org/debian"), repo("x.example/apt", 5), repo("quiet.example", 0.2))
    assert f.title.startswith("Updates from x.example/apt have stopped: apt last refreshed it on ") and f.basis == "behind"
    assert not stuck(repo("a"), repo("b", 2.9))
    assert not stuck(repo("a", 30), repo("b", 30.1))                    # apt refreshes nothing at all: pkg.lists_stale says that
    assert not stuck(repo("only", 30)) and not stuck()
    a, b = stuck(repo("a"), repo("x", 9, suite="one"), repo("x", 9, suite="two"))
    assert a.key != b.key


def test_a_host_with_an_older_collector_has_no_repositories():
    snap = Snapshot("packages", NOW, True, None, {"available": True, "backend": "apt", "updates": [], "lists_age": NOW})
    assert not [f for f in findings.evaluate({"packages": snap}, Config()) if f.rule == "pkg.repo_stuck"]


@pytest.mark.skipif(not all(__import__("shutil").which(x) for x in ("gpg", "gpgv", "gpgconf")), reason="needs GnuPG")
def test_a_real_expired_subkey(tmp_path):
    """Caddy's case: the primary key is fine and the signing subkey has expired. Signed in the past, so nothing waits."""
    home = tmp_path / "g"
    home.mkdir(mode=0o700)
    gpg = lambda *a: subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "--passphrase", "", *a], check=True, capture_output=True,
                                    timeout=60, stdin=subprocess.DEVNULL).stdout
    try:
        past = ("--faked-system-time", "20250101T000000")
        gpg(*past, "--quick-gen-key", "t <t@example.invalid>", "ed25519", "cert", "never")
        fpr = next(ln.split(":")[9] for ln in gpg("--with-colons", "-k").decode().splitlines() if ln.startswith("fpr"))
        gpg(*past, "--quick-add-key", fpr, "ed25519", "sign", "30d")
        (tmp_path / "r").write_text("Origin: x\n")
        gpg("--faked-system-time", "20250102T000000", "--clearsign", "-o", str(tmp_path / "x_InRelease"), str(tmp_path / "r"))
        (tmp_path / "k.gpg").write_bytes(gpg("--export"))
        (tmp_path / "k.asc").write_bytes(gpg("--armor", "--export"))
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], timeout=30, capture_output=True)
    for key in ("k.gpg", "k.asc"):
        assert ar.key_expired(str(tmp_path / "x_InRelease"), str(tmp_path / key)) == pytest.approx(1738281600, abs=2 * DAY)
    assert ar.key_expired(str(tmp_path / "x_InRelease"), "/nonexistent.gpg") is None


# ---- the pages --------------------------------------------------------------------------------

def test_the_vulnerabilities_page_lists_what_is_not_checked(hub_cfg, token, tmp_path):
    from daemonsight import db

    from .test_cve import seed_hub
    c = seed_hub(hub_cfg, token, tmp_path)
    card = lambda: " ".join(c.get("/h/testhost/vulnerabilities").text.split('id="outside"')[1].split("</section>")[0].split())
    page = lambda: c.get("/h/testhost/vulnerabilities").text
    assert "Not known: this host's collector" in card() and "matched by its name and may be wrong" in page()

    def store_(**kw):
        conn = db.connect_writer(hub_cfg.db_path)
        s = db.get_snapshot(conn, "testhost", "inventory")
        db.put_snapshot(conn, "testhost", "inventory", s.taken_at, True, None, {**s.data, **kw})
        db.put_snapshot(conn, "testhost", "packages", time.time(), True, None, {
            "available": True, "backend": "apt", "updates": [{"name": "nodejs", "current": "26.13.0-1", "candidate": "26.15.1-1nodesource1"}],
            "lists_age": time.time(), "repos": [repo("deb.debian.org/debian"), repo("dl.cloudsmith.io/<b>caddy", 0, NOW - DAY, packages=["caddy"])]})
        conn.close()
    store_(outside=[["nodejs", "26.13.0-1", "deb.nodesource.com/<b>x", "other"], ["libxml2", "2.12.0", "", "unknown"]])
    html = card()
    assert "2 packages" in html and "26.15.1-1nodesource1" in html and "No repository on this host has this version" in html
    assert "deb.nodesource.com/&lt;b&gt;x" in html and "<b>x" not in html and html.count("data-label=") == 8
    assert "may be wrong" not in page() and 'href="#outside"' in page()
    store_(outside=[])
    assert "Every installed package came from Debian's own archive." in card() and 'href="#outside"' not in page()
    lists = c.get("/h/testhost/packages").text.split('id="lists"')[1].split("</section>")[0]
    assert "dl.cloudsmith.io/&lt;b&gt;caddy" in lists and "Signing key expired" in lists and ">OK<" in lists
    assert lists.index("cloudsmith") < lists.index("deb.debian.org")        # the one that needs attention first
