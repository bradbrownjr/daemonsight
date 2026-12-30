"""The apt repositories a host is set up with: when apt last refreshed each one, whether its signing key has expired, and which installed
packages did not come from the distribution's own archive. Only reads; nothing here downloads or runs `apt update`.

* `apt-get indextargets` lists the downloaded package lists with their repository's Origin, Suite, Codename and Signed-By
  (apt-get(8); fields in /usr/share/doc/apt-doc/acquire-additional-files.md.gz). A field the repository doesn't set comes back as its
  own name, `$(SUITE)`. The address can hold a user name and password: they are dropped here, before anything is stored.
* **Refreshed.** The change time (ctime) of the repository's InRelease file. apt dates the file itself (mtime) by the repository's own
  release, which says nothing about the last check: a quiet repository can be healthy and months old. But at each refresh that
  works, also when nothing is new, apt puts the file back in place, which sets its change time. Not documented; seen on
  2026-12-29 with apt 2.4.5, 2.6.1, 2.8.4 and 3.0.4 against a test repository: a replaced key and a missing repository leave the
  change time where it was, a quiet repository's moves on.
* **Expired key.** apt before 3.0 also moves the change time on when the key has expired and the repository has nothing new, so
  the stored file is checked again with `gpgv` against the repository's own keyring: EXPKEYSIG with no good signature beside it
  means expired (status lines: doc/DETAILS in the GnuPG source). apt's own warnings can't be read afterwards: apt.systemd.daily sends
  them to /dev/null unless APT::Periodic::Verbose is above 1.
* **Where a package came from.** dpkg doesn't record it. The installed version is looked up in the lists. A version that is in none
  (superseded, or installed from a file) is the distribution's when its source is not newer than the newest the distribution has there.
* **Left out by automatic updates.** unattended-upgrades installs only from the repositories its Allowed-Origins and Origins-Pattern settings
  match. The matching here follows its own code (version 2.12).
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import glob
import os
import re
import string
import subprocess
import tempfile
from urllib.parse import urlsplit

from ...cve import debver

TIMEOUT = 120
ENV = {**os.environ, "LC_ALL": "C", "LANG": "C"}
LISTS_DIR = "/var/lib/apt/lists"
DPKG_STATUS = "/var/lib/dpkg/status"
APT_HELPER = "/usr/lib/apt/apt-helper"
TRUSTED = ("/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*.gpg", "/etc/apt/trusted.gpg.d/*.asc")
FIELDS = ("ORIGIN", "SUITE", "CODENAME", "REPO_URI", "FILENAME", "LABEL", "COMPONENT", "SIGNED_BY")       # SIGNED_BY last: a key written in the source file spans lines
TARGETS = ["apt-get", "indextargets", "--format", "\t".join(f"$({f})" for f in FIELDS), "Created-By: Packages"]
DPKG_FORMAT = "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Maintainer}\n"
MAX_REPOS = 100
MAX_NAMES = 20
# The archives whose packages the hub's CVE data describes, by os-release ID. Ubuntu Pro's are Canonical's own
# (Origin UbuntuESM and UbuntuESMApps, as in unattended-upgrades' Allowed-Origins).
OWN = {"debian": {"Debian"}, "raspbian": {"Raspbian"}, "ubuntu": {"Ubuntu", "UbuntuESM", "UbuntuESMApps"}}
OWN_MAINTAINER = re.compile(r"@(?:[\w-]+\.)*(?:debian\.org|ubuntu\.com|canonical\.com)>?\s*$", re.I)


def run(argv: list[str]) -> str:
    proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=TIMEOUT, env=ENV, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise RuntimeError(f"{argv[0]} exited {proc.returncode}")
    return proc.stdout


# --- the repositories ------------------------------------------------------------------------------------------------------

def repo_name(uri: str) -> str:
    """"dl.cloudsmith.io/public/caddy/stable/deb/debian": the address without its scheme, user name, password and query."""
    parts = urlsplit(uri)
    host = parts.netloc.rpartition("@")[2]
    name = re.sub(r"[\x00-\x1f\x7f]", "", (host + parts.path).strip("/"))
    return name[:120] or "local folder"


def _bare(uri: str) -> str:
    """The address without its user name and password."""
    parts = urlsplit(uri)
    return parts._replace(netloc=parts.netloc.rpartition("@")[2]).geturl()


def parse_targets(text: str) -> list[dict]:
    """One dict per package list: origin, suite, codename, uri, file, label, component, signed_by ("" where the repository says nothing)."""
    out: list[dict] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == len(FIELDS):
            vals = ["" if v == f"$({f})" else v for f, v in zip(FIELDS, parts)]
            out.append(dict(zip(("origin", "suite", "codename", "uri", "file", "label", "component", "signed_by"), vals)))
        elif out:
            out[-1]["signed_by"] += "\n" + line          # the next line of a key written in the source file
    return out


def release_files(lists_dir: str) -> dict[str, str]:
    """"<repository and suite>_" -> its InRelease file (or Release, where there is no InRelease)."""
    out = {}
    for name in ("Release", "InRelease"):
        for path in glob.glob(os.path.join(glob.escape(lists_dir), "*_" + name)):
            out[path[:-len(name)]] = path
    return out


def _release_of(package_list: str, releases: dict[str, str]) -> str | None:
    return max((stem for stem in releases if package_list.startswith(stem)), key=len, default=None)


def dearmor(data: bytes) -> bytes:
    """gpgv reads only binary keyrings; apt also takes the text form (.asc). RFC 9580, section 6.2."""
    if b"-----BEGIN PGP PUBLIC KEY BLOCK" not in data:
        return data
    out = b""
    for block in re.findall(rb"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", data, re.S):
        lines = [ln.strip() for ln in block.strip(b"\r\n").splitlines()]
        body = [ln for ln in lines if ln and ln != b"." and b":" not in ln and not ln.startswith(b"=")]
        out += base64.b64decode(b"".join(body))
    return out


def _keyrings(signed_by: str) -> list[bytes]:
    """The keys apt checks a repository with: the Signed-By files, or the key written in the source file, or else the trusted ones."""
    if "BEGIN PGP" in signed_by:
        return [dearmor(signed_by.encode())]
    paths = [p for p in re.split(r"[\s,]+", signed_by) if p.startswith("/")]
    if not paths:
        paths = [p for pattern in TRUSTED for p in sorted(glob.glob(pattern))]
    out = []
    for p in paths[:50]:
        try:
            with open(p, "rb") as fh:
                out.append(dearmor(fh.read(4 << 20)))
        except (OSError, binascii.Error):
            pass
    return out


def parse_gpgv(status: str) -> float | None:
    """When the signing key expired, from `gpgv --status-fd` lines, or None when a signature is good or the key is simply unknown."""
    if re.search(r"^\[GNUPG:\] GOODSIG ", status, re.M) or not re.search(r"^\[GNUPG:\] EXPKEYSIG ", status, re.M):
        return None
    times = [int(t) for t in re.findall(r"^\[GNUPG:\] KEYEXPIRED (\d{1,12})", status, re.M)]
    return float(max(times)) if times else None


def key_expired(release: str, signed_by: str) -> float | None:
    """When the key that signed this stored InRelease file expired. None: it has not, or it can't be told (no gpgv, no key)."""
    rings = _keyrings(signed_by)
    if not rings:
        return None
    with tempfile.TemporaryDirectory(prefix="daemonsight-keys-") as d:
        argv = ["gpgv", "--homedir", d, "--status-fd", "1"]
        for n, data in enumerate(rings):
            path = os.path.join(d, f"{n}.gpg")
            with open(path, "wb") as fh:
                fh.write(data)
            argv += ["--keyring", path]
        argv += [release] if release.endswith("InRelease") else [release + ".gpg", release]
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=TIMEOUT, env=ENV, stdin=subprocess.DEVNULL)
    return parse_gpgv(proc.stdout)


# --- where the installed packages came from ----------------------------------------------------------------------------------

def is_own(target: dict, os_id: str, codename: str) -> bool:
    """Whether a package list is the distribution's own, for the release this host runs, and not its backports."""
    release = target["codename"] or target["suite"]
    return (target["origin"] in OWN.get(os_id, ()) and "backports" not in target["suite"] + target["codename"]
            and (release == codename or release.startswith(codename + "-")))


def source_label(target: dict, os_id: str) -> tuple[str, str]:
    """(what to call it, kind) for a list that is not the release's own: kind is "backports", "release" (another release of the
    same distribution) or "other"."""
    own = target["origin"] in OWN.get(os_id, ()) or target["origin"] == "Debian Backports"
    if own and "backports" in target["suite"] + target["codename"]:
        return f"{os_id.capitalize()} backports", "backports"
    if own:
        return f"{os_id.capitalize()} {target['codename'] or target['suite']}"[:80], "release"
    return repo_name(target["uri"])[:80], "other"


def _lines(path: str):
    """A package list's lines. apt can keep them compressed; apt-helper reads any of its formats."""
    if path.endswith("Packages"):
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh
        return
    with subprocess.Popen([APT_HELPER, "cat-file", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          text=True, encoding="utf-8", errors="replace", env=ENV) as proc:
        yield from proc.stdout
    if proc.returncode != 0:
        raise RuntimeError(f"apt-helper could not read {os.path.basename(path)}")


def read_list(lines, names: set[str], sources: set[str]):
    """(package, version, source, source version) for each entry about a package or a source this host has."""
    pkg = ver = src = ""
    for line in lines:
        if line.startswith("Package: "):
            pkg = line[9:].strip()
        elif line.startswith("Version: "):
            ver = line[9:].strip()
        elif line.startswith("Source: "):
            src = line[8:].strip()
        elif line == "\n":
            if pkg in names or (src.partition(" ")[0] or pkg) in sources:
                yield pkg, ver, *_source(pkg, ver, src)
            pkg = ver = src = ""
    if pkg and (pkg in names or (src.partition(" ")[0] or pkg) in sources):
        yield pkg, ver, *_source(pkg, ver, src)


def _source(pkg: str, ver: str, src: str) -> tuple[str, str]:
    """`Source: linux (6.1.164-1)`; without it the source has the package's name, without the brackets its version."""
    name, _, rest = src.partition(" ")
    return name or pkg, rest.strip(" ()") or ver


def parse_installed(text: str) -> list[tuple[str, str, str, str, str]]:
    """(package, version, source, source version, maintainer) of every installed package."""
    out = []
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) == 6 and p[0][1:2] == "i" and p[1] and p[2]:
            out.append((p[1], p[2], p[3] or p[1], p[4] or p[2], p[5]))
    return out


def _gt(a: str, b: str) -> bool:
    try:
        return debver.compare(a, b) > 0
    except ValueError:
        return False


def classify(installed, lists, os_id: str) -> dict[tuple[str, str], tuple[str, str]]:
    """(package, version) -> (from, kind) for each installed package that is not from the release's own archive. `lists` is
    [(target, own, entries)]. Kind "unknown": no list has this version and it is newer than anything the distribution has, or neither
    the distribution nor any repository has the package and its maintainer isn't one of the distribution's."""
    own_versions: set[tuple[str, str]] = set()
    newest: dict[str, str] = {}
    other: dict[tuple[str, str], tuple[str, str]] = {}
    other_source: dict[str, tuple[str, str]] = {}
    for target, own, entries in lists:
        label = None if own else source_label(target, os_id)
        for pkg, ver, src, src_ver in entries:
            if own:
                own_versions.add((pkg, ver))
                if src not in newest or _gt(src_ver, newest[src]):
                    newest[src] = src_ver
            else:
                other.setdefault((pkg, ver), label)
                other_source.setdefault(src, label)
    out = {}
    for pkg, ver, src, src_ver, maintainer in installed:
        if (pkg, ver) in own_versions:
            continue
        if (pkg, ver) in other:
            out[(pkg, ver)] = other[(pkg, ver)]
        elif src in newest:
            if _gt(src_ver, newest[src]):
                out[(pkg, ver)] = other_source.get(src, ("", "unknown"))
        elif src in other_source:
            out[(pkg, ver)] = other_source[src]
        elif not OWN_MAINTAINER.search(maintainer):
            out[(pkg, ver)] = ("", "unknown")
    return out


# --- what automatic updates leave out ---------------------------------------------------------------------------------------

DISTRO_ID = {"debian": "Debian", "ubuntu": "Ubuntu", "raspbian": "Raspbian"}
TOKENS = {"o": "origin", "origin": "origin", "l": "label", "label": "label", "a": "suite", "suite": "suite", "archive": "suite",
          "c": "component", "component": "component", "n": "codename", "codename": "codename", "site": "site"}


def parse_patterns(dump: str) -> tuple[list[str], list[str]]:
    """(the repositories unattended-upgrades may install from, as Origins-Pattern strings; the packages it must leave alone) from
    `apt-config dump`. An old "Allowed-Origins" entry, "Debian:stable" or "Debian stable", becomes "o=Debian,a=stable", as in
    get_allowed_origins_legacy() of unattended-upgrades 2.12."""
    patterns, blocked = [], []
    for m in re.finditer(r'^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern|Package-Blacklist)::[^ ]* "(.*)";$', dump, re.M):
        kind, value = m[1], m[2]
        if kind == "Package-Blacklist":
            blocked.append(value)
        elif kind == "Origins-Pattern":
            patterns.append(value)
        else:
            parts = re.split(r"(?<!\\):", value) if re.search(r"(?<!\\):", value) else value.split()
            if len(parts) == 2:
                origin, suite = (re.sub(r"([^\\]),", r"\1\\,", p) for p in (parts[0].replace("\\:", ":"), parts[1]))
                patterns.append(f"o={origin},a={suite}")
    return [p for p in patterns if p.strip()], [b for b in blocked if b]


def pattern_matches(pattern: str, target: dict, os_id: str, codename: str) -> bool:
    """match_whitelist_string() of unattended-upgrades 2.12: every "what=value" must match, with shell wildcards."""
    names = {"distro_id": DISTRO_ID.get(os_id, os_id.capitalize()), "distro_codename": codename}
    have = {**target, "site": urlsplit(target["uri"]).hostname or ""}
    for token in pattern.replace("\\,", "%2C").split(","):
        what, sep, value = token.partition("=")
        field = TOKENS.get(what.strip())
        if not sep or field is None:
            return False
        if not fnmatch.fnmatch(have.get(field) or "", string.Template(value.strip().replace("%2C", ",")).safe_substitute(names)):
            return False
    return True


def skipped(targets: list[dict], outside: dict, patterns: list[str], blocked: list[str], os_id: str, codename: str) -> list[dict]:
    """The repositories that installed packages came from and unattended-upgrades doesn't install from: {"from", "packages",
    "pattern"} each. `pattern` would add it. A package on its blacklist is left out: that was somebody's decision."""
    by_label: dict[str, list[dict]] = {}
    for t in targets:
        if not is_own(t, os_id, codename):
            by_label.setdefault(source_label(t, os_id)[0], []).append(t)

    def is_blocked(name: str) -> bool:
        for b in blocked:
            try:
                if re.match(b, name):
                    return True
            except re.error:
                pass
        return False
    names: dict[str, set[str]] = {}
    for (pkg, _ver), (label, kind) in outside.items():
        if kind != "unknown" and label in by_label and not is_blocked(pkg):
            names.setdefault(label, set()).add(pkg)
    out = []
    for label, pkgs in sorted(names.items()):
        ts = by_label[label]
        if any(pattern_matches(p, t, os_id, codename) for t in ts for p in patterns):
            continue
        t = ts[0]
        site = urlsplit(t["uri"]).hostname or ""
        safe = [f"{k}={v}" for k, v in (("origin", t["origin"]), ("codename", t["codename"] if "backports" in t["codename"] else ""), ("site", site))
                if re.fullmatch(r"[\w./:-][\w./: -]*", v)]
        out.append({"from": label, "packages": sorted(pkgs)[:MAX_NAMES], "count": len(pkgs), "pattern": ",".join(safe)[:200]})
    return out[:MAX_REPOS]


# --- both together ---------------------------------------------------------------------------------------------------------

_cache: dict = {}


def _signature(targets: list[dict], releases: dict[str, str]) -> tuple:
    def stamp(path):
        try:
            st = os.stat(path)
            return path, st.st_mtime_ns, st.st_size
        except OSError:
            return path, 0, 0
    return tuple(sorted(stamp(p) for p in {DPKG_STATUS, *releases.values(), *(t["file"] for t in targets)}))


def scan(os_id: str | None, codename: str | None) -> dict:
    """{"repos": [...], "outside": {(package, version): (from, kind)} or None when it can't be told}. The lists are read again only
    when one of them or dpkg's status file changed. The change times and the keys are looked at each time."""
    targets = parse_targets(run(TARGETS))
    releases = release_files(LISTS_DIR)
    sig = (_signature(targets, releases), os_id, codename)
    if _cache.get("sig") != sig:
        installed = parse_installed(run(["dpkg-query", "-W", "-f", DPKG_FORMAT]))
        names, sources = {p[0] for p in installed}, {p[2] for p in installed}
        lists, seen = [], set()
        for t in targets:
            if t["file"] not in seen and os.path.exists(t["file"]):
                seen.add(t["file"])
                lists.append((t, is_own(t, os_id or "", codename or "") if codename else False, list(read_list(_lines(t["file"]), names, sources))))
        # Without the distribution's own lists every package would look like someone else's.
        outside = classify(installed, lists, os_id or "") if any(own and entries for _, own, entries in lists) else None
        have = {(p[0], p[1]) for p in installed}
        own_have = {(e[0], e[1]) for _, own, entries in lists if own for e in entries}
        of_repo: dict[str, set[str]] = {}
        for t, own, entries in lists:
            if not own:
                of_repo.setdefault(_release_of(t["file"], releases) or "", set()).update(
                    e[0] for e in entries if (e[0], e[1]) in have and (e[0], e[1]) not in own_have)
        _cache.clear()
        _cache.update(sig=sig, outside=outside, of_repo=of_repo)
    repos, done = [], set()
    for t in targets:
        stem = _release_of(t["file"], releases)
        if stem is None or stem in done or len(repos) >= MAX_REPOS:
            continue
        done.add(stem)
        path = releases[stem]
        row = {"name": repo_name(t["uri"]), "suite": (t["codename"] or t["suite"])[:80], "refreshed_at": None, "key_expired": None,
               "packages": sorted(_cache["of_repo"].get(stem, ()))[:MAX_NAMES]}
        try:
            row["refreshed_at"] = os.stat(path).st_ctime
            row["key_expired"] = key_expired(path, t["signed_by"])
        except (OSError, ValueError, subprocess.SubprocessError):
            pass            # no gpgv, or the file was just replaced: the change time alone still tells of most failures
        repos.append(row)
    return {"repos": repos, "outside": _cache["outside"], "targets": [{**t, "uri": _bare(t["uri"])} for t in targets]}
