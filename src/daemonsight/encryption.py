"""Encryption that is to be replaced: what a system uses, held against NIST's dates (nist.py), and the rules over it.

Rules:
  crypto.broken    high    SSH still offers something the US agencies say to fix immediately: DSA, or Diffie-Hellman with a 1024-bit group.
  crypto.site_ca   high    a public authority in a site's chain has a P-256 key. Chrome refuses such a site from 2027-03-15.
  crypto.aging     low     one per system: everything NIST disallows from a coming date. medium in the last 180 days and after the date.
  crypto.unread    low     part of this could not be read.

Sources, read 2027-01-01: the joint statement of ODNI, ONCD, NSA, CISA and NIST of 2026-12-30 (www.cisa.gov/news-events/news/
usg-follow-joint-statement-post-quantum-cryptography); NIST, "Cryptographic Algorithm Transitions"; Google, "Keeping HTTPS connections safe in
Chrome" (authorities that lead to a root in the Chrome Root Store only; a site's own key is not affected); OpenSSH, pq.html and the notes of 10.4,
10.6 and 10.7; WireGuard, "Protocol & Cryptography" (a preshared key "for, say, post-quantum resistance"); Tailscale's changelog, 1.106.

What counts as enough, where the sources leave it open:
* A connection that can agree on a key with ML-KEM or sntrup761 beside the old curve is fine: NIST keeps a curve as one half of a hybrid. Older
  clients can still choose the old way.
* A post-quantum host key beside older ones is fine: clients that know it prefer it (OpenSSH 10.7). A key that signs in counts by itself.
* A WireGuard peer with a preshared key is fine.

What a host sends is checked against `Sent` before use.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import Counter
from datetime import date, datetime, timezone
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import access, db, nist, settings, tlsprobe
from .findings import Finding

log = logging.getLogger("daemonsight.encryption")

SOURCE = "encryption"
PREFIX = "crypto."
CHROME = date(2027, 3, 15)
SOON = 180
TAILSCALE = (1, 106)
SITES_EVERY = 6 * 3600
MAX_SITES = 60
STATEMENT = "https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography"
SIZES = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}

Line = Annotated[str, Field(max_length=300, pattern=r"^[^\x00-\x1f\x7f]*$")]


class _M(BaseModel):
    model_config = ConfigDict(extra="ignore", allow_inf_nan=False)


class KeyIn(_M):
    type: Line
    bits: int | None = None


class SshIn(_M):
    installed: bool
    error: Line | None = None
    kex: list[Line] = Field(default_factory=list, max_length=60)
    hostkeys: list[KeyIn] = Field(default_factory=list, max_length=20)
    accepts_dsa: bool = False


class SiteIn(_M):
    name: Line
    keys: list[Line] = Field(default_factory=list, max_length=10)
    public: bool | None = None
    hybrid: bool | None = None
    error: Line | None = None


class WebIn(_M):
    server: bool
    sites: list[SiteIn] = Field(default_factory=list, max_length=100)
    skipped: int = 0
    error: Line | None = None


class PeerIn(_M):
    iface: Line
    peer: Line
    psk: bool | None


class WireGuardIn(_M):
    installed: bool
    peers: list[PeerIn] = Field(default_factory=list, max_length=200)
    error: Line | None = None


class TailscaleIn(_M):
    installed: bool
    version: Line = ""
    state: Line = ""
    error: Line | None = None


class Sent(_M):
    ssh: SshIn | None = None                 # None: this kind of system isn't asked
    web: WebIn
    wireguard: WireGuardIn
    tailscale: TailscaleIn


def parse(data: dict | None) -> Sent | None:
    if not data or data.get("available") is False:
        return None
    try:
        return Sent.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        log.warning("unreadable encryption data: %s: %s", ".".join(str(p) for p in first["loc"]), first["msg"])
        return None


# --- names of keys and algorithms ----------------------------------------------------------------------------------------------

def ssh_key(kind: str, bits: int | None = None) -> str:
    """"Ed25519", "P-256", "RSA 3072", "DSA" or "ML-DSA" for SSH's name of a key type; its own name for anything else."""
    low = re.sub(r"(-cert(-v01)?)?(@openssh\.com)?$", "", kind.lower()).removeprefix("webauthn-").removeprefix("sk-")
    if "mldsa" in low:
        return "ML-DSA"
    if low == "ssh-dss":
        return "DSA"
    if low in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
        return f"RSA {bits}" if bits else "RSA"
    if low.endswith("ed25519"):
        return "Ed25519"
    return next((name for end, name in SIZES.items() if low.endswith(end)), kind)


def _question(key: str) -> str | None:
    """What nist.ASK calls a key that signs."""
    if key.startswith("RSA"):
        bits = key[4:]
        return "sign short RSA" if bits.isdigit() and int(bits) < 2048 else "sign RSA"
    return f"sign {key}" if f"sign {key}" in nist.ASK else None


def _standing(table: dict, question: str | None, today: date) -> tuple[str, date | None]:
    return nist.standing(table, question, today) if question else ("unknown", None)


def pq_kex(name: str) -> bool:
    return name.startswith(("mlkem", "sntrup"))


def version_of(text: str) -> tuple[int, ...] | None:
    m = re.match(r"v?(\d+)\.(\d+)", text)
    return (int(m[1]), int(m[2])) if m else None


# --- what a system uses --------------------------------------------------------------------------------------------------------

def _row(part: str, what: str, uses: str, state: str, by: date | None = None, more: str = "", tag: str = "") -> dict:
    """state: "ok", "replace" (by `by`), "fix" (now), "chrome" (by CHROME), "off" (not in use) or "unknown"."""
    return {"part": part, "what": what, "uses": uses, "state": state, "by": by, "more": more, "tag": tag}


def _aging(standing: tuple[str, date | None]) -> str:
    return {"ok": "ok", "unknown": "unknown"}.get(standing[0], "replace")


def _ssh(s: SshIn, signers: list[access.KeyIn] | None, table: dict, today: date) -> list[dict]:
    out = []
    curve = nist.standing(table, "agree X25519", today)
    if s.installed and s.kex:
        best = next((k for k in s.kex if pq_kex(k)), None)
        out.append(_row("SSH", "Key exchange", best or s.kex[0], "ok" if best else _aging(curve), None if best else curve[1],
                        "Post-quantum" if best else "No post-quantum key exchange", "kex"))
        if old := [k for k in s.kex if k.startswith("diffie-hellman-group1-")]:
            out.append(_row("SSH", "Old key exchange", ", ".join(old), "fix", more="A 1024-bit group", tag="dh"))
    if s.installed and s.hostkeys:
        names = list(dict.fromkeys(ssh_key(k.type, k.bits) for k in s.hostkeys))
        good = [n for n in names if n not in ("DSA",) and not _question(n) == "sign short RSA"]
        if bad := [n for n in names if n not in good]:
            out.append(_row("SSH", "Old host key", ", ".join(bad), "fix", tag="hostkey-old"))
        if good:
            got = [_standing(table, _question(n), today) for n in good]
            by = min((g[1] for g in got if _aging(g) == "replace" and g[1]), default=None)
            state = "ok" if "ML-DSA" in good else "replace" if any(_aging(g) == "replace" for g in got) else "unknown" if all(g[0] == "unknown" for g in got) else "ok"
            out.append(_row("SSH", "Host keys", ", ".join(good), state, by if state == "replace" else None, "Post-quantum" if "ML-DSA" in good else "", "hostkey"))
    done = {k.fp: k for k in signers or []}
    for name, n in sorted(Counter(ssh_key(k.type, k.bits) for k in done.values()).items()):
        standing = ("ok", None) if name == "ML-DSA" else _standing(table, _question(name), today)
        state = _aging(standing)
        if name == "DSA":
            state = "fix" if s.accepts_dsa else "off"
        elif _question(name) == "sign short RSA":
            state = "fix"
        out.append(_row("SSH", f"{n} key{'' if n == 1 else 's'} that sign{'s' if n == 1 else ''} in", name, state, standing[1] if state == "replace" else None,
                        "Post-quantum" if name == "ML-DSA" else "sshd doesn't accept this type" if state == "off" else "", "signers"))
    return out


def _sites(web: WebIn, table: dict, today: date) -> list[dict]:
    out = []
    curve = nist.standing(table, "agree X25519", today)
    for s in sorted(web.sites, key=lambda s: s.name):
        if s.error or not s.keys:
            out.append(_row("Site", s.name, "", "unknown", more=s.error or "No certificate came back", tag="site-unread"))
            continue
        own = _standing(table, _question(s.keys[0]) if not s.keys[0].startswith("ML-DSA") else None, today) if not s.keys[0].startswith("ML-DSA") else ("ok", None)
        signed = list(dict.fromkeys(s.keys[1:]))
        uses = f"Key {s.keys[0]}" + (f", signed with {', '.join(signed)}" if signed and s.public else "")
        aging = [x[1] for x in ([own] if _aging(own) == "replace" else []) + ([curve] if s.hybrid is False and _aging(curve) == "replace" else [])]
        if s.public and "P-256" in signed:
            out.append(_row("Site", s.name, uses, "chrome", CHROME, "Its certificate authority uses P-256", "site-ca"))
            continue
        note = [] if s.public else ["Not signed by a public authority"]
        note += {True: ["Post-quantum key exchange"], False: ["No post-quantum key exchange"]}.get(s.hybrid, [])
        state = "replace" if aging else "unknown" if own[0] == "unknown" else "ok"
        out.append(_row("Site", s.name, uses, state, min((a for a in aging if a), default=None), ". ".join(note), "site"))
    return out


def _tunnels(w: WireGuardIn, t: TailscaleIn, table: dict, today: date) -> list[dict]:
    out = []
    state, by = nist.standing(table, "agree X25519", today)
    for iface in sorted({p.iface for p in w.peers}):
        peers = [p for p in w.peers if p.iface == iface]
        bare, n = sum(p.psk is False for p in peers), len(peers)
        count = f"{n} peer{'' if n == 1 else 's'}"
        if any(p.psk is None for p in peers):
            out.append(_row("WireGuard", iface, count, "off", more="OPNsense doesn't say whether a peer has a preshared key", tag="wg-untold"))
        elif bare:
            out.append(_row("WireGuard", iface, count, _aging((state, by)), by, f"{'None' if bare == n and n > 1 else 'Not one' if bare == n else f'{n - bare} of {n}'} with a preshared key"
                            if n > 1 else "No preshared key", "wg"))
        else:
            out.append(_row("WireGuard", iface, count, "ok", more="With a preshared key", tag="wg"))
    if t.installed and not t.error:
        got = version_of(t.version)
        short = ".".join(t.version.split("-", 1)[0].split(".")[:3])
        if t.state != "Running":
            out.append(_row("Tailscale", "Tailscale", short, "off", more="Not connected", tag="ts"))
        elif got is None:
            out.append(_row("Tailscale", "Tailscale", t.version, "unknown", more="Can't tell its version", tag="ts-unread"))
        elif got < TAILSCALE:
            out.append(_row("Tailscale", "Tailscale", short, _aging((state, by)), by, "Post-quantum from 1.106, on both ends", "ts"))
        else:
            out.append(_row("Tailscale", "Tailscale", short, "ok", more="Post-quantum with devices on 1.106 or later", tag="ts"))
    return out


def _from_firewall(snaps: dict) -> Sent | None:
    """What the hub knows of an OPNsense firewall. Its SSH server isn't asked, and its API leaves preshared keys out, also whether there is one."""
    def good(source: str) -> dict | None:
        s = snaps.get(source)
        return s.data if s and s.data and s.data.get("available") is not False else None
    web, wg, ts = good(SOURCE), good("opnsense_wireguard"), good("opnsense_tailscale")
    if web is None and wg is None and ts is None:
        return None
    peers = [{"iface": str(i.get("name") or i.get("if"))[:60], "peer": str(p.get("name") or p.get("key") or "")[:60], "psk": None} for i in (wg or {}).get("instances", []) for p in i.get("peers", [])]
    return parse({"web": (web or {}).get("web") or {"server": False}, "wireguard": {"installed": bool(peers), "peers": peers[:200]},
                  "tailscale": {"installed": bool(ts and ts.get("enabled")), "version": (ts or {}).get("version") or "", "state": (ts or {}).get("state") or ""}})


def read(conn, host: str) -> tuple[Sent | None, list[access.KeyIn] | None, str | None, bool]:
    """(what the system uses, the keys that sign in, why the last read failed, whether it is a firewall)"""
    snaps = db.get_snapshots(conn, host)
    snap = snaps.get(SOURCE)
    failed = f"{snap.error or 'The read failed'}" if snap is not None and not snap.ok else None
    if "opnsense_interfaces" in snaps or "opnsense_firmware" in snaps:
        return _from_firewall(snaps), None, failed, True
    acc = access.parse(snaps["access"].data if "access" in snaps else None)
    sent = parse(snap.data if snap else None)
    if sent is None and failed is None and snap is not None and snap.data and snap.data.get("available") is not False:
        failed = "What this host sent isn't in a form the hub knows. Update the older of the two"
    return sent, acc.keys if acc else None, failed, False


def rows(sent: Sent, signers, table: dict, today: date) -> list[dict]:
    ssh = _ssh(sent.ssh, signers, table, today) if sent.ssh else []
    return ssh + _sites(sent.web, table, today) + _tunnels(sent.wireguard, sent.tailscale, table, today)


def unread(sent: Sent | None, failed: str | None) -> list[str]:
    out = [failed] if failed else []
    if sent is not None:
        out += [p.error for p in (sent.ssh, sent.web, sent.wireguard, sent.tailscale) if p is not None and p.error]
        bad = [s.name for s in sent.web.sites if s.error or not s.keys]
        if bad:
            out.append(f"No certificate from {access._and(bad, 3)}")
    return [p.rstrip(".") for p in out]


# --- rules ---------------------------------------------------------------------------------------------------------------------

def day(d: date) -> str:
    return f"{d:%b} {d.day}, {d.year}"


HOW = {
    "kex": "SSH key exchange: update OpenSSH. Since 9.0 it offers a post-quantum one by default. If it is newer than that, remove KexAlgorithms from /etc/ssh/sshd_config",
    "ssh": "SSH keys: no hurry. The post-quantum type needs OpenSSH 10.6 on both ends. When all your systems have it, make a new key with ssh-keygen -t mldsa44-ed25519, add it "
           "beside the old one, sign in with it, then remove the old one",
    "site": "Sites: have the web server make P-384 keys. In Caddy, put key_type p384 in the global options; each site gets one when its certificate is next renewed",
    "site-opn": "Sites: in Services, ACME Client, Certificates, set Key Length to ec-384 and renew. Certificates that Caddy gets by itself follow Caddy's own default",
    "wg": "WireGuard: make a key with wg genpsk and enter it as PresharedKey for that peer, on both ends. The tunnel is down until both have it",
    "ts": "Tailscale: update it to 1.106 or later, on your other devices too",
}


def _aging_finding(found: list[dict], link: str, today: date, firewall: bool) -> Finding:
    by = min((r["by"] for r in found if r["by"]), default=None)
    parts, how = [], []

    def add(tag: str, text: str, step: str) -> None:
        parts.append((tag, text))
        if step not in how:
            how.append(step)
    for r in found:
        if r["tag"] == "kex":
            add("kex", "SSH key exchange", "kex")
        elif r["tag"] == "hostkey":
            add("ssh", f"SSH host keys ({r['uses']})", "ssh")
    signers = [r for r in found if r["tag"] == "signers"]
    if signers:
        n = sum(int(r["what"].split()[0]) for r in signers)
        add("ssh", f"{n} SSH key{'' if n == 1 else 's'} that sign{'s' if n == 1 else ''} in ({', '.join(r['uses'] for r in signers)})", "ssh")
    if sites := [r["what"] for r in found if r["tag"] == "site"]:
        add("site", f"{len(sites)} site{'' if len(sites) == 1 else 's'}", "site-opn" if firewall else "site")
    if wg := [r["what"] for r in found if r["tag"] == "wg"]:
        add("wg", f"WireGuard without a preshared key ({access._and(wg, 3)})", "wg")
    if any(r["tag"] == "ts" for r in found):
        add("ts", "Tailscale before 1.106", "ts")
    left = (by - today).days if by else -1
    title = f"Encryption to replace by {day(by)}" if by else "Encryption past NIST's date"
    return Finding("crypto.aging", "system", "low" if left > SOON else "medium", title,
                   f"{'; '.join(t for _tag, t in parts)}. NIST advises against {'these' if len(parts) > 1 else 'this'} now"
                   + (f" and ends approval after {day(by)}." if by else " and has ended its approval.") + " No attack on them is known.",
                   link, basis="|".join(sorted({t for t, _ in parts})) + ("" if left > SOON else "|soon" if by else "|past"), howto="\n".join(HOW[h] for h in how))


def evaluate_rows(got: list[dict], problems: list[str], today: date, firewall: bool) -> list[Finding]:
    link = f"{'/vpn' if firewall else '/access'}#encryption"
    out = []
    if old := [r for r in got if r["state"] == "fix"]:
        what = [f"{r['uses']} ({r['what'][0].lower() + r['what'][1:]})" for r in old]
        out.append(Finding("crypto.broken", "ssh", "high", "SSH still uses encryption that is no longer safe",
                           f"{access._and(what)}. NIST no longer approves {'it' if len(old) == 1 else 'them'} for any new use.", link, basis="|".join(sorted(f"{r['tag']}:{r['uses']}" for r in old)),
                           howto="Find where it is set: sudo grep -rniE 'kexalgorithms|hostkey|pubkeyaccepted' /etc/ssh/sshd_config /etc/ssh/sshd_config.d\n"
                                 "Take out the old names and the HostKey line of an old key. Delete an old key's line from authorized_keys\n"
                                 "Keep a session open while you change this: sudo sshd -t, then reload SSH, and test with a second one"))
    for r in got:
        if r["state"] == "chrome":
            late = today >= CHROME
            out.append(Finding("crypto.site_ca", r["what"][:200], "high", f"Chrome {'no longer trusts' if late else 'will stop trusting'} {r['what']}{'' if late else ' on ' + day(CHROME)}",
                               f"An authority that signed its certificate has a P-256 key ({r['uses']}). Visitors with Chrome {'see' if late else 'will see'} a full-page warning.", link, basis=r["what"],
                               howto="Ask the certificate authority for a new certificate that isn't signed with P-256\nIf it has none, get one from another authority. Let's Encrypt signs with P-384 or RSA"))
    if aging := [r for r in got if r["state"] == "replace"]:
        out.append(_aging_finding(aging, link, today, firewall))
    if problems:
        out.append(Finding("crypto.unread", "read", "low", "Can't check all encryption here", f"{'. '.join(problems[:4])}. Old encryption there wouldn't be reported.", link, basis="unread"))
    return out


def today_of(now: float) -> date:
    return datetime.fromtimestamp(now, timezone.utc).date()


def evaluate(conn, cfg, host: str, now: float) -> list[Finding]:
    sent, signers, failed, firewall = read(conn, host)
    if not cfg.encryption.enabled or (sent is None and failed is None):
        return []
    got = rows(sent, signers, nist.load(cfg.data_dir)["table"], today_of(now)) if sent else []
    return evaluate_rows(got, unread(sent, failed), today_of(now), firewall)


def check(conn, cfg, host: str, now: float) -> None:
    """Hub: evaluate one system and store the findings. A failure is a finding, never a missing one."""
    try:
        found = evaluate(conn, cfg, host, now)
    except Exception:
        log.exception("the encryption check of %s failed", host)
        db.set_finding(conn, host, now, Finding("crypto.unread", "check", "low", "The encryption check failed", "Old encryption here isn't being reported. The hub's log has the reason.", "/"),
                       rule="crypto.unread", key="check")
        return
    for change, f in db.reconcile_findings(conn, host, now, found, only_prefix=PREFIX):
        if change == "opened":
            db.add_event(conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail, link=f.link)
        else:
            db.add_event(conn, host, now, "finding_resolved", f"Resolved: {f['title']}", link=f["link"])


# --- the hub's part: NIST's dates, and the sites of firewalls ------------------------------------------------------------------

def firewall_sites(data: dict | None) -> tuple[list[str], int]:
    """(names to ask for, how many are left out) of an OPNsense firewall's Caddy sites that are on and use HTTPS on port 443."""
    names, skipped = set(), 0
    for s in (data or {}).get("sites", []):
        if not s.get("enabled") or s.get("tls") == "off":
            continue
        name = s.get("domain") or ""
        if tlsprobe.NAME.match(name) and (s.get("port") or "443") == "443" and not re.fullmatch(r"[\d.]+", name):
            names.add(name.lower())
        else:
            skipped += 1
    got = sorted(names)
    return got[:MAX_SITES], skipped + max(len(got) - MAX_SITES, 0)


async def read_firewalls(conn, now: float, probe=tlsprobe.probe_all) -> None:
    """Try each firewall's sites at the firewall's own address, every six hours. A name is only what is asked for there, never where to connect."""
    for r in conn.execute("SELECT id, url FROM remotes WHERE kind = 'opnsense' AND enabled = 1").fetchall():
        snaps = db.get_snapshots(conn, r["id"])
        caddy, had = snaps.get("opnsense_caddy"), snaps.get(SOURCE)
        if caddy is None or not caddy.data or (had is not None and now - had.taken_at < SITES_EVERY):
            continue
        there = caddy.data.get("available") is not False
        names, skipped = firewall_sites(caddy.data if there else None)
        address = urlsplit(r["url"]).hostname or ""
        sites = await probe([(address, 443, n) for n in names]) if names else []
        if conn.execute("SELECT 1 FROM remotes WHERE id = ? AND enabled = 1", (r["id"],)).fetchone():          # not removed while we waited
            db.put_snapshot(conn, r["id"], SOURCE, now, True, None, {"available": True, "web": {"server": there, "sites": sites, "skipped": skipped, "error": None}})


async def run_once(conn, base, now: float | None = None, client=None, probe=tlsprobe.probe_all) -> None:
    now = time.time() if now is None else now
    cfg = settings.effective(base, conn)
    if cfg.encryption.enabled:
        if await nist.refresh(cfg.data_dir, now, client):
            db.add_event(conn, db.HUB_HOST, now, "priority", "NIST changed its dates for encryption", detail=nist.PAGE)
        await read_firewalls(conn, now, probe)
    hosts = {r["host"] for r in conn.execute("SELECT DISTINCT host FROM snapshots WHERE source IN (?, 'opnsense_wireguard', 'opnsense_tailscale')", (SOURCE,))}
    hosts |= {r["host"] for r in conn.execute("SELECT DISTINCT host FROM findings WHERE rule LIKE 'crypto.%' AND resolved_at IS NULL")}
    for host in sorted(hosts):
        check(conn, cfg, host, now)


async def loop(cfg, conn, client=None) -> None:
    await asyncio.sleep(20)         # let the web server and the first uploads settle
    while True:
        try:
            await run_once(conn, cfg, client=client)
        except Exception:
            log.exception("the encryption checks failed")
        await asyncio.sleep(300)
