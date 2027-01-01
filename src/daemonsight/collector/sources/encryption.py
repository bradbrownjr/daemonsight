"""Which encryption this host uses, for the dates NIST sets (daemonsight/encryption.py has the rules; they run on the hub).

* SSH: `sshd -T` lists the key exchanges, host key algorithms and host key files in effect. Of a host key only its public half (.pub) is read.
* Sites: the names Caddy serves over HTTPS, each tried at Caddy's own address on this host (tlsprobe.py). Nothing leaves the host.
* WireGuard: `wg show all preshared-keys` (wg(8)) prints the preshared key of each peer, or "(none)". Whether there is one is all that is kept.
* Tailscale: `tailscale status --json`, for its version and state.

Each part that can't be read says why, so that a gap isn't taken for "all fine".
"""

from __future__ import annotations

import asyncio
import json
import re

from ... import tlsprobe
from . import Source, SourceUnavailable
from .access import clean, parse_key, which
from .caddy import CaddySource
from .service import CommandFailed, run

MAX_SITES = 40
MAX_PEERS = 200


def parse_sshd(text: str) -> dict:
    got: dict[str, list[str]] = {"kexalgorithms": [], "hostkeyalgorithms": [], "hostkey": [], "pubkeyacceptedalgorithms": []}
    for line in text.splitlines():
        name, _, value = line.strip().partition(" ")
        if name.lower() in got:
            got[name.lower()] += [value.strip()] if name.lower() == "hostkey" else value.strip().split(",")
    return got


def parse_wg(text: str) -> list[dict]:
    """[{"iface", "peer", "psk"}]: the start of each peer's public key, and whether a preshared key is set. The key itself is dropped here."""
    out = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) == 3:
            out.append({"iface": clean(f[0], 20), "peer": clean(f[1], 8), "psk": f[2].strip() != "(none)"})
    return out[:MAX_PEERS]


def https_sites(data: dict) -> tuple[list[tuple[str, int, str]], int]:
    """(where to try each named site, how many are left out) from what the Caddy source reads."""
    plain = {("", 80)}
    found: dict[str, tuple[str, int, str]] = {}
    skipped = set()
    for s in data.get("sites") or []:
        name = s.get("host") or ""
        for listen in s.get("listen") or []:
            host, _, port = listen.rpartition(":")
            if not port.isdigit() or ("", int(port)) in plain or "/" in host:
                continue
            host = host.strip("[]")
            if not tlsprobe.NAME.match(name) or re.fullmatch(r"[\d.]+", name):
                skipped.add(name)                # "*.example.com", an address, or a site without a name: no one name to ask for
                continue
            found.setdefault(name, ("127.0.0.1" if host in ("", "0.0.0.0", "::") else host, int(port), name))
    rows = sorted(found.values(), key=lambda t: t[2])
    return rows[:MAX_SITES], len(skipped) + max(len(rows) - MAX_SITES, 0)


class EncryptionSource(Source):
    name = "encryption"

    def __init__(self, interval: int = 3600, sshd_config: str = "/etc/ssh/sshd_config", caddy_admin: str = "localhost:2019"):
        self.interval, self.sshd_config, self.caddy_admin = interval, sshd_config, caddy_admin

    async def _ssh(self) -> dict:
        sshd = which("sshd")
        if sshd is None:
            return {"installed": False}
        out: dict = {"installed": True, "error": None, "kex": [], "hostkeys": [], "accepts_dsa": False}
        try:
            code, text, err = await run(sshd, "-T", "-f", self.sshd_config)
        except (CommandFailed, OSError) as exc:
            return {**out, "error": clean(f"sshd -T: {exc}", 200)}
        if code != 0:
            return {**out, "error": clean(f"sshd -T: {err.strip().splitlines()[-1] if err.strip() else f'exit code {code}'}", 200)}
        got = parse_sshd(text)
        out["kex"] = [clean(k, 80) for k in got["kexalgorithms"] if k][:60]
        out["accepts_dsa"] = "ssh-dss" in got["pubkeyacceptedalgorithms"]
        unread = []
        for path in got["hostkey"][:20]:
            try:
                key = await asyncio.to_thread(self._public, path + ".pub")
            except OSError as exc:
                unread.append(f"{path}.pub: {exc.strerror or exc}")
                continue
            # An RSA key signs as rsa-sha2-256 and -512 (RFC 8332); the others sign under their own name.
            if key and (key["type"] in got["hostkeyalgorithms"] or key["type"] == "ssh-rsa" and any(a.startswith("rsa-sha2-") for a in got["hostkeyalgorithms"])):
                out["hostkeys"].append({"type": key["type"], "bits": key["bits"]})
        if not out["hostkeys"]:
            out["error"] = clean(f"no host key could be read. {unread[0] if unread else ''}".strip(), 200)
        return out

    @staticmethod
    def _public(path: str) -> dict | None:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return parse_key(fh.read(16384).splitlines()[0])

    async def _sites(self) -> dict:
        caddy = CaddySource(admin=self.caddy_admin)
        try:
            data = await caddy.collect()
        except SourceUnavailable:
            return {"server": False, "sites": [], "skipped": 0, "error": None}
        except Exception as exc:
            return {"server": True, "sites": [], "skipped": 0, "error": clean(f"Caddy: {exc or type(exc).__name__}", 200)}
        finally:
            await caddy.close()
        targets, skipped = https_sites(data)
        return {"server": True, "sites": await tlsprobe.probe_all(targets), "skipped": skipped, "error": None}

    async def _wireguard(self) -> dict:
        tool = which("wg")
        if tool is None:
            return {"installed": False}
        try:
            code, text, err = await run(tool, "show", "all", "preshared-keys")
        except (CommandFailed, OSError) as exc:
            return {"installed": True, "peers": [], "error": clean(f"wg: {exc}", 200)}
        if code != 0:
            return {"installed": True, "peers": [], "error": clean(f"wg: {err.strip() or f'exit code {code}'}", 200)}
        return {"installed": True, "peers": parse_wg(text), "error": None}

    async def _tailscale(self) -> dict:
        tool = which("tailscale")
        if tool is None:
            return {"installed": False}
        try:
            _code, text, err = await run(tool, "status", "--json")
            got = json.loads(text)
            return {"installed": True, "version": clean(got.get("Version") or "", 60), "state": clean(got.get("BackendState") or "", 30), "error": None}
        except (CommandFailed, OSError) as exc:
            return {"installed": True, "version": "", "state": "", "error": clean(f"tailscale: {exc}", 200)}
        except (ValueError, AttributeError):        # the program is there and its service isn't running
            return {"installed": True, "version": "", "state": "Stopped", "error": None if "failed to connect" in err.lower() else clean(f"tailscale: {err.strip() or 'no answer'}", 200)}

    async def collect(self) -> dict:
        ssh, sites, wg, ts = await asyncio.gather(self._ssh(), self._sites(), self._wireguard(), self._tailscale())
        return {"available": True, "ssh": ssh, "web": sites, "wireguard": wg, "tailscale": ts}
