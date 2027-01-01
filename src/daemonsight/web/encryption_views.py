"""The Encryption card, on the Access page of a host and the VPN page of an OPNsense firewall."""

from __future__ import annotations

import time
from datetime import date

from .. import encryption, nist
from ..config import Config
from . import provenance as prov
from .views import fmt_ago

ORDER = {"fix": 0, "chrome": 1, "replace": 2, "unknown": 3, "ok": 4, "off": 5}
BADGES = {"fix": "bg-red-lt", "chrome": "bg-red-lt", "replace": "bg-yellow-lt", "ok": "bg-green-lt", "unknown": "bg-secondary-lt", "off": "bg-secondary-lt"}


def _label(r: dict, today: date) -> str:
    if r["state"] == "replace":
        return f"Replace by {encryption.day(r['by'])}" if r["by"] else "Past NIST's date"
    return {"fix": "Fix now", "ok": "Fine", "unknown": "Can't tell", "off": "Not checked" if r["tag"] == "wg-untold" else "Not in use",
            "chrome": f"Replace by {encryption.day(encryption.CHROME)}" if today < encryption.CHROME else "Chrome refuses it"}[r["state"]]


def card(conn, cfg: Config) -> dict:
    now = time.time()
    today = encryption.today_of(now)
    sent, signers, failed, firewall = encryption.read(conn, cfg.host_id)
    dates = nist.load(cfg.data_dir)
    out = {"rows": [], "notes": [], "empty": None, "src": prov.section("encryption_firewall" if firewall else "encryption", cfg),
           "page": nist.PAGE, "published": encryption.day(date.fromisoformat(dates["published"])) if dates["published"] else None, "left": 0}
    if not cfg.encryption.enabled:
        out["empty"] = "The encryption check is off. Turn it on under Settings, Security checks."
        return out
    if sent is None:
        out["empty"] = f"{failed}." if failed else "No data yet. The firewall's sites and tunnels are read a few minutes after the hub starts." if firewall else \
            "No data yet. The collector here may need an update; after that it is read every hour."
        return out
    got = encryption.rows(sent, signers, dates["table"], today)
    got.sort(key=lambda r: ORDER[r["state"]])
    out["rows"] = [{**r, "label": _label(r, today), "badge": BADGES[r["state"]]} for r in got]
    out["left"] = sum(r["state"] in ("fix", "chrome", "replace") for r in got)
    if not got:
        out["empty"] = "Nothing here that DaemonSight can check: no SSH server, Caddy site, WireGuard tunnel or Tailscale."
    notes = out["notes"]
    notes += [f"Can't read: {p}." for p in ([failed] if failed else []) + [p.error.rstrip(".") for p in (sent.ssh, sent.web, sent.wireguard, sent.tailscale) if p is not None and p.error]]
    if sent.web.skipped:
        n = sent.web.skipped
        notes.append(f"{n} site{'' if n == 1 else 's'} can't be checked: a wildcard, an address in place of a name, or another port.")
    if firewall:
        notes.append("The firewall's SSH server isn't checked.")
    if dates["error"]:
        notes.append(f"NIST's dates couldn't be updated ({dates['error']}). The last good ones are used" + (f", checked {fmt_ago(dates['checked_at'], now)}." if dates["checked_at"] else "."))
    return out
