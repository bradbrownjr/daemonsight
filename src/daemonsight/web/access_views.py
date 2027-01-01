"""The Access page: SSH's settings, the keys that open accounts, and who can act as root."""

from __future__ import annotations

import time

from .. import access, db
from ..config import Config
from ..cve import exposure
from . import encryption_views, provenance as prov
from .views import _host, _source_state, fmt_ago, fmt_when


def _ssh(conn, cfg: Config, a: access.Access) -> dict:
    s = a.ssh.settings
    if not a.ssh.installed or s is None:
        return {"rows": [], "note": "No OpenSSH server is installed here." if not a.ssh.installed else f"Can't read its settings. {a.ssh.error or ''}".strip()}
    rows = []

    def row(what: str, value: str, ok: bool | None = None, more: str = "") -> None:
        rows.append({"what": what, "value": value, "ok": ok, "more": more})

    ports = ", ".join(str(p) for p in sorted(a.ports))
    listens = access._listens(conn, cfg.host_id, a.ports)
    reach = exposure.port_reach(conn, cfg, cfg.host_id, a.ports) if listens else None
    if not listens:
        row("Running", f"No, nothing listens on port {ports}")
    row("From the internet", "Reachable" if reach else "Not reachable, as far as DaemonSight can tell", more=reach or "")

    def at(keyword: str) -> str:
        got = a.ssh.set_in.get(keyword)
        return f"{got.file}, line {got.line}" if got else ""

    # Without the list of passwords every account counts as having one, so nothing is left out.
    users = [x for x in a.accounts if x.password and x.password_set is not False]
    accepted = [x.user for x in users]
    bad = False if reach else None
    if accepted:
        row("Password sign-in", f"On, for {access._and(accepted, 8)}", bad, at("passwordauthentication"))
    elif any(x.password for x in a.accounts):
        row("Password sign-in", "On, but no account has a password", more=at("passwordauthentication"))
    else:
        row("Password sign-in", "Off", True, at("passwordauthentication"))
    root = next((x for x in a.accounts if x.uid == 0), None)
    if root is not None:
        word = "With a password or a key" if root.password and root.password_set is not False else "With a key only" if root.key else "Not allowed"
        row("root sign-in", word, bad if root.password and root.password_set is not False else True, at("permitrootlogin"))
    typed = max((u for u in a.uses if u.method != "publickey"), key=lambda u: u.at, default=None)
    if typed is not None:
        row("Last sign-in without a key", f"{typed.account}, {fmt_when(typed.at)}", more=f"{typed.method} from {typed.from_}")
    notes = []
    if (s.get("authorizedkeyscommand") or "none") != "none" or (s.get("trustedusercakeys") or "none") != "none":
        notes.append("Keys can also come from AuthorizedKeysCommand or TrustedUserCAKeys here. Those aren't listed below.")
    if a.ssh.unchecked:
        notes.append(f"{a.ssh.unchecked} more accounts weren't checked one by one.")
    if a.ssh.error:
        notes.append(a.ssh.error)
    return {"rows": rows, "note": " ".join(notes)}


def access_page(conn, cfg: Config) -> dict:
    snaps, now = db.get_snapshots(conn, cfg.host_id), time.time()
    snap = snaps.get(access.SOURCE)
    a = access.parse(snap.data if snap else None)
    state = _source_state(snaps, access.SOURCE)
    if a is None and state["state"] == "ok":
        state = {"state": "error", "reason": "What this host sent isn't in a form this DaemonSight knows. Update the older of the two."}
    elif state["state"] == "waiting":
        state["reason"] = "No data yet. The collector here may need an update; after that it is read every five minutes."
    out = {"host": _host(cfg, snaps), "state": state, "stale": state["reason"] if a is not None and state["state"] == "error" else None,
           "ssh": {"rows": [], "note": None}, "keys": [], "roots": [], "sudo_error": None, "key_note": None, "encryption": encryption_views.card(conn, cfg),
           "src": {k: prov.section(k, cfg) for k in ("access_ssh", "access_keys", "access_root")}}
    if a is None:
        return out
    out["ssh"] = _ssh(conn, cfg, a)
    named, seen, roots = access.names(conn), access._seen(conn, cfg.host_id, "key"), access._seen(conn, cfg.host_id, "root")
    open_rules = {(r["rule"], r["key"]) for r in db.open_findings(conn, cfg.host_id)}
    ages = [k["first_seen"] for k in seen.values()]
    first = min(ages) if ages else None
    done = set()
    for k in a.keys:
        if (k.account, k.fp) in done:
            continue
        done.add((k.account, k.fp))
        row, ident = seen.get((k.account, k.fp)), f"{k.account}:{k.fp}"
        used = row["used_at"] if row else None
        out["keys"].append({
            "anchor": access.key_anchor(k), "fp": k.fp, "name": named.get(k.fp), "label": k.label, "account": k.account, "type": k.type.removeprefix("ssh-"),
            "limits": ", ".join(k.limits), "at": f"{k.file}, line {k.line}", "seen": fmt_when(row["first_seen"]) if row else "—",
            "seen_v": row["first_seen"] if row else 0, "earlier": bool(row and row["first_seen"] == first), "used_v": used or 0,
            "used": fmt_ago(used, now) if used else "Not seen", "used_when": fmt_when(used) if used else "",
            "badge": "New" if ("access.new_key", ident) in open_rules else "Unused" if ("access.unused_key", ident) in open_rules else None})
    if a.uses_error:
        out["key_note"] = f"Last use is unknown or out of date: {a.uses_error}."
    elif a.uses_from:
        out["key_note"] = "Last use comes from the system journal, which drops old entries. “Not seen” means it held no sign-in with that key, not that there never was one."
    if a.key_errors or a.bad_lines:
        out["key_note"] = " ".join(filter(None, [out["key_note"], f"Can't read: {'; '.join(a.key_errors[:3])}." if a.key_errors else None,
                                                 f"{a.bad_lines} line{'' if a.bad_lines == 1 else 's'} in these files hold{'s' if a.bad_lines == 1 else ''} no valid key." if a.bad_lines else None]))
    for r in sorted(a.roots, key=lambda r: (not r.full, r.account)):
        item = "full" if r.full else "limited"
        got = roots.get((r.account, item))
        out["roots"].append({"account": "Every account" if r.account == "ALL" else r.account, "via": r.via, "full": r.full, "shell": r.shell,
                             "commands": r.commands, "asks": r.account != "root" and not r.nopasswd, "is_root": r.via in ("the root account", "user ID 0"),
                             "seen": fmt_when(got["first_seen"]) if got else "—", "new": ("access.new_root", f"{r.account}:{item}") in open_rules})
    out["sudo_error"] = a.sudo_error
    return out
