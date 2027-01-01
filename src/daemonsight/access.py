"""Who can get into a host: the rules over what collector/sources/access.py reads, and the memory they need.

Rules:
  access.ssh_password  high     SSH accepts a password alone, and the internet can reach it. low when it can't.
  access.ssh_root      high     root can sign in over SSH with a password, and the internet can reach it. medium when it can't.
  access.new_key       high     a key that wasn't there before opens root or an account that can become root. medium for others.
  access.new_root      high     an account can now do anything as root. low when it got a few commands only.
  access.unused_key    low      a key hasn't signed in for UNUSED_DAYS, over at least that long of watching.
  access.unread        low      part of this could not be read, so the rules above could miss something.

They run where the history is kept: on the hub for a host that uploads, otherwise in the collector. What a host has the first time
it is read is taken as known, so nothing is "new" then. A key the owner has named is known everywhere.

What a host sends is checked against `Access` before use: a host can only say things about itself, and only in this shape.
"""

from __future__ import annotations

import logging
import re
import shlex
import unicodedata
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import db
from .findings import Finding, anchor

log = logging.getLogger("daemonsight.access")

SOURCE = "access"
PREFIX = "access."
UNUSED_DAYS = 90
DAY = 86400
PAGE = "/access"
FP = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
NAME_MAX = 60

Line = Annotated[str, Field(max_length=300, pattern=r"^[^\x00-\x1f\x7f]*$")]
User = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[^\x00-\x1f\x7f]*$")]


class _M(BaseModel):
    model_config = ConfigDict(extra="ignore", allow_inf_nan=False)


class SetIn(_M):
    file: Line
    line: int
    value: Line


class SshIn(_M):
    installed: bool
    error: Line | None = None
    settings: dict[str, str | list[str]] | None = None
    unchecked: int = 0
    unit: Annotated[str, Field(pattern=r"^sshd?$")] = "ssh"
    set_in: dict[str, SetIn | None] = Field(default_factory=dict)


class AccountIn(_M):
    user: User
    uid: int
    password_set: bool | None = None
    password: bool = False
    key: bool = False


class KeyIn(_M):
    account: User
    fp: Annotated[str, Field(pattern=FP.pattern)]
    type: Line
    bits: int | None = None             # of an RSA key
    label: Line = ""
    limits: list[Line] = Field(default_factory=list, max_length=10)
    file: Line
    line: int


class UseIn(_M):
    account: User
    method: Line
    fp: Line = ""
    at: float
    from_: Line = Field(default="", alias="from")


class RootIn(_M):
    account: User
    full: bool
    via: Line = ""
    nopasswd: bool = False
    shell: bool = True
    commands: list[Line] = Field(default_factory=list, max_length=20)


class Access(_M):
    ssh: SshIn
    accounts: list[AccountIn] = Field(max_length=200)
    keys: list[KeyIn] = Field(max_length=500)
    key_errors: list[Line] = Field(default_factory=list, max_length=20)
    bad_lines: int = 0
    uses: list[UseIn] = Field(default_factory=list, max_length=500)
    uses_from: float | None = None
    uses_error: Line | None = None
    roots: list[RootIn] = Field(max_length=2000)
    sudo_error: Line | None = None
    sudo_read: bool = True

    @property
    def ports(self) -> set[int]:
        got = (self.ssh.settings or {}).get("port") or ["22"]
        return {int(p) for p in got if str(p).isdigit()}


def parse(data: dict | None) -> Access | None:
    """What a snapshot holds; None when it holds nothing readable."""
    if not data or data.get("available") is False:
        return None
    try:
        return Access.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        log.warning("unreadable access data: %s: %s", ".".join(str(p) for p in first["loc"]), first["msg"])
        return None


# --- names -------------------------------------------------------------------------------------------------------------------

def names(conn) -> dict[str, str]:
    return {r["fp"]: r["name"] for r in conn.execute("SELECT fp, name FROM key_names")}


def clean_name(text: str) -> str | None:
    """A name as it is kept, or None when it can't be one."""
    text = " ".join(text.split())
    if not 1 <= len(text) <= NAME_MAX or any(unicodedata.category(ch)[0] == "C" for ch in text):
        return None
    return text


def set_name(conn, fp: str, name: str | None, now: float) -> None:
    """Name a key, which also makes it known on every host; None takes the name away (the key stays known)."""
    if name is None:
        conn.execute("DELETE FROM key_names WHERE fp = ?", (fp,))
        return
    conn.execute("INSERT INTO key_names (fp, name, named_at) VALUES (?, ?, ?) "
                 "ON CONFLICT (fp) DO UPDATE SET name=excluded.name, named_at=excluded.named_at", (fp, name, now))
    conn.execute("UPDATE access_seen SET known = 1 WHERE kind = 'key' AND item = ?", (fp,))


def short(fp: str) -> str:
    return fp[:15] + "…"


def called(key: KeyIn, named: dict[str, str]) -> str:
    """What to call a key in a sentence: the owner's name, else its label, else the start of its fingerprint."""
    return named.get(key.fp) or (f'"{key.label}"' if key.label else short(key.fp))


# --- memory ------------------------------------------------------------------------------------------------------------------

def _seen(conn, host: str, kind: str) -> dict[tuple[str, str], object]:
    return {(r["who"], r["item"]): r for r in conn.execute("SELECT * FROM access_seen WHERE host = ? AND kind = ?", (host, kind))}


def _track(conn, host: str, kind: str, part: str, now: float, there: dict[tuple[str, str], bool], complete: bool, read: bool = True) -> list[str]:
    """Bring the memory of one kind up to date. `there` maps (who, item) to whether it is known already. What the first read finds is
    known; `read` is False when that read never happened. The first read counts even when a file in it was unreadable: a key showing up
    later as new is a false alarm, but waiting for a perfect read could mean no key is ever new. After an incomplete read nothing is
    forgotten. Returns what is gone."""
    before = _seen(conn, host, kind)
    baseline = conn.execute("SELECT 1 FROM access_seen WHERE host = ? AND kind = 'read' AND who = ?", (host, part)).fetchone() is None
    for (who, item), known in there.items():
        if (who, item) not in before:
            conn.execute("INSERT INTO access_seen (host, kind, who, item, first_seen, known) VALUES (?, ?, ?, ?, ?, ?)",
                         (host, kind, who, item, now, int(baseline or known)))
    gone = []
    if complete:
        for who, item in before.keys() - there.keys():
            conn.execute("DELETE FROM access_seen WHERE host = ? AND kind = ? AND who = ? AND item = ?", (host, kind, who, item))
            gone.append((who, item))
    if baseline and read:
        conn.execute("INSERT INTO access_seen (host, kind, who, item, first_seen, known) VALUES (?, 'read', ?, '', ?, 1)", (host, part, now))
    return sorted(gone)


def remember(conn, host: str, a: Access, now: float) -> None:
    """Note the keys, their last use and the root rights of one read, with an event for what went away."""
    named = names(conn)
    conn.execute("BEGIN IMMEDIATE")
    try:
        if a.ssh.installed:
            gone = _track(conn, host, "key", "keys", now, {(k.account, k.fp): k.fp in named for k in a.keys},
                          not a.key_errors and a.ssh.error is None)
            for who, fp in gone:
                db.add_event(conn, host, now, "access_change", f"SSH key {named.get(fp) or short(fp)} no longer opens {who}", detail=fp, link=f"{PAGE}#keys")
            for u in a.uses:
                if u.fp:
                    conn.execute("UPDATE access_seen SET used_at = MAX(COALESCE(used_at, 0), ?) WHERE host = ? AND kind = 'key' AND who = ? AND item = ?",
                                 (min(u.at, now), host, u.account, u.fp))
        had = {who for who, item in _seen(conn, host, "root") if item == "full"}      # everything cut down to a few commands is no news
        gone = _track(conn, host, "root", "sudo", now, {(r.account, "full" if r.full else "limited"): not r.full and r.account in had for r in a.roots},
                      a.sudo_error is None, a.sudo_read)
        full = {r.account for r in a.roots if r.full}
        for who, item in gone:
            if item == "full" or who not in full:       # a few commands that became everything is a new_root finding, not a loss
                db.add_event(conn, host, now, "access_change", f"{who} can no longer {'act as root' if item == 'full' else 'use sudo'}", link=f"{PAGE}#root")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


# --- rules -------------------------------------------------------------------------------------------------------------------

def _and(items: list[str], most: int = 5) -> str:
    items = items[:most] + ([f"{len(items) - most} more"] if len(items) > most else [])
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _settle(a: Access, keyword: str, lines: str) -> str:
    """The commands that change an SSH setting: a file read before the others, because the first value counts (sshd_config(5))."""
    return (f"printf '{lines}' | sudo tee /etc/ssh/sshd_config.d/00-{keyword}.conf\n"
            f"sudo sshd -t && sudo systemctl reload {a.ssh.unit}")


def _where(a: Access, keyword: str, value: str) -> str:
    at = a.ssh.set_in.get(keyword)
    return f" It is set in {at.file}, line {at.line}." if at and at.value.lower() == value else " No file sets it; this is the default." if at is None else ""


def _ssh(a: Access, reach: str | None, now: float) -> list[Finding]:
    s, out = a.ssh.settings or {}, []
    users = [x for x in a.accounts if x.password and x.password_set is not False]
    root = [x.user for x in users if x.uid == 0]
    others = [x.user for x in users if x.uid != 0]
    seen = f"The internet can reach it: {reach}." if reach else "The internet can't reach it, as far as DaemonSight can tell."
    if root:
        out.append(Finding("access.ssh_root", "root", "high" if reach else "medium", "root can sign in over SSH with a password",
                           f"{seen} Anyone who guesses that password has the whole host.{_where(a, 'permitrootlogin', 'yes')}", f"{PAGE}#ssh",
                           _settle(a, "root", "PermitRootLogin prohibit-password\\n"), basis="reach" if reach else "inside",
                           howto="root can still sign in with a key after this. Use no in place of prohibit-password to stop that too"))
    if others:
        # The people a change would lock out: they have no key here, or were last seen using a password.
        keyed = {k.account for k in a.keys}
        recent = {u.account for u in a.uses if u.method != "publickey" and now - u.at < 30 * DAY}
        steps = [f"Add a key for {_and(sorted(set(others) - keyed))} first, or they can't sign in any more"] if set(others) - keyed else []
        if recent & set(others):
            steps.append(f"{_and(sorted(recent & set(others)))} signed in with a password in the last 30 days: check that a key works for them first")
        out.append(Finding("access.ssh_password", "ssh", "high" if reach else "low", "SSH accepts passwords",
                           f"{seen} It works for {_and(others)}. Keys can't be guessed; passwords can."
                           + (_where(a, "passwordauthentication", "yes") if s.get("passwordauthentication") == "yes" else
                              " PasswordAuthentication is off, but KbdInteractiveAuthentication still lets a password through."), f"{PAGE}#ssh",
                           _settle(a, "passwords", "PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n"), basis="reach" if reach else "inside",
                           howto="\n".join([*steps, "Keep a session open while you change this, and test with a second one"])))
    return out


def _keys(conn, host: str, a: Access, now: float) -> list[Finding]:
    named, seen, out = names(conn), _seen(conn, host, "key"), []
    rooted = {r.account for r in a.roots if r.full}
    done = set()
    for k in a.keys:
        row = seen.get((k.account, k.fp))
        if row is None or (k.account, k.fp) in done:
            continue
        done.add((k.account, k.fp))
        link, what = f"{PAGE}#{key_anchor(k)}", called(k, named)
        edit = f"sudoedit {shlex.quote(k.file)}"
        where = f"{k.fp} ({k.type}), line {k.line} of {k.file}."
        if not row["known"]:
            strong = k.account in rooted
            out.append(Finding("access.new_key", f"{k.account}:{k.fp}", "high" if strong else "medium", f"New SSH key for {k.account}: {what}",
                               f"{where} It wasn't there before." + (f" {k.account} can act as root." if strong else ""), link, edit, basis=k.fp,
                               howto="If you know this key, give it a name on the Access page and this goes away\n"
                                     f"If you don't, delete line {k.line} with the command below, then find out how it got there"))
        elif a.uses_error is None and now - row["first_seen"] >= UNUSED_DAYS * DAY and now - (row["used_at"] or 0) >= UNUSED_DAYS * DAY:
            last = f"It last signed in {int((now - row['used_at']) // DAY)} days ago." if row["used_at"] else \
                f"No sign-in with it was seen in the {int((now - row['first_seen']) // DAY)} days it has been watched."
            out.append(Finding("access.unused_key", f"{k.account}:{k.fp}", "low", f"Unused SSH key for {k.account}: {what}", f"{last} {where}",
                               link, edit, basis=k.fp, howto=f"If nothing needs it, delete line {k.line}\nIf something uses it rarely, accept this with a note"))
    return out


def _roots(conn, host: str, a: Access) -> list[Finding]:
    seen, out = _seen(conn, host, "root"), []
    for r in a.roots:
        row = seen.get((r.account, "full" if r.full else "limited"))
        if row is None or row["known"]:
            continue
        who = "Every account" if r.account == "ALL" else r.account
        free = ", without a password" if r.nopasswd else ""
        if r.full:
            out.append(Finding("access.new_root", f"{r.account}:full", "high", f"{who} can now act as root",
                               f"Through {r.via}{free}. That is new.", f"{PAGE}#root",
                               f"sudo gpasswd -d {shlex.quote(r.account)} {shlex.quote(r.via[6:])}" if r.via.startswith("group ") and not r.via.startswith("group #") else None,
                               basis=r.via, howto="If you meant this, accept it with a note\nIf you didn't, take the right away and find out how it was given"
                               + ("" if r.via.startswith("group ") else f"\nThe rule is in /etc/sudoers or /etc/sudoers.d: sudo grep -rn {shlex.quote(r.account)} /etc/sudoers /etc/sudoers.d")))
        else:
            out.append(Finding("access.new_root", f"{r.account}:limited", "low", f"{who} can now run some commands with sudo",
                               f"{_and(r.commands)}{free}.", f"{PAGE}#root", basis="|".join(sorted(r.commands))[:300], howto="If you meant this, accept it with a note"))
    return out


def _unread(a: Access) -> list[Finding]:
    out = []
    for key, what, why in (("ssh", "the SSH settings", a.ssh.error), ("sudo", "all of sudo's rules", a.sudo_error),
                           ("keys", "every SSH key file", a.key_errors[0] if a.key_errors else None),
                           ("uses", "SSH sign-ins", a.uses_error if a.keys else None)):
        if why:
            out.append(Finding("access.unread", key, "low", f"Can't read {what}", f"{why.rstrip('.')}. Until this works, DaemonSight could miss a change here.",
                               PAGE, basis=key))
    return out


def key_anchor(k: KeyIn) -> str:
    return anchor("key", k.account, k.fp.removeprefix("SHA256:")[:12])


def evaluate(conn, cfg, host: str, now: float) -> list[Finding]:
    """The findings for a host as it was last read. Remembers what that read holds."""
    snap = db.get_snapshot(conn, host, SOURCE)
    if snap is None:
        return []
    a = parse(snap.data)
    if a is None:
        return [Finding("access.unread", "data", "low", "Can't read who has access here",
                        "What this host sent about its SSH keys and sudo rules isn't in a form the hub knows. Update the older of the two.", PAGE)]
    if snap.ok:
        remember(conn, host, a, now)
    from .cve import exposure
    ssh = []
    if a.ssh.installed and _listens(conn, host, a.ports):
        ssh = _ssh(a, exposure.port_reach(conn, cfg, host, a.ports), now)
    failed = [] if snap.ok else [Finding("access.unread", "read", "low", "Can't read who has access here", f"{snap.error or 'The read failed'}. "
                                         "This page shows the last good read.", PAGE)]
    return ssh + _keys(conn, host, a, now) + _roots(conn, host, a) + _unread(a) + failed


def _listens(conn, host: str, ports: set[int]) -> bool:
    """Does something listen on the SSH port? Unknown counts as yes."""
    snap = db.get_snapshot(conn, host, "ports")
    if snap is None or not snap.data or snap.data.get("available") is False:
        return True
    return any(r["proto"] == "tcp" and r["port"] in ports for r in snap.data.get("listeners", []))


def check(conn, cfg, host: str, now: float) -> None:
    """Hub: evaluate one host and store the findings. A failure is a finding, never a missing one."""
    try:
        found = evaluate(conn, cfg, host, now)
    except Exception:
        log.exception("the access check of %s failed", host)
        db.set_finding(conn, host, now, Finding("access.unread", "check", "low", "The access check failed",
                                                "Who can sign in or act as root here isn't being checked. The hub's log has the reason.", PAGE),
                       rule="access.unread", key="check")
        return
    for change, f in db.reconcile_findings(conn, host, now, found, only_prefix=PREFIX):
        if change == "opened":
            db.add_event(conn, host, now, "finding_opened", f.title, severity=f.severity, detail=f.detail, link=f.link)
        else:
            db.add_event(conn, host, now, "finding_resolved", f"Resolved: {f['title']}", link=f["link"])
