"""Who can get into this host: the SSH server's settings, the keys it accepts, when each was last used, and who can act as root.

Everything is read; nothing is changed. The rules are in daemonsight/access.py and run where the history is kept (the hub).

SSH settings come from `sshd -T`, "extended test mode": it prints the settings in effect after every Include, where one file can't
tell (sshd_config(5): "for each keyword, the first obtained value will be used"). `-C user=...,addr=...` applies the Match blocks for
that account (sshd(8)). The address used is one from the documentation range (RFC 5737), so a Match for the local network doesn't
count and one for "everyone" does.

Keys: the files named by each account's AuthorizedKeysFile, in the format of sshd(8), AUTHORIZED_KEYS FILE FORMAT. Each line is read
by itself and the fingerprint worked out here: `ssh-keygen -l` on a whole file prints the previous key's comment for a key without
one. Only the fingerprint, type, comment and kind of limits are kept, never an option's text (a command= can hold a secret).

Sign-ins: sshd's "Accepted <method> for <user> from <address> port <n> ssh2: <type> <fingerprint>" (auth.c, auth_log and
format_method_key), from the journal and only from root's sshd processes (sshd-session since OpenSSH 9.8).

Root: `cvtsudoers -e -f json`, which comes with sudo, prints sudoers with its includes and aliases worked out. It skips an
include it can't read, says so on stderr and still exits 0, so anything on stderr counts as an incomplete read. Rules kept in LDAP
or SSSD aren't in it. Members of Docker's group count too: "The docker group grants root-level privileges to the user"
(https://docs.docker.com/engine/install/linux-postinstall/). Passwords: `passwd -S -a` says whether an account has one; the hash
is never read.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import glob
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import socket
import stat
import struct
import time
import unicodedata

from . import Source
from .service import CommandFailed, run, unit_state

SBIN = "/usr/sbin:/sbin:/usr/local/sbin"
OUTSIDE = "203.0.113.1"                 # RFC 5737: stands for "somewhere on the internet"
NO_SHELL = ("nologin", "false", "sync", "halt", "shutdown")
MAX_ACCOUNTS = 60                       # accounts whose SSH settings are worked out one by one
MAX_KEYS = 500
MAX_FILE = 1 << 20
MAX_USES = 500
MAX_COMMANDS = 20
FIRST_LOOK = (180, 30, 7, 1)            # days of journal to read the first time; shorter when that takes too long
KEY_TYPES = ("ssh-", "ecdsa-", "sk-")
SETTINGS = ("passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "permitrootlogin", "permitemptypasswords",
            "usepam", "authenticationmethods", "authorizedkeysfile", "authorizedkeyscommand", "trustedusercakeys", "loglevel",
            "fingerprinthash", "allowusers", "denyusers", "allowgroups", "denygroups", "port")
MANY = ("allowusers", "denyusers", "allowgroups", "denygroups", "port")     # printed once per value
# Commands that hand over a root shell, so a rule for one is as good as a rule for everything.
SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "fish", "su", "sudo", "env", "visudo", "sudoedit")
ACCEPTED = re.compile(r"^Accepted (?P<method>[\w./-]+) for (?P<user>\S{1,64}) from (?P<ip>[0-9A-Fa-f.:%\w]{2,64}) port \d+ ssh2"
                      r"(?:: \S+ (?P<fp>[A-Z0-9]+:[A-Za-z0-9+/]+)(?: ID .* CA \S+ (?P<ca>[A-Z0-9]+:[A-Za-z0-9+/]+))?)?")


def clean(text: object, limit: int = 120) -> str:
    """One line of printable text: a key's comment is whatever its owner typed."""
    return "".join(ch for ch in str(text) if unicodedata.category(ch)[0] != "C").strip()[:limit]


def which(name: str) -> str | None:
    return shutil.which(name) or shutil.which(name, path=SBIN)


# --- SSH settings ------------------------------------------------------------------------------------------------------------

def parse_settings(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        name, _, value = line.strip().partition(" ")
        name = name.lower()
        if name in MANY:
            out.setdefault(name, []).extend(value.split())
        elif name in SETTINGS:
            out[name] = value.strip()
    return out


def _pattern(patterns: list[str], value: str) -> bool:
    """sshd's match_pattern_list on one name: `*` and `?`, and `!` to exclude. A user@host entry counts for its user."""
    hit = False
    for p in patterns:
        neg, p = p.startswith("!"), p.lstrip("!").split("@", 1)[0]
        if re.fullmatch(re.escape(p).replace(r"\*", ".*").replace(r"\?", "."), value):
            if neg:
                return False
            hit = True
    return hit


def admitted(s: dict, user: str, groups: list[str]) -> bool:
    """AllowUsers, DenyUsers, AllowGroups and DenyGroups (auth.c, allowed_user)."""
    if s.get("denyusers") and _pattern(s["denyusers"], user):
        return False
    if s.get("allowusers") and not _pattern(s["allowusers"], user):
        return False
    if s.get("denygroups") and any(_pattern(s["denygroups"], g) for g in groups):
        return False
    return not s.get("allowgroups") or any(_pattern(s["allowgroups"], g) for g in groups)


def password_alone(s: dict) -> bool:
    """Is a password (or what PAM asks for in its place) enough by itself to sign in?"""
    typed = {m for m, on in (("password", s.get("passwordauthentication") == "yes"),
                             ("keyboard-interactive", s.get("kbdinteractiveauthentication") == "yes" and s.get("usepam") == "yes")) if on}
    if not typed:
        return False
    methods = s.get("authenticationmethods") or "any"
    if methods == "any":
        return True
    return any({m.split(":", 1)[0] for m in chain.split(",")} <= typed for chain in methods.split())


def set_in(keyword: str, main: str = "/etc/ssh/sshd_config") -> dict | None:
    """{"file", "line", "value"} of the first place `keyword` is set outside a Match block, following Include in the order sshd does."""
    seen = 0

    def look(path: str, depth: int) -> dict | None | bool:
        nonlocal seen
        seen += 1
        if depth > 8 or seen > 200:
            return None
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read(MAX_FILE).splitlines()
        except OSError:
            return None
        for n, line in enumerate(lines, 1):
            m = re.match(r"\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.+?)\s*$", line)
            if not m:
                continue
            word, value = m[1].lower(), m[2].strip().strip('"')
            if word == "match":
                return False if depth == 0 else None     # nothing after it in this file is global
            if word == keyword:
                return {"file": clean(path, 200), "line": n, "value": clean(value, 60)}
            if word == "include":
                for pattern in m[2].split():
                    pattern = pattern.strip('"')
                    for inner in sorted(glob.glob(pattern if pattern.startswith("/") else os.path.join("/etc/ssh", pattern))):
                        found = look(inner, depth + 1)
                        if found:
                            return found
        return None

    return look(main, 0) or None


# --- keys --------------------------------------------------------------------------------------------------------------------

def _fields(line: str) -> list[str]:
    """Split on spaces that aren't inside double quotes (an option's value can hold them)."""
    out, cur, quoted, i = [], "", False, 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and line[i + 1:i + 2] == '"':
            cur += '\\"'
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        if ch in " \t" and not quoted:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    return out + [cur] if cur else out


def _option_names(options: str) -> set[str]:
    return {o.split("=", 1)[0].strip().lower() for o in re.sub(r'"(?:\\"|[^"])*"', "", options).split(",")}


def rsa_bits(blob: bytes) -> int | None:
    """The size of an RSA public key: "ssh-rsa", then the exponent and the modulus, each after its length (RFC 4253, 6.6)."""
    at, parts = 0, []
    while len(parts) < 3 and at + 4 <= len(blob):
        size = struct.unpack(">I", blob[at:at + 4])[0]
        parts.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    return int.from_bytes(parts[2], "big").bit_length() or None if len(parts) == 3 else None


def parse_key(line: str) -> dict | None:
    """One line of an authorized_keys file; None when it holds no key sshd would accept."""
    fields = _fields(line.strip())
    options = ""
    if fields and not fields[0].startswith(KEY_TYPES):
        options, fields = fields[0], fields[1:]
    if len(fields) < 2 or not fields[0].startswith(KEY_TYPES):
        return None
    try:
        blob = base64.b64decode(fields[1], validate=True)
        size = struct.unpack(">I", blob[:4])[0]
        kind = blob[4:4 + size].decode("ascii")
    except (binascii.Error, struct.error, UnicodeDecodeError, ValueError):
        return None
    if kind != fields[0]:
        return None
    names = _option_names(options)
    limits = [text for text, on in (("signs keys", "cert-authority" in names), ("runs one command", "command" in names),
                                    ("only from set addresses", "from" in names), ("restricted", "restrict" in names),
                                    ("expires", "expiry-time" in names)) if on]
    return {"bits": rsa_bits(blob) if kind == "ssh-rsa" else None, "fp": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="), "type": clean(kind, 60),
            "label": clean(" ".join(fields[2:])), "limits": limits}


def key_files(setting: str, account: dict) -> list[str]:
    """AuthorizedKeysFile's paths for an account (sshd_config(5), TOKENS: %h, %u, %U and %%)."""
    out = []
    for path in ([] if setting.strip() == "none" else setting.split()):
        path = re.sub(r"%([%huU])", lambda m: {"%": "%", "h": account["home"], "u": account["user"], "U": str(account["uid"])}[m[1]], path)
        out.append(path if path.startswith("/") else os.path.join(account["home"] or "/", path))
    return out


def read_keys(path: str) -> tuple[list[dict], int]:
    """(keys, lines that hold none) of one file. The file belongs to a user, so only a regular file of a sane size is read."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if info.st_size > MAX_FILE:
            raise OSError("too large")
        text = fh.read(MAX_FILE).decode("utf-8", "replace")
    keys, bad = [], 0
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key = parse_key(line)
        if key is None:
            bad += 1
        else:
            keys.append({**key, "file": clean(path, 200), "line": n})
    return keys, bad


# --- sudo --------------------------------------------------------------------------------------------------------------------

def _hosts_match(hosts: list[dict], names: set[str]) -> bool:
    """Is a sudoers rule for this host? An address or a netgroup can't be told here and counts, so a rule isn't missed."""
    hit = False
    for h in hosts:
        same = h.get("hostname") == "ALL" or h.get("hostname") in names or "hostname" not in h
        if same:
            hit = not h.get("negated")
    return hit


EVERYONE = {"user": "ALL", "uid": -1, "gids": set(), "groups": [], "shell": True}      # stands for a rule that names every account


def _users_match(users: list[dict], account: dict) -> bool:
    if account is not EVERYONE and any(u.get("username") == "ALL" and not u.get("negated") for u in users):
        return False                        # listed once, under EVERYONE
    hit = False
    for u in users:
        same = u.get("username") == account["user"] or u.get("userid") == account["uid"] or \
            u.get("usergroup") in account["groups"] or u.get("usergid") in account["gids"]
        if same:
            hit = not u.get("negated")      # the last match counts (sudoers(5))
    return hit


def _via(users: list[dict], account: dict) -> str:
    for u in users:
        if u.get("usergroup") in account["groups"]:
            return f"group {u['usergroup']}"
        if u.get("usergid") in account["gids"]:
            return f"group #{u['usergid']}"
    return "a sudoers rule"


def _is_shell(command: str) -> bool:
    words = command.split()
    return len(words) == 1 and words[0].rsplit("/", 1)[-1] in SHELLS


def sudo_rights(doc: dict, account: dict, hostnames: set[str]) -> dict | None:
    """{"full", "via", "nopasswd", "commands"} of an account. An excluded command ("ALL, !/usr/bin/passwd") doesn't make a rule
    limited: sudoers(5), "Limitations of the '!' operator", says it is easily got around. Of an account with full rights, "nopasswd" is
    about those: a few commands without a password beside them don't count. The last rule that matches wins (sudoers(5), "SUDOERS FILE
    FORMAT"), so ALL overrides what came before it."""
    full, via, nopasswd, full_free, commands = False, "", False, False, []
    for spec in doc.get("User_Specs") or []:
        if not _users_match(spec.get("User_List") or [], account) or not _hosts_match(spec.get("Host_List") or [], hostnames):
            continue
        for c in spec.get("Cmnd_Specs") or []:
            asusers = c.get("runasusers")
            root = asusers is None or any((u.get("username") in ("root", "ALL") or u.get("userid") == 0) and not u.get("negated") for u in asusers)
            free = any(o.get("authenticate") is False for o in c.get("Options") or [])
            who = "" if root else ", ".join(str(u.get("username") or u.get("userid") or "another account") for u in asusers) + ": "
            for cmd in c.get("Commands") or []:
                text = cmd.get("command")
                if cmd.get("negated") or not isinstance(text, str):
                    continue
                if root and (text == "ALL" or _is_shell(text)):
                    full, via = True, via if full else _via(spec["User_List"], account)
                    full_free = free if text == "ALL" else full_free or free
                else:
                    commands.append(clean(who + text, 200))
                nopasswd = nopasswd or free
                via = via or _via(spec["User_List"], account)
    if not full and not commands:
        return None
    return {"full": full, "via": clean(via, 80), "nopasswd": full_free if full else nopasswd, "commands": [] if full else list(dict.fromkeys(commands))[:MAX_COMMANDS]}


# --- the source --------------------------------------------------------------------------------------------------------------

def accounts() -> list[dict]:
    groups = grp.getgrall()
    names = {g.gr_gid: g.gr_name for g in groups}
    out = []
    for p in pwd.getpwall():
        gids = {p.pw_gid} | {g.gr_gid for g in groups if p.pw_name in g.gr_mem}
        out.append({"user": p.pw_name, "uid": p.pw_uid, "home": p.pw_dir, "gids": gids, "groups": sorted(names[g] for g in gids if g in names),
                    "shell": p.pw_shell.rsplit("/", 1)[-1] not in NO_SHELL})
    return out


class AccessSource(Source):
    name = "access"

    def __init__(self, interval: int = 300, sshd_config: str = "/etc/ssh/sshd_config", sudoers: str = "/etc/sudoers"):
        self.interval = interval
        self.sshd_config, self.sudoers = sshd_config, sudoers
        self._uses: dict[tuple[str, str, str], dict] = {}
        self._from: float | None = None         # how far back the sign-ins go
        self._read_to: float | None = None

    def restore(self, data: dict | None) -> None:
        if data and data.get("available") is not False:
            self._uses = {(u["account"], u["method"], u["fp"]): u for u in data.get("uses") or []}
            self._from, self._read_to = data.get("uses_from"), data.get("read_to")

    async def _settings(self, sshd: str, user: str | None) -> dict:
        who = ["-C", f"user={user},host={OUTSIDE},addr={OUTSIDE},laddr=127.0.0.1,lport=22"] if user else []
        code, out, err = await run(sshd, "-T", "-f", self.sshd_config, *who)
        if code != 0:
            raise CommandFailed(clean(err.strip().splitlines()[-1] if err.strip() else f"exit code {code}", 200))
        return parse_settings(out)

    async def _ssh(self, people: list[dict]) -> dict:
        """The server's settings, and what they come to for each account that could sign in."""
        sshd = which("sshd")
        if sshd is None:
            return {"installed": False}
        out: dict = {"installed": True, "error": None, "settings": None, "unchecked": 0, "unit": "ssh"}
        debian = await unit_state("ssh.service")
        if debian is None or debian["load"] == "not-found":
            out["unit"] = "sshd"
        try:
            out["settings"] = await self._settings(sshd, None)
            likely = sorted((a for a in people if a["shell"]), key=lambda a: (a["uid"] != 0, a["uid"]))
            out["unchecked"] = max(len(likely) - MAX_ACCOUNTS, 0)
            for a in likely[:MAX_ACCOUNTS]:
                a["ssh"] = await self._settings(sshd, a["user"])
        except (CommandFailed, OSError) as exc:
            out["error"] = clean(f"sshd -T: {exc}", 200)
        out["set_in"] = {k: await asyncio.to_thread(set_in, k, self.sshd_config) for k in ("passwordauthentication", "permitrootlogin")}
        return out

    async def _passwords(self) -> dict[str, bool] | None:
        """Which accounts have a password (`passwd -S -a`: P usable, L locked, NP none; Fedora prints PS and LK)."""
        tool = which("passwd")
        if tool is None:
            return None
        try:
            code, out, _err = await run(tool, "-S", "-a")
        except (CommandFailed, OSError):
            return None
        got = {f[0]: f[1] in ("P", "PS") for f in (line.split() for line in out.splitlines()) if len(f) > 1}
        return got if code == 0 and got else None

    def _keys(self, people: list[dict], default: str) -> tuple[list[dict], list[str], int]:
        keys, errors, bad = [], [], 0
        for a in people:
            for path in dict.fromkeys(key_files((a.get("ssh") or {}).get("authorizedkeysfile") or default, a)):
                try:
                    found, n = read_keys(path)
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError as exc:
                    errors.append(clean(f"{path}: {exc.strerror or exc}", 200))
                    continue
                bad += n
                keys += [{"account": a["user"], **k} for k in found]
        if len(keys) > MAX_KEYS:
            errors.append(f"only the first {MAX_KEYS} of {len(keys)} keys were kept")
        return keys[:MAX_KEYS], errors[:20], bad

    async def _sign_ins(self, now: float) -> str | None:
        """Add the sign-ins since the last look. Returns why they couldn't be read, or None."""
        tool = which("journalctl")
        if tool is None:
            return "there is no journalctl here"
        spans = [self._read_to - 60] if self._read_to is not None else [now - d * 86400 for d in FIRST_LOOK]
        for since in spans:
            try:
                code, out, err = await run(tool, "-q", "--no-pager", "-o", "json", "--output-fields=MESSAGE", f"--since=@{int(since)}",
                                           "--grep=^Accepted ", "_UID=0", "_COMM=sshd-session", "+", "_UID=0", "_COMM=sshd")
            except (CommandFailed, OSError) as exc:
                why = f"journalctl: {exc}"
                continue
            if code != 0 and err.strip():       # exit 1 with nothing on stderr: no such entry
                return clean(f"journalctl: {err.strip().splitlines()[-1]}", 200)
            self._add(out)
            self._from = since if self._from is None else self._from
            self._read_to = now
            return None
        return clean(why, 200)

    def _add(self, text: str) -> None:
        for line in text.splitlines():
            try:
                entry = json.loads(line)
                at, m = int(entry["__REALTIME_TIMESTAMP"]) / 1e6, ACCEPTED.match(entry["MESSAGE"])
            except (ValueError, KeyError, TypeError):
                continue
            if not m:
                continue
            for fp in {m["fp"] or "", m["ca"] or m["fp"] or ""}:      # a certificate counts as a use of the key that signed it
                key = (m["user"], m["method"].split("/", 1)[0], fp)
                if key not in self._uses or self._uses[key]["at"] < at:
                    self._uses[key] = {"account": key[0], "method": key[1], "fp": fp, "at": at, "from": m["ip"]}
        if len(self._uses) > MAX_USES:
            self._uses = dict(sorted(self._uses.items(), key=lambda kv: -kv[1]["at"])[:MAX_USES])

    async def _roots(self, people: list[dict]) -> tuple[list[dict], str | None, bool]:
        """(who can act as root or use sudo, why that is incomplete, whether sudo's rules were read at all)"""
        roots, error, doc = [], None, {}
        if which("sudo") or os.path.exists(self.sudoers):
            tool = which("cvtsudoers")
            if tool is None:
                error = "cvtsudoers isn't installed, so sudo's rules can't be read"
            else:
                try:
                    code, out, err = await run(tool, "-e", "-f", "json", self.sudoers)
                    if code != 0 or err.strip():
                        error = clean(f"cvtsudoers: {err.strip().splitlines()[0] if err.strip() else f'exit code {code}'}", 200)
                    doc = json.loads(out) if code == 0 else {}
                except (CommandFailed, OSError, ValueError) as exc:
                    error = clean(f"cvtsudoers: {exc}", 200)
        host = socket.gethostname()
        names = {host, host.split(".", 1)[0]}
        for a in [EVERYONE, *people]:
            if a["uid"] == 0:
                got = {"full": True, "via": "the root account" if a["user"] == "root" else "user ID 0", "nopasswd": True, "commands": []}
            else:
                got = sudo_rights(doc, a, names)
                if "docker" in a["groups"] and not (got and got["full"]):
                    got = {"full": True, "via": "group docker", "nopasswd": True, "commands": []}
            if got:
                roots.append({"account": a["user"], "shell": a["shell"], **got})
        return roots, error, error is None or bool(doc)

    async def collect(self) -> dict:
        now = time.time()
        people = await asyncio.to_thread(accounts)
        ssh, passwords, (roots, sudo_error, sudo_read), uses_error = await asyncio.gather(
            self._ssh(people), self._passwords(), self._roots(people), self._sign_ins(now))
        settings = ssh.get("settings") or {}
        keys, key_errors, bad = await asyncio.to_thread(self._keys, people, settings.get("authorizedkeysfile") or ".ssh/authorized_keys .ssh/authorized_keys2") \
            if ssh["installed"] else ([], [], 0)
        if settings.get("loglevel", "INFO").upper() in ("QUIET", "FATAL", "ERROR"):
            uses_error = uses_error or f"sshd logs too little to see sign-ins (LogLevel {settings['loglevel']})"
        if settings.get("fingerprinthash", "SHA256").upper() != "SHA256":
            uses_error = uses_error or "sshd logs MD5 fingerprints (FingerprintHash), which can't be matched with the keys"
        rows = []
        for a in people:
            s = a.get("ssh")
            if s is None:
                continue
            open_to = admitted(s, a["user"], a["groups"])
            root = s.get("permitrootlogin", "") if a["uid"] == 0 else "yes"
            rows.append({"user": a["user"], "uid": a["uid"], "password_set": None if passwords is None else passwords.get(a["user"], False),
                         "password": open_to and root == "yes" and password_alone(s),
                         "key": open_to and root != "no" and s.get("pubkeyauthentication") == "yes"})
        return {"available": True, "ssh": ssh, "accounts": rows, "keys": keys, "key_errors": key_errors, "bad_lines": bad,
                "uses": sorted(self._uses.values(), key=lambda u: -u["at"]), "uses_from": self._from, "read_to": self._read_to,
                "uses_error": uses_error, "roots": roots, "sudo_error": sudo_error, "sudo_read": sudo_read}
