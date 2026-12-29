"""One message straight from this host when it can't reach the hub and is banning the owner's home address.

The hub normally sends every alert. A hub at home can't hear about a ban that cuts home off, so an administrator may let hosts
use a channel themselves ("Hosts may use it when cut off" on the channel's page). The hub then sends that channel's settings and
secret in the upload reply (over HTTPS, to a host that proved itself with its token), and only to hosts that report over the
internet from somewhere else than home. They are kept in <data_dir>/cutoff.json, mode 0600, and removed at the next reply that
doesn't include them. Email is not offered: its password usually opens a whole mailbox.

A message goes out once per cut-off and channel, when no upload has worked for CUT_AFTER seconds and a `ban.home` finding is
open. A failed message is tried again every RETRY seconds while the cut-off lasts.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

from .. import db, full_version, homeban
from ..notify import channels, render, send

log = logging.getLogger("daemonsight.cutoff")
FILE = "cutoff.json"
META = "cutoff.sent"
CUT_AFTER = 180
RETRY = 300
MAX_CHANNELS = 10
KINDS = ("ntfy", "slack", "discord")


def path(data_dir) -> Path:
    return Path(data_dir) / FILE


def clean(raw: object) -> list[dict]:
    """The `cutoff` field of an upload reply: each channel checked by the rules the hub's own form uses. One that fails is left out."""
    out = []
    for c in raw[:MAX_CHANNELS] if isinstance(raw, list) else []:
        try:
            kind, cfg, secret = c["kind"], c.get("config") or {}, c.get("secret")
            entry = {"id": int(c["id"]), "name": channels.clean_name(c["name"]), "kind": kind, "config": {}, "secret": None}
            if kind in ("slack", "discord"):
                entry["secret"] = channels.clean_webhook(kind, secret)
            elif kind == "ntfy":
                server = channels.clean_ntfy_server(cfg.get("server"))
                auth = cfg.get("auth") if cfg.get("auth") in ("token", "basic") else "none"
                if not server.startswith("https://"):
                    continue
                entry["config"] = {"server": server, "topic": channels.clean_topic(cfg.get("topic")), "auth": auth}
                if auth == "basic":
                    user = str(cfg.get("user") or "")
                    if not channels.USER_RE.match(user) or ":" in user:
                        continue
                    entry["config"]["user"] = user
                if auth != "none":
                    entry["secret"] = (channels.clean_token if auth == "token" else channels.clean_password)(secret)
            else:
                continue
        except (KeyError, TypeError, ValueError, AttributeError):       # channels.Invalid is a ValueError
            continue
        out.append(entry)
    return out


def load(data_dir) -> list[dict]:
    try:
        return clean(json.loads(path(data_dir).read_text()))
    except (OSError, ValueError):
        return []


def save(data_dir, found: list[dict]) -> None:
    """Keep what the hub sent, or remove the file when it sent none. Written only when it changed."""
    p = path(data_dir)
    if not found:
        p.unlink(missing_ok=True)
        return
    text = json.dumps(found, separators=(",", ":"))
    try:
        if p.read_text() == text:
            return
    except OSError:
        pass
    tmp = p.with_name(FILE + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, p)


def note(host: str, bans: list, last_ok: float, now: float) -> render.Note:
    first = bans[0]
    fix = (first["fix"] or "").splitlines()
    text = (f"{host} last reached the hub {int((now - last_ok) // 60)} minutes ago, and it is banning your home address, which is "
            f"probably why. This message came from {host} itself." + (f" To lift it, run there: {fix[0]}" if fix else ""))
    items = [render.Item(b["severity"], b["title"], host) for b in bans[:5]]
    return render.Note("alert", f"{host} is cut off from DaemonSight", [render.Section("Bans of your home address", items)],
                       f"DaemonSight {full_version()}, sent by {host}", None, summary=text)


async def check(conn, cfg, now: float | None = None, net=None) -> int:
    """Send what is due. Returns how many messages went out."""
    now = time.time() if now is None else now
    last_ok = float(db.get_meta(conn, "upload.last_ok", "0") or 0)
    if not cfg.upload.url or last_ok <= 0 or now - last_ok < max(CUT_AFTER, 3 * cfg.upload.interval):
        return 0
    bans = [f for f in db.open_findings(conn, cfg.host_id) if f["rule"] == homeban.RULE]
    found = load(cfg.data_dir) if bans else []
    if not found:
        return 0
    try:
        state = json.loads(db.get_meta(conn, META) or "{}")
    except ValueError:
        state = {}
    if state.get("cut") != last_ok:                 # a new cut-off
        state = {"cut": last_ok, "done": [], "next": 0}
    todo = [c for c in found if c["id"] not in state["done"]]
    if not todo or now < state["next"]:
        return 0
    sent = 0
    for ch in todo:
        try:
            await send.send(ch, ch["secret"], note(cfg.host_id, bans, last_ok, now), net)
        except send.SendError as exc:
            log.warning("could not send the cut-off message to %s: %s", ch["name"], exc.message)
            state["next"] = now + RETRY
            continue
        sent += 1
        state["done"].append(ch["id"])
        db.add_event(conn, cfg.host_id, now, "cutoff_sent", f"Cut off from the hub: told you through {ch['name']}",
                     detail=bans[0]["title"], link=homeban.PAGE)
        log.warning("cut off from the hub while banning the home address: sent a message to %s", ch["name"])
    db.set_meta(conn, {META: json.dumps(state)})
    return sent
