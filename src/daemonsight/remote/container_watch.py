"""Containers that disappear. Unraid updates a container by removing it and creating it again; when the second step fails, nothing is
left that says so: the container is not stopped, it is not in the list. So the hub remembers the containers it has seen and
compares each new list with that.

The memory is kept in the container list's own snapshot, as `known`: {name: {"image", "id", "template", "first", "ran", "last", "gone"}}.
A failed read stores no new list, so a server that can't be read loses no containers. Only a container that was there for a day and ran in its last
week counts: one that `docker run --rm` or a build left for a moment, or that stood stopped, is not missed. A container whose id is
still in the list was renamed. Docker Compose names the old container "<12 hex digits>_<name>" while it makes the new one, so
that prefix is dropped (seen on a live server).
"""

from __future__ import annotations

import re
import time

from ..findings import Finding, digest

GRACE = 15 * 60                 # an update removes and creates in seconds; the image is pulled before that
ESTABLISHED = 86400
RAN_WITHIN = 7 * 86400
KNOWN_MAX = 600
TOGETHER = 10                   # more than this at once is one finding: Docker or its image file is the problem, not each container
PREVIOUS_APPS = "https://docs.unraid.net/community-applications/"
_COMPOSE_OLD = re.compile(r"^[0-9a-f]{12}_(?=.)")


def _name(c: dict) -> str:
    return _COMPOSE_OLD.sub("", c.get("name") or "")


def _entry(c: dict, now: float, first: float, ran: float | None) -> dict:
    return {"image": c.get("image") or "", "id": c.get("id"), "template": c.get("orphaned") is False, "first": first,
            "ran": now if c.get("state") == "RUNNING" or c.get("auto_start") else ran, "last": now, "gone": None}


def remember(old: dict | None, old_at: float | None, new: dict, now: float) -> dict:
    """`known` for the list just read, from the last stored one (read at `old_at`)."""
    known = (old or {}).get("known")
    if not isinstance(known, dict):         # the first list since this exists: what the last one had counts as long there
        known = {_name(c): _entry(c, old_at or now, 0.0, None) for c in (old or {}).get("containers", []) if _name(c)}
    out = {}
    ids = {c.get("id") for c in new["containers"] if c.get("id")}
    for c in new["containers"]:
        name = _name(c)
        if name:
            prev = known.get(name)
            out[name] = _entry(c, now, prev["first"] if prev else now, prev["ran"] if prev else None)
    for name, k in known.items():
        if name in out or (k.get("gone") is None and k.get("id") in ids):
            continue
        if k.get("gone") is None:
            if k["last"] - k["first"] < ESTABLISHED or not k.get("ran") or k["last"] - k["ran"] > RAN_WITHIN:
                continue
            k = {**k, "gone": now}
        out[name] = k
    # Missing ones are never the ones dropped.
    return dict(sorted(out.items(), key=lambda kv: (kv[1]["gone"] is None, kv[0]))[:KNOWN_MAX])


def _when(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


def _howto(template: bool) -> str:
    again = (("In the Unraid web UI, open Apps, choose Previous Apps, find it and install it again. "
              f"Its saved settings are filled in ({PREVIOUS_APPS})") if template else
             "It had no Unraid template, so it was probably made with Docker Compose: run docker compose up -d in its project folder")
    return "\n".join((again, "If creating it fails again, the message says why: often a port in use, a missing folder or an image that is gone",
                      "The finding goes away when the container is back", "If you removed it on purpose, accept this finding"))


def evaluate(docker: dict | None, now: float) -> list[Finding]:
    gone = {n: k for n, k in ((docker or {}).get("known") or {}).items() if k.get("gone") is not None and now - k["gone"] >= GRACE}
    together: dict[float, list[str]] = {}
    for n, k in gone.items():
        together.setdefault(k["gone"], []).append(n)
    out = []
    for at, names in sorted(together.items()):
        if len(names) > TOGETHER:
            names.sort(key=str.lower)
            listed = ", ".join(names[:40]) + (f" and {len(names) - 40} more" if len(names) > 40 else "")
            out.append(Finding("unraid.container_missing", f"together:{int(at)}", "high", f"{len(names)} containers are gone",
                               f"Docker stopped listing them at the same time, {_when(at)}: {listed}.", "/containers", None, digest(names),
                               "\n".join(("Check that Docker is on and its image file is healthy: Settings \u2192 Docker in the Unraid web UI",
                                          "To put containers back, open Apps and choose Previous Apps", "If you removed them on purpose, accept this finding"))))
            continue
        for n in names:
            k = gone[n]
            out.append(Finding("unraid.container_missing", n, "high", f"Container {n} is gone",
                               f"It was last there on {_when(k['last'])} ({k['image'] or 'image not known'}), and Docker no longer lists it, "
                               "running or stopped. An update that removes the old container and then fails to create the new one ends like this.",
                               "/containers", None, f"{n}:{int(at)}", _howto(bool(k.get("template")))))
    return out
