"""Programs the collector runs, and whether a systemd service it depends on is up.

`systemctl show` answers for a unit that is stopped and not loaded too, where the systemd source (ListUnitsByPatterns) lists only
units in memory. Properties: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html (Unit interface).
A unit that doesn't exist comes back as LoadState=not-found with exit code 0 (checked on systemd 257).
"""

from __future__ import annotations

import asyncio
import os
import shutil

COMMAND_TIMEOUT = 20
MAX_OUTPUT = 8 << 20
UP = ("active", "reloading", "refreshing")
PROPS = {"LoadState": "load", "ActiveState": "active", "SubState": "sub", "UnitFileState": "enabled", "ActiveEnterTimestampMonotonic": "entered"}


class CommandFailed(Exception):
    pass


async def run(*argv: str) -> tuple[int, str, str]:
    """(exit code, stdout, stderr). The process is killed when it takes too long, prints too much, or this read is cancelled."""
    proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, env={**os.environ, "LC_ALL": "C"})

    async def read(stream, limit: int) -> bytes:
        out = bytearray()
        while chunk := await stream.read(65536):
            out += chunk
            if len(out) > limit:
                raise CommandFailed("it printed too much")
        return bytes(out)

    try:
        async with asyncio.timeout(COMMAND_TIMEOUT):
            out, err = await asyncio.gather(read(proc.stdout, MAX_OUTPUT), read(proc.stderr, 1 << 20))
            await proc.wait()
    except TimeoutError:
        raise CommandFailed("it took too long") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def unit_state(unit: str) -> dict | None:
    """{"load", "active", "sub", "enabled", "entered"} of a unit; None when systemd can't be asked."""
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        return None
    try:
        code, out, _err = await run(systemctl, "show", unit, "--property=" + ",".join(PROPS))
    except (CommandFailed, OSError):
        return None
    got = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if code != 0 or not got.get("LoadState") or not got.get("ActiveState"):
        return None
    return {short: got.get(name, "")[:40] for name, short in PROPS.items()}


class Watch:
    """A service, and since when it has been down. A unit that restarts in a loop is never up, so it counts as down throughout."""

    def __init__(self, unit: str):
        self.unit = unit
        self.since: float | None = None

    def restore(self, state: object) -> None:
        since = state.get("down_since") if isinstance(state, dict) else None
        self.since = float(since) if isinstance(since, (int, float)) else None

    async def read(self, now: float) -> dict | None:
        """None: systemd couldn't be asked, or there is no such service here."""
        state = await unit_state(self.unit)
        if state is None or state["load"] == "not-found":
            self.since = None
            return None
        up = state["active"] in UP
        self.since = None if up else min(self.since or now, now)
        return {"unit": self.unit, **state, "up": up, "down_since": self.since}
