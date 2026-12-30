"""Log files that keep growing: the large ones under /var/log and Docker's container logs, and when each was last rotated. Only names, sizes
and dates are read, never what a log holds (apart from logrotate's own state file).

* logrotate writes its state to /var/lib/logrotate/status on Debian (logrotate(8), FILES) and to logrotate.status there on Fedora: a line
  `"/var/log/btmp" 2026-12-1-0:0:0` for each log its rules name. A log it sees for the first time gets that day's date without being
  rotated (tried with 3.22 on 2026-12-30), so the date says "not rotated since", not "rotated on".
* A program can rotate its own logs. That shows as an older copy beside the log: app.log.1, app.log-20261201, app-20261201.log.
* Docker's default json-file driver does no rotation: "max-size ... Defaults to -1 (unlimited)" (docs.docker.com, JSON File logging driver).
* A sparse file (lastlog) is far smaller on disk than its length says, so the space it takes is what counts.
* The systemd journal limits its own size (SystemMaxUse=, journald.conf(5)) and is left out.
"""

from __future__ import annotations

import asyncio
import glob
import os
import re
import shutil
import time

from . import Source, SourceUnavailable

STATES = ("/var/lib/logrotate/status", "/var/lib/logrotate/logrotate.status")
MIN_SIZE = 100 * 1024 * 1024        # smaller files aren't sent
MAX_ENTRIES = 50_000
MAX_FILES = 50
STATE_LINE = re.compile(r'^"((?:[^"\\]|\\.)+)" (\d{1,4})-(\d{1,2})-(\d{1,2})(?:-|\s|$)')
# app.log.gz, app.log.old; a counter (btmp.1, app.log.12, app.1.log); a date (app.log-20261201, app-2026-12-01.log). A port isn't one: redis-6379.log
# is a live log, and so is Xorg.0.log.
OLD_COPY = re.compile(r"(?:\.(?:gz|xz|bz2|zst|Z|old)|\.\d{1,3}|\.[1-9]\d{0,2}\.log|[.-]20\d\d-?\d\d-?\d\d(?:[-_T.]?\d+)?(?:\.log)?)$")
CONTAINER_LOG = re.compile(r"^([0-9a-f]{64})-json\.log$")


def parse_state(text: str) -> dict[str, float]:
    """path -> the date logrotate keeps for it."""
    out = {}
    for line in text.splitlines():
        m = STATE_LINE.match(line)
        if not m:
            continue
        try:
            out[re.sub(r"\\(.)", r"\1", m[1])] = time.mktime((int(m[2]), int(m[3]), int(m[4]), 0, 0, 0, 0, 0, -1))
        except (ValueError, OverflowError):
            pass
    return out


def is_old_copy(name: str) -> bool:
    return bool(OLD_COPY.search(name))


def _copy_of(name: str, log: str) -> bool:
    """Is `name` an older copy of `log`? btmp.1, app.log-20261201.gz, app-2026-12-01.log"""
    return is_old_copy(name) and name.startswith((log + ".", log + "-", log.removesuffix(".log") + ".", log.removesuffix(".log") + "-"))


class LogsSource(Source):
    name = "logs"

    def __init__(self, interval: int = 3600, root: str = "/var/log", docker: str = "/var/lib/docker/containers", states: tuple[str, ...] = STATES,
                 min_size: int = MIN_SIZE):
        self.interval, self.root, self.docker, self.states, self.min_size = interval, root, docker, states, min_size

    def _walk(self, errors: list[str]):
        """(folder, [entries]) of every folder below the log folder, without following links."""
        folders, seen = [self.root], 0
        while folders:
            folder = folders.pop()
            try:
                with os.scandir(folder) as it:
                    entries = list(it)
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"{folder}: {exc.strerror or exc}")
                continue
            seen += len(entries)
            if seen > MAX_ENTRIES:
                errors.append(f"only the first {MAX_ENTRIES} files were looked at")
                return
            folders += [e.path for e in entries if e.is_dir(follow_symlinks=False) and e.path != os.path.join(self.root, "journal")]
            yield [e for e in entries if e.is_file(follow_symlinks=False)]

    def read(self) -> dict:
        if not os.path.isdir(self.root):
            raise SourceUnavailable(f"There is no {self.root} here")
        errors: list[str] = []
        state: dict[str, float] = {}
        for path in self.states:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    state.update(parse_state(fh.read(4 << 20)))
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(f"{path}: {exc.strerror or exc}")
        files = []

        def add(entries, container=None):
            for e in entries:
                if is_old_copy(e.name):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                    size = min(st.st_size, st.st_blocks * 512)
                    if size < self.min_size:
                        continue
                    dates = [x.stat(follow_symlinks=False).st_mtime for x in entries if _copy_of(x.name, e.name)]
                except FileNotFoundError:
                    continue
                if e.path in state:
                    dates.append(state[e.path])
                files.append({"path": e.path, "size": size, "written_at": st.st_mtime, "rotated_at": max(dates, default=None), "container": container})

        for entries in self._walk(errors):
            add(entries)
        for folder in glob.glob(os.path.join(glob.escape(self.docker), "*")):
            try:
                with os.scandir(folder) as it:
                    entries = [e for e in it if e.is_file(follow_symlinks=False) and "-json.log" in e.name]
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as exc:
                errors.append(f"{folder}: {exc.strerror or exc}")
                continue
            m = next((m for e in entries if (m := CONTAINER_LOG.match(e.name))), None)
            add(entries, m[1] if m else None)
        files.sort(key=lambda f: -f["size"])
        return {"available": True, "files": files[:MAX_FILES], "logrotate": shutil.which("logrotate", path="/usr/sbin:/usr/bin:/sbin:/bin") is not None,
                "errors": [re.sub(r"[\x00-\x1f\x7f]", "?", x)[:200] for x in errors[:10]]}

    async def collect(self) -> dict:
        return await asyncio.to_thread(self.read)
