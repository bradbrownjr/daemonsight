"""Which services and programs use the CPU and memory, added up for each 10 minutes.

A service's use comes from its control group: the kernel adds up the CPU time of everything that ran in it, also of programs that
have ended since the last reading (https://docs.kernel.org/admin-guide/cgroup-v2.html). Which programs those were comes from
/proc, which only has the ones that run at that moment (https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html). What a service
used beyond its programs' share is therefore that of programs that came and went in between.

Only names leave the host: the service, the program, and the file name of a script. A command line can hold a password.
"""

from __future__ import annotations

import asyncio
import logging
import os
import pwd
import re
import time
from pathlib import Path

import psutil

from ...usage import KEEP, OTHER, ranked, short
from . import Source, SourceUnavailable
from .system import cgroup_usage

log = logging.getLogger("daemonsight.collector")

ROOT, PROC = Path("/sys/fs/cgroup"), Path("/proc")
SLOT = 600
MOST = 300                      # names remembered while a slot is running
TICK, PAGE = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
KERNEL = "kernel"

_CONTAINER = re.compile(r"(?:docker|libpod|cri-containerd|crio)-([0-9a-f]{64})\.scope")
_SESSION = re.compile(r"session-\w+\.scope")
_USER = re.compile(r"user-(\d+)\.slice")
_TRANSIENT = re.compile(r"(?:[-@]\d+|-r?[0-9a-f]{16,}|-[pu]\d+(?:-i\d+)?)(?=\.(?:scope|service)$)")
_RUNS = re.compile(r"(python|node|bash|sh|dash|zsh|perl|ruby|php|java)[\d.]*(?:-MainThread)?")
_SCRIPT = re.compile(r"[\w.@+-]{1,60}")
_ENDS = (".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".pl", ".rb", ".php", ".jar")
_INLINE = {"python": "c", "node": "ep", "perl": "eE", "ruby": "e", "php": "r"}


def _user(uid: str) -> str:
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return uid


def unit_of(path: str) -> tuple[str, str] | None:
    """(the control group that is counted, what it is called) for a control group path. None for one that only holds others."""
    segments, uid = path.strip("/").split("/"), ""
    for i, s in enumerate(segments):
        here = "/" + "/".join(segments[:i + 1])
        if m := _USER.fullmatch(s):
            uid = m[1]
        if m := _CONTAINER.fullmatch(s):
            return here, f"container {m[1][:12]}"
        if i and segments[i - 1] == "docker" and re.fullmatch(r"[0-9a-f]{64}", s):
            return here, f"container {s[:12]}"
        if s.startswith("lxc.payload."):
            return here, f"container {s[12:]}"
        if s.startswith("user@") or not s.endswith((".service", ".scope")):
            continue                                    # a user's own services are inside user@<uid>.service
        if s == "init.scope":
            return here, "systemd"
        if _SESSION.fullmatch(s):
            return here, f"sessions of {_user(uid)}" if uid else "sessions"
        name = _TRANSIENT.sub("", s) if s.endswith(".scope") or s.startswith("run-") else s
        return here, name.removesuffix(".scope")
    return None


def script(args: list[str], runs: str) -> str | None:
    """The file name of the script an interpreter runs, or the module after python's -m. None for code given on the command
    line and for anything that does not look like a script: only a name may leave the host."""
    shell = runs in ("bash", "sh", "dash", "zsh")
    for i, a in enumerate(args[1:], 1):
        if runs == "python" and a == "-m":
            return args[i + 1] if i + 1 < len(args) and re.fullmatch(r"[A-Za-z_][\w.]{0,59}", args[i + 1]) else None
        if runs == "java" and a != "-jar" and args[i - 1] != "-jar":
            continue
        if a.startswith("-"):
            if not a.startswith("--") and any(c in a for c in ("c" if shell else _INLINE.get(runs, ""))):
                return None
            continue
        name = a.rsplit("/", 1)[-1]
        if (a.startswith("/") or name.endswith(_ENDS)) and _SCRIPT.fullmatch(name):
            return name
        return None
    return None


def program(proc: Path, comm: str) -> str:
    comm = "".join(c for c in comm if c.isprintable()).strip()[:40] or "(no name)"
    m = _RUNS.fullmatch(comm)
    if not m and comm != "MainThread":
        return comm
    try:
        args = [a.decode("utf-8", "replace") for a in (proc / "cmdline").read_bytes()[:4096].split(b"\0")]
    except OSError:
        return m[1] if m else comm
    runs = m or _RUNS.fullmatch(args[0].rsplit("/", 1)[-1])
    if not runs:
        return comm
    name = script(args, runs[1])
    return f"{name} ({runs[1]})" if name else runs[1]


def read_units(root: Path) -> dict[str, tuple[str, int, list[int] | None]]:
    """Control group -> (name, CPU time in microseconds, memory in bytes as [programs, files in memory, disk cache, all])."""
    out = {}
    for here, dirs, _files in os.walk(root):
        path = here[len(str(root)):] or "/"
        unit = unit_of(path) if path != "/" else None
        if not unit:
            continue
        dirs[:] = []                                    # its figures include everything below it
        try:
            cpu = int(re.search(r"^usage_usec (\d+)", Path(here, "cpu.stat").read_text(), re.M)[1])
        except (OSError, TypeError):
            continue                                    # it ended just now
        mem = None
        try:
            stat = dict(line.split() for line in Path(here, "memory.stat").read_text().splitlines())
            anon, shmem, active, idle = (int(stat.get(k, 0)) for k in ("anon", "shmem", "active_file", "inactive_file"))
            mem = [anon, shmem, active, max(0, int(Path(here, "memory.current").read_text()) - idle)]
        except (OSError, ValueError):
            pass
        out[path] = (unit[1], cpu, mem)
    return out


def total(root: Path) -> int:
    """CPU time of the whole system, in microseconds."""
    return int(re.search(r"^usage_usec (\d+)", (root / "cpu.stat").read_text(), re.M)[1])


class Reader:
    """Remembers the last reading, and adds up what was used since then."""

    def __init__(self, root: Path = ROOT, proc: Path = PROC):
        self.root, self.proc, self.part = root, proc, int(time.time())
        self.last: tuple | None = None
        self.names: dict[tuple, str] = {}
        self.slots: dict[int, dict] = {}

    def _programs(self) -> dict[tuple, tuple[str, str, int]]:
        """(pid, start time) -> (unit, program, CPU ticks). A pid is used again, a pid with its start time is not."""
        out, names = {}, {}
        for p in os.listdir(self.proc):
            if not p.isdigit():
                continue
            here = self.proc / p
            try:
                stat = (here / "stat").read_bytes().decode("utf-8", "replace")
                path = (here / "cgroup").read_text().strip().rsplit("0::", 1)[-1]
            except OSError:
                continue                                # it ended just now
            comm, f = stat[stat.index("(") + 1:stat.rindex(")")], stat[stat.rindex(")") + 2:].split()
            unit = unit_of(path)
            if unit is None and path != "/":
                continue
            key = (p, f[19], comm)
            if unit is None:
                name = comm.split("/")[0].split("-")[0][:40]        # kworker/0:1-events
            else:
                name = self.names.get(key) or program(here, comm)
            names[key] = name
            out[p, f[19]] = (unit[1] if unit else KERNEL, name, int(f[11]) + int(f[12]))
        self.names = names
        return out

    def read(self, now: float | None = None, clock: float | None = None) -> None:
        now, clock = now or time.time(), clock if clock is not None else time.monotonic()
        try:
            new = (clock, total(self.root), read_units(self.root), self._programs())
        except (OSError, TypeError) as exc:
            raise SourceUnavailable("this system has no unified cgroup hierarchy (cgroup v2), which counts what each service uses") from exc
        last, self.last = self.last, new
        if last is None or not 1 <= clock - last[0] <= SLOT:        # the first one, or the system was asleep
            return
        seconds = clock - last[0]
        limits = cgroup_usage(self.root, len(os.sched_getaffinity(0)), 1)
        threads = limits["threads"] if limits else psutil.cpu_count() or 1
        used, memory = {}, {}
        for path, (name, cpu, mem) in new[2].items():
            before = last[2].get(path)
            used[name] = used.get(name, 0) + (cpu - before[1] if before and before[1] <= cpu else cpu) / 1e6
            if mem:
                memory[name] = [a + b for a, b in zip(memory.get(name, (0, 0, 0, 0)), mem)]
        programs: dict[str, dict[str, float]] = {}
        for key, (unit, name, ticks) in new[3].items():
            if spent := max(0, ticks - (last[3][key][2] if key in last[3] else 0)) / TICK:
                x = programs.setdefault(unit, {})
                x[name] = x.get(name, 0) + spent
        if KERNEL in programs:
            used[KERNEL] = used.get(KERNEL, 0) + sum(programs[KERNEL].values())
        self._add(now, seconds, threads, max(0, new[1] - last[1]) / 1e6, used, memory, programs)

    def _add(self, now, seconds, threads, every, used, memory, programs) -> None:
        at = int((now - seconds / 2) // SLOT) * SLOT
        slot = self.slots.setdefault(at, {"at": at, "part": self.part, "n": 0, "s": 0.0, "all": 0.0, "units": {}, "high": None})
        slot["n"] += 1
        slot["s"] += seconds * threads
        slot["all"] += every
        units = slot["units"]
        for name in {*used, *memory}:
            if name not in units and len(units) >= MOST:
                continue
            u = units.setdefault(name, {"cpu": 0.0, "mem": [0, 0, 0, 0], "programs": {}})
            u["cpu"] += used.get(name, 0)
            u["mem"] = [a + b for a, b in zip(u["mem"], memory.get(name, (0, 0, 0, 0)))]
            for p, spent in programs.get(name, {}).items():
                p = p if p in u["programs"] or len(u["programs"]) < MOST else OTHER
                u["programs"][p] = u["programs"].get(p, 0) + spent
        share = 100 / (seconds * threads)
        if slot["high"] is None or every * share > slot["high"]["cpu"]:
            one = {u: {"cpu": c, "programs": programs.get(u, {})} for u, c in used.items()}
            slot["high"] = {"at": now, "cpu": every * share, "top": [[u, p, c * share] for u, p, c in ranked(one)[:3]]}
        for old in sorted(self.slots)[:-KEEP]:
            del self.slots[old]

    def data(self) -> dict:
        return {"slots": [short(self.slots[at]) for at in sorted(self.slots)]}


class ProgramsSource(Source):
    """Reads every `every` seconds, and hands over the sums once a minute."""
    name = "programs"
    interval = 60

    def __init__(self, every: int = 15):
        self.every = min(max(every, 5), 60)
        self.reader = Reader()
        self._task: asyncio.Task | None = None
        self._failed: Exception | None = None

    async def collect(self) -> dict:
        if self._task is None or self._task.done():
            await asyncio.to_thread(self.reader.read)               # here, so that a system without cgroup v2 says so
            self._task = asyncio.create_task(self._loop())
        if failed := self._failed:
            self._failed = None
            raise failed
        return self.reader.data()

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self.every)
            try:
                await asyncio.to_thread(self.reader.read)
            except Exception as exc:                                # said by the next collect(), and tried again
                self._failed = exc

    async def close(self) -> None:
        if self._task:
            self._task.cancel()
