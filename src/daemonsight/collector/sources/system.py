"""CPU, memory, disk and network from psutil (https://psutil.io/).

psutil reads /proc, and in a container /proc shows the whole server unless something like lxcfs replaces it. So in a container
the CPU and memory come from its cgroup, which counts what the container itself uses:
https://docs.kernel.org/admin-guide/cgroup-v2.html (cpu.stat, cpu.max, memory.current, memory.max, memory.stat).
"""

from __future__ import annotations

import asyncio
import os
import platform
import time
from pathlib import Path

import psutil

from ... import distro
from ...usage import CONTAINERS
from . import Source

# Filesystems that hold real data. Everything else (tmpfs, overlay, squashfs
# snaps, container layers) is skipped.
REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "vfat", "exfat", "ntfs", "fuseblk"}
SKIP_NICS_PREFIX = ("lo", "veth", "docker", "br-", "virbr")
CGROUP = Path("/sys/fs/cgroup")      # in a container this is the container's own group


def read_os_release() -> dict[str, str]:
    try:
        with open("/etc/os-release") as fh:
            return distro.parse_os_release(fh.read())
    except OSError:
        return {}


def os_name() -> str:
    return read_os_release().get("PRETTY_NAME") or platform.system()


async def detect_virt() -> str | None:
    try:
        proc = await asyncio.create_subprocess_exec(
            "systemd-detect-virt", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
        )
        out, _ = await proc.communicate()
    except FileNotFoundError:
        return None
    value = out.decode().strip()
    return None if value in ("", "none") else value


def cgroup_usage(root: Path, threads: int, memory: int) -> dict | None:
    """What this container has used: {"cpu_usec", "threads", "used", "total"}. None without cgroup v2, or in the root group,
    which has no memory.current. Memory leaves out the file cache that can be dropped at once (inactive_file), as `docker stats`
    does. The limits are the container's own where it can see them; a limit set one level up is not visible here."""
    def read(name: str) -> str:
        return (root / name).read_text().strip()

    def flat(name: str) -> dict[str, int]:
        return {k: int(v) for k, v in (line.split() for line in read(name).splitlines())}
    try:
        used = int(read("memory.current"))
        used -= min(used, flat("memory.stat").get("inactive_file", 0))
        cpu = flat("cpu.stat")["usage_usec"]
        limit = read("memory.max")
        quota, period = read("cpu.max").split()
    except (OSError, ValueError, KeyError):
        return None
    share = min(threads, int(quota) / int(period)) if quota != "max" else threads
    return {"cpu_usec": cpu, "threads": share, "used": used, "total": memory if limit == "max" else min(memory, int(limit))}


class SystemSource(Source):
    name = "system"

    def __init__(self, interval: int = 15):
        self.interval = interval
        self._virt: str | None | bool = False
        self._last_net: tuple[float, dict] | None = None
        self._last_cpu: tuple[float, int] | None = None      # a container: when, and the CPU time it had used
        self._started = False
        psutil.cpu_percent(interval=None)  # first call primes the counter and returns 0.0

    async def collect(self) -> dict:
        if self._virt is False:
            self._virt = await detect_virt()
        now = time.time()
        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()

        disks = []
        seen_devices = set()
        for part in psutil.disk_partitions(all=False):
            if part.fstype not in REAL_FS or part.device in seen_devices:
                continue
            seen_devices.add(part.device)
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            disks.append({
                "mount": part.mountpoint, "device": part.device, "fstype": part.fstype,
                "total": usage.total, "used": usage.used, "percent": usage.percent,
            })
        if not any(d["mount"] == "/" for d in disks):
            # Containers often mount / from an overlay or zfs dataset psutil filters out.
            try:
                usage = psutil.disk_usage("/")
                disks.insert(0, {"mount": "/", "device": None, "fstype": None,
                                 "total": usage.total, "used": usage.used, "percent": usage.percent})
            except OSError:
                pass

        counters = psutil.net_io_counters(pernic=True)
        nics = {}
        if self._last_net:
            last_ts, last = self._last_net
            span = max(now - last_ts, 0.001)
            for nic, c in counters.items():
                if nic.startswith(SKIP_NICS_PREFIX) or nic not in last:
                    continue
                rx = max(c.bytes_recv - last[nic].bytes_recv, 0) * 8 / span
                tx = max(c.bytes_sent - last[nic].bytes_sent, 0) * 8 / span
                nics[nic] = {"rx_bps": rx, "tx_bps": tx}
        self._last_net = (now, counters)

        cpu = {"percent": psutil.cpu_percent(interval=None), "count": psutil.cpu_count(), "load": os.getloadavg()}
        memory = {"total": vm.total, "available": vm.available, "percent": vm.percent, "swap_total": swap.total, "swap_used": swap.used}
        own = cgroup_usage(CGROUP, len(os.sched_getaffinity(0)), vm.total) if self._virt in CONTAINERS else None
        extra = {}
        if own:
            extra = {"own": True, "server": {"cpu": cpu["percent"], "memory": vm.percent, "total": vm.total}}
            at = time.monotonic()
            if self._last_cpu is None:             # the first reading: half a second is enough for a figure
                self._last_cpu = (at, own["cpu_usec"])
                await asyncio.sleep(.5)
                own, at = cgroup_usage(CGROUP, len(os.sched_getaffinity(0)), vm.total) or own, time.monotonic()
            span, spent = at - self._last_cpu[0], own["cpu_usec"] - self._last_cpu[1]
            self._last_cpu = (at, own["cpu_usec"])
            # The load average counts the whole server's processes, so it says nothing about this container.
            cpu = {"percent": round(min(100.0, max(0.0, spent / 1e4 / max(span, .001) / own["threads"])), 1),
                   "count": max(1, round(own["threads"])), "load": []}
            memory |= {"total": own["total"], "available": max(0, own["total"] - own["used"]),
                       "percent": round(min(100.0, own["used"] * 100 / own["total"]), 1)}

        # The first reading covers only the moment since the collector started, when every source runs for the first time. It would
        # stand in the history as a peak of the system, at each restart of the collector.
        if not self._started:
            cpu["brief"] = self._started = True

        osr = read_os_release()
        return {
            "os": osr.get("PRETTY_NAME") or platform.system(),
            **distro.os_ident(osr),
            "kernel": platform.release(),
            "virt": self._virt,
            "boot_time": psutil.boot_time(),
            "cpu": cpu,
            "memory": memory,
            **extra,
            "disks": disks,
            "net": nics,
        }

    def metrics(self, data: dict) -> dict[str, float]:
        out = {"mem.percent": data["memory"]["percent"]}
        if not data["cpu"].get("brief"):
            out["cpu.percent"] = data["cpu"]["percent"]
        if data.get("own") and data["memory"]["total"] >= data["server"]["total"]:
            out["server.mem.percent"] = data["server"]["memory"]      # no limit of its own: it can use all the server has
        for d in data["disks"]:
            out[f"disk.{d['mount']}.percent"] = d["percent"]
        for nic, rates in data["net"].items():
            out[f"net.{nic}.rx_bps"] = rates["rx_bps"]
            out[f"net.{nic}.tx_bps"] = rates["tx_bps"]
        return out
