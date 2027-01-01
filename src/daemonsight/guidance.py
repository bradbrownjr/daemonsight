"""The "What to do" steps of findings whose rule stores none.

A host's rules send a title, a detail and sometimes a command (`fix`), but no steps, and a host with an older version can't be
asked for them. So the steps are looked up by rule when a finding is shown. A finding that has steps of its own keeps them.

Sources, read 2026-12-31: Docker docs, "Port publishing" (127.0.0.1) and docker inspect; jail.conf(5) and fail2ban's own jail.conf
(change jail.local, not jail.conf); Caddy docs, "Global options", admin; wg-quick(8), PostUp and PostDown; Debian release notes,
"Upgrades"; journalctl(1); ss(8); CrowdSec docs, bouncers.
"""

from __future__ import annotations

from collections.abc import Callable

_LOG = "sudo journalctl -u daemonsight-collector -e"
_HUB_LOG = "On the hub, read its log: docker logs daemonsight, or sudo journalctl -u daemonsight-web -e"


def _container(key: str, title: str) -> tuple[str, ...]:
    first = f"Read its last lines: docker logs --tail 50 {key}"
    if "unhealthy" in title:
        return (first, f"See what the health check reports: docker inspect --format '{{{{json .State.Health}}}}' {key}", f"If the program hangs, restart it: docker restart {key}")
    if "restarting" in title:
        return (first, "The reason is usually in the last lines before each start: a wrong setting, a missing file or folder, or another service that isn't up yet",
                "If it began after an update, go back to the previous image tag until it is solved")
    return (first, f"If it ran out of memory, raise its limit. If not, correct what the log names, then start it: docker start {key}",
            "If you don't need it any more, remove the container")


def _disk(key: str, _title: str) -> tuple[str, ...]:
    return (f"See which folders are largest: sudo du -xh --max-depth=2 {key} | sort -h | tail -20",
            "See how much the system journal takes: journalctl --disk-usage. To cut it down: sudo journalctl --vacuum-size=500M",
            "If Docker runs here, see what it takes: docker system df", "If nothing can go, make the disk larger or move data to another one")


def _upgrade(_key: str, title: str) -> tuple[str, ...]:
    after = "Then check that your services and containers run, and that the Packages page has no errors"
    if title.startswith("Ubuntu"):
        return ("Make a backup or a snapshot you can go back to", "Install what is waiting: sudo apt update && sudo apt full-upgrade", "Start the upgrade: sudo do-release-upgrade", after)
    if title.startswith("Debian"):
        return ("Make a backup or a snapshot you can go back to", "Read the release notes, chapters 4 and 5: https://www.debian.org/releases/stable/releasenotes",
                "Go up one release at a time. Install what is waiting first, then change the release name in the files under /etc/apt",
                "Then: sudo apt update, sudo apt upgrade --without-new-pkgs, sudo apt full-upgrade, and restart", after)
    return ("Make a backup or a snapshot you can go back to", "Follow the upgrade steps in this system's own documentation", after)


_CONFIG = "/etc/daemonsight/config.toml"
_EXPOSED = (f"If it's meant to be public, accept this finding, or add the port to expected_public under [exposure] in {_CONFIG} on the host",
            "If only this machine needs it, set the program to listen on 127.0.0.1. For a container, publish it as 127.0.0.1:PORT:PORT",
            "If only your own network needs it, close the port in the firewall and reach it over your VPN", "See what listens now: sudo ss -ltnup")
_COLLECTOR = ("Read the reason in this finding: often a program isn't installed, isn't running, or the collector may not read a file", "Correct that, and restart the collector: sudo systemctl restart daemonsight-collector",
              f"If it stays, read the collector's log: {_LOG}")

STEPS: dict[str, tuple[str, ...] | Callable[[str, str], tuple[str, ...]]] = {
    "svc.failed": lambda key, _t: (f"See why: sudo journalctl -u {key} -e", f"When the cause is fixed: sudo systemctl restart {key}",
                                   f"If it was a one-off job and doesn't matter any more: sudo systemctl reset-failed {key}"),
    "ctr.down": _container,
    "sys.disk": _disk,
    "crypto.unread": lambda key, _t: ((_HUB_LOG,) if key == "check" else ("Read the reason in this finding, and see the Encryption card for what could be read",
                                      "For a site that gives no certificate: open it in a browser. If it is no longer used, take it out of Caddy", f"For the rest, read the collector's log: {_LOG}")),
    "sys.memory": ("See what uses the most: ps aux --sort=-rss | head", "If one program keeps growing, restart it and look for an update that fixes it",
                   "If everything is as it should be, add memory or move a service to another machine"),
    "expose.docker_bypass": lambda key, _t: ("If it's meant to be public, accept this finding", f"If not, publish it for this machine only, as 127.0.0.1:{key.split('/')[0]}:PORT, and recreate the container",
                                             "If other containers need it, put them on the same Docker network. They don't need a published port"),
    "expose.unexpected": _EXPOSED,
    "expose.forward_all": ("List the ports the other machine really needs", "Replace this rule with one for only those ports. If WireGuard adds it, the rule is in PostUp in /etc/wireguard",
                           "Load the new rules, then check that each forwarded service still answers from outside"),
    "firewall.default_accept": ("Write down what has to stay reachable, your SSH port first", "Keep a second SSH session open while you change anything, so a mistake can't lock you out",
                                "In the tool that manages this host's rules, allow loopback, established connections, ICMP and those ports. Then set the default for incoming traffic to drop",
                                "Try a new SSH sign-in before you close the old one"),
    "firewall.duplicate_rules": ("See which rules are there twice: sudo iptables-save | grep '^-A' | sort | uniq -d",
                                 "Find what adds them. For WireGuard, look in /etc/wireguard: each rule PostUp adds needs a line in PostDown that removes it",
                                 "Remove the extra ones, or restart the host once the script is corrected. Duplicates don't change what is allowed"),
    "route.upstream_down": ("Start the program the site points to, or read why it stopped", "If it uses another port now, correct the address in the Caddyfile and reload Caddy",
                            "If the site isn't used any more, remove it from the Caddyfile"),
    "route.upstream_failing": ("Read the log of the program behind this address for the same time", "If it answers slowly, check the load on its machine",
                               "If the address is no longer used, remove it from the Caddyfile"),
    "jail.uncovered": ("If it writes failed sign-ins to a log, add a jail for it in /etc/fail2ban/jail.local. The filters that come with fail2ban are in /etc/fail2ban/filter.d",
                       "Load it: sudo fail2ban-client reload. Then check it: sudo fail2ban-client status",
                       f"If a jail covers it already, name it under [exposure.jail_covers] in {_CONFIG} on the host",
                       "If it has no sign-in, or only accepts keys, accept this finding with a note"),
    "jail.log_missing": ("If the program now writes to the journal, set backend = systemd for this jail in /etc/fail2ban/jail.local",
                         "If the log file moved, correct logpath there", "If the program is gone, set enabled = false for the jail", "Then: sudo fail2ban-client reload"),
    "caddy.admin_tcp": ("Check what else uses the address first, such as a deploy script", "In the global options at the top of the Caddyfile, add: admin unix//run/caddy/admin.sock",
                        f"Set caddy_admin under [collector] in {_CONFIG} to the same address",
                        "Restart Caddy, then the collector. Restarting Caddy interrupts open connections for a moment",
                        "If only you have accounts on this host, you can accept this finding instead"),
    "os.lts": _upgrade, "os.eol": _upgrade,
    "ban.home_unlisted": ("Open /etc/fail2ban/jail.local and add the ignoreip line from this finding under [DEFAULT]", "If a jail has its own ignoreip line, add your address there too",
                          "Load it: sudo fail2ban-client reload"),
    "ban.no_bouncer": ("See which bouncers are registered: sudo cscli bouncers list", "Install the firewall bouncer from CrowdSec's repository, for example crowdsec-firewall-bouncer-nftables",
                       "Check that its last pull is recent: sudo cscli bouncers list"),
    "ban.unread": ("Try what the collector runs: sudo cscli decisions list", "If that fails too, see if CrowdSec runs: systemctl status crowdsec", f"If it works, read the collector's log: {_LOG}"),
    "access.unread": ("Read the reason in this finding", f"On the host, read the collector's log: {_LOG}", "If the host has an older version than the hub, update it on the Hosts page"),
    "log.unread": ("Read the reason in this finding: usually the collector may not open a folder", f"On the host, read the collector's log: {_LOG}"),
    "collector.source": _COLLECTOR,
    "host.checks": (_HUB_LOG, "If it names an error in DaemonSight, report it with that part of the log"),
    "host.clock_skew": ("See if the clock is kept in time: timedatectl", "If NTP is off: sudo timedatectl set-ntp true", "In a container or LXC, the clock is the host machine's: correct it there"),
    "host.silent": ("If the machine is off on purpose, nothing. It uploads again when it is back", f"If it is on, read the collector's log there: {_LOG}",
                    "Check that it reaches the hub's upload address, and that the host's token wasn't revoked"),
    "github.repo": ("Open the Alerts page, which lists every package", "Fix the most urgent ones first. The others get a finding as those close"),
}


def steps(rule: str, key: str, title: str) -> list[str]:
    """The steps for a finding that has none of its own. Empty when its command or its text says all there is."""
    got = STEPS.get(rule, ())
    return list(got(key, title) if callable(got) else got)
