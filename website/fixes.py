"""The "Fix common problems" pages: which problem is on which page.

What a problem means and what to do about it is not written here. It comes from the app (daemonsight.logs.guide and
daemonsight.guidance), so the site and the app say the same. tests/test_website.py fails when the app explains something
that no page has. The lines are made up; the addresses are private or for documentation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Line:
    """A problem in a log: its heading here, the program, and a line as it writes them."""
    title: str
    app: str
    raw: str


@dataclass(frozen=True)
class Finding:
    """A problem DaemonSight finds by itself: its heading here, the rule, an example of its key and title, and what it is."""
    title: str
    rule: str
    key: str
    shown: str
    what: str


@dataclass(frozen=True)
class Page:
    slug: str
    title: str
    summary: str
    cases: tuple = field(default=())


def _caddy(msg: str, status: int = 502) -> str:
    return json.dumps({"level": "error", "msg": msg, "request": {"client_ip": "192.168.1.23", "method": "GET", "host": "shop.example.com", "uri": "/"}, "status": status})


PAGES = (
    Page("site-error", "A site answers 502, 503 or 504", "The proxy is up, and the program behind it isn't answering. The reason is in the log line.", (
        Line("502: nothing accepts the connection", "caddy", _caddy("dial tcp 192.168.1.20:8080: connect: connection refused")),
        Line("502: the name can't be found", "caddy", _caddy("dial tcp: lookup shop on 127.0.0.11:53: no such host")),
        Line("502 or 504: no reply from the machine", "caddy", _caddy("dial tcp 192.168.1.20:8080: i/o timeout", 504)),
        Line("502: the program speaks HTTP, Caddy speaks HTTPS", "caddy", _caddy("http: server gave HTTP response to HTTPS client")),
        Line("502: Caddy doesn't trust the program's certificate", "caddy", _caddy("tls: failed to verify certificate: x509: certificate signed by unknown authority")),
        Line("502: the encrypted connection ends early", "caddy", _caddy("remote error: tls: internal error")),
        Line("502: the program hangs up", "caddy", _caddy("EOF")),
        Line("502: no reason in the line", "caddy", _caddy("handled request")),
        Line("503: nothing is available", "caddy", _caddy("handled request", 503)),
        Line("504: the program takes too long", "caddy", _caddy("handled request", 504)),
        Line("500: the program failed", "caddy", _caddy("handled request", 500)),
        Finding("Nothing listens where the site points", "route.upstream_down", "shop.example.com 127.0.0.1:8080", "shop.example.com: nothing listens on 127.0.0.1:8080",
                "Caddy on this host sends the site to an address where no program listens. Visitors get a 502."),
        Finding("Requests to the program keep failing", "route.upstream_failing", "192.168.1.20:8080", "Upstream 192.168.1.20:8080 is failing",
                "Caddy counted failed requests to this address in the last few moments."))),
    Page("service-failed", "A service failed or won't start", "systemd says which service it was. The service's own log says why.", (
        Line("A service ended with an error", "systemd", "shop.service: Failed with result 'exit-code'."),
        Line("A service stopped by itself", "systemd", "shop.service: Main process exited, code=exited, status=1/FAILURE"),
        Line("A service didn't start", "systemd", "Failed to start shop.service - The shop."),
        Line("A service crashed or was killed", "systemd", "shop.service: Failed with result 'signal'."),
        Line("A service took too long to start or stop", "systemd", "shop.service: Failed with result 'timeout'."),
        Line("A service was started too often", "systemd", "shop.service: Failed with result 'start-limit-hit'."),
        Line("A service ran out of memory", "systemd", "shop.service: Failed with result 'oom-kill'."),
        Finding("A service is in the failed state", "svc.failed", "shop.service", "shop.service failed", "systemd lists the service as failed. It stays that way until it starts again or you reset it."))),
    Page("container-down", "A container is down, restarting or unhealthy", "Its last log lines nearly always have the reason.", (
        Finding("A container stopped", "ctr.down", "shop", "Container shop is down", "The container was running and isn't any more."),
        Finding("A container keeps restarting", "ctr.down", "shop", "Container shop keeps restarting", "Docker starts it again each time it ends, and it doesn't stay up."),
        Finding("A container is unhealthy", "ctr.down", "shop", "Container shop is unhealthy", "The container runs, and its own health check fails."),
        Line("The kernel refuses a mount in a container", "kernel", "Mount too revealing"))),
    Page("disk", "A disk is full or reports errors", "A full disk stops databases and logs. Read errors can be the start of a failing disk.", (
        Finding("A disk is nearly full", "sys.disk", "/var", "Disk /var is 91% full", "The disk is over the limit you set. Many programs stop working when nothing is left."),
        Line("The kernel can't read or write a disk", "kernel", "I/O error, dev sdc, sector 81234 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2"))),
    Page("memory", "Memory runs out", "The kernel stops a program to save the rest. The one it stops isn't always the cause.", (
        Line("The machine ran out of memory", "kernel", "Out of memory: Killed process 4321 (java) total-vm:8123456kB, anon-rss:4123456kB, file-rss:0kB"),
        Line("A container reached its own limit", "kernel", "Memory cgroup out of memory: Killed process 4321 (node) total-vm:1923456kB, anon-rss:523456kB"),
        Finding("Memory stays nearly full", "sys.memory", "mem", "Memory has averaged 93% for 10 minutes", "Memory has been over the limit for a while, so this is not a short peak."))),
    Page("sign-ins", "Failed sign-ins and SSH noise", "Most of it is scanners trying every address on the internet. This is how to tell the rest apart.", (
        Line("Something connects to SSH and leaves", "sshd", "error: kex_exchange_identification: Connection closed by remote host"),
        Line("Too many tries on one connection", "sshd", "error: maximum authentication attempts exceeded for root from 203.0.113.9 port 4022 ssh2 [preauth]"),
        Line("A script runs sudo and needs a password", "sudo", "backup : a password is required ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/smartctl -a /dev/sda"),
        Line("A wrong password for sudo", "sudo", "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"),
        Line("An account that may not use sudo", "sudo", "bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update"),
        Finding("A public service has no fail2ban jail", "jail.uncovered", "shop", "shop is public with no fail2ban jail", "The internet can reach this service, and nothing bans an address that keeps guessing passwords."),
        Finding("A jail watches a file that isn't there", "jail.log_missing", "shop /var/log/shop.log", "Jail shop watches a missing file", "The jail reads a log file that doesn't exist, so it can't ban anyone."))),
    Page("bans", "Bans that don't work, or that lock you out", "What fail2ban and CrowdSec need to block the right addresses.", (
        Finding("Your own address isn't protected", "ban.home_unlisted", "fail2ban", "fail2ban could ban your home address", "Jails on this host don't have your home address on their ignore list. A few wrong passwords from home would lock you out."),
        Finding("CrowdSec blocks nothing", "ban.no_bouncer", "crowdsec", "CrowdSec has no bouncer, so it blocks nothing", "CrowdSec decides who to ban. A bouncer does the blocking, and there is none, or it stopped asking for the list."),
        Finding("CrowdSec's bans can't be read", "ban.unread", "crowdsec-list", "Can't read CrowdSec's bans and bouncers", "DaemonSight couldn't ask CrowdSec for its list, so it can't say whether bans work."))),
    Page("certificates", "Certificate errors", "Someone opened a web page and turned its certificate down.", (
        Line("The certificate has expired", "lighttpd", "(mod_openssl.c.3277) SSL: 1 error:0A000415:SSL routines::ssl/tls alert certificate expired (192.168.1.23)"),
        Line("The certificate isn't trusted", "lighttpd", "(mod_openssl.c.3277) SSL: 1 error:0A000416:SSL routines::ssl/tls alert certificate unknown (192.168.1.23)"),
        Finding("A site's encryption can't be read", "crypto.unread", "read", "Can't check all encryption here", "DaemonSight couldn't read which encryption a site, SSH or a VPN uses, so it can't say whether it has to be replaced."))),
    Page("network", "Addresses and devices on your network", "Messages from the DHCP server and from checks that ping your devices.", (
        Line("A reserved address is also given out", "dhcpd", "Dynamic and static leases present for 192.168.1.20."),
        Line("One device has two addresses", "dhcpd", "uid lease 192.168.1.57 for client 00:00:5e:00:53:01 is duplicate on 192.168.1.0/24"),
        Line("A device doesn't answer a ping", "monit", "'nas' Ping response for 192.168.1.30 1/3 timed out -- no response within 5 seconds"))),
    Page("open-ports", "A port is open to the internet", "What to close, what to move behind your VPN, and what to leave open on purpose.", (
        Finding("A port you didn't expect", "expose.unexpected", "8080/tcp", "Port 8080/tcp is reachable from the internet", "A program listens on a public address, the firewall lets it through, and it isn't on your list of public ports."),
        Finding("Docker goes around the firewall", "expose.docker_bypass", "8080/tcp", "Port 8080/tcp is published on all interfaces",
                "Docker sends published ports to the container before the host's own firewall rules apply, so those rules don't block it."),
        Finding("A forward passes on every port", "expose.forward_all", "ip tcp 10.8.0.2", "TCP forward to 10.8.0.2 relies on the provider firewall",
                "One rule sends a wide range of ports to another machine. Only your provider's firewall decides which of them the internet reaches."),
        Finding("The firewall accepts by default", "firewall.default_accept", "ip", "IPv4 input accepts all traffic by default", "No rule drops incoming traffic, so every port a program listens on can be reached."),
        Finding("Firewall rules are there twice", "firewall.duplicate_rules", "dups", "6 firewall rules are duplicates", "A script adds the same rules each time it runs. It doesn't change what is allowed, and it makes the list hard to read."),
        Finding("Caddy's admin address is open to local programs", "caddy.admin_tcp", "admin", "Caddy's admin API listens on TCP", "Any program or account on this host can change Caddy's settings through it."))),
    Page("updates", "Old releases and vulnerable packages", "What to do before a release stops getting security updates, or after it has.", (
        Finding("Debian is out of support", "os.eol", "os", "Debian 11 (bullseye) no longer gets security updates", "New holes in this release aren't fixed any more. The way out is a newer release."),
        Finding("Ubuntu is out of support", "os.eol", "os", "Ubuntu 20.04 LTS no longer gets security updates", "New holes in this release aren't fixed any more. The way out is a newer release."),
        Finding("A release is on extended support", "os.lts", "os", "Debian 12 (bookworm) is on LTS until 2028-06-30", "It still gets security fixes, for fewer packages and until the date shown. Plan the upgrade."),
        Finding("Too many GitHub alerts to list", "github.repo", "(limit)", "12 packages with alerts have no finding", "Dependabot has alerts for more packages than DaemonSight turns into findings. It opens the most urgent ones, and the Alerts page has them all."))),
    Page("daemonsight", "Something is wrong with DaemonSight itself", "A host that went quiet, a clock that is off, or a source that can't be read.", (
        Finding("A host stopped reporting", "host.silent", "silent", "Stopped reporting", "The host hasn't sent anything to the hub for a while, so what its pages show is old."),
        Finding("A host's clock is off", "host.clock_skew", "clock", "Clock is off", "The host's clock and the hub's differ by more than five minutes, so times on its pages may be wrong."),
        Finding("The collector can't read something", "collector.source", "docker", "Collector cannot read docker", "One of the things the collector reads gave an error. The rest is still up to date."),
        Finding("Access can't be checked", "access.unread", "read", "Can't read who has access here", "The keys, accounts or sudo rules of this host couldn't be read, so a change there could be missed."),
        Finding("Log files can't be checked", "log.unread", "read", "Some log files can't be checked", "The size of some log files couldn't be read, so one that keeps growing could be missed."),
        Finding("Checks of a host failed", "host.checks", "check", "Some checks of this host failed", "The hub ran into an error while it checked what this host sent."))),
)
