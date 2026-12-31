"""What a problem in the logs means and what to do about it.

Each entry was written from the program's own source or documentation, which it links to. A message that isn't here gets no
explanation, only a web search: a wrong explanation is worse than none. The entries are matched against the text that
`counts.problem` makes of a line, so numbers are "#" and addresses on the internet are "an outside address".

Read on 2026-12-30 and 31:
- HTTP status codes: RFC 9110, sections 15.6.1 to 15.6.5. TLS alerts: RFC 8446, section 6.2
- Caddy: modules/caddyhttp/reverseproxy/reverseproxy.go (statusError: 502, or 504 when the dial or the answer timed out; 503 with
  "no upstreams available"), and the reverse_proxy page. The causes are texts of Go's net and net/http packages
- ISC DHCP: server/dhcp.c, find_lease(). Where reservations belong: OPNsense manual, "DHCP", Reservations
- OpenSSH: kex.c (kex_exchange_identification, kex_protocol_error), auth.c (auth_maxtries_exceeded), ssh_config(5), sshd_config(5)
- Linux: fs/namespace.c (mount_too_revealing), mm/oom_kill.c (__oom_kill_process), block/blk-mq.c (blk_print_req_error)
- sudo: sudoers(5), "Denied command log entries". systemd: systemd.exec(5), $SERVICE_RESULT. Monit: manual, "Network ping test"
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlencode

RFC, CADDY = "https://www.rfc-editor.org/rfc/rfc9110.html#name-", "https://caddyserver.com/docs/caddyfile/directives/reverse_proxy"
HTTP = {500: ("500-internal-server-error", "15.6.1"), 502: ("502-bad-gateway", "15.6.3"), 503: ("503-service-unavailable", "15.6.4"), 504: ("504-gateway-timeout", "15.6.5")}

_ANSWERED = re.compile(r"^(\S+) answered (5\d\d)\b")
_DIAL = re.compile(r"\bdial (?:tcp|udp)[46]? (\[[0-9a-fA-F:]+\]|[0-9.]+):(\d+)")
_LOOKUP = re.compile(r"\blookup (\S+?)(?: on \S+)?: (?:no such host|server misbehaving)")
_WORD = re.compile(r"[A-Za-z][A-Za-z_-]{1,30}")
_ACCOUNT = re.compile(r"\b(user|account|login|by|for|as|from|host)\s+(?!user\b|account\b|an?\b|the\b|invalid\b|unknown\b)\S+", re.I)


def _help(what: str, steps: Iterable[str], source: str, url: str) -> dict:
    return {"what": what, "steps": list(steps), "source": source, "url": url}


# --- a site behind Caddy ----------------------------------------------------------------------------------------------------------

def _site(m, detail: str, names: dict) -> dict:
    site, status = m[1], int(m[2])
    part = HTTP.get(status)
    source = (f"RFC 9110, section {part[1]}", RFC + part[0]) if part else ("RFC 9110, section 15.6", RFC + "server-error-5xx")
    proxy = ("Caddy, reverse_proxy", CADDY)
    d = _DIAL.search(detail)
    ip, port = (d[1].strip("[]"), d[2]) if d else ("", "")
    name = (names.get(ip) or {}).get("name") if ip else ""
    at = (f"{name} ({d[1]}:{port})" if name else f"{d[1]}:{port}") if d else "the program behind it"
    there = name or ip or "the machine the program runs on"
    if status == 502 and "connection refused" in detail:
        return _help(f"Caddy sent the request on to {at}, and nothing there accepted the connection. The program is stopped, or it uses another port.", (
            f"On {there}, see if the program runs. docker ps -a also lists stopped containers",
            f"See if anything uses the port, as root: ss -ltnp 'sport = :{port}'" if port else "See if anything uses its port, as root: ss -ltnp",
            f"If the program uses another port now, change it for {site} in Caddy",
            f"If you don't use the program any more, remove {site} from Caddy"), *source)
    if lost := _LOOKUP.search(detail):
        return _help(f"Caddy couldn't find an address for {lost[1]}, the name it was told to send {site} to.", (
            f"Check the name for {site} in Caddy for a typing error",
            f"On the machine Caddy runs on, look the name up: getent hosts {lost[1]}",
            "A container's name only works from another container on the same Docker network"), *proxy)
    if d and any(x in detail for x in ("no route to host", "host is down", "network is unreachable", "i/o timeout")):
        return _help(f"Caddy got no reply from {at}. The machine is off, has another address now, or a firewall drops the connection.", (
            f"See if {there} answers: ping {ip}",
            "If it has another address now, give it a DHCP reservation and correct the address in Caddy",
            f"If it answers, check that its firewall lets the Caddy machine reach port {port}"), *proxy)
    if "gave HTTP response to HTTPS client" in detail:
        return _help("Caddy uses HTTPS to talk to the program, and the program answers with plain HTTP.", (
            f"In Caddy, turn off TLS for the upstream of {site}, or use an http:// address",), *proxy)
    if "x509:" in detail:
        return _help("The program behind the site uses HTTPS with a certificate Caddy doesn't trust.", (
            f"If the program also offers plain HTTP on your own network, use that for {site}",
            "Or give the program a certificate Caddy trusts, or add its CA to the upstream's trusted CAs in Caddy"), *proxy)
    if "tls:" in detail:
        return _help("The program behind the site ended the encrypted connection while it was being set up. The fault is reported on its side, not by Caddy.", (
            "Read the program's own log for the same time",
            "Check that it knows the host name Caddy asks for. Before version 2.11, Caddy sends the site's own name unless told otherwise"),
            "RFC 8446, section 6.2", "https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2")
    if status == 502 and re.search(r"\bEOF\b|connection reset by peer", detail):
        return _help("The program behind the site took the request and closed the connection without a full answer. It may have crashed or restarted.", (
            "Read the program's own log for the same time", "If it only happens while the program restarts or updates, nothing needs doing"), *source)
    if status == 502:
        return _help(f"Caddy couldn't get a valid answer for {site} from the program behind it.", (
            "Choose this problem and read the lines around it: Caddy writes the reason in a second line", "Check that the program runs"), *source)
    if status == 503:
        return _help(f"{site} can't take requests at the moment. When Caddy itself says so, none of the addresses it was given is available.", (
            "Check that the program behind the site runs", "If the program sent the 503, it is overloaded or in maintenance. Its own log says which"), *source)
    if status == 504:
        return _help(f"The program behind {site} took too long to answer.", (
            "Check the load on the machine it runs on, and the program's own log",
            "If a request there is meant to take long, raise the timeout in Caddy"), *source)
    return _help(f"{site} failed while it worked on a request. The fault is in the program behind the site, and Caddy only passed the answer on.", (
        "Read the program's own log for the same time", "If it began after an update, check that program's release notes"), *source)


# --- the other programs -----------------------------------------------------------------------------------------------------------

DHCP_DOC = ("OPNsense manual, DHCP reservations", "https://docs.opnsense.org/manual/dhcp.html#reservations")
SSH_SOURCE = ("OpenSSH, kex.c", "https://github.com/openssh/openssh-portable/blob/master/kex.c")
RESULTS = {"exit-code": "the program ended with an error", "signal": "the program was stopped by a signal, for example because it crashed or was killed",
           "core-dump": "the program crashed", "timeout": "it took too long to start, stop or reload", "watchdog": "it stopped answering systemd's checks",
           "oom-kill": "the kernel stopped it because memory ran out", "start-limit-hit": "it was started too many times in a short time, so systemd gave up",
           "protocol": "it didn't report to systemd the way its unit file says it does", "resources": "systemd couldn't get what it needs to start it"}


def _who(names: dict, ip: str) -> str:
    name = (names.get(ip) or {}).get("name")
    return f"{name} ({ip})" if name else ip


def _dhcp_both(m, _detail: str, names: dict) -> dict:
    ip = next((g for g in m.groups() if g), "")
    return _help(f"{f'{_who(names, ip)} has' if ip else 'An address has'} a DHCP reservation, and the address is also in the range given out to every device. "
                 "Another device could get it while this one is off.", (
                     "On OPNsense, open Services > ISC DHCPv4 and the network. Compare Range with the list DHCP Static Mappings at the bottom",
                     "Change the range so that no reserved address is in it. Or give the reservations addresses outside the range",
                     "Save, and apply the changes"), *DHCP_DOC)


def _dhcp_double(m, _detail: str, names: dict) -> dict:
    return _help(f"The DHCP server has two addresses on its list for one device. It gives the device the other one, not {m[1]}.", (
        "Nothing, if it is only logged now and then",
        "If it keeps coming back for a device with a reservation, check that the reserved address is outside the range given out to every device"), *DHCP_DOC)


def _ssh_noise(_m, _detail: str, _names: dict) -> dict:
    return _help("Something connected to SSH and left, or sent something other than SSH, before it tried to sign in. On a server on the internet these are usually scanners.", (
        "Nothing, if this server's SSH is reachable from the internet. Nobody got in",
        "If only your own network can reach it, look for a monitor that tests the port",
        "To see fewer of these, let only the addresses you use reach the SSH port"), *SSH_SOURCE)


def _ssh_tries(_m, _detail: str, _names: dict) -> dict:
    return _help("Someone used up the sign-in attempts of one connection (MaxAuthTries), so the server ended it.", (
        "If it wasn't you, check that fail2ban or CrowdSec watches SSH on this server",
        "If it was you, your SSH client offers too many keys. Set IdentitiesOnly yes and the right IdentityFile for this server in ~/.ssh/config"),
        "sshd_config(5), MaxAuthTries", "https://man.openbsd.org/sshd_config#MaxAuthTries")


def _mount(_m, _detail: str, _names: dict) -> dict:
    return _help("The kernel refused a new mount of /proc or /sys, because it would show files that are hidden from the program that asked. "
                 "This happens when a program in a container starts a container or sandbox of its own.", (
                     "Nothing, if all your containers work. The refusal is a protection",
                     "To find the container, choose this problem to see the times, and compare them with your scheduled jobs and container starts",
                     "If one doesn't work because of it, look for a sandbox setting in its documentation before you give it more rights"),
                 "Red Hat, new mounts of /proc or /sys", "https://access.redhat.com/solutions/3744111")


def _oom(m, _detail: str, _names: dict) -> dict:
    group = m[1].lower().startswith("memory cgroup")
    return _help(f"The kernel stopped {m[2] or 'a program'} because "
                 + ("its container or service reached its own memory limit." if group else "the machine ran out of memory."), (
                     ("See which container it was: docker ps -a, then docker inspect with its name and look for OOMKilled",
                      "Raise its memory limit, or find out why it needs more than before") if group else
                     ("See what uses the most memory now: ps aux --sort=-rss | head",
                      "The program that was stopped is not always the cause. Look for one that keeps growing",
                      "Give the biggest one a memory limit, move something to another machine, or add memory")),
                 "Linux, mm/oom_kill.c", "https://github.com/torvalds/linux/blob/master/mm/oom_kill.c")


def _disk(m, _detail: str, _names: dict) -> dict:
    return _help(f"The kernel couldn't read from or write to {m[1]}. The cause is the disk, its cable or its controller.", (
        "Check that your backup of this disk is recent before anything else",
        f"Read the disk's own report, as root: smartctl -a /dev/{m[1]}",
        "If the report shows no problem, check the cable and the power connector",
        "If the errors return, replace the disk"), "Linux, block/blk-mq.c", "https://github.com/torvalds/linux/blob/master/block/blk-mq.c")


def _sudo(m, _detail: str, _names: dict) -> dict:
    who, why, doc = m[1], m[2], ("sudoers(5), denied commands", "https://www.sudo.ws/docs/man/sudoers.man/#Denied_command_log_entries")
    if why.startswith("a password is required"):
        return _help(f"A script or program of {who} ran sudo -n, which never asks for a password, and this command needs one.", (
            "Find what ran it: the command is in the line. Often it is a scheduled job or a monitoring script",
            f"If it should work, allow only that command without a password: sudo visudo -f /etc/sudoers.d/{who if re.fullmatch(r'[a-z0-9_-]+', who) else 'NAME'}",
            "If nothing depends on it, leave it. The command wasn't run"), *doc)
    if "incorrect password" in why:
        return _help(f"{who} typed a wrong password for sudo.", ("If that was you, nothing", f"If it wasn't, change the password of {who} and check who signed in at that time"), *doc)
    return _help(f"{who} may not run this command with sudo, so it wasn't run.", (
        f"If you don't know what tried it, check who signed in as {who} at that time", "If it should be allowed, add only that command with sudo visudo"), *doc)


def _unit(m, _detail: str, _names: dict) -> dict:
    unit, result = m["unit"], m.groupdict().get("result") or ""
    why = RESULTS.get(result)
    return _help(f"{unit} failed: {why}." if why else f"{unit} didn't start, or stopped with an error.", (
        f"See why: sudo journalctl -u {unit} -e", f"See its state now: systemctl status {unit}", f"When the cause is fixed: sudo systemctl restart {unit}"),
        "systemd.exec(5), $SERVICE_RESULT", "https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#%24SERVICE_RESULT")


def _ping(m, _detail: str, names: dict) -> dict:
    return _help(f"Monit sent a ping to {_who(names, m[1])} and got no reply in time.", (
        "Nothing, if it happens now and then: Monit tries again, and one lost ping is no outage",
        f"If it keeps happening, check that the device is on and its network connection is good: ping {m[1]}",
        "If the device is gone, remove the check from Monit"), "Monit manual, network ping test", "https://mmonit.com/monit/documentation/monit.html#NETWORK-PING-TEST")


def _expired(_m, _detail: str, _names: dict) -> dict:
    return _help("A browser or program opened this web page over HTTPS and says its certificate has expired.", (
        "See the date, with this page's address and port: openssl s_client -connect ADDRESS:PORT </dev/null | openssl x509 -noout -dates",
        "On OPNsense, choose another certificate under System > Settings > Administration, or make a new one under System > Trust > Certificates",
        "Programs that were told to trust the old certificate, DaemonSight included, have to be told about the new one"),
        "RFC 8446, section 6.2", "https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2")


def _cert(_m, _detail: str, _names: dict) -> dict:
    return _help("A browser or program opened this web page over HTTPS and doesn't trust its certificate.", (
        "If it was your browser, install a certificate it trusts, or use the address the certificate was made for",
        "If it is a program that checks the page, give it the CA of this certificate. The line has the program's address"),
        "RFC 8446, section 6.2", "https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2")


_UNIT = r"(?P<unit>[\w@.:\\-]+\.(?:service|socket|timer|mount|path|scope|target|swap|automount|slice))"
# Programs, pattern of the problem's text, entry. The first that fits is used.
ENTRIES = tuple((frozenset(apps.split()), re.compile(pattern, re.I), entry) for apps, pattern, entry in (
    ("caddy", _ANSWERED.pattern, _site),
    ("dhcpd", r"^Dynamic and static leases present for (\S+?)\.?$|^Remove host declaration \S+ or remove (\S+)$|^from the dynamic address pool for ", _dhcp_both),
    ("dhcpd", r"^uid lease (\S+) for client .* is duplicate on ", _dhcp_double),
    ("sshd sshd-session", r"kex_exchange_identification|kex_protocol_error|banner exchange: |Bad remote protocol version|Protocol major versions differ|^error: send_error: write: ", _ssh_noise),
    ("sshd sshd-session", r"was cut off after too many tries|maximum authentication attempts exceeded", _ssh_tries),
    ("kernel", r"\bMount too revealing\b", _mount),
    ("kernel", r"\b((?:Memory cgroup )?out of memory): Killed process \S+ (?:\(([^)]{1,40})\))?", _oom),
    ("kernel", r"\berror, dev ([a-z0-9]+), sector ", _disk),
    ("sudo", r"^(\S+) was refused as \S+ \((.*?)\)", _sudo),
    ("systemd", rf"^{_UNIT} failed: (?P<result>[\w-]+)$", _unit),
    ("systemd", rf"^{_UNIT} stopped by itself|^{_UNIT.replace('unit', 'unit2')} failed\b", _unit),
    ("systemd", rf"^Failed to start: .*\({_UNIT}\)$", _unit),
    ("monit", r"\bPing response for (\S+) .*timed out", _ping),
    ("lighttpd nginx", r"alert certificate expired", _expired),
    ("lighttpd nginx", r"alert (?:bad certificate|certif\S* unknown|unknown ca)", _cert),
))


def find(app: str | None, text: str, detail: str | None = None, names: dict | None = None) -> dict | None:
    """{"what", "steps", "source", "url"} for a problem, or None when there is no entry. `names` is what `devices.known` gives."""
    program = (app or "").lower()
    for apps, pattern, entry in ENTRIES:
        if program in apps and (m := pattern.search(text or "")):
            return entry(m, detail or "", names or {})
    return None


# --- a message nobody wrote an entry for ------------------------------------------------------------------------------------------

def private_words(names: Iterable[str]) -> set[str]:
    """The names of the owner's hosts, devices and accounts, whole and in parts, in lower case."""
    out = set()
    for n in names:
        n = str(n or "").lower()
        out.update(x for x in (n, *re.split(r"[^a-z]+", n)) if len(x) > 1)
    return out


def search(app: str | None, text: str, hide: set[str]) -> dict | None:
    """{"words", "url"}: a web search for the message. Only plain words are left: what is in quotes, what follows "user" or "for", and
    anything with a digit, dot, slash, colon or @ in it is dropped, and so are the names in `hide`."""
    text = _ACCOUNT.sub(r"\1", re.sub(r"\"[^\"]*\"|'[^']*'|`[^`]*`|\([^)]*\)|\[[^\]]*\]|\S*[=/\\@]\S*", " ", text or ""))
    words = []
    for w in text.split():
        w = w.strip(".,;:!?-_*<>{}|")
        if _WORD.fullmatch(w) and w.lower() not in hide and not any(x in hide for x in re.split(r"[_-]", w.lower())):
            words.append(w)
    program = app if app and _WORD.fullmatch(app) and app.lower() not in hide else ""
    if len(words) < 2:
        return None
    query = " ".join([*([program] if program else []), *words[:12]])
    return {"words": query, "url": "https://duckduckgo.com/?" + urlencode({"q": query})}
