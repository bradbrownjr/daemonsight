"""Taking private details out of a question before it goes to an AI, and putting them back into the answer.

Each detail becomes a word such as SITE_1 or LOCAL_ADDRESS_2, the same word every time, so the text still says which things are the same.
What a word stands for stays on the hub. When in doubt a word is replaced: a dotted name counts as a site unless it is known to be a file,
a unit or a public service. This can miss something nobody could know is private, so the owner sees the exact text before it is sent."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from ..collector.sources.docker import mask_secrets

# Endings of names that are files, units or code, not sites. ".sh", ".py" and the like are also domains; in a log they are files.
FILES = frozenset("""service socket timer mount target path scope slice swap automount device c h cc cpp go py js ts rs rb pl php sh lua java
    conf cfg cnf ini toml yaml yml json xml log txt md html htm css sock pid lock db sqlite so ko o a gz xz zst tar zip deb rpm img iso key pem crt
    cer csr pub local.d d bak tmp old new""".split())
# Services many programs talk to. Their names explain an error and say nothing about the owner.
PUBLIC = ("letsencrypt.org", "docker.io", "docker.com", "ghcr.io", "quay.io", "lscr.io", "github.com", "githubusercontent.com", "gitlab.com", "debian.org",
          "ubuntu.com", "alpinelinux.org", "fedoraproject.org", "pypi.org", "npmjs.org", "cloudflare.com", "cloudflare-dns.com", "google.com", "googleapis.com",
          "microsoft.com", "apple.com", "amazonaws.com", "in-addr.arpa", "ip6.arpa", "ntp.org", "crowdsec.net", "systemd.io", "kernel.org")
# Words a device or account may be called that are ordinary words in a log. Alone they give nothing away, and without them the message says nothing.
ORDINARY = frozenset("""root daemon bin sys sync games man lp mail news uucp proxy backup list nobody admin user guest server client host router
    firewall gateway switch network docker container nginx caddy apache httpd www www-data http https ssh sshd ftp dns dhcp ntp smtp imap mysql
    mariadb postgres postgresql redis mongodb systemd journal kernel cron sudo syslog messagebus polkit avahi unbound dnsmasq monit unraid opnsense
    unifi debian ubuntu fedora alpine linux windows home local localhost default test main system service office room living kitchen bedroom printer
    phone laptop desktop camera light lamp plug sensor apple samsung google amazon android iphone ipad error failed login port address site name account email""".split())

WORDS = ("LOCAL_ADDRESS", "INTERNET_ADDRESS", "HARDWARE_ADDRESS", "EMAIL", "SITE", "ACCOUNT", "NAME", "ID")
TOKEN = re.compile(rf"\b(?:{'|'.join(WORDS)})_\d+\b")

_QUERY = re.compile(r"(?<=[\w/])\?[^\s\"'<>]*=[^\s\"'<>]*")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_MAC = re.compile(r"(?<![\w:-])[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?![\w:-])")
_V4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)")
_V6 = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:)[0-9A-Fa-f:.]{2,45}(?:%\w+)?(?![\w:])")
_LONG = re.compile(r"\b(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{12,}|(?=\w*\d)(?=\w*[A-Za-z])[A-Za-z0-9]{24,})\b")
_FOLDER = re.compile(r"(?:(?<=/home/)|(?<=/Users/)|(?<=/user/))[^/\s\"':,;)]+")
_SITE = re.compile(r"(?<![\w.@/-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9](?![\w-])|(?<=//)[A-Za-z0-9_.-]+\.[A-Za-z]{2,}")
_ACCOUNT = re.compile(r"\b((?:invalid user|user(?:name)?|account|login|acct|uid|logname|ruser)(?:\s*[=:]\s*|\s+)[\"']?)([A-Za-z0-9_][\w.@$-]*)", re.I)
_FOR = re.compile(r"\b((?:password|publickey|keyboard-interactive\S*|session \w+|authentication failure|opened|closed) for (?:invalid user |user )?)([A-Za-z0-9_][\w.@$-]*)", re.I)
_SUDO = re.compile(r"()([A-Za-z0-9_][\w.@$-]*)(?= : (?:TTY=|\d+ incorrect|a password is|user NOT|command not))")
_NOT_ACCOUNTS = frozenset("""is was not has had and or the a an to from by in on at for with unknown invalid authentication auth name names id agent agents
    space session sessions password limit locked expired does did cannot can t disconnected connection request requests service namespace data error mode input""".split())


class Hider:
    """Hides the details of one question. `names`: the owner's hosts, devices, sites and accounts."""

    def __init__(self, names: Iterable[str] = ()):
        self.is_for: dict[str, str] = {}         # SITE_1 -> photos.example.com
        self._given: dict[tuple[str, str], str] = {}
        whole, parts = set(), set()
        for n in names:
            n = str(n or "").strip()
            if len(n) > 2 and n.lower() not in ORDINARY and not n.isdigit():
                whole.add(n)
            parts.update(x for x in re.split(r"[^A-Za-z]+", n) if len(x) > 3 and x.lower() not in ORDINARY)
        found = sorted(whole | parts, key=lambda x: (-len(x), x))
        self._names = re.compile(rf"(?<![A-Za-z0-9])(?:{'|'.join(map(re.escape, found))})(?![A-Za-z0-9])", re.I) if found else None

    def _word(self, kind: str, text: str) -> str:
        key = (kind, text.lower())
        if key not in self._given:
            self._given[key] = f"{kind}_{sum(k == kind for k, _ in self._given) + 1}"
            self.is_for[self._given[key]] = text
        return self._given[key]

    def _address(self, m) -> str:
        text = m[0]
        tail = ""
        while text and text[-1] in ".:" and not text.endswith("::"):
            text, tail = text[:-1], text[-1] + tail
        try:
            ip = ipaddress.ip_address(text.partition("%")[0])
        except ValueError:
            return m[0]
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            return m[0]
        return self._word("INTERNET_ADDRESS" if ip.is_global else "LOCAL_ADDRESS", text) + tail

    def _site(self, m) -> str:
        name = m[0].lower().strip(".")
        if name.rpartition(".")[2] in FILES or any(name == p or name.endswith("." + p) for p in PUBLIC):
            return m[0]
        return self._word("SITE", m[0])

    def _account(self, m) -> str:
        who = m[2].rstrip(".")
        if who.lower() in _NOT_ACCOUNTS or who.lower() in ORDINARY or who.isdigit() or TOKEN.search(who):
            return m[0]
        return m[1] + self._word("ACCOUNT", who) + m[2][len(who):]

    def hide(self, text: str) -> str:
        """The text without private details. The order matters: an address inside a web address has to go before the site around it."""
        text = mask_secrets(text)
        text = _QUERY.sub("?...", text)
        text = _EMAIL.sub(lambda m: self._word("EMAIL", m[0]), text)
        text = _MAC.sub(lambda m: self._word("HARDWARE_ADDRESS", m[0]), text)
        text = _V4.sub(self._address, text)
        text = _V6.sub(self._address, text)
        text = _LONG.sub(lambda m: self._word("ID", m[0]), text)
        text = _FOLDER.sub(lambda m: m[0] if m[0].lower() in ORDINARY else self._word("ACCOUNT", m[0]), text)
        text = _SITE.sub(self._site, text)
        text = _FOR.sub(self._account, text)
        text = _ACCOUNT.sub(self._account, text)
        text = _SUDO.sub(self._account, text)
        # An account found by the words before it is hidden everywhere else in the text too.
        if more := sorted((x for k, x in self.is_for.items() if k.startswith("ACCOUNT_") and len(x) > 2), key=len, reverse=True):
            text = re.sub(rf"(?<![\w.-])(?:{'|'.join(map(re.escape, more))})(?![\w-])", lambda m: self._word("ACCOUNT", m[0]), text, flags=re.I)
        if self._names:
            # Not inside a word this put there: a repository may be called "site".
            text = "".join(x if i % 2 else self._names.sub(lambda m: self._word("NAME", m[0]), x) for i, x in enumerate(re.split(f"({TOKEN.pattern})", text)))
        return text

    def show(self, text: str) -> str:
        """An answer with the real names back in it."""
        for _ in range(3):                      # a site can have a hidden name in it
            new = TOKEN.sub(lambda m: self.is_for.get(m[0], m[0]), text)
            if new == text:
                break
            text = new
        return text
