"""The tables of the Reference section. Settings and defaults come from the app; what a host sends, whom the hub asks and the options that are
only in the config file are described here. tests/test_website.py fails when the app has one these tables don't."""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from html import escape

from daemonsight import settings
from daemonsight.config import Config

# What a host sends, by the collector's own source names: (what, details).
SENT = {
    "system": ("The system", "CPU, memory, disk and network use, how long it has been up"),
    "programs": ("What uses the CPU and memory", "Names of services, containers and programs, and of the script a program runs. Never what was typed after a name"),
    "systemd": ("Services", "Each systemd service with its state"),
    "ports": ("Open ports", "The host's addresses, and each port a program listens on with the program, its user and its command line. Passwords and tokens in it are masked, and it is cut to 400 characters"),
    "docker": ("Containers", "Name, image, state, restarts, ports, and the last 100 lines of each container's log, with passwords and tokens masked"),
    "docker_images": ("Inside container images", "The system and the package list of each running image. Not its settings, environment or data"),
    "caddy": ("Caddy", "Its sites and where they lead"),
    "fail2ban": ("fail2ban", "Jails, their settings and the addresses they ban"),
    "crowdsec": ("CrowdSec", "Its bans, its bouncers, and whether your home address is banned"),
    "firewall": ("Firewall", "A summary of the rules for incoming traffic and of port forwards"),
    "packages": ("Updates", "Waiting updates, whether a restart is needed, and how automatic updates are set"),
    "inventory": ("Packages", "Name and version of every installed package. On Fedora, the waiting security advisories instead"),
    "access": ("Who can sign in", "SSH settings, the fingerprint and comment of each key and when it was last used, and which accounts can become root. Never a key, a password or its hash"),
    "encryption": ("Encryption", "Which algorithms SSH and each Caddy site use, whether each WireGuard peer has a preshared key, and Tailscale's version. Never a private or preshared key"),
    "logs": ("Sizes of log files", "Name, size and date of large log files. Not what is in them"),
    "journal": ("The systemd journal", "Every line, but only after you turn it on for that host"),
}

# Whom the hub asks: (who, host names, when, what the request holds). The names are checked against the code.
ASKS = (
    ("Debian, Ubuntu and Alpine", ("security-tracker.debian.org", "security-metadata.canonical.com", "secdb.alpinelinux.org"), "Daily", "Nothing about you. The file is the same for everyone; for Ubuntu and Alpine its name holds the release you run"),
    ("FIRST and CISA", ("epss.empiricalsecurity.com", "www.cisa.gov"), "Daily", "Nothing about you"),
    ("The CVE program", ("cveawg.mitre.org",), "For each CVE that matches a package of yours", "The number of the CVE"),
    ("NIST", ("csrc.nist.gov",), "Weekly", "Nothing about you. It fetches the dates by which encryption is to be replaced"),
    ("NVD", ("services.nvd.nist.gov",), "While a UniFi system is added", "A search for Ubiquiti's CVEs, the same for everyone"),
    ("OPNsense and FreeBSD", ("codeload.github.com", "www.freebsd.org", "api.github.com"), "While an OPNsense firewall is added", "The number of a public advisory"),
    ("Unraid", ("releases.unraid.net",), "Daily, while an Unraid server is added", "Nothing about you"),
    ("DaemonSight's own repository", ("raw.githubusercontent.com",), "Weekly", "Nothing about you. It fetches the table that turns a hole into a date"),
    ("HaGeZi and Sigma", ("raw.githubusercontent.com",), "While logs are on", "Nothing about you. The lists of bad names come to the hub, and it compares there"),
    ("Cloudflare, or Google", ("cloudflare-dns.com", "dns.google"), "Every ten minutes, if you entered a name as your home address", "That name"),
    ("Claude, OpenAI or Gemini", ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com"), "Off until you turn it on, then each time you choose Send", "The question you saw, and your key"),
    ("Shodan", ("internetdb.shodan.io", "api.shodan.io"), "Off until you turn it on", "The public addresses of your systems, and your key if you use one"),
)

# Options that are only in the config file: (key, what it does), by place.
HOST = (
    ("host_id", "The host's name on the hub. Change it on both sides"),
    ("role", '"workstation" for a laptop or desktop that is often off'),
    ("upload.url", "The hub's address for uploads"),
    ("upload.interval", "Seconds between uploads"),
    ("upload.remote_update", "Install an update when the hub asks for it. The hub can't change this"),
    ("upload.token_file", "Where the token for the hub is kept"),
    ("collector.journal", "false: never send the systemd journal, whatever the hub asks"),
    ("collector.log_tail_lines", "How many lines of each container's log to send. 0 sends none"),
    ("collector.docker_read_packages", "Read the package list inside running container images"),
    ("collector.allow_remote_uninstall", "Let the hub remove the collector from this host. The hub can't change this"),
    ("exposure.expected_public", "Ports you mean to serve to the internet"),
    ("exposure.upstream_allow", "Ports a provider's firewall in front of this host lets through. Leave it empty if there is none"),
    ("exposure.jail_covers", "Which fail2ban jail protects which service, where DaemonSight can't tell"),
    ("thresholds.disk_percent", "A disk is a finding from this many percent"),
    ("thresholds.memory_percent", "Memory is a finding from this many percent"),
    ("thresholds.memory_minutes", "For how many minutes memory has to stay that high"),
    ("links", "Addresses of other web pages to link to, such as your firewall's"),
    ("collector.caddy_admin", "Address of Caddy's admin API"),
    ("collector.docker_socket", "Docker's socket"),
    ("collector.fail2ban_socket", "fail2ban's socket"),
    ("collector.nft", "The nft program"),
    ("collector.service_patterns", "Which systemd units to read"),
    ("collector.interval_system", "Seconds between readings of CPU, memory, disks and network"),
    ("collector.interval_systemd", "The same for services"),
    ("collector.interval_ports", "The same for open ports"),
    ("collector.interval_docker", "The same for containers"),
    ("collector.interval_docker_images", "The same for new container images"),
    ("collector.interval_caddy", "The same for Caddy"),
    ("collector.interval_fail2ban", "The same for fail2ban"),
    ("collector.interval_firewall", "The same for the firewall"),
    ("collector.interval_packages", "The same for updates"),
)
HUB = (
    ("logs.enabled", "Take in logs"),
    ("logs.allow", "Addresses or networks that may send syslog. Empty lets nobody in"),
    ("logs.keep_days", "How many days lines are kept. 0 keeps them all"),
    ("logs.min_free_gb", "Stop storing lines when less than this many GB are free. The Logs page says how many were dropped"),
    ("logs.skip", "Routine lines of a host's journal to leave out. Warnings and errors are kept anyway"),
    ("logs.port", "The syslog port inside the container"),
    ("logs.listen", "The address it listens on"),
    ("logs.dir", "Where the lines are stored. Empty: a folder in the data folder"),
    ("hub.enabled", "Makes this install a hub. The container sets it"),
    ("hub.max_upload_mb", "Largest upload a host may send, in MB"),
    ("hub.max_unpacked_mb", "The same after unpacking"),
    ("outside.key_file", "Where the Shodan key is kept. Empty: in the data folder"),
)
BOTH = (
    ("web.listen", "The address the web page listens on"),
    ("web.port", "Its port"),
    ("web.trusted_proxies", "Addresses of your reverse proxy, so a failed sign-in is blamed on the visitor and not on the proxy"),
    ("web.secure_cookies", "true when you only use the page over HTTPS"),
    ("web.session_hours", "Hours until you have to sign in again"),
    ("web.password_file", "Where the password's hash is kept"),
    ("web.secret_file", "Where the key for sign-ins is kept"),
    ("backup.dir", "Where backups go. Empty: a folder in the data folder"),
    ("data_dir", "The data folder"),
    ("log_file", "Also write DaemonSight's own messages to this file"),
)
# Plainer words than the app's for a setting (the app has room for a source, a table hasn't).
HELP = {
    "cve.epss_automatable": "CISA says for most CVEs whether an attacker can use them on many systems without doing each by hand. For one it hasn't rated yet, DaemonSight assumes so from this EPSS value up",
    "cve.priority_updates": "Once a week the hub fetches the table that turns a hole into a date, in case CISA replaces its rules. Off: the table that came with this version is used",
}
NOT_OPTIONS = {"kind", "collector.metrics_retention_hours"}     # set by the hub itself; the old name of another option


def all_keys() -> set[str]:
    out = set()
    for f in fields(Config):
        value = getattr(Config(), f.name)
        out |= {f"{f.name}.{g.name}" for g in fields(value)} if is_dataclass(value) else {f.name}
    return out


def shown(value, field: settings.Field | None = None) -> str:
    """A default, as a reader would say it."""
    if field and field.choices:
        return dict(field.choices)[value]
    if isinstance(value, bool):
        return ("On" if value else "Off") if field else str(value).lower()
    if value is None:
        return "Automatic"
    if value in ("", [], {}):
        return "Empty"
    if isinstance(value, list):
        return ", ".join(value)
    text = f"{value:g}" if isinstance(value, float) else str(value)
    return f"{text} {field.unit}" if field and field.unit else text


def _table(head: tuple[str, ...], rows) -> str:
    return (f"<table class=\"{'defaults' if 'Default' in head else 'plain'}\"><thead><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")


def page_settings() -> str:
    """Every setting of the Settings page, tab by tab."""
    out = []
    for tab, title, groups in settings.TABS:
        for g in groups:
            rows = [(f"{escape(f.label)}<br><code>{f.key}</code>", escape(shown(settings.default_of(f), f)), escape(HELP.get(f.key, f.help))) for f in settings.FIELDS if f.group == g]
            name = settings.GROUPS[g]["title"]
            out.append(f'<h3 id="{g}">{escape(name)}</h3><p>{escape(title)} tab.</p>' + _table(("Setting", "Default", "What it does"), rows))
    return "\n".join(out)


def file_table(rows) -> str:
    cfg = Config()

    def default(key: str) -> str:
        if key == "host_id":
            return "The host's own name"
        value = cfg
        for part in key.split("."):
            value = getattr(value, part)
        return shown(value)
    return _table(("Option", "Default", "What it does"), [(f"<code>{k}</code>", escape(default(k)).replace("/", "/<wbr>"), escape(text)) for k, text in rows])


def tables() -> dict[str, str]:
    """What `[[name]]` on a line of its own becomes in a page."""
    return {
        "settings": page_settings(), "options-host": file_table(HOST), "options-hub": file_table(HUB), "options-both": file_table(BOTH),
        "sent": _table(("What", "Details"), [(escape(a), escape(b)) for a, b in SENT.values()]),
        "asks": _table(("Who", "When", "What the request holds"),
                       [(escape(who) + "".join(f"<br><code>{h}</code>" for h in hosts), escape(when), escape(what)) for who, hosts, when, what in ASKS]),
    }
