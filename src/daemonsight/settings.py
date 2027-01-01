"""Settings that can be changed in the web UI, and how they combine with the
config file.

The effective value of a setting is, in this order:
  1. a value set on the Settings page (a row in the `settings` table of
     state.db, written only by the hub's web process),
  2. the value in the config file,
  3. the default in config.py.

The config file is never rewritten. Only the settings listed in FIELDS can be
set from the browser. What controls login, where the server listens or where
it keeps its files is not in the list, so a wrong value there can never lock
anyone out of the page that would fix it (see READ_ONLY, shown on the page).

Chores call `effective()` at the start of every pass, so a change applies at
their next pass with no restart.
"""

from __future__ import annotations

import copy
import json
import logging
import math
import re
import sqlite3
import time
from dataclasses import dataclass

from .config import Config

log = logging.getLogger("daemonsight.settings")

DEFAULT = "Default"
FILE = "Config file"
HERE = "Set here"


@dataclass(frozen=True)
class Field:
    key: str                    # "outside.enabled": the config file's [section] and name
    label: str
    group: str
    kind: str                   # "bool", "int", "float", "addresses", "home", "choice", "url", "server", "model"
    help: str
    lo: float | None = None
    hi: float | None = None
    nullable: bool = False      # blank means "automatic" (stored as null)
    unit: str = ""
    choices: tuple[tuple[str, str], ...] = ()    # kind "choice": (stored value, label shown)
    when: tuple[str, str] | None = None          # shown only while another setting has this value: ("ai.provider", "ollama")
    suggest: tuple[str, ...] = ()                # kind "model": names offered in the box

    @property
    def section(self) -> str:
        return self.key.split(".", 1)[0]

    @property
    def attr(self) -> str:
        return self.key.split(".", 1)[1]

    @property
    def name(self) -> str:
        """Name shown in Recent changes: "Outside view, enabled"."""
        return f"{GROUPS[self.group]['title']}, {self.attr.replace('_', ' ')}"


GROUPS = {
    "outside": {"title": "Outside view", "hub_only": True,
                "intro": "Asks Shodan what the internet sees of each host's public addresses. Only the IP address "
                         "is sent.",
                "note_title": "Shodan's terms",
                "note": "InternetDB is free for non-commercial use only. Shodan: \"If you're using the InternetDB "
                        "API to make money then you need an enterprise license.\" A key doesn't change that. "
                        "For commercial use, choose the Shodan API on a plan that lists Commercial Use "
                        "(Freelancer, Small Business or Corporate). Shodan allows its API in products \"as long as the "
                        "data is attributed to Shodan\"; DaemonSight names Shodan wherever it shows it. Shodan doesn't say whether the "
                        "one-time Membership allows commercial use, so ask them. The Enterprise Data License "
                        "allows it without attribution.",
                "note_links": (("Shodan plans and pricing", "https://developer.shodan.io/pricing"),
                               ("InternetDB and its terms", "https://internetdb.shodan.io/"))},
    "home": {"title": "Home address", "hub_only": True,
             "intro": "The address you connect from. Each host is checked for fail2ban and CrowdSec bans of it, and for whether it is "
                      "on their never-ban lists.", "note": ""},
    "cve": {"title": "CVE checks", "hub_only": True,
            "intro": "Downloads the Debian security tracker, FIRST's EPSS scores, CISA's KEV list and CISA's SSVC ratings (from the "
                     "CVE Services record of each matched CVE), matches each host's packages against them, and sets each "
                     "finding's deadline by CISA BOD 26-04.", "note": ""},
    "encryption": {"title": "Encryption", "hub_only": True,
                   "intro": "Compares the encryption your systems use with the dates NIST sets for replacing it: SSH, Caddy sites, WireGuard and Tailscale. "
                            "Once a week the hub asks NIST for its dates.", "note": ""},
    "notify": {"title": "Notifications", "hub_only": True,
               "intro": "Sends alerts and digests to Ntfy, Slack, Discord or email when findings change. Add the channels "
                        "below; each one chooses what it receives and when.",
               "note_title": "About alerts and digests",
               "note": "An alert goes out when a finding opens, gets worse, is about to pass its deadline or has passed it. "
                       "Changes found in one pass arrive together in one message. A digest lists what changed since the last "
                       "one, on a schedule in the hub's time zone. Accepted findings never alert. Every message names "
                       "DaemonSight, its version and this hub's address."},
    "ai": {"title": "AI", "hub_only": True,
           "intro": "Adds an Ask AI button to log problems and findings, below the documented guidance. Nothing is sent until you press "
                    "Send, and you see the exact text first. An answer is only text: it can't change anything.",
           "note_title": "Subscriptions and API keys",
           "note": "Claude, OpenAI and Gemini need an API key, which is billed by use and apart from a chat subscription. Some subscriptions "
                   "include credit for it: Claude Max, Ultra and Team, and ChatGPT Pro and Business. You claim it on the provider's site. "
                   "Google may use what you send on Gemini's free tier to improve its products, and people may read it, so use a paid key. "
                   "Ollama runs on your own computer and needs no key.",
           "note_links": (("Claude: API credits in a plan", "https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers"),
                          ("OpenAI: API credits in a plan", "https://developers.openai.com/api/docs/guides/chatgpt-api-credits"),
                          ("Gemini API terms", "https://aistudio.google.com/docs/terms"))},
    "retention": {"title": "Retention", "hub_only": False,
                  "intro": "How long the database keeps history. On a hub this applies to every host's rows. "
                           "0 keeps it for good.", "note": ""},
    "backup": {"title": "Backups", "hub_only": False,
               "intro": "Scheduled backups of the database, config file and secrets. The folder is set in the "
                        "config file only.", "note": ""},
    "remote": {"title": "Remote systems", "hub_only": True,
               "intro": "Reading systems that have no collector (Unraid, OPNsense and UniFi Network) over their API. Systems are added "
                        "under Hosts, Add a system; each one sets its own read interval there.", "note": ""},
}

# The Settings page's tabs, in order: (id, title, the groups on it). The id is the URL, /settings/<id>.
# "general" is first, so a bare /settings opens it. "changes" holds Recent hub changes and is shown on a hub only.
# Every group is on exactly one tab (tests/test_settings_tabs.py).
TABS = (
    ("general", "General", ("retention", "backup")),
    ("security", "Security checks", ("home", "cve", "encryption", "outside")),
    ("systems", "Systems", ("remote",)),
    ("notifications", "Notifications", ("notify",)),
    ("ai", "AI", ("ai",)),
    ("changes", "Changes", ()),
)
TAB_IDS = tuple(t[0] for t in TABS)
TAB_OF_GROUP = {g: t[0] for t in TABS for g in t[2]}


def tab_of(group: str) -> str:
    """The tab a settings group is on; the first tab for anything unknown."""
    return TAB_OF_GROUP.get(group, TABS[0][0])


# Beside a group: how to get what it needs. Steps follow Shodan's own pages (linked); check them when Shodan
# changes its site.
GUIDES = {
    "claude": {"title": "Getting a Claude API key", "steps": [
        "Sign in at platform.claude.com. This is a separate account from claude.ai.",
        "Add credit under Billing. With Claude Max or Ultra you can claim monthly credit instead: on claude.ai, open Settings, then Billing, and link this account under API credits.",
        "Create a workspace for DaemonSight and set a spending limit on it.",
        "Create an API key in that workspace. It is shown once."],
        "links": [("API keys", "https://platform.claude.com/settings/keys"), ("Models and prices", "https://platform.claude.com/docs/en/about-claude/pricing"),
                  ("Data retention", "https://platform.claude.com/docs/en/manage-claude/api-and-data-retention")]},
    "openai": {"title": "Getting an OpenAI API key", "steps": [
        "Sign in at platform.openai.com and create a project for DaemonSight.",
        "In the project's settings, open Limits, set a monthly spend limit and turn on Enforce a hard limit.",
        "Create an API key in that project. It is shown once."],
        "links": [("API keys", "https://platform.openai.com/api-keys"), ("Models", "https://developers.openai.com/api/docs/models"), ("Prices", "https://developers.openai.com/api/docs/pricing"),
                  ("How OpenAI uses your data", "https://developers.openai.com/api/docs/guides/your-data")]},
    "gemini": {"title": "Getting a Gemini API key", "steps": [
        "Sign in at aistudio.google.com and open API keys.",
        "Create a key in a project with billing turned on. The list shows Paid beside it. On the free tier, Google may use what you send."],
        "links": [("API keys", "https://aistudio.google.com/apikey"), ("Models", "https://aistudio.google.com/docs/models"), ("Prices", "https://aistudio.google.com/docs/pricing"),
                  ("Terms", "https://aistudio.google.com/docs/terms")]},
    "outside": {
        "title": "Getting a Shodan API key",
        "steps": [
            "Create a Shodan account at account.shodan.io and pick a plan. IP lookups need at least a "
            "Membership; a free account's key is refused. For commercial use, see Shodan's terms (the i button).",
            "Copy the API key from your account page.",
            "Choose Shodan API (your key) as the Source and paste the key.",
            "Press Test key to see your plan and credits, then Save outside view. Lookups use no query credits.",
        ],
        "links": [
            ("Your Shodan account and API key", "https://account.shodan.io/"),
            ("Shodan plans and pricing", "https://developer.shodan.io/pricing"),
            ("Shodan REST API reference", "https://developer.shodan.io/api"),
            ("How Shodan counts credits", "https://book.shodan.io/developer-apis/shodan-api/"),
            ("InternetDB and its terms", "https://internetdb.shodan.io/"),
        ],
    },
}

FIELDS: tuple[Field, ...] = (
    Field("home.addresses", "Home addresses", "home", "home",
          "One per line: a host name, a public address or a range. A name follows your address when it changes: the hub looks it up "
          "every ten minutes over HTTPS at Cloudflare, or Google if that fails. Private addresses are refused."),
    Field("outside.enabled", "Enabled", "outside", "bool",
          "Ask Shodan about each host's public addresses. Off makes no requests and closes any outside.* finding at the next pass."),
    Field("outside.source", "Source", "outside", "choice",
          "InternetDB needs no key. The Shodan API adds each port's protocol, product, version and last-seen "
          "time, and needs your key.",
          choices=(("internetdb", "InternetDB (free, non-commercial)"), ("shodan", "Shodan API (your key)"))),
    Field("outside.addresses", "Extra addresses", "outside", "addresses",
          "One per line: an IP address, or ip=hostid to attach an address no collector reports (a router's, "
          "say) to that host. Private addresses are refused."),
    Field("outside.refresh_hours", "Check every", "outside", "float",
          "Hours between checks of each address. InternetDB updates about weekly; Shodan crawls the internet at least weekly.", 1, 720, unit="hours"),
    Field("encryption.enabled", "Enabled", "encryption", "bool",
          "Off asks NIST nothing and closes any crypto.* finding at the next pass."),
    Field("cve.enabled", "Enabled", "cve", "bool",
          "Download the feeds and match packages. Off makes no downloads and closes any cve.* finding at the "
          "next pass."),
    Field("cve.refresh_hours", "Check every", "cve", "float",
          "Hours between checks of each feed. An unchanged file costs one small request.", 1, 720, unit="hours"),
    Field("cve.epss_automatable", "EPSS probability for Automatable", "cve", "float",
          "CISA rates whether an attacker can automate a CVE's exploitation. Where CISA has not rated a CVE, DaemonSight "
          "estimates it: automatable when the CVE's EPSS probability is at or above this (marked \"estimated by DaemonSight\"). "
          "FIRST: the threshold is \"a very localized effort\"; the \"EPSS equivalent effort level\" of patching every CVSS "
          "Critical is \"approximately the 90th percentile (>=0.04)\". It only matters for CVEs CISA has not rated.", 0.001, 1.0),
    Field("cve.priority_updates", "Fetch prioritisation table updates from the DaemonSight repository", "cve", "bool",
          "Once a week the hub asks raw.githubusercontent.com for the table of remediation timelines the project publishes "
          "(two small JSON files, checked strictly, never run). A newer table replaces the bundled one when CISA issues a "
          "successor to BOD 26-04, with no new release. Off: the table bundled with this version is used, and a fetched one is removed."),
    Field("notify.hub_url", "Hub address for links", "notify", "url",
          "The address you reach this hub at, for example https://daemonsight.example.com. Alerts link to findings here. "
          "Blank: it is filled in with the address you are using when you save a channel."),
    Field("ai.provider", "Provider", "ai", "choice", "Who answers. Off hides the Ask AI buttons.",
          choices=(("off", "Off"), ("claude", "Claude (API key)"), ("openai", "OpenAI (API key)"), ("gemini", "Gemini (API key)"), ("ollama", "Ollama (your own computer)"))),
    Field("ai.claude_model", "Claude model", "ai", "model", "Opus explains best. Haiku costs far less.", when=("ai.provider", "claude"),
          suggest=("claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5")),
    Field("ai.openai_model", "OpenAI model", "ai", "model", "Sol balances quality and cost. Luna costs far less.", when=("ai.provider", "openai"),
          suggest=("gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-luna")),
    Field("ai.gemini_model", "Gemini model", "ai", "model", "Helium is Google's general model. Flash-Lite costs less.", when=("ai.provider", "gemini"),
          suggest=("gemini-helium", "gemini-4-neon", "gemini-3.5-flash-lite")),
    Field("ai.ollama_url", "Ollama address", "ai", "server",
          "For example http://192.0.2.20:11434. Ollama has to listen on your network (OLLAMA_HOST=0.0.0.0), and it has no sign-in: keep it off the internet.",
          when=("ai.provider", "ollama")),
    Field("ai.ollama_model", "Ollama model", "ai", "model",
          "By graphics memory: 8 GB qwen3.5:9b, 12 to 16 GB gemma4:12b, 24 GB qwen3.8:27b. Smaller ones make up things. Download it first with ollama pull.",
          when=("ai.provider", "ollama"), suggest=("qwen3.5:9b", "gemma4:12b", "qwen3.8:27b")),
    Field("ai.ollama_thinking", "Thinking", "ai", "choice",
          "Thinking makes a better answer and takes longer. Turn it off if that takes too long.",
          choices=(("auto", "The model's own choice"), ("on", "On"), ("off", "Off")), when=("ai.provider", "ollama")),
    Field("ai.ollama_context", "Context", "ai", "int",
          "How much text the model can hold: question, thinking and answer together. More takes more graphics memory.", 8192, 262144, unit="tokens",
          when=("ai.provider", "ollama")),
    Field("ai.ollama_keep_minutes", "Keep the model loaded for", "ai", "int",
          "After an answer. A model that is loaded answers sooner, and holds its graphics memory. 0 unloads it at once.", 0, 1440, unit="minutes",
          when=("ai.provider", "ollama")),
    Field("ai.ollama_names", "Send names and addresses", "ai", "bool",
          "Ollama gets the text with your own names and addresses in it. Passwords and tokens are still masked. A model that runs in Ollama's cloud never gets them.",
          when=("ai.provider", "ollama")),
    Field("ai.daily_limit", "Questions in 24 hours", "ai", "int", "The most that are sent, so a mistake can't cost much. Set a spending limit at the provider too.", 1, 500),
    Field("retention.metrics_hours", "Keep chart points for", "retention", "int",
          "Chart points, about one a second per host. 0 keeps them for good.", 0, 87600, unit="hours"),
    Field("retention.usage_days", "Keep usage history for", "retention", "int",
          "The averages of the Usage page. Averages of 10 minutes are kept for 31 days, averages of an hour for this long. "
          "0 keeps those for good.", 0, 36500, unit="days"),
    Field("retention.events_days", "Keep Recent changes for", "retention", "int",
          "Events under Recent changes. 0 keeps them for good.", 0, 36500, unit="days"),
    Field("retention.resolved_findings_days", "Keep cleared findings for", "retention", "int",
          "Findings that have cleared. Open findings are never removed. 0 keeps them for good.", 0, 36500,
          unit="days"),
    Field("backup.interval_hours", "Back up every", "backup", "int",
          "Hours between scheduled backups; 0 turns them off. Blank is automatic: every 24 hours here.",
          0, 8760, nullable=True, unit="hours"),
    Field("backup.keep", "Keep the newest", "backup", "int",
          "How many backups to keep; older ones are deleted.", 1, 365, unit="backups"),
    Field("remote.enabled", "Read remote systems", "remote", "bool",
          "Off stops all reading of Unraid, OPNsense and UniFi systems. Their last data stays on the pages."),
    Field("remote.unifi_offline_hours", "UniFi device offline for", "remote", "float",
          "A UniFi device the controller shows as offline, disconnected or isolated for this long is a High finding for a "
          "gateway or access point, Medium for a switch.", 0.25, 720, unit="hours"),
)
BY_KEY = {f.key: f for f in FIELDS}

# Never editable in the browser: a mistake in any of these could cut off the page needed to fix it, or
# change what the server exposes. (key, label, why)
LISTEN = "Where the server listens. A wrong value makes this page unreachable."
AUTH = "Controls who can log in. A mistake could lock you out of this page."
FILES = "A path the server needs to start. A wrong value stops it starting."
READ_ONLY: tuple[tuple[str, str, str], ...] = (
    ("web.listen", "Web listen address", LISTEN),
    ("web.port", "Web port", LISTEN),
    ("web.trusted_proxies", "Trusted proxies", "Decides which address a login attempt is blamed on. " + AUTH),
    ("web.secure_cookies", "Secure cookies", AUTH),
    ("web.session_hours", "Session length", AUTH),
    ("web.password_file", "Password file", AUTH),
    ("web.secret_file", "Session secret file", AUTH),
    ("data_dir", "Data folder", FILES),
    ("@db_path", "Database", FILES),
    ("@shodan_key_path", "Shodan key file", "Where the Shodan API key is saved (mode 0600). The key itself is "
                                           "never shown, and is saved from this page. Set as key_file under [outside]; blank means "
                                           "shodan.key in the data folder. " + FILES),
    ("@backup_dir", "Backup folder", "Where backups are written, which hold the secrets. " + FILES),
    ("log_file", "Log file", FILES),
    ("hub.enabled", "Hub enabled", "Turns this install into a hub. Turning it off from here would remove this page."),
    ("hub.max_upload_mb", "Largest upload", "Limits what the open upload address accepts."),
    ("hub.max_unpacked_mb", "Largest upload, unpacked", "Limits what the open upload address accepts."),
    ("upload.url", "Upload address", "Where this install sends its data. Changing it elsewhere sends data there."),
    ("upload.token_file", "Upload token file", "The secret this install uploads with. It is set with the set-upload-token command."),
    ("upload.interval", "Upload interval", "Set in the config file with the upload address."),
    ("upload.remote_update", "Install updates the hub asks for", "A host decides this for itself; a hub can't "
                                                              "change it."),
)

MAX_ADDRESSES = 100

# A setting's old name: a value stored under it is used for the new one until the new one is saved.
LEGACY = {"cve.epss_high": "cve.epss_automatable"}


# --- reading values ---------------------------------------------------------------------

def _defaults() -> Config:
    return Config()


def default_of(f: Field):
    return getattr(getattr(_defaults(), f.section), f.attr)


def get(cfg: Config, f: Field):
    """The value a Config holds for a field. [retention] metrics_hours may
    come from its old name, [collector] metrics_retention_hours."""
    if f.key == "retention.metrics_hours":
        return cfg.metrics_hours
    return getattr(getattr(cfg, f.section), f.attr)


def _set(cfg: Config, f: Field, value) -> None:
    if f.key == "retention.metrics_hours":
        cfg.collector.metrics_retention_hours = None   # the old name would win over this
    target = getattr(cfg, f.section)
    setattr(target, f.attr, list(value) if isinstance(value, list) else value)


def file_value(base: Config, f: Field):
    """What the config file and defaults give, ignoring anything set here."""
    return get(base, f)


# --- validation -------------------------------------------------------------------------

class Invalid(ValueError):
    pass


def _range_text(f: Field) -> str:
    lo, hi = f.lo, f.hi
    return f"{lo:g} to {hi:g}"


def check_address(entry: str) -> str:
    """One extra address, "ip" or "ip=hostid", in the form that is stored."""
    from . import hub, outside
    ip_text, eq, host = entry.partition("=")
    ip = outside.sendable(ip_text.strip())
    if ip is None:
        raise Invalid(f"{ip_text.strip()[:60]!r} is not a public IP address.")
    host = host.strip()
    if eq and not hub.HOST_RE.match(host):
        raise Invalid(f"{host[:60]!r} is not a host id (letters, digits, dot, dash and underscore).")
    return f"{ip}={host}" if host else ip


MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")


def _text(f: Field, text: str) -> str:
    text = text.strip()
    if f.kind == "model":
        if not MODEL_RE.fullmatch(text) or ".." in text or "//" in text:
            raise Invalid("Enter the model's name as the provider writes it, without spaces.")
        return text
    from .ai import providers
    try:
        return providers.clean_server(text)
    except ValueError as exc:
        raise Invalid(str(exc)) from None


def parse(f: Field, raw) -> object:
    """Turn what a form posted (text) into a value, or raise Invalid with a message a person can act on."""
    text = raw if isinstance(raw, str) else str(raw)
    if f.kind == "bool":
        t = text.strip().lower()
        if t in ("on", "true", "1", "yes"):
            return True
        if t in ("off", "false", "0", "no"):
            return False
        raise Invalid("Choose On or Off.")
    if f.kind == "choice":
        t = text.strip()
        if t not in dict(f.choices):
            raise Invalid("Choose one of: " + ", ".join(label for _v, label in f.choices) + ".")
        return t
    if f.kind in ("server", "model"):
        return _text(f, text)
    if f.kind == "url":
        from .notify import channels
        try:
            return channels.clean_hub_url(text)
        except channels.Invalid as exc:
            raise Invalid(str(exc)) from None
    if f.kind == "addresses":
        out: list[str] = []
        for line in text.replace("\r", "").split("\n"):
            line = line.strip()
            if not line:
                continue
            item = check_address(line)
            if item not in out:
                out.append(item)
        if len(out) > MAX_ADDRESSES:
            raise Invalid(f"At most {MAX_ADDRESSES} addresses.")
        return out
    if f.kind == "home":
        from . import home
        try:
            return home.clean_items(text.replace("\r", "").split("\n"))
        except ValueError as exc:
            raise Invalid(str(exc)) from None
    t = text.strip()
    if t == "" and f.nullable:
        return None
    try:
        if f.kind == "int":
            if not t.lstrip("+-").isdigit():
                raise ValueError
            n: float = int(t)
        else:
            n = float(t)
            if not math.isfinite(n):
                raise ValueError
    except ValueError:
        raise Invalid(f"Enter a number, {_range_text(f)}.") from None
    return _check_range(f, n)


def _check_range(f: Field, n):
    if (f.lo is not None and n < f.lo) or (f.hi is not None and n > f.hi):
        raise Invalid(f"Enter a number from {_range_text(f)}.")
    return n


def valid_stored(f: Field, value) -> object:
    """A value read back from the database, checked again: a row that
    doesn't fit its field is ignored, never applied."""
    if f.kind == "bool":
        if isinstance(value, bool):
            return value
        raise Invalid("not a boolean")
    if f.kind == "choice":
        if isinstance(value, str) and value in dict(f.choices):
            return value
        raise Invalid("not one of the choices")
    if f.kind in ("server", "model"):
        if not isinstance(value, str):
            raise Invalid("not text")
        return _text(f, value)
    if f.kind == "url":
        from .notify import channels
        if not isinstance(value, str):
            raise Invalid("not text")
        try:
            return channels.clean_hub_url(value)
        except channels.Invalid as exc:
            raise Invalid(str(exc)) from None
    if f.kind == "addresses":
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise Invalid("not a list of text")
        return [check_address(v) for v in value]
    if f.kind == "home":
        from . import home
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise Invalid("not a list of text")
        try:
            return home.clean_items(value)
        except ValueError as exc:
            raise Invalid(str(exc)) from None
    if value is None and f.nullable:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Invalid("not a number")
    if f.kind == "int" and not isinstance(value, int):
        raise Invalid("not a whole number")
    if isinstance(value, float) and not math.isfinite(value):
        raise Invalid("not finite")
    return _check_range(f, value)


# --- the overrides table ---------------------------------------------------------------

def overrides(conn) -> dict[str, object]:
    """Every valid override in the settings table, key -> value."""
    if conn is None:
        return {}
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    except sqlite3.Error:        # no table yet (a database no hub has migrated)
        return {}
    out = {}
    names = {r["key"] for r in rows}
    for r in rows:
        f = BY_KEY.get(LEGACY.get(r["key"], r["key"]))
        if f is None:
            log.warning("Ignoring unknown setting %r in the database", r["key"])
            continue
        if r["key"] in LEGACY and f.key in names:
            continue                       # the new name is saved: the old row is stale
        try:
            out[f.key] = valid_stored(f, json.loads(r["value"]))
        except (ValueError, TypeError) as exc:
            log.warning("Ignoring setting %s in the database: %s", f.key, exc)
    return out


def rows(conn) -> dict[str, dict]:
    """key -> {changed_at, changed_by} for each stored override."""
    if conn is None:
        return {}
    try:
        return {r["key"]: {"changed_at": r["changed_at"], "changed_by": r["changed_by"]}
                for r in conn.execute("SELECT key, changed_at, changed_by FROM settings")}
    except sqlite3.Error:
        return {}


def effective(base: Config, conn=None) -> Config:
    """The config with the Settings page's overrides applied. `base` (the
    config file over the defaults) is returned itself when nothing is set
    here; callers never change what they get back."""
    found = overrides(conn)
    if not found:
        return base
    cfg = copy.deepcopy(base)
    for key, value in found.items():
        _set(cfg, BY_KEY[key], value)
    return cfg


def source_of(base: Config, f: Field, found: dict) -> str:
    if f.key in found:
        return HERE
    if f.key in getattr(base, "file_keys", ()) or file_value(base, f) != default_of(f):
        return FILE
    return DEFAULT


# --- changing them ---------------------------------------------------------------------

def show(f: Field, value) -> str:
    """A value as text, for the page and for Recent changes."""
    if f.kind == "bool":
        return "on" if value else "off"
    if f.kind in ("addresses", "home"):
        return ", ".join(value) if value else "none"
    if f.kind == "choice":
        return dict(f.choices).get(value, str(value))
    if f.kind in ("url", "server"):
        return value or "not set"
    if value is None:
        return "automatic"
    return f"{value:g}" if isinstance(value, float) else str(value)


def _event(conn, ts: float, title: str, by: str, detail: str | None = None) -> None:
    from . import db
    db.add_event(conn, db.HUB_HOST, ts, "setting", title, detail=detail or f"by {by}")


def save(conn, base: Config, changes: dict[str, object], by: str, now: float | None = None) -> list[str]:
    """Store overrides and log each as a hub-wide event, in one transaction.
    `changes` holds validated values. A value equal to the one already in
    effect is skipped. Returns the keys that changed."""
    now = time.time() if now is None else now
    current = effective(base, conn)
    changed = []
    conn.execute("BEGIN IMMEDIATE")
    try:
        for key, value in changes.items():
            f = BY_KEY[key]
            old = get(current, f)
            if value == old:
                continue
            for legacy, renamed in LEGACY.items():
                if renamed == key:
                    conn.execute("DELETE FROM settings WHERE key = ?", (legacy,))
            conn.execute("INSERT INTO settings (key, value, changed_at, changed_by) VALUES (?, ?, ?, ?) "
                         "ON CONFLICT (key) DO UPDATE SET value = excluded.value, "
                         "changed_at = excluded.changed_at, changed_by = excluded.changed_by",
                         (key, json.dumps(value), now, by))
            _event(conn, now, f"Setting changed: {f.name}: {show(f, old)} → {show(f, value)}"[:300], by)
            changed.append(key)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return changed


def reset(conn, base: Config, key: str, by: str, now: float | None = None) -> bool:
    """Delete an override, so the config file's value (or the default) applies
    again. Returns False when nothing was set."""
    now = time.time() if now is None else now
    f = BY_KEY[key]
    old = get(effective(base, conn), f)
    conn.execute("BEGIN IMMEDIATE")
    try:
        gone = conn.execute("DELETE FROM settings WHERE key = ?", (key,)).rowcount > 0
        for legacy, renamed in LEGACY.items():
            if renamed == key and conn.execute("DELETE FROM settings WHERE key = ?", (legacy,)).rowcount:
                gone = True
        if gone:
            new = file_value(base, f)
            origin = "config file" if source_of(base, f, {}) == FILE else "default"
            _event(conn, now, f"Setting reset: {f.name}: {show(f, old)} → {show(f, new)} ({origin})"[:300], by)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return gone


# --- what the page shows ---------------------------------------------------------------

def describe(base: Config, conn, hub: bool) -> list[dict]:
    """The editable settings grouped for the page: per group, a title and
    each field with its effective value, default, file value and source."""
    found = overrides(conn) if hub else {}
    stored = rows(conn) if hub else {}
    cfg = effective(base, conn) if hub else base
    out = []
    for gid, g in GROUPS.items():
        items = []
        for f in (x for x in FIELDS if x.group == gid):
            value = get(cfg, f)
            src = source_of(base, f, found)
            items.append({
                "field": f, "key": f.key, "value": value, "text": show(f, value),
                "default": show(f, default_of(f)), "file": show(f, file_value(base, f)),
                "source": src, "base_source": source_of(base, f, {}), "set": f.key in found, "meta": stored.get(f.key),
                "range": _range_text(f) if f.lo is not None else "",
            })
        out.append({"id": gid, "hub_only": g["hub_only"], "title": g["title"], "intro": g["intro"],
                    "note": g["note"], "note_title": g.get("note_title", ""), "note_links": g.get("note_links", ()),
                    "fields": items, "guide": GUIDES.get(gid)})
    return out


def read_only(cfg: Config) -> list[dict]:
    """The settings that can only be changed in the config file, with their values."""
    out = []
    for key, label, why in READ_ONLY:
        if key.startswith("@"):
            value = str(getattr(cfg, key[1:]))
            name = key[1:]
        else:
            obj, _, attr = key.rpartition(".")
            value = getattr(getattr(cfg, obj) if obj else cfg, attr)
            name = key
        if isinstance(value, list):
            value = ", ".join(map(str, value)) or "none"
        elif isinstance(value, bool):
            value = "on" if value else "off"
        elif value == "":
            value = "not set"
        out.append({"key": name, "label": label, "value": str(value), "why": why})
    return out
