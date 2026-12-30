"""Which UniFi software a controller system runs, and the CVEs that affect it, for the `unifi.cves` finding and the Overview card.

The hub's CVE chore (cve/run.py) matches each enabled UniFi system against Ubiquiti's CVE records (cve/ubiquiti.py) under the
pseudo-host `unifi:<system id>`. This module says what to match (`installed`) and reads the matches back (`load`).

Where each version comes from:

* UniFi Network: the Integration API's `/v1/info`.
* Access points and switches: the device list's `firmwareVersion`. A gateway too, unless it is the console itself.
* UniFi OS on a console: `console_display_version` in the Network application's `stat/sysinfo`. The field is known from the aiounifi
  library (https://github.com/Kane610/aiounifi, models/system_information.py), not from a console seen here.
* UniFi OS Server: the controller does not say (checked live on 2026-12-30 against 5.1.21: `/api/system` gives the type and no version;
  `/proxy/users/api/v2/info` has `ucore_version` 5.1.117, the version of one component. It is higher than the fixed 5.1.37 of flaws the
  server does have, so it must not be used). When it runs as a container on an Unraid system the hub reads, the image's own label
  says it. Only an image whose label is known to hold the UniFi OS version counts (`OS_IMAGES`): another project's image
  carries its own release number there ("v2.0.0"), which would match everything or nothing.

Anything whose version is not known is listed as "not checked", with the reason, and `unifi.os_unchecked` says it as a finding: a system
that cannot be checked must not look like one with no CVEs.

Severity follows the host and image rule (cve/priority.py, CISA BOD 26-04). A console, a gateway, an access point and a switch are
network devices, which CISA's guidance treats as publicly exposed (as for a firewall). One rule is outside that table: a CVE that CISA has not
rated yet and that Ubiquiti rates Critical (CVSS 9.0 or more) counts as High at least, due in 14 days, until CISA's rating is in.
CVE.org has a new flaw days before CISA rates it, and the table's estimate for an unrated one is "partial impact, not automatable",
which would put a sign-in bypass at 60 days. DaemonSight's own choice, in the way of the advisory floor in opnsense_cves.py.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .. import db, settings
from ..cve import exposure, match, priority, store as cve_store, ubiquiti
from . import docker_storage, store, unifi

OS_IMAGES = ("giiibates/unifi-os-server",)          # images whose org.opencontainers.image.version is the UniFi OS version
VERSION_LABEL = "org.opencontainers.image.version"
UNRATED_CRITICAL = 9.0
UNRATED_DAYS = 14
EXPOSURE = exposure.Exposure(True, "it is a network device or its controller, which CISA's guidance treats as public", False)
KIND_LABEL = {"access point": ("ap", "UniFi access points"), "switch": ("switch", "UniFi switches")}


def _host_of(url: str | None) -> tuple[str, int | None]:
    try:
        u = urlsplit(url or "")
        return (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return "", None


def server_container(conn, url: str) -> dict:
    """The container that answers at the controller's address, on an Unraid system the hub reads: {"version", "why", "where"}.
    `version` is "" with the reason in `why` when it cannot be told."""
    host, port = _host_of(url)
    same = [r for r in store.all_rows(conn) if r["kind"] == "unraid" and r["enabled"] and _host_of(r["url"])[0] == host]
    if not host or not same:
        return {"version": "", "where": "", "why": "UniFi OS Server doesn't report its version, and the hub reads no Unraid system at its address"}
    for r in same:
        snap = db.get_snapshot(conn, r["id"], "unraid_docker")
        found = next((c for c in ((snap.data if snap else None) or {}).get("containers", [])
                      if c.get("state") == "RUNNING" and any(p.get("public") == port and p.get("type", "TCP") == "TCP" for p in c.get("ports") or [])), None)
        if found is None:
            continue
        where = f"container {found['name']} on {r['id']}"
        ds = db.get_snapshot(conn, r["id"], docker_storage.SNAPSHOT)
        data = (ds.data if ds else None) or {}
        # The image the container runs, by id: the tag may point at a newer image that was pulled and not started.
        iid = next((c.get("image_id") for c in data.get("containers") or [] if c.get("name") == found["name"]), None)
        img = next((i for i in data.get("images") or [] if iid and i.get("id") == iid), None)
        if img is None:
            return {"version": "", "where": where, "why": f"the hub can't read the image of the {where}: the Docker reader isn't set up there or hasn't answered yet"}
        repos = docker_storage.image_repos(img) | {docker_storage.repo_of(found.get("image") or "")}
        if not repos & set(OS_IMAGES):
            return {"version": "", "where": where, "why": f"the image of the {where} doesn't say which UniFi OS version is in it"}
        version = str((img.get("labels") or {}).get(VERSION_LABEL) or "")
        if not ubiquiti.vkey(version):
            return {"version": "", "where": where, "why": f"the image of the {where} has no readable version label"}
        return {"version": version, "where": where, "why": ""}
    return {"version": "", "where": "", "why": f"UniFi OS Server doesn't report its version, and no running container on {same[0]['id']} answers at port {port}"}


def installed(conn, host: str, url: str) -> list[dict]:
    """What this system runs: [{"key", "label", "names", "version", "source", "why", "devices", "reading"}]. `version` is "" when it is not
    known (`why` says it). `reading`: the hub has not read that part yet, so nothing can be said."""
    snaps = db.get_snapshots(conn, host)

    def data(name: str) -> dict | None:
        s = snaps.get(name)
        return s.data if s and s.data and s.data.get("available") is not False else None

    def item(key, label, names, version="", source="", why="", devices=(), reading=False) -> dict:
        if version and not ubiquiti.vkey(version):
            version, why = "", f"its version, {version}, is not one DaemonSight can compare"
        return {"key": key, "label": label, "names": list(names), "version": version.strip().lstrip("vV"), "source": source, "why": why,
                "devices": list(devices), "reading": reading}

    out = []
    info = data("unifi_info")
    if info is None:
        out.append(item("network", "UniFi Network", ubiquiti.NETWORK_NAMES, why="the hub hasn't read it yet", reading=True))
    else:
        out.append(item("network", "UniFi Network", ubiquiti.NETWORK_NAMES, info.get("version") or "", "the controller", "the controller gave no version"))
    con = data("unifi_console")
    fam = None
    if con is None:
        out.append(item("os", "UniFi OS", (), why="the hub hasn't read it yet", reading=True))
    elif con.get("type"):
        fam = ubiquiti.family(con["type"])
        if fam is None:
            out.append(item("os", f"UniFi OS ({con['type']})", (), why=f"DaemonSight doesn't know which CVE records cover a {con['type']}"))
        elif fam[0] == "UniFi OS Server":
            c = server_container(conn, url)
            out.append(item("os", fam[0], fam[1], c["version"], f"the image label of the {c['where']}", c["why"]))
        else:
            out.append(item("os", f"UniFi OS on {fam[0]}", fam[1], con.get("version") or "", "the controller",
                            "the controller gave no UniFi OS version to this key"))
    groups: dict[tuple, list[str]] = {}
    for d in (data("unifi_devices") or {}).get("devices", []):
        kind = unifi.kind_of(d)
        if kind in KIND_LABEL:
            key, label = KIND_LABEL[kind]
            names = ubiquiti.device_names(kind, d["model"])
        elif kind == "gateway":
            f = ubiquiti.family(d["model"])
            if f and fam and f[0] == fam[0]:
                continue                            # the console is this gateway: listed above
            key, label, names = "gateway", f[0] if f else f"Gateway ({d['model'] or 'model unknown'})", f[1] if f else ()
        else:
            continue
        groups.setdefault((key, label, tuple(names), d["firmware"]), []).append(d["name"])
    for (key, label, names, fw), devs in sorted(groups.items()):
        out.append(item(key, label, names, fw if names else "", "the controller's device list",
                        "DaemonSight doesn't know which CVE records cover this model" if not names else "the controller gave no firmware version", devs))
    return out


def checkable(items: list[dict]) -> list[dict]:
    return [i for i in items if i["version"]]


def plans(conn) -> dict[str, list[dict]]:
    """system id -> what to match, for every enabled UniFi system (the chore's list)."""
    return {r["id"]: checkable(installed(conn, r["id"], r["url"])) for r in store.all_rows(conn) if r["kind"] == "unifi" and r["enabled"]}


def _rate(cves: list[dict], epss_automatable: float) -> list[dict]:
    """The CVEs with their "rating", "severity" and "days", most urgent first. See the module text for the unrated Critical rule."""
    out = priority.attach(cves, True, epss_automatable)
    for c in out:
        r = c["rating"]
        c["severity"], c["days"], c["floor"] = r.severity, r.days, False
        if r.auto_estimated and r.impact_estimated and (c.get("cvss_score") or 0) >= UNRATED_CRITICAL \
                and priority.worse_severity(r.severity, "high") != r.severity:
            c["severity"], c["days"], c["floor"] = "high", UNRATED_DAYS, True
    out.sort(key=lambda c: (c["days"] is None, c["days"] or 0, priority.sort_key(c)))
    return out


def load(cfg, conn, host: str) -> dict:
    """{"state": "off" | "pending" | "ok", "items": [`installed` entries, each with "cves" (rated, most urgent first) and "newest" (the
    highest fixed version)], "note", "error", "ok_at"}. `off`: CVE matching is switched off. `pending`: not matched for what runs now."""
    row = store.get(conn, host)
    items = installed(conn, host, row["url"]) if row else []
    out = {"state": "pending", "items": [{**i, "cves": [], "newest": ""} for i in items], "note": "", "error": "", "ok_at": None}
    eff = settings.effective(cfg, conn)
    priority.use(eff.data_dir)
    if not eff.cve.enabled:
        out["state"] = "off"
        return out
    cdb = cve_store.connect_reader(cfg.cve_db_path)
    if cdb is None:
        return out
    try:
        f = cdb.execute("SELECT status, ok_at, detail FROM feed WHERE name = ?", (ubiquiti.NAME,)).fetchone()
        if f is not None:
            out["ok_at"], out["error"] = f["ok_at"], f["detail"] if f["status"] == "error" else ""
        done = cdb.execute("SELECT inv_hash, note FROM matched WHERE host = ?", (ubiquiti.pseudo_host(host),)).fetchone()
        if done is None or done["inv_hash"] != ubiquiti.plan_hash(checkable(items)):
            return out
        out["state"], out["note"] = "ok", done["note"] or ""
        rows = match.host_cves(cdb, ubiquiti.pseudo_host(host), (ubiquiti.STATE,))
        descr = dict(cdb.execute("SELECT cve, descr FROM ui_cve").fetchall())
        for i in out["items"]:
            if not i["version"]:
                continue
            hits = ubiquiti.find(cdb, i["names"], i["version"])
            mine = [{**r, "fixed": hits[r["cve"]], "descr": r["descr"] or descr.get(r["cve"], "")}
                    for r in rows if r["source"] == i["label"] and r["cve"] in hits]
            i["cves"] = _rate(mine, eff.cve.epss_automatable)
            i["newest"] = max((c["fixed"] for c in mine if c["fixed"]), key=ubiquiti.vkey, default="")
    finally:
        cdb.close()
    return out


def steps_by_version(cves: list[dict]) -> list[tuple[str, int]]:
    """[(fixed version, how many CVEs are gone from it on)], lowest first: what each update step brings."""
    seen = sorted({c["fixed"] for c in cves if c["fixed"]}, key=ubiquiti.vkey)
    return [(v, sum(1 for c in cves if c["fixed"] and ubiquiti.vkey(c["fixed"]) <= ubiquiti.vkey(v))) for v in seen]


def cve_url(cve: str) -> str:
    return f"https://www.cve.org/CVERecord?id={cve}"
