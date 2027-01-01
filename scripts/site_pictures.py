"""The pictures of the site (docs/images/site), and the month of made-up history they show. scripts/screenshots.py runs this.

Each is one card of a page, taken twice: narrow enough to be read inside a page of text, and as it looks on a phone
(NAME-phone.png). Both have twice the pixels, for sharp text. website/build.py puts them on the pages.
"""

from __future__ import annotations

import json
import math
import zlib
from pathlib import Path

HOUR, DAY = 3600, 86400


def _noise(*key) -> float:
    """0 to 1, always the same for the same words."""
    return zlib.crc32(":".join(map(str, key)).encode()) / 2**32


def _load(host: str, at: float, base: float, swing: float) -> float:
    return max(.5, base + swing * math.sin((at % DAY / DAY - .33) * 2 * math.pi) + base * .5 * (_noise(host, int(at)) - .5))


def _backup(at: float) -> bool:
    return 2 * HOUR <= at % DAY < 2 * HOUR + 2400


def _import(at: float, now: float) -> bool:
    return now - 21 * HOUR <= at < now - 21 * HOUR + 1800


def seed_usage(conn, now: float) -> None:
    from daemonsight import usage
    now = int(now)
    #        host          CPU, swing, memory, disks {name: (percent, more each day)}, network card, Mbit/s
    hosts = (("web-01", 14, 8, 60, {"/": (71, .35)}, "ens3", 6), ("mail", 4, 1.5, 38, {"/": (34, .05)}, "eth0", .4),
             ("workstation", 11, 9, 47, {"/": (42, .1)}, "enp5s0", 3), ("tower", 18, 6, 52, {}, "br0", 40), ("firewall", 9, 5, 31, {"/": (23, 0)}, "igb0", 48))
    slots = [(600, now - (i + 1) * 600) for i in range(288)] + [(HOUR, now - (i + 1) * HOUR) for i in range(30 * 24)]
    rows = []
    for host, cpu, swing, mem, disks, nic, mbit in hosts:
        for step, at in slots:
            v = _load(host, at, cpu, swing)
            share = (2400 / step if step > 2400 else 1) if host == "web-01" and _backup(at) else (1800 / step if step > 1800 else 1) if host == "web-01" and _import(at, now) else 0
            v += share * (80 if _backup(at) else 76)
            rows += [(host, "cpu.percent", step, at, v, min(99, v * 1.35 + 3), step // 60), (host, "mem.percent", step, at, m := mem + 3 * _noise(host, "m", at // HOUR), m + 1, step // 60)]
            rows += [(host, f"disk.{d}.percent", step, at, p - grow * (now - at) / DAY, p - grow * (now - at) / DAY, step // 60) for d, (p, grow) in disks.items()]
            net = mbit * 1e6 * (.4 + _noise(host, "n", at // 1800)) * (1 + 3 * share)
            rows += [(host, f"net.{nic}.rx_bps", step, at, net * .4, net * .9, step // 60), (host, f"net.{nic}.tx_bps", step, at, net, net * 2.2, step // 60)]
    conn.executemany("INSERT OR REPLACE INTO usage (host,name,step,ts,avg,high,n) VALUES (?,?,?,?,?,?,?)", rows)

    gib, hours = 2**30, {}
    for step, at in slots:
        if step != 600:
            continue
        v = conn.execute("SELECT avg FROM usage WHERE host='web-01' AND name='cpu.percent' AND step=600 AND ts=?", (at,)).fetchone()[0]
        extra = {"backup.service": ("restic", 78)} if _backup(at) else {"container app": ("import-orders (python)", 74)} if _import(at, now) else {}
        plain = v - sum(x[1] for x in extra.values())
        part = {"container app": ("uvicorn", plain * .45), "container db": ("postgres", plain * .3), "caddy.service": ("caddy", plain * .12), "docker.service": ("dockerd", plain * .05)}
        mem = {"container app": .7, "container db": .9, "caddy.service": .08, "docker.service": .12, "backup.service": .5}
        units = {}
        for name in {**part, **extra}:
            programs = {p: c * 24 for p, c in (part.get(name), extra.get(name)) if p} if name in part and name in extra else {(x := part.get(name) or extra[name])[0]: x[1] * 24}
            own = int(mem[name] * gib)
            units[name] = {"cpu": sum(programs.values()), "mem": [own * 40, 0, own * 6, own * 46], "programs": programs}
        first = max(((u, p, c / 24) for u, x in units.items() for p, c in x["programs"].items()), key=lambda x: x[2])
        slot = usage.short({"at": at, "part": 1, "n": 40, "s": 2400, "all": v * 24, "units": units, "high": {"at": at + 90, "cpu": min(99, v * 1.35), "top": [[*first[:2], first[2] * 1.2]]}})
        hours.setdefault(at // HOUR * HOUR, []).append(slot)
        conn.execute("INSERT OR REPLACE INTO usage_programs (host,step,ts,part,n,data) VALUES ('web-01',600,?,1,40,?)", (at, json.dumps(slot)))
    for hour, got in hours.items():
        whole = usage.short(usage.merge(got))
        conn.execute("INSERT OR REPLACE INTO usage_programs (host,step,ts,part,n,data) VALUES ('web-01',3600,?,0,?,?)", (hour, whole["n"], json.dumps({**whole, "at": hour, "part": 0})))


def seed_history(conn, now: float) -> None:
    """The open findings came up over the last two months, others are fixed, and two keep coming back."""
    from daemonsight import db
    for f in conn.execute("SELECT id,rule,key,deadline_days FROM findings WHERE resolved_at IS NULL").fetchall():
        ago = _noise(f["rule"], f["key"]) * (1.5 if f["deadline_days"] else 55) * DAY + 1800
        conn.execute("UPDATE findings SET first_seen=? WHERE id=?", (now - ago, f["id"]))
    conn.execute("UPDATE findings SET first_seen=? WHERE host='web-01' AND rule='ctr.down' AND resolved_at IS NULL", (now - 5400,))
    conn.execute("UPDATE findings SET first_seen=? WHERE host='web-01' AND rule='svc.failed' AND resolved_at IS NULL", (now - 10 * HOUR,))
    fixed = [("web-01", "ctr.down", "worker", "high", "Container worker is down", d, .1) for d in (3, 8, 9, 15, 22)]
    fixed += [("web-01", "svc.failed", "backup.service", "high", "backup.service failed", d, .3) for d in (7, 14, 21)]
    fixed += [("web-01", "cve.package", "openssl", "critical", "openssl: 2 CVEs, fixed in an update", 12, 1.2), ("web-01", "pkg.security", "security", "medium", "Security updates are pending", 19, 2),
              ("mail", "cve.package", "postfix", "high", "postfix: 1 CVE, fixed in an update", 17, 1.5), ("mail", "sys.disk", "/", "high", "Disk / is 92% full", 25, 1),
              ("tower", "ctr.down", "photos", "high", "Container photos is unhealthy", 11, .4), ("tower", "sys.memory", "mem", "medium", "Memory has averaged 93% for 10 minutes", 6, .2),
              ("web-01", "expose.unexpected", "8080/tcp", "high", "Port 8080/tcp is reachable from the internet", 20, 3), ("web-01", "route.upstream_failing", "app:80", "medium", "Upstream app:80 is failing", 13, 2),
              ("firewall", "opnsense.service_stopped", "ntpd", "medium", "Service ntpd is stopped", 23, 4)]
    for host, rule, key, severity, title, ago, days in fixed:
        conn.execute("INSERT INTO findings (host,rule,key,severity,title,detail,link,first_seen,last_seen,resolved_at) VALUES (?,?,?,?,?,'','/',?,?,?)",
                     (host, rule, key, severity, title, now - ago * DAY, now - (ago - days) * DAY, now - (ago - days) * DAY))
    for d in range(1, 30):
        n = int(_noise("ban", d) ** 2 * 14)
        if n:
            db.add_event(conn, "web-01", now - d * DAY + 3 * HOUR, "ban", f"sshd banned {n} address{'es' if n != 1 else ''}", link="/fail2ban#jail-sshd")
        if _noise("restart", d) > .72:
            db.add_event(conn, "web-01", now - d * DAY + 5 * HOUR, "ctr_restart", "Container worker restarted", link="/services#ctr-worker")
    db.add_event(conn, "web-01", now - 20 * DAY, "port_new", "New listener 8080/tcp", link="/exposure")
    db.add_event(conn, "mail", now - 13 * DAY, "host_silent", "Stopped reporting", link="/")


def seed_channels(conn, data_dir, now: float) -> None:
    from daemonsight.notify import channels
    from tests.test_notify import form
    values, secret, _drop, errors = channels.parse_form(form("ntfy", name="Phone", ntfy_server="https://ntfy.example.com", ntfy_topic="servers-4f9c2a", mode="both"), None, secret_saved_now=False)
    if errors:
        raise SystemExit(f"The sample channel was refused: {errors}")
    channels.create(conn, data_dir, values, secret, "admin", now)


def seed_answer(conn, cfg, now: float) -> None:
    """One answered question, made up for the picture. What it says about parity, sectors and cables is in Unraid's documentation:
    "Array health and maintenance" and "SMART reports and disk health" (docs.unraid.net, read 2026-12-31)."""
    from contextlib import closing

    from daemonsight.logs import counts, store
    with closing(store._reader(counts._path(cfg))) as c:
        key, title = c.execute("SELECT id, text FROM problem_name WHERE text LIKE 'md: disk%'").fetchone()
    answer = {"meaning": "Unraid could not read one sector of disk 3. With a parity disk, the missing data can be worked out from the other disks, so nothing is lost yet. "
                         "Errors that keep coming usually mean a loose cable or a disk that is wearing out.",
              "steps": ["Look at the SMART report of disk 3. If the pending or reallocated sectors rise, plan to replace the disk",
                        "If only the UDMA CRC errors rise, shut the server down and reseat the disk's data and power cables",
                        "Check that your backups are current. While this disk has errors, a second bad disk can cost data",
                        "If the disk's report is bad, replace the disk. Unraid then rebuilds its contents, which takes hours"],
              "unsure": "The log line doesn't say whether the disk or its cable is at fault. Only the disk's own report can tell.", "read": ["Unraid documentation, SMART reports and disk health", "smartctl(8), Attributes"]}
    conn.execute("INSERT INTO ai_answers (about,title,provider,model,question,answer,asked_at,asked_by,done_at,tokens_in,tokens_out) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 (f"problem:{key}", title, "ollama", "qwen3.5:9b", "A repeated log problem on a small network.", json.dumps(answer), now - 95, "admin", now - 60, 912, 1480))


def chat_net():
    """A stand-in for Ollama with one answer, made up for the picture. Its points are about findings and a log problem of the sample hub."""
    import httpx

    from daemonsight.ai import providers

    def answer(request):
        asked = json.loads(request.content)["messages"][-1]["content"]
        def mark(words):
            return next(line[3:line.index("]")] for line in asked.split("\n") if line.startswith("- [") and words in line)
        points = [("Port 5432 is the database's own port, and it is open on every interface. If only programs on this host use it, publish it on 127.0.0.1.", mark("Port 5432/tcp")),
                  ("The nightly backup failed. Read why before you change anything else, so that you have a way back.", mark("backup.service failed")),
                  ("The photo site answers with an error. The program behind it is probably stopped.", mark("answered 502"))]
        says = {"answer": "Close the open database port first, then get the backup running again. Both are on web-01.", "points": [{"text": t, "about": m} for t, m in points],
                "unsure": "The summary doesn't say why the backup failed."}
        return httpx.Response(200, json={"model": "qwen3.5:9b", "message": {"content": json.dumps(says)}, "done_reason": "stop", "prompt_eval_count": 2100, "eval_count": 900})
    return providers.Net(httpx.MockTransport(answer))


def seed_encryption(conn, cfg, now: float) -> None:
    """What web-01 uses, with one of each state. Key exchange and Tailscale are new, the rest is what most hosts have."""
    from daemonsight import db, encryption

    def site(name, *keys, hybrid=True):
        return {"name": name, "keys": list(keys), "public": True, "hybrid": hybrid, "error": None}
    db.put_snapshot(conn, "web-01", "encryption", now - 600, True, None, {
        "available": True,
        "ssh": {"installed": True, "error": None, "kex": ["mlkem768x25519-sha256", "curve25519-sha256"], "hostkeys": [{"type": "ssh-rsa", "bits": 3072}, {"type": "ssh-ed25519", "bits": None}], "accepts_dsa": False},
        "web": {"server": True, "sites": [site("old.example.com", "RSA 2048", "P-256"), site("photos.example.com", "P-256", "P-384"), site("shop.example.com", "P-384", "P-384")], "skipped": 0, "error": None},
        "wireguard": {"installed": True, "peers": [{"iface": "wg0", "peer": "a", "psk": False}], "error": None},
        "tailscale": {"installed": True, "version": "1.106.6", "state": "Running", "error": None}})
    encryption.check(conn, cfg, "web-01", now)


def seed(conn, data_dir, now: float) -> None:
    seed_usage(conn, now)
    seed_history(conn, now)
    seed_channels(conn, data_dir, now)


OPEN = "#problems details summary"
#        name            page                      card                          open this first   at most this high, and on a phone
PICTURES = (
    ("hosts", "/", "#hosts", None, 900, 1100),        # a wide table: see WIDER
    ("activity", "/logs", "#activity", None, 900, 1000),
    ("problems", "/logs", "#problems", OPEN, 900, 1000),
    ("lines", "/logs", "#lines", None, 560, 800),
    ("new-sender", "/logs", "#new-senders", None, 900, 900),
    ("findings", "/h/web-01/", "#findings", None, 760, 1000),
    ("exposure", "/h/web-01/exposure", "#listeners", None, 900, 900),
    ("source", "/h/web-01/exposure", "#src-l-1", "[popovertarget=src-l-1]", 1100, 1300),
    ("settings", "/settings/general", "#retention", None, 900, 1100),
    ("usage", "/usage?host=web-01", "#charts", None, 900, 1000),
    ("busy", "/usage?host=web-01", "#busy", None, 700, 900),
    ("history", "/history", "#open", None, 900, 1000),
    ("again", "/history", "#again", None, 900, 900),
    ("journal", "/hosts/mail/manage", "#manage-journal", None, 900, 900),
    ("add-host", "/hosts/new", "main form.card", None, 900, 900),
    ("add-system", "/remotes/new", "main form.card", None, 1300, 1500),
    ("add-opnsense", "/remotes/new?kind=opnsense", "main form.card", None, 1300, 1500),
    ("add-unifi", "/remotes/new?kind=unifi", "main form.card", None, 1300, 1500),
    ("add-github", "/remotes/new?kind=github", "main form.card", None, 1300, 1500),
    ("unraid-disks", "/h/tower/disks", "main section.card", None, 700, 900),
    ("unraid-containers", "/h/tower/containers", "main section.card", None, 700, 900),
    ("firewall-rules", "/h/firewall/firewall", "main section.card", None, 700, 900),
    ("repositories", "/h/github/alerts", "main section.card", None, 800, 900),
    ("sign-ins", "/logs?kind=signin", "#lines", None, 560, 800),
    ("busiest", "/logs", "#busiest", None, 900, 900),
    ("suspicious", "/logs", "#stopped", None, 700, 900),
    ("encryption", "/h/web-01/access", "#encryption", None, 900, 1300),
    ("steps", "/h/web-01/", "#findings .list-group-item", "#findings .list-group-item details.ds-howto summary", 900, 900),
    ("accept", "/h/web-01/", "#findings .list-group-item", "#findings .list-group-item details.ds-accept summary", 900, 900),
    ("usage-all", "/usage", "#charts", None, 900, 1000),
    ("programs", "/usage?host=web-01", "#programs", None, 900, 1000),
    ("events", "/history", "#events", None, 900, 900),
    ("channel", "/settings/notify/new?kind=ntfy", "main form.card", None, 1500, 1700),
    ("channels", "/settings/notifications", "#notify-channels", None, 900, 900),
)

WIDER = {"hosts": 1400}


def _settle(page, shots) -> None:
    """Like `settle` there, without waiting for half a second in which nothing is asked: these pages have it all in them."""
    page.add_style_tag(content=shots.FREEZE_CSS)
    page.wait_for_function("document.fonts.status === 'loaded' && [...document.images].every(i => i.complete)")
    page.evaluate("document.activeElement && document.activeElement.blur()")
    page.wait_for_timeout(120)


def _card(page, selector: str, path: Path, limit: int) -> None:
    card = page.locator(selector).first
    box = card.evaluate("e => { const r = e.getBoundingClientRect(); return {x: r.x, y: r.y + scrollY, width: r.width, height: r.height}; }")
    if box["height"] > limit:                       # end below a whole row
        ends = card.evaluate("e => [...e.querySelectorAll('tbody tr, .list-group-item, .card-body, .ds-set-row')].map(x => x.getBoundingClientRect().bottom - e.getBoundingClientRect().top)")
        box["height"] = max([e for e in ends if 0 < e <= limit], default=limit)
    page.screenshot(path=str(path), full_page=True, clip=box)


def alert_email(conn, now: float) -> str:
    """The email about three findings of the sample hub that opened."""
    from datetime import timezone

    from daemonsight.notify import engine, render
    rows = [{**f, "kind": "opened", "ts": now, "prev_severity": None, "deadline_ts": engine.deadline_of(f)} for f in engine.open_state(conn)
            if f["host"] == "web-01" and f["severity"] in ("critical", "high")][:3]
    return render.email_html(engine.build_alert_note(rows, {"mode": "immediate"}, "https://daemonsight.example.com", now, timezone.utc), None)


def take(browser, base: str, out: Path, shots, alert: str) -> None:
    """`shots` is scripts/screenshots.py: its login, settling and saving."""
    out.mkdir(parents=True, exist_ok=True)
    sizes = (("", {"viewport": {"width": 1040, "height": 900}}), ("-phone", {"viewport": {"width": 390, "height": 844}, "has_touch": True, "is_mobile": True}))

    def start(size):
        ctx = browser.new_context(color_scheme="dark", reduced_motion="reduce", locale="en-US", timezone_id="UTC", device_scale_factor=2, bypass_csp=True, **size)
        ctx.add_cookies([{"name": "theme", "value": "dark", "url": base}])
        page = ctx.new_page()
        shots.login(page, base)
        return ctx, page

    for tail, size in sizes:
        ctx, page = start(size)
        at, opened = None, False
        for name, url, selector, first, wide, phone in PICTURES:
            if not tail:
                page.set_viewport_size({"width": WIDER.get(name, 1040), "height": 900})
            if (url, page.viewport_size["width"]) != at or opened:       # several cards of one page: open it once
                page.goto(base + url)
                _settle(page, shots)
            at, opened = (url, page.viewport_size["width"]), bool(first)
            if first:
                page.locator(first).first.click()
            page.evaluate("scrollTo(0, 0)")
            _card(page, selector, out / f"{name}{tail}.png", phone if tail else wide)
        page.goto(base + "/logs")                   # one problem by itself: follow its link
        page.locator("#problems tbody a").first.click()
        _settle(page, shots)
        _card(page, "#activity", out / f"one-problem{tail}.png", 1000 if tail else 900)
        page.goto(base + "/history")                # one finding that keeps coming back
        page.locator("#again tbody a").first.click()
        _settle(page, shots)
        _card(page, "#finding", out / f"one-finding{tail}.png", 900)
        page.set_content(alert)
        _settle(page, shots)
        page.locator("table table").first.screenshot(path=str(out / f"alert{tail}.png"))
        ctx.close()
    for tail, size in sizes:                        # last: it adds a host
        ctx, page = start(size)
        page.goto(base + "/settings/ai")            # asking an AI: off in the other pictures, as it is on a new hub
        page.select_option("#f-ai-provider", "ollama")
        page.fill("#f-ai-ollama_url", "http://192.0.2.20:11434")
        _settle(page, shots)
        _card(page, "#ai", out / f"ask-settings{tail}.png", 900)
        page.locator("#ai .card-footer button.btn-primary").click()
        page.goto(base + "/logs")
        page.locator("#problems tbody tr", has_text="md: disk").locator("summary").click()
        page.locator("#problems tbody tr", has_text="md: disk").locator("a.btn").click()
        _settle(page, shots)
        _card(page, "#answer .card", out / f"ask-answer{tail}.png", 1300)
        page.goto(base + "/logs")
        page.locator("#problems tbody tr", has_text="answered 502").first.locator("summary").click()
        page.locator("#problems tbody tr", has_text="answered 502").first.locator("a.btn").click()
        _settle(page, shots)
        _card(page, "#question", out / f"ask-question{tail}.png", 1000)
        page.goto(base + "/logs")
        page.locator("[data-ds-chat=open]").click()
        page.locator(".ds-chat-tips button, .ds-chat-link").first.wait_for()
        if not tail:                                # the phone shows the same chat
            page.locator(".ds-chat-tips button").first.click()
            page.locator("#ds-chat button[value=send]").click()
        page.locator(".ds-chat-link").first.wait_for()
        page.locator("#ds-chat").screenshot(path=str(out / f"chat{tail}.png"))
        page.locator("[data-ds-chat=close]").click()
        page.goto(base + "/hosts/new")              # what to run on a new host; the address here is this script's own
        page.fill("#name", "web-02" if not tail else "web-03")
        page.locator("button[type=submit].btn-primary").click()
        _settle(page, shots)
        page.evaluate("""([from, name]) => { const w = document.createTreeWalker(document.getElementById('install'), NodeFilter.SHOW_TEXT);
            while (w.nextNode()) w.currentNode.data = w.currentNode.data.replaceAll(from, 'https://daemonsight.example.com').replaceAll(name, 'web-02'); }""", [base, "web-03"])
        _card(page, "#install", out / f"commands{tail}.png", 900)
        ctx.close()
