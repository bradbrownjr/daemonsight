"""The charts and lists of the Logs page: numbers from `logs/counts.py`, places and addresses for the template."""

from __future__ import annotations

import sqlite3
import time
from dataclasses import replace

from ..config import Config
from ..logs import counts, guide
from ..remote import devices
from .ai_routes import about_problem, problem_url
from .log_views import BAR_SECONDS, BARS, LEVELS, Ask, _iso, _views

PLOT, HEAD = 120, 12        # height of a chart in pixels, and the room above its highest bar
TICKS = (300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 2 * 86400, 7 * 86400, 14 * 86400, 28 * 86400, 56 * 86400)
SPARK = 24
SHOWN, ALL = 6, 100         # problems in the list, and after "Show all"
NO_PICK = dict.fromkeys(("p", "port", "dev", "name", "app", "src", "until", "all"))


def nice(most: int) -> int:
    """The top of an axis: a round number that is not below `most`."""
    power = 10 ** (len(str(max(1, most))) - 1)
    return next(k * power for k in (1, 2, 4, 6, 8, 10) if k * power >= most)


def short(n: float) -> str:
    return f"{n / 1e6:g}M" if n >= 1e6 else f"{int(n):,}"


def _place(i: int, n: int) -> dict:
    return {"x": f"{(i + .06) * 100 / n:.3f}%", "w": f"{88 / n:.3f}%"}


def _ticks(ask: Ask) -> list[dict]:
    length, zone = ask.end - ask.start, int(time.localtime(ask.now).tm_gmtoff)
    every = next((t for t in TICKS if length / t <= 9), TICKS[-1])
    out = []
    for t in ask.slots:
        # A bar can start a little before the tick's time when it stands for several hours.
        mark = -(-(t + zone) // every) * every - zone
        if t <= mark < t + ask.step and 0.015 < (mark - ask.start) / length < 0.985:
            out.append({"x": f"{(mark - ask.start) * 100 / length:.3f}%", "iso": _iso(mark), "day": every >= 86400,
                        "text": time.strftime("%b %-d" if every >= 86400 else "%H:%M", time.gmtime(mark)), "odd": len(out) % 2 == 1})
    return out


def _chart(ask: Ask, title: str, tone: str, values: list[int], bad: list[int], ticks: list[dict]) -> dict:
    top = nice(max(values))
    bars = []
    for i, (t, n, b) in enumerate(zip(ask.slots, values, bad)):
        h = round(max(2, (PLOT - HEAD) * n / top), 1) if n else 0
        utc = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))
        bars.append({**_place(i, len(values)), "hx": f"{i * 100 / len(values):.3f}%", "hw": f"{100 / len(values):.3f}%", "y": PLOT - h, "h": h, "n": f"{n:,}", "bad": f"{b:,}",
                     "a": t, "b": t + ask.step, "from": _iso(t), "to": _iso(t + ask.step), "utc": utc, "any": n > 0,
                     "out": ask.win is not None and not (t < ask.win[1] and t + ask.step > ask.win[0]),
                     "url": ask.url(hash_="activity", win=f"{t}-{t + ask.step}", until=None)})
    inside = [n for n, x in zip(values, bars) if not x["out"]]
    return {"title": title, "tone": tone, "total": f"{sum(values):,}", "part": f"{sum(inside):,}" if ask.win else None, "bars": bars, "ticks": ticks,
            "axis": [{"y": HEAD, "text": short(top)}, *([{"y": (PLOT + HEAD) / 2, "text": short(top / 2)}] if top % 2 == 0 else []), {"y": PLOT, "text": "0"}]}


def _ranked(rows: list[dict]) -> list[dict]:
    most = max((r["n"] for r in rows), default=1)
    return [{**r, "n": f"{r['n']:,}", "w": f"{max(.6, r['n'] * 100 / most):.1f}"} for r in rows]


def _device(ask: Ask, address: str) -> dict:
    d = ask.devices.get(address) or {}
    return {"text": d["name"], "more": " · ".join(filter(None, (address, d["note"], d["maker"])))} if d.get("name") else {"text": address, "more": d.get("maker") or ""}


def _chips(ask: Ask) -> list[dict]:
    """What the page is narrowed to by a click, each with the way back."""
    out = []
    if ask.chosen:
        out.append({"text": devices.in_text(ask.chosen["text"], ask.devices), "more": ask.chosen["detail"], "off": ask.url(hash_="activity", **NO_PICK)})
    elif "port" in ask.pick:
        out.append({"text": f"Blocked from outside, port {ask.pick['port']}", "off": ask.url(hash_="activity", **NO_PICK)})
    elif "name" in ask.pick:
        out.append({"text": f"{devices.in_text(ask.pick['dev'], ask.devices)} looking up {ask.pick['name']}", "off": ask.url(hash_="activity", **NO_PICK)})
    elif "app" in ask.pick:
        out.append({"text": f"{ask.pick['app'] or 'No program name'} on {ask.names.get(ask.pick['src'], ask.pick['src'])}", "off": ask.url(hash_="activity", **NO_PICK)})
    if ask.at is None:
        for span, drop in ((ask.view, {"view": None, "win": None}), (ask.win, {"win": None})):
            if span:
                a, b = span
                out.append({"from": _iso(a), "to": _iso(b), "text": f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(a))} to {time.strftime('%Y-%m-%d %H:%M', time.gmtime(b))} UTC",
                            "zoom": ask.url(hash_="activity", view=f"{a}-{b}", win=None, until=None) if span is ask.win and b - a > 300 else None,
                            "off": ask.url(hash_="activity", until=None, **drop)})
    return out


def _help(ask: Ask, x: dict) -> dict:
    """What the guide says about a problem, or a web search for it when it says nothing. After that, the way to ask an AI, when one is set up."""
    got = guide.find(x["app"], x["text"], x["detail"], ask.devices) or {"what": None, "steps": [], "search": guide.search(x["app"], x["text"], ask.hide)}
    return {**got, "ask": {"url": problem_url(x["id"]), "done": about_problem(x["id"]) in ask.answered} if ask.ai else None}


def _mark(ask: Ask, key: str, hidden: set[str], back: str) -> dict:
    """What the button of a problem says and where it leads back to."""
    was = ask.resolved.get(key)
    return {"id": key, "back": back, "state": "open" if not was else "resolved" if key in hidden else "back",
            "at": _iso(was["marked_at"]) if was else None, "text": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(was["marked_at"])) if was else None}


def charts(cfg: Config, ask: Ask, more: bool = False, only_resolved: bool = False) -> dict:
    v, st = _views(), counts.state(cfg)
    out = {"chips": _chips(ask), "charts": [], "problems": [], "lists": [], "note": [], "waiting": False, "every": 60,
           "live": ask.at is None and not ask.win and not ask.view and not ask.before, "self": ask.url("/logs/charts", all="1" if more else None, resolved="1" if only_resolved else None), "only_resolved": only_resolved, "mark": None}
    out["help"] = _help(ask, ask.chosen) if ask.chosen else None
    if st["error"]:
        out["note"].append(f"The last count was not complete: {st['error']}.")
    elif st["checked"] and ask.now - st["checked"] > 600:
        out["note"].append(f"Lines were last counted {v.fmt_ago(st['checked'], ask.now)}, so the newest are missing here.")
    if st["first"] is None:
        out.update(waiting=True, every=5)
        return out
    if st["checked"] is None:
        out["note"].append("Older lines are still being counted.")
        out["every"] = 5
    a, b = ask.scope
    step = next((x for x in BAR_SECONDS if (b - a) / x <= BARS), BAR_SECONDS[-1])
    if a % counts.SLOT == 0 and b % counts.SLOT == 0 and b - a > counts.SLOT:
        step = max(step, counts.SLOT)           # the totals have it, so the lines need not be read
    if not ask.win and ask.at is None:
        step = ask.step
    chosen = replace(ask.want, start=a, end=b)
    try:
        had: dict = {}
        got = counts.bars(cfg, ask.want, ask.step, ask.offset, ask.now, had)
        newest = {k: r["newest"] for k, r in ask.resolved.items()}
        hidden = counts.quiet(cfg, newest)
        most = counts.lists(cfg, chosen, step, ask.offset, ask.now, ALL if more or only_resolved else SHOWN, had, newest, only_resolved)
        behind = counts.who(cfg, chosen, ask.now) if ask.want.problem or ask.want.port or ask.want.name else None
    except sqlite3.Error as exc:
        out["note"].append(f"The counts can't be read: {exc}.")
        return out
    for x in (got, most):
        if x["reached"]:
            out["note"].append(f"Not everything is counted here: reading the lines stopped after three seconds, at {x['reached']}.")
            break
    if bad_days := sorted({*got["errors"], *most["errors"]}):
        out["note"].append(f"The log file{'s' if len(bad_days) != 1 else ''} of {', '.join(bad_days[:5])} can't be read, so {'they are' if len(bad_days) != 1 else 'it is'} not counted here.")

    values = [got["bars"].get(t, (0, 0)) for t in ask.slots]
    n, bad, ticks = [x[0] for x in values], [x[1] for x in values], _ticks(ask)
    narrowed = any((ask.text, ask.who, ask.kind, ask.pick))
    if ask.want.problem or ask.level:
        if sum(n):
            out["charts"] = [_chart(ask, "Lines about this" if ask.want.problem else LEVELS[ask.level][0], "bad", n, n, ticks)]
    elif sum(n):
        out["charts"] = [_chart(ask, "Matching lines" if narrowed else "All lines", "all", n, bad, [] if sum(bad) else ticks)]
        if sum(bad):
            out["charts"].append(_chart(ask, "Errors and warnings", "bad", bad, bad, ticks))
    out["none"] = "No lines match in this period." if not sum(n) else "No errors or warnings." if len(out["charts"]) == 1 and out["charts"][0]["tone"] == "all" and not ask.pick.get("port") and not ask.pick.get("name") else None
    out["table"] = [{"from": _iso(t), "utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)), "n": f"{x:,}", "bad": f"{y:,}"} for t, x, y in zip(ask.slots, n, bad) if x]
    out["pattern"] = ask.url(hash_="activity", win="WINDOW", until=None)

    here = ask.url(hash_="problems", all="1" if more else None, resolved="1" if only_resolved else None)
    if ask.chosen:
        out["mark"] = _mark(ask, ask.chosen["id"], hidden, ask.url(hash_="problems", **NO_PICK))
    slots = counts.steps(a, b, step, ask.offset)
    for x in most["problems"]:
        top = max(x["bars"].values(), default=1)
        out["problems"].append({
            "text": devices.in_text(x["text"], ask.devices), "detail": x["detail"], "who": ask.names.get(x["source"], x["source"]), "app": x["app"], "help": _help(ask, x), "n": f"{x['n']:,}", "last": _iso(x["last"]),
            "ago": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(x["last"])), "new": st["first"] <= a - 86400 and x["first"] >= a, "mark": _mark(ask, x["id"], hidden, here), "url": ask.url(hash_="activity", **{**NO_PICK, "p": x["id"]}),
            "bars": [{**_place(i, len(slots)), "y": SPARK - h, "h": h} for i, t in enumerate(slots) if (c := x["bars"].get(t)) for h in [round(max(2, (SPARK - 2) * c / top), 1)]]})
    out["total"], out["once"] = most["problems_total"], most["once"]
    out["more"] = ask.url(hash_="problems", all="1") if most["problems_total"] > len(out["problems"]) and not more and not only_resolved else None
    out["cut"] = (more or only_resolved) and most["problems_total"] > ALL
    out["resolved"] = {"n": most["resolved"], "url": ask.url(hash_="problems", resolved="1")} if most["resolved"] else None
    out["unresolved"] = ask.url(hash_="problems") if only_resolved else None
    out["show_problems"] = behind is None

    def pick(**kw):
        return ask.url(hash_="activity", **{**NO_PICK, **kw})

    if behind is not None:
        title = "Devices that looked it up" if ask.want.name else "Addresses it came from" if ask.want.port else "Addresses in these lines"
        out["lists"] = [{"title": title, "note": f"From the {behind['of']:,} newest lines." if behind["of"] else None,
                         "rows": _ranked([{**_device(ask, r), "n": c, "url": pick(dev=r, name=ask.want.name) if ask.want.name else None} for r, c in behind["rows"]])}]
    else:
        out["lists"] = [
            {"title": "Blocked from outside, by port", "rows": _ranked([{"text": p, "more": f"from {who:,} address{'es' if who != 1 else ''}" if who else "", "n": c, "url": pick(port=p)} for p, c, who in most["ports"]])},
            {"title": "DNS lookups, by device and name", "rows": _ranked([{"text": name or "the root", "more": devices.in_text(dev, ask.devices), "n": c, "url": pick(dev=dev, name=name) if name else None} for dev, name, c in most["lookups"]])}]
        if "app" not in ask.pick:
            out["lists"].append({"title": "Lines, by program", "rows": _ranked([{"text": app or "No program name", "more": ask.names.get(src, src), "n": c, "url": pick(app=app or None, src=src) if app else None}
                                                                                for src, app, c in most["apps"]])})
    out["lists"] = [x for x in out["lists"] if x["rows"]]
    return out
