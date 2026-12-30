"""How a finding's text is laid out: one short line first, everything else behind "Details" and "What to do".

A rule writes its detail as a paragraph, and a long one is not read: people scan a page, and "most users will read very little from a
wall of text" (https://www.nngroup.com/articles/text-scanning-patterns-eyetracking/). So the conclusion comes first, lists are lists
(https://www.nngroup.com/articles/concise-scannable-and-objective-how-to-write-for-the-web/), and the rest is one labelled click away,
never two (https://www.nngroup.com/articles/progressive-disclosure/).

This is done when the page is drawn, from the stored text. The text itself is unchanged, so alerts, the Markdown report and findings
from an older collector need nothing new, and no word is lost: what the short line leaves out is in Details."""

from __future__ import annotations

import math
import re
import time

SHORT = 170           # the most characters the line under a title has
LIST_MIN = 4          # items after a colon before they become a list
LIST_SHOWN = 3        # of which this many are named in the short line

DEADLINE_RE = re.compile(r"^Fix (?:within (\d+) days|at the next upgrade)\b")
UPDATE_RE = re.compile(r"^Updating to \S")
MORE_RE = re.compile(r"^(.*\S) and (\d+) more$", re.S)
_ABBR = re.compile(r"(?:\b(?:e\.g|i\.e|etc|vs|cf|approx|[Nn]o)|\b[A-Z])\.$")

# The lines cve/match.py `finding_text` adds to the steps to explain a deadline. They are reasons, not something to do. Its forensic
# triage lines are not here: those are steps.
WHY_PREFIXES = ("Publicly exposed: ", "In CISA's KEV catalog: ", "Automatable by an adversary: ", "Technical impact: ", "CVSS base score ",
                "Debian rates this CVE unimportant", "The vendor rates this CVE as not important", "Values marked ")


def _depths(text: str):
    depth = 0
    for i, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]" and depth:
            depth -= 1
        yield i, ch, depth


def sentences(text: str) -> list[str]:
    """The sentences of a detail. A full stop counts only outside brackets, before a space and a capital or a digit, so a version
    number, a file name or "e.g. X" does not end one."""
    out, start = [], 0
    for line in (text or "").split("\n"):
        start = 0
        for i, ch, depth in _depths(line):
            if ch in ".!?" and not depth and re.match(r"\s+[A-Z0-9\"']", line[i + 1:i + 4]) and not _ABBR.search(line[max(0, i - 8):i + 1]):
                out.append(line[start:i + 1].strip())
                start = i + 1
        out.append(line[start:].strip())
    return [s for s in out if s]


def as_list(sentence: str) -> tuple[str, list[str], int] | None:
    """("These images are built on ...", [items], how many more the text says there are) for a sentence that ends in a list after a
    colon, else None. Items are split at ";" when there is one outside brackets, else at ","."""
    colon = next((i for i, ch, d in _depths(sentence) if ch == ":" and not d and sentence[i + 1:i + 2] == " "), None)
    if colon is None:
        return None
    head, body = sentence[:colon], sentence[colon + 2:].rstrip(".")
    for sep in (";", ","):
        cuts = [i for i, ch, d in _depths(body) if ch == sep and not d and body[i + 1:i + 2] == " "]
        if cuts:
            break
    items = [body[a:b].strip() for a, b in zip([0, *(c + 1 for c in cuts)], [*cuts, len(body)])]
    more = 0
    if m := MORE_RE.match(items[-1]):
        items[-1], more = m[1], int(m[2])
    return (head, items, more) if len(items) >= LIST_MIN and all(items) else None


def _short(sentence: str) -> str:
    if len(sentence) <= SHORT:
        return sentence
    if found := as_list(sentence):
        head, items, more = found
        for k in range(LIST_SHOWN, 0, -1):
            text = f"{head}: {', '.join(items[:k])} and {len(items) - k + more} more."
            if len(text) <= SHORT:
                return text
    return sentence[:SHORT].rsplit(" ", 1)[0].rstrip(",;:") + "\u2026"


def deadline(days: int | None, first_seen: float | None, now: float) -> dict | None:
    """The badge for a finding's deadline, which counts from when it was first seen (as the reminders do)."""
    if days is None or first_seen is None:
        return None
    due = first_seen + days * 86400
    d = time.gmtime(due)
    date = f"{time.strftime('%b', d)} {d.tm_mday}"
    left = math.ceil((due - now) / 86400)
    if due <= now:
        return {"text": f"Overdue since {date}", "badge": "bg-red-lt"}
    return {"text": f"Fix by {date} ({left} day{'' if left == 1 else 's'} left)", "badge": "bg-red-lt" if left <= 3 else "bg-secondary-lt"}


def title(text: str, due: dict | None) -> str:
    """The title without a deadline at its end ("...; fix within 14 days") when the badge under it says the date."""
    return re.sub(r"; fix (?:within \d+ days|at the next upgrade)$", "", text) if due else text


def _reason(line: str) -> dict:
    """A reason as its label and value ("Technical impact", "total (CISA)"), or a sentence without a label."""
    label = next((p[:-2] for p in WHY_PREFIXES if p.endswith(": ") and line.startswith(p)), "")
    return {"label": label, "text": line[len(label) + 2:] if label else line}


def layout(detail: str | None, howto: list[str] | None = None, days: int | None = None, first_seen: float | None = None,
           now: float | None = None) -> dict:
    """{"summary", "points", "why", "steps", "due"}. `points` are {"text", "items", "more", "short"}: a sentence, or a list with its
    heading. `why` is {"label", "text"} lines that explain the deadline. `steps` are the "What to do" lines without those reasons."""
    now = time.time() if now is None else now
    steps, why = [], []
    for line in howto or []:
        (why if line.startswith(WHY_PREFIXES) or DEADLINE_RE.match(line) else steps).append(line)
    rest, limit = [], None
    for s in sentences(detail):
        if m := DEADLINE_RE.match(s):
            limit = s
            if not any(DEADLINE_RE.match(w) for w in why):
                why.insert(0, s)
            if days is None and m[1]:
                limit = f"Fix within {m[1]} days"
        else:
            rest.append(s)
    due = deadline(days, first_seen, now)
    if due is None and limit:
        due = {"text": limit if limit.startswith("Fix within") and len(limit) < 30 else "Fix at the next upgrade", "badge": "bg-secondary-lt"}
    whole = " ".join(rest)
    if len(whole) <= SHORT:
        return {"summary": whole, "points": [], "why": [_reason(w) for w in why], "steps": steps, "due": due}
    first = next((i for i, s in enumerate(rest) if UPDATE_RE.match(s)), 0)
    summary = _short(rest[first])
    points = []
    for i, s in enumerate(rest):
        if i == first and summary == s:
            continue
        found = as_list(s)
        head, items, more = found or (s, [], 0)
        points.append({"text": head, "items": items, "more": more, "short": all(len(i) <= 34 for i in items)})
    return {"summary": summary, "points": points, "why": [_reason(w) for w in why], "steps": steps, "due": due}
