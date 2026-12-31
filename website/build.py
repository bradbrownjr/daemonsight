#!/usr/bin/env python3
"""Make the public site (home page and user guides) from website/pages, website/fixes.py and the app's own guidance.

    pip install -e ".[site]"
    python website/build.py                 # into website/dist
    python -m http.server -d website/dist 8000

Every link between pages is relative, so the same files work at any address: on GitHub Pages under /daemonsight/, on a
domain of its own later, or in a folder. Only `address` in website/site.toml has to change then.
"""

from __future__ import annotations

import argparse
import html
import re
import shutil
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "src")]

import markdown  # noqa: E402
import reference  # noqa: E402
from fixes import PAGES, Finding, Line  # noqa: E402
from jinja2 import Environment, FileSystemLoader, StrictUndefined  # noqa: E402
from markupsafe import Markup  # noqa: E402

from daemonsight import guidance  # noqa: E402
from daemonsight.logs import counts, guide  # noqa: E402
from daemonsight.remote import store  # noqa: E402

# A command in a step comes after ": " and ends with the sentence. The app shows steps as plain text.
_COMMAND = re.compile(r"(?<=: )((?:sudo|docker|journalctl|ss|ping|getent|openssl|smartctl|ps|timedatectl|systemctl)\b.*?)(?=\. [A-Z]|, or |, and |, then |, sudo | and look |$)")
_ADDRESS = re.compile(r"https://[^\s<]+[^\s<.,;:)]")
_LINK = re.compile(r'(href|src|srcset)="/([^"]*)"')

PICTURES = ROOT / "docs" / "images" / "site"          # made by scripts/site_pictures.py
_PICTURE = re.compile(r'<p><img alt="([^"]*)" src="/([a-z-]+)\.png"\s*/?></p>')


def _size(path: Path) -> tuple[int, int]:
    """Width and height on the page. PNG has them in its first bytes (W3C PNG, 11.2.2 IHDR); the pictures have twice the pixels."""
    head = path.read_bytes()[:24]
    return int.from_bytes(head[16:20]) // 2, int.from_bytes(head[20:24]) // 2


def picture(name: str, alt: str, first: bool = False) -> Markup:
    """One card of the app. A picture of a wide page can't be read on a phone, so each has a second one taken there.
    `first`: it is in sight when the page opens, so it isn't left for later."""
    (w, h), (pw, ph) = _size(PICTURES / f"{name}.png"), _size(PICTURES / f"{name}-phone.png")
    return Markup('<a class="shot" href="/static/{n}.png"><picture><source media="(max-width: 40rem)" srcset="/static/{n}-phone.png" width="{pw}" height="{ph}">'
                  '<img src="/static/{n}.png" alt="{alt}" width="{w}" height="{h}"{lazy}></picture></a>').format(n=name, alt=alt, w=w, h=h, pw=pw, ph=ph, lazy=Markup("" if first else ' loading="lazy"'))


def plain(text: str) -> str:
    return _ADDRESS.sub(lambda m: f'<a href="{m[0]}">{m[0]}</a>', html.escape(text, quote=False))


def step(text: str) -> Markup:
    """A step of the app, with its command and address marked. The words stay the same."""
    out, at = [], 0
    for m in _COMMAND.finditer(text):
        out += [plain(text[at:m.start()]), f"<code>{html.escape(m[1], quote=False)}</code>"]
        at = m.end()
    return Markup("".join([*out, plain(text[at:])]))


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower().replace("'", "")).strip("-")


def case(c: Line | Finding) -> dict:
    """What a page shows about one problem. Fails when the app has nothing to say about it."""
    out = {"id": slug(c.title), "title": c.title}
    if isinstance(c, Line):
        text, detail = counts.problem(c.app, c.raw)
        found = guide.find(c.app, text, detail)
        if found is None:
            raise SystemExit(f"The app has no explanation for: {c.app}: {text}")
        return {**out, "app": c.app, "raw": c.raw, "shown": text, "detail": detail, "what": found["what"], "steps": [step(s) for s in found["steps"]], "source": found["source"], "url": found["url"]}
    steps = guidance.steps(c.rule, c.key, c.shown)
    if not steps:
        raise SystemExit(f"The app has no steps for {c.rule}")
    return {**out, "app": None, "raw": None, "shown": c.shown, "detail": "", "what": c.what, "steps": [step(s) for s in steps], "source": None, "url": None}


def fix_pages() -> list[dict]:
    out = []
    for p in PAGES:
        cases = [case(c) for c in p.cases]
        words = " ".join([p.title, p.summary, *(" ".join((c["title"], c["shown"], c["detail"], c["raw"] or "", c["app"] or "")) for c in cases)]).lower()
        out.append({"url": f"/fix/{p.slug}/", "title": p.title, "short": p.title, "summary": p.summary, "cases": cases, "words": " ".join(sorted(set(re.findall(r"[a-z][a-z_]{2,}|\b[45]\d\d\b", words)))), "kind": "fix"})
    return out


def privileges() -> str:
    """The privileges OPNsense's user needs, from the app's own list, so the guide can't fall behind."""
    return "| Privilege | What it is for |\n|---|---|\n" + "\n".join(f"| {name} | {use} |" for name, use in store.OPNSENSE_PRIVILEGE_USE)


def read_page(path: Path) -> dict:
    head, _, body = path.read_text().removeprefix("---\n").partition("\n---\n")
    meta = dict(line.split(": ", 1) for line in head.splitlines())
    where = path.relative_to(HERE / "pages").with_suffix("").as_posix().removesuffix("index").strip("/")
    md = markdown.Markdown(extensions=["fenced_code", "toc", "admonition", "tables", "sane_lists", "def_list"], output_format="html")
    body = body.replace("[[privileges]]", privileges())
    for name, table in reference.tables().items():
        body = body.replace(f"\n[[{name}]]\n", f"\n{table}\n")
    if "\n[[" in body:
        raise SystemExit(f"{path.name}: a table that doesn't exist")
    return {"url": f"/{where}/", "title": meta["title"], "short": meta.get("short", meta["title"]), "summary": meta["summary"],
            "body": Markup(_PICTURE.sub(lambda m: picture(m[2], html.unescape(m[1])), md.convert(body))), "kind": "guide"}


def relative(page: str, text: str) -> str:
    """Links that start at the top of the site, made relative to this page."""
    up = "../" * page.strip("/").count("/") + ("../" if page.strip("/") else "")
    return _LINK.sub(lambda m: f'{m[1]}="{(up + m[2]) or "./"}"', text)


def build(out: Path) -> list[dict]:
    site = tomllib.loads((HERE / "site.toml").read_text())
    env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    env.globals["picture"] = picture
    fixes = fix_pages()
    pages = {p["url"]: p for p in [*(read_page(f) for f in sorted((HERE / "pages").rglob("*.md"))), *fixes]}
    nav = [{"title": s["title"], "pages": [pages[u] for u in s["pages"]] + (fixes if s.get("fixes") else [])} for s in site["nav"]]
    order = [p for s in nav for p in s["pages"]]
    if lost := set(pages) - {p["url"] for p in order}:
        raise SystemExit(f"Not in the navigation: {', '.join(sorted(lost))}")
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(HERE / "static", out / "static")
    for name in ("logo-256.png", "logo-dark-256.png", "favicon.ico"):
        shutil.copy(ROOT / "assets" / name, out / "static" / name)
    shutil.copy(ROOT / "docs" / "images" / "social-preview.png", out / "static")
    for f in PICTURES.glob("*.png"):
        shutil.copy(f, out / "static")

    def write(url: str, template: str, file: str = "index.html", **more) -> None:
        text = env.get_template(template).render(site=site, nav=nav, fixes=fixes, url=url, **more)
        target = out / url.strip("/") / file
        target.parent.mkdir(parents=True, exist_ok=True)
        # The page for a wrong address is shown at any depth, so its links need the whole address.
        target.write_text(_LINK.sub(lambda m: f'{m[1]}="{site["address"]}/{m[2]}"', text) if file == "404.html" else relative(url, text))
    write("/", "home.html", page=None, demo=fixes[0]["cases"][0])
    write("/", "404.html", "404.html", page={"title": "This page doesn't exist", "summary": "The address leads nowhere."})
    for i, p in enumerate(order):
        write(p["url"], "fix-index.html" if p["url"] == "/fix/" else "fix.html" if p["kind"] == "fix" else "guide.html", page=p,
              before=order[i - 1] if i else None, after=order[i + 1] if i + 1 < len(order) else None)
    (out / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                                     + "".join(f"<url><loc>{site['address']}{u}</loc></url>\n" for u in ["/", *pages]) + "</urlset>\n")
    return order


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=HERE / "dist")
    args = ap.parse_args()
    print(f"{len(build(args.out)) + 1} pages in {args.out}")
