"""The public site (website/): it builds, its links lead somewhere, and it says what the app says."""

import importlib.util
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytest.importorskip("markdown", reason="pip install -e '.[site]'")
ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "website"

from daemonsight import guidance, home, hub, outside, settings, shodan  # noqa: E402
from daemonsight.ai import providers  # noqa: E402
from daemonsight.cve import feeds  # noqa: E402
from daemonsight.logs import guide  # noqa: E402
from daemonsight.remote import release  # noqa: E402


def load(name):
    sys.path.insert(0, str(SITE))
    try:
        spec = importlib.util.spec_from_file_location(name, SITE / f"{name}.py")
        mod = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(SITE))


fixes = load("fixes")
reference = load("reference")
build = load("build")


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.links, self.ids, self.images, self.text = [], [], [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.links += [a[k] for k in ("href", "src", "srcset") if a.get(k)]
        self.ids += [a["id"]] if a.get("id") else []
        self.images += [a] if tag == "img" else []

    def handle_data(self, data):
        self.text.append(data)


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("site") / "dist"
    build.build(out)
    return out, {p.relative_to(out).as_posix(): Page(p.read_text()) for p in out.rglob("*.html")}


def test_every_link_leads_somewhere_and_works_in_any_folder(site):
    out, pages = site
    assert len(pages) > 15
    for name, page in pages.items():
        assert len(page.ids) == len(set(page.ids)), name
        for link in page.links:
            if link.startswith("https://"):
                continue
            assert not link.startswith("/"), f"{name}: {link} only works at the top of a domain"
            path, _, part = link.partition("#")
            target = ((out / name).parent / path).resolve() if path else out / name
            target = target / "index.html" if target.is_dir() else target
            assert target.is_file(), f"{name}: {link}"
            if part:
                assert part in pages[target.relative_to(out.resolve() if path else out).as_posix()].ids, f"{name}: {link}"


def test_pictures_have_a_description_or_are_marked_as_decoration(site):
    for name, page in site[1].items():
        for img in page.images:
            assert "alt" in img, name
    assert sum("shot" in t for t in (p.read_text() for p in (site[0] / "start").rglob("index.html"))) >= 4      # people want to see it


def test_every_picture_is_used_and_has_one_for_the_phone(site):
    names = {f.stem for f in build.PICTURES.glob("*.png")}
    assert {n for n in names if not n.endswith("-phone")} == {n.removesuffix("-phone") for n in names if n.endswith("-phone")}
    used = " ".join(x for p in site[1].values() for x in p.links)
    assert not [n for n in names if not n.endswith("-phone") and f"{n}.png" not in used]


def test_every_explanation_of_the_app_is_on_a_page():
    """A new one in the app needs a place on the site: website/fixes.py."""
    cases = [c for p in fixes.PAGES for c in p.cases]
    assert {c.rule for c in cases if isinstance(c, fixes.Finding)} == set(guidance.STEPS)
    used = set()
    real = guide.ENTRIES
    for c in cases:
        if isinstance(c, fixes.Line):
            text, detail = build.counts.problem(c.app, c.raw)
            for i, e in enumerate(real):
                guide.ENTRIES = (e,)
                try:
                    if guide.find(c.app, text, detail):
                        used.add(i)
                        break
                finally:
                    guide.ENTRIES = real
    assert used == set(range(len(real))), [real[i] for i in set(range(len(real))) - used]


def test_the_pages_have_the_words_of_the_app(site):
    out, pages = site
    for p in fixes.PAGES:
        text = re.sub(r"\s+", " ", "".join(pages[f"fix/{p.slug}/index.html"].text))
        for c in p.cases:
            if isinstance(c, fixes.Line):
                found = guide.find(c.app, *build.counts.problem(c.app, c.raw))
                want = [found["what"], *found["steps"], found["source"]]
            else:
                want = list(guidance.steps(c.rule, c.key, c.shown))
            for w in want:
                assert re.sub(r"\s+", " ", w) in text, (p.slug, c.title, w)


def test_the_labels_in_the_guides_are_the_ones_on_the_screen():
    screens = "\n".join(p.read_text() for p in (ROOT / "src/daemonsight/web").rglob("*") if p.suffix in (".html", ".py")) + "\n".join(f.label for f in settings.FIELDS)
    elsewhere = {"Add Container", "Template", "Apply", "OPNsense:", "Unraid:", "Anything else:", "The hub", "A collector", "+", "Email:",
                 "Measurements, findings and changes", "Log lines", "Keys, tokens and webhook addresses", "A web search", "A question to an AI", "PROCESSOR",
                 "Using the most now", "Reset to default"}                     # the screen puts these together from two parts
    for f in (SITE / "pages").rglob("*.md"):
        for label in re.findall(r"\*\*(.+?)\*\*", f.read_text()):
            assert label in elsewhere or label.rstrip(":") in screens, f"{f.name}: {label}"


def test_the_reference_has_every_setting_and_option():
    listed = [k for rows in (reference.HOST, reference.HUB, reference.BOTH) for k, _ in rows]
    assert len(listed) == len(set(listed)) and not set(listed) & set(settings.BY_KEY)
    assert set(listed) | set(settings.BY_KEY) | reference.NOT_OPTIONS == reference.all_keys()
    assert set(reference.HELP) <= set(settings.BY_KEY)
    assert {f.group for f in settings.FIELDS} == {g for _id, _title, groups in settings.TABS for g in groups}


def test_the_reference_says_everything_a_host_sends():
    assert set(reference.SENT) == set(hub.SOURCES) | {"inventory", "docker_images", "journal"}


def test_the_reference_names_every_address_the_hub_asks():
    """Each host name the code holds in a `...HOST`, a feed or an address of its own."""
    known = {h for f in feeds.FEEDS.values() for h in f.hosts} | {urlsplit(u).hostname for u in (release.URL, *(u for _name, u in home.RESOLVERS), shodan.API, outside.URL, providers.CLAUDE, providers.OPENAI, providers.GEMINI)}
    for p in (ROOT / "src/daemonsight").rglob("*.py"):
        known |= set(re.findall(r'^[A-Z_]*HOST = "([a-z0-9.-]+)"', p.read_text(), re.M))
    assert known == {h for _who, hosts, _when, _what in reference.ASKS for h in hosts}


def test_nothing_private_is_in_the_site(site):
    for f in site[0].rglob("*.html"):
        text = f.read_text()
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert ip.startswith(("192.168.", "172.18.", "203.0.113.", "198.51.100.", "192.0.2.", "127.", "10.8.0.")) or ip in ("0.0.0.0",), (f, ip)


def test_commands_in_steps_are_marked_and_the_text_is_unchanged():
    for steps in (guidance.steps(c.rule, c.key, c.shown) for p in fixes.PAGES for c in p.cases if isinstance(c, fixes.Finding)):
        for s in steps:
            assert Page(str(build.step(s))).text and "".join(Page(str(build.step(s))).text) == s
    assert str(build.step("See why, as root: journalctl -u a.service -n 50")) == "See why, as root: <code>journalctl -u a.service -n 50</code>"
    assert "<script" not in str(build.step("Run: docker logs <script>"))
