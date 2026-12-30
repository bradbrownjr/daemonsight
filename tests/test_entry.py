"""How a finding's text is laid out (web/entry.py): a short line, the deadline, the steps, and the rest in Details."""

import pytest

from daemonsight.web import entry

NOW = 1_798_600_000.0          # 2026-12-30
DAY = 86400

LONG = ("Fix within 14 days (CISA BOD 26-04 timeline), set by CVE-2099-1 (CISA BOD 26-04 Table 1 row 11: 14 days). The firewall runs 26.7.9_3. "
        "Its changelog lists 26.7.11, which its last check did not show. Updating to 26.7.11 fixes 9 CVEs (e.g. In OpenSSL). "
        "Top CVEs: CVE-2099-1 (exploited, CISA KEV; row 11), CVE-2099-2 (EPSS 1.0%), CVE-2099-3, CVE-2099-4 and 5 more.")
HOWTO = ["Check for updates", "Fix within 14 days (CISA BOD 26-04 timeline). It is set by CVE-2099-1, the most urgent CVE here: row 11",
         "Publicly exposed: yes: it is a network device", "In CISA's KEV catalog: yes", "Automatable by an adversary: yes (CISA)",
         "Technical impact: total (CISA)", "CVSS base score 9.8 (CNA), for information only",
         "This row also asks for forensic triage. Check for signs of compromise (CISA's recommended best practice):", "Look at the logs"]


def test_a_long_finding_is_one_line_and_the_rest_is_in_details():
    e = entry.layout(LONG, HOWTO, 14, NOW - 2 * DAY, NOW)
    assert e["summary"] == "Updating to 26.7.11 fixes 9 CVEs (e.g. In OpenSSL)."          # what to do about it, not the first sentence
    assert e["due"] == {"text": "Fix by Jan 11 (12 days left)", "badge": "bg-secondary-lt"}
    assert [p["text"] for p in e["points"]] == ["The firewall runs 26.7.9_3.", "Its changelog lists 26.7.11, which its last check did not show.", "Top CVEs"]
    top = e["points"][2]
    assert top["items"] == ["CVE-2099-1 (exploited, CISA KEV; row 11)", "CVE-2099-2 (EPSS 1.0%)", "CVE-2099-3", "CVE-2099-4"] and top["more"] == 5


def test_the_reasons_for_a_deadline_are_not_steps_but_triage_is():
    e = entry.layout(LONG, HOWTO, 14, NOW, NOW)
    assert e["steps"] == ["Check for updates", HOWTO[7], "Look at the logs"]
    assert e["why"][0]["label"] == "" and "It is set by CVE-2099-1" in e["why"][0]["text"]
    assert {"label": "Publicly exposed", "text": "yes: it is a network device"} in e["why"]
    assert {"label": "Technical impact", "text": "total (CISA)"} in e["why"]
    # without the steps (an older finding) the sentence of the detail is kept
    assert "set by CVE-2099-1" in entry.layout(LONG, [], 14, NOW, NOW)["why"][0]["text"]


@pytest.mark.parametrize("kev, epss", [(True, 0.9), (False, 0.9), (False, 0.001)])
def test_every_line_cve_matching_adds_is_a_reason_or_a_triage_step(kev, epss):
    """If the wording in cve/match.py changes, this fails rather than putting reasons among the steps again."""
    from daemonsight.cve import match, priority
    r = priority.rate({"cve": "CVE-2099-1", "kev": kev, "epss": epss, "automatable": "yes" if kev else None, "impact": "total" if kev else None, "urgency": "unimportant" if not kev else None}, kev, 0.04)
    _lead, lines = match.finding_text({"cve": "CVE-2099-1", "rating": r, "cvss_score": 9.8, "cvss_source": "CNA"}, "why")
    steps = entry.layout("x.", lines, 3, NOW, NOW)["steps"]
    assert len(steps) == (1 + len(priority.current().triage_steps) if r.triage else 0)


@pytest.mark.parametrize("text", ["disk5 has 349.3 GB free of 12.3 TB.", "nodejs. Install them.", "", None])
def test_a_short_finding_is_shown_whole(text):
    e = entry.layout(text, ["Do this"], None, NOW, NOW)
    assert e["summary"] == (text or "") and e["points"] == [] and e["why"] == [] and e["steps"] == ["Do this"] and e["due"] is None


def test_a_long_list_is_shortened_and_whole_in_details():
    names = [f"container-{i:02d}" for i in range(40)]
    e = entry.layout(f"A newer image exists for: {', '.join(names)}. DaemonSight only reads.")
    assert e["summary"] == "A newer image exists for: container-00, container-01, container-02 and 37 more."
    assert e["points"][0] == {"text": "A newer image exists for", "items": names, "more": 0, "short": True}
    assert e["points"][1]["text"] == "DaemonSight only reads."
    wide = [f"registry.example.com/team/some-rather-long-image-name-{i} (Alpine 3.20)" for i in range(6)]
    e = entry.layout(f"These images are built on an old system: {', '.join(wide)} and 2 more.")
    assert e["summary"].endswith(f"{wide[0]} and 7 more.") and len(e["summary"]) <= entry.SHORT and e["points"][0]["more"] == 2


def test_a_long_sentence_is_cut_between_words_and_whole_in_details():
    s = "This sentence " + "goes on and " * 30 + "ends."
    e = entry.layout(s)
    assert e["summary"].endswith("\u2026") and len(e["summary"]) <= entry.SHORT + 1 and s.startswith(e["summary"][:-1])
    assert e["points"][0]["text"] == s


@pytest.mark.parametrize("text, n", [
    ("It runs 6.0.27. Next one.", 2), ("Add it to /etc/fail2ban/jail.local: x. Then", 2), ("A flaw, e.g. The one above, stays.", 1),
    ("See (a note. With a stop) here. End.", 2), ("first line\nsecond line", 2), ("Run it. sshd restarts.", 1), ("Really? Yes! Done.", 3)])
def test_where_a_sentence_ends(text, n):
    assert len(entry.sentences(text)) == n


@pytest.mark.parametrize("days, seen, text, badge", [
    (3, 0, "Fix by Jan 2 (3 days left)", "bg-red-lt"), (3, 2.5, "Fix by Dec 30 (1 day left)", "bg-red-lt"),
    (14, 0, "Fix by Jan 13 (14 days left)", "bg-secondary-lt"), (3, 5, "Overdue since Dec 28", "bg-red-lt")])
def test_the_deadline_is_a_date_counted_from_when_it_was_first_seen(days, seen, text, badge):
    assert entry.layout("x.", [], days, NOW - seen * DAY, NOW)["due"] == {"text": text, "badge": badge}


def test_a_deadline_only_in_the_text_still_shows():
    assert entry.layout("Fix within 60 days (X timeline), set by CVE-2099-1 (row 8). More.", [], None, NOW, NOW)["due"]["text"] == "Fix within 60 days"
    assert entry.layout("Fix at the next upgrade, set by CVE-2099-1 (row 9). More.", [], None, NOW, NOW)["due"]["text"] == "Fix at the next upgrade"


def test_the_title_does_not_repeat_the_deadline():
    assert entry.title("web: 3 fixable CVEs; fix within 14 days", {"text": "x"}) == "web: 3 fixable CVEs"
    assert entry.title("web: 3 fixable CVEs; fix within 14 days", None) == "web: 3 fixable CVEs; fix within 14 days"


def test_the_overview_and_the_report_use_the_layout(tmp_path):
    """A long finding on the pages: folded lists, nothing lost, and the text of a host is escaped."""
    from fastapi.testclient import TestClient
    from daemonsight import db
    from daemonsight.config import Config
    from daemonsight.findings import Finding
    from daemonsight.web.app import create_app
    from daemonsight.web.auth import hash_password
    cfg = Config(host_id="testhost", data_dir=str(tmp_path))
    cfg.cve.enabled = False
    cfg.web.password_file, cfg.web.secret_file = str(tmp_path / "pw"), str(tmp_path / "secret")
    (tmp_path / "pw").write_text(hash_password("synthetic-password"))
    (tmp_path / "secret").write_text("y" * 64)
    conn = db.connect_writer(cfg.db_path)
    db.put_snapshot(conn, "testhost", "system", NOW, True, None, {})
    db.reconcile_findings(conn, "testhost", NOW, [Finding("pkg.updates", "x", "high", "web: 9 CVEs; fix within 14 days",
                                                          LONG + " <b>Bold</b> text stays text.", howto="\n".join(HOWTO), deadline_days=14)])
    conn.commit()
    conn.close()
    c = TestClient(create_app(cfg), follow_redirects=False)
    assert c.post("/login", data={"password": "synthetic-password", "next": "/"}).status_code == 303
    for path in ("/", "/report"):
        html = c.get(path).text
        assert "Updating to 26.7.11 fixes 9 CVEs" in html and "Why this deadline" in html and "What to do" in html, path
        assert "<strong>Technical impact:</strong>" in html and "and 5 more" in html and "Overdue since" in html or "Fix by" in html
        assert "<b>Bold" not in html and "&lt;b&gt;Bold" in html
