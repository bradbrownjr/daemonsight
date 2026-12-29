"""Containers that disappear from an Unraid server's list (remote/container_watch.py)."""
import asyncio
import copy

import pytest

from daemonsight import db
from daemonsight.config import Config
from daemonsight.remote import container_watch as cw
from daemonsight.remote import poll, store, unraid
from tests.fake_unraid import KEY, FakeUnraid

NOW = 1_798_560_000.0
MIN, DAY = 60, 86400


def c(name, state="RUNNING", image="img", cid=None, orphaned=False, auto=False):
    return {"id": cid or name.ljust(64, "0"), "name": name, "image": image, "state": state, "auto_start": auto, "orphaned": orphaned}


class Server:
    def __init__(self, *containers, days=2):
        self.t = NOW
        self.data = None
        self.at = None
        self.read(*containers)
        self.read(*containers, after=days * DAY)

    def read(self, *containers, after=MIN):
        self.t += after
        new = {"containers": list(containers)}
        new["known"] = cw.remember(self.data, self.at, new, self.t)
        self.data, self.at = new, self.t
        return cw.evaluate(self.data, self.t)


def test_a_failed_update_is_reported_after_a_quarter_of_an_hour_and_clears_when_it_is_back():
    s = Server(c("unifi-os-server", image="ghcr.io/x/unifi:1"), c("plex"))
    assert s.read(c("plex")) == [] and s.read(c("plex"), after=10 * MIN) == []
    (f,) = s.read(c("plex"), after=6 * MIN)
    assert (f.rule, f.key, f.severity, f.title) == ("unraid.container_missing", "unifi-os-server", "high", "Container unifi-os-server is gone")
    assert "ghcr.io/x/unifi:1" in f.detail and "Previous Apps" in f.howto and "accept this finding" in f.howto
    (again,) = s.read(c("plex"), after=DAY)
    assert again.basis == f.basis                                       # an accept holds
    assert s.read(c("plex"), c("unifi-os-server", cid="new".ljust(64, "1"))) == []
    s.read(c("plex"))
    (later,) = s.read(c("plex"), after=20 * MIN)
    assert later.basis != f.basis                                       # gone a second time: an accept of the first doesn't cover it


def test_an_update_that_works_says_nothing():
    s = Server(c("plex"), c("sonarr"))
    s.read(c("sonarr"))
    assert s.read(c("plex", cid="n" * 64), c("sonarr")) == [] and s.read(c("plex", cid="n" * 64), c("sonarr"), after=HOUR) == []


HOUR = 3600


def test_the_update_stops_it_first():
    s = Server(c("plex"), c("x"))
    s.read(c("plex", state="EXITED"), c("x"))
    s.read(c("x"))
    assert [f.key for f in s.read(c("x"), after=HOUR)] == ["plex"]


def test_short_lived_stopped_and_renamed_containers_are_not_missed():
    s = Server(c("x"), c("off", state="EXITED"), c("old-name", cid="r" * 64))
    s.read(c("x"), c("off", state="EXITED"), c("old-name", cid="r" * 64), c("eager_curie"))
    s.read(c("x"), c("new-name", cid="r" * 64))
    assert s.read(c("x"), c("new-name", cid="r" * 64), after=DAY) == []
    boot = Server(c("x"), c("starts-with-the-server", state="EXITED", auto=True))
    boot.read(c("x"))
    assert [f.key for f in boot.read(c("x"), after=HOUR)] == ["starts-with-the-server"]


def test_composes_temporary_name_is_the_same_container():
    s = Server(c("web", orphaned=True), c("x"))
    assert s.read(c("20d9e8425751_web", orphaned=True), c("x"), after=HOUR) == []
    s.read(c("x"))
    (f,) = s.read(c("x"), after=HOUR)
    assert f.key == "web" and "docker compose up -d" in f.howto and "Previous Apps" not in f.howto


def test_many_at_once_are_one_finding():
    many = [c(f"c{i:02d}") for i in range(30)]
    s = Server(*many)
    s.read()                                                            # Docker's image file is empty, say
    (f,) = s.read(after=HOUR)
    assert f.title == "30 containers are gone" and "c00" in f.detail and "Docker is on" in f.howto
    assert s.read(*many) == []


def test_the_first_list_after_the_hub_update_is_compared_with_the_stored_one():
    old = {"containers": [c("a"), c("b"), c("off", state="EXITED")]}     # stored before this existed
    new = {"containers": [c("a")]}
    new["known"] = cw.remember(old, NOW - MIN, new, NOW)
    assert cw.evaluate(new, NOW) == [] and [f.key for f in cw.evaluate(new, NOW + HOUR)] == ["b"]
    assert cw.evaluate(None, NOW) == [] and cw.evaluate({"containers": []}, NOW) == []


def test_missing_ones_are_kept_when_there_are_too_many(monkeypatch):
    monkeypatch.setattr(cw, "KNOWN_MAX", 3)
    s = Server(c("a"), c("b"), c("z"))
    s.read(c("a"), c("b"), c("n1"), c("n2"))
    assert "z" in s.data["known"] and len(s.data["known"]) == 3


def test_through_the_poll(tmp_path):
    cfg = Config(host_id="hub", data_dir=str(tmp_path / "d"))
    cfg.hub.enabled = True
    conn = db.connect_writer(cfg.db_path)
    fake = FakeUnraid()
    store.add(conn, cfg.data_dir, "tower", "unraid", "https://tower.test:4443", KEY)
    read = lambda t: asyncio.run(poll.poll_one(conn, cfg, store.get(conn, "tower"), fake.net(), t))
    missing = lambda: [r["key"] for r in conn.execute("SELECT key FROM findings WHERE rule='unraid.container_missing' AND resolved_at IS NULL")]
    full = copy.deepcopy(fake.replies[unraid.Q_DOCKER])
    victim = next(x for x in full["data"]["docker"]["containers"] if x["state"] == "RUNNING")
    read(NOW)
    read(NOW + 2 * DAY)
    fake.set(unraid.Q_DOCKER, lambda d: d["docker"]["containers"].remove(next(x for x in d["docker"]["containers"] if x["id"] == victim["id"])))
    read(NOW + 2 * DAY + MIN)
    assert missing() == []
    fake.fail = OSError("down")                                         # a server that can't be read loses nothing and hides nothing
    read(NOW + 2 * DAY + HOUR)
    fake.fail = None
    read(NOW + 2 * DAY + 2 * HOUR)
    assert missing() == [victim["names"][0].lstrip("/")]
    fake.replies[unraid.Q_DOCKER] = full
    read(NOW + 2 * DAY + 3 * HOUR)
    assert missing() == []
    conn.close()
