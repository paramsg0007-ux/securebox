import time
from datetime import datetime, timezone

from engine.correlator import score_entities
from engine.schema import TIMESTAMP_FORMAT
from response.responder import block_ip, is_ip


def ev(now, age, source, etype, entity, sev):
    ts = datetime.fromtimestamp(now - age, tz=timezone.utc).strftime(TIMESTAMP_FORMAT)
    return {"timestamp": ts, "source": source, "event_type": etype,
            "entity": entity, "severity": sev, "details": "x"}


def test_risky_container_is_critical():
    now = time.time()
    events = [ev(now, 10, "docker_monitor", "privileged_container", "risky", 9),
              ev(now, 10, "docker_monitor", "unapproved_port", "risky", 6),
              ev(now, 10, "docker_monitor", "root_container", "risky", 5)]
    assert score_entities(events, now)["risky"]["score"] == 80


def test_lone_root_container_is_low_risk():
    now = time.time()
    events = [ev(now, 10, "docker_monitor", "root_container", "web", 5)]
    assert score_entities(events, now)["web"]["score"] < 50


def test_old_events_are_ignored():
    now = time.time()
    events = [ev(now, 3600, "docker_monitor", "privileged_container", "old", 9)]
    assert "old" not in score_entities(events, now)


def test_two_sources_raise_the_score_and_cap_at_100():
    now = time.time()
    events = [ev(now, 5, "linux_monitor", "ssh_bruteforce", "1.2.3.4", 10),
              ev(now, 5, "network_monitor", "port_scan", "1.2.3.4", 10),
              ev(now, 5, "attack_sim", "malware", "1.2.3.4", 10)]
    assert score_entities(events, now)["1.2.3.4"]["score"] == 100


def test_dry_run_block_writes_file(tmp_path):
    path = str(tmp_path / "blocklist.txt")
    ok, _ = block_ip("203.0.113.45", False, path)
    block_ip("203.0.113.45", False, path)          # twice: no duplicate
    assert ok
    assert open(path).read().split() == ["203.0.113.45"]


def test_is_ip():
    assert is_ip("203.0.113.45")
    assert not is_ip("securebox-risky")

