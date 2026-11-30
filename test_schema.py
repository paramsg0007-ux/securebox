from engine.schema import validate_event, make_event

def test_valid_event():
    e = make_event("docker_monitor", "root_container", "web1", 5, "runs as root")
    assert validate_event(e) == []

def test_bad_severity():
    e = make_event("docker_monitor", "root_container", "web1", 5, "x")
    e["severity"] = 99
    assert validate_event(e)

def test_missing_field():
    assert validate_event({"source": "linux_monitor"})
