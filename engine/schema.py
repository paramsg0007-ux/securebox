cat > test_data/sample_events.jsonl << 'EOF'
{"timestamp":"2026-11-27T11:00:00Z","source":"linux_monitor","event_type":"ssh_bruteforce","entity":"203.0.113.45","severity":7,"details":"Detected 4 failed SSH logins"}
{"timestamp":"2026-11-27T11:00:20Z","source":"network_monitor","event_type":"port_scan","entity":"203.0.113.45","severity":6,"details":"12 ports probed in 10s"}
{"timestamp":"2026-11-27T11:00:40Z","source":"docker_monitor","event_type":"privileged_container","entity":"securebox-risky","severity":9,"details":"Container running with --privileged"}
{"timestamp":"yesterday","source":"linux_monitor","event_type":"ssh_bruteforce","entity":"203.0.113.45","severity":99,"details":"bad on purpose"}
EOF

cat > test_schema.py << 'EOF'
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
EOF
