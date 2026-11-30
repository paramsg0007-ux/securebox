"""
SecureBox shared event schema.

Every watcher appends ONE JSON object per line to logs/events.jsonl:
{"timestamp": "2026-11-27T11:00:00Z", "source": "linux_monitor",
 "event_type": "ssh_bruteforce", "entity": "203.0.113.45",
 "severity": 7, "details": "Detected 4 failed SSH logins"}
"""
import json
import os
import sys
from datetime import datetime, timezone

REQUIRED_FIELDS = {
    "timestamp": str,
    "source": str,
    "event_type": str,
    "entity": str,
    "severity": int,
    "details": str,
}

SEVERITY_MIN, SEVERITY_MAX = 1, 10
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

KNOWN_SOURCES = {
    "linux_monitor", "network_monitor", "docker_monitor",
    "compliance_monitor", "attack_sim",
}


def validate_event(event):
    """Return a list of error strings. Empty list = event is valid."""
    errors = []

    if not isinstance(event, dict):
        return ["event must be a JSON object"]

    missing = REQUIRED_FIELDS.keys() - event.keys()
    extra = event.keys() - REQUIRED_FIELDS.keys()
    if missing:
        errors.append("missing fields: {}".format(sorted(missing)))
    if extra:
        errors.append("unexpected fields: {}".format(sorted(extra)))

    for field, expected_type in REQUIRED_FIELDS.items():
        if field not in event:
            continue
        value = event[field]
        if not isinstance(value, expected_type) or isinstance(value, bool):
            errors.append("'{}' must be {}".format(field, expected_type.__name__))

    if errors:
        return errors

    try:
        datetime.strptime(event["timestamp"], TIMESTAMP_FORMAT)
    except ValueError:
        errors.append("timestamp must look like 2026-11-27T11:00:00Z (UTC)")

    if not (SEVERITY_MIN <= event["severity"] <= SEVERITY_MAX):
        errors.append("severity must be {}-{}".format(SEVERITY_MIN, SEVERITY_MAX))

    if event["source"] not in KNOWN_SOURCES:
        errors.append("unknown source '{}'".format(event["source"]))

    for field in ("event_type", "entity"):
        if not event[field].strip() or " " in event[field]:
            errors.append("'{}' must be non-empty with no spaces".format(field))

    return errors


def parse_line(line):
    """Parse one line of events.jsonl. Returns (event_or_None, errors)."""
    try:
        event = json.loads(line)
    except ValueError as exc:
        return None, ["invalid JSON: {}".format(exc)]
    errors = validate_event(event)
    return (None, errors) if errors else (event, [])


def now_utc():
    return datetime.now(timezone.utc).strftime(TIMESTAMP_FORMAT)


def make_event(source, event_type, entity, severity, details):
    """Build a valid event dict (timestamp filled in automatically)."""
    event = {
        "timestamp": now_utc(),
        "source": source,
        "event_type": event_type,
        "entity": entity,
        "severity": severity,
        "details": details,
    }
    errors = validate_event(event)
    if errors:
        raise ValueError("; ".join(errors))
    return event


def append_event(event, path="logs/events.jsonl"):
    """Validate, then append one line."""
    errors = validate_event(event)
    if errors:
        raise ValueError("; ".join(errors))
    line = json.dumps(event, separators=(",", ":")) + "\n"
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line)


if __name__ == "__main__":
    # Usage: python -m engine.schema logs/events.jsonl
    path = sys.argv[1] if len(sys.argv) > 1 else "logs/events.jsonl"
    good = bad = 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            _, errs = parse_line(line)
            if errs:
                bad += 1
                print("line {}: {}".format(n, "; ".join(errs)))
            else:
                good += 1
    print("{} valid, {} invalid".format(good, bad))
    sys.exit(1 if bad else 0)
