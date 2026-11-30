"""
SecureBox correlation + risk-scoring engine.

Reads logs/events.jsonl, keeps events inside a rolling time window,
groups them by entity (IP address or container name) and computes a
0-100 risk score per entity. Results go to logs/scores.json.

    python -m engine.correlator --once
    python -m engine.correlator --interval 5
    python -m engine.correlator --once --as-of-latest --events test_data/sample_events.jsonl
"""
import argparse
import json
import os
import time
from collections import defaultdict
from datetime import datetime, timezone

from engine.schema import parse_line, now_utc, TIMESTAMP_FORMAT

EVENTS_PATH = "logs/events.jsonl"
SCORES_PATH = "logs/scores.json"

WINDOW_SECONDS = 300        # rolling window: last 5 minutes
POINTS_PER_SEVERITY = 4     # severity 9 -> 36 points
REPEAT_BONUS = 2            # per repeat of the same event_type
REPEAT_BONUS_CAP = 10
CROSS_SOURCE_BONUS = 15     # per extra source that saw the entity
CROSS_SOURCE_CAP = 30
MAX_SCORE = 100


def to_epoch(ts):
    dt = datetime.strptime(ts, TIMESTAMP_FORMAT).replace(tzinfo=timezone.utc)
    return dt.timestamp()


def read_events(path):
    """Return (valid_events, number_of_bad_lines). Bad lines are skipped."""
    events, bad = [], 0
    if not os.path.exists(path):
        return events, bad
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            event, errors = parse_line(line)
            if errors:
                bad += 1
                continue
            events.append(event)
    return events, bad


def level_for(score):
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score_entities(events, now, window=WINDOW_SECONDS):
    """Return {entity: {score, level, reasons, sources, ...}}."""
    by_entity = defaultdict(list)
    for e in events:
        age = now - to_epoch(e["timestamp"])
        if -60 <= age <= window:          # allow 60s of clock skew
            by_entity[e["entity"]].append(e)

    results = {}
    for entity, evs in by_entity.items():
        by_type = defaultdict(list)
        for e in evs:
            by_type[e["event_type"]].append(e)

        score = 0
        reasons = []
        for etype, items in sorted(by_type.items()):
            top = max(i["severity"] for i in items)
            bonus = min(REPEAT_BONUS * (len(items) - 1), REPEAT_BONUS_CAP)
            score += top * POINTS_PER_SEVERITY + bonus
            reasons.append("{} x{} (severity {})".format(etype, len(items), top))

        sources = sorted({e["source"] for e in evs})
        cross = min(CROSS_SOURCE_BONUS * (len(sources) - 1), CROSS_SOURCE_CAP)
        if cross:
            score += cross
            reasons.append("seen by {} sources (+{})".format(len(sources), cross))

        score = min(score, MAX_SCORE)
        results[entity] = {
            "score": score,
            "level": level_for(score),
            "event_count": len(evs),
            "sources": sources,
            "reasons": reasons,
            "last_seen": max(e["timestamp"] for e in evs),
        }
    return results


def write_scores(results, path, window):
    data = {"generated_at": now_utc(), "window_seconds": window,
            "entities": results}
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)       # atomic: readers never see half a file


def main():
    p = argparse.ArgumentParser(description="SecureBox correlation engine")
    p.add_argument("--events", default=EVENTS_PATH)
    p.add_argument("--out", default=SCORES_PATH)
    p.add_argument("--window", type=int, default=WINDOW_SECONDS)
    p.add_argument("--interval", type=int, default=5)
    p.add_argument("--once", action="store_true")
    p.add_argument("--as-of-latest", action="store_true",
                   help="treat the newest event time as 'now' (for old sample data)")
    args = p.parse_args()

    while True:
        events, bad = read_events(args.events)
        if args.as_of_latest and events:
            now = max(to_epoch(e["timestamp"]) for e in events)
        else:
            now = time.time()
        results = score_entities(events, now, args.window)
        write_scores(results, args.out, args.window)

        print("--- {} event(s) read, {} bad line(s), {} entit(ies) ---".format(
            len(events), bad, len(results)))
        for entity, info in sorted(results.items(), key=lambda kv: -kv[1]["score"]):
            print("{:>3}  {:<8} {}".format(info["score"], info["level"], entity))
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
