#!/bin/bash
cd "$(dirname "$0")"
source .venv/bin/activate
mkdir -p logs
python -m response.responder --reset
rm -f logs/events.jsonl logs/alerts.log logs/scores.json
docker start securebox-nginx securebox-risky > /dev/null

python -m monitors.docker_monitor --interval 10 > logs/watcher.out 2>&1 &
python -m engine.correlator --interval 3 > logs/correlator.out 2>&1 &
python -m response.responder --interval 3 > logs/responder.out 2>&1 &
python -m dashboard.app > logs/dashboard.out 2>&1 &

trap 'kill $(jobs -p) 2>/dev/null' EXIT INT TERM
echo "SecureBox running. Open http://127.0.0.1:5000  (Ctrl+C here to stop everything)"
wait
