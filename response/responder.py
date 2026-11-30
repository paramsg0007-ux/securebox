"""
SecureBox automated responder.

Reads logs/scores.json (written by the correlator). When an entity's score
is >= threshold:
  - IP address     -> block it (dry-run: add to blocklist.txt; --live: iptables)
  - container name -> stop or pause it (dry-run: only log it; --live: real)
Every action is written to logs/alerts.log and logs/state.json.

    python -m response.responder --once
    python -m response.responder --interval 5
    python -m response.responder --once --live     # REAL actions
    python -m response.responder --reset           # clear demo state
"""
import argparse
import ipaddress
import json
import os
import subprocess
import time

from engine.schema import now_utc

SCORES_PATH = "logs/scores.json"
STATE_PATH = "logs/state.json"
ALERTS_PATH = "logs/alerts.log"
BLOCKLIST_PATH = "blocklist.txt"
THRESHOLD = 75

# Never firewall these in --live mode (protects your own VM / network).
PROTECTED = [ipaddress.ip_network(n) for n in
             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (IOError, ValueError):
        return default


def save_json(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def is_ip(entity):
    try:
        ipaddress.ip_address(entity)
        return True
    except ValueError:
        return False


def log_alert(kind, entity, score, mode, note, path=ALERTS_PATH):
    line = "{} | CRITICAL | {} | {} | score={} | {} | {}\n".format(
        now_utc(), kind, entity, score, mode, note)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line)
    print(line.strip())


def block_ip(ip, live, blocklist_path=BLOCKLIST_PATH):
    """Returns (ok, note)."""
    addr = ipaddress.ip_address(ip)
    if live:
        if (addr.is_loopback or addr.is_unspecified or addr.is_link_local
                or addr.is_multicast or any(addr in net for net in PROTECTED)):
            return False, "SKIPPED: refusing to firewall a local/private address"
        cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        if os.geteuid() != 0:
            cmd.insert(0, "sudo")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            return False, "FAILED: " + proc.stderr.decode().strip()
        return True, "iptables DROP rule added"

    existing = set()
    if os.path.exists(blocklist_path):
        with open(blocklist_path, encoding="utf-8") as f:
            existing = set(line.strip() for line in f)
    if ip not in existing:
        with open(blocklist_path, "a", encoding="utf-8") as f:
            f.write(ip + "\n")
    return True, "added to {}".format(blocklist_path)


def contain_container(name, live, action):
    """Returns (ok, note)."""
    if not live:
        return True, "would {} container".format(action)
    try:
        import docker
        client = docker.from_env()
        container = client.containers.get(name)
        if action == "pause":
            container.pause()
        else:
            container.stop(timeout=5)
        return True, "container {}ped".format(action.rstrip("e"))
    except Exception as exc:
        return False, "FAILED: {}".format(exc)


def run_once(args):
    data = load_json(args.scores, {})
    state = load_json(args.state, {})
    state.setdefault("blocked_ips", {})
    state.setdefault("contained_containers", {})
    mode = "LIVE" if args.live else "DRY-RUN"

    entities = data.get("entities", {})
    for entity, info in sorted(entities.items(), key=lambda kv: -kv[1]["score"]):
        if info["score"] < args.threshold:
            continue
        if is_ip(entity):
            bucket, kind = "blocked_ips", "BLOCK_IP"
        else:
            bucket, kind = "contained_containers", "CONTAIN_CONTAINER"

        previous = state[bucket].get(entity)
        if previous and previous.get("mode") == mode:
            continue                      # already handled in this mode

        if bucket == "blocked_ips":
            ok, note = block_ip(entity, args.live)
        else:
            ok, note = contain_container(entity, args.live, args.container_action)

        note = note + " | " + "; ".join(info["reasons"])
        log_alert(kind, entity, info["score"], mode, note, args.alerts)
        state[bucket][entity] = {"time": now_utc(), "score": info["score"],
                                 "mode": mode, "ok": ok, "note": note}
    save_json(args.state, state)


def main():
    p = argparse.ArgumentParser(description="SecureBox responder")
    p.add_argument("--scores", default=SCORES_PATH)
    p.add_argument("--state", default=STATE_PATH)
    p.add_argument("--alerts", default=ALERTS_PATH)
    p.add_argument("--threshold", type=int, default=THRESHOLD)
    p.add_argument("--live", action="store_true",
                   help="really run iptables / stop containers (default: dry-run)")
    p.add_argument("--container-action", choices=["stop", "pause"], default="stop")
    p.add_argument("--interval", type=int, default=5)
    p.add_argument("--once", action="store_true")
    p.add_argument("--reset", action="store_true",
                   help="clear state.json and blocklist.txt, then exit")
    args = p.parse_args()

    if args.reset:
        for path in (args.state, BLOCKLIST_PATH):
            if os.path.exists(path):
                os.remove(path)
        print("State cleared. (Real iptables rules must be removed by hand.)")
        return

    print("Responder mode: {}  threshold: {}".format(
        "LIVE" if args.live else "DRY-RUN", args.threshold))
    while True:
        run_once(args)
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()

