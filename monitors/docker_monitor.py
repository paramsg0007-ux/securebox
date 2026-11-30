"""
SecureBox Docker watcher.

Checks running containers for risky configuration and appends one event
per finding to logs/events.jsonl.

Run from the repo root:
    python -m monitors.docker_monitor --once        # scan one time
    python -m monitors.docker_monitor --interval 30 # scan every 30 seconds
"""
import argparse
import sys
import time

import docker

from engine.schema import make_event, append_event

# Host ports we consider normal. Edit this list for your demo.
APPROVED_PORTS = {80, 443, 8080}
EVENTS_PATH = "logs/events.jsonl"


def is_root(user):
    """Config.User is empty when the container runs as root by default."""
    first = (user or "").split(":")[0].strip()
    return first in ("", "root", "0")


def analyze(attrs):
    """
    Look at one container's `docker inspect` data (a dict).
    Returns a list of (event_type, severity, details).
    Kept separate from Docker so we can test it with fake data.
    """
    findings = []
    host_config = attrs.get("HostConfig") or {}
    config = attrs.get("Config") or {}

    if host_config.get("Privileged"):
        findings.append(("privileged_container", 9,
                         "Container running with --privileged"))

    binds = host_config.get("Binds") or []
    if any("docker.sock" in b for b in binds):
        findings.append(("docker_socket_mount", 9,
                         "Docker socket mounted inside container"))

    if host_config.get("NetworkMode") == "host":
        findings.append(("host_network", 7,
                         "Container uses the host network"))

    ports = (attrs.get("NetworkSettings") or {}).get("Ports") or {}
    bad_ports = set()
    for _container_port, bindings in ports.items():
        for binding in bindings or []:
            host_port = binding.get("HostPort")
            if host_port and int(host_port) not in APPROVED_PORTS:
                bad_ports.add(int(host_port))
    if bad_ports:
        listed = ",".join(str(p) for p in sorted(bad_ports))
        findings.append(("unapproved_port", 6,
                         "Unapproved exposed port(s): " + listed))

    if is_root(config.get("User")):
        findings.append(("root_container", 5,
                         "Container runs as root user"))

    return findings


def scan(client, path=EVENTS_PATH):
    """Scan all running containers. Returns the number of events written."""
    written = 0
    for container in client.containers.list():
        name = container.name
        for event_type, severity, details in analyze(container.attrs):
            event = make_event("docker_monitor", event_type, name,
                               severity, details)
            append_event(event, path)
            print("[{}] {} (severity {})".format(name, event_type, severity))
            written += 1
    return written


def main():
    parser = argparse.ArgumentParser(description="SecureBox Docker watcher")
    parser.add_argument("--once", action="store_true",
                        help="scan one time and exit")
    parser.add_argument("--interval", type=int, default=30,
                        help="seconds between scans (default 30)")
    args = parser.parse_args()

    try:
        client = docker.from_env()
        client.ping()
    except docker.errors.DockerException as exc:
        print("Cannot talk to Docker: {}".format(exc))
        print("Is Docker running? Is your user in the docker group?")
        sys.exit(1)

    while True:
        try:
            count = scan(client)
            print("Scan done: {} finding(s)".format(count))
        except docker.errors.DockerException as exc:
            print("Docker error during scan: {}".format(exc))
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
