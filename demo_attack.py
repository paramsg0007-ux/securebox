"""Fake attack from one IP, seen by two watchers. Writes real events."""
from engine.schema import make_event, append_event

IP = "203.0.113.45"
for i in range(4):
    append_event(make_event("linux_monitor", "ssh_bruteforce", IP, 8,
                            "Failed SSH login #{}".format(i + 1)))
append_event(make_event("network_monitor", "port_scan", IP, 6,
                        "12 ports probed in 10s"))
print("Attack events written for", IP)
