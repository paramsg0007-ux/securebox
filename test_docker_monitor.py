from monitors.docker_monitor import analyze

def types(attrs):
    return {f[0] for f in analyze(attrs)}

def test_clean_container():
    attrs = {"Config": {"User": "1000"},
             "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
             "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}}}
    assert types(attrs) == set()

def test_privileged_and_root():
    attrs = {"Config": {"User": ""}, "HostConfig": {"Privileged": True}}
    assert types(attrs) == {"privileged_container", "root_container"}

def test_unapproved_port():
    attrs = {"Config": {"User": "1000"}, "HostConfig": {},
             "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9999"}]}}}
    assert types(attrs) == {"unapproved_port"}

def test_docker_socket_and_host_network():
    attrs = {"Config": {"User": "1000"},
             "HostConfig": {"Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
                            "NetworkMode": "host"}}
    assert types(attrs) == {"docker_socket_mount", "host_network"}
