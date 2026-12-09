#
# The contents of this file are subject to the terms of the Common Development and
# Distribution License (the License). You may not use this file except in compliance with the
# License.
#
# You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
# specific language governing permission and limitations under the License.
#
# When distributing Covered Software, include this CDDL Header Notice in each file and include
# the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
# Header, with the fields enclosed by brackets [] replaced by your own identifying
# information: "Portions copyright [year] [name of copyright owner]".
#
# Copyright 2026 3A Systems, LLC.
#

"""Exercise instance management in an nginx agent package."""

from http.server import HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import zipfile

from openam_fixture import OpenAMHandler, login_exchange


def run(admin, *args, input="", successful=True):
    result = subprocess.run(
        [admin, *args], input=input, text=True, capture_output=True, timeout=30
    )
    if (result.returncode == 0) != successful:
        raise AssertionError(
            f"agentadmin {args[0]} returned {result.returncode}:\n"
            f"{result.stdout}{result.stderr}"
        )
    return result.stdout + result.stderr


def check_installation(output, module, config, nginx, root):
    # The package extraction path contains a literal quote to test nginx escaping.
    lines = {line.strip() for line in output.splitlines()}
    assert "openam_agent on;" in lines
    directives = {}
    for directive, path in (
        ("load_module", module),
        ("openam_agent_configuration", config),
    ):
        prefix = directive + ' "'
        matches = [line for line in lines if line.startswith(prefix) and line.endswith('";')]
        assert len(matches) == 1, f"missing quoted directive {directive!r}:\n{output}"
        value = json.loads(matches[0][len(directive) + 1:-1])
        assert Path(value).is_absolute() and Path(value).resolve() == path
        directives[directive] = matches[0]
    assert config.is_file(), f"missing generated configuration: {config}"
    assert "fixture-agent" in config.read_text()

    nginx_conf = root / "generated.nginx.conf"
    nginx_conf.write_text(
        f"{directives['load_module']}\n"
        "pid nginx.pid;\nevents {}\nhttp {\n    access_log off;\n"
        f"    openam_agent on;\n    {directives['openam_agent_configuration']}\n"
        "    server { listen 127.0.0.1:8080; }\n}\n"
    )
    result = subprocess.run(
        [nginx, "-t", "-e", "stderr", "-p", f"{root}/", "-c", nginx_conf],
        text=True, capture_output=True, timeout=30,
    )
    assert result.returncode == 0, f"nginx rejected the installer directives:\n{result.stderr}"


def install_interactive(admin, nginx_conf, password_file, password):
    with HTTPServer(("127.0.0.1", 0), OpenAMHandler) as server:
        server.exchange = login_exchange(password)
        server.step = 0
        server.failed = False
        openam_url = f"http://127.0.0.1:{server.server_port}/am"
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            output = run(
                admin,
                "--i",
                input="\n".join(
                    (str(nginx_conf), "", openam_url, "http://agent.example.test:8080",
                     "fixture-agent", "/", str(password_file), "yes", "")
                ),
            )
        finally:
            server.shutdown()
            worker.join()
        assert not server.failed and server.step == len(server.exchange)
    return output


def check_package(archive, nginx, root):
    package_root = root / 'nginx "agent" package'
    agent_path = Path("web_agents/nginx_agent")
    first_path = Path("instances/agent_1/config/agent.conf")
    padding = 255 - len(os.fsencode(package_root / agent_path / first_path))
    package_root = package_root.with_name(package_root.name + "x" * padding)
    with zipfile.ZipFile(archive) as package:
        package.extractall(package_root)
    agent = package_root / agent_path
    admin = agent / "bin" / "agentadmin"
    module = agent / "lib" / "openam_ngx_auth_module.so"
    assert module.is_file()
    admin.chmod(0o700)

    nginx_conf = root / "nginx test configuration" / "nginx.conf"
    nginx_conf.parent.mkdir()
    nginx_config = b"# existing configuration\nevents {}\nhttp {}\n"
    nginx_conf.write_bytes(nginx_config)
    nginx_conf.chmod(0o444)
    password = "fixture-password"
    password_file = root / "fixture password"
    password_file.write_text(password)

    options = [
        "http://127.0.0.1:1/am", "http://agent.example.test:8080",
        "/", "fixture-agent", password_file, "--acceptLicence", "--forceInstall",
    ]
    instances = agent / "instances"
    first = agent / first_path
    second = instances / "agent_2" / "config" / "agent.conf"
    assert len(os.fsencode(first)) == 255
    check_installation(run(admin, "--s", nginx_conf, *options), module, first, nginx, root)

    for invalid in (nginx_conf.parent, nginx_conf.with_name("absent.conf")):
        error = run(admin, "--s", invalid, *options, successful=False)
        assert str(invalid) in error
    assert not second.parent.parent.exists(), "invalid nginx path created an agent instance"

    check_installation(install_interactive(admin, nginx_conf, password_file, password),
                       module, second, nginx, root)
    inventory = run(admin, "--l")
    for value in ("agent_1", "agent_2", str(nginx_conf)):
        assert value in inventory, f"missing {value!r} in instance list:\n{inventory}"
    listed_paths = {
        Path(line.partition(":")[2].strip()).resolve()
        for line in inventory.splitlines()
        if line.strip().startswith("configuration:")
    }
    assert listed_paths == {first.parent.parent, second.parent.parent}

    removal = run(admin, "--r", "agent_1", input="\n")
    assert "openam_agent_configuration" in removal and str(nginx_conf) in removal
    assert first.is_file(), "uninstall without confirmation removed the instance"
    run(admin, "--r", "agent_1", input="yes\n")
    assert not first.parent.parent.exists() and second.is_file()
    inventory = run(admin, "--l")
    assert "agent_1" not in inventory and "agent_2" in inventory
    run(admin, "--r", "agent_2", input="yes\n")
    assert not second.parent.parent.exists()
    assert "No agent configuration exists." in run(admin, "--l")

    # A moved package can make the executable path unavailable in Solaris procfs.
    long_package = package_root.with_name(package_root.name + "x")
    with zipfile.ZipFile(archive) as package:
        package.extractall(long_package)
    long_agent = long_package / agent_path
    long_admin = long_agent / "bin" / "agentadmin"
    long_admin.chmod(0o700)
    long_config = long_agent / first_path
    assert len(os.fsencode(long_config)) == 256
    error = run(long_admin, "--s", nginx_conf, *options, successful=False)
    assert "bootstrap path" in error and "255 bytes" in error, error
    assert 'openam_agent_configuration "' not in error
    assert not long_config.parent.parent.exists(), "invalid bootstrap path left an instance directory"
    assert "No agent configuration exists." in run(long_admin, "--l")
    assert nginx_conf.read_bytes() == nginx_config
    assert list(nginx_conf.parent.iterdir()) == [nginx_conf]


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python3 package_nginx_admin.py NGINX_AGENT_ZIP NGINX")
    with tempfile.TemporaryDirectory() as work:
        check_package(Path(sys.argv[1]), Path(sys.argv[2]).resolve(), Path(work).resolve())
