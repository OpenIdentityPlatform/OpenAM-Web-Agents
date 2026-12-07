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

"""Exercise URL validation lease takeover on a disposable Windows IIS runner."""

from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import urlopen
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from openam_fixture import OpenAMHandler, login_exchange


HOST = "127.0.0.1"
IDLE_SECONDS = 60


class ProbeHandler(OpenAMHandler):
    def do_HEAD(self):
        state = self.server
        if not state.hold.is_set():
            return super().do_HEAD()

        with state.lock:
            is_held_probe = not state.started.is_set()
            state.started.set()
        self.close_connection = True
        if not is_held_probe:
            return

        # Keep the first probe's headers incomplete until the old IIS worker resumes.
        # A header byte per second avoids the normal socket inactivity timeout.
        self.connection.settimeout(4)
        try:
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX-IIS-Probe: ")
            while not state.release.wait(timeout=1):
                self.wfile.write(b"x")
            self.wfile.write(b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            state.probe_lost.set()


@contextmanager
def openam_server(password):
    with ThreadingHTTPServer((HOST, 0), ProbeHandler) as server:
        server.exchange = login_exchange(password)
        server.step = 0
        server.failed = False
        server.lock = threading.Lock()
        server.hold = threading.Event()
        server.started = threading.Event()
        server.release = threading.Event()
        server.probe_lost = threading.Event()
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server, f"http://{HOST}:{server.server_port}/am"
        finally:
            server.release.set()
            server.shutdown()
            worker.join()


def command(*args, check=True):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if result.returncode and check:
        raise RuntimeError(f"{args[0]} returned {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout.strip()


def wait_for_log(path, pattern, after=0, timeout=25):
    expires = time.monotonic() + timeout
    while time.monotonic() < expires:
        if path.is_file():
            match = re.search(pattern, path.read_text(errors="replace")[after:])
            if match:
                return after + match.end()
        time.sleep(0.5)
    raise AssertionError(f"Timed out waiting for {pattern!r} in {path.name}")


def request(url, expected):
    with urlopen(url, timeout=10) as response:
        if response.status != 200 or response.read() != expected:
            raise AssertionError(f"Unexpected IIS response for {url}")


def is_suspended(pid):
    observed = command(
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        f"@((Get-Process -Id {int(pid)}).Threads | Where-Object "
        "{ $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }).Count",
    )
    return int(observed) > 0


def configure_agent(conf, front, primary, alternate):
    repository_mode = "com.sun.identity.agents.config.repository.location"
    options = {
        repository_mode: "local",
        "com.sun.identity.agents.config.naming.url": f"{primary} {alternate}",
        "com.sun.identity.agents.config.debug.level": "all",
        "com.sun.identity.agents.config.notenforced.url[0]": f"{front}/probe.txt",
        "com.sun.identity.agents.config.notenforced.url[1]": f"{front}/child/probe.txt",
        # Probe the primary last so the resumed owner reaches publication before another lease check.
        "com.forgerock.agents.ext.url.validation.default.url.set": "1,0",
        "com.forgerock.agents.ext.url.validation.level": "1",
        "com.forgerock.agents.ext.url.validation.ping.interval": "5",
        "com.forgerock.agents.ext.url.validation.ping.miss.count": "0",
        "com.forgerock.agents.ext.url.validation.ping.ok.count": "100",
        "com.forgerock.agents.init.retry.max": "1",
        "com.forgerock.agents.init.retry.wait": "1",
    }
    original = conf.read_text(encoding="ascii").splitlines()
    bootstrap = [line for line in original if line.partition("=")[0].strip() not in options]
    # The parser reads local-only properties after the repository mode.
    bootstrap.insert(0, f"{repository_mode} = {options.pop(repository_mode)}")
    bootstrap.extend(f"{key} = {value}" for key, value in options.items())
    conf.write_text("\n".join(bootstrap) + "\n", encoding="ascii")


def verify_takeover(appcmd, pools, front, debug, primary_state, primary, alternate):
    root_url = f"{front}/probe.txt"
    request(root_url, b"root")
    root_pid = command(appcmd, "list", "wp", f"/apppool.name:{pools[0]}", "/text:WP.NAME")
    if not root_pid.isdecimal():
        raise AssertionError(f"Expected a single root worker PID, got {root_pid!r}")
    # The agent logs the thread ID before the process ID.
    root = rf"\[\d+:{root_pid}\]"
    validator = r"url_validator_worker\(\):"
    wait_for_log(debug, rf"{root}.*{validator} continue with {re.escape(primary)}")

    request(f"{front}/child/probe.txt", b"child")
    child_pid = command(appcmd, "list", "wp", f"/apppool.name:{pools[1]}", "/text:WP.NAME")
    if not child_pid.isdecimal() or child_pid == root_pid:
        raise AssertionError(f"Expected a distinct child worker PID, got {child_pid!r}")
    child = rf"\[\d+:{child_pid}\]"
    print(f"IIS worker PIDs are root {root_pid} and child {child_pid}", flush=True)

    # Reset IIS inactivity, then open a primary probe shortly before its idle timeout.
    request(root_url, b"root")
    time.sleep(IDLE_SECONDS - 20)
    primary_state.hold.set()
    if not primary_state.started.wait(timeout=12):
        raise AssertionError("The root owner did not open a primary probe before going idle")
    print("The outstanding primary probe is held while the root pool goes idle", flush=True)

    old_selection = wait_for_log(debug, rf"{child}.*{validator} fail-over to {re.escape(alternate)}", timeout=72)
    if not is_suspended(root_pid):
        raise AssertionError("The root owner was not suspended by IIS when the child took over")
    if primary_state.probe_lost.is_set():
        raise AssertionError("The original probe ended before it could exercise stale completion")
    request(root_url, b"root")
    if command(appcmd, "list", "wp", f"/apppool.name:{pools[0]}", "/text:WP.NAME") != root_pid:
        raise AssertionError("IIS started a new root worker instead of resuming the owner")
    primary_state.release.set()

    # This message records the old worker's decision, even if its publication was rejected.
    attempted = wait_for_log(debug, rf"{root}.*{validator} continue with {re.escape(primary)}",
                             after=old_selection)
    first_decision = rf"{child}.*{validator} (?:continue with|fail-over to|fail-back to) \S+"
    selected = wait_for_log(debug, first_decision, after=attempted)
    next_decision = debug.read_text(errors="replace")[attempted:selected]
    if " continue with " + alternate not in next_decision:
        raise AssertionError("The shared URL selection changed after the old owner resumed")
    print(f"IIS selected {alternate} in the child pool and kept it after the root worker resumed", flush=True)


def run_test(archive, directory, primary_state, primary, alternate, password):
    appcmd = Path(os.environ["SystemRoot"]) / "System32/inetsrv/appcmd.exe"
    site = f"WebAgentsLease{secrets.token_hex(4)}"
    pools = (site + "Root", site + "Child")
    with zipfile.ZipFile(archive) as package:
        package.extractall(directory)
    agent = directory / "web_agents/iis_agent"
    www = directory / "www"
    (www / "child").mkdir(parents=True)
    (www / "probe.txt").write_bytes(b"root")
    (www / "child/probe.txt").write_bytes(b"child")
    pw = directory / "password.txt"
    pw.write_text(password, encoding="ascii")
    with socket.socket() as port:
        port.bind((HOST, 0))
        port_number = port.getsockname()[1]
    front = f"http://{HOST}:{port_number}"

    # This job owns its hosted runner. Restore IIS configuration after installing the module.
    schema = appcmd.parent / "config/schema/mod_iis_openam_schema.xml"
    schema_present = schema.exists()
    command(appcmd, "add", "backup", site)
    try:
        for pool in pools:
            command(appcmd, "add", "apppool", f"/name:{pool}", "/managedRuntimeVersion:",
                    "/processModel.identityType:ApplicationPoolIdentity",
                    "/recycling.disallowRotationOnConfigChange:true",
                    "/recycling.periodicRestart.time:00:00:00")
            for path in (www, agent / "lib"):
                command("icacls", path, "/grant", f"IIS AppPool\\{pool}:(OI)(CI)(RX)")
        command("icacls", www, "/grant", "*S-1-5-17:(OI)(CI)(RX)")  # IUSR reads the static files.
        command(appcmd, "set", "apppool", pools[0], "/processModel.idleTimeout:00:01:00",
                "/processModel.idleTimeoutAction:Suspend")
        command(appcmd, "set", "apppool", pools[1], "/processModel.idleTimeout:00:00:00")
        command(appcmd, "add", "site", f"/name:{site}", f"/bindings:http/{HOST}:{port_number}:",
                f"/physicalPath:{www}")
        command(appcmd, "set", "app", f"{site}/", f"/applicationPool:{pools[0]}")
        command(appcmd, "add", "app", f"/site.name:{site}", "/path:/child",
                f"/physicalPath:{www / 'child'}", f"/applicationPool:{pools[1]}")
        site_id = command(appcmd, "list", "site", site, "/text:id")
        print(command(agent / "bin/agentadmin.exe", "--s", site_id, primary,
                      front, "/", "fixture-agent", pw, "--acceptLicence", "--forceInstall"), flush=True)
        instance = agent / "instances/agent_1"
        configure_agent(instance / "config/agent.conf", front, primary, alternate)
        debug = instance / "logs/debug/debug.log"
        try:
            verify_takeover(appcmd, pools, front, debug, primary_state, primary, alternate)
        except Exception:
            if debug.is_file():
                diagnostics = ("am_get_agent_config():", "OpenAMHttpModule():",
                               "url_validator_worker():", "am_url_validate():")
                for line in debug.read_text(errors="replace").splitlines()[-120:]:
                    if any(marker in line for marker in diagnostics):
                        print(line, flush=True)
            raise
    finally:
        primary_state.release.set()
        for pool in pools:
            command(appcmd, "stop", "apppool", pool, check=False)
        command(appcmd, "restore", "backup", site)
        command(appcmd, "delete", "backup", site)
        if not schema_present:
            schema.unlink(missing_ok=True)


def main(archive):
    password = secrets.token_hex(16)
    system_temp = Path(os.environ["SystemRoot"]) / "Temp"
    with tempfile.TemporaryDirectory(prefix="webagent-iis-", dir=system_temp) as tmp:
        with openam_server(password) as (primary_state, primary), openam_server(password) as (_, alternate):
            run_test(archive, Path(tmp), primary_state, primary, alternate, password)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
