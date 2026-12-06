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

"""Exercise POST preservation with an extracted Varnish agent package."""

from contextlib import closing
from http import HTTPStatus
from http.client import HTTPConnection
from http.server import HTTPServer
import os
from pathlib import Path
import resource
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

from openam_fixture import OpenAMHandler, login_exchange


CONTENT_TYPE = "application/octet-stream"
BODY = b"synthetic request body\n" * 512


def request(port, method, path, body=None):
    with closing(HTTPConnection("127.0.0.1", port, timeout=15)) as client:
        client.request(method, path, body, {"Content-Type": CONTENT_TYPE, "Connection": "close"})
        if body is not None:
            # The VMOD reads the body directly, outside Varnish's request-body buffering.
            client.sock.shutdown(socket.SHUT_WR)
        response = client.getresponse()
        return response.status, response.headers, response.read()


def wait_until_listening(port, daemon):
    deadline = time.monotonic() + 15
    while True:
        try:
            with closing(socket.create_connection(("127.0.0.1", port), timeout=1)):
                return
        except ConnectionRefusedError:
            if daemon.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def replay_url(headers):
    return urlsplit(parse_qs(urlsplit(headers["Location"]).query)["goto"][0])


def check_preservation(port, storage):
    status, headers, _ = request(port, "POST", "/resource", BODY)
    if status != HTTPStatus.FOUND:
        raise AssertionError(f"expected a login redirect, got HTTP {status}")
    files = list(storage.iterdir())
    if len(files) != 1 or files[0].read_bytes() != BODY:
        raise AssertionError("POST preservation did not write the expected file and body")
    path = files[0]
    mode = stat.S_IMODE(path.stat().st_mode)
    failures = []
    if mode != 0o600:
        failures.append(f"POST preservation file has mode {mode:04o}, expected 0600")

    redirect = replay_url(headers)
    if redirect.query != path.name:
        failures.append("replay URL key differs from the preserved POST filename")
    status, _, body = request(port, "GET", f"{redirect.path}?{path.name}")
    if status != HTTPStatus.OK or body != BODY:
        failures.append(f"preserved POST round trip returned HTTP {status} and {len(body)} bytes, "
                        f"expected HTTP 200 and the original {len(BODY)} bytes")
    if path.exists():
        failures.append("successful readback left a POST preservation file")
        path.unlink()
    return failures


def check_empty_post(port, storage):
    status, headers, _ = request(port, "POST", "/resource", b"")
    if status != HTTPStatus.FOUND:
        raise AssertionError(f"expected a login redirect for an empty POST, got HTTP {status}")
    redirect = replay_url(headers)
    status, _, body = request(port, "GET", f"{redirect.path}?{redirect.query}")
    if status != HTTPStatus.OK or body or list(storage.iterdir()):
        raise AssertionError(f"empty POST replay returned HTTP {status} and {len(body)} bytes "
                             "or left a preservation file")


def check_write_errors(port, storage, manager_pid):
    children = Path(f"/proc/{manager_pid}/task/{manager_pid}/children").read_text().split()
    if len(children) != 1:
        raise AssertionError(f"expected one Varnish worker process, got {children}")
    worker_pid = int(children[0])

    # Apply the limit after startup so shared memory and VCL compilation are unaffected.
    previous = resource.prlimit(worker_pid, resource.RLIMIT_FSIZE)
    resource.prlimit(worker_pid, resource.RLIMIT_FSIZE, (1, previous[1]))
    failures = []
    try:
        # The small body fits in stdio's buffer. The larger one also checks streaming writes.
        for body in (b"synthetic short POST", BODY):
            status, headers, _ = request(port, "POST", "/resource", body)
            if status != HTTPStatus.INTERNAL_SERVER_ERROR or "Location" in headers:
                failures.append(f"write failure for {len(body)} bytes returned HTTP {status} "
                                "or redirected to login")
            if list(storage.iterdir()):
                failures.append(f"write failure for {len(body)} bytes left a POST preservation file")
                for path in storage.iterdir():
                    path.unlink()
    finally:
        resource.prlimit(worker_pid, resource.RLIMIT_FSIZE, previous)
    return failures


def check(daemon_path, package, fixture, password, root, cdsso):
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    openam = f"http://127.0.0.1:{fixture.server_port}/am"
    storage = root / "pdp"
    storage.mkdir(mode=0o700)
    config = root / "agent.conf"
    config.write_text(f"""\
com.sun.identity.agents.config.repository.location = local
com.sun.identity.agents.config.naming.url = {openam}
com.sun.identity.agents.config.organization.name = /
com.sun.identity.agents.config.username = fixture-agent
com.sun.identity.agents.config.password = {password}
com.sun.identity.agents.config.cookie.name = iPlanetDirectoryPro
com.sun.identity.agents.config.login.url[0] = {openam}/UI/Login
com.sun.identity.agents.config.cdsso.enable = {str(cdsso).lower()}
com.sun.identity.agents.config.cdsso.cdcservlet.url[0] = {openam}/cdcservlet
com.sun.identity.agents.config.local.logfile = {root}/debug.log
com.sun.identity.agents.config.local.audit.logfile = {root}/audit.log
com.sun.identity.agents.config.debug.level = error
com.sun.identity.agents.config.polling.interval = 10
com.sun.identity.agents.config.postdata.preserve.enable = true
com.sun.identity.agents.config.postcache.entry.lifetime = 180
org.forgerock.agents.config.postdata.preserve.dir = {storage}
org.forgerock.agents.config.keepalive.disable = true
""")
    vcl = root / "agent.vcl"
    template = (package / "config/agent.vcl.template").read_text()
    vcl.write_text(template.replace("AM_AGENT_CONF_PATH", str(config)))

    env = dict(os.environ, AM_MAX_SESSION_CACHE_SIZE=str(64 << 20),
               AM_MAX_SHARED_POOL_SIZE=str(128 << 20))
    log = root / "varnish.log"
    with log.open("wb") as stream:
        cmd = [daemon_path, "-F", "-n", root / "instance", "-a", f"127.0.0.1:{port}",
               "-i", "http://127.0.0.1", "-s", "malloc,32m",
               "-p", f"vmod_dir={package / 'lib'}", "-f", vcl]
        # Keep SIGXFSZ ignored so exceeding the limit reports an I/O error to the VMOD.
        with subprocess.Popen(cmd, stdout=stream, stderr=stream, env=env, umask=0,
                              restore_signals=False) as daemon:
            try:
                wait_until_listening(port, daemon)
                failures = check_preservation(port, storage)
                if cdsso:
                    check_empty_post(port, storage)
                failures.extend(check_write_errors(port, storage, daemon.pid))
                if fixture.failed or fixture.step != len(fixture.exchange):
                    failures.append(f"OpenAM fixture stopped after {fixture.step} requests")
                if failures:
                    raise AssertionError(f"CDSSO enabled: {cdsso}\n" + "\n".join(failures))
            except Exception:
                for path in (log, root / "debug.log"):
                    if path.exists():
                        print(path.read_text(errors="replace"), file=sys.stderr)
                raise
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()


def check_mode(daemon_path, package, cdsso):
    password = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="varnish-pdp-") as work, \
            HTTPServer(("127.0.0.1", 0), OpenAMHandler) as fixture:
        # The packaged VMOD logs in as the agent and keeps that session.
        fixture.exchange = login_exchange(password)[:-1]
        fixture.step = 0
        fixture.failed = False
        worker = threading.Thread(target=fixture.serve_forever)
        worker.start()
        try:
            check(daemon_path, package, fixture, password, Path(work), cdsso)
        finally:
            fixture.shutdown()
            worker.join()


def main(daemon_path, package):
    daemon_path = Path(daemon_path).resolve()
    package = Path(package).resolve()
    for cdsso in (False, True):
        check_mode(daemon_path, package, cdsso)
    print("Varnish POST preservation passed with and without CDSSO")


if __name__ == "__main__":
    main(*sys.argv[1:])
