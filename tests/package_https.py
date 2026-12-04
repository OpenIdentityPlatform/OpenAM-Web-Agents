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

"""Test the extracted Apache 2.4 module against a loopback HTTPS OpenAM fixture."""

import argparse
from contextlib import closing
from http.client import HTTPConnection
from http.server import HTTPServer
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from openam_fixture import OpenAMHandler, login_exchange


CIPHER = "ECDHE-RSA-AES128-GCM-SHA256"


class OpenAMServer(HTTPServer):
    def get_request(self):
        conn, addr = super().get_request()
        self.ciphers.add(conn.cipher()[0])
        self.protocols.add(conn.version())
        return conn, addr


def certificates():
    for name in ("trusted", "unrelated"):
        subprocess.check_call(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                               "-sha256", "-days", "1", "-subj", "/CN=" + name,
                               "-keyout", name + ".key", "-out", name + ".pem"],
                              stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048",
                           "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr"],
                          stderr=subprocess.DEVNULL)
    Path("server.ext").write_text("basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.check_call(["openssl", "x509", "-req", "-in", "server.csr", "-CA", "trusted.pem",
                           "-CAkey", "trusted.key", "-CAcreateserial", "-sha256", "-days", "1",
                           "-extfile", "server.ext", "-out", "server.pem"])


def request(port, apache):
    deadline = time.monotonic() + 15
    with closing(HTTPConnection("127.0.0.1", port, timeout=60)) as client:
        while True:
            try:
                client.connect()
                break
            except ConnectionRefusedError:
                if apache.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        client.request("GET", "/probe.txt")
        response = client.getresponse()
        return response.status, response.read()


def check(package, abi, server, ca, cipher="", tls_options="", expected_protocol=None):
    work = Path.cwd()
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server.step = 0
    server.failed = False
    server.ciphers = set()
    server.protocols = set()
    root = Path(tempfile.mkdtemp(prefix=ca + "-", dir=str(work)))
    (root / "probe.txt").write_text("Web Agent HTTPS test\n")
    (root / "agent.conf").write_text("""
com.sun.identity.agents.config.repository.location = local
com.sun.identity.agents.config.naming.url = https://127.0.0.1:{openam}/am
com.sun.identity.agents.config.organization.name = /
com.sun.identity.agents.config.username = fixture-agent
com.sun.identity.agents.config.password = {password}
com.sun.identity.agents.config.cookie.name = iPlanetDirectoryPro
com.sun.identity.agents.config.local.logfile = {root}/debug.log
com.sun.identity.agents.config.local.audit.logfile = {root}/audit.log
com.sun.identity.agents.config.debug.level = error
com.sun.identity.agents.config.polling.interval = 10
com.forgerock.agents.config.ciphers = {cipher}
org.forgerock.agents.config.tls = {tls_options}
com.forgerock.agents.config.cert.ca.file = {work}/{ca}.pem
com.sun.identity.agents.config.trust.server.certs = false
com.sun.identity.agents.config.notenforced.url[0] = http://127.0.0.1:{port}/probe.txt
org.forgerock.agents.config.keepalive.disable = true
""".format(openam=server.server_port, password=server.password, root=root,
           work=work, ca=ca, port=port, cipher=cipher, tls_options=tls_options))
    (root / "httpd.conf").write_text("""
ServerRoot "{root}"
ServerName 127.0.0.1
Listen 127.0.0.1:{port}
PidFile "{root}/httpd.pid"
LoadModule mpm_prefork_module /usr/lib/apache2/modules/mod_mpm_prefork.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule amagent_module "{package}/lib/mod_openam.so"
User www-data
Group www-data
ErrorLog "{root}/apache.log"
DocumentRoot "{root}"
AmAgent On
AmAgentId {agent_id}
AmAgentConf "{root}/agent.conf"
""".format(root=root, port=port, package=package, agent_id=os.getpid()))
    env = dict(os.environ, AM_MAX_SESSION_CACHE_SIZE=str(64 << 20),
               AM_MAX_SHARED_POOL_SIZE=str(128 << 20))
    with (root / "apache.log").open("ab") as stream:
        apache = subprocess.Popen(["/usr/sbin/apache2", "-X", "-f", str(root / "httpd.conf")],
                                  stderr=stream, env=env)
        try:
            status, body = request(port, apache)
            maps = Path("/proc/%d/maps" % apache.pid).read_text()
            libraries = {Path(line.split()[-1]).name for line in maps.splitlines()
                         if "/libssl.so" in line or "/libcrypto.so" in line}
        except Exception:
            print((root / "apache.log").read_text(), flush=True)
            raise
        finally:
            apache.terminate()
            apache.wait(timeout=15)
    debug_file = root / "debug.log"
    debug = debug_file.read_text() if debug_file.exists() else ""
    if ca == "trusted":
        if (status != 200 or body != b"Web Agent HTTPS test\n" or server.failed or
                server.step != len(server.exchange)):
            raise RuntimeError("trusted CA: HTTP %d after %d OpenAM requests\n%s" %
                               (status, server.step, debug))
    elif status != 403 or server.ciphers or "certificate verify failed" not in debug:
        raise RuntimeError("unrelated CA: HTTP %d after %d OpenAM requests\n%s" %
                           (status, server.step, debug))
    if cipher and server.ciphers != {cipher}:
        raise RuntimeError("expected %s, negotiated %s" % (cipher, sorted(server.ciphers)))
    if expected_protocol and server.protocols != {expected_protocol}:
        raise RuntimeError("expected %s, negotiated %s" % (expected_protocol, sorted(server.protocols)))
    if libraries != {"libssl.so." + abi, "libcrypto.so." + abi}:
        raise RuntimeError("expected OpenSSL ABI %s, loaded %s" % (abi, sorted(libraries)))
    print("%s CA: HTTP %d after %d OpenAM requests, loaded %s, protocols %s, ciphers %s" %
          (ca, status, server.step, sorted(libraries), sorted(server.protocols), sorted(server.ciphers)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("abi", choices=["1.1", "1.0.2"])
    parser.add_argument("--expect-tls13", action="store_true", help="Check TLS 1.3 negotiation and opt-out")
    args = parser.parse_args()
    package = args.package.resolve()
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        os.environ["RANDFILE"] = str(Path(work) / ".rnd")
        certificates()
        server = OpenAMServer(("127.0.0.1", 0), OpenAMHandler)
        try:
            context = ssl.SSLContext(getattr(ssl, "PROTOCOL_TLS_SERVER", ssl.PROTOCOL_SSLv23))
            context.load_cert_chain("server.pem", "server.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.password = os.urandom(16).hex()
            # Apache logs in and subscribes to notifications. Logout belongs to the unit fixture.
            server.exchange = login_exchange(server.password)[:-1]
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                check(package, args.abi, server, "trusted", expected_protocol="TLSv1.3" if args.expect_tls13 else None)
                check(package, args.abi, server, "unrelated")
                if args.abi == "1.1":
                    check(package, args.abi, server, "trusted", CIPHER)
                if args.expect_tls13:
                    check(package, args.abi, server, "trusted", tls_options="-TLSv1.3", expected_protocol="TLSv1.2")
            finally:
                server.shutdown()
                thread.join()
        finally:
            server.server_close()


if __name__ == "__main__":
    main()
