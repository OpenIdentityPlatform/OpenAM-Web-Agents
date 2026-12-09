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

"""Test the extracted Apache module against a loopback HTTPS OpenAM fixture."""

import argparse
from contextlib import closing, ExitStack
from http.client import HTTPConnection
from http.server import HTTPServer
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import sysconfig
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


def request(port, process):
    deadline = time.monotonic() + 15
    with closing(HTTPConnection("127.0.0.1", port, timeout=60)) as client:
        while True:
            try:
                client.connect()
                break
            except ConnectionRefusedError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        client.request("GET", "/probe.txt")
        response = client.getresponse()
        return response.status, response.read()


def openssl_libraries(pid):
    if sys.platform == "darwin":
        output = subprocess.check_output(["/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "txt", "-Fn"],
                                         universal_newlines=True)
        return {Path(line[1:]).resolve() for line in output.splitlines() if line.startswith("n/")
                and Path(line[1:]).name.startswith(("libssl.", "libcrypto."))}
    maps = Path("/proc/%d/maps" % pid).read_text()
    return {Path(line.split()[-1]).resolve() for line in maps.splitlines()
            if "/libssl.so" in line or "/libcrypto.so" in line}


def server_command(args, root, port):
    if args.nginx:
        (root / "logs").mkdir()
        (root / "nginx.conf").write_text("""
daemon off;
master_process off;
load_module "{package}/lib/openam_ngx_auth_module.so";
error_log "{root}/server.log";
pid "{root}/nginx.pid";
events {{}}
http {{
    openam_agent_instance {agent_id};
    access_log off;
    server {{
        listen 127.0.0.1:{port};
        root "{root}";
        openam_agent on;
        openam_agent_configuration "{root}/agent.conf";
    }}
}}
""".format(root=root, port=port, package=args.package, agent_id=os.getpid()))
        return [str(args.nginx), "-p", str(root) + "/", "-c", str(root / "nginx.conf")]

    (root / "httpd.conf").write_text("""
ServerRoot "{root}"
ServerName 127.0.0.1
Listen 127.0.0.1:{port}
PidFile "{root}/httpd.pid"
{modules}
LoadModule amagent_module "{package}/lib/mod_openam.so"
<IfModule mime_module>
    TypesConfig /dev/null
</IfModule>
ErrorLog "{root}/server.log"
DocumentRoot "{root}"
AmAgent On
AmAgentId {agent_id}
AmAgentConf "{root}/agent.conf"
""".format(root=root, port=port, package=args.package, modules=args.modules, agent_id=os.getpid()))
    return [str(args.httpd), "-X", "-f", str(root / "httpd.conf")]


def check(args, server, ca, cipher="", tls_options="", expected_protocol=None):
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
    env = dict(os.environ, AM_MAX_SESSION_CACHE_SIZE=str(64 << 20),
               AM_MAX_SHARED_POOL_SIZE=str(128 << 20))
    if args.hide_openssl3:
        env.pop("DYLD_LIBRARY_PATH", None)
        env.pop("DYLD_FALLBACK_LIBRARY_PATH", None)
    with (root / "server.log").open("ab") as stream:
        process = subprocess.Popen(server_command(args, root, port), stderr=stream, env=env)
        try:
            status, body = request(port, process)
            libraries = openssl_libraries(process.pid)
        except Exception:
            print((root / "server.log").read_text(), flush=True)
            raise
        finally:
            if args.nginx:
                process.send_signal(signal.SIGQUIT)
            else:
                process.terminate()
            process.wait(timeout=15)
    debug_file = root / "debug.log"
    debug = debug_file.read_text() if debug_file.exists() else ""
    if ca == "trusted":
        if (status != 200 or body != b"Web Agent HTTPS test\n" or server.failed or
                server.step != len(server.exchange)):
            raise RuntimeError("trusted CA: HTTP %d after %d OpenAM requests\n%s" %
                               (status, server.step, debug))
    elif status != 403 or server.step or server.ciphers or "certificate verify failed" not in debug:
        raise RuntimeError("unrelated CA: HTTP %d after %d OpenAM requests\n%s" %
                           (status, server.step, debug))
    if cipher and server.ciphers != {cipher}:
        raise RuntimeError("expected %s, negotiated %s" % (cipher, sorted(server.ciphers)))
    if expected_protocol and server.protocols != {expected_protocol}:
        raise RuntimeError("expected %s, negotiated %s" % (expected_protocol, sorted(server.protocols)))
    if libraries != args.expected_libraries:
        raise RuntimeError("expected OpenSSL ABI %s, loaded %s" % (args.abi, sorted(map(str, libraries))))
    print("%s CA: HTTP %d after %d OpenAM requests, loaded %s, protocols %s, ciphers %s" %
          (ca, status, server.step, sorted(map(str, libraries)), sorted(server.protocols), sorted(server.ciphers)), flush=True)


def hide_openssl3(path, work, cleanup):
    backup = Path(work) / path.name

    def restore():
        if backup.is_symlink():
            backup.rename(path)

    def exit_on_sigterm(signum, _frame):
        # SIGTERM can interrupt the restore callback itself.
        signal.signal(signum, signal.SIG_IGN)
        restore()
        raise SystemExit(128 + signum)

    cleanup.callback(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
    cleanup.callback(restore)
    signal.signal(signal.SIGTERM, exit_on_sigterm)
    path.rename(backup)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("abi", choices=["1.1", "1.0.2", "3", "4"])
    parser.add_argument("--expect-tls13", action="store_true", help="Check TLS 1.3 negotiation and opt-out")
    servers = parser.add_mutually_exclusive_group()
    servers.add_argument("--httpd", type=Path, default=Path("/usr/sbin/apache2"))
    servers.add_argument("--nginx", type=Path, help="nginx built for the packaged module")
    parser.add_argument("--modules-dir", type=Path, default=Path("/usr/lib/apache2/modules"),
                        help="Directory containing the distribution's Apache modules")
    parser.add_argument("--openssl-lib-dir", type=Path, help="Directory containing the expected runtime libraries")
    parser.add_argument("--hide-openssl3", type=Path,
                        help="Temporarily hide the Homebrew OpenSSL 3 opt symlink from the server")
    args = parser.parse_args()
    args.package = args.package.resolve()
    if args.nginx:
        if not args.nginx.is_file():
            parser.error("--nginx must point to a file: {}".format(args.nginx))
        args.nginx = args.nginx.resolve()
    else:
        args.httpd = args.httpd.resolve()
    if args.hide_openssl3:
        args.hide_openssl3 = args.hide_openssl3.absolute()
        if sys.platform != "darwin" or args.abi != "4" or not args.hide_openssl3.is_symlink():
            parser.error("--hide-openssl3 requires macOS, ABI 4 and a Homebrew opt symlink")
    args.modules = ""
    if sys.platform == "darwin":
        lib_dir = args.openssl_lib_dir
        if lib_dir is None:
            prefix = subprocess.check_output(["brew", "--prefix", "openssl@" + args.abi],
                                             universal_newlines=True).strip()
            lib_dir = Path(prefix) / "lib"
        suffix = "." + args.abi + ".dylib"
    else:
        if not args.nginx:
            args.modules = "\n".join('<IfModule !{0}_module>\nLoadModule {0}_module "{1}/mod_{0}.so"\n</IfModule>'
                                 .format(name, args.modules_dir.resolve()) for name in ("mpm_prefork", "unixd", "authz_core"))
        lib_dir = args.openssl_lib_dir or Path("/usr/lib") / sysconfig.get_config_var("MULTIARCH")
        suffix = ".so." + args.abi
    # Some distributions map the full patch version behind the ABI symlink.
    args.expected_libraries = {(lib_dir / (name + suffix)).resolve() for name in ("libssl", "libcrypto")}
    with tempfile.TemporaryDirectory() as work, ExitStack() as cleanup:
        os.chdir(work)
        os.environ["RANDFILE"] = str(Path(work) / ".rnd")
        certificates()
        # Python and the certificate generator can depend on OpenSSL 3.
        if args.hide_openssl3:
            hide_openssl3(args.hide_openssl3, work, cleanup)
        server = OpenAMServer(("127.0.0.1", 0), OpenAMHandler)
        try:
            protocol = ssl.PROTOCOL_TLS_SERVER if hasattr(ssl, "PROTOCOL_TLS_SERVER") else ssl.PROTOCOL_SSLv23
            context = ssl.SSLContext(protocol)
            context.load_cert_chain("server.pem", "server.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.password = os.urandom(16).hex()
            # Apache logs in and subscribes to notifications. Logout belongs to the unit fixture.
            server.exchange = login_exchange(server.password)[:-1]
            # SIGTERM can interrupt start() before the shutdown finally block.
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                check(args, server, "trusted", expected_protocol="TLSv1.3" if args.expect_tls13 else None)
                check(args, server, "unrelated")
                if args.abi != "1.0.2":
                    check(args, server, "trusted", CIPHER)
                if args.expect_tls13:
                    check(args, server, "trusted", tls_options="-TLSv1.3", expected_protocol="TLSv1.2")
            finally:
                server.shutdown()
                thread.join()
        finally:
            server.server_close()


if __name__ == "__main__":
    main()
