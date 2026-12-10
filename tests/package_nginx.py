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

"""Exercise the nginx agent from an extracted distribution ZIP."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
import xml.etree.ElementTree as ET


COOKIE = {"Cookie": "dark=1;compact=2;mode=3;consent=4;iPlanetDirectoryPro=test-user"}


def policy_decision(resource):
    path = urlsplit(resource).path
    result = ET.Element("PolicyService")
    response = ET.SubElement(result, "PolicyResponse")
    rule = ET.SubElement(response, "ResourceResult", name=resource)
    policy = ET.SubElement(rule, "PolicyDecision")
    attributes = ET.SubElement(policy, "ResponseAttributes")
    pair = ET.SubElement(attributes, "AttributeValuePair")
    ET.SubElement(pair, "Attribute", name="department")
    ET.SubElement(pair, "Value").text = "engineering"
    for method in ("GET", "POST"):
        decision = ET.SubElement(policy, "ActionDecision", timeToLive=str(int(time.time() + 60) * 1000))
        pair = ET.SubElement(decision, "AttributeValuePair")
        ET.SubElement(pair, "Attribute", name=method)
        ET.SubElement(pair, "Value").text = "deny" if path == "/deny" else "allow"
    return ET.tostring(result, encoding="unicode")


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, body=b"", content_type="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, _format, *_args):
        pass


class OpenAM(Handler):
    def do_HEAD(self):
        self.respond(200 if self.path == "/am" else 404)

    def do_POST(self):
        packet = ET.fromstring(self.rfile.read(int(self.headers["Content-Length"])))
        requests = ET.Element("requests")
        for part in packet.findall("Request"):
            requests.append(ET.fromstring(part.text))
        service = packet.get("svcid")
        if self.path != "/am/" + service.lower() + "service":
            self.send_error(404)
            return

        if service == "auth":
            if requests.find(".//NewAuthContext") is not None:
                xml = '<AuthContext><Response authIdentifier="fixture-context"/></AuthContext>'
            elif requests.find(".//Login") is not None:
                self.server.logins.append(requests.findtext(".//NameCallback/Value"))
                xml = ('<AuthContext><Response><LoginStatus status="success" ssoToken="fixture-session"/>'
                       '</Response></AuthContext>')
            elif requests.find(".//Logout") is not None:
                xml = '<AuthContext><Response><LogoutStatus status="success"/></Response></AuthContext>'
            else:
                self.send_error(400)
                return
        elif service == "Session":
            sid = requests.findtext(".//GetSession/SessionID")
            if sid not in ("fixture-session", "test-user"):
                self.send_error(400, "Unexpected session")
                return
            xml = ('<SessionResponse><GetSession><Session sid="%s" state="valid">'
                   '<Property name="uid" value="alice"/>'
                   '</Session></GetSession></SessionResponse>') % sid
        elif service == "Policy":
            query = requests.find(".//GetResourceResults")
            if query is None:
                xml = "<PolicyService><PolicyResponse/></PolicyService>"
            else:
                resource = query.get("resourceName")
                if urlsplit(resource).path == "/slow":
                    self.server.policy_started.set()
                    if not self.server.release_policy.wait(10):
                        self.send_error(503)
                        return
                xml = policy_decision(resource)
        else:
            self.send_error(400)
            return

        body = ('<ResponseSet vers="1.0" svcid="%s" reqid="%s"><Response><![CDATA[%s]]>'
                '</Response></ResponseSet>') % (service, packet.get("reqid"), xml)
        self.respond(200, body.encode("utf-8"), "text/xml")


class Upstream(Handler):
    def do_GET(self):
        if self.path == "/relocate":
            self.send_response(200)
            self.send_header("X-Accel-Redirect", "/alternate")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        claims = [self.headers.get(field, "") for field in ("X-Test-User", "X-OpenAM-Attribute")]
        self.respond(200, ":".join(claims).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.respond(200, self.headers.get("X-Test-User", "").encode() + b":" + body)


@contextmanager
def serve(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.policy_started = threading.Event()
        server.release_policy = threading.Event()
        server.logins = []
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.release_policy.set()
            server.shutdown()
            thread.join()


def configure_agent(root, am_port, nginx_port, name, login):
    header = "X-Alternate-Attribute" if name == "alternate" else "X-OpenAM-Attribute"
    path = root / (name + ".conf")
    path.write_text(f"""
com.sun.identity.agents.config.repository.location = local
com.sun.identity.agents.config.naming.url = http://127.0.0.1:{am_port}/am
com.sun.identity.agents.config.organization.name = /
com.sun.identity.agents.config.username = fixture-{name}
com.sun.identity.agents.config.password = fixture-password
com.sun.identity.agents.config.login.url[0] = http://127.0.0.1:{am_port}/am/{login}
com.sun.identity.agents.config.agent.logout.url[0] = http://127.0.0.1:{nginx_port}/logout
com.sun.identity.agents.config.logout.url[0] = http://127.0.0.1:{am_port}/am/Logout
com.sun.identity.agents.config.logout.redirect.url = http://127.0.0.1:{nginx_port}/public
com.sun.identity.agents.config.cookie.name = iPlanetDirectoryPro
com.sun.identity.agents.config.userid.param = uid
com.sun.identity.agents.config.userid.param.type = SESSION
com.sun.identity.agents.config.session.attribute.fetch.mode = HTTP_HEADER
com.sun.identity.agents.config.session.attribute.mapping[uid] = {header}
com.sun.identity.agents.config.profile.attribute.cookie.prefix = OPENAM_
com.sun.identity.agents.config.response.attribute.fetch.mode = HTTP_COOKIE
com.sun.identity.agents.config.response.attribute.mapping[department] = department
com.sun.identity.agents.config.local.logfile = {root}/{name}.log
com.sun.identity.agents.config.local.audit.logfile = {root}/{name}-audit.log
com.sun.identity.agents.config.debug.level = all
com.sun.identity.agents.config.polling.interval = 10
com.sun.identity.agents.config.sso.cache.polling.interval = 10
com.sun.identity.agents.config.policy.cache.polling.interval = 10
com.sun.identity.agents.config.postdata.preserve.enable = true
com.sun.identity.agents.config.postcache.entry.lifetime = 1
org.forgerock.agents.config.postdata.preserve.dir = {root}/post
org.forgerock.agents.config.keepalive.disable = true
""")
    return path


def request(port, path, status, *, method="GET", headers=None, body=None, timeout=30):
    with closing(HTTPConnection("127.0.0.1", port, timeout=timeout)) as conn:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        if response.status != status:
            raise RuntimeError(f"{method} {path}: expected HTTP {status}, got {response.status}\n{data!r}")
        return response, data


def wait_for_worker(process, port, earlier=None):
    deadline = time.monotonic() + 15
    while process.poll() is None and time.monotonic() < deadline:
        try:
            response, _ = request(port, "/public", 200, timeout=2)
        except (ConnectionError, TimeoutError):
            time.sleep(0.1)
            continue
        pid = response.getheader("X-Worker")
        if pid and pid != earlier:
            return pid
        time.sleep(0.1)
    raise RuntimeError("nginx did not start a worker")


def check(nginx, package, root, am, upstream):
    (root / "logs").mkdir()
    (root / "post").mkdir(mode=0o700)
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    primary = configure_agent(root, am.server_port, port, "primary", "Login")
    alternate = configure_agent(root, am.server_port, port, "alternate", "OtherLogin")
    cold = configure_agent(root, am.server_port, port, "cold", "Login")
    config = root / "nginx.conf"
    module = package / "lib/openam_ngx_auth_module.so"
    user = "user root;" if os.getuid() == 0 else ""
    events = "events { use eventport; }" if os.uname().sysname == "SunOS" else "events {}"
    config.write_text(f"""
load_module "{module}";
{user}
worker_processes 1;
thread_pool access threads=2 max_queue=8;
error_log "{root}/nginx.log" info;
pid "{root}/nginx.pid";
{events}
http {{
    openam_agent_instance {os.getpid()};
    access_log off;
    server {{
        listen 127.0.0.1:{port};
        openam_agent on;
        openam_agent_configuration "{primary}";
        openam_threadpool access;
        proxy_set_header X-Test-User $openam_user;
        location / {{
            proxy_pass http://127.0.0.1:{upstream.server_port};
        }}
        location = /deny {{
            satisfy any;
            allow all;
            proxy_pass http://127.0.0.1:{upstream.server_port};
        }}
        location = /alternate {{
            openam_agent_configuration "{alternate}";
            proxy_pass http://127.0.0.1:{upstream.server_port};
        }}
        location = /cold {{
            openam_agent_configuration "{cold}";
            proxy_pass http://127.0.0.1:{upstream.server_port};
        }}
        location = /public {{
            openam_agent off;
            add_header X-Worker $pid;
            proxy_pass http://127.0.0.1:{upstream.server_port};
        }}
    }}
}}
""")
    command = [str(nginx), "-p", str(root) + "/", "-c", str(config), "-g", "daemon off;"]
    env = dict(os.environ, AM_MAX_SESSION_CACHE_SIZE=str(64 << 20), AM_MAX_SHARED_POOL_SIZE=str(128 << 20))
    subprocess.run(command + ["-t"], env=env, check=True, timeout=10)
    with (root / "stderr.log").open("wb") as stream:
        process = subprocess.Popen(command, env=env, stdout=stream, stderr=stream)
        try:
            worker = wait_for_worker(process, port)
            response, _ = request(port, "/protected", 302)
            assert urlsplit(response.getheader("Location")).path == "/am/Login"
            response, _ = request(port, "/alternate", 302)
            assert urlsplit(response.getheader("Location")).path == "/am/OtherLogin"
            status, data = request(port, "/protected", 200,
                                   headers={**COOKIE, "X-OpenAM-Attribute": "client-value"})
            assert data == b"alice:alice"
            assert any(value.startswith("OPENAM_department=engineering;")
                       for name, value in status.getheaders() if name.lower() == "set-cookie")
            original = alternate.read_text()
            alternate.write_text("")
            request(port, "/alternate", 403, headers=COOKIE)
            alternate.write_text(original)
            assert request(port, "/relocate", 200, headers=COOKIE)[1] == b"alice:"
            request(port, "/deny", 403, headers=COOKIE)

            form = {"Content-Type": "application/x-www-form-urlencoded"}
            body = b"data=" + b"x" * 32768
            assert request(port, "/protected", 200, method="POST", headers={**COOKIE, **form},
                           body=body)[1] == b"alice:" + body
            response, _ = request(port, "/protected", 302, method="POST", headers=form, body=body)
            callback = urlsplit(parse_qs(urlsplit(response.getheader("Location")).query)["goto"][0])
            assert request(port, callback.path + "?" + callback.query, 200,
                           headers=COOKIE)[1] == b"alice:" + body

            response, _ = request(port, "/logout", 302, headers=COOKIE)
            assert urlsplit(response.getheader("Location")).path == "/am/Logout"

            with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as slow:
                slow.request("GET", "/slow", headers=COOKIE)
                assert am.policy_started.wait(5), "the async policy request did not reach OpenAM"
                request(port, "/public", 200, timeout=2)
            am.release_policy.set()
            config.write_text(config.read_text().replace("worker_processes 1;", "worker_processes 2;"))
            process.send_signal(signal.SIGHUP)
            wait_for_worker(process, port, earlier=worker)
            with ThreadPoolExecutor(max_workers=4) as clients:
                pending = [clients.submit(request, port, f"/cold?request={i}", 200, headers=COOKIE)
                           for i in range(8)]
                for result in pending:
                    assert result.result()[1] == b"alice:alice"
            assert am.logins.count("fixture-cold") == 1, am.logins
        finally:
            am.release_policy.set()
            if process.poll() is None:
                process.send_signal(signal.SIGQUIT)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if process.returncode:
                raise RuntimeError(f"nginx exited with status {process.returncode}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("package", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="nginx-agent-test-") as work, serve(OpenAM) as am, serve(Upstream) as upstream:
        root = Path(work)
        try:
            check(args.nginx.resolve(), args.package.resolve(), root, am, upstream)
        except Exception:
            for log in sorted(root.glob("*.log")):
                print(f"{log.name}:\n{log.read_text(errors='replace')[-6000:]}", flush=True)
            raise
    print("nginx access, POST preservation, logout and graceful reload passed", flush=True)


if __name__ == "__main__":
    main()
