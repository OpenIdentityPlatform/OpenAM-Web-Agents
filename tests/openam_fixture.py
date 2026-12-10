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

"""Run the agent test binary against a loopback OpenAM protocol fixture.

Set AM_TEST_TLS_CERT, AM_TEST_TLS_KEY and AM_TEST_CA_FILE to run over HTTPS.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import socket
import ssl
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET


LOGOUT_COMPLETED = (
    '<AuthContext version="1.0"><Response authIdentifier="fixture-session">'
    '<LoginStatus status="completed"/></Response></AuthContext>'
)


def response_set(service, request_id, content):
    return ('<ResponseSet vers="1.0" svcid="%s" reqid="%s"><Response><![CDATA[%s]]>'
            '</Response></ResponseSet>' % (service, request_id, content)).encode("ascii")


def login_exchange(password):
    auth = "AuthContext/Request[@authIdentifier='fixture-context']"
    callbacks = auth + "/SubmitRequirements/Callbacks"
    policy = "PolicyService/PolicyRequest[@appSSOToken='fixture-session']"
    return [
        ("auth", ["AuthContext/Request[@authIdentifier='0']/NewAuthContext[@orgName='/']"],
         '<AuthContext><Response authIdentifier="fixture-context"/></AuthContext>'),
        ("auth", [auth + "/Login/IndexTypeNamePair[IndexName='Application']",
                  callbacks + "/NameCallback[Value='fixture-agent']",
                  callbacks + "/PasswordCallback[Value='%s']" % password],
         '<AuthContext><Response><LoginStatus status="success" ssoToken="fixture-session"/></Response></AuthContext>'),
        ("Session", ["SessionRequest/GetSession[SessionID='fixture-session']"],
         '<SessionResponse><GetSession><Session sid="fixture-session" state="valid"/></GetSession></SessionResponse>'),
        ("Policy", [policy + "/RemovePolicyListener", policy + "/AddPolicyListener"],
         '<PolicyService><PolicyResponse/></PolicyService>'),
        ("auth", ["AuthContext/Request[@authIdentifier='fixture-session']/Logout"],
         LOGOUT_COMPLETED),
    ]


class OpenAMHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_chunked_after_continue(self, body):
        self.send_response_only(100)
        self.end_headers()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml; charset=UTF-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Trailer", "X-Test-Trailer")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

        if self.command != "HEAD":
            split = len(body) // 2
            for chunk in (body[:split], body[split:]):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            self.wfile.write(b"0\r\nX-Test-Trailer: done\r\n\r\n")

    def handle_receive_test(self):
        prefix = "/am/receive/"
        if not self.path.startswith(prefix):
            return False
        outcome = self.path[len(prefix):].split("/", 1)[0]
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.close_connection = True
        if outcome == "timeout":
            # Wait for the client to end the request when its read times out.
            self.connection.settimeout(8)
            try:
                self.rfile.read(1)
            except socket.timeout:
                self.server.failed = True
        elif outcome in ("headers-at-limit", "headers-over-limit", "header-name-over-limit"):
            body = b"<Response/>"
            start = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                     + str(len(body)).encode("ascii") + b"\r\nX-Padding")
            if outcome == "header-name-over-limit":
                end = b": value\r\n\r\n"
                excess = len(end) + 1  # Cross the limit before the field name ends.
            else:
                start += b": "
                end = b"\r\n\r\n"
                excess = int(outcome == "headers-over-limit")
            padding = 80 * 1024 + excess - len(start) - len(end)
            headers = start + b"x" * padding + end
            self.wfile.write(headers + (b"" if self.command == "HEAD" else body))
        elif outcome == "chunked-after-continue":
            self.send_chunked_after_continue(b"<Response/>")
        elif outcome in ("complete", "close-delimited", "unavailable", "forbidden", "logout-exception"):
            body = b"<Response/>"
            if outcome == "logout-exception":
                body = response_set("auth", "0",
                                    '<AuthContext version="1.0"><Response authIdentifier="fixture-session">'
                                    '<Exception message="Logout rejected" errorCode="fixture-error"></Exception>'
                                    '</Response></AuthContext>')
            elif outcome == "complete" and self.path.endswith("/authservice"):
                body = response_set("auth", "0", LOGOUT_COMPLETED)
            self.send_response({"unavailable": 503, "forbidden": 403}.get(outcome, 200))
            if outcome != "close-delimited":
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            if outcome == "close-delimited" and isinstance(self.connection, ssl.SSLSocket):
                # Send close_notify so the client can complete the HTTPS response.
                self.connection.settimeout(8)
                try:
                    self.connection.unwrap().close()
                except OSError:
                    pass
        elif outcome != "eof":
            self.send_error(404)
        return True

    def do_CONNECT(self):
        if self.path != "127.0.0.1:%d" % self.server.server_port:
            self.send_error(400)
            return
        self.send_response_only(200, "OK")
        self.end_headers()

    def do_HEAD(self):
        if self.handle_receive_test():
            return
        if self.path != "/am":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.handle_receive_test():
            return
        server = self.server
        try:
            if server.step == len(server.exchange):
                raise ValueError("unexpected request after logout")
            service, paths, response = server.exchange[server.step]
            if self.path != "/am/" + service.lower() + "service":
                raise ValueError("unexpected service at step %d" % (server.step + 1))
            packet = ET.fromstring(self.rfile.read(int(self.headers["Content-Length"])))
            if packet.tag != "RequestSet" or packet.get("svcid") != service:
                raise ValueError("incorrect RequestSet for " + service)
            requests = ET.Element("requests")
            for part in packet.findall("Request"):
                requests.append(ET.fromstring(part.text))
            if any(requests.find(path) is None for path in paths):
                raise ValueError("incorrect %s request at step %d" % (service, server.step + 1))
        except (ValueError, TypeError, ET.ParseError) as error:
            server.failed = True
            self.send_error(400, str(error))
            return

        server.step += 1
        body = response_set(service, packet.get("reqid"), response)
        if service == "Session":
            self.send_chunked_after_continue(body)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/xml; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(command):
    if not command:
        sys.exit("usage: python3 openam_fixture.py TEST_BINARY [ARG ...]")
    password = os.urandom(16).hex()
    with HTTPServer(("127.0.0.1", 0), OpenAMHandler) as server:
        scheme = "http"
        tls_cert = os.environ.get("AM_TEST_TLS_CERT")
        if tls_cert:
            context = ssl.SSLContext(getattr(ssl, "PROTOCOL_TLS_SERVER", ssl.PROTOCOL_SSLv23))
            context.load_cert_chain(tls_cert, os.environ.get("AM_TEST_TLS_KEY"))
            server.socket = context.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        server.exchange = login_exchange(password)
        server.step = 0
        server.failed = False
        url = "%s://127.0.0.1:%d/am" % (scheme, server.server_port)
        env = dict(os.environ, AM_TEST_OPENAM_URL=url, AM_TEST_RECEIVE_URL=url + "/receive",
                   AM_TEST_AGENT_USER="fixture-agent", AM_TEST_AGENT_PASSWORD=password, AM_TEST_AGENT_REALM="/")
        env["AM_TEST_OPENAM_FIXTURE"] = "1"
        env.setdefault("AM_MAX_SESSION_CACHE_SIZE", str(64 * 1024 * 1024))
        env.setdefault("AM_MAX_SHARED_POOL_SIZE", str(128 * 1024 * 1024))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            status = subprocess.call(command, env=env)
        finally:
            server.shutdown()
            thread.join()
        # A filtered suite can omit login entirely. Once started, it must reach logout.
        if server.step not in (0, len(server.exchange)):
            print("Incomplete OpenAM exchange after %d requests" % server.step, file=sys.stderr)
            server.failed = True
        if status < 0:
            print("Unit test process terminated by signal %d" % -status, file=sys.stderr)
            return 128 - status
        if status > 0x7FFFFFFF:
            print("Unit test process exited with Windows status 0x%08X" % status, file=sys.stderr)
            return 1
        return status or int(server.failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
