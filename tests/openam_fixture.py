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

"""Run the agent test binary against a loopback OpenAM protocol fixture."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import secrets
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET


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
         '<AuthContext><Response><LogoutStatus status="success"/></Response></AuthContext>'),
    ]


class OpenAMHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        if self.path != "/am":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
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
        body = ('<ResponseSet vers="1.0" svcid="%s" reqid="%s"><Response><![CDATA[%s]]>'
                '</Response></ResponseSet>' % (service, packet.get("reqid"), response)).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/xml; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(command):
    if not command:
        sys.exit("usage: python3 openam_fixture.py TEST_BINARY [ARG ...]")
    password = secrets.token_hex(16)
    with HTTPServer(("127.0.0.1", 0), OpenAMHandler) as server:
        server.exchange = login_exchange(password)
        server.step = 0
        server.failed = False
        env = dict(os.environ, AM_TEST_OPENAM_URL="http://127.0.0.1:%d/am" % server.server_port,
                   AM_TEST_AGENT_USER="fixture-agent", AM_TEST_AGENT_PASSWORD=password, AM_TEST_AGENT_REALM="/")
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
