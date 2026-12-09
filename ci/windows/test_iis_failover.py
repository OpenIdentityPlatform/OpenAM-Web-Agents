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

import argparse
from contextlib import contextmanager, nullcontext
import ctypes
from ctypes import wintypes
from http.client import HTTPException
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
from urllib.error import HTTPError
from urllib.request import urlopen
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from openam_fixture import OpenAMHandler, login_exchange


HOST = "127.0.0.1"
IDLE_SECONDS = 60
IIS_IDLE_CHECK_SECONDS = 60
LEASE_SECONDS = 30
VALIDATOR_TICK_SECONDS = 5
PROBE_DEADLINE_SECONDS = 90
POOL_SID_TIMEOUT_SECONDS = 10
POOL_SID_RETRY_SECONDS = 0.25
ERROR_NONE_MAPPED = 1332


class ProbeHandler(OpenAMHandler):
    def do_HEAD(self):
        state = self.server
        if not state.available.is_set():
            self.close_connection = True
            return
        if not state.hold.is_set():
            return super().do_HEAD()

        with state.lock:
            is_held_probe = not state.started.is_set()
            if is_held_probe:
                state.started_at = time.monotonic()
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
        server.available = threading.Event()
        server.available.set()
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


def grant_pool_read_access(path, pool, created_at):
    account = f"IIS AppPool\\{pool}"
    args = ("icacls", path, "/grant", f"{account}:(OI)(CI)(RX)")
    remaining = POOL_SID_TIMEOUT_SECONDS
    deadline = time.monotonic() + remaining
    attempts = 0
    result = None
    while True:
        attempts += 1
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            elapsed = time.monotonic() - created_at
            message = (f"icacls timed out granting {account} access to {path} "
                       f"{elapsed:.2f}s after pool creation ({attempts} attempts)")
            if result is not None:
                message += (f"\nPrevious icacls attempt returned {result.returncode}\n"
                            f"{result.stdout}{result.stderr}")
            raise RuntimeError(message) from exc
        if result.returncode == 0:
            if attempts > 1:
                elapsed = time.monotonic() - created_at
                print(f"Granted {account} access to {path} {elapsed:.2f}s after pool creation "
                      f"({attempts} attempts)", flush=True)
            return

        # A newly created ApplicationPoolIdentity can take time to resolve to a SID.
        if result.returncode != ERROR_NONE_MAPPED or deadline - time.monotonic() <= POOL_SID_RETRY_SECONDS:
            break
        time.sleep(POOL_SID_RETRY_SECONDS)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

    elapsed = time.monotonic() - created_at
    raise RuntimeError(f"icacls returned {result.returncode} granting {account} access to {path} "
                       f"{elapsed:.2f}s after pool creation ({attempts} attempts)\n"
                       f"{result.stdout}{result.stderr}")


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
    try:
        with urlopen(url, timeout=10) as response:
            if response.status != 200 or response.read() != expected:
                raise AssertionError(f"Unexpected IIS response for {url}")
    except HTTPError as error:
        try:
            with error:
                body = error.read(8192).decode("utf-8", errors="replace")
            print(f"IIS HTTP {error.code} response for {url}\n{body}", file=sys.stderr, flush=True)
        except (OSError, HTTPException) as read_error:
            print(f"Could not read the IIS error response: {read_error}", file=sys.stderr, flush=True)
        raise


def report_iis_access_log(site_id):
    log_dir = Path(os.environ["SystemDrive"] + "/inetpub/logs/LogFiles") / f"W3SVC{site_id}"
    try:
        subprocess.run(["netsh.exe", "http", "flush", "logbuffer"], capture_output=True, check=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"Could not flush the IIS access log: {error}", file=sys.stderr, flush=True)

    try:
        log_path = max(log_dir.glob("*.log"), default=None)
        if log_path is None:
            print(f"No IIS access log found in {log_dir}", file=sys.stderr, flush=True)
            return
        lines = log_path.read_text(errors="replace").splitlines()
    except OSError as error:
        print(f"Could not read the IIS access log: {error}", file=sys.stderr, flush=True)
        return

    fields = [line for line in lines if line.startswith("#Fields:")]
    records = [line for line in lines[-12:] if not line.startswith("#")]
    print(f"IIS access log {log_path}", *fields[-1:], *records, sep="\n", file=sys.stderr, flush=True)


def is_suspended(pid):
    observed = command(
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        f"@((Get-Process -Id {int(pid)}).Threads | Where-Object "
        "{ $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }).Count",
    )
    return int(observed) > 0


def wait_for_suspension(pid, idle_since):
    expires = idle_since + IDLE_SECONDS + IIS_IDLE_CHECK_SECONDS + 10
    while time.monotonic() < expires:
        if is_suspended(pid):
            return time.monotonic()
        time.sleep(1)
    raise AssertionError(f"IIS did not suspend root worker {pid} after its idle timeout")


@contextmanager
def lock_debug_log(kernel, debug):
    import msvcrt

    class Overlapped(ctypes.Structure):
        _fields_ = [("internal", ctypes.c_size_t), ("internal_high", ctypes.c_size_t),
                    ("offset", wintypes.DWORD), ("offset_high", wintypes.DWORD), ("event", wintypes.HANDLE)]

    lock, unlock = kernel.LockFileEx, kernel.UnlockFileEx
    lock.argtypes = [wintypes.HANDLE] + [wintypes.DWORD] * 4 + [ctypes.POINTER(Overlapped)]
    unlock.argtypes = [wintypes.HANDLE] + [wintypes.DWORD] * 3 + [ctypes.POINTER(Overlapped)]
    lock.restype = unlock.restype = wintypes.BOOL
    lock_exclusive = 0x02
    lock_fail_immediately = 0x01
    error_lock_violation = 33
    # Match the IIS writer's serialization byte in source/log.c.
    region = Overlapped(offset_high=0x7FFFFFFF)
    with debug.open("r+b") as log:
        handle = msvcrt.get_osfhandle(log.fileno())
        expires = time.monotonic() + 5
        while not lock(handle, lock_exclusive | lock_fail_immediately, 0, 1, 0, ctypes.byref(region)):
            error = ctypes.get_last_error()
            if error != error_lock_violation or time.monotonic() >= expires:
                raise ctypes.WinError(error)
            time.sleep(0.02)
        try:
            yield
        finally:
            if not unlock(handle, 0, 1, 0, ctypes.byref(region)):
                raise ctypes.WinError(ctypes.get_last_error())


@contextmanager
def suspend_worker(pid, debug):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    ntdll = ctypes.WinDLL("ntdll")
    suspend, resume = ntdll.NtSuspendProcess, ntdll.NtResumeProcess
    for operation in (suspend, resume):
        operation.argtypes = [wintypes.HANDLE]
        operation.restype = ctypes.c_long

    process_suspend_resume = 0x0800
    handle = kernel.OpenProcess(process_suspend_resume, False, int(pid))
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    suspended = False
    try:
        # Stop the validator with the log serialization byte owned by this
        # fixture, so the child writer can use the log as soon as we release it.
        with lock_debug_log(kernel, debug):
            status = suspend(handle)
            if status != 0:
                raise OSError(f"Could not suspend root worker {pid} (NTSTATUS {status & 0xFFFFFFFF:#010x})")
            suspended = True
        yield
    finally:
        try:
            if suspended:
                status = resume(handle)
                if status != 0:
                    raise OSError(f"Could not resume root worker {pid} (NTSTATUS {status & 0xFFFFFFFF:#010x})")
        finally:
            kernel.CloseHandle(handle)


def configure_agent(conf, front, primary, alternate, fallback):
    repository_mode = "com.sun.identity.agents.config.repository.location"
    options = {
        repository_mode: "local",
        "com.sun.identity.agents.config.naming.url": f"{primary} {alternate} {fallback}",
        "com.sun.identity.agents.config.debug.level": "all",
        "com.sun.identity.agents.config.notenforced.url[0]": f"{front}/probe.txt",
        "com.sun.identity.agents.config.notenforced.url[1]": f"{front}/child/probe.txt",
        # Probe the primary last so the resumed owner reaches publication before another lease check.
        "com.forgerock.agents.ext.url.validation.default.url.set": "2,1,0",
        "com.forgerock.agents.ext.url.validation.level": "1",
        "com.forgerock.agents.ext.url.validation.ping.interval": str(VALIDATOR_TICK_SECONDS),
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


def verify_takeover(appcmd, pools, front, debug, primary_probe, alternate_probe, fallback, iis_idle):
    primary_state, primary = primary_probe
    alternate_state, alternate = alternate_probe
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

    # Reset IIS inactivity before starting the probe that will outlive the lease.
    request(root_url, b"root")
    idle_since = time.monotonic()
    if iis_idle:
        time.sleep(IDLE_SECONDS - 20)
    primary_state.hold.set()
    if not primary_state.started.wait(timeout=12):
        raise AssertionError("The root owner did not open a primary probe before going idle")
    print("The root worker's primary probe is held open", flush=True)
    # The old owner already checked the other endpoints. Its stale decision will
    # select the primary on success or the configured fallback on timeout.
    alternate_state.available.set()

    if iis_idle:
        suspended = wait_for_suspension(root_pid, idle_since)
        print(f"IIS suspended root worker {root_pid} after {suspended - idle_since:.1f}s of inactivity", flush=True)
    with nullcontext() if iis_idle else suspend_worker(root_pid, debug):
        if not iis_idle:
            print(f"The fixture suspended root worker {root_pid}", flush=True)
        old_selection = wait_for_log(debug, rf"{child}.*{validator} fail-over to {re.escape(alternate)}",
                                     timeout=LEASE_SECONDS + VALIDATOR_TICK_SECONDS + 5)
        probe_age = time.monotonic() - primary_state.started_at
        print(f"Resuming root with probe age {probe_age:.1f}s, deadline {PROBE_DEADLINE_SECONDS}s, "
              f"connection closed: {primary_state.probe_lost.is_set()}", flush=True)
    request(root_url, b"root")
    if command(appcmd, "list", "wp", f"/apppool.name:{pools[0]}", "/text:WP.NAME") != root_pid:
        raise AssertionError("IIS started a new root worker instead of resuming the owner")
    primary_state.release.set()

    # These messages follow the old worker's attempt to publish, including when
    # its network deadline elapsed while it was suspended.
    stale_decision = (rf"(?:continue with {re.escape(primary)}|"
                      rf"none of the values are valid, defaulting to {re.escape(fallback)})")
    attempted = wait_for_log(debug, rf"{root}.*{validator} {stale_decision}", after=old_selection)
    first_decision = rf"{child}.*{validator} (?:continue with|fail-over to|fail-back to) \S+"
    selected = wait_for_log(debug, first_decision, after=attempted)
    next_decision = debug.read_text(errors="replace")[attempted:selected]
    if " continue with " + alternate not in next_decision:
        raise AssertionError("The shared URL selection changed after the old owner resumed")
    print(f"IIS selected {alternate} in the child pool and kept it after the root worker resumed", flush=True)


def run_test(archive, directory, primary_probe, alternate_probe, fallback, password, iis_idle):
    primary_state, primary = primary_probe
    _, alternate = alternate_probe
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
            created_at = time.monotonic()
            for path in (www, agent / "lib"):
                grant_pool_read_access(path, pool, created_at)
        command("icacls", www, "/grant", "*S-1-5-17:(OI)(CI)(RX)")  # IUSR reads the static files.
        idle_timeout = "00:01:00" if iis_idle else "00:00:00"
        command(appcmd, "set", "apppool", pools[0], f"/processModel.idleTimeout:{idle_timeout}",
                "/processModel.idleTimeoutAction:Suspend")
        command(appcmd, "set", "apppool", pools[1], "/processModel.idleTimeout:00:00:00")
        command(appcmd, "add", "site", f"/name:{site}", f"/bindings:http/{HOST}:{port_number}:",
                f"/physicalPath:{www}")
        command(appcmd, "set", "app", f"{site}/", f"/applicationPool:{pools[0]}")
        command(appcmd, "add", "app", f"/site.name:{site}", "/path:/child",
                f"/physicalPath:{www / 'child'}", f"/applicationPool:{pools[1]}")
        site_id = command(appcmd, "list", "site", site, "/text:id")
        instance = agent / "instances/agent_1"
        # Start IIS with the installed module and schema already on disk.
        command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "Stop-Service -Name WAS -Force -ErrorAction Stop")
        try:
            print(command(agent / "bin/agentadmin.exe", "--s", site_id, primary,
                          front, "/", "fixture-agent", pw, "--acceptLicence", "--forceInstall"), flush=True)
            configure_agent(instance / "config/agent.conf", front, primary, alternate, fallback)
        finally:
            command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "Start-Service -Name W3SVC -ErrorAction Stop")
        debug = instance / "logs/debug/debug.log"
        try:
            verify_takeover(appcmd, pools, front, debug, primary_probe, alternate_probe, fallback, iis_idle)
        except Exception:
            report_iis_access_log(site_id)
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


def main(archive, iis_idle):
    password = secrets.token_hex(16)
    system_temp = Path(os.environ["SystemRoot"]) / "Temp"
    with tempfile.TemporaryDirectory(prefix="webagent-iis-", dir=system_temp) as tmp:
        with (openam_server(password) as primary_probe,
              openam_server(password) as alternate_probe,
              openam_server(password) as (fallback_state, fallback)):
            alternate_state, _ = alternate_probe
            alternate_state.available.clear()
            fallback_state.available.clear()
            run_test(archive, Path(tmp), primary_probe, alternate_probe, fallback, password, iis_idle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="packaged IIS agent ZIP")
    parser.add_argument("--iis-idle", action="store_true", help="wait for IIS idle suspension")
    args = parser.parse_args()
    main(args.archive.resolve(), args.iis_idle)
