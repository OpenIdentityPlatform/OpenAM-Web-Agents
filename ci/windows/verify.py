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

"""Exercise the binaries extracted from the Windows distribution."""

import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


MACHINES = {"x86": 0x014C, "x64": 0x8664, "arm64": 0xAA64}


def require_file(path):
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"Missing or empty file: {path}")


def check_pdb(path):
    require_file(path)
    with path.open("rb") as pdb:
        if pdb.read(24) != b"Microsoft C/C++ MSF 7.00":
            raise ValueError(f"Invalid native PDB: {path}")


def check_pe(path, arch):
    require_file(path)
    with path.open("rb") as binary:
        if binary.read(2) != b"MZ":
            raise ValueError(f"Invalid DOS header: {path}")
        binary.seek(0x3C)
        pe_offset, = struct.unpack("<I", binary.read(4))
        binary.seek(pe_offset)
        if binary.read(4) != b"PE\0\0":
            raise ValueError(f"Invalid PE header: {path}")
        machine, = struct.unpack("<H", binary.read(2))
    if machine != MACHINES[arch]:
        raise ValueError(f"{path} has machine 0x{machine:04x}, expected {arch}")


def output(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace")
    print(result.stdout, flush=True)
    result.check_returncode()
    return result.stdout


def verify(archive, target, arch, version, prefix, probes):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        with zipfile.ZipFile(archive) as package:
            package.extractall(root)
        agent = root / "web_agents" / f"{target}_agent"
        for directory in ("log", "instances"):
            if not (agent / directory).is_dir():
                raise ValueError(f"Missing {agent / directory}")
        for name in ("config/agent.conf.template", "legal/CDDLv1.0.txt", "legal/THIRDPARTYREADME.txt", "legal/PCRE2.txt"):
            require_file(agent / name)
        admin = agent / "bin/agentadmin.exe"
        check_pdb(admin.with_suffix(".pdb"))
        check_pe(admin, "x86" if target == "iis" else arch)
        if not re.search(rf"(?m)^\s*Version:\s*{re.escape(version)}\s*$", output(admin, "--v")):
            raise ValueError(f"{admin} did not report version {version}")
        archive_test = Path(__file__).resolve().parents[2] / "tests/package_archive.py"
        output(sys.executable, archive_test, admin)

        if target == "iis":
            require_file(agent / "config/mod_iis_openam_schema.xml")
            for cpu, suffix in (("x86", "32"), ("x64", "64")):
                module = agent / "lib" / f"mod_iis_openam_{suffix}.dll"
                check_pe(module, cpu)
                check_pe(probes[cpu], cpu)
                check_pdb(module.with_suffix(".pdb"))
                subprocess.run([probes[cpu], module], check=True)
            return

        module = agent / "lib/mod_openam.dll"
        check_pe(module, arch)
        check_pdb(module.with_suffix(".pdb"))
        server = prefix / "bin/httpd.exe"
        for binary in (server, prefix / "bin/libhttpd.dll", prefix / "bin/libapr-1.dll",
                       prefix / "bin/libaprutil-1.dll"):
            check_pe(binary, arch)
        expected = "2.2" if target == "apache22" else "2.4"
        if f"Apache/{expected}." not in output(server, "-v"):
            raise ValueError(f"{server} did not report Apache {expected}")
        (root / "logs").mkdir()
        config = root / "httpd.conf"
        config.write_text(f'ServerRoot "{root.as_posix()}"\nServerName localhost\n'
                          f'Listen 127.0.0.1:8080\nErrorLog "{(root / "error.log").as_posix()}"\n'
                          f'DocumentRoot "{root.as_posix()}"\nLoadModule amagent_module "{module.as_posix()}"\n',
                          encoding="utf-8")
        output(server, "-d", root, "-f", config, "-t")
        modules = output(server, "-d", root, "-f", config, "-M")
        if not re.search(r"(?m)^\s*amagent_module\s+\(shared\)\s*$", modules):
            raise ValueError(f"{module} missing from the loaded modules")
