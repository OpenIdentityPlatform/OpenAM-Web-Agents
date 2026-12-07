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

"""Verify the ZIP produced by the packaged agentadmin binary."""

import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def check_archive(admin):
    admin = Path(admin).resolve()
    entries = {
        "web_agents/apache24_agent/": (b"", 0o755),
        "web_agents/apache24_agent/bin/": (b"", 0o755),
        "web_agents/apache24_agent/bin/agentadmin": (b"\x00\x01\xff", 0o755),
        "web_agents/apache24_agent/agent config.txt": (b"setting=value\n", 0o644),
        "web_agents/apache24_agent/log/": (b"", 0o755),
    }

    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for name, (content, _) in entries.items():
            path = root / name
            if name.endswith("/"):
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.write_bytes(content)

        archive = root / "agent.zip"
        subprocess.run([admin, "--a", archive, "web_agents"], cwd=root, check=True)
        with zipfile.ZipFile(archive) as package:
            if sorted(package.namelist()) != sorted(entries):
                raise ValueError(f"Unexpected ZIP entries: {package.namelist()}")
            for name, (content, mode) in entries.items():
                entry = package.getinfo(name)
                if package.read(entry) != content:
                    raise ValueError(f"Wrong ZIP content for {name}")
                if os.name == "posix" and (
                    entry.create_system != 3 or stat.S_IMODE(entry.external_attr >> 16) != mode
                ):
                    raise ValueError(f"Missing Unix ZIP mode {mode:o} for {name}")


if __name__ == "__main__":
    check_archive(sys.argv[1])
