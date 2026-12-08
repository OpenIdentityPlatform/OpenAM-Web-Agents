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

"""Fetch pinned Apache source archives, or verify a prepared set without network access."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def download(url, destination):
    command = ["curl.exe" if os.name == "nt" else "curl", "--fail", "--location", "--silent",
               "--show-error", "--connect-timeout", "10", "--max-time", "60", "--retry", "2",
               "--retry-max-time", "60", "--output", destination, url]
    # curl retries transient HTTP errors and timeouts. Also retry connect failures (exit 7).
    for attempt in range(3):
        status = subprocess.run(command).returncode
        if status != 7 or attempt == 2:
            return status == 0
        time.sleep(2 ** attempt)


def verified(path, digest):
    return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest


def prepare(directory, dist, digest, archive_only, offline):
    filename = dist.rsplit("/", 1)[-1] + ".tar.gz"
    archive = directory / filename
    if verified(archive, digest):
        return archive
    if offline:
        sys.exit(f"Missing or invalid prepared Apache source: {archive}")

    if dist.startswith("https://"):
        urls = [f"{dist}.tar.gz"]
    else:
        urls = [f"https://archive.apache.org/dist/{dist}.tar.gz"]
        if not archive_only:
            urls.insert(0, f"https://dlcdn.apache.org/{dist}.tar.gz")
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / filename
        for url in urls:
            print(f"Downloading {url}", file=sys.stderr)
            if download(url, staged):
                if not verified(staged, digest):
                    sys.exit(f"Invalid SHA-256 for {url}")
                staged.replace(archive)
                return archive
    sys.exit(f"Could not download {filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("sources", nargs="*", help="Manifest keys (default: all sources)")
    args = parser.parse_args()
    prepared = os.environ.get("WEB_AGENT_PREPARED_SOURCES")
    directory = (Path(prepared) if prepared else args.cache).resolve()
    sources = {}
    for line in Path(__file__).with_name("apache-sources.txt").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, dist, digest, *options = line.split()
            if options not in ([], ["archive-only"]):
                sys.exit(f"Unknown source option for {key}: {options}")
            sources[key] = (dist, digest, bool(options))
    for key in args.sources or sources:
        if key not in sources:
            parser.error(f"Unknown Apache source: {key}")
        print(prepare(directory, *sources[key], offline=bool(prepared)))


if __name__ == "__main__":
    main()
