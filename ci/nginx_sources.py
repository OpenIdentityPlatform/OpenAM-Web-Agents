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

"""Prepare the signed nginx OSS stable source, or verify a prepared source offline."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from xml.etree import ElementTree


VERSIONS_URL = "https://raw.githubusercontent.com/nginx/nginx.org/master/xml/versions.xml"
NGINX_URL = "https://nginx.org"
# Source release signing keys listed at https://nginx.org/en/pgp_keys.html.
KEYS = {
    "arut": "43387825DDB1BB97EC36BA5D007C8D7C15D87369",
    "pluknet": "D6786CE303D9A9022998DC6CC8464D549AF75C0A",
    "sb": "7338973069ED3F443F4D37DFA64FD5B17ADB39A8",
    "thresh": "13C82A63B603576156E30A4EA0EA981B66B0D967",
    "sai": "AC50DD4E7CD5D51FD00D1F4C4DB15B66AA75322B",
}
NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}")
MANIFEST = "manifest.json"


def stable_version(xml):
    root = ElementTree.fromstring(xml)
    stable = root.findall("./download[@tag='stable']")
    if root.tag != "versions" or len(stable) != 1:
        raise ValueError("Expected one stable download section in nginx versions.xml")
    item = stable[0].find("item")
    version = item.get("ver", "") if item is not None else ""
    if not VERSION.fullmatch(version):
        raise ValueError(f"Invalid nginx stable version: {version!r}")
    return version


def fetch(url, destination):
    print(f"Downloading {url}", file=sys.stderr)
    subprocess.run(
        ["curl", "--fail", "--location", "--silent", "--show-error", "--proto", "=https",
         "--proto-redir", "=https", "--connect-timeout", "10", "--max-time", "60",
         "--retry", "3", "--retry-connrefused", "--output", destination, url],
        check=True,
    )


def verify_signature(archive, signature, directory):
    keyring = directory / "gnupg"
    keyring.mkdir(mode=0o700)
    gpg = ["gpg", "--no-options", "--batch", "--no-autostart", "--homedir", keyring]
    keys = bytearray()
    for name, fingerprint in KEYS.items():
        key = directory / (name + ".key")
        fetch(f"{NGINX_URL}/keys/{name}.key", key)
        listing = subprocess.check_output(gpg + ["--with-colons", "--show-keys", key], text=True)
        records = [line.split(":") for line in listing.splitlines()]
        primaries = [records[index + 1][9] for index, record in enumerate(records)
                     if record[0] == "pub" and records[index + 1][0] == "fpr"]
        if primaries != [fingerprint] or sum(record[0] == "pub" for record in records) != 1:
            raise ValueError(f"Unexpected fingerprint for nginx source signing key {name}")
        keys.extend(subprocess.check_output(gpg + ["--output", "-", "--dearmor", key]))

    trusted_keys = keyring / "nginx-source-keys.gpg"
    trusted_keys.write_bytes(keys)
    status = subprocess.check_output(
        ["gpgv", "--homedir", keyring, "--keyring", trusted_keys, "--status-fd", "1", signature, archive],
        text=True,
    )
    signatures = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if len(signatures) != 1 or signatures[0][-1] not in KEYS.values():
        raise ValueError("Expected one valid signature from a pinned nginx source signing key")
    print(f"Verified signature from {signatures[0][-1]}", file=sys.stderr)


def sha256(archive):
    with archive.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(directory, expected=None):
    data = json.loads((directory / MANIFEST).read_text())
    if not isinstance(data, dict):
        raise ValueError("Invalid nginx source manifest")
    version, digest = (data.get(key, "") for key in ("version", "sha256"))
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError("Invalid version in the nginx source manifest")
    if expected and version != expected:
        raise ValueError(f"Expected nginx {expected} from Build, got {version} in the source manifest")
    archive = directory / f"nginx-{version}.tar.gz"
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or sha256(archive) != digest:
        raise ValueError(f"Invalid SHA-256 for prepared nginx source: {archive}")
    return version


def prepare(directory):
    if (directory / MANIFEST).is_file():
        return verify(directory)

    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as work:
        staging = Path(work)
        xml = staging / "versions.xml"
        fetch(VERSIONS_URL, xml)
        version = stable_version(xml.read_bytes())
        archive = staging / f"nginx-{version}.tar.gz"
        signature = staging / (archive.name + ".asc")
        fetch(f"{NGINX_URL}/download/{archive.name}", archive)
        fetch(f"{NGINX_URL}/download/{signature.name}", signature)
        verify_signature(archive, signature, staging)
        manifest = staging / MANIFEST
        manifest.write_text(json.dumps({"version": version, "sha256": sha256(archive)}) + "\n")
        archive.replace(directory / archive.name)
        manifest.replace(directory / MANIFEST)
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--version", help="nginx version from Build (verify only)")
    args = parser.parse_args()
    if args.command == "prepare":
        if args.version is not None:
            parser.error("--version requires verify")
        print(prepare(args.directory))
    else:
        print(verify(args.directory, args.version))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ElementTree.ParseError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
