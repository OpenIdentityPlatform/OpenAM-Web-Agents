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

"""Prepare, publish and finish a Web Agents release on GitHub Actions."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from nginx_sources import VERSION as NGINX_VERSION_FORMAT


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def run(*args):
    subprocess.run(args, check=True)


def set_version(version):
    makefile = Path("Makefile")
    text = makefile.read_text()
    pattern = r"^VERSION := (\S+)$"
    versions = re.findall(pattern, text, re.MULTILINE)
    if len(versions) != 1:
        sys.exit("Expected one VERSION assignment in Makefile")
    makefile.write_text(re.sub(pattern, f"VERSION := {version}", text, flags=re.MULTILINE))
    return versions[0]


def commit_version(message):
    run("git", "-c", "user.name=github-actions[bot]", "-c",
        "user.email=41898282+github-actions[bot]@users.noreply.github.com",
        "commit", "-m", message, "--", "Makefile")


def prepare(release, development):
    if os.environ["GITHUB_REF"] != "refs/heads/master":
        sys.exit("Select the master branch when running Release")
    number = r"(?:0|[1-9][0-9]*)"
    version = rf"{number}\.{number}\.{number}"
    if not re.fullmatch(version, release) or not re.fullmatch(version + "-SNAPSHOT", development):
        sys.exit("Expected release X.Y.Z and development X.Y.Z-SNAPSHOT")
    next_version = development.removesuffix("-SNAPSHOT")
    if tuple(map(int, next_version.split("."))) <= tuple(map(int, release.split("."))):
        sys.exit("The next development version must follow the release version")

    head = output("git", "rev-parse", "HEAD")
    previous = set_version(release)
    tag = f"refs/tags/{release}"
    if output("git", "tag", "--list", release):
        # A retry checks out the original dispatch SHA or the prepared commit itself.
        sha = output("git", "rev-parse", f"{tag}^{{commit}}")
        if head != sha and head != output("git", "rev-parse", f"{sha}^"):
            sys.exit(f"Tag {release} belongs to a different revision")
        run("git", "diff", "--exit-code", tag, "--")
        run("git", "merge-base", "--is-ancestor", sha, "origin/master")
    else:
        if head != output("git", "rev-parse", "origin/master"):
            sys.exit("master changed after dispatch. Start Release from its current head")
        if previous != release:
            commit_version(f"Release {release}")
        sha = output("git", "rev-parse", "HEAD")
        run("git", "tag", release, sha)
        run("git", "push", "--atomic", "origin", "HEAD:refs/heads/master", tag)
    with open(os.environ["GITHUB_OUTPUT"], "a") as outputs:
        print(f"sha={sha}", file=outputs)


def expected_assets(release, nginx_version):
    if not NGINX_VERSION_FORMAT.fullmatch(nginx_version):
        raise ValueError(f"Missing or invalid nginx version from Build: {nginx_version!r}")
    unix_platforms = ("Linux", "Linux_64bit", "Linux_arm64", "Darwin_64bit", "Darwin_arm64",
                      "SunOS_X86", "SunOS_X86_64bit")
    platforms = unix_platforms + ("WINNT", "WINNT_64bit", "WINNT_arm64")
    packages = [f"Apache_v{apache}_{platform}" for apache in (22, 24) for platform in platforms]
    packages.extend(f"NGINX_{nginx_version}_{platform}" for platform in unix_platforms)
    packages.extend(("IIS_WINNT", "Varnish_v3_Linux_64bit", "Varnish_v4_Linux_64bit"))
    return {f"{package}_{release}.zip" for package in packages}


def uploaded_digests(info):
    return {asset["name"]: asset["digest"] if asset["state"] == "uploaded" else None
            for asset in info["assets"]}


def publish(release, nginx_version):
    assets = sorted(Path("artifacts").glob("*.zip"))
    try:
        expected = expected_assets(release, nginx_version)
    except ValueError as error:
        sys.exit(str(error))
    names = {path.name for path in assets}
    if names != expected:
        sys.exit(f"Missing ZIPs: {sorted(expected - names)}. Unexpected ZIPs: {sorted(names - expected)}")
    digests = {}
    for path in assets:
        with path.open("rb") as stream:
            digests[path.name] = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()

    sha = output("git", "rev-parse", "HEAD")
    tagged = output("gh", "api", f"repos/{{owner}}/{{repo}}/commits/refs%2Ftags%2F{release}", "--jq", ".sha")
    if tagged != sha:
        sys.exit(f"Tag {release} no longer points to the built commit {sha}")

    view = ("gh", "release", "view", release, "--json", "isDraft,assets")
    result = subprocess.run(view, capture_output=True, text=True)
    if result.returncode:
        if result.stderr.strip() != "release not found":
            sys.exit(result.stderr)
        run("gh", "release", "create", release, "--verify-tag", "--target", sha, "--title", release,
            "--generate-notes", "--draft")
        info = json.loads(output(*view))
    else:
        info = json.loads(result.stdout)

    uploaded = uploaded_digests(info)
    if not info["isDraft"]:
        if uploaded != digests:
            sys.exit(f"Published release {release} has different assets")
        return
    if uploaded.keys() - expected:
        sys.exit(f"Draft release {release} contains unexpected assets")
    pending = [path for path in assets if uploaded.get(path.name) != digests[path.name]]
    if pending:
        run("gh", "release", "upload", release, "--clobber", *pending)
    info = json.loads(output(*view))
    if uploaded_digests(info) != digests:
        sys.exit("Uploaded release assets differ from the tested ZIPs")
    run("gh", "release", "edit", release, "--draft=false")


def develop(release, development):
    head = output("git", "rev-parse", "HEAD")
    master = output("git", "rev-parse", "origin/master")
    if set_version(development) != release:
        sys.exit(f"Expected version {release} at the built commit {head}")
    if master != head:
        if output("git", "rev-parse", f"{master}^") == head:
            if subprocess.run(["git", "diff", "--quiet", master, "--"]).returncode == 0:
                return  # The previous attempt already pushed the development commit.
        sys.exit(f"master advanced beyond {head}. Check its version before updating it")
    commit_version(f"Start development of {development}")
    run("git", "push", "origin", "HEAD:refs/heads/master")


if __name__ == "__main__":
    release = os.environ["RELEASE_VERSION"]
    development = os.environ["DEVELOPMENT_VERSION"]
    (command,) = sys.argv[1:]
    if command == "prepare":
        prepare(release, development)
    elif command == "publish":
        publish(release, os.environ.get("NGINX_VERSION", ""))
    elif command == "develop":
        develop(release, development)
    else:
        sys.exit(f"Unknown release step {command}")
