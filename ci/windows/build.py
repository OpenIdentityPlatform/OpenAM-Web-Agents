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

"""Build and validate a Windows Web Agent ZIP using the installed Visual Studio and SDK."""

import argparse
import datetime
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from verify import verify


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent.parent
PLATFORMS = {"x86": "Win32", "x64": "x64", "arm64": "ARM64"}


def unpack(name, work):
    archive = Path(subprocess.check_output(
        [sys.executable, ROOT / "ci/apache_sources.py", work, name], text=True).strip())
    with tarfile.open(archive) as source:
        source.extractall(work, filter="data")
    return work / archive.name.removesuffix(".tar.gz")


def cmake(source, build, arch, prefix, *options, config="Release", target="install"):
    subprocess.run(["cmake", "-S", source, "-B", build, "-A", PLATFORMS[arch],
                    "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", f"-DCMAKE_INSTALL_PREFIX={prefix.as_posix()}",
                    *options], check=True)
    subprocess.run(["cmake", "--build", build, "--config", config, "--target", target, "--parallel", "4"], check=True)


def build_httpd(target, arch, work, prefix):
    pcre_source = unpack("pcre8", work)
    # CMake 4 removed CMP0026 OLD. Its LOCATION calls are in optional tools.
    pcre_cmake = pcre_source / "CMakeLists.txt"
    pcre_config = pcre_cmake.read_text(encoding="utf-8")
    pcre_cmake.write_text(pcre_config.replace("CMAKE_POLICY(SET CMP0026 OLD)\n", ""), encoding="utf-8")
    cmake(pcre_source, work / "pcre8", arch, prefix, "-DBUILD_SHARED_LIBS=OFF",
          "-DPCRE_BUILD_PCRECPP=OFF", "-DPCRE_BUILD_PCREGREP=OFF", "-DPCRE_BUILD_TESTS=OFF")
    cmake(SCRIPTS, work / "support", arch, prefix, "-DHTTPD_SUPPORT_LIBS=ON")
    cmake(unpack("apr", work), work / "apr", arch, prefix, "-DAPR_INSTALL_PRIVATE_H=ON",
          "-DAPR_BUILD_STATIC=OFF", "-DINSTALL_PDB=OFF")
    cmake(unpack("apr-util", work), work / "apu", arch, prefix, "-DAPR_HAS_LDAP=OFF", "-DAPU_HAVE_ODBC=OFF",
          "-DINSTALL_PDB=OFF", f"-DEXPAT_INCLUDE_DIR={prefix.as_posix()}/include",
          f"-DEXPAT_LIBRARY={prefix.as_posix()}/lib/expat.lib")
    source = unpack(target, work)
    if target == "apache22":
        cmake(SCRIPTS / "httpd22", work / "httpd", arch, prefix, f"-DHTTPD_SOURCE={source.as_posix()}")
    else:
        # Only the core server and its SDK are needed to load the agent on the runner.
        build = work / "httpd"
        if arch == "arm64":
            # httpd 2.4 sets a 32-bit /BASE for libhttpd. Let the ARM64 linker choose its default.
            with (source / "CMakeLists.txt").open("a", encoding="utf-8") as cmakelists:
                cmakelists.write('\nset_property(TARGET libhttpd PROPERTY LINK_FLAGS "")\n')
        cmake(source, build, arch, prefix, "-DCMAKE_DISABLE_FIND_PACKAGE_PCRE2=ON",
              "-DPCRE_CFLAGS=-DPCRE_STATIC", f"-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE={prefix.as_posix()}/bin",
              f"-DCMAKE_ARCHIVE_OUTPUT_DIRECTORY_RELEASE={prefix.as_posix()}/lib", target="httpd")
        for header in [*source.joinpath("include").glob("*.h"), source / "os/win32/os.h", build / "ap_config_layout.h"]:
            shutil.copy2(header, prefix / "include")


def version_header(build, version, container):
    numeric = re.findall(r"\d+", version)
    values = {"VERSION_NUM": ",".join((numeric + ["0"] * 4)[:4]), "VERSION": version,
              "CONTAINER": container, "BUILD_MACHINE": platform.node(),
              "IDENT_DATE": datetime.date.today().strftime("%d.%m.%Y"),
              "REVISION": "Revision: " + subprocess.check_output(
                  ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()}
    header = (ROOT / "source/version.template").read_text()
    for key, value in values.items():
        header = header.replace(f"_{key}_", value)
    build.mkdir()
    (build / "version.h").write_text(header, encoding="ascii")


def build_unit_tests(work, cpu, prefix, config, *, codeql=False):
    build = work / f"tests-{cpu}"
    build.mkdir()
    shutil.copy2(work / f"agent-{cpu}" / "version.h", build)
    cmake(SCRIPTS, build, cpu, prefix, "-DAGENT_UNIT_TESTS=ON", f"-DAGENT_CODEQL={'ON' if codeql else 'OFF'}",
          config=config, target="agent_tests")
    if not codeql:
        executable = build / config / "agent_tests.exe"
        subprocess.run([sys.executable, ROOT / "tests/openam_fixture.py", executable],
                       cwd=build, stdin=subprocess.DEVNULL, check=True)


def build_agent(target, cpu, version, work, config, *, codeql=False):
    build = work / f"agent-{cpu}"
    prefix = work / "sdk"
    server = "IIS 7.5, 8.x" if target == "iis" else f"Apache 2.{target[-1]}"
    version_header(build, version, f"{server} WINNT {cpu}")
    cmake(SCRIPTS, build, cpu, prefix, f"-DAGENT_TARGET={target}", f"-DHTTPD_PREFIX={prefix.as_posix()}",
          f"-DAGENT_CODEQL={'ON' if codeql else 'OFF'}", config=config, target="ALL_BUILD")
    return build / config


def build_package(target, arch, version, work, debug=False):
    prefix = work / "sdk"
    if target != "iis":
        build_httpd(target, arch, work, prefix)
    stage = work / "stage"
    agent = stage / "web_agents" / f"{target}_agent"
    for directory in ("bin", "lib", "instances", "log"):
        (agent / directory).mkdir(parents=True)
    for directory in ("config", "legal"):
        shutil.copytree(ROOT / directory, agent / directory)

    probes = {}
    config = "Debug" if debug else "RelWithDebInfo"
    architectures = ("x86", "x64") if target == "iis" else (arch,)
    for cpu in architectures:
        output = build_agent(target, cpu, version, work, config)
        if target != "iis" or cpu == "x86":
            for ext in ("exe", "pdb"):
                shutil.copy2(output / f"agentadmin.{ext}", agent / "bin")
        module = "mod_openam"
        if target == "iis":
            module = "mod_iis_openam_32" if cpu == "x86" else "mod_iis_openam_64"
            probes[cpu] = output / "check_iis.exe"
        for ext in ("dll", "pdb"):
            shutil.copy2(output / f"{module}.{ext}", agent / "lib")

    if target == "iis":
        name = f"IIS_WINNT_{version}"
    else:
        suffix = {"x86": "", "x64": "_64bit", "arm64": "_arm64"}[arch]
        name = f"Apache_v{target[-2:]}_WINNT{suffix}_{version}"
    archive = Path(shutil.make_archive(str(work / name), "zip", stage, "web_agents"))
    for cpu in architectures:
        print(f"Running agent unit tests for {cpu}", flush=True)
        build_unit_tests(work, cpu, prefix, config)
    print(f"Checking {archive.name}", flush=True)
    verify(archive, target, arch, version, prefix, probes)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("apache22", "apache24", "iis"), required=True)
    parser.add_argument("--arch", choices=PLATFORMS, required=True)
    parser.add_argument("--version")
    parser.add_argument("--iis-analysis", action="store_true",
                        help="Compile the agent and test sources for static analysis")
    parser.add_argument("--debug", action="store_true", help="Build agent binaries with the debug CRT and DEBUG defined")
    args = parser.parse_args()
    if args.iis_analysis:
        if args.target != "iis" or args.arch not in ("x86", "x64"):
            parser.error("--iis-analysis requires --target iis and --arch x86 or x64")
    elif args.target == "iis" and args.arch != "x64":
        parser.error("The combined x86/x64 IIS package requires --arch x64")
    version = args.version or re.search(r"(?m)^VERSION\s*[:?]?=\s*(\S+)", (ROOT / "Makefile").read_text())[1]
    if not re.fullmatch(r"\d+(?:\.\d+){0,3}(?:[-+][\w.-]+)?", version, re.ASCII):
        parser.error(f"Invalid version {version!r}")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if args.iis_analysis:
            config = "Debug" if args.debug else "RelWithDebInfo"
            build_agent("iis", args.arch, version, work, config, codeql=True)
            build_unit_tests(work, args.arch, work / "sdk", config, codeql=True)
            return
        output = ROOT / "build"
        output.mkdir(exist_ok=True)
        archive = build_package(args.target, args.arch, version, work, args.debug)
        dest = output / archive.name
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(dir=output) as publish:
            staged = Path(publish) / archive.name
            shutil.copyfile(archive, staged)
            staged.replace(dest)
        print(f"Verified {dest.name} SHA-256 {digest}")
        if "GITHUB_OUTPUT" in os.environ:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as step:
                print(f"zip=build/{dest.name}", file=step)


if __name__ == "__main__":
    main()
