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

"""Check an extracted Web Agent package with each supported Linux runtime."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


# readelf uses these machine names in the C locale.
ARCHITECTURES = {
    "x64": ("ELF64", "Advanced Micro Devices X86-64", "/lib64/ld-linux-x86-64.so.2"),
    "x86": ("ELF32", "Intel 80386", "/lib/ld-linux.so.2"),
    "arm64": ("ELF64", "AArch64", "/lib/ld-linux-aarch64.so.1"),
}


def run(*arguments, trace=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith("LD_")}
    env["LC_ALL"] = "C"
    if trace:
        env["LD_DEBUG"] = "libs"
    result = subprocess.run(arguments, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace")
    if result.returncode:
        raise ValueError(f"{' '.join(map(str, arguments))} exited {result.returncode}\n"
                         f"{result.stdout[-6000:]}")
    return result.stdout


def version_tuple(version):
    return tuple(map(int, version.split(".")))


def check_elf(path, arch, floor, executable):
    elf_class, machine, interpreter = ARCHITECTURES[arch]
    info = run("readelf", "-W", "-h", "-l", "-V", path)
    for field, expected in (("Class", elf_class), ("Machine", machine)):
        match = re.search(rf"^\s*{field}:\s+(.+)$", info, re.MULTILINE)
        if not match or match[1] != expected:
            raise ValueError(f"{path}: expected ELF {field} {expected}")

    elf_type = re.search(r"^\s*Type:\s+(\w+)", info, re.MULTILINE)
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", info)
    types = ("EXEC", "DYN") if executable else ("DYN",)
    expected_interpreters = [interpreter] if executable else []
    if not elf_type or elf_type[1] not in types or interpreters != expected_interpreters:
        expected = interpreter if executable else "shared library without an interpreter"
        raise ValueError(f"{path}: unexpected ELF type or interpreter, expected {expected}")

    # Read verneed entries only. Definitions describe symbols a library provides.
    _, _, needs = info.partition("Version needs section ")
    names = re.findall(r"\bName: (GLIBC_\S+)\s+Flags:", needs.split("\n\n")[0])
    versions = []
    for name in names:
        if not re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+)+", name):
            raise ValueError(f"{path}: unsupported glibc ABI {name}")
        versions.append(version_tuple(name.removeprefix("GLIBC_")))
    if not versions:
        raise ValueError(f"{path}: missing glibc version requirements")
    maximum = max(versions)
    highest = ".".join(map(str, maximum))
    if maximum > version_tuple(floor):
        raise ValueError(f"{path}: GLIBC_{highest} exceeds GLIBC_{floor}")
    print(f"{path.name}: highest required symbol version GLIBC_{highest}", flush=True)


def check_dependencies(loader, dirs, interpreter, binary):
    listing = run(loader, "--library-path", os.pathsep.join(map(str, dirs)), "--list", binary)
    libc = (dirs[0] / "libc.so.6").resolve(strict=True)
    found_libc = False
    for line in listing.splitlines():
        # A dependency may also have an absolute DT_NEEDED without "=>".
        match = re.fullmatch(r"\s*(.+?)(?: => (.*?))? \(0x[0-9a-fA-F]+\)\s*", line)
        if not match:
            raise ValueError(f"{binary}: unexpected loader output: {line}")
        name, resolved = match.groups()
        if not resolved and name in ("linux-vdso.so.1", "linux-gate.so.1", interpreter):
            continue
        path = Path(resolved or name)
        if not path.is_absolute():
            raise ValueError(f"{binary}: unresolved dependency: {line}")
        path = path.resolve(strict=True)
        if path != loader and not any(directory in path.parents for directory in dirs):
            raise ValueError(f"{binary}: dependency outside selected runtime: {line}")
        if name == "libc.so.6":
            if path != libc:
                raise ValueError(f"{binary}: expected libc at {libc}, got {path}")
            found_libc = True
    if not found_libc:
        raise ValueError(f"{binary}: loader did not report libc.so.6")


def run_with_libraries(invoke, binary, *arguments, dirs, libc, module=None, require_module=False):
    # --list covers DT_NEEDED. Also check dlopen in the program and the fork
    # that imports the VMOD. Varnish launches a separate system C compiler.
    output = run(*invoke, binary, *arguments, trace=True)
    programs = re.findall(r"^\s*(\d+):\s+initialize program: (.+)$", output, re.MULTILINE)
    imports = re.findall(r"^\s*(\d+):\s+calling init: (.+)$", output, re.MULTILINE)
    pids = {pid for pid, program in programs if program == str(binary)}
    if module:
        pids.update(pid for pid, name in imports if name == str(module))
    loaded = {Path(name).resolve() for pid, name in imports if pid in pids}
    for path in loaded:
        if path not in (binary, module, invoke[0]) and not any(d in path.parents for d in dirs):
            raise ValueError(f"{binary}: loaded {path} outside selected runtime")
    if libc not in loaded:
        raise ValueError(f"{binary}: runtime trace did not load {libc}")
    if require_module and module not in loaded:
        raise ValueError(f"{binary}: runtime trace did not load {module}")
    return output


def check_runtime(runtime, version, args, admin, module, server_dirs):
    tree = runtime.resolve(strict=True)
    loader = (tree / "loader").resolve(strict=True)
    libdir = (tree / "libdir").resolve(strict=True)
    libc = (libdir / "libc.so.6").resolve(strict=True)
    if not all(tree in path.parents for path in (loader, libdir, libc)):
        raise ValueError(f"{tree}: loader or libc outside selected runtime")
    dirs = [libdir, *server_dirs]
    invoke = [loader, "--library-path", os.pathsep.join(map(str, dirs))]
    banner = run(*invoke, libc)
    reported = re.search(r"release version (\d+\.\d+)\b", banner)
    if not reported or reported[1] != version:
        raise ValueError(f"{libc}: expected glibc {version}\n{banner}")

    def execute(binary, *arguments, require_module=False):
        return run_with_libraries(invoke, binary, *arguments, dirs=dirs, libc=libc,
                                  module=module, require_module=require_module)

    for binary in (admin, module, args.server):
        check_dependencies(loader, dirs, ARCHITECTURES[args.arch][2], binary)
    if f" Version: {args.version}" not in execute(admin, "--v").splitlines():
        raise ValueError(f"{admin}: expected agent version {args.version}")
    if args.apache_config:
        execute(args.server, "-f", args.apache_config, "-t")
        modules = execute(args.server, "-f", args.apache_config, "-M", require_module=True)
        if not re.search(r"^\s*amagent_module\s+\(shared\)\s*$", modules, re.MULTILINE):
            raise ValueError(f"{args.server}: module not loaded\n{modules}")
    elif args.nginx_config:
        execute(args.server, "-t", "-e", "stderr", "-p", args.nginx_config.parent,
                "-c", args.nginx_config, require_module=True)
    else:
        with tempfile.TemporaryDirectory() as work:
            instance = Path(work) / "instance"
            output = execute(args.server, "-C", "-n", instance, "-p", f"vmod_dir={module.parent}",
                             "-f", args.varnish_vcl)
        if f'"{module}"' not in output:
            raise ValueError(f"{args.server}: compiled VCL did not import {module}")
    print(f"glibc {version}: {admin.name} {args.version} and {module.name} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=ARCHITECTURES)
    parser.add_argument("package", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("--version", required=True, help="expected Web Agent version")
    configs = parser.add_mutually_exclusive_group(required=True)
    configs.add_argument("--apache-config", type=Path)
    configs.add_argument("--nginx-config", type=Path)
    configs.add_argument("--varnish-vcl", type=Path)
    parser.add_argument("--library-dir", type=Path, action="append", default=[],
                        help="additional directory of server libraries built for the target")
    args = parser.parse_args()
    args.package = args.package.resolve(strict=True)
    args.server = args.server.resolve(strict=True)
    admin = args.package / "bin/agentadmin"
    if args.apache_config:
        module_name = "mod_openam.so"
    elif args.nginx_config:
        args.nginx_config = args.nginx_config.resolve(strict=True)
        module_name = "openam_ngx_auth_module.so"
    else:
        module_name = "libvmod_am.so"
    module = args.package / "lib" / module_name
    versions = ("2.17", "2.24", "2.34")
    for binary in (admin, module, args.server):
        check_elf(binary, args.arch, versions[0], executable=binary != module)

    # Apache installs APR beside httpd; Varnish installs its own libvarnishapi here.
    server_dirs = [p.resolve(strict=True) for p in args.library_dir]
    server_lib = args.server.parent.parent / "lib"
    if server_lib.is_dir():
        server_dirs.append(server_lib.resolve())
    root = Path(os.environ.get("WEBAGENT_GLIBC_ROOT", "/opt/webagent-glibc"))
    for version in versions:
        check_runtime(root / "runtimes" / version, version, args, admin, module, server_dirs)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
