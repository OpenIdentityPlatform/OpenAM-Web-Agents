#!/usr/bin/env python3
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

"""Install the target C library and the independent glibc runtime trees."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


RECIPES = Path(__file__).resolve().parent
PREFIX = Path("/opt/webagent-glibc")
# Interpreter paths encoded in target executables.
LOADERS = {
    "amd64": "lib64/ld-linux-x86-64.so.2",
    "i386": "lib/ld-linux.so.2",
    "arm64": "lib/ld-linux-aarch64.so.1",
}


def run(*args):
    subprocess.run(args, check=True)


def unpack(url, digest, cache, dest):
    archive = cache / url.rsplit("/", 1)[1]
    if archive.exists():
        if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
            raise ValueError(f"SHA-256 mismatch for {archive}")
    else:
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            download = Path(tmp) / archive.name
            run("curl", "--fail", "--silent", "--show-error", "--location",
                "--retry", "4", "--output", download, url)
            if hashlib.sha256(download.read_bytes()).hexdigest() != digest:
                raise ValueError(f"SHA-256 mismatch for {url}")
            download.replace(archive)
    if archive.suffix == ".deb":
        run("dpkg-deb", "--extract", archive, dest)
    else:
        run("bsdtar", "-xf", archive, "-C", dest)


def relativize_symlinks(root):
    # Distribution packages may refer to other files by their installed
    # absolute names. Resolve those links inside this installation.
    for path in root.rglob("*"):
        if path.is_symlink():
            target = os.readlink(path)
            if os.path.isabs(target):
                path.unlink()
                path.symlink_to(os.path.relpath(root / target.lstrip("/"), path.parent))


def merge_usr(root):
    # The CentOS and Rocky filesystem packages normally alias /lib* to
    # /usr/lib*. The C library and its dependencies span both locations.
    for name in ("lib", "lib64"):
        directory = root / name
        if directory.is_dir():
            shutil.copytree(directory, root / "usr" / name, symlinks=True, dirs_exist_ok=True)
            shutil.rmtree(directory)
            directory.symlink_to(Path("usr") / name)


def add_runtime_links(root, arch):
    relativize_symlinks(root)
    loader = root / LOADERS[arch]
    if not loader.is_file():
        raise RuntimeError(f"Missing dynamic loader at {loader}")
    # i686 also ships an optional Xen variant. Use the normal libc next to
    # its loader, or /lib64 on Rocky arm64 where the loader lives in /lib.
    libdir = next(directory for directory in (loader.resolve().parent, root / "lib64")
                  if (directory / "libc.so.6").is_file())
    (root / "loader").symlink_to(loader.relative_to(root))
    (root / "libdir").symlink_to(libdir.resolve().relative_to(root.resolve()))


def prepare(arch, cache, stage):
    sdk = stage / "sysroot"
    runtimes = stage / "runtimes"
    sdk_packages = []
    packages = (RECIPES / "glibc-packages.tsv").read_text().splitlines()
    for line in packages:
        if not line or line.startswith("#"):
            continue
        target, abi, role, digest, url = line.split()
        if target != arch:
            continue
        if role == "runtime":
            runtime = runtimes / abi
            runtime.mkdir(parents=True, exist_ok=True)
            unpack(url, digest, cache, runtime)
        elif role == "sdk" and abi == "2.17":
            sdk_packages.append((url, digest))
        else:
            raise ValueError(f"Unexpected package role or ABI: {line}")

    for runtime in runtimes.iterdir():
        if runtime.name in ("2.17", "2.34"):
            merge_usr(runtime)
        add_runtime_links(runtime, arch)
    shutil.copytree(runtimes / "2.17", sdk, symlinks=True)
    for url, digest in sdk_packages:
        unpack(url, digest, cache, sdk)
    relativize_symlinks(sdk)
    crt1, = sdk.rglob("crt1.o")
    (sdk / "startfiles").symlink_to(crt1.parent.relative_to(sdk))

    # Override GCC's %D (host system library search directories). Keep its
    # architecture-specific compiler runtime for arithmetic helpers and unwind.
    gcc_runtime = stage / "gcc-runtime"
    gcc_runtime.mkdir()
    for library in ("libgcc.a", "libgcc_eh.a"):
        path = subprocess.check_output(["gcc", f"-print-file-name={library}"], text=True).strip()
        (gcc_runtime / library).symlink_to(path)
    libdirs = [PREFIX / "sysroot" / name for name in ("startfiles", "usr/lib", "libdir")]
    libdirs.append(PREFIX / "gcc-runtime")
    (stage / "gcc.specs").write_text("*link_libgcc:\n" + " ".join(f"-L{p}" for p in libdirs) + "\n\n")
    (stage / "bin").mkdir()
    shutil.copyfile(RECIPES / "target-gcc", stage / "bin/gcc")
    (stage / "bin/gcc").chmod(0o755)
    (stage / "bin/cc").symlink_to("gcc")


def main():
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    if arch not in LOADERS:
        raise ValueError(f"Unsupported Debian architecture: {arch}")
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir=PREFIX.parent) as stage:
        cache = Path(os.environ.get("WEB_AGENT_DOWNLOADS", tmp))
        cache.mkdir(parents=True, exist_ok=True)
        prepare(arch, cache, Path(stage))
        Path(stage).chmod(0o755)
        Path(stage).rename(PREFIX)


if __name__ == "__main__":
    main()
