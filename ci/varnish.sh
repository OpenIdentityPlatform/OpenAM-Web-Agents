#!/bin/sh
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

set -eu
[ "$#" -eq 3 ] || {
    echo "Usage: $0 varnish3|varnish4 project-version artifact-dir" >&2
    echo "       $0 varnish3|varnish4 --prepare-headers output-dir" >&2
    exit 2
}
case "$1" in
    varnish3)
        release=3.0.7
        digest=a27e9f11391617fab27cc6edc31d3c8681b8d6975f8c2cd07f6e081bc54c24ce
        target=varnish3zip
        agent=varnish3_agent
        ;;
    varnish4)
        release=4.1.11
        digest=f937a45116f3a7fbb38b2b5d7137658a4846409630bb9eccdbbb240e1a1379bc
        target=varnishzip
        agent=varnish_agent
        ;;
    *) echo "Unknown Varnish target: $1" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$work/varnish-$release

unpack_sources() (
    cd "$work"
    tarball=varnish-$release.tgz
    curl -fsSL --retry 3 -o "$tarball" "https://www.varnish.org/downloads/$tarball"
    printf '%s  %s\n' "$digest" "$tarball" | sha256sum -c -
    tar xzf "$tarball"
)

if [ "$2" = --prepare-headers ]; then
    unpack_sources
    mv -T "$src" "$3"
    exit
fi

version=$2
artifacts=$3
archive=Varnish_v${release%%.*}_Linux_64bit_${version}.zip
server=$work/install/sbin/varnishd

uname -srm
gcc --version
gcc -std=gnu99 -Wall -Wextra -Werror -Isource tests/varnish/post_file.c -o "$work/post-file-test"
"$work/post-file-test" "$work/post-file"
# Build the daemon and generated VMOD ABI header from the same upstream release.
unpack_sources
(
    cd "$src"
    if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
        deps=$WEBAGENT_GLIBC_ROOT/server-deps
        export CC="$WEBAGENT_GLIBC_ROOT/bin/gcc" CPPFLAGS="-I$deps/include" LDFLAGS="-L$deps/lib"
        export PKG_CONFIG_LIBDIR="$deps/lib/pkgconfig"
    fi
    ./configure --prefix="$work/install" --without-jemalloc
    # Keep pthreads and -fcommon when overriding upstream's -Werror.
    # PIC avoids stdio copy relocations when invoking the glibc 2.17 loader directly.
    make -j"$(nproc)" CFLAGS='-O2 -g -fcommon -pthread -fPIC'
    make install
)
make "$target" VERSION="$version" VARNISH_CPPFLAGS="-I$src/include -I$src/bin/varnishd"
echo "Running agent unit tests for x64"
make VERSION="$version" check

echo "Checking the packaged Varnish $release module"
unzip -q "build/$archive" -d "$work/package"
package=$work/package/web_agents/$agent
for path in config/agent.conf.template config/agent.vcl.template legal/CDDLv1.0.txt legal/THIRDPARTYREADME.txt legal/PCRE2.txt; do
    test -s "$package/$path"
done
for binary in "$server" "$package/bin/agentadmin" "$package/lib/libvmod_am.so"; do
    file -L "$binary" | grep -E 'ELF 64-bit .*x86-64'
done
"$package/bin/agentadmin" --v > "$work/agent-version"
grep -Fx " Version: $version" "$work/agent-version"
"$server" -V 2>&1 | grep -F "varnish-$release "

# Compile the shipped VCL with the VMOD search path restricted to the extracted library.
if ! "$server" -C -n "$work/instance" -p "vmod_dir=$package/lib" \
        -f "$package/config/agent.vcl.template" > "$work/vcl.log" 2>&1; then
    cat "$work/vcl.log" >&2
    exit 1
fi
grep -F "\"$package/lib/libvmod_am.so\"" "$work/vcl.log"
python3 tests/package_varnish_pdp.py "$server" "$package"
if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
    python3 ci/linux/check-package.py x64 "$package" "$server" --version "$version" \
        --library-dir "$work/install/lib/varnish" --varnish-vcl "$package/config/agent.vcl.template"
fi
mkdir -p "$artifacts"
cp "build/$archive" "$artifacts/$archive"
