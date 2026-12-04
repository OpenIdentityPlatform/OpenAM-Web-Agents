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
# Portions Copyright 2026 3A Systems, LLC.
#

# Install an ABI-matched Apache and its development headers for both the
# agent build and the module-load check. The prefix is private to this build.
set -eu
recipes=$(cd "$(dirname "$0")" && pwd)
cache_root() {
    if [ -z "${WEBAGENT_GLIBC_ROOT:-}" ]; then
        printf '%s\n' "$1"
        return
    fi
    # The compiler, target libraries and Apache sources determine the server ABI.
    inputs=$(cd "$recipes" && sha256sum "$WEBAGENT_GLIBC_ROOT/toolchain-id" prepare-apache.sh ci/apache-sources.txt) || return 1
    key=$(printf '%s\n' "$inputs" | sha256sum)
    printf '%s/glibc-%s\n' "$1" "${key%% *}"
}
if [ "$#" -eq 2 ] && [ "$1" = --cache-root ]; then
    cache_root "$2"
    exit
fi
if [ "$#" -eq 0 ]; then
    bits=$(getconf LONG_BIT)
    case "$bits" in
        32) suffix= ;;
        64) suffix=_64bit ;;
        *) echo "Unsupported native word size: $bits" >&2; exit 2 ;;
    esac
    root=$(cache_root "${APACHE_DEP_ROOT:-$PWD/.deps/$(uname -s)-$(uname -m)$suffix}")
    "$0" apache22 "$root/apache22" "$bits"
    exec "$0" apache24 "$root/apache24" "$bits"
fi
if [ "$#" -ne 3 ]; then
    echo "Usage: $0 apache22|apache24 ABSOLUTE_PREFIX 32|64" >&2
    exit 2
fi
target=$1
prefix=$2
bits=$3
case "$prefix" in /*) ;; *) echo "Absolute prefix required" >&2; exit 2 ;; esac
case "$target" in apache22|apache24) ;; *) echo "Unsupported Apache target: $target" >&2; exit 2 ;; esac
sources=$recipes/ci/apache-sources.txt
case "$(uname -m):$bits" in
    x86_64:32|amd64:32|i?86:32|i86pc:32|sun4*:32) abi=-m32 ;;
    x86_64:64|amd64:64|i86pc:64|sun4*:64) abi=-m64 ;;
    arm64:64|aarch64:64) abi= ;;
    *) echo "Unsupported build ABI: $(uname -m), $bits bits" >&2; exit 2 ;;
esac

make_cmd=${MAKE:-make}
jobs=${BUILD_JOBS:-4}
# The parent agent make may override VERSION and CFLAGS on its command line.
# Dependency makefiles have their own variables with the same names.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES
# Configure probes and programs must use the same ABI as the final DSO.
export CFLAGS="${CFLAGS:-} $abi" LDFLAGS="${LDFLAGS:-} $abi"
if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
    deps=$WEBAGENT_GLIBC_ROOT/server-deps
    export CC="$WEBAGENT_GLIBC_ROOT/bin/gcc" PCRE_CONFIG="$deps/bin/pcre-config"
    export CPPFLAGS="-I$deps/include ${CPPFLAGS:-}" LDFLAGS="-L$deps/lib $LDFLAGS"
    export PKG_CONFIG_LIBDIR="$deps/lib/pkgconfig"
fi
export PATH="$prefix/bin:$PATH"
mkdir -p "$prefix"
cache=${WEB_AGENT_DOWNLOADS:-"$(dirname "$prefix")/downloads"}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/webagent-httpd.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"

valid_archive() {
    [ -f "$1" ] || return 1
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$1") || return 1
    else
        actual=$(shasum -a 256 "$1") || return 1
    fi
    [ "${actual%% *}" = "$expected" ]
}

unpack() {
    record=$(awk -v key="$1" '$1 == key { print $2, $3 }' "$sources")
    [ -n "$record" ] || { echo "Missing dependency: $1" >&2; exit 1; }
    dist=${record% *}
    expected=${record##* }
    package=${dist##*/}
    name=$package.tar.gz
    if ! valid_archive "$cache/$name"; then
        curl -fLsS --retry 3 "https://archive.apache.org/dist/$dist.tar.gz" -o "$work/$name"
        valid_archive "$work/$name" || { echo "Invalid SHA-256 for $name" >&2; exit 1; }
        cp "$work/$name" "$cache/$name.$$.tmp"
        mv "$cache/$name.$$.tmp" "$cache/$name"
    fi
    tar -xzf "$cache/$name"
}

build() (
    cd "$1"
    shift
    ./configure --prefix="$prefix" "$@"
    "$make_cmd" -j"$jobs"
    "$make_cmd" install
)

unpack apr
build "$package"
unpack apr-util
if [ "$(uname -s)" = SunOS ]; then
    # APR-util 1.6.6 assumes const char ** on every Solaris release.
    # Solaris 11.4 also ships a POSIX iconv prototype with char **.
    cat > check-iconv.c <<'EOF'
#include <iconv.h>
extern size_t iconv(iconv_t, char **, size_t *, char **, size_t *);
EOF
    if ${CC:-cc} ${CPPFLAGS:-} $CFLAGS -c check-iconv.c -o check-iconv.o; then
        export apu_iconv_inbuf_const=0
    fi
fi
set -- --with-apr="$prefix/bin/apr-1-config" --without-berkeley-db
if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
    set -- "$@" --with-expat="$deps"
fi
build "$package" "$@"
unpack "$target"
# Use a static MPM and mod_so so the check can load the agent with a minimal config.
set -- --with-apr="$prefix/bin/apr-1-config" \
    --with-apr-util="$prefix/bin/apu-1-config" --with-mpm=prefork --enable-so \
    --disable-ssl --disable-http2 --enable-modules=none --enable-mods-shared=none
if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
    set -- "$@" --with-pcre="$deps/bin/pcre-config"
fi
build "$package" "$@"
touch "$prefix/.ready"
