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

# Libraries for the CI servers are built with the same compiler as the agent.
# Static PIC libraries allow the same server to run with each glibc under test.
set -eu
case "${1:-}" in apache|varnish) ;; *) echo "Usage: $0 apache|varnish" >&2; exit 2 ;; esac
root=${WEBAGENT_GLIBC_ROOT:?Missing glibc SDK}
prefix=$root/server-deps
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CC="$root/bin/gcc" CFLAGS='-O2 -fPIC'
export CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"

build() (
    url=$1
    digest=$2
    shift 2
    cd "$work"
    curl -fsSL --retry 3 -o source.tar.gz "$url"
    printf '%s  source.tar.gz\n' "$digest" | sha256sum -c -
    mkdir source
    tar -xzf source.tar.gz -C source --strip-components=1
    cd source
    ./configure --prefix="$prefix" "$@"
    make -j"$(nproc)"
    make install
    cd ..
    rm -rf source
)

build https://ftp.exim.org/pub/pcre/pcre-8.45.tar.gz \
    4e6ce03e0336e8b4a3d6c2b70b1c5e18590a5673a98186da90d4f33c23defc09 \
    --disable-shared --disable-cpp
case "$1" in
    apache)
        build https://github.com/libexpat/libexpat/releases/download/R_2_7_1/expat-2.7.1.tar.gz \
            0cce2e6e69b327fc607b8ff264f4b66bdf71ead55a87ffd5f3143f535f15cfa2 \
            --disable-shared --without-xmlwf --without-examples --without-tests --without-docbook
        ;;
    varnish)
        # The Varnish releases also build administrative tools that use curses and readline.
        build https://deb.debian.org/debian/pool/main/n/ncurses/ncurses_6.4.orig.tar.gz \
            6931283d9ac87c5073f30b6290c4c75f21632bb4fc3603ac8100812bed248159 \
            --without-cxx --without-cxx-binding --without-debug --without-ada --without-manpages \
            --without-progs --without-tests --disable-db-install --enable-overwrite
        build https://deb.debian.org/debian/pool/main/r/readline/readline_8.2.orig.tar.gz \
            3feb7171f16a84ee82ca18a36d7b9be109a52c04f492a053331d7d1095007c35 \
            --disable-shared --disable-install-examples --with-curses
        ;;
esac
