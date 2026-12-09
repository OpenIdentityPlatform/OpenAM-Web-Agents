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
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --configure-only ]; }; then
    echo "Usage: $0 x86|x64|arm64 [--configure-only]" >&2
    exit 2
fi
arch=$1
case "$arch" in
    x86) flag64=; suffix=; pattern='80386|i386'; abi=-m32 ;;
    x64) flag64=1; suffix=_64bit; pattern='x86[-_]64|AMD64'; abi=-m64 ;;
    arm64) flag64=1; suffix=_arm64; pattern='arm64|aarch64'; abi= ;;
    *) exit 2 ;;
esac

cd "$(dirname "$0")/.."
root=$PWD
platform=$(uname -s)
case "$platform" in
    Linux) cc=${CC:-gcc} ;;
    Darwin) cc=${CC:-clang} ;;
    SunOS) cc=${CC:-gcc} ;;
    *) echo "Unsupported platform: $platform" >&2; exit 2 ;;
esac
uname -srm
"$cc" --version
make_cmd=${MAKE:-make}
python=${PYTHON:-python3}
version=${VERSION:-$(awk '$1 == "VERSION" && $2 == ":=" {print $3; exit}' Makefile)}
prepared=${WEB_AGENT_NGINX_SOURCES:-"$root/.deps/nginx-sources"}
if [ -z "${WEB_AGENT_NGINX_SOURCES:-}" ] && [ ! -f "$prepared/manifest.json" ]; then
    "$python" ci/nginx_sources.py prepare "$prepared" >/dev/null
fi
nginx_version=$("$python" ci/nginx_sources.py verify "$prepared" --version "${NGINX_VERSION:-}")
export NGINX_CORE_DIR=${NGINX_CORE_DIR:-"$root/build/nginx-core"}
"$make_cmd" "64=$flag64" "CC=$cc" "VERSION=$version" "NGINX_VERSION=$nginx_version" nginxcore

# Link the test server's PCRE2 and zlib statically from the existing core
# objects and omit HTTP Basic authentication, which requires an old libcrypt ABI.
# This lets the same nginx executable run with each glibc runtime.
mkdir -p build/nginx-libs
ln -sf "$NGINX_CORE_DIR/libopenam-nginx.a" build/nginx-libs/libpcre2-8.a
ln -sf "$NGINX_CORE_DIR/libopenam-nginx.a" build/nginx-libs/libz.a
rm -rf build/nginx
mkdir build/nginx
tar -xzf "$prepared/nginx-$nginx_version.tar.gz" -C build/nginx --strip-components=1
(
    cd build/nginx
    ./configure --with-cc="$cc" --with-compat --with-threads \
        --with-http_realip_module --with-http_dav_module --with-http_v2_module \
        --without-http_auth_basic_module \
        --with-cc-opt="$abi -I$root/pcre2 -I$root/zlib" \
        --with-ld-opt="$abi -L$root/build/nginx-libs" \
        --add-dynamic-module="$root/source/nginx"
)
if [ "${2:-}" = --configure-only ]; then
    exit 0
fi
"$make_cmd" -C build/nginx -j"${BUILD_JOBS:-4}"
nginx="$root/build/nginx/objs/nginx"
"$nginx" -v 2>&1 | grep -Fx "nginx version: nginx/$nginx_version"
"$make_cmd" "64=$flag64" "VERSION=$version" "NGINX_VERSION=$nginx_version" nginxzip

zip_platform=$platform
if [ "$platform" = SunOS ]; then
    zip_platform=SunOS_X86
fi
zip=build/NGINX_${nginx_version}_${zip_platform}${suffix}_${version}.zip
test -s "$zip"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/webagent-nginx-test.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
unzip -qt "$zip"
unzip -q "$zip" -d "$scratch"
dir="$scratch/web_agents/nginx_agent"
module="$dir/lib/openam_ngx_auth_module.so"
for entry in bin/agentadmin lib/openam_ngx_auth_module.so legal/CDDLv1.0.txt legal/THIRDPARTYREADME.txt legal/PCRE2.txt config/agent.conf.template; do
    test -s "$dir/$entry" || { echo "Missing or empty: $entry" >&2; exit 1; }
done
test -d "$dir/instances"
test -d "$dir/log"
for binary in "$nginx" "$dir/bin/agentadmin" "$module"; do
    file "$binary" | sed 's/^[^:]*://' | grep -Ei "$pattern"
done
test -x "$dir/bin/agentadmin"
"$dir/bin/agentadmin" --v > "$scratch/version"
cat "$scratch/version"
grep -Fx " Version: $version" "$scratch/version"

case "$platform" in
    Linux)
        nm -D --defined-only "$module" | awk '{print $NF}' > "$scratch/exports"
        ;;
    Darwin)
        nm -gUj "$module" | sed 's/^_//' > "$scratch/exports"
        ;;
esac
if [ -f "$scratch/exports" ]; then
    printf '%s\n' ngx_http_openam_module ngx_module_names ngx_module_order ngx_modules > "$scratch/expected-exports"
    LC_ALL=C sort "$scratch/exports" > "$scratch/sorted-exports"
    diff -u "$scratch/expected-exports" "$scratch/sorted-exports"
fi

cat > "$scratch/nginx.conf" <<CONF
load_module "$module";
error_log stderr;
pid "$scratch/nginx.pid";
events {}
http {}
CONF
"$nginx" -t -e stderr -p "$scratch/" -c "$scratch/nginx.conf"

if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
    "$python" ci/linux/check-package.py "$arch" "$dir" "$nginx" \
        --version "$version" --nginx-config "$scratch/nginx.conf"
fi
set -- "64=$flag64" "CC=$cc" "VERSION=$version"
# On Solaris, run in the checkout so the log rotation test can set ZFS ACLs.
if [ "$platform" != SunOS ]; then
    # Use native filesystem permissions when the checkout is bind-mounted.
    mkdir "$scratch/unit-tests"
    set -- "$@" "UNIT_TEST_DIR=$scratch/unit-tests"
fi
"$make_cmd" "$@" check
"$python" tests/package_archive.py "$dir/bin/agentadmin"
"$python" tests/package_nginx_admin.py "$zip" "$nginx"
"$python" tests/package_nginx.py "$nginx" "$dir"

if [ "$platform" = Darwin ]; then
    set -- "$dir" "${WEB_AGENT_OPENSSL_ABI:-3}" --nginx "$nginx" --expect-tls13
    if [ -n "${OPENSSL_LIB_DIR:-}" ]; then
        set -- "$@" --openssl-lib-dir "$OPENSSL_LIB_DIR"
    fi
    "$python" tests/package_https.py "$@"

    if [ "${WEB_AGENT_TEST_OPENSSL4_FALLBACK:-}" = true ]; then
        "$python" tests/package_https.py "$dir" 4 --nginx "$nginx" --expect-tls13 \
            --hide-openssl3 "$(brew --prefix)/opt/openssl@3"
    fi
fi
