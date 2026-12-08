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
[ "$#" -eq 2 ] || { echo "Usage: $0 apache22|apache24 x86|x64|arm64" >&2; exit 2; }
target=$1
arch=$2
case "$target" in
    apache22) zip_target=apache22zip; agent=apache22_agent; family=Apache_v22; server='2.2.' ;;
    apache24) zip_target=apachezip; agent=apache24_agent; family=Apache_v24; server='2.4.' ;;
    *) exit 2 ;;
esac
case "$arch" in
    x86) flag64=; suffix=; pattern='80386|Intel 80386|i386' ;;
    x64) flag64=1; suffix=_64bit; pattern='x86[-_]64|AMD64' ;;
    arm64) flag64=1; suffix=_arm64; pattern='arm64|aarch64' ;;
    *) exit 2 ;;
esac

version=${VERSION:-$(awk '$1 == "VERSION" && $2 == ":=" {print $3; exit}' Makefile)}
make_cmd=${MAKE:-make}
deps=${APACHE_DEP_ROOT:-"$PWD/.deps/$(uname -s)-$(uname -m)${flag64:+_64bit}"}
uname -srm
case "$(uname -s)" in
    Linux) gcc --version ;;
    Darwin) clang --version ;;
esac
"$make_cmd" "64=$flag64" "APACHE_DEP_ROOT=$deps" "VERSION=$version" "$zip_target"
echo "Running agent unit tests for $arch"
"$make_cmd" "64=$flag64" "VERSION=$version" check
echo "Checking the packaged $target module"
prefix="$(./prepare-apache.sh --cache-root "$deps")/$target"
httpd="$prefix/bin/httpd"
"$httpd" -v | grep -F "Apache/$server"

platform=$(uname -s)
if [ "$platform" = SunOS ]; then
    platform=SunOS_X86
fi
zip=build/${family}_${platform}${suffix}_${version}.zip
test -s "$zip" || { echo "Missing package: $zip" >&2; exit 1; }
scratch=$(mktemp -d "${TMPDIR:-/tmp}/webagent-test.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
unzip -qt "$zip"
unzip -q "$zip" -d "$scratch"
dir="$scratch/web_agents/$agent"
for entry in bin/agentadmin lib/mod_openam.so legal/CDDLv1.0.txt legal/THIRDPARTYREADME.txt legal/PCRE2.txt config/agent.conf.template; do
    test -s "$dir/$entry" || { echo "Missing or empty: $entry" >&2; exit 1; }
done
for binary in "$httpd" "$dir/bin/agentadmin" "$dir/lib/mod_openam.so"; do
    file "$binary" | sed 's/^[^:]*://' | grep -Ei "$pattern"
done
test -x "$dir/bin/agentadmin"
"$dir/bin/agentadmin" --v > "$scratch/version"
cat "$scratch/version"
grep -Fx " Version: $version" "$scratch/version"
python3 tests/package_archive.py "$dir/bin/agentadmin"
cat > "$scratch/httpd.conf" <<EOF
ServerRoot "$scratch"
ServerName localhost
Listen 127.0.0.1:8080
ErrorLog "$scratch/error.log"
DocumentRoot "$scratch"
LoadModule amagent_module "$dir/lib/mod_openam.so"
EOF
"$httpd" -f "$scratch/httpd.conf" -t
"$httpd" -f "$scratch/httpd.conf" -M > "$scratch/modules"
grep -E 'amagent_module[[:space:]]+\(shared\)' "$scratch/modules"

if [ "$platform" = Darwin ]; then
    set -- "$dir" "${WEB_AGENT_OPENSSL_ABI:-3}" --httpd "$httpd" --expect-tls13
    if [ -n "${OPENSSL_LIB_DIR:-}" ]; then
        set -- "$@" --openssl-lib-dir "$OPENSSL_LIB_DIR"
    fi
    python3 tests/package_https.py "$@"

    if [ "${WEB_AGENT_TEST_OPENSSL4_FALLBACK:-}" = true ]; then
        python3 tests/package_https.py "$dir" 4 --httpd "$httpd" --expect-tls13 \
            --hide-openssl3 "$(brew --prefix)/opt/openssl@3"
    fi
fi

if [ -n "${WEBAGENT_GLIBC_ROOT:-}" ]; then
    python3 ci/linux/check-package.py "$arch" "$dir" "$httpd" \
        --version "$version" --apache-config "$scratch/httpd.conf"
fi
