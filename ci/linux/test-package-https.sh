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
[ "$#" -eq 1 ] || { echo "Usage: $0 Apache_v24_Linux_{64bit,arm64}_VERSION.zip" >&2; exit 2; }
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
unzip -q "$1" -d "$scratch"
agent="$scratch/web_agents/apache24_agent"

test_runtime() {
    suite=$1
    abi=$2
    version=$3
    shift 3
    image="webagent-https-$version"
    docker build --platform linux/amd64 --build-arg "SUITE=$suite" --build-arg "ABI=$abi" \
        --build-arg "OPENSSL_VERSION=$version" -t "$image" -f ci/Dockerfile.https ci
    docker run --rm --platform linux/amd64 --network none --shm-size=256m \
        -v "$agent:/agent:ro" -v "$PWD/tests:/tests:ro" "$image" \
        python3 /tests/package_https.py /agent "$abi" "$@"
}

case $(basename "$1") in
    Apache_v24_Linux_64bit_*)
        test_runtime stretch 1.1 1.1.0l
        test_runtime buster 1.1 1.1.1n --expect-tls13
        test_runtime stretch 1.0.2 1.0.2u
        platform=linux/amd64
        suite=bookworm
        httpd=/usr/sbin/apache2
        modules=/usr/lib/apache2/modules
        openssl_lib=/usr/lib/x86_64-linux-gnu
        ;;
    Apache_v24_Linux_arm64_*)
        platform=linux/arm64
        suite=al2023
        httpd=/usr/sbin/httpd
        modules=/usr/lib64/httpd/modules
        openssl_lib=/usr/lib64
        ;;
    *) echo "Unexpected package: $1" >&2; exit 2 ;;
esac
test_modern_runtime() {
    docker build --platform "$platform" --target "$1" -t "webagent-https-$1" -f ci/Dockerfile.https-modern ci
    docker run --rm --platform "$platform" --network none --shm-size=256m \
        -v "$agent:/agent:ro" -v "$PWD/tests:/tests:ro" "webagent-https-$1" \
        python3 /tests/package_https.py /agent "$2" --httpd "$httpd" --modules-dir "$modules" \
        --openssl-lib-dir "$openssl_lib" --expect-tls13
}

test_modern_runtime "$suite" 3
if [ "$platform" = linux/amd64 ]; then
    test_modern_runtime stonking 4
fi
