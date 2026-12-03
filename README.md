## OpenAM Web Policy Agents
[![Latest release](https://img.shields.io/github/release/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/releases)
[![Build](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml/badge.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml)
[![Issues](https://img.shields.io/github/issues/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/issues)
[![Last commit](https://img.shields.io/github/last-commit/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/commits/master)
[![License](https://img.shields.io/badge/license-CDDL-blue.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/blob/master/LICENSE.md)
[![Gitter](https://img.shields.io/gitter/room/nwjs/nw.js.svg)](https://gitter.im/OpenIdentityPlatform/OpenAM)
[![Top language](https://img.shields.io/github/languages/top/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents)
[![Code size in bytes](https://img.shields.io/github/languages/code-size/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents)

OpenAM Web Policy Agents is an OpenAM add-on component that functions as a Policy Enforcement Point (PEP) for applications deployed on Apache HTTP Server ("httpd"). The policy agent protects web-based applications and implements single sign-on (SSO) capabilities for the applications deployed in the container.

## License
This project is licensed under the [Common Development and Distribution License (CDDL)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/blob/master/LICENSE.md). 

## Downloads 
* [OpenAM Web Policy Agent (Apache 2.2 Linux x64 ZIP)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/releases)
* [OpenAM Web Policy Agent (Apache 2.4 Linux x64 ZIP)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/releases)
* [OpenAM Web Policy Agent (IIS  Windows x32/x64 ZIP)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/releases)

## Build artifacts

Open a [Build workflow run](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml) and download the ZIP for your server, OS and CPU from **Artifacts**. Each successful job uploads its tested package for five days. The agent module must match the server's architecture.

| Operating system | Apache 2.2 and 2.4 build targets | Other build targets |
| --- | --- | --- |
| Linux | x86, x86-64, ARM64 | Varnish 3.0 and 4.1 on x86-64 |
| Windows | x86, x64, ARM64 | One IIS ZIP containing x86 and x64 modules |
| macOS | Intel x86-64, Apple Silicon ARM64 | |
| Oracle Solaris 11.4 | x86, x86-64 | |

Each job builds its ZIP, runs the agent unit tests for the packaged architecture, then loads the extracted module. A failing test stops the job before upload. Apache jobs use a matching version of httpd, Varnish jobs compile the shipped VCL, and the IIS job tests both x86 and x64. Solaris jobs run inside a Solaris guest on Ubuntu.

The separate `ibmhttp7zip` Make target requires an IBM HTTP Server 7 SDK and a matching server for validation.

## Publishing a release

On GitHub, open **Actions → Release → Run workflow** and select `master`. Enter the release version (for example, `4.2.0`) and the next development version (for example, `4.2.1-SNAPSHOT`). The workflow needs permission to push version commits to `master`, create a tag and publish a GitHub Release.

Release updates `VERSION` in the Makefile and pushes the release commit and its tag together. Build then tests that commit across the full platform matrix. Release verifies all 23 distribution ZIPs and their uploaded digests, publishes them with generated release notes, and updates `master` to the next development version.

If a job fails, use **Re-run failed jobs** on the same run to resume from the prepared commit. A source fix after tagging needs a new release version. If another commit reaches `master` during the build, the development update stops. In that case, apply the next development version to `master` after checking the published release.

## Building locally

On Debian or Ubuntu install the Unix build tools and development libraries:

```sh
sudo apt-get install build-essential curl file git libexpat1-dev libpcre2-dev perl python3 unzip ca-certificates
```

On macOS install the Xcode command line tools, Python 3 and Homebrew's `pcre2` and `openssl@3`. Run the following from the repository root to build and verify a single package.

```sh
ci/build-apache.sh apache24 x64
ls build/*.zip
```

Use `apache22` for Apache 2.2 or `arm64` on an ARM64 host. Use `x86` with a 32-bit Linux userspace or the matching Solaris toolchain. The existing `make apachezip` and `make apache22zip` targets also build ZIPs. On Unix they prepare their private Apache and APR development files under `.deps/` on first use. Each ZIP target cleans `build/`, so copy the archive before building another in the same checkout.

On Linux, macOS and Solaris, `make check` builds and runs the unit suite under `build/unit/`. Python 3 starts a loopback HTTP server for the OpenAM protocol tests. Use `gmake check` on Solaris or pass `64=` for an x86 build.

To run the Linux x86-64 job locally with Docker:

```sh
docker build --platform linux/amd64 -t web-agent-builder -f ci/Dockerfile.apache ci
docker run --rm --shm-size=2g --user "$(id -u):$(id -g)" --platform linux/amd64 -v "$PWD:/src" web-agent-builder ci/build-apache.sh apache24 x64
```

For Varnish, build the matching daemon and compile the packaged VCL in Docker:

```sh
docker build --platform linux/amd64 -t varnish-builder -f ci/Dockerfile.varnish ci
version=$(awk '$1 == "VERSION" && $2 == ":=" {print $3; exit}' Makefile)
docker run --rm --shm-size=2g --user "$(id -u):$(id -g)" --platform linux/amd64 -v "$PWD:/src" varnish-builder ci/varnish.sh varnish4 "$version" /src/artifacts
```

Use `varnish3` for Varnish 3.0. On Windows, install Visual Studio with the C++ toolchain for the target architecture, the Windows SDK, CMake and Python 3.12 or newer. From a checkout, use:

```powershell
python ci/windows/build.py --target apache24 --arch x64
python ci/windows/build.py --target iis --arch x64
```

The IIS command builds the combined package. For Apache choose `apache22` or `apache24` and `x86`, `x64` or `arm64`.

## Support and Mailing List Information
* OpenAM Web Policy Agent Community Wiki: https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/wiki
* OpenAM Web Policy Agent Community Mailing List: open-identity-platform-openam@googlegroups.com
* OpenAM Web Policy Agent Community Archive: https://groups.google.com/d/forum/open-identity-platform-openam
* OpenAM Web Policy Agent Community on Gitter: https://gitter.im/OpenIdentityPlatform/OpenAM
* OpenAM Web Policy Agent Commercial support RFP: support@openam.org.ru (English, Russian)

## Contributing
Please, make [Pull request](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/pulls)

## Thanks for OpenAM Web Policy Agent
* Sun Access Manager
* Sun OpenSSO
* Oracle OpenSSO
* Forgerock OpenAM
