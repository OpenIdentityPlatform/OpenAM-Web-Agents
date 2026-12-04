## OpenAM Web Policy Agents
[![Latest release](https://img.shields.io/github/release/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/releases)
[![Build](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml/badge.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml)
[![Issues](https://img.shields.io/github/issues/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/issues)
[![Last commit](https://img.shields.io/github/last-commit/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/commits/master)
[![License](https://img.shields.io/badge/license-CDDL-blue.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/blob/master/LICENSE.md)
[![Top language](https://img.shields.io/github/languages/top/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents)
[![Code size in bytes](https://img.shields.io/github/languages/code-size/OpenIdentityPlatform/OpenAM-Web-Agents.svg)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents)

OpenAM Web Policy Agents provide single sign-on (SSO) and access control for web applications served by Apache HTTP Server, Microsoft IIS, or Varnish Cache. Each agent acts as a policy enforcement point (PEP), checking the user's OpenAM session and applying the access policy for the requested resource.

## License
This project is licensed under the [Common Development and Distribution License (CDDL)](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/blob/master/LICENSE.md). 

<a id="downloads"></a>

## Web Agent downloads by platform

The table lists the current build targets. To download a published ZIP, find your web server and its architecture under **Assets** in the [latest release](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/releases/latest).

| Web server | Operating system | Architecture |
| --- | --- | --- |
| Apache HTTP Server 2.2 or 2.4 | Linux | x86, x86-64, ARM64 |
| Apache HTTP Server 2.2 or 2.4 | Windows | x86, x64, ARM64 |
| Apache HTTP Server 2.2 or 2.4 | macOS | Intel (x86-64), Apple silicon (ARM64) |
| Apache HTTP Server 2.2 or 2.4 | Oracle Solaris 11.4 | x86, x86-64 |
| Microsoft IIS | Windows | x86 and x64 in one ZIP |
| Varnish Cache 3.0 or 4.1 | Linux | x86-64 |

**glibc 2.17 is the minimum supported version** for Linux packages on x86, x86-64, and ARM64.

## Build artifacts

Open a [Build workflow run](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml) and download the ZIP for your server, OS and CPU from **Artifacts**. Each successful job uploads its tested package for five days. The agent module must match the server's architecture.

Each job builds its ZIP, runs the agent unit tests for the packaged architecture, then loads the extracted module. A failing test stops the job before upload. Apache jobs use a matching version of httpd, Varnish jobs compile the shipped VCL, and the IIS job tests both x86 and x64. Solaris jobs run inside a Solaris guest on Ubuntu.

The separate `ibmhttp7zip` Make target requires an IBM HTTP Server 7 SDK and a matching server for validation.

## Publishing a release

On GitHub, open **Actions → Release → Run workflow** and select `master`. Enter the release version (for example, `4.2.0`) and the next development version (for example, `4.2.1-SNAPSHOT`). The workflow needs permission to push version commits to `master`, create a tag and publish a GitHub Release.

Release updates `VERSION` in the Makefile and pushes the release commit and its tag together. Build then tests that commit across the full platform matrix. Release verifies all 23 distribution ZIPs and their uploaded digests, publishes them with generated release notes, and updates `master` to the next development version.

If a job fails, use **Re-run failed jobs** on the same run to resume from the prepared commit. A source fix after tagging needs a new release version. If another commit reaches `master` during the build, the development update stops. In that case, apply the next development version to `master` after checking the published release.

<a id="building-locally"></a>

## How to build

Run the commands from the repository root. The build scripts use the version in `Makefile`, run the unit tests, and load the packaged module in a matching server or test process.

### Apache on Linux and macOS

On Debian or Ubuntu, install the build dependencies.

```sh
sudo apt-get update
sudo apt-get install build-essential ca-certificates curl file git libexpat1-dev libpcre2-dev perl python3 unzip
```

On macOS, install the Xcode Command Line Tools and Python 3, then run `brew install pcre2 openssl@3`.

To build the Apache 2.4 agent for x86-64, run the command below. Use `apache22` for Apache 2.2. For the architecture argument, use `arm64` on an ARM64 host or `x86` in a 32-bit Linux environment.

```sh
ci/build-apache.sh apache24 x64
```

The first build installs private copies of Apache and APR under `.deps/`. The verified ZIP is in `build/`. Copy it before building another Unix package in the same checkout, since each ZIP target cleans that directory. To build just the package, use `make apachezip` or `make apache22zip`.

### Linux packages with Docker

For Apache 2.4 on Linux x86-64, use the same Debian image as CI. Its GCC toolchain compiles against the target glibc headers and libraries. The build verifies the extracted ZIP on the supported glibc versions and writes it to `build/`. A native build uses the host development libraries.

```sh
docker build --platform linux/amd64 -t web-agent-builder -f ci/Dockerfile.apache ci
docker run --rm --platform linux/amd64 --shm-size=2g --user "$(id -u):$(id -g)" \
  -v "$PWD:/src" web-agent-builder ci/build-apache.sh apache24 x64
```

For Varnish 4.1, use the Varnish image. The script compiles the packaged VCL against the matching daemon and copies the verified ZIP to `artifacts/`. Use `varnish3` for Varnish 3.0.

```sh
docker build --platform linux/amd64 -t varnish-builder -f ci/Dockerfile.varnish ci
version=$(awk '$1 == "VERSION" && $2 == ":=" {print $3; exit}' Makefile)
docker run --rm --platform linux/amd64 --shm-size=2g --user "$(id -u):$(id -g)" \
  -v "$PWD:/src" varnish-builder ci/varnish.sh varnish4 "$version" /src/artifacts
```

### Apache and IIS on Windows

Install Visual Studio with the C++ toolchain for the target architecture, the Windows SDK, CMake, and Python 3.12 or later. Run the command for your server in PowerShell.

```powershell
# Apache 2.4 for x64
python ci/windows/build.py --target apache24 --arch x64

# IIS for x86 and x64 in one ZIP
python ci/windows/build.py --target iis --arch x64
```

For Apache, choose `apache22` or `apache24` and an architecture the host can run (`x86`, `x64`, or `arm64`). Both commands write the verified ZIP to `build/`.

### Apache on Oracle Solaris 11.4

Install GCC 14 and the packages listed in the [Solaris build workflow](.github/workflows/solaris.yml). Use GNU make and the Solaris linker. For x86-64, run the following commands in a fresh shell.

```sh
export PATH="/usr/bin/amd64:/usr/gcc/14/bin:/usr/gnu/bin:$PATH"
export CC=/usr/gcc/14/bin/gcc LD=/usr/bin/ld MAKE=gmake
sh ci/build-apache.sh apache24 x64
```

For x86, omit `/usr/bin/amd64` from the start of `PATH` and pass `x86` to the script. The ZIP is in `build/`.

### Run the unit tests separately

Run `make check` on Linux or macOS, or `gmake check` in the Solaris build environment. For a 32-bit build, add `64=` to the command. The target builds the test binary in `build/unit/` and starts a local OpenAM test fixture with Python 3.

<a id="support-and-mailing-list-information"></a>

## Support

* OpenAM Community [documentation](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/wiki)
* OpenAM Community [discussions](https://github.com/OpenIdentityPlatform/OpenAM/discussions)
* OpenAM Community [issues](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/issues)
* OpenAM [commercial support](https://github.com/OpenIdentityPlatform/.github/wiki/Approved-Vendor-List)

## Thanks 🥰

* Sun Access Manager/OpenSSO
* Oracle OpenSSO
* Forgerock OpenAM

## Contributing

Please, make [Pull request](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/pulls)

<a href="https://opencollective.com/OpenAM/tiers" target="_blank">
  <!--img src="https://contributors-img.web.app/image?repo=OpenIdentityPlatform/OpenAM-Web-Agents" /-->
  <img src="https://opencollective.com/OpenAM/contributors.svg?width=890&button=true" />
</a>

## Backers

Thank you to all our backers! [Become a backer 🙏](https://opencollective.com/OpenAM/tiers)

<a href="https://opencollective.com/OpenAM/tiers" target="_blank">
 <img src="https://opencollective.com/OpenAM/backers.svg?width=890">
</a>

## Sponsors

Support this project by becoming a sponsor. Your logo will show up here with a link to your website. [Become a sponsor ❤️](https://opencollective.com/OpenAM/tiers)

<a href="https://opencollective.com/OpenAM/tiers" target="_blank">
 <img src="https://opencollective.com/OpenAM/sponsors.svg?width=890">
</a>
