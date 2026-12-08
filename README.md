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

For outbound HTTPS, the agent loads the installed OpenSSL libraries at runtime. On Linux, Ubuntu 26.10's `libssl4` provides `libssl.so.4` and `libcrypto.so.4`. Distributions using OpenSSL 3 provide `libssl.so.3` and `libcrypto.so.3`, and Debian 9's `libssl1.1` provides the OpenSSL 1.1 libraries. On macOS, install Homebrew `openssl@3` or `openssl@4` for the architecture of Apache. The default macOS build tries Homebrew OpenSSL 3 before 4.

With OpenSSL 1.1.1, 3.x and 4.x, the agent can negotiate TLS 1.3 by default. An explicit `com.forgerock.agents.config.ciphers` list restricts negotiation to TLS 1.2 and earlier, where OpenSSL can apply that list.

### Upgrading from a PCRE1-based agent

The Web Agent bundles PCRE2 for configured URL expressions. Review existing
URL validation, logout and not-enforced patterns before upgrading. For example,
PCRE2 rejects unknown letter escapes that PCRE1 could interpret as literal
characters. Remove the backslash where the pattern is meant to match a literal
letter.

## How to build

Open a [Build workflow run](https://github.com/OpenIdentityPlatform/OpenAM-Web-Agents/actions/workflows/build.yml) and download the ZIP for your server, OS and CPU from **Artifacts**. Each successful job uploads its tested package for five days. The agent module must match the server's architecture.

Run the commands from the repository root. The build scripts use the version in `Makefile`, run the unit tests, and load the packaged module in a matching server or test process.

### Apache on Linux and macOS

On Debian or Ubuntu, install the build dependencies.

```sh
sudo apt-get update
sudo apt-get install build-essential ca-certificates curl file git libexpat1-dev libpcre2-dev perl python3 unzip
```

On macOS, install the Xcode Command Line Tools and a Python 3 runtime with TLS 1.3 support for the HTTPS test, then run `brew install pcre2 openssl@3`.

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
ci/linux/test-package-https.sh build/Apache_v24_Linux_64bit_*.zip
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

#### Upgrading the Windows shared objects

Stop all IIS application pools using the agent, or stop the Apache service, before replacing the module. This releases the previous shared objects so the agent can recreate them with the current permissions. Keep the installation and its `log` directory under administrator control on a volume that supports Windows ACLs. On IIS, install the agent for each participating site with `agentadmin` so each of its application pools has an explicit inheritable grant on `log`. If you add a pool to an already installed site, grant access to `log` and the site's instance directory with `agentadmin --o` and the `IIS APPPOOL\PoolName` account. When upgrading an existing IIS installation, reapply each participating pool's grant on `log` using the updated `agentadmin --o`. This replaces the earlier full-control grant with the file access required by the worker. Grant the pools of each site access to its `instances\agent_N` directory using the same command. Then remove any explicit pool grants left by the old installer on the shared `instances` directory so they stop propagating across sites. Preserve administrator and system access. Start the participating pools after applying the grants.

On Windows, new installer diagnostics go to `install-log\install_*.log` under the installation root. Only Administrators and SYSTEM have access. Previous installer logs remain in their original directory. Keep the installation root under administrator control.

Before running installer commands that use `instances\.agents` on an existing IIS installation, complete the ACL migration above. The updated installer checks that write and ownership permissions on the parent are limited to Administrators, SYSTEM, TrustedInstaller and the elevated account running the installer. It applies a protected ACL to the inventory when first opened after the migration. Review the existing inventory against the configured sites if previous worker identities could modify it.

When several Windows administrators manage the same installation, set the owner of the shared `instances` directory to the built-in Administrators group. From an elevated prompt at the installation root, run `takeown /F instances /A`. Give the built-in Administrators group and SYSTEM full control and remove individual administrator write grants from the parent ACL. Correct any such inherited grants at their source. Apply the ownership change to `instances` itself and preserve each IIS pool's explicit grant on its site's `instances\agent_N` directory. Run `agentadmin --l` from both elevated accounts to verify access.

Each IIS worker writes its own debug and local audit records. Writers targeting the same file serialize writes and rotation. During shutdown a worker drains writable destinations and skips files that stay locked past the one-second wait budget. URL validation and remote audit processing require a pool that can read the instance's `agent.conf`.

When the agent starts, it discards leftover shared-memory files under `log` after obtaining the initialization mutex. If a leftover file cannot be removed and its permissions differ from the current policy, stop the participating pools or service and have an administrator remove that file before restarting.

### Apache on Oracle Solaris 11.4

On Unix, the installer writes new diagnostics to `install-log/install_*.log` under the installation root. Use an installer-owned directory with mode `0700` and keep the installation root under administrator control. On Solaris, the directory also requires a trivial ACL. Previous installer logs remain in their original directory.

Install GCC 14 and the packages listed in the [Solaris build workflow](.github/workflows/solaris.yml). Use GNU make and the Solaris linker. For x86-64, run the following commands in a fresh shell.

```sh
export PATH="/usr/bin/amd64:/usr/gcc/14/bin:/usr/gnu/bin:$PATH"
export CC=/usr/gcc/14/bin/gcc LD=/usr/bin/ld MAKE=gmake
sh ci/build-apache.sh apache24 x64
```

For x86, omit `/usr/bin/amd64` from the start of `PATH` and pass `x86` to the script. The ZIP is in `build/`.

#### Externally managed log rotation on Solaris

When Apache can write an administrator-owned ZFS log and lacks permission to create hard links or read its ACL, schedule `agentadmin --rotate-log /absolute/path/to/agent.log` under the log owner's account. To enable the mode for that log, set `com.sun.identity.agents.config.debug.file.size` for debug logs or `com.sun.identity.agents.config.local.log.size` for audit logs to `-2` in the local Apache agent bootstrap file and restart Apache. The bootstrap setting also applies to agents with a centralized profile.

Before enabling it, provision a regular active log with its desired group and ACL. Apache needs access to append to the file and read its attributes. The collector needs read access. The log owner must own the containing directory and be able to create files and preserve the log's group there. Give Apache and the collector traversal access and keep directory changes under the owner's control. Schedule the command for each explicit log path and use the same command for subsequent rotations.

The rotator installs a new active file with the same group and ACL, and publishes the original file as the next available `log.N`. An interrupted rotation is recovered on the next invocation. An empty active file is skipped after recovery.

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
