# Linux Web Agent packages for multiple glibc releases

PR #9 builds the Linux distributions on Debian Bookworm. The current packages require symbols through `GLIBC_2.34`, while the two published Apache 4.1.1 Linux x86-64 packages require symbols through `GLIBC_2.14`. Produce one ZIP for each existing Linux web server and architecture and run that ZIP with each supported glibc.

All Linux architectures have the same minimum supported glibc, 2.17. This release introduced the AArch64 port. Verify every ZIP on 2.17, 2.24, and 2.34. [GNU release announcement](https://sourceware.org/pipermail/libc-announce/2012/000010.html)

| Packages | Architectures |
| --- | --- |
| Apache 2.2.34 and 2.4.71 | x86, x86-64, ARM64 |
| Varnish 3.0.7 and 4.1.11 | x86-64 |

## Build

Use the selected approach of a modern compiler in Bookworm with a pinned Linux sysroot per architecture. The sysroot supplies the target headers, C startup objects, dynamic loader and libraries. Pass the target toolchain to every compilation and link step for the packaged agent. The existing Apache and Varnish scripts remain the local and CI entry points. Keep the current package names and the unit tests executed by Build and Release.

Prefer GCC from the existing images. Use versioned, checksum-verified distribution packages for the sysroots and runtime libraries. Record the sources and digests alongside the build definitions. Isolate cached headers and server dependencies by architecture and target ABI. A change to the input versions or checksums must invalidate the corresponding cache.

CentOS 7.9 supplies glibc 2.17 and the development headers for all three architectures. Debian Stretch supplies the 2.24 runtime and Rocky Linux 9.0 supplies 2.34. [Package manifest](../../../ci/linux/glibc-packages.tsv)

Two other approaches were considered. Building everything in a historical container would also produce a single ZIP but would require maintaining an older build environment. Separate legacy and modern ZIPs would duplicate release assets and require users to choose between them.

## Verification

For each target, build the ZIP once. Extract it and inspect the ELF machine, class and version requirements of both `bin/agentadmin` and the server module. Fail packaging on a dependency on a glibc symbol newer than the target or on a private glibc ABI. Verify the program interpreter and the presence of the dynamically required libraries in the runtime. Compare version components numerically.

On glibc 2.17, 2.24, and 2.34, run the extracted `agentadmin --v` and load the extracted module into the matching server. Use the existing Apache configuration test and module listing, or compile the shipped VCL with the matching Varnish daemon. The runtime must provide its own dynamic loader, libc and server dependencies. Check the actual libc version inside each test root. A Bookworm binary for the test server would invalidate tests on older runtimes. Use servers built for the target runtime, or a server and dependencies built against the oldest compatible sysroot and tested on all three.

Retain the existing unit suite and only upload ZIPs after all required checks pass. Document the minimum glibc per Linux package. HTTPS compatibility with newer OpenSSL releases is a separate change.
