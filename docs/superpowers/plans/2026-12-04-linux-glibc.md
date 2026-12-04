# Linux glibc compatibility implementation plan

**Goal** — Produce the existing eight Linux ZIPs with a maximum required glibc ABI of 2.17 on x86, x86-64, and ARM64. Verify the same files on each runtime in the [design](../specs/2026-12-04-linux-glibc-design.md).

1. Build pinned architecture-specific GCC sysroots and runtime library trees in the Bookworm builder images. Verify package digests, startup objects, dynamic interpreter, system headers, and compiler and linker search paths.
2. Build matching Apache and Varnish test servers and their dependencies against the package ABI. Keep the existing native local build paths. Isolate downloaded inputs and private server installations by toolchain and architecture.
3. Check extracted agent executables and modules with readelf, reject newer or private ABI requirements, and run the actual server module and agentadmin under each matching loader and library set.
4. Integrate verification before the existing artifact upload, retain unit tests, document package floors, and exercise the Linux targets in isolated working directories.

Check x86 word size, ABI version ordering, sysroot symlink handling, host library leakage, and reuse of a stale server build. Use the existing Bookworm-linked ZIP as a negative control.
