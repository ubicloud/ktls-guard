# ktls-guard — eBPF mitigation for kTLS page-cache writes

Refuses kernel TLS (kTLS) to every process on a host, as a mitigation for
page-cache-write bugs in kTLS (CVE-2026-145930, "Dirty Wrap") on kernels
that are not patched yet.

This repository builds one static binary per architecture, `ktls-guard`,
which embeds the BPF object and loads it. A release tag publishes the
binaries with their SHA-256 digests. A consumer (the Ubicloud host
provisioner) pins a release tag and its digests, downloads the archive for
the host's architecture, verifies it, and runs `ktls-guard apply`. The host
needs no compiler and no bpftool.

## The bug

kTLS lets a program hand TLS record encryption to the kernel. Through it, a
process that can only read a file can make the kernel overwrite that file's
page cache, the copy every process reads and runs from. Overwriting the
cached `/bin/su` gives root. From a container, it gives host root where the
host has the `tls` module loaded. The change is only in memory, so checks of
the file on disk do not see it.

A host stays exposed until it runs a fixed kernel. Upstream, the fix is in
the stable releases of December 14, 2026, and in 7.4:

| branch   | first fixed |
|----------|-------------|
| 6.1.y    | 6.1.195     |
| 6.6.y    | 6.6.165     |
| 6.12.y   | 6.12.122    |
| 6.18.y   | 6.18.68     |
| 7.3.y    | 7.3.9       |
| mainline | 7.4         |

Status in the distributions on 17 December 2026, from their archives:

| distribution | fixed                         | affected                                           |
|--------------|-------------------------------|----------------------------------------------------|
| Debian 13    | 6.12.122-1 (trixie-security)  | 6.12.117-1 (trixie) and older                      |
| Debian 12    | 6.1.195-1 (bookworm-security) | 6.1.194-1 and older; 6.12.95-1~bpo12+1 (backports) |
| Ubuntu 22.04 | none published                | 5.15.0-208; HWE 6.8.0-149, 6.8.0-151 (-proposed)   |
| Ubuntu 24.04 | none published                | 6.8.0-155; HWE 7.0.0-44                            |
| Ubuntu 26.04 | none published                | 7.0.0-48, 7.0.0-57 (-proposed)                     |

The Debian security packages carry the fixed upstream releases. Their
changelogs do not name the CVE. Debian 12 reports the ABI in `uname -r`
(`6.1.0-59-amd64` for 6.1.195-1), and the package version in `uname -v`.

## What the program does

kTLS starts with `setsockopt(fd, SOL_TCP, TCP_ULP, "tls")`, and every later
step needs a socket that has the `tls` upper layer protocol.
`bpf/ktls_guard.bpf.c` is `fmod_ret` on `security_socket_setsockopt()`, and
returns `-EPERM` for:

| level     | optname   | counter          |
|-----------|-----------|------------------|
| `SOL_TCP` | `TCP_ULP` | `denied_ulp`     |
| `SOL_TLS` | any       | `denied_sol_tls` |

Everything else passes. The hook does not get `optval`, so all upper layer
protocols are refused, not only `tls`. The others (`espintcp`, `smc`) are
not in use on Ubicloud hosts either.

Every setsockopt path calls this hook before the protocol code:

| path                                         | verified by                         |
|----------------------------------------------|-------------------------------------|
| native syscall                               | QEMU                                |
| 32-bit compat syscall                        | QEMU (i386 on x86_64, arm on arm64) |
| `socketcall()`                               | QEMU (i386 on x86_64)               |
| io_uring `SOCKET_URING_OP_SETSOCKOPT` (6.7+) | QEMU                                |

Why this hook:

- The verifier lets `fmod_ret` attach to any `security_*` function, so this
  works whether or not `bpf` is in the boot-time LSM list. Ubuntu 22.04 and
  24.04 do not list it, so an `lsm/` program would need a reboot.
- A cgroup `setsockopt` program would be simpler to attach, but the kernel
  skips those for compat syscalls: a 32-bit binary set `TCP_ULP` past one
  on Ubuntu 26.04's 7.0 kernel.

### Compared with blocking the module

The advisory suggests `install tls /bin/false` in modprobe.d and
`modprobe -r tls`. That does not work on a host where `tls` is in use and
cannot be unloaded. Also, `bonding.ko` has `depends=tls` in the Ubuntu
22.04, 24.04 and 26.04 kernels, so on a host with a bonded uplink the
block can stop `bonding` from loading at the next boot. The guard has
neither problem, and is removed without a reboot.

## Usage

```
ktls-guard apply    [-log]          load, attach, and self-test
ktls-guard verify   [-heal] [-log]  exit non-zero if not in force
ktls-guard counters [-json]
ktls-guard detach
ktls-guard version
```

`apply` loads and attaches the new program, then proves it is in force with
a self-test: a `SOL_TLS` option on a plain TCP socket must fail with `EPERM`.
Without the guard, that call fails with `ENOPROTOOPT` and loads no module.
Only then does `apply` replace the pinned link. Tracing links cannot swap
programs, so the old and new links are both attached for a moment, and the
host is never without the guard during a re-apply. The counters carry over.
The self-test counts as `self_test`, not as a refusal.

`-log` writes a `trace_pipe` line per refusal. The line header names the
process and its pid.

The link and the counters are pinned under `/sys/fs/bpf/ktls-guard`. Neither
survives a reboot, so whatever installs this must run `apply` at boot.

## Kernels

Needs BPF trampolines: x86_64 from 5.5, arm64 from 6.0. The rig in
**Testing** has passed on these kernels, with and without
`lockdown=integrity` (what Secure Boot enforces), from an unprivileged user
with `tls` loaded, through each path in the table above:

| distribution | x86_64                    | arm64              |
|--------------|---------------------------|--------------------|
| Ubuntu 22.04 | 5.15.0-208, 6.8.0-149 HWE |                    |
| Ubuntu 24.04 | 6.8.0-155                 | 6.8.0-155          |
| Ubuntu 26.04 | 7.0.0-48                  |                    |
| Debian 13    | 6.12.117, 6.12.122        | 6.12.117, 6.12.122 |

## Files

- `bpf/ktls_guard.bpf.c` — the program. It needs no `vmlinux.h`.
- `guard.go` — load, attach, self-test, verify, counters, detach.
- `main.go` — the command line.
- `test/run.sh` — the rig, run on the machine's kernel.
- `test/qemu.sh`, `test/guest.sh` — run the rig on another kernel.
- `test/ulptest.c`, `test/uringtest.c`, `test/sockcalltest.c` — the probes
  the rig runs.
- `.github/workflows/ci.yml` — build, unit tests, and the rig on Ubicloud
  runners (Ubuntu 22.04, 24.04, 26.04, and arm64).
- `.github/workflows/release.yml` — build and publish on a tag.

## Build

```sh
make           # compile the BPF object, then the binary that embeds it
make test      # go vet, unit tests, and the rig (needs root and the tls module)
```

The object is a build artifact, not a committed file, so what ships always
comes from the source in the same commit. `go build` alone fails until `make`
has built the object. The unit tests check that the object's program, map
layout, and variables match what the loader expects.

## Releases and the consumption contract

Tag a version to publish:

```sh
git tag -a v0.1.0 -m "ktls-guard v0.1.0" && git push origin v0.1.0
```

`release.yml` runs goreleaser, which attaches these to the GitHub release:

```
https://github.com/ubicloud/ktls-guard/releases/download/v0.1.0/ktls-guard_Linux_x86_64.tar.gz
https://github.com/ubicloud/ktls-guard/releases/download/v0.1.0/ktls-guard_Linux_arm64.tar.gz
https://github.com/ubicloud/ktls-guard/releases/download/v0.1.0/checksums.txt
```

Each archive holds the `ktls-guard` binary. The Ubicloud host provisioner
(`KtlsGuardSetup` in rhizome) pins `VERSION` and the SHA-256 of each archive
from `checksums.txt`. Bumping `VERSION` and the digests rolls a new binary
onto hosts. A release is immutable per tag, so a rollback is a repin of the
previous tag.

### Reproducible builds

The same tag gives the same bytes on any build host, x86_64 or arm64:

- `go.mod` pins the Go toolchain, and the release uses an exact goreleaser
  version.
- The BPF object is built with `-target bpf` and the `asm/` headers in
  `bpf/include`, so it does not use the build host's architecture headers.
  Source paths in the debug info are relative.
- goreleaser builds with `-trimpath`, sets file times from the commit, and
  sets archive owner, group, and modes to fixed values.

After it publishes a release, `release.yml` builds the tag again on an
x86_64 and an arm64 runner and compares each `checksums.txt` with the
published one. To check a release yourself, with Go and clang-18 installed:

```sh
git checkout v0.1.0
go run github.com/goreleaser/goreleaser/v2@v2.20.6 release --clean --skip=publish,announce
gh release download v0.1.0 -p checksums.txt -O - | diff - dist/checksums.txt
```

## Testing

`test/run.sh` runs the first steps of a kTLS exploit as uid 65534: it sets
`TCP_ULP` "tls" and `TLS_TX` through each setsockopt path. It does this:

- without the guard
- with it
- after a re-apply
- after detach

It needs root, the `tls` module loaded, and the probes from `make -C test`:

| probe          | path                  | built                                        |
|----------------|-----------------------|----------------------------------------------|
| `ulptest`      | native syscall        | everywhere                                   |
| `ulptest32`    | 32-bit compat syscall | x86_64, with `gcc-multilib`                  |
| `sockcalltest` | `socketcall()`        | x86_64, freestanding, no `gcc-multilib`      |
| `uringtest`    | io_uring              | everywhere; reports "unsupported" before 6.7 |

```sh
make && make -C test && sudo modprobe tls && sudo ./test/run.sh
```

`test/qemu.sh VMLINUZ TLS_KO [CMDLINE]` runs the same script on another
kernel. It boots the kernel under QEMU (KVM if available, otherwise TCG,
which takes seconds) with an initramfs that holds the binary, the probes,
and that kernel's uncompressed `tls.ko`. Take the kernel and module from the
distribution's packages: `linux-image-unsigned` and `linux-modules` on
Ubuntu, `linux-image-*-unsigned` on Debian. Pass `lockdown=integrity` in
CMDLINE to run as Secure Boot does.

For an arm64 kernel, set `ARCH=arm64` and point `GUARD`, `PROBES` and
`BUSYBOX` at arm64 builds: `GOARCH=arm64 go build`, `aarch64-linux-gnu-gcc
-static` for the probes, and `arm-linux-gnueabihf-gcc -static` for the
32-bit probe. On Ubuntu, `gcc-multilib` conflicts with those cross
compilers, so build the x86 32-bit probe first.
