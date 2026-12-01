# Building Solo5 and running Solo5-based unikernels

As Solo5 is essentially a piece of "middleware" interfacing unikernel-style
applications with their host systems, it is not an end-developer product as
such.

To get started as a developer with Solo5, please refer primarily to the
instructions provided by unikernel project you intend to develop applications
with:

- MirageOS: https://mirage.io/wiki/install
- IncludeOS: http://www.includeos.org/get-started.html

That said, this document provides general information -- not specific to any
unikernel -- about building Solo5, and running Solo5-based unikernels.

## Building Solo5

Solo5 itself has the following build dependencies:

* a 64-bit Linux, FreeBSD, OpenBSD, DragonFly or macOS system (see also
  [Supported targets](#supported-targets) for further requirements),
* a C11 compiler; recent versions of GCC and clang are supported,
* GNU make,
* full host system headers (on Linux, kernel headers are not always installed
  by default),
* on Linux only, pkg-config and libseccomp >= 2.3.3 are required,
* on macOS only, an ELF-capable linker and objcopy: `brew install lld llvm`.
  Apple's own Clang can emit the ELF objects a unikernel is built from, but
  `ld64` cannot link them. `configure.sh` finds Homebrew's keg-only `lld` and
  `llvm` by itself.

To build Solo5, run:

```sh
./configure.sh
make # gmake on BSD systems
```

This will build all _targets_ and _tenders_ supported by the _host_ system and
generate Solo5 _toolchain_ wrappers in `toolchain/bin`.

To install Solo5 system-wide (or in an alternate location specified by
`./configure.sh --prefix=PREFIX` you can use `make install`.

As of Solo5 0.7.0, experimental support is provided for producing a Solo5
_toolchain_ which can cross-compile _targets_ (bindings) to a different
architecture than that of the _host_ system. This is yet to be fully
documented; in the mean time see `./configure.sh --help` and the top-level
GNUmakefile for other `install-*` targets useful for such a setup.

To run the built-in self-tests (requires `bash` and `coreutils`):

```sh
tests/setup-tests.sh # As root, sets up `tap100` for networking
tests/run-tests.sh   # Root required to run network tests
```

## Supported targets

Supported _targets_, host operating systems/hypervisors and processor
architectures:

Production:

* _hvt_: Linux/KVM, using `solo5-hvt` as a _tender_, on the x86\_64
  architecture.
* _hvt_: FreeBSD vmm, using `solo5-hvt` as a _tender_, on the x86\_64
  architecture.  FreeBSD 11.4 or later is required, FreeBSD 12 or later is
  recommended for `capsicum(4)` support.
* _hvt_: Linux/KVM, using `solo5-hvt` as a _tender_, on the aarch64
  architecture.  You will need hardware capable of running a recent (v4.14+)
  64-bit mainline kernel and a 64-bit Linux distribution.

Experimental:

* _hvt_: OpenBSD vmm, using `solo5-hvt` as a _tender_, on the x86\_64
  architecture.  OpenBSD 6.4 or later is required, 6.7 or later is recommended
  for full W^X support.
* _hvt_: DragonFly nvmm, using `solo5-hvt` as a _tender_, on the x86\_64
  architecture.  DragonFly 6.4 or later is recommended.
* _hvt_: macOS Hypervisor.framework, using `solo5-hvt` as a _tender_, on the
  aarch64 (Apple silicon) architecture. macOS 26 or later is required. See
  "[_hvt_: Running on macOS](#hvt-running-on-macos)" below.
* _spt_: Linux systems on the x86\_64, ppc64le, aarch64 and riscv64
  architectures, using `solo5-spt` as a _tender_. A Linux distribution with
  libseccomp >= 2.3.3 is required, or >= 2.5.0 on riscv64.
* _muen_: The [Muen Separation Kernel](https://muen.sk/), on the x86\_64
  architecture. Muen commit `f10bd6b` or later is required.

Limited:

* _virtio_: Any hypervisor which virtualizes an x86\_64 system with virtio
  devices (e.g.  Linux/KVM with QEMU as a monitor, Google Compute Engine). See
  below under "_virtio_: Limitations" for details.
* _xen_: Xen hypervisor 4.10 or later on x86\_64 only, using the PVHv2 domU
  ABIs. The _xen_ bindings are not a full Solo5 target; they exist for the
  purpose of providing low-level bootstrap code to MirageOS and do not provide
  any network or block I/O functionality.

# Building a unikernel

Solo5 can be installed via [`opam`](https://opam.ocaml.org) and provides a
_toolchain_ which can be used to compile a simple program as a unikernel.

```sh
$ opam install solo5
$ eval $(opam env)
$ cat >main.c <<EOF
#include <solo5.h>
int solo5_app_main(const struct solo5_start_info *info) {
  return 0;
}
EOF
$ export ARCH=x86_64 # can be changed to aarch64
$ $ARCH-solo5-none-static-cc -c main.c -o main.o
$ cat >manifest.json <<EOF
{
  "type": "solo5.manifest",
  "version": 1,
  "devices": []
}
EOF
$ solo5-elftool gen-manifest manifest.json manifest.c
$ $ARCH-solo5-none-static-cc -c manifest.c -o manifest.o
$ $ARCH-solo5-none-static-ld -z solo5-abi=hvt manifest.o main.o -o main.hvt
$ solo5-hvt main.hvt
            |      ___|
  __|  _ \  |  _ \ __ \
\__ \ (   | | (   |  ) |
____/\___/ _|\___/____/
Solo5: Bindings version v0.7.5
Solo5: Memory map: 512 MB addressable:
Solo5:   reserved @ (0x0 - 0xfffff)
Solo5:       text @ (0x100000 - 0x103fff)
Solo5:     rodata @ (0x104000 - 0x105fff)
Solo5:       data @ (0x106000 - 0x10afff)
Solo5:       heap >= 0x10b000 < stack < 0x20000000
Solo5: solo5_exit(0) called
```

# Running Solo5-based unikernels

Solo5 itself does not provide a high-level mangement or orchestration layer for
unikernels -- this is intended to be provided by separate downstream projects.
If you are coming from Linux containers you can think of Solo5 as conceptually
occupying the same space in the stack as, for example, `runc`.

If you are looking for a high-level stack for deploying unikernels, one such
project is [Albatross](https://github.com/hannesm/albatross).

## Setting up

The following examples use the standalone
[test\_net](../tests/test_net/test_net.c) unikernel which is
built as part of the normal Solo5 build process.

`test_net` is a minimalist network test which will respond only to ARP
and ICMP echo requests sent to the hard-coded IP address of `10.0.0.2`. It
accepts two possible command line arguments: Either `verbose` for verbose
operation or `limit` to terminate after having sent 100,000 ICMP echo replies.

By convention, we will use the `tap100` interface to talk to the unikernel.

To set up the `tap100` interface on Linux, run (as root):

```sh
ip tuntap add tap100 mode tap
ip addr add 10.0.0.1/24 dev tap100
ip link set dev tap100 up
```

To set up vmm and the `tap100` interface on FreeBSD, run (as root):

```sh
kldload vmm
kldload if_tap
sysctl -w net.link.tap.up_on_open=1
ifconfig tap100 create 10.0.0.1/24 link0
```

To set up vmm and the `tap100` interface on OpenBSD, run (as root):

```sh
cd /dev
./MAKEDEV tap100
ifconfig tap100 inet 10.0.0.1 netmask 255.255.255.0
```

In case your unikernel needs to access internet (which is not the case in this
example), you may need to add "ip forwarding" and a NAT to your host system.

## _hvt_: Running on Linux, FreeBSD, OpenBSD and DragonFly with hardware virtualization

The _hvt_ ("hardware virtualized tender") target supports Linux, FreeBSD,
OpenBSD and DragonFly systems and uses hardware virtualization to isolate the guest
unikernel.

On Linux, the `solo5-hvt` _tender_ only requires access to `/dev/kvm` and
`/dev/net/tun`, and thus does NOT need to run as `root` provided your have
granted the user in question the correct permissions. Most recent Linux
distributions provide a `kvm` group for this purpose, and `/dev/net/tun` is
normally world-writable.

On FreeBSD, `root` privileges are currently required to run the `solo5-hvt`
_tender_ in order to access the `vmm` APIs.

On OpenBSD, the `solo5-hvt` _tender_ must be started as `root`, however it will
drop privileges to the standard `_vmd` user and further use `pledge(2)` to
lower its privileges.

On DragonFly, the `solo5-hvt` _tender_ only requires `nvmm` group membership.

To launch the unikernel, in `tests/test_net/` run:

```sh
../../tenders/hvt/solo5-hvt --mem=2 --net:service0=tap100 -- test_net.hvt verbose
```

Use `^C` to terminate the unikernel.

The option `--mem=2` requests that 2 MB of host memory be allocated, but not
committed, to the unikernel. If it is not specified, a default of of 512 MB is
used.

The option `--net:service0=tap100` requests that the _tender_ attach the network
device with the logical name `service0`, declared in the unikernel's
[application manifest](architecture.md#application-manifest), to the host's TAP
interface named `tap100`.

All devices declared by the unikernel _must_ be attached for it to be allowed
to run. To query a unikernel's _application manifest_ from an existing binary,
you can use `solo5-elftool`:

```sh
../../elftool/solo5-elftool query-manifest test_net.hvt
```

## _hvt_: Running on macOS

On Apple silicon Macs running macOS 26 or later, `solo5-hvt` uses
Hypervisor.framework. It runs the same aarch64 `.hvt` binaries as Linux/KVM,
including ones linked on Linux.

**No root is needed.** Hypervisor.framework only requires the tender to be
code signed with the `com.apple.security.hypervisor` entitlement. The build
ad-hoc signs `solo5-hvt` with it, and `make install` signs the installed copy
again. A binary that lost its signature (for example after `strip`) fails to
create a VM with a message saying how to re-sign it:

```sh
codesign --force --sign - --entitlements tenders/hvt/solo5-hvt.entitlements solo5-hvt
```

Set `SOLO5_HVT_READONLY_BLOCK` to an attached block device's manifest name
to open the device read-only on macOS. Keep its backing file immutable while
the guest runs. For a host-page-aligned regular file that fits alongside the
kernel and its user memory grants, HVF offers the guest a read/execute view
through `HVT_FEATURE_BLOCK_VIEW`. The view counts toward `--mem` and sits
above the ordinary RAM accepted by hypercalls. Unsupported file layouts
continue to serve reads through the block interface.

**Isolation.** On macOS 26 and later, the tender selects a 16 KiB stage-2 granule
when every ELF LOAD segment requests at least 16 KiB alignment and HVF
supports it. Images with 4 KiB segments use a 4 KiB granule. Each segment
gets its own permissions. Code is execute-only, read-only data is read-only, and writable
data is never executable. Memory that is no ELF segment (the heap and stack)
is not executable either. The one exception is user memory the unikernel
declares in its manifest (`USER_MEMORY`, see
[architecture.md](architecture.md)), which is mapped readable, writable and
executable for the programs the unikernel runs. This is stricter than on
Linux/KVM, where guest X/NX is not enforced. Before running the guest, the tender drops privileges
with a deny-all `sandbox(7)` profile: it cannot open or create files, exec,
fork, use the network or create new file descriptors; only the block and
network devices it was given keep working.

**Networking.** macOS has no tap device. Use `solo5-vmnet`, installed next to
`solo5-hvt`, which attaches the unikernel to a vmnet(3) network (NAT to the
outside world, with DHCP and DNS from macOS; no root needed) and runs the
tender for you:

```sh
solo5-vmnet -- solo5-hvt --mem=128 -- unikernel.hvt
```

`solo5-vmnet` adds `--net:service=@3`, `--net-mac:service=...` and
`--net-mtu:service=...` to the tender's command line; use `--net=NAME` if the
unikernel's network device is not called `service`. Every frame the guest
sends goes through `solo5-vmnet`, which can restrict where it may go:

```sh
# Only DHCP, DNS to the vmnet gateway, and HTTPS to 203.0.113.0/24.
solo5-vmnet --allow=203.0.113.0/24:443 -- solo5-hvt -- unikernel.hvt
```

A rule is `A.B.C.D[/PREFIX][:PORT]` with `PREFIX` in 0–32 and `PORT` in
1–65535. Numbers are plain decimal digits; whitespace, signs, empty fields and
trailing characters are rejected rather than ignored. Without `:PORT` a rule
matches every protocol to the CIDR; with it, only TCP/UDP traffic to that
destination port matches. Even when rules are present, ARP, DHCP client
traffic (UDP source 68 to destination 67, both the initial limited broadcast
and unicast renewal) and UDP DNS to the vmnet gateway's resolver are allowed.
A limited broadcast (255.255.255.255) is not exempt by itself: other traffic
to it needs a matching rule. Later IPv4 fragments carry no transport header,
so a port-specific rule drops them.

Other options: `--mode=host` (host-only network, no NAT), `--isolate` (no
traffic with other vmnet guests) and `--verbose` (log dropped packets).

**Reusable network identities.** By default, `solo5-vmnet` keeps eight
persistent interface UUID/MAC pairs per user and network mode (shared or
host). They live in `~/Library/Caches/solo5-vmnet`, with private permissions.
Each launch exclusively locks a free slot and asks vmnet to reuse its saved
identity. Fresh applications still boot from scratch; no guest memory, keys,
disks or application state is cached. Repeated development/CI boots therefore
reuse a bounded set of DHCP identities instead of exhausting the host DHCP
pool with a new MAC on every launch.

If every slot is busy, the launcher waits for one; it does not grow the pool.
Normal exit waits for vmnet interface teardown before releasing the slot.
Locks are also released by the OS if the launcher crashes. A refused identity
reuse, unexpected MAC change or corrupt state is an explicit error, never a
silent fallback to fresh identities. Retaining a MAC does not guarantee the
same IPv4 address: guests still obtain their address through DHCP. Existing
leases from older launchers remain until they expire.

Use `--pool-size=N` (1–32) to set the concurrency bound, and `--pool-dir=DIR`
to override the state location. The corresponding environment defaults are
`SOLO5_VMNET_POOL_SIZE` and `SOLO5_VMNET_POOL_DIR`. The directory's parent must
exist; the directory is created with mode 0700 and must be owned by the current
user. Keep one persistent directory shared across that user's test checkouts
and use the same pool size across workers. Per-job temporary directories
defeat cross-job identity reuse. Filesystem locks must work locally; this
pool is intended for a single Mac, not a shared network filesystem. Removing
pool state discards identities and can recreate DHCP churn, so do not clear it
as routine build cleanup. `--verbose` reports the selected slot and whether
its identity was reused.

The egress parser and filter live in `tenders/vmnet/policy.h` and are
portable. On any host, including Linux, run
`make -C tests/vmnet_policy check` to test malformed rules, IPv4 framing and
fragments, DHCP and unrelated broadcasts against the same code the launcher
uses. Full launcher, code-signing and real-vmnet checks still require macOS.

On macOS, validate allocation, backpressure, reuse, corruption handling and
crash recovery with `python3 tests/vmnet_pool/test_pool.py` after `make`.
The tests use real vmnet interfaces and disposable stand-in tenders; the
launcher must retain its virtualization entitlement.
For a DHCP-enabled Mirage image that logs `Lease obtained! IP: ADDRESS` and
requires no boot arguments, run
`python3 tests/vmnet_pool/test_dhcp.py --image /path/to/unikernel.hvt`.
This boots the actual image twelve times, checks that one identity was used,
and independently checks that macOS has one DHCP lease for its MAC. The test
uses a disposable pool and requires read access to `/var/db/dhcpd_leases`.

Alternatively, pass any AF_UNIX datagram socket carrying one Ethernet frame
per datagram with `--net:NAME=@FD`, and its MTU with `--net-mtu:NAME=MTU`.
Raise `SO_SNDBUF` and `SO_RCVBUF` on both ends: on macOS the largest datagram
is bounded by the send buffer, which is 2 KiB by default.

**Limits and reporting.** `--cpu-limit=SECONDS` stops the guest after that
much CPU time, and `--exit-report=FD` writes one JSON line to `FD` on exit
saying whether the guest exited (and with which status), aborted, or was
stopped by the tender, and why:

```sh
solo5-hvt --mem=64 --cpu-limit=30 --exit-report=3 -- unikernel.hvt 3>report.json
```

**Time.** The guest's cycle counter (`cntvct_el0`) runs at 24 MHz on Apple
silicon, and is reported to the guest as such.

**Randomness.** Apple silicon has no RNG instruction, and a 24 MHz counter
is a poor source of timing jitter, so the tender gives guests random bytes
from the host: `solo5_random()` is served from `arc4random_buf()` (from
`getrandom()` on Linux), which keeps working inside the sandbox. The tender
advertises this with the `HVT_FEATURE_RANDOM` boot-info bit, and a guest
uses it only when that bit is set. A guest built against these headers
therefore still runs on a tender without the feature, where
`solo5_random()` returns `SOLO5_R_EUNSPEC` and the guest uses its own
entropy sources. `--no-random` makes the tender behave like one without the
feature.

The test suite runs unprivileged on macOS: the network tests use
`tests/netpeer`, which plays the host's side of a socketpair instead of a tap
interface, so `tests/setup-tests.sh` is not needed.

## _spt_: Running on Linux with a strict seccomp sandbox

The _spt_ ("sandboxed process tender") target currently supports Linux systems
only, and uses a _strict_ (minimal whitelist) seccomp sandbox to isolate the
guest unikernel, which runs as a user process on the host.

The `solo5-spt` _tender_ does not require any special privileges to run.

To launch the unikernel, in `tests/test_net/` run:

```sh
../../tenders/spt/solo5-spt --mem=2 --net:service0=tap100 -- test_net.spt verbose
```

Use `^C` to terminate the unikernel.

The `solo5-spt` _tender_ has the same common options as `solo5-hvt`. Refer to
the hvt example in the previous section for a brief description.

## _virtio_: Running with KVM/QEMU on Linux, or bhyve on FreeBSD

The [solo5-virtio-run](../scripts/virtio-run/solo5-virtio-run.sh) script
provides a wrapper to correctly launch `qemu-system-x86_64` or `bhyve` on the
host system.  Using it is not required; by default it will print the commands
used to setup and launch the guest VM. You can run these manually if desired.

To launch the unikernel, in `tests/test_net/` run:

```sh
../../scripts/virtio-run/solo5-virtio-run.sh -n tap100 -- test_net.virtio verbose
```

Use `^C` to terminate the unikernel.

## _virtio_: Running on other hypervisors

The _virtio_ target produces a unikernel that uses the multiboot
protocol for booting. If your hypervisor can boot a multiboot-compliant
kernel directly then this is the preferred method.

If your hypervisor requires a full disk image to boot, you can use the
[solo5-virtio-mkimage](../scripts/virtio-mkimage/solo5-virtio-mkimage.sh) tool
to build one.

`solo5-virtio-mkimage` supports the following image formats:

* `raw`: A raw disk image, written out as a sparse file.
* `tar`: A disk image suitable for [uploading to](https://cloud.google.com/compute/docs/tutorials/building-images#publishingimage) Google Compute Engine.

Note that `solo5-virtio-mkimage` has a fairly specific set of requirements on
the host system, and in general runs only on Linux distributions with
non-broken `syslinux` packages available. For this reason, the script has
built-in support for running as a Docker container using the `-d` option.

For example, to produce a raw disk image containing
the [test\_hello](../tests/test_hello/test_hello.c) unikernel and supply a kernel command line of "Hello, Solo5!", in `tests/test_hello` run:

```sh
../../scripts/virtio-mkimage/solo5-virtio-mkimage.sh -d -f raw test_hello.img test_hello.virtio "Hello, Solo5!"
```

A QEMU command line suitable for booting this image is:

```sh
qemu-system-x86_64 -machine q35 -display none -serial stdio -drive file=test_hello.img,if=virtio,format=raw
```

Use `^C` to terminate the unikernel.

## _virtio_: Limitations

The _virtio_ target was the initial target supported by Solo5 -- while we are
keeping it around as it is useful to some users, it is essentially a
"compatibility layer" providing the Solo5 interface atop "legacy" full-system
virtualization. As the goals of Solo5 have since evolved, we do not expect to
devote a substantial amount of time to the further development of _virtio_.

Therefore, we recommend that new deployments use the _hvt_ or _spt_ target
instead.

As the _virtio_ bindings internally support only a single network and/or block
device, if multiple such devices are declared in the [application
manifest](architecture.md#application-manifest), only the first valid "acquire"
call of each device type will succeed. Conversely, if multiple such virtual
hardware devices are presented to the VM by the hypervisor, only the first
instance of each device type can be used by the unikernel.

The following virtual hardware devices are supported by the _virtio_ target:

* the serial console, fixed at COM1 and 115200 baud
* the KVM paravirtualized clock, if available
* a single virtio network device attached to the PCI bus
* a single virtio block device attached to the PCI bus

Note that _virtio_ does not support ACPI power-off. This can manifest itself in
delays shutting down Solo5 guests running on hypervisors which wait for the
guest to respond to ACPI power-off before performing a hard shutdown.

## _muen_: Running on the Muen Separation Kernel

The _muen_ target provides bindings to run Solo5-based unikernels as native
subjects on the [Muen Separation Kernel](https://muen.sk). Building systems
with Muen is outside of the scope of this guide, for details refer to this
in-depth [article](https://muen.sk/articles.html#mirageos-unikernels).

----

Next: [Debugging Solo5-based unikernels](debugging.md)
