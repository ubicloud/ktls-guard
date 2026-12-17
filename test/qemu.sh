#!/bin/bash
# Boots a distribution kernel under QEMU and runs run.sh, through
# guest.sh, against the kTLS guard with the real tls module. Needs no KVM (TCG works, slowly).
#
#   test/qemu.sh VMLINUZ TLS_KO [EXTRA_CMDLINE]
#
# TLS_KO is the uncompressed tls.ko for that kernel. The ktls-guard binary
# and the probes must be built (make, and make -C test).
#
# For an arm64 kernel set ARCH=arm64, and point GUARD, PROBES (a
# directory with ulptest, uringtest, and optionally a 32-bit ARM ulptest32)
# and BUSYBOX at arm64 builds.
set -ueo pipefail

VMLINUZ=$1
TLS_KO=$2
EXTRA=${3:-}
cd "$(dirname "$0")/.."

ARCH=${ARCH:-x86_64}
GUARD=${GUARD:-ktls-guard}
PROBES=${PROBES:-test}
BUSYBOX=${BUSYBOX:-$(command -v busybox)}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK"/{bin,sbin,proc,sys,dev,tmp,lib}
cp "$BUSYBOX" "$WORK/bin/busybox"
for app in sh mount mkdir cat echo grep insmod poweroff sleep dmesg ip dirname pwd; do
  ln -s busybox "$WORK/bin/$app"
done
mkdir -p "$WORK/bin/ktls"
cp "$GUARD" "$WORK/bin/ktls-guard"
cp test/run.sh "$PROBES/ulptest" "$PROBES/uringtest" "$WORK/bin/ktls/"
[ -x "$PROBES/ulptest32" ] && cp "$PROBES/ulptest32" "$WORK/bin/ktls/"
[ -x "$PROBES/sockcalltest" ] && cp "$PROBES/sockcalltest" "$WORK/bin/ktls/"
cp "$TLS_KO" "$WORK/lib/tls.ko"
cp test/guest.sh "$WORK/init"
chmod +x "$WORK/init"
(cd "$WORK" && find . | cpio -o -H newc --quiet | gzip -1) > "$WORK.cpio.gz"

if [ "$ARCH" = arm64 ]; then
  QEMU=(qemu-system-aarch64 -M virt -cpu max -accel tcg)
  CONSOLE=ttyAMA0
else
  ACCEL=tcg
  [ -w /dev/kvm ] && ACCEL=kvm
  QEMU=(qemu-system-x86_64 -accel "$ACCEL")
  CONSOLE=ttyS0
fi
timeout 900 "${QEMU[@]}" -m 1024 -smp 2 -nographic -no-reboot \
  -kernel "$VMLINUZ" -initrd "$WORK.cpio.gz" \
  -append "console=$CONSOLE panic=-1 quiet $EXTRA" | tee "$WORK.log"
rm -f "$WORK.cpio.gz"
grep -q "^KTLS GUARD RESULT: pass" "$WORK.log"
