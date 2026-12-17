#!/bin/sh
# Runs the first steps of a kTLS exploit as an unprivileged user (uid
# 65534), with and without the kTLS guard, and checks that the guard
# refuses them. Needs root, the tls module loaded, no guard attached, and
# the ktls-guard binary and the probes from "make" in this directory.
# Used by guest.sh inside the QEMU rig, and directly by CI.
#
#   sudo test/run.sh
# A 32-bit probe is skipped when it was not built.
set -u
DIR=$(cd "$(dirname "$0")" && pwd)
export PATH="$DIR:$DIR/..:$PATH"

# Never leave the guard on the machine running the test.
trap "ktls-guard detach 2>/dev/null" EXIT

FAIL=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "PASS: $1 ($3)"; else echo "FAIL: $1: want '$2', got '$3'"; FAIL=1; fi
}
# Without the guard, the "tls" upper layer must attach. TLS_TX can still
# fail where AES-GCM is a module the rig cannot load (Debian), so only a
# refusal fails it.
reachable() { # name actual
  case "$2" in
  "ulp=ok tx=EPERM") echo "FAIL: $1: TLS_TX refused ($2)"; FAIL=1 ;;
  "ulp=ok tx="*) echo "PASS: $1 ($2)" ;;
  *) echo "FAIL: $1: want 'ulp=ok', got '$2'"; FAIL=1 ;;
  esac
}

echo "kernel: $(cat /proc/sys/kernel/osrelease) lockdown: $(cat /sys/kernel/security/lockdown 2>/dev/null)"
grep -q "^tls " /proc/modules || { echo "the tls module is not loaded"; exit 1; }

reachable "no guard, 64-bit" "$(ulptest 65534)"
HAVE32=
if [ -x "$DIR/ulptest32" ]; then
  HAVE32=1
  reachable "no guard, 32-bit" "$(ulptest32 65534)"
fi
HAVESC=
if [ -x "$DIR/sockcalltest" ]; then
  HAVESC=1
  reachable "no guard, socketcall" "$(sockcalltest 65534)"
fi
# io_uring setsockopt appeared in 6.7; older kernels print "unsupported".
URING=$(uringtest 65534)
echo "INFO: io_uring without guard: $URING"

ktls-guard verify >/dev/null 2>&1 && check "verify before apply" fail ok
ktls-guard apply -log || echo "apply failed"
check "verify after apply" ok "$(ktls-guard verify >/dev/null 2>&1 && echo ok)"

check "guard, 64-bit unprivileged" "ulp=EPERM tx=EPERM" "$(ulptest 65534)"
[ -n "$HAVE32" ] && check "guard, 32-bit unprivileged" "ulp=EPERM tx=EPERM" "$(ulptest32 65534)"
[ -n "$HAVESC" ] && check "guard, socketcall" "ulp=EPERM tx=EPERM" "$(sockcalltest 65534)"
check "guard, 64-bit root" "ulp=EPERM tx=EPERM" "$(ulptest)"
if [ "$URING" = "ulp=ok" ]; then
  check "guard, io_uring" "ulp=EPERM" "$(uringtest 65534)"
fi
ktls-guard counters
EXPECT_ULP=2
[ -n "$HAVE32" ] && EXPECT_ULP=$((EXPECT_ULP + 1))
[ -n "$HAVESC" ] && EXPECT_ULP=$((EXPECT_ULP + 1))
[ "$URING" = "ulp=ok" ] && EXPECT_ULP=$((EXPECT_ULP + 1))

# Re-apply keeps the guard in force and carries the counters over.
ktls-guard apply || echo "re-apply failed"
check "verify after re-apply" ok "$(ktls-guard verify >/dev/null 2>&1 && echo ok)"
check "counters kept" "denied_ulp=$EXPECT_ULP" "$(ktls-guard counters | grep -o 'denied_ulp=[0-9]*')"
check "guard after re-apply" "ulp=EPERM tx=EPERM" "$(ulptest 65534)"

if grep -q "ktls_guard: refused" /sys/kernel/tracing/trace 2>/dev/null ||
  grep -q "ktls_guard: refused" /sys/kernel/debug/tracing/trace 2>/dev/null; then
  echo "PASS: refusals logged"
else
  echo "INFO: no trace log seen"
fi

ktls-guard detach
check "verify after detach" fail "$(ktls-guard verify >/dev/null 2>&1 && echo ok || echo fail)"
reachable "detached, 64-bit" "$(ulptest 65534)"

if [ "$FAIL" = 0 ]; then echo "KTLS GUARD RESULT: pass"; else echo "KTLS GUARD RESULT: fail"; exit 1; fi
