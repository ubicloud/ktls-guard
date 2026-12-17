#!/bin/sh
# /init inside the test VM that qemu.sh boots: mounts what run.sh needs,
# loads the tls module as a host that loads it on its own would, runs
# run.sh, and powers off.
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t bpf bpf /sys/fs/bpf
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
ip link set lo up
insmod /lib/tls.ko || echo "insmod tls failed"
/bin/ktls/run.sh
poweroff -f
