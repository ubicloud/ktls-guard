package main

// Loading, attaching, and inspecting the program in bpf/ktls_guard.bpf.c.

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

//go:embed ktls_guard.bpf.o
var objectBytes []byte

const (
	// PinDir holds the pinned link and counters. Neither survives a
	// reboot, so the boot unit re-runs Apply.
	PinDir      = "/sys/fs/bpf/ktls-guard"
	linkPin     = PinDir + "/link"
	countersPin = PinDir + "/counters"

	// solTLS and selfTestOptname are the level and option SelfTest sets.
	// Without the guard, TCP answers ENOPROTOOPT for SOL_TLS on a socket
	// without the "tls" upper layer, and loads no module. The program
	// counts this option as self_test, not as a refusal.
	solTLS          = 282
	selfTestOptname = 0x6b746c73 // "ktls", SELF_TEST_OPTNAME in the C program
)

// CounterNames is indexed by enum ktls_counter in bpf/ktls_guard.bpf.c.
var CounterNames = []string{
	"denied_ulp",
	"denied_sol_tls",
	"self_test",
}

type objects struct {
	Prog     *ebpf.Program `ebpf:"ktls_guard"`
	Counters *ebpf.Map     `ebpf:"counters"`
}

func (o *objects) Close() {
	for _, c := range []interface{ Close() error }{o.Prog, o.Counters} {
		if c != nil {
			c.Close()
		}
	}
}

// Apply loads the program, attaches it, and proves it refuses setsockopt
// before it replaces the pinned link. The old link stays attached until
// the new one is pinned, so the host is never without the guard during a
// re-apply, and a bad object leaves the old guard in place. The counters
// map carries over when its layout matches.
func Apply(logDenials bool) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectBytes))
	if err != nil {
		return fmt.Errorf("load object: %w", err)
	}
	if logDenials {
		v, ok := spec.Variables["log_denials"]
		if !ok {
			return fmt.Errorf("object has no log_denials variable")
		}
		if err := v.Set(uint32(1)); err != nil {
			return fmt.Errorf("set log_denials: %w", err)
		}
	}

	opts := &ebpf.CollectionOptions{}
	if old, err := ebpf.LoadPinnedMap(countersPin, nil); err == nil {
		defer old.Close()
		if old.Type() == spec.Maps["counters"].Type &&
			old.MaxEntries() == spec.Maps["counters"].MaxEntries &&
			old.ValueSize() == spec.Maps["counters"].ValueSize {
			opts.MapReplacements = map[string]*ebpf.Map{"counters": old}
		}
	}

	var objs objects
	if err := spec.LoadAndAssign(&objs, opts); err != nil {
		return fmt.Errorf("load program: %w", err)
	}
	defer objs.Close()

	l, err := link.AttachTracing(link.TracingOptions{
		Program:    objs.Prog,
		AttachType: ebpf.AttachModifyReturn,
	})
	if err != nil {
		return fmt.Errorf("attach to security_socket_setsockopt: %w", err)
	}
	defer l.Close()

	if err := SelfTest(); err != nil {
		return fmt.Errorf("new attachment: %w", err)
	}

	if err := os.MkdirAll(PinDir, 0o700); err != nil {
		return err
	}
	// Tracing links cannot swap their program, so the new link goes in
	// beside the old one. Both refuse the same calls.
	if old, err := link.LoadPinnedLink(linkPin, nil); err == nil {
		old.Unpin()
		old.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		os.Remove(linkPin)
	}
	if err := l.Pin(linkPin); err != nil {
		return fmt.Errorf("pin link: %w", err)
	}
	if opts.MapReplacements == nil {
		os.Remove(countersPin)
		if err := objs.Counters.Pin(countersPin); err != nil {
			return fmt.Errorf("pin counters: %w", err)
		}
	}
	return nil
}

// SelfTest proves that a setsockopt the guard refuses fails with EPERM.
// It uses a SOL_TLS option on a plain TCP socket, which without the guard
// fails with ENOPROTOOPT and loads no module.
func SelfTest() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer unix.Close(fd)
	err = unix.SetsockoptInt(fd, solTLS, selfTestOptname, 0)
	switch {
	case errors.Is(err, unix.EPERM):
		return nil
	case err == nil:
		return fmt.Errorf("SOL_TLS setsockopt succeeded, the guard is not active")
	default:
		return fmt.Errorf("SOL_TLS setsockopt failed with %v instead of EPERM, the guard is not active", err)
	}
}

// Detach removes the pinned link and the counters, and returns once the
// guard is no longer in force. The kernel releases a link whose pin is
// removed only when the pin's inode is freed, after an RCU grace period,
// so it detaches the link first where the kernel can, and then waits.
func Detach() error {
	if l, err := link.LoadPinnedLink(linkPin, nil); err == nil {
		// Tracing links may not support BPF_LINK_DETACH; the wait below
		// covers those.
		l.Detach()
		l.Unpin()
		l.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		os.Remove(linkPin)
	}
	if err := os.RemoveAll(PinDir); err != nil {
		return fmt.Errorf("remove %s: %w", PinDir, err)
	}
	return waitGone(detachTimeout)
}

const detachTimeout = 10 * time.Second

// waitGone waits until SelfTest finds no guard in force. A guard that stays
// is held by a link outside PinDir, such as one another process holds open.
func waitGone(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if SelfTest() != nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("a guard is still in force %v after detach; another link holds it", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Drift reports why the guard is not in force, or "" when it is.
func Drift() (string, error) {
	l, err := link.LoadPinnedLink(linkPin, nil)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf("%s is missing", linkPin), nil
	} else if err != nil {
		return fmt.Sprintf("pinned link unusable: %v", err), nil
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil {
		return fmt.Sprintf("pinned link has no info: %v", err), nil
	}
	if info.Type != link.TracingType {
		return fmt.Sprintf("pinned link has type %v, not tracing", info.Type), nil
	}
	if _, err := os.Stat(countersPin); err != nil {
		return fmt.Sprintf("%s is missing", countersPin), nil
	}
	if err := SelfTest(); err != nil {
		return err.Error(), nil
	}
	return "", nil
}

// Counters sums the per-CPU counters by name.
func Counters() (map[string]uint64, error) {
	m, err := ebpf.LoadPinnedMap(countersPin, nil)
	if err != nil {
		return nil, fmt.Errorf("load counters: %w", err)
	}
	defer m.Close()

	out := make(map[string]uint64, len(CounterNames))
	for i, name := range CounterNames {
		var perCPU []uint64
		if err := m.Lookup(uint32(i), &perCPU); err != nil {
			return nil, fmt.Errorf("read counter %s: %w", name, err)
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		out[name] = total
	}
	return out, nil
}
