package main

import (
	"bytes"
	"testing"

	"github.com/cilium/ebpf"
)

// The C program indexes its counter array by enum ktls_counter, so a name
// list that drifts from the map size mislabels every counter after the gap.
func TestCounterNamesMatchObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectBytes))
	if err != nil {
		t.Fatalf("load embedded object: %v", err)
	}
	m, ok := spec.Maps["counters"]
	if !ok {
		t.Fatal("embedded object has no counters map")
	}
	if int(m.MaxEntries) != len(CounterNames) {
		t.Errorf("counters map holds %d entries, CounterNames has %d", m.MaxEntries, len(CounterNames))
	}
	if m.Type != ebpf.PerCPUArray || m.KeySize != 4 || m.ValueSize != 8 {
		t.Errorf("counters map is %v with %d/%d byte key/value, Counters reads a per-CPU u32 to u64 array", m.Type, m.KeySize, m.ValueSize)
	}
}

// Apply attaches by section name, and sets log_denials before load.
func TestObjectShape(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectBytes))
	if err != nil {
		t.Fatalf("load embedded object: %v", err)
	}
	p, ok := spec.Programs["ktls_guard"]
	if !ok {
		t.Fatal("embedded object has no ktls_guard program")
	}
	if p.Type != ebpf.Tracing || p.AttachType != ebpf.AttachModifyReturn || p.AttachTo != "security_socket_setsockopt" {
		t.Errorf("ktls_guard is %v/%v on %q, want fmod_ret on security_socket_setsockopt", p.Type, p.AttachType, p.AttachTo)
	}
	if _, ok := spec.Variables["log_denials"]; !ok {
		t.Error("embedded object has no log_denials variable")
	}
}
