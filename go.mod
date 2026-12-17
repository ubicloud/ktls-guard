module github.com/ubicloud/ktls-guard

go 1.25.0

// Pinned so every build, local or CI, uses the same compiler, which a
// reproducible release needs.
toolchain go1.25.14

require (
	github.com/cilium/ebpf v0.22.0
	golang.org/x/sys v0.47.0
)
