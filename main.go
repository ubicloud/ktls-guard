// Command ktls-guard refuses kernel TLS (kTLS) to every process on a host:
// an eBPF program returns EPERM for setsockopt(SOL_TCP, TCP_ULP) and for
// every SOL_TLS option. It is the mitigation for page-cache-write bugs in
// kTLS (CVE-2026-145930) on kernels that are not patched yet.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// version is set at release build time.
var version = "dev"

const usage = `usage: ktls-guard <command> [flags]

commands:
  apply     load, attach, and self-test the guard
  verify    report drift; with -heal, re-apply when drifted
  counters  print refusal counters
  detach    remove the attachment and pinned state
  version   print the version

flags:
  -log      log each refusal to trace_pipe (apply, verify -heal)
  -heal     re-apply when verify finds drift
  -json     print counters as JSON
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ktls-guard:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("expected a command")
	}
	command := args[0]

	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	logDenials := fs.Bool("log", false, "log each refusal to trace_pipe")
	heal := fs.Bool("heal", false, "re-apply when verify finds drift")
	asJSON := fs.Bool("json", false, "print counters as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch command {
	case "apply":
		return Apply(*logDenials)
	case "verify":
		return verify(*heal, *logDenials)
	case "counters":
		counters, err := Counters()
		if err != nil {
			return err
		}
		if *asJSON {
			out, err := json.Marshal(counters)
			if err != nil {
				return err
			}
			fmt.Println(string(out))
			return nil
		}
		fmt.Println(formatCounters(counters))
		return nil
	case "detach":
		return Detach()
	case "version":
		fmt.Println(version)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", command)
	}
}

func formatCounters(counters map[string]uint64) string {
	parts := make([]string, 0, len(CounterNames))
	for _, name := range CounterNames {
		parts = append(parts, fmt.Sprintf("%s=%d", name, counters[name]))
	}
	return strings.Join(parts, " ")
}

// verify exits non-zero on drift, so a unit or timer driving it fails
// visibly even when -heal repaired the guard.
func verify(heal, logDenials bool) error {
	drift, err := Drift()
	if err != nil {
		return err
	}
	if drift == "" {
		if counters, err := Counters(); err == nil {
			fmt.Println(formatCounters(counters))
		}
		return nil
	}
	fmt.Printf("drifted: %s\n", drift)
	if heal {
		if err := Apply(logDenials); err != nil {
			return err
		}
		fmt.Println("re-applied")
	}
	return fmt.Errorf("drift detected")
}
