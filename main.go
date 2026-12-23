// netforge is a single-binary network and security toolkit: load/resilience
// testing, X.509 certificate generation, TLS server inspection, everyday
// cryptography, and read-only network diagnostics.
//
// The stress-testing commands are for infrastructure you own or are explicitly
// authorized to test. They require the -i-am-authorized flag and use your real
// source address — no spoofing.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/devarashs/netforge/internal/certtool"
	"github.com/devarashs/netforge/internal/cli"
	"github.com/devarashs/netforge/internal/cryptotool"
	"github.com/devarashs/netforge/internal/nettool"
	"github.com/devarashs/netforge/internal/stress"
	"github.com/devarashs/netforge/internal/tlstool"
)

// Build metadata, injected at link time via -ldflags "-X main.version=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// versionInfo prefers the values stamped in at link time (release builds) and
// falls back to Go's module build info, so a binary produced by
// `go install ...@v0.1.1` still reports its real version, commit and date.
func versionInfo() (v, c, d string) {
	v, c, d = version, commit, date
	if v != "dev" {
		return v, c, d
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return v, c, d
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) >= 7 {
				c = s.Value[:7]
			} else if s.Value != "" {
				c = s.Value
			}
		case "vcs.time":
			d = s.Value
		}
	}
	return v, c, d
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			v, c, d := versionInfo()
			fmt.Printf("netforge %s (commit %s, built %s)\n", v, c, d)
			return
		}
	}

	root := &cli.Command{
		Name:  "netforge",
		Short: "network & security toolkit",
		Long:  "netforge — stress testing, certificates, TLS inspection, cryptography, and network diagnostics.\nRun 'netforge version' to print build information.",
		Sub: []*cli.Command{
			stress.Command(),
			certtool.Command(),
			tlstool.Command(),
			cryptotool.Command(),
			nettool.Command(),
		},
	}

	if err := root.Execute(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return // -h already printed usage
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
