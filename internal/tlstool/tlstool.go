// Package tlstool shows what a TLS server presents: the negotiated parameters,
// the certificate chain, whether it verifies, and when it expires. It makes one
// ordinary handshake per named target and sends no application data.
package tlstool

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/devarashs/netforge/internal/cli"
)

// maxConns bounds how many targets 'tls expiry' checks at once.
const maxConns = 10

var errInterrupted = errors.New("interrupted")

// Command returns the "tls" command group.
func Command() *cli.Command {
	return &cli.Command{
		Name:  "tls",
		Short: "inspect the TLS setup and certificates of your servers",
		Sub: []*cli.Command{
			connectCmd(),
			expiryCmd(),
		},
	}
}

// options holds the flags that both commands share.
type options struct {
	serverName string
	caFile     string
	timeoutMS  int
	json       bool
}

func newFlagSet(name, args string, o *options) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: netforge %s [flags] %s\n", name, args)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.serverName, "servername", "", "name to request (SNI) and verify (default: the target's host)")
	fs.StringVar(&o.caFile, "ca", "", "PEM file with the only certificates to trust (default: the system's)")
	fs.IntVar(&o.timeoutMS, "timeout", 5000, "timeout per target in milliseconds")
	fs.BoolVar(&o.json, "json", false, "print JSON")
	return fs
}

// parseArgs parses flags placed before, between or after the targets.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var targets []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return targets, nil
		}
		targets = append(targets, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// inspector validates the shared flags and targets.
func (o *options) inspector(targets []string) (*inspector, error) {
	if o.timeoutMS < 1 {
		return nil, fmt.Errorf("-timeout must be at least 1")
	}
	for _, target := range targets {
		host, port, err := net.SplitHostPort(target)
		if err != nil || host == "" {
			return nil, fmt.Errorf("target %q is not host:port", target)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("target %q has an invalid port", target)
		}
	}
	in := &inspector{serverName: o.serverName, timeout: time.Duration(o.timeoutMS) * time.Millisecond}
	if o.caFile != "" {
		var err error
		if in.roots, err = loadRoots(o.caFile); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// interruptContext returns a context that Ctrl+C or SIGTERM cancels. After the
// first signal the default handling is back, so a second one ends the program.
func interruptContext() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

func connectCmd() *cli.Command {
	return &cli.Command{
		Name:  "connect",
		Short: "show a server's TLS parameters and certificate chain",
		Run: func(args []string) error {
			var o options
			fs := newFlagSet("tls connect", "host:port", &o)
			alpn := fs.String("alpn", "h2,http/1.1", "comma-separated protocols to offer (empty: none)")
			targets, err := parseArgs(fs, args)
			if err != nil {
				return err
			}
			if len(targets) != 1 {
				fs.Usage()
				return fmt.Errorf("exactly one host:port is required")
			}
			in, err := o.inspector(targets)
			if err != nil {
				return err
			}
			for _, p := range strings.Split(*alpn, ",") {
				if p = strings.TrimSpace(p); p != "" {
					in.alpn = append(in.alpn, p)
				}
			}
			ctx, stop := interruptContext()
			defer stop()
			return connect(ctx, os.Stdout, in, targets[0], o.json)
		},
	}
}

// connect prints a report on target. It returns an error if the certificate
// does not verify, so that scripts can rely on the exit code.
func connect(ctx context.Context, w io.Writer, in *inspector, target string, asJSON bool) error {
	r, err := in.inspect(ctx, target)
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	if asJSON {
		if err := writeJSON(w, r); err != nil {
			return err
		}
	} else {
		r.write(w)
	}
	if !r.Verified {
		return fmt.Errorf("%s: the certificate is NOT VERIFIED", target)
	}
	return nil
}

func (r *report) write(w io.Writer) {
	line := func(label, format string, args ...any) {
		fmt.Fprintf(w, "%-14s%s\n", label, printable(fmt.Sprintf(format, args...)))
	}
	check := func(label, reason string) {
		if reason == "" {
			line(label, "ok")
		} else {
			line(label, "FAILED: %s", reason)
		}
	}
	line("Target:", "%s", r.Target)
	line("Server name:", "%s", r.ServerName)
	line("Version:", "%s", r.Version)
	line("Cipher suite:", "%s", r.CipherSuite)
	if r.ALPN == "" {
		line("ALPN:", "none")
	} else {
		line("ALPN:", "%s", r.ALPN)
	}
	if r.Verified {
		line("Verified:", "yes")
	} else {
		line("Verified:", "NO - anyone could have sent the certificates below")
	}
	check("  Chain:", r.ChainError)
	check("  Host name:", r.NameError)

	for i, c := range r.Certificates {
		fmt.Fprintln(w)
		kind := "sent by the server"
		if i == 0 {
			kind = "server certificate"
		}
		if !r.Verified {
			kind += ", NOT VERIFIED"
		}
		fmt.Fprintf(w, "Certificate %d (%s)\n", i, kind)
		line("  Subject:", "%s", c.Subject)
		line("  Issuer:", "%s", c.Issuer)
		if names := append(append([]string{}, c.DNSNames...), c.IPAddresses...); len(names) > 0 {
			line("  Names:", "%s", strings.Join(names, ", "))
		}
		line("  Not before:", "%s", c.NotBefore.Format(time.RFC3339))
		line("  Not after:", "%s (%s)", c.NotAfter.Format(time.RFC3339), daysText(c.DaysLeft))
		line("  Key:", "%s", c.KeyType)
		line("  SHA-256:", "%s", c.Fingerprint)
	}
}

// expiryNote ends the help text of 'tls expiry'.
const expiryNote = `
The exit code is 1 if a certificate has too few days left, has expired, is not
valid yet, or could not be read.

It is 0 for a certificate that does NOT VERIFY (unknown CA or wrong name), as
long as the dates are fine. The output marks these, but a script or cron job
that looks only at the exit code will not notice. Use 'tls connect', which
exits with 1, to check that.
`

func expiryCmd() *cli.Command {
	return &cli.Command{
		Name:  "expiry",
		Short: "show the days left on server certificates",
		Run: func(args []string) error {
			var o options
			fs := newFlagSet("tls expiry", "host:port...", &o)
			usage := fs.Usage
			fs.Usage = func() {
				usage()
				fmt.Fprint(fs.Output(), expiryNote)
			}
			warn := fs.Int("warn", 14, "fail when fewer than this many days are left")
			targets, err := parseArgs(fs, args)
			if err != nil {
				return err
			}
			if len(targets) == 0 {
				fs.Usage()
				return fmt.Errorf("at least one host:port is required")
			}
			if *warn < 0 {
				return fmt.Errorf("-warn must not be negative")
			}
			in, err := o.inspector(targets)
			if err != nil {
				return err
			}
			ctx, stop := interruptContext()
			defer stop()
			return expiry(ctx, os.Stdout, in, targets, *warn, o.json)
		},
	}
}

// Values of expiryResult.Status.
const (
	statusOK      = "ok"
	statusWarn    = "warn"
	statusExpired = "expired"
	statusNotYet  = "not-yet-valid"
	statusError   = "error"
)

// expiryResult is one line of 'tls expiry'. The fields other than Target,
// Status and Error are unset when the server could not be checked.
type expiryResult struct {
	Target      string     `json:"target"`
	Status      string     `json:"status"`
	DaysLeft    *int       `json:"daysLeft,omitempty"`
	NotAfter    *time.Time `json:"notAfter,omitempty"`
	Verified    bool       `json:"verified"`
	VerifyError string     `json:"verifyError,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// expiry checks targets concurrently and prints them in the order given. It
// returns an error unless every certificate was read, is valid today and has at
// least warn days left. An unverified certificate is marked but is not a failure,
// because self-signed ones are normal on private networks.
// Targets that an interruption left unchecked are listed as errors, so that the
// output never looks complete when it is not.
func expiry(ctx context.Context, w io.Writer, in *inspector, targets []string, warn int, asJSON bool) error {
	results := make([]*expiryResult, len(targets))
	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, err := in.inspect(ctx, target)
			results[i] = newExpiryResult(target, r, err, warn)
		}()
	}
	wg.Wait()

	failed := 0
	for _, r := range results {
		if r.Status != statusOK {
			failed++
		}
	}
	if asJSON {
		if err := writeJSON(w, results); err != nil {
			return err
		}
	} else {
		for _, r := range results {
			fmt.Fprintln(w, printable(r.String()))
		}
	}
	if ctx.Err() != nil {
		return errInterrupted
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d targets need attention", failed, len(targets))
	}
	return nil
}

func newExpiryResult(target string, r *report, err error, warn int) *expiryResult {
	if err != nil {
		return &expiryResult{Target: target, Status: statusError, Error: err.Error()}
	}
	leaf := r.Certificates[0]
	res := &expiryResult{
		Target:      target,
		Status:      statusOK,
		DaysLeft:    &leaf.DaysLeft,
		NotAfter:    &leaf.NotAfter,
		Verified:    r.Verified,
		VerifyError: r.verifyError(),
	}
	switch {
	case leaf.DaysLeft < 0:
		res.Status = statusExpired
	case leaf.NotBefore.After(time.Now()):
		res.Status = statusNotYet
	case leaf.DaysLeft < warn:
		res.Status = statusWarn
	}
	return res
}

func (r *expiryResult) String() string {
	s := fmt.Sprintf("%-30s %-13s", r.Target, strings.ToUpper(r.Status))
	if r.Status == statusError {
		return s + " " + r.Error
	}
	s += fmt.Sprintf(" %s, until %s", daysText(*r.DaysLeft), r.NotAfter.Format("2006-01-02"))
	if !r.Verified {
		s += "  NOT VERIFIED: " + r.VerifyError
	}
	return s
}

func daysText(days int) string {
	if days < 0 {
		return "expired"
	}
	return fmt.Sprintf("%d days left", days)
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, escapeJSON(data)+"\n")
	return err
}

// escapeJSON escapes the invisible characters that encoding/json passes through,
// such as C1 controls and bidirectional marks, for the same reason as printable.
// They can only occur inside strings, so the document keeps its meaning.
func escapeJSON(data []byte) string {
	var b strings.Builder
	for _, r := range string(data) {
		if r == '\n' || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.AppendRune(nil, r) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

// printable replaces control characters. Certificate fields come from the
// server, which must not be able to forge output lines or drive the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}
