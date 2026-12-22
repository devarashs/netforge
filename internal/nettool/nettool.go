// Package nettool provides read-only network diagnostics: TCP port scanning,
// TCP latency probing, uptime monitoring, DNS lookups and local interface
// listing. Nothing here generates attack traffic.
package nettool

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devarashs/netforge/internal/cli"
)

// Command returns the "net" command group.
func Command() *cli.Command {
	return &cli.Command{
		Name:  "net",
		Short: "network diagnostics: scan, ping, monitor, dns, ifaces",
		Sub: []*cli.Command{
			scanCmd(),
			pingCmd(),
			monitorCmd(),
			dnsCmd(),
			ifacesCmd(),
		},
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

// maxChecks bounds how many targets 'net monitor' checks at once.
const maxChecks = 100

// dialFunc opens a TCP connection. Tests replace it to simulate slow targets.
type dialFunc func(ctx context.Context, addr string) (net.Conn, error)

func dialer(timeout time.Duration) dialFunc {
	d := net.Dialer{Timeout: timeout}
	return func(ctx context.Context, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}
}

// interruptContext returns a context that Ctrl+C or SIGTERM cancels. After the
// first signal the default handling is back, so a second one ends the program.
func interruptContext() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// parsePorts expands a spec like "22,80,443,8000-8100" into a sorted slice.
func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err := strconv.Atoi(strings.TrimSpace(lo))
			if err != nil {
				return nil, fmt.Errorf("bad port range %q", part)
			}
			b, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil {
				return nil, fmt.Errorf("bad port range %q", part)
			}
			if a > b {
				a, b = b, a
			}
			for p := a; p <= b; p++ {
				seen[p] = true
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("bad port %q", part)
		}
		seen[p] = true
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d out of range", p)
		}
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func scanCmd() *cli.Command {
	return &cli.Command{
		Name:  "scan",
		Short: "TCP connect port scan",
		Run: func(args []string) error {
			fs := newFlagSet("net scan")
			host := fs.String("host", "", "target host or IP (required)")
			portsSpec := fs.String("ports", "1-1024", "ports, e.g. 22,80,443,8000-8100")
			timeout := fs.Int("timeout", 800, "per-port timeout in milliseconds")
			concurrency := fs.Int("concurrency", 200, "max simultaneous probes")
			if err := fs.Parse(args); err != nil {
				return err
			}
			if *host == "" {
				fs.Usage()
				return fmt.Errorf("-host is required")
			}
			ports, err := parsePorts(*portsSpec)
			if err != nil {
				return err
			}

			if *concurrency < 1 {
				return fmt.Errorf("-concurrency must be at least 1")
			}

			ctx, stop := interruptContext()
			defer stop()
			dial := dialer(time.Duration(*timeout) * time.Millisecond)
			return scan(ctx, os.Stdout, dial, *host, ports, *concurrency)
		},
	}
}

// scan probes ports on host, at most concurrency at a time, and prints the open
// ones in ascending order. If ctx is cancelled it prints what it found so far and
// returns an error, so that a partial scan is not taken for a complete one.
func scan(ctx context.Context, w io.Writer, dial dialFunc, host string, ports []int, concurrency int) error {
	fmt.Fprintf(w, "scanning %s (%d ports)\n", host, len(ports))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var open []int
	var checked int
	for _, port := range ports {
		select {
		case <-ctx.Done():
		case sem <- struct{}{}:
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
			if err == nil {
				conn.Close()
			} else if ctx.Err() != nil {
				return // cut short: the port was not checked
			}
			mu.Lock()
			defer mu.Unlock()
			checked++
			if err == nil {
				open = append(open, port)
			}
		}()
	}
	wg.Wait()
	sort.Ints(open)
	if len(open) == 0 && checked == len(ports) {
		fmt.Fprintln(w, "no open ports found")
	}
	for _, p := range open {
		fmt.Fprintf(w, "  %5d/tcp open  %s\n", p, knownService(p))
	}
	if checked < len(ports) {
		// Also on w, so that redirected output does not look complete.
		fmt.Fprintf(w, "scan interrupted: checked %d of %d ports\n", checked, len(ports))
		return fmt.Errorf("scan interrupted: checked %d of %d ports", checked, len(ports))
	}
	return nil
}

func pingCmd() *cli.Command {
	return &cli.Command{
		Name:  "ping",
		Short: "measure TCP connect latency to host:port",
		Run: func(args []string) error {
			fs := newFlagSet("net ping")
			host := fs.String("host", "", "target host or IP (required)")
			port := fs.Int("port", 443, "target port")
			count := fs.Int("count", 5, "number of probes")
			interval := fs.Int("interval", 1000, "delay between probes in milliseconds")
			timeout := fs.Int("timeout", 2000, "per-probe timeout in milliseconds")
			if err := fs.Parse(args); err != nil {
				return err
			}
			if *host == "" {
				fs.Usage()
				return fmt.Errorf("-host is required")
			}
			addr := net.JoinHostPort(*host, strconv.Itoa(*port))
			ctx, stop := interruptContext()
			defer stop()
			dial := dialer(time.Duration(*timeout) * time.Millisecond)
			ping(ctx, os.Stdout, dial, addr, *count, time.Duration(*interval)*time.Millisecond)
			return nil
		},
	}
}

// ping runs up to count probes, one at a time, and prints a summary of those
// that finished before ctx was cancelled.
func ping(ctx context.Context, w io.Writer, dial dialFunc, addr string, count int, interval time.Duration) {
	var rtts []time.Duration
	var failures int
	for i := 0; i < count; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		conn, err := dial(ctx, addr)
		elapsed := time.Since(start)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			failures++
			fmt.Fprintf(w, "probe %d: failed (%v)\n", i+1, err)
			continue
		}
		conn.Close()
		rtts = append(rtts, elapsed)
		fmt.Fprintf(w, "probe %d: %s in %.2f ms\n", i+1, addr, ms(elapsed))
	}
	summarize(w, rtts, failures, len(rtts)+failures)
}

func summarize(w io.Writer, rtts []time.Duration, failures, total int) {
	fmt.Fprintf(w, "\n%d/%d succeeded", total-failures, total)
	if len(rtts) == 0 {
		fmt.Fprintln(w)
		return
	}
	min, max, sum := rtts[0], rtts[0], time.Duration(0)
	for _, r := range rtts {
		if r < min {
			min = r
		}
		if r > max {
			max = r
		}
		sum += r
	}
	avg := sum / time.Duration(len(rtts))
	fmt.Fprintf(w, " | min %.2f ms  avg %.2f ms  max %.2f ms\n",
		ms(min), ms(avg), ms(max))
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func monitorCmd() *cli.Command {
	return &cli.Command{
		Name:  "monitor",
		Short: "continuously monitor host:port targets (Ctrl+C to stop)",
		Run: func(args []string) error {
			fs := newFlagSet("net monitor")
			targets := fs.String("targets", "", "comma-separated host:port list (required)")
			interval := fs.Int("interval", 5, "seconds between rounds")
			timeout := fs.Int("timeout", 2000, "per-check timeout in milliseconds")
			if err := fs.Parse(args); err != nil {
				return err
			}
			if *targets == "" {
				fs.Usage()
				return fmt.Errorf("-targets is required")
			}
			if *interval < 1 {
				return fmt.Errorf("-interval must be at least 1")
			}
			var list []string
			for _, t := range strings.Split(*targets, ",") {
				if t = strings.TrimSpace(t); t != "" {
					list = append(list, t)
				}
			}
			ctx, stop := interruptContext()
			defer stop()
			fmt.Printf("monitoring %d target(s) every %ds; Ctrl+C to stop\n", len(list), *interval)
			dial := dialer(time.Duration(*timeout) * time.Millisecond)
			monitor(ctx, os.Stdout, dial, list, time.Duration(*interval)*time.Second)
			fmt.Println("stopped.")
			return nil
		},
	}
}

// monitor checks all targets once per interval until ctx is cancelled. Rounds
// never overlap: when one takes longer than the interval, the next starts as
// soon as it ends.
func monitor(ctx context.Context, w io.Writer, dial dialFunc, targets []string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		checkAll(ctx, w, dial, targets)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// checkAll checks the targets concurrently and prints one line for each, in the
// order given. Checks cut short by cancellation print nothing.
func checkAll(ctx context.Context, w io.Writer, dial dialFunc, targets []string) {
	stamp := time.Now().Format("15:04:05")
	sem := make(chan struct{}, maxChecks)
	lines := make([]chan string, len(targets))
	for i, target := range targets {
		lines[i] = make(chan string, 1)
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			conn, err := dial(ctx, target)
			elapsed := time.Since(start)
			switch {
			case err == nil:
				conn.Close()
				lines[i] <- fmt.Sprintf("[%s] %-25s UP   %.2f ms\n", stamp, target, ms(elapsed))
			case ctx.Err() != nil:
				lines[i] <- ""
			default:
				lines[i] <- fmt.Sprintf("[%s] %-25s DOWN (%v)\n", stamp, target, err)
			}
		}()
	}
	for _, line := range lines {
		io.WriteString(w, <-line)
	}
}

func dnsCmd() *cli.Command {
	return &cli.Command{
		Name:  "dns",
		Short: "DNS lookups (a, aaaa, mx, txt, ns, cname)",
		Run: func(args []string) error {
			fs := newFlagSet("net dns")
			name := fs.String("name", "", "domain name (required)")
			typ := fs.String("type", "a", "a, aaaa, mx, txt, ns or cname")
			if err := fs.Parse(args); err != nil {
				return err
			}
			if *name == "" {
				fs.Usage()
				return fmt.Errorf("-name is required")
			}
			switch strings.ToLower(*typ) {
			case "a", "aaaa":
				ips, err := net.LookupIP(*name)
				if err != nil {
					return err
				}
				want4 := strings.ToLower(*typ) == "a"
				for _, ip := range ips {
					is4 := ip.To4() != nil
					if is4 == want4 {
						fmt.Println(ip)
					}
				}
			case "mx":
				mxs, err := net.LookupMX(*name)
				if err != nil {
					return err
				}
				for _, mx := range mxs {
					fmt.Printf("%d  %s\n", mx.Pref, mx.Host)
				}
			case "txt":
				txts, err := net.LookupTXT(*name)
				if err != nil {
					return err
				}
				for _, t := range txts {
					fmt.Println(t)
				}
			case "ns":
				nss, err := net.LookupNS(*name)
				if err != nil {
					return err
				}
				for _, ns := range nss {
					fmt.Println(ns.Host)
				}
			case "cname":
				cname, err := net.LookupCNAME(*name)
				if err != nil {
					return err
				}
				fmt.Println(cname)
			default:
				return fmt.Errorf("unknown record type %q", *typ)
			}
			return nil
		},
	}
}

func ifacesCmd() *cli.Command {
	return &cli.Command{
		Name:  "ifaces",
		Short: "list local network interfaces and addresses",
		Run: func(args []string) error {
			fs := newFlagSet("net ifaces")
			if err := fs.Parse(args); err != nil {
				return err
			}
			ifaces, err := net.Interfaces()
			if err != nil {
				return err
			}
			for _, ifc := range ifaces {
				addrs, _ := ifc.Addrs()
				if len(addrs) == 0 {
					continue
				}
				fmt.Printf("%s (mtu %d) %s\n", ifc.Name, ifc.MTU, ifc.Flags)
				for _, a := range addrs {
					fmt.Printf("    %s\n", a.String())
				}
			}
			return nil
		},
	}
}

func knownService(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80:
		return "http"
	case 110:
		return "pop3"
	case 143:
		return "imap"
	case 443:
		return "https"
	case 3306:
		return "mysql"
	case 5432:
		return "postgres"
	case 6379:
		return "redis"
	case 8080:
		return "http-alt"
	case 27017:
		return "mongodb"
	default:
		return ""
	}
}
