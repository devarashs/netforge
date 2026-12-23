package nettool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// prompt is far below any time a test would take if cancellation or
// concurrency did not work, and far above what a loaded machine needs.
const prompt = 5 * time.Second

// listen returns the address of a local listener that accepts connections.
func listen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return l.Addr().String()
}

// closedAddr returns a local address that nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// hang simulates a target that never answers: it returns when ctx is cancelled.
func hang(ctx context.Context, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// within fails the test if fn does not return promptly.
func within(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(prompt):
		t.Fatal("did not return promptly")
	}
}

// gauge counts how many calls run at once.
type gauge struct{ now, max atomic.Int64 }

func (g *gauge) enter() {
	n := g.now.Add(1)
	for m := g.max.Load(); n > m && !g.max.CompareAndSwap(m, n); m = g.max.Load() {
	}
}

func (g *gauge) leave() { g.now.Add(-1) }

func TestScanFindsOpenPorts(t *testing.T) {
	a, b, closed := portOf(t, listen(t)), portOf(t, listen(t)), portOf(t, closedAddr(t))
	ports := []int{a, b, closed}
	slices.Sort(ports)
	var out bytes.Buffer
	if err := scan(context.Background(), &out, dialer(2*time.Second), "127.0.0.1", ports, 2); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("scanning 127.0.0.1 (3 ports)\n  %5d/tcp open  \n  %5d/tcp open  \n", min(a, b), max(a, b))
	if out.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestScanConcurrencyIsBounded(t *testing.T) {
	var g gauge
	dial := func(context.Context, string) (net.Conn, error) {
		g.enter()
		defer g.leave()
		time.Sleep(time.Millisecond)
		return nil, errors.New("closed")
	}
	var out bytes.Buffer
	if err := scan(context.Background(), &out, dial, "h", make([]int, 100), 7); err != nil {
		t.Fatal(err)
	}
	if got := g.max.Load(); got > 7 {
		t.Errorf("%d probes ran at once, want at most 7", got)
	}
	if !strings.Contains(out.String(), "no open ports found") {
		t.Errorf("output: %s", out.String())
	}
}

func TestScanCancelled(t *testing.T) {
	open := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	real := dialer(prompt)
	var started atomic.Int64
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == open {
			return real(ctx, addr)
		}
		if started.Add(1) == 4 {
			cancel() // every slot is now taken by a hanging probe
		}
		return hang(ctx, addr)
	}
	ports := []int{portOf(t, open)}
	for p := 1; p < 1000; p++ {
		ports = append(ports, p)
	}
	var out bytes.Buffer
	var err error
	within(t, func() { err = scan(ctx, &out, dial, "127.0.0.1", ports, 4) })
	if err == nil || !strings.Contains(err.Error(), "checked 1 of 1000 ports") {
		t.Errorf("err = %v, want an interrupted scan with 1 port checked", err)
	}
	if !strings.HasSuffix(out.String(), "scan interrupted: checked 1 of 1000 ports\n") {
		t.Errorf("the output does not say that it is incomplete:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "/tcp open") {
		t.Errorf("the port found before cancellation is missing:\n%s", out.String())
	}
	if n := started.Load(); n > 4 {
		t.Errorf("%d probes started, want none after cancellation", n-4)
	}
}

func TestPing(t *testing.T) {
	var out bytes.Buffer
	ping(context.Background(), &out, dialer(2*time.Second), listen(t), 3, time.Millisecond)
	if !strings.Contains(out.String(), "3/3 succeeded | min") {
		t.Errorf("output:\n%s", out.String())
	}
	out.Reset()
	ping(context.Background(), &out, dialer(2*time.Second), closedAddr(t), 2, time.Millisecond)
	if !strings.Contains(out.String(), "probe 2: failed") || !strings.Contains(out.String(), "0/2 succeeded\n") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestPingCancelled(t *testing.T) {
	addr := listen(t)
	t.Run("between probes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		real := dialer(prompt)
		dial := func(ctx context.Context, addr string) (net.Conn, error) {
			time.AfterFunc(20*time.Millisecond, cancel)
			return real(context.Background(), addr)
		}
		var out bytes.Buffer
		within(t, func() { ping(ctx, &out, dial, addr, 5, time.Hour) })
		if !strings.Contains(out.String(), "1/1 succeeded") {
			t.Errorf("output:\n%s", out.String())
		}
	})
	t.Run("during a probe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		var out bytes.Buffer
		within(t, func() { ping(ctx, &out, hang, addr, 5, time.Hour) })
		if strings.Contains(out.String(), "failed") || !strings.Contains(out.String(), "0/0 succeeded") {
			t.Errorf("a cancelled probe was reported as a result:\n%s", out.String())
		}
	})
}

// Every check waits until all have started, which only happens if they run at
// the same time. The first target finishes last, so the order is tested too.
func TestCheckAllIsConcurrentAndOrdered(t *testing.T) {
	targets := []string{"slowest:1", "b:2", "c:3", "d:4"}
	var ready sync.WaitGroup
	ready.Add(len(targets))
	othersDone := make(chan struct{})
	var finished atomic.Int64
	dial := func(_ context.Context, addr string) (net.Conn, error) {
		ready.Done()
		ready.Wait()
		if addr == targets[0] {
			<-othersDone
		} else if finished.Add(1) == int64(len(targets)-1) {
			close(othersDone)
		}
		return nil, errors.New("refused")
	}
	var out bytes.Buffer
	within(t, func() { checkAll(context.Background(), &out, dial, targets) })
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^\[[\d:]+\] (\S+) +DOWN \(refused\)$`).FindAllStringSubmatch(out.String(), -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, targets) {
		t.Errorf("order = %q, want %q; output:\n%s", got, targets, out.String())
	}
}

func TestCheckAllIsBounded(t *testing.T) {
	var g gauge
	dial := func(context.Context, string) (net.Conn, error) {
		g.enter()
		defer g.leave()
		time.Sleep(time.Millisecond)
		return nil, errors.New("refused")
	}
	checkAll(context.Background(), &bytes.Buffer{}, dial, make([]string, 5*maxChecks))
	if got := g.max.Load(); got > maxChecks {
		t.Errorf("%d checks ran at once, want at most %d", got, maxChecks)
	}
}

func TestMonitorReportsUpAndDown(t *testing.T) {
	up, down := listen(t), closedAddr(t)
	var out bytes.Buffer
	checkAll(context.Background(), &out, dialer(2*time.Second), []string{down, up})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], down) || !strings.Contains(lines[0], "DOWN") ||
		!strings.Contains(lines[1], up) || !strings.Contains(lines[1], "UP") {
		t.Errorf("output:\n%s", out.String())
	}
}

// With an interval much shorter than a round, a second round must still wait
// for the first.
func TestMonitorRoundsDoNotOverlap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var g gauge
	var calls atomic.Int64
	dial := func(context.Context, string) (net.Conn, error) {
		g.enter()
		defer g.leave()
		time.Sleep(10 * time.Millisecond)
		if calls.Add(1) == 10 { // the fifth round of two targets
			cancel()
		}
		return nil, errors.New("refused")
	}
	within(t, func() { monitor(ctx, &bytes.Buffer{}, dial, []string{"a:1", "b:2"}, time.Millisecond) })
	if got := g.max.Load(); got > 2 {
		t.Errorf("%d checks ran at once for 2 targets: rounds overlap", got)
	}
}

func TestMonitorCancelledDuringRound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	targets := make([]string, 3*maxChecks) // more than can run at once
	var out bytes.Buffer
	within(t, func() { monitor(ctx, &out, hang, targets, time.Hour) })
	if out.Len() != 0 {
		t.Errorf("cancelled checks were reported as results:\n%s", out.String())
	}
}

func TestInvalidFlags(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "-host", "127.0.0.1", "-concurrency", "0"},
		{"monitor", "-targets", "127.0.0.1:1", "-interval", "0"},
	} {
		if err := Command().Execute(args); err == nil || !strings.Contains(err.Error(), "at least 1") {
			t.Errorf("%q: err = %v, want a flag error", args, err)
		}
	}
}

func TestDialerHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if conn, err := dialer(prompt)(ctx, listen(t)); err == nil {
		conn.Close()
		t.Error("dialed although the context was cancelled")
	}
}
