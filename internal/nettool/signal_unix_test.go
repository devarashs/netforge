//go:build unix

package nettool

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// Runs the real commands and interrupts them the way Ctrl+C does.
func TestInterruptSignal(t *testing.T) {
	// Keeps SIGINT from killing the test before the command handles it.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, os.Interrupt)
	defer signal.Stop(guard)

	host, target := "127.0.0.1", listen(t)
	port := target[len(host)+1:]
	for _, args := range [][]string{
		{"monitor", "-targets", target, "-interval", "3600"},
		{"ping", "-host", host, "-port", port, "-interval", "3600000"},
	} {
		t.Run(args[0], func(t *testing.T) {
			done := make(chan error, 1)
			go func() { done <- Command().Execute(args) }()
			deadline := time.After(prompt)
			for {
				select {
				case err := <-done:
					if err != nil {
						t.Errorf("err = %v, want a clean exit", err)
					}
					return
				case <-deadline:
					t.Fatal("the command ignored the interrupt")
				case <-time.After(50 * time.Millisecond):
					if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}
