package cli

import (
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// capture runs fn with *target (os.Stdout or os.Stderr) redirected and returns
// what was written to it.
func capture(t *testing.T, target **os.File, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := *target
	*target = w
	defer func() { *target = old }()
	fn()
	w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// testTree returns root -> {alpha (leaf), group -> {beta (leaf)}}. Every leaf
// appends its name and arguments to calls.
func testTree(calls *[][]string, result error) *Command {
	leaf := func(name string) *Command {
		return &Command{Name: name, Short: name + " command", Run: func(args []string) error {
			*calls = append(*calls, append([]string{name}, args...))
			return result
		}}
	}
	return &Command{
		Name:  "root",
		Short: "test tree",
		Long:  "long description",
		Sub: []*Command{
			{Name: "group", Short: "a group", Sub: []*Command{leaf("beta")}},
			leaf("alpha"),
		},
	}
}

func TestExecuteDispatch(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"leaf", []string{"alpha"}, []string{"alpha"}},
		{"leaf with arguments", []string{"alpha", "-x", "1", "rest"}, []string{"alpha", "-x", "1", "rest"}},
		{"nested leaf", []string{"group", "beta", "-y"}, []string{"beta", "-y"}},
		{"help flag goes to the leaf", []string{"alpha", "-h"}, []string{"alpha", "-h"}},
		{"argument named like a command", []string{"alpha", "group"}, []string{"alpha", "group"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls [][]string
			if err := testTree(&calls, nil).Execute(c.args); err != nil {
				t.Fatal(err)
			}
			if len(calls) != 1 || !slices.Equal(calls[0], c.want) {
				t.Errorf("calls = %q, want one call %q", calls, c.want)
			}
		})
	}
}

func TestExecuteReturnsLeafError(t *testing.T) {
	want := errors.New("leaf failed")
	var calls [][]string
	if err := testTree(&calls, want).Execute([]string{"group", "beta"}); !errors.Is(err, want) {
		t.Errorf("err = %v, want %v", err, want)
	}
}

func TestExecuteUsage(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"no arguments", nil, []string{"long description", "root — test tree", "alpha command", "a group"}},
		{"-h", []string{"-h"}, []string{"root — test tree"}},
		{"--help", []string{"--help"}, []string{"root — test tree"}},
		{"help", []string{"help"}, []string{"root — test tree"}},
		{"group without command", []string{"group"}, []string{"group — a group", "beta command"}},
		{"group help", []string{"group", "-h"}, []string{"group — a group", "beta command"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls [][]string
			var err error
			out := capture(t, &os.Stdout, func() { err = testTree(&calls, nil).Execute(c.args) })
			if err != nil {
				t.Fatal(err)
			}
			if len(calls) != 0 {
				t.Errorf("usage ran a command: %q", calls)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("usage does not contain %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestExecuteUnknownCommand(t *testing.T) {
	for _, args := range [][]string{{"nope"}, {"group", "nope"}, {"ALPHA"}} {
		var calls [][]string
		var err error
		out := capture(t, &os.Stderr, func() { err = testTree(&calls, nil).Execute(args) })
		if err == nil || !strings.Contains(err.Error(), "unknown command") {
			t.Errorf("Execute(%q) = %v, want an unknown command error", args, err)
		}
		if len(calls) != 0 {
			t.Errorf("Execute(%q) ran a command: %q", args, calls)
		}
		if !strings.Contains(out, "Commands:") {
			t.Errorf("Execute(%q) did not print usage to stderr:\n%s", args, out)
		}
	}
}
