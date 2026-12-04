package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test binary runs main when WLNET_ARGS is set.
func TestMain(m *testing.M) {
	if args, ok := os.LookupEnv("WLNET_ARGS"); ok {
		os.Args = append([]string{"wlnet"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestUsage(t *testing.T) {
	// Help asked for goes to stdout with 0; a mistake to stderr with 2.
	for _, c := range []struct {
		args, stdout, stderr string
		code                 int
	}{
		{"-h", "usage: wlnet", "", 0},
		{"-help", "usage: wlnet", "", 0},
		{"--help", "usage: wlnet", "", 0},
		{"help", "usage: wlnet", "", 0},
		{"", "", "usage: wlnet", 2},
		{"foo", "", `wlnet: unknown command "foo"`, 2},
		{"apply sideways", "", `wlnet apply: want up or down, not "sideways"`, 2},
		{"apply", "", "wlnet apply: want up or down\n", 2},
	} {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "WLNET_ARGS="+c.args)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		code := 0
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatal(err)
			}
			code = exit.ExitCode()
		}
		if code != c.code || !strings.Contains(stdout.String(), c.stdout) || !strings.Contains(stderr.String(), c.stderr) ||
			(c.stdout == "" && stdout.Len() > 0) || (c.stderr == "" && stderr.Len() > 0) {
			t.Errorf("wlnet %s: exit %d, stdout %q, stderr %q", c.args, code, stdout.String(), stderr.String())
		}
	}
}
