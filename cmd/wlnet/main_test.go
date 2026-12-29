package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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

func wlnet(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "WLNET_ARGS="+strings.Join(args, " "))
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
	return stdout.String(), stderr.String(), code
}

// clientDecl is testdata/lab with a client.
func clientDecl(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "decl.yml")
	b = append(b, "clients: { alice: { public_key: \"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\" } }\n"...)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHostsJSONHasClients(t *testing.T) {
	out, stderr, code := wlnet(t, "hosts", "-d", clientDecl(t), "-json")
	var h struct{ Clients map[string]netip.Addr }
	if err := json.Unmarshal([]byte(out), &h); err != nil || code != 0 {
		t.Fatalf("exit %d, %v: %s%s", code, err, out, stderr)
	}
	if a := h.Clients["alice"]; !netip.MustParsePrefix("fdca:cf60:e073::/64").Contains(a) {
		t.Fatalf("clients: %v", h.Clients)
	}
}

func TestClientCommand(t *testing.T) {
	d, facts := clientDecl(t), "../../testdata/lab/facts.yml"
	out, stderr, code := wlnet(t, "client", "-d", d, "-f", facts, "-c", "alice")
	if code != 0 || !strings.HasPrefix(out, "# Client alice") || strings.Count(out, "[Peer]") != 3 {
		t.Errorf("wlnet client: exit %d\n%s%s", code, out, stderr)
	}
	if _, stderr, code := wlnet(t, "client", "-d", d, "-f", facts, "-c", "carol"); code != 1 ||
		!strings.Contains(stderr, `client "carol" not declared`) {
		t.Errorf("an unknown client: exit %d, %s", code, stderr)
	}
	if _, _, code := wlnet(t, "client", "-d", d, "-f", facts); code != 2 {
		t.Errorf("without -c: exit %d, want 2", code)
	}
	if _, stderr, code := wlnet(t, "client", "-d", d, "-f", facts, "-c", "alice", "-merge"); code != 1 ||
		!strings.Contains(stderr, "-merge is for a device already peered over transport.link") {
		t.Errorf("-merge without a link: exit %d, %s", code, stderr)
	}

	// Over transport.link, a full configuration needs every node's
	// endpoint; -merge needs none.
	b, err := os.ReadFile(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d, []byte(strings.Replace(string(b), "  mode: wireguard ", "  mode: wireguard\n  link: wg0 ", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := wlnet(t, "client", "-d", d, "-f", facts, "-c", "alice"); code != 1 ||
		!strings.Contains(stderr, "no endpoint for n1, n2, n3") {
		t.Errorf("over a link without endpoints: exit %d, %s", code, stderr)
	}
	if out, stderr, code := wlnet(t, "client", "-d", d, "-f", facts, "-c", "alice", "-merge"); code != 0 ||
		!strings.Contains(out, "add to AllowedIPs") {
		t.Errorf("-merge over a link: exit %d\n%s%s", code, out, stderr)
	}
}
