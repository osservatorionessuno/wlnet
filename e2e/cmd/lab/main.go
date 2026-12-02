//go:build linux

// Command lab drives the lab (package e2e/lab) by hand.
//
//	go run ./e2e/cmd/lab <command> [args]
//	  up                       build the lab: testdata/lab's nodes and underlay
//	  overlay MODE             a fresh lab with testdata/lab applied in MODE
//	                           (routed, wireguard or byo); prints its files
//	  down                     destroy it, and an overlay's files
//	  reclaim                  destroy the labs of e2e runs that ended (a timeout)
//	  status                   nodes, addresses, routes
//	  exec NODE CMD...         run a command in a node (or router), in /
//	  shell NODE               interactive shell in a node
//	  check                    ping every node pair over the underlay
//	  capture NODE [IFACE] [tcpdump args...]
//	                           tcpdump inside a node (default IFACE eth0)
//	  doctor                   check the tools and kernel features
//
// The host's filesystem is read-only in the lab, but for an overlay's
// directory. LAB_ID names an instance (e2e-* are the tests'); LAB_KERNEL
// (e.g. 6.12.0) fakes the kernel release wlnet reads; E2E_TMP (default
// /tmp) holds an overlay's files; as root, E2E_DOCKER=1 has overlay adopt
// db's namespace from a Docker container.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/osservatorionessuno/wlnet/e2e/lab"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	l := lab.New(os.Getenv("LAB_ID"))
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "up":
		if len(args) > 0 {
			usage()
		}
		done := trap(l)
		// Only once up: a failed Up cleaned up, or the lab isn't ours.
		if err = l.Up(os.Getenv("LAB_KERNEL"), false); err == nil {
			done()
			fmt.Fprintln(os.Stderr, "lab: up. Try: lab check | lab shell n1")
		}
	case "overlay":
		err = overlay(l, args)
	case "down":
		if err = l.Down(); err == nil {
			fmt.Fprintln(os.Stderr, "lab: down")
		} else if errors.Is(err, lab.ErrNotRunning) {
			fmt.Fprintln(os.Stderr, "lab: not running")
			err = nil
		}
	case "reclaim":
		if len(args) > 0 {
			usage()
		}
		lab.Reclaim("e2e-", os.Getenv("E2E_DOCKER") == "1")
	case "status":
		err = status(l)
	case "exec":
		if len(args) < 2 {
			usage()
		}
		cmd := args[1:]
		if cmd[0] == "--" {
			cmd = cmd[1:]
		}
		if len(cmd) == 0 {
			usage()
		}
		err = interactive(l.Cmd(args[0], cmd...))
	case "shell":
		if len(args) != 1 {
			usage()
		}
		c := l.Cmd(args[0], "env", "PS1=[lab:"+args[0]+"] \\w# ", "bash", "--norc", "-i")
		err = interactive(c)
	case "check":
		err = check(l)
	case "capture":
		if len(args) < 1 {
			usage()
		}
		iface, rest := "eth0", args[1:]
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			iface, rest = rest[0], rest[1:]
		}
		err = interactive(l.Cmd(args[0], append([]string{"tcpdump", "-ni", iface}, rest...)...))
	case "doctor":
		err = doctor()
	default:
		usage()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "lab:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: lab up | overlay MODE | down | reclaim | status | exec NODE CMD... |
       shell NODE | check | capture NODE [IFACE] [ARGS...] | doctor`)
	os.Exit(2)
}

func interactive(c *exec.Cmd) error {
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

func overlay(l *lab.Lab, args []string) error {
	if len(args) != 1 {
		usage()
	}
	base := os.Getenv("E2E_TMP")
	if base == "" {
		base = "/tmp"
	}
	done := trap(l) // failures below clean up anyway
	dir, err := os.MkdirTemp(base, lab.OwnedPrefix)
	if err != nil {
		return err
	}
	// Own locks the lab, so on failure Down is ours.
	if err := l.Own(dir); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	err = lab.Build(dir)
	var o *lab.Overlay
	if err == nil {
		o, err = l.UpOverlay(args[0], dir, dir, os.Getenv("LAB_KERNEL"), os.Getenv("E2E_DOCKER") == "1")
	}
	if err != nil {
		_ = l.Down() // removes dir
		return err
	}
	done()
	fmt.Printf("lab: %s overlay up; compiled files in %s/%s (lab down removes them)\n", o.Mode, dir, o.Mode)
	return nil
}

// trap holds SIGINT, SIGTERM and SIGHUP while the lab is brought up; done,
// once it is up, takes it down if one came.
func trap(l *lab.Lab) (done func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	return func() {
		signal.Stop(sig)
		select {
		case s := <-sig:
			_ = l.Down()
			fmt.Fprintf(os.Stderr, "lab: %v: taken down\n", s)
			os.Exit(1)
		default:
		}
	}
}

func status(l *lab.Lab) error {
	if !l.Running() {
		return errors.New("not running")
	}
	for _, ns := range append([]string{"router"}, lab.Nodes...) {
		fmt.Println("==", ns)
		out, err := l.Run(ns, "ip", "-br", "addr")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(out, "\n") {
			if !strings.HasPrefix(line, "lo ") && !strings.Contains(line, "@NONE") {
				fmt.Println("  ", line)
			}
		}
		if ns != "router" {
			routes, _ := l.Run(ns, "ip", "route")
			for _, r := range strings.Split(routes, "\n") {
				fmt.Println("   route:", r)
			}
		}
	}
	return nil
}

func check(l *lab.Lab) error {
	if !l.Running() {
		return errors.New("not running")
	}
	fails := 0
	fmt.Printf("%-4s", "")
	for _, d := range lab.Nodes {
		fmt.Printf("%-10s", d)
	}
	fmt.Println("  (v4/v6)")
	for _, s := range lab.Nodes {
		fmt.Printf("%-4s", s)
		for _, d := range lab.Nodes {
			if s == d {
				fmt.Printf("%-10s", "-")
				continue
			}
			n := l.Net(d)
			r := [2]string{"ok", "ok"}
			for i, a := range []string{n.Addr4, n.Addr6} {
				addr, _, _ := strings.Cut(a, "/")
				if l.Cmd(s, "ping", "-c1", "-W1", addr).Run() != nil {
					r[i] = "FAIL"
					fails++
				}
			}
			fmt.Printf("%-10s", r[0]+"/"+r[1])
		}
		fmt.Println()
	}
	if fails > 0 {
		return fmt.Errorf("%d pings failed", fails)
	}
	return nil
}

func doctor() error {
	fail := false
	if _, err := exec.LookPath("tcpdump"); err != nil { // capture's; Preflight checks the rest
		fmt.Println("tcpdump not installed")
		fail = true
	}
	fmt.Println("link types (created in a scratch namespace):")
	for _, lt := range [][]string{{"veth", "type", "veth", "peer", "name", "t1"}, {"bridge", "type", "bridge"},
		{"dummy", "type", "dummy"}, {"wireguard", "type", "wireguard"}} {
		c := exec.Command("unshare", append([]string{"-rn", "ip", "link", "add", "t0"}, lt[1:]...)...)
		if c.Run() == nil {
			fmt.Printf("  %-10s ok\n", lt[0])
		} else {
			fmt.Printf("  %-10s UNAVAILABLE\n", lt[0])
			fail = true
		}
	}
	if err := lab.Preflight(); err != nil {
		fmt.Println("lab:", err)
		fail = true
	}
	if fail {
		return errors.New("missing tools or kernel features")
	}
	return nil
}
