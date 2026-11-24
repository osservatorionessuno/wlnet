// Command wlnet compiles overlay declarations into per-node configuration,
// and applies it on the node.
//
//	wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]
//
// Without -o, the rendered files are printed to stdout; with -o they are
// written under DIR (paths relative to /). -plan prints the plan as JSON
// instead of rendering it.
//
//	wlnet hosts -d decl.yml [-json]
//
// prints every node's and workload's overlay address, computed from the
// declarations alone: an /etc/hosts fragment, or JSON for deploy tooling.
//
//	wlnet apply [-d DIR] [-state DIR] [-run-user DIR] [-node NODE] up|down
//
// on a node, applies the compiled files in DIR (/etc/wlnet), or removes
// everything the overlay owns.
//
//	wlnet watch [-d DIR] [-state DIR] [-run-user DIR]
//
// on a node with namespaces adopted from containers, runs apply up whenever
// one of their containers starts.
//
//	wlnet facts -d decl.yml -n NODE [-interface IF] [-underlay ADDR/LEN] [-key FILE] [-genkey]
//
// on a node, prints its facts as a facts.yml fragment: underlay, MTU, uids
// of the users its workloads declare, WireGuard public key.
//
//	wlnet check [-d DIR] [-state DIR] [-run-user DIR]
//
// on a node, reports what apply cannot see: the ruleset as rendered, peers
// reachable, forwarding, holders, listeners and their owners, other
// firewalls on the overlay's hooks. Exits 1 if anything needs attention.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/check"
	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/facts"
	"github.com/osservatorionessuno/wlnet/internal/render"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "compile":
		if err := cmdCompile(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			os.Exit(1)
		}
	case "hosts":
		if err := cmdHosts(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			os.Exit(1)
		}
	case "apply", "watch":
		if err := cmdApply(os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			os.Exit(1)
		}
	case "facts":
		if err := cmdFacts(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			os.Exit(1)
		}
	case "check":
		ok, err := cmdCheck(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			os.Exit(1)
		}
		if !ok {
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]\n"+
		"       wlnet hosts -d decl.yml [-json]\n"+
		"       wlnet apply [-d DIR] [-state DIR] [-run-user DIR] [-node NODE] up|down\n"+
		"       wlnet watch [-d DIR] [-state DIR] [-run-user DIR]\n"+
		"       wlnet facts -d decl.yml -n NODE [-interface IF] [-underlay ADDR/LEN] [-key FILE] [-genkey]\n"+
		"       wlnet check [-d DIR] [-state DIR] [-run-user DIR]\n"+
		"       wlnet version")
	os.Exit(2)
}

func cmdCompile(args []string) error {
	fs := flag.NewFlagSet("compile", flag.ExitOnError)
	declPath := fs.String("d", "", "declarations file")
	factsPath := fs.String("f", "", "facts file")
	node := fs.String("n", "", "node to compile for")
	outDir := fs.String("o", "", "write files under this directory instead of printing them")
	asPlan := fs.Bool("plan", false, "print the plan as JSON instead of rendering it")
	_ = fs.Parse(args)
	if *declPath == "" || *factsPath == "" || *node == "" {
		fs.Usage()
		os.Exit(2)
	}

	d, err := decl.LoadDeclarations(*declPath)
	if err != nil {
		return err
	}
	f, err := decl.LoadFacts(*factsPath)
	if err != nil {
		return err
	}
	p, err := compile.Compile(d, f, *node)
	if err != nil {
		return err
	}
	for _, w := range p.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}

	if *asPlan {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}

	hosts, err := compile.Hosts(d)
	if err != nil {
		return err
	}
	files, err := render.Files(p, hosts, d.Overlay.Domain)
	if err != nil {
		return err
	}
	paths := slices.Sorted(maps.Keys(files))

	if *outDir == "" {
		for _, path := range paths {
			fmt.Printf("==> /%s (%04o) <==\n%s\n", path, files[path].Mode, files[path].Data)
		}
		return nil
	}
	for _, path := range paths {
		dst := filepath.Join(*outDir, path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f := files[path]
		if err := os.WriteFile(dst, f.Data, os.FileMode(f.Mode)); err != nil {
			return err
		}
		// WriteFile keeps an existing file's mode.
		if err := os.Chmod(dst, os.FileMode(f.Mode)); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "wrote", dst)
	}
	return nil
}

func cmdHosts(args []string) error {
	fs := flag.NewFlagSet("hosts", flag.ExitOnError)
	declPath := fs.String("d", "", "declarations file")
	asJSON := fs.Bool("json", false, "print JSON instead of an /etc/hosts fragment")
	_ = fs.Parse(args)
	if *declPath == "" {
		fs.Usage()
		os.Exit(2)
	}
	d, err := decl.LoadDeclarations(*declPath)
	if err != nil {
		return err
	}
	if !*asJSON {
		hosts, err := compile.Hosts(d)
		if err != nil {
			return err
		}
		_, err = fmt.Print(render.HostsFile(hosts, d.Overlay.Domain))
		return err
	}
	nodes, workloads, err := compile.Addresses(d)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Domain    string                           `json:"domain"`
		Nodes     map[string]netip.Addr            `json:"nodes"`
		Workloads map[string]map[string]netip.Addr `json:"workloads"`
	}{d.Overlay.Domain, nodes, workloads})
}

func cmdApply(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("d", "/etc/wlnet", "the compiled files: plan.json and the rendered ruleset, config and batches")
	state := fs.String("state", "/run/wlnet", "apply's state and lock")
	runUser := fs.String("run-user", "/run/user", "users' runtime directories, where rootless Podman keeps its pause PID")
	node := fs.String("node", "", "down: the node, when the plan cannot be loaded")
	_ = fs.Parse(args)
	a := apply.New(*dir)
	a.StateDir, a.RunUser = *state, *runUser
	if cmd == "watch" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return a.Watch(ctx)
	}
	switch fs.Arg(0) {
	case "up":
		p, err := a.Load()
		if err != nil {
			return err
		}
		return a.Up(p)
	case "down":
		// Down needs only the node, so it works without a readable plan.
		n := *node
		if p, err := a.Load(); err == nil && n == "" {
			n = p.Node
		}
		if n == "" {
			n = a.Node()
		}
		return a.Down(n)
	}
	fmt.Fprintln(os.Stderr, "usage: wlnet apply [-d DIR] [-state DIR] [-run-user DIR] [-node NODE] up|down")
	os.Exit(2)
	return nil
}

func cmdFacts(args []string) error {
	fs := flag.NewFlagSet("facts", flag.ExitOnError)
	declPath := fs.String("d", "", "declarations file")
	node := fs.String("n", "", "this node's name in the declarations")
	x := facts.New()
	fs.StringVar(&x.Interface, "interface", "", "underlay interface (default: the default route's)")
	underlay := fs.String("underlay", "", "underlay address/prefix peers reach (behind 1:1 NAT: the public one)")
	fs.StringVar(&x.KeyFile, "key", x.KeyFile, "WireGuard private key")
	fs.BoolVar(&x.GenKey, "genkey", false, "create the WireGuard private key if missing")
	_ = fs.Parse(args)
	if *declPath == "" || *node == "" {
		fs.Usage()
		os.Exit(2)
	}
	if *underlay != "" {
		u, err := netip.ParsePrefix(*underlay)
		if err != nil {
			return fmt.Errorf("-underlay: %w", err)
		}
		x.Underlay = u
	}
	d, err := decl.LoadDeclarations(*declPath)
	if err != nil {
		return err
	}
	r, err := x.Discover(d, *node)
	if err != nil {
		return err
	}
	return facts.Write(os.Stdout, *node, r)
}

func cmdCheck(args []string) (bool, error) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	dir := fs.String("d", "/etc/wlnet", "the compiled files")
	state := fs.String("state", "/run/wlnet", "apply's state")
	runUser := fs.String("run-user", "/run/user", "users' runtime directories, where rootless Podman keeps its pause PID")
	_ = fs.Parse(args)
	a := apply.New(*dir)
	a.StateDir, a.RunUser = *state, *runUser
	p, err := a.Load()
	if err != nil {
		return false, err
	}
	ok := true
	for _, f := range check.Run(a, p) {
		fmt.Println(f)
		ok = ok && f.Level != check.Warn
	}
	return ok, nil
}
