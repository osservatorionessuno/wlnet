// Command wlnet compiles declarations into per-node configuration and
// applies it on the node. Its commands (flags: wlnet COMMAND -h):
//
//   - compile: renders one node's files from the declarations and facts,
//     printed or written under a directory (-o), or its plan as JSON (-plan).
//   - hosts: prints every node's, workload's and client's overlay address
//     as an /etc/hosts fragment, or as JSON (-json).
//   - client: prints a client's wg-quick configuration.
//   - facts: on a node, prints its facts as a facts.yml fragment.
//   - apply up|down: on a node, applies the compiled files, or removes
//     everything wlnet owns.
//   - watch: on a node, re-applies when what apply up placed is undone, an
//     adopted container starts or a workload's namespace changes, and
//     retries a failed apply.
//   - check: on a node, reports what apply cannot see, such as the live
//     ruleset, peer reachability, listeners and other firewalls on the
//     overlay's hooks. Exits 1 if anything needs attention.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"

	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/check"
	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/facts"
	"github.com/osservatorionessuno/wlnet/internal/render"
)

// version can be set at link time (-ldflags "-X main.version=...");
// otherwise it is the module version the go command stamps from VCS.
var version string

func moduleVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return "(devel)"
}

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	ok := true
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "compile":
		err = cmdCompile(args)
	case "hosts":
		err = cmdHosts(args)
	case "client":
		err = cmdClient(args)
	case "apply", "watch":
		err = cmdApply(cmd, args)
	case "facts":
		err = cmdFacts(args)
	case "check":
		ok, err = cmdCheck(args)
	case "version":
		fmt.Println(moduleVersion())
	case "-h", "-help", "--help", "help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "wlnet: unknown command %q\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "wlnet:", err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]\n"+
		"       wlnet hosts -d decl.yml [-json]\n"+
		"       wlnet client -d decl.yml -f facts.yml -c CLIENT [-merge]\n"+
		"       wlnet facts -d decl.yml -n NODE [-interface IF] [-underlay ADDR/LEN] [-key FILE] [-genkey]\n"+
		"       wlnet apply [-d DIR] [-state DIR] [-run-user DIR] [-node NODE] [-retry] up|down\n"+
		"       wlnet watch [-d DIR] [-state DIR] [-run-user DIR]\n"+
		"       wlnet check [-d DIR] [-state DIR] [-run-user DIR]\n"+
		"       wlnet version")
}

// applier defines the flags apply, watch and check share, and returns a
// function that builds the Applier once they are parsed.
func applier(fs *flag.FlagSet) func() *apply.Applier {
	dir := fs.String("d", apply.DefaultDir, "the compiled files: plan.json and the rendered ruleset, config and batches")
	state := fs.String("state", apply.DefaultStateDir, "apply's state and lock")
	runUser := fs.String("run-user", "/run/user", "users' runtime directories: rootless Podman's pause PID, and where rootless namespaces are joined")
	return func() *apply.Applier {
		a := apply.New(*dir)
		a.StateDir, a.RunUser = *state, *runUser
		return a
	}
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

	files, err := render.Files(p)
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
		names, err := compile.Names(d)
		if err != nil {
			return err
		}
		_, err = fmt.Print(render.HostsFile(names))
		return err
	}
	nodes, workloads, clients, err := compile.Addresses(d)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Domain    string                           `json:"domain"`
		Nodes     map[string]netip.Addr            `json:"nodes"`
		Workloads map[string]map[string]netip.Addr `json:"workloads"`
		Clients   map[string]netip.Addr            `json:"clients"`
	}{d.Overlay.Domain, nodes, workloads, clients})
}

func cmdClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	declPath := fs.String("d", "", "declarations file")
	factsPath := fs.String("f", "", "facts file")
	name := fs.String("c", "", "client to print the configuration of")
	merge := fs.Bool("merge", false, "print only what a device already peered with every node adds to its configuration")
	_ = fs.Parse(args)
	if *declPath == "" || *factsPath == "" || *name == "" {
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
	c, err := compile.Client(d, f, *name)
	if err != nil {
		return err
	}
	if *merge && d.Transport.Link == "" {
		return errors.New("-merge is for a device already peered over transport.link; without one, wlnet adds the peers itself")
	}
	if *merge {
		_, err = fmt.Print(render.ClientMerge(c))
		return err
	}
	if missing := c.NoEndpoint(); len(missing) > 0 {
		return fmt.Errorf("no endpoint for %s: over transport.link, clients reach a node at "+
			"nodes.<name>.endpoint; declare one, or use -merge on a device already peered with every node",
			strings.Join(missing, ", "))
	}
	_, err = fmt.Print(render.ClientConf(c))
	return err
}

func cmdApply(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	newApplier := applier(fs)
	node := fs.String("node", "", "down: the node, when the plan cannot be loaded")
	retry := fs.Bool("retry", false, "up: exit 0 when it fails part-way, recorded for wlnet watch to retry (wlnet.service's start)")
	_ = fs.Parse(args)
	a := newApplier()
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
		err = a.Up(p)
		if r := (*apply.Retried)(nil); *retry && errors.As(err, &r) {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			return nil
		}
		return err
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
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "wlnet apply: want up or down")
	} else {
		fmt.Fprintf(os.Stderr, "wlnet apply: want up or down, not %q\n", fs.Arg(0))
	}
	usage(os.Stderr)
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
	newApplier := applier(fs)
	_ = fs.Parse(args)
	a := newApplier()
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
