// Package apply brings a node to its plan using ip, nft and wg, from the
// plan and the files rendered next to it in Dir. Up is idempotent: every
// owned object (links wln*, namespaces wln-<node>.*, routes and rules of
// protocol 47, the table inet wlnet) ends up as planned without disturbing
// running workloads. Down removes them all.
package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// Runner runs a command and returns its standard output.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

// Exec runs real commands; a failure's error carries the command's stderr.
// Every command has a deadline: a hung one would hold the lock, and at boot
// everything ordered after the overlay. Container runtimes get a short one
// (a stuck daemon is common); callers treat their failure as "not running".
type Exec struct{}

const (
	commandTimeout = 30 * time.Second
	runtimeTimeout = 10 * time.Second
)

func (e Exec) Run(name string, args ...string) (string, error) {
	return e.RunStdin("", name, args...)
}

// RunStdin is Run with stdin fed to the command.
func (Exec) RunStdin(stdin, name string, args ...string) (string, error) {
	timeout := commandTimeout
	if name == "docker" || name == "podman" {
		timeout = runtimeTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		switch {
		case ctx.Err() != nil:
			msg = fmt.Sprintf("no answer after %s", timeout)
		case msg == "":
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), msg)
	}
	return out.String(), nil
}

// Applier applies the plan in Dir. The other paths are the host's and can
// be changed for tests.
type Applier struct {
	Dir      string // plan.json and the rendered files (/etc/wlnet)
	StateDir string // what apply remembers between runs (/run/wlnet)
	NetnsDir string // named network namespaces (/run/netns)
	Proc     string // /proc
	Run      Runner
	Log      io.Writer // notices: workloads left unwired, and why
}

// New returns an Applier for the host's standard paths.
func New(dir string) *Applier {
	return &Applier{Dir: dir, StateDir: "/run/wlnet", NetnsDir: "/run/netns", Proc: "/proc",
		Run: Exec{}, Log: os.Stderr}
}

// Load reads the plan, refusing one of another format version.
func (a *Applier) Load() (*plan.Plan, error) {
	b, err := os.ReadFile(filepath.Join(a.Dir, "plan.json"))
	if err != nil {
		return nil, err
	}
	var p plan.Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("plan.json: %w", err)
	}
	if p.Version != plan.Version {
		return nil, fmt.Errorf("plan.json: format version %d, this wlnet applies %d: compile and apply with the same release",
			p.Version, plan.Version)
	}
	return &p, nil
}

// lock serializes appliers on one node, since the service and the watcher
// may start one at the same time. The lock file lives in StateDir because
// deploy tools replace the files in Dir by renaming, which would give two
// appliers different files to lock.
func (a *Applier) lock() (func(), error) {
	if err := os.MkdirAll(a.StateDir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(a.StateDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (a *Applier) ip(args ...string) error {
	_, err := a.Run.Run("ip", args...)
	return err
}

func (a *Applier) notice(format string, args ...any) {
	if a.Log != nil {
		_, _ = fmt.Fprintf(a.Log, "apply: "+format+"\n", args...)
	}
}

// Up applies the plan.
func (a *Applier) Up(p *plan.Plan) error {
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()

	if err := os.WriteFile(filepath.Join(a.StateDir, "node"), []byte(p.Node), 0o644); err != nil {
		return err
	}
	// The identity filter goes first, so no overlay address exists without it.
	if err := a.loadFilter(); err != nil {
		return err
	}
	if err := a.dummy(); err != nil {
		return err
	}
	if err := a.transport(p); err != nil {
		return err
	}
	wired, err := a.namespaces(p)
	if err != nil {
		return err
	}
	var addrs []string
	for _, ad := range p.Addresses {
		addrs = append(addrs, ad.Prefix.String())
	}
	if err := a.syncAddrs("", plan.DummyLink, addrs); err != nil {
		return err
	}

	// Routes and rules are flushed and re-added, a gap of milliseconds.
	proto := strconv.Itoa(plan.RouteProtocol)
	steps := [][]string{
		{"-6", "rule", "flush", "protocol", proto},
		{"-6", "route", "flush", "table", "all", "proto", proto},
		{"-6", "-batch", filepath.Join(a.Dir, "routes.batch")},
	}
	for _, w := range wired {
		steps = append(steps, []string{"-6", "-batch", filepath.Join(a.Dir, "routes-"+w+".batch")})
	}
	steps = append(steps, []string{"-6", "-batch", filepath.Join(a.Dir, "rules.batch")})
	for _, s := range steps {
		if err := a.ip(s...); err != nil {
			return err
		}
	}
	return nil
}

// counterRE matches a named counter as rendered, without values.
var counterRE = regexp.MustCompile(`(?m)^(\s*counter (\w+)) \{\}$`)

// loadFilter replaces the table atomically (nft -f), every time: a table
// whose rules were flushed still exists, and skipping the reload would
// leave every overlay address up with no identity filter. The counters
// would reset with the table, so their current values are carried into the
// ruleset loaded. The number of rules loaded is kept for wlnet check.
func (a *Applier) loadFilter() error {
	b, err := os.ReadFile(filepath.Join(a.Dir, "wlnet.nft"))
	if err != nil {
		return err
	}
	counts := a.counters()
	ruleset := counterRE.ReplaceAllStringFunc(string(b), func(m string) string {
		sub := counterRE.FindStringSubmatch(m)
		c, ok := counts[sub[2]]
		if !ok {
			return m
		}
		return fmt.Sprintf("%s { packets %d bytes %d }", sub[1], c[0], c[1])
	})
	if err := os.MkdirAll(a.StateDir, 0o755); err != nil {
		return err
	}
	loaded := filepath.Join(a.StateDir, "wlnet.nft")
	if err := os.WriteFile(loaded, []byte(ruleset), 0o644); err != nil {
		return err
	}
	if _, err := a.Run.Run("nft", "-f", loaded); err != nil {
		return err
	}
	n, err := a.Rules()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(a.StateDir, "rules"), []byte(strconv.Itoa(n)), 0o644)
}

// counters returns the table's named counters as packets and bytes, or nil
// if the table is gone.
func (a *Applier) counters() map[string][2]uint64 {
	out, err := a.Run.Run("nft", "-j", "list", "counters", "table", "inet", plan.Table)
	if err != nil {
		return nil
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	counts := map[string][2]uint64{}
	for _, e := range doc.Nftables {
		if c := e.Counter; c != nil {
			counts[c.Name] = [2]uint64{c.Packets, c.Bytes}
		}
	}
	return counts
}

// Rules counts the rules now in the table; an error if it is gone.
func (a *Applier) Rules() (int, error) {
	out, err := a.Run.Run("nft", "-j", "list", "table", "inet", plan.Table)
	if err != nil {
		return 0, err
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return 0, fmt.Errorf("nft -j list table: %w", err)
	}
	n := 0
	for _, e := range doc.Nftables {
		if _, ok := e["rule"]; ok {
			n++
		}
	}
	return n, nil
}

// dummy sets up the dummy link that holds the global addresses of the node
// and its process workloads.
func (a *Applier) dummy() error {
	if a.ip("link", "show", plan.DummyLink) != nil {
		if err := a.ip("link", "add", plan.DummyLink, "type", "dummy"); err != nil {
			return err
		}
	}
	for _, s := range [][]string{
		{"link", "set", plan.DummyLink, "addrgenmode", "none"},
		{"link", "set", plan.DummyLink, "up"},
		{"-6", "addr", "flush", "dev", plan.DummyLink, "scope", "link"},
	} {
		if err := a.ip(s...); err != nil {
			return err
		}
	}
	return nil
}

func (a *Applier) transport(p *plan.Plan) error {
	wg := p.WireGuard
	if wg == nil || wg.External {
		_ = a.ip("link", "del", plan.WireGuardLink)
	}
	switch {
	case wg == nil:
		return nil
	case wg.External:
		return a.verifyLink(wg)
	}
	if a.ip("link", "show", plan.WireGuardLink) != nil {
		if err := a.ip("link", "add", plan.WireGuardLink, "type", "wireguard"); err != nil {
			return err
		}
	}
	if err := a.ip("link", "set", plan.WireGuardLink, "mtu", strconv.Itoa(p.MTU)); err != nil {
		return err
	}
	// setconf would drop peers' sessions, cutting their traffic until they
	// re-handshake.
	for _, args := range [][]string{
		{"syncconf", plan.WireGuardLink, filepath.Join(a.Dir, "wireguard.conf")},
		{"set", plan.WireGuardLink, "private-key", filepath.Join(a.Dir, "wireguard.key")},
	} {
		if _, err := a.Run.Run("wg", args...); err != nil {
			return err
		}
	}
	return a.ip("link", "set", plan.WireGuardLink, "up")
}

// verifyLink checks, without changing it, that each peer of an external
// WireGuard link has its node's prefixes in AllowedIPs.
func (a *Applier) verifyLink(wg *plan.WireGuard) error {
	if a.ip("link", "show", wg.Link) != nil {
		return fmt.Errorf("transport link %s does not exist", wg.Link)
	}
	out, err := a.Run.Run("wg", "show", wg.Link, "allowed-ips")
	if err != nil {
		return err
	}
	allowed := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			allowed[f[0]] = f[1:]
		}
	}
	var missing []string
	for _, peer := range wg.Peers {
		for _, pfx := range peer.AllowedIPs {
			if !slices.Contains(allowed[peer.PublicKey], pfx.String()) {
				missing = append(missing, peer.Node+":"+pfx.String())
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s lacks overlay AllowedIPs (node:prefix): %s; add them to those peers "+
			"in the configuration that manages %s", wg.Link, strings.Join(missing, " "), wg.Link)
	}
	return nil
}

// namespaces wires every netns workload and removes this node's stale
// namespaces. It returns the adopted and rootless workloads it wired, whose
// routes are applied only then.
func (a *Applier) namespaces(p *plan.Plan) ([]string, error) {
	if len(p.Namespaces) > 0 {
		// Forwarding is host-wide and can stop router advertisements being
		// accepted on the underlay, so it is checked, never set.
		b, err := os.ReadFile(filepath.Join(a.Proc, "sys/net/ipv6/conf/all/forwarding"))
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			return nil, errors.New("namespaced workloads need IPv6 forwarding: set net.ipv6.conf.all.forwarding=1 " +
				"(and accept_ra=2 on the underlay interface if it relies on router advertisements)")
		}
	}
	var wired []string
	planned := map[string]bool{}
	for _, n := range p.Namespaces {
		planned[n.Name] = true
		if n.Runtime == "" {
			if _, err := os.Stat(filepath.Join(a.NetnsDir, n.Name)); err != nil {
				if err := a.ip("netns", "add", n.Name); err != nil {
					return nil, err
				}
			}
			if err := a.wire(p, n); err != nil {
				return nil, err
			}
			continue
		}
		ok, err := a.adopt(n)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if err := a.wire(p, n); err != nil {
			return nil, err
		}
		wired = append(wired, n.Workload)
	}

	out, err := a.Run.Run("ip", "netns", "list")
	if err != nil {
		return nil, err
	}
	prefix := plan.NamespacePrefix + p.Node + "."
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], prefix) && !planned[f[0]] {
			a.unwire(f[0])
		}
	}
	return wired, nil
}

// adopt points the namespace's name at its container's current namespace,
// releasing a restarted container's old one. It reports whether there is
// something to wire.
func (a *Applier) adopt(n plan.Namespace) (bool, error) {
	out, err := a.Run.Run(n.Runtime, "inspect", "-f", "{{.State.Pid}}", n.Container)
	pid := strings.TrimSpace(out)
	if err != nil || pid == "" || pid == "0" {
		a.notice("%s: %s container %s is not running; wired by apply up once it runs", n.Workload, n.Runtime, n.Container)
		a.unwire(n.Name)
		return false, nil
	}
	if Inode(filepath.Join(a.NetnsDir, n.Name)) != Inode(filepath.Join(a.Proc, pid, "ns/net")) {
		a.unwire(n.Name)
		if err := a.ip("netns", "attach", n.Name, pid); err != nil {
			return false, err
		}
	}
	if a.ip("link", "show", n.Link) != nil && a.ip("-n", n.Name, "link", "show", plan.NamespaceLink) == nil {
		a.notice("%s: %s container %s already has an interface %s, not the overlay's",
			n.Workload, n.Runtime, n.Container, plan.NamespaceLink)
		_ = a.ip("netns", "del", n.Name)
		return false, nil
	}
	return true, nil
}

// Inode identifies a network namespace (nsfs) through any path to it; 0 if
// there is none.
func Inode(path string) uint64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// wire gives a namespace its veth, address and overlay route. Only the
// overlay is routed via the veth; a runtime's own network is left alone.
func (a *Applier) wire(p *plan.Plan, n plan.Namespace) error {
	mtu := strconv.Itoa(n.MTU)
	if a.ip("link", "show", n.Link) != nil {
		if err := a.ip("link", "add", n.Link, "type", "veth", "peer", "name", plan.NamespaceLink, "netns", n.Name); err != nil {
			return err
		}
	}
	for _, s := range [][]string{
		{"link", "set", n.Link, "mtu", mtu, "up"},
		{"-6", "addr", "replace", "fe80::1/64", "dev", n.Link, "nodad"},
		{"-n", n.Name, "link", "set", "lo", "up"},
		{"-n", n.Name, "link", "set", plan.NamespaceLink, "mtu", mtu, "up"},
	} {
		if err := a.ip(s...); err != nil {
			return err
		}
	}
	if err := a.syncAddrs(n.Name, plan.NamespaceLink, []string{netip.PrefixFrom(n.Addr, 128).String()}); err != nil {
		return err
	}
	return a.ip("-n", n.Name, "-6", "route", "replace", p.Identity.OverlayPrefix.String(),
		"via", "fe80::1", "dev", plan.NamespaceLink, "src", n.Addr.String())
}

// unwire removes a namespace's veth and its name. A namespace apply created
// goes with its name; an adopted one stays with its container.
func (a *Applier) unwire(name string) {
	_ = a.ip("-n", name, "link", "del", plan.NamespaceLink)
	_ = a.ip("netns", "del", name)
}

// syncAddrs leaves dev in namespace ns (the host for "") with exactly want
// as global addresses, touching only the differences.
func (a *Applier) syncAddrs(ns, dev string, want []string) error {
	nsip := func(args ...string) (string, error) {
		if ns != "" {
			args = append([]string{"-n", ns}, args...)
		}
		return a.Run.Run("ip", args...)
	}
	out, err := nsip("-6", "-o", "addr", "show", "dev", dev, "scope", "global")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || slices.Contains(want, f[3]) {
			continue
		}
		if _, err := nsip("-6", "addr", "del", f[3], "dev", dev); err != nil {
			return err
		}
	}
	for _, w := range want {
		if _, err := nsip("-6", "addr", "replace", w, "dev", dev, "nodad"); err != nil {
			return err
		}
	}
	return nil
}

// Node returns the node the last Up applied. Down needs only that, so it
// works even when the plan cannot be loaded.
func (a *Applier) Node() string {
	b, _ := os.ReadFile(filepath.Join(a.StateDir, "node"))
	return strings.TrimSpace(string(b))
}

// Down removes everything the overlay owns on node, found by the ownership
// markers alone.
func (a *Applier) Down(node string) error {
	if node == "" {
		return errors.New("node unknown: no plan and no record of an earlier apply up; pass -node")
	}
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	proto := strconv.Itoa(plan.RouteProtocol)
	_ = a.ip("-6", "rule", "flush", "protocol", proto)
	_ = a.ip("-6", "route", "flush", "table", "all", "proto", proto)
	if out, err := a.Run.Run("ip", "netns", "list"); err == nil {
		prefix := plan.NamespacePrefix + node + "."
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], prefix) {
				a.unwire(f[0])
			}
		}
	}
	_ = a.ip("link", "del", plan.WireGuardLink)
	_ = a.ip("link", "del", plan.DummyLink)
	_, _ = a.Run.Run("nft", "delete", "table", "inet", plan.Table)
	for _, f := range []string{"wlnet.nft", "rules", "node"} {
		_ = os.Remove(filepath.Join(a.StateDir, f))
	}
	return nil
}
