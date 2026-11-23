// Package apply brings a node to its plan using ip, nft and wg, from the
// plan and the files rendered next to it in Dir. Up is idempotent: every
// owned object (links wln*, namespaces wln-<node>.*, routes and rules of
// protocol 47, the table inet wlnet) ends up as planned without disturbing
// running workloads. Down removes them all.
package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/decl"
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

func (Exec) Run(name string, args ...string) (string, error) {
	timeout := commandTimeout
	if name == decl.NetnsRuntime {
		timeout = runtimeTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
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
func (a *Applier) lock() (func(), error) { return a.flock(syscall.LOCK_EX) }

// Shared takes the lock shared, for reading the node without seeing an
// apply halfway.
func (a *Applier) Shared() (func(), error) { return a.flock(syscall.LOCK_SH) }

func (a *Applier) flock(how int) (func(), error) {
	if err := os.MkdirAll(a.StateDir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(a.StateDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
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
	if err := a.requireJSON(); err != nil {
		return err
	}
	// The identity filter goes first, so no overlay address exists without it.
	if err := a.loadFilter(); err != nil {
		if errors.Is(err, errUnrecorded) {
			return err
		}
		return a.failClosed(p, err)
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

// errUnrecorded means the ruleset loaded but its digest was not recorded.
var errUnrecorded = errors.New("ruleset loaded, but not recorded")

// requireJSON checks that nft can list as JSON, which apply needs for
// digests and counters, before anything changes.
func (a *Applier) requireJSON() error {
	out, err := a.Run.Run("nft", "-j", "list", "tables")
	var doc struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err == nil {
		err = json.Unmarshal([]byte(out), &doc)
	}
	if err != nil {
		return fmt.Errorf("nft cannot list as JSON (nft -j), which apply needs; nothing changed: %w", err)
	}
	return nil
}

// counterRE matches a named counter as rendered, without values.
var counterRE = regexp.MustCompile(`(?m)^(\s*counter (\w+)) \{\}$`)

// loadFilter replaces the table atomically with nft -f every time, since a
// table whose rules were flushed still exists. The counters' current values
// are carried into the new ruleset. A digest of the loaded table is kept
// for wlnet check.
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
	digest, err := a.Digest()
	if err != nil {
		return fmt.Errorf("%w: %v", errUnrecorded, err)
	}
	return os.WriteFile(filepath.Join(a.StateDir, "ruleset.sha256"), []byte(digest), 0o644)
}

// failClosed handles a ruleset that did not load. nft -f is atomic, so the
// previous table is still in force unless another tool removed or altered
// it, or it cannot be verified. In that case the node withdraws from the
// overlay until an apply loads the filter again.
func (a *Applier) failClosed(p *plan.Plan, loadErr error) error {
	want, _ := os.ReadFile(filepath.Join(a.StateDir, "ruleset.sha256"))
	got, digestErr := a.Digest()
	if digestErr == nil && len(want) > 0 && got == strings.TrimSpace(string(want)) {
		return fmt.Errorf("ruleset not reloaded; the previous one, intact, stays in force: %w", loadErr)
	}
	state := "is gone or altered"
	if _, err := a.Run.Run("nft", "list", "table", "inet", plan.Table); err == nil && digestErr != nil {
		state = fmt.Sprintf("cannot be verified (%v)", digestErr)
	}
	a.withdraw(p.Node)
	return fmt.Errorf("ruleset not loaded, and the table in force %s: "+
		"withdrew this node from the overlay (addresses, namespace wiring, routes) rather than leave it "+
		"unprotected; it rejoins at the next apply that loads the filter: %w", state, loadErr)
}

// withdraw removes node's overlay addresses, namespace wiring, routes and
// rules, keeping links and namespace names so the workloads are wired again
// once the filter is back.
func (a *Applier) withdraw(node string) {
	proto := strconv.Itoa(plan.RouteProtocol)
	_ = a.ip("-6", "rule", "flush", "protocol", proto)
	_ = a.ip("-6", "route", "flush", "table", "all", "proto", proto)
	_ = a.ip("-6", "addr", "flush", "dev", plan.DummyLink, "scope", "global")
	if out, err := a.Run.Run("ip", "netns", "list"); err == nil {
		prefix := plan.NamespacePrefix + node + "."
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], prefix) {
				_ = a.ip("-n", f[0], "link", "del", plan.NamespaceLink)
			}
		}
	}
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

// Digest hashes the table as the kernel holds it, including every set
// element, ignoring handles, counter values and the order of set elements.
func (a *Applier) Digest() (string, error) {
	out, err := a.Run.Run("nft", "-j", "list", "table", "inet", plan.Table)
	if err != nil {
		return "", err
	}
	var doc struct {
		Nftables []map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return "", fmt.Errorf("nft -j list table: %w", err)
	}
	var objs []any
	for _, o := range doc.Nftables {
		if _, meta := o["metainfo"]; meta {
			continue
		}
		if c, ok := o["counter"].(map[string]any); ok {
			c["packets"], c["bytes"] = 0, 0
		}
		if set, ok := o["set"].(map[string]any); ok {
			if elems, ok := set["elem"].([]any); ok {
				sort.Slice(elems, func(i, j int) bool { return canonical(elems[i]) < canonical(elems[j]) })
			}
		}
		objs = append(objs, dropHandles(o))
	}
	sum := sha256.Sum256([]byte(canonical(objs)))
	return hex.EncodeToString(sum[:]), nil
}

func dropHandles(v any) any {
	switch x := v.(type) {
	case map[string]any:
		delete(x, "handle")
		for k, e := range x {
			x[k] = dropHandles(e)
		}
	case []any:
		for i, e := range x {
			x[i] = dropHandles(e)
		}
	}
	return v
}

// canonical returns v as JSON; encoding/json sorts map keys.
func canonical(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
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
	for _, f := range []string{"wlnet.nft", "ruleset.sha256", "node"} {
		_ = os.Remove(filepath.Join(a.StateDir, f))
	}
	return nil
}
