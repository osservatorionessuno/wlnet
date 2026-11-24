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
	"sync"
	"syscall"
	"time"
	"unsafe"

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
	RunUser  string // users' runtime directories (/run/user): rootless Podman's pause PID
	Run      Runner
	Log      io.Writer // notices: workloads left unwired, and why
}

// DefaultDir holds the compiled files and DefaultStateDir apply's state.
const DefaultDir, DefaultStateDir = "/etc/wlnet", "/run/wlnet"

// New returns an Applier for the host's standard paths.
func New(dir string) *Applier {
	return &Applier{Dir: dir, StateDir: DefaultStateDir, NetnsDir: "/run/netns", Proc: "/proc",
		RunUser: "/run/user", Run: Exec{}, Log: os.Stderr}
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

// Up applies p and records whether it is incomplete: it failed, or left a
// workload waiting, such as a rootless user without a Podman user namespace.
// The watcher retries an incomplete apply.
func (a *Applier) Up(p *plan.Plan) error { return a.apply(p, false) }

// reapply is the watcher's Up: only on a node whose overlay is up, decided
// under apply's lock: a watcher must never bring back a wlnet apply down
// stopped, or start one no apply up has. Up writes the node's name first
// thing, failing or not, and down removes it, so a failed first apply up is
// still retried.
func (a *Applier) reapply(p *plan.Plan) error { return a.apply(p, true) }

// errStopped is reapply's error on a node whose overlay is not up.
var errStopped = errors.New("the overlay is not up on this node (apply down, or no apply up yet)")

// Retried is an apply up that failed after recording the node, so the
// watcher retries it. wlnet.service starts with `apply -retry up`, which
// then exits 0 so that stopping the service still runs apply down; its
// reload uses plain `apply up`, which reports the failure.
type Retried struct{ Err error }

func (e *Retried) Error() string { return e.Err.Error() + " (recorded; wlnet watch retries it)" }
func (e *Retried) Unwrap() error { return e.Err }

// apply runs up and records its outcome under one hold of the lock, so no
// other apply's outcome can come between them.
func (a *Applier) apply(p *plan.Plan, onlyIfUp bool) error {
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if onlyIfUp && !Exists(filepath.Join(a.StateDir, "node")) {
		return errStopped
	}
	if a.Withdrawn() {
		// Recorded first, so an apply that dies halfway leaves a failure the
		// next watcher retries even though the mark is gone by then.
		a.record("putting back an overlay a watcher withdrew")
	}
	var waiting []string
	err = a.up(p, &waiting)
	why := ""
	switch {
	case err != nil:
		why = err.Error()
	case len(waiting) > 0:
		why = waitingFor + strings.Join(waiting, ", ")
	}
	a.record(why)
	if err != nil && Exists(filepath.Join(a.StateDir, "node")) {
		return &Retried{err}
	}
	return err
}

// failed records why an apply could not start, such as a plan that does
// not load, if the overlay is up, so the watcher retries it.
func (a *Applier) failed(why string) {
	unlock, err := a.lock()
	if err != nil {
		return
	}
	defer unlock()
	if Exists(filepath.Join(a.StateDir, "node")) {
		a.record(why)
	}
}

// record keeps why an apply up was incomplete, for the watcher; "" clears
// it. The caller holds the lock.
func (a *Applier) record(why string) {
	f := filepath.Join(a.StateDir, "incomplete")
	if why == "" {
		_ = os.Remove(f)
	} else if os.MkdirAll(a.StateDir, 0o755) == nil {
		_ = os.WriteFile(f, []byte(why+"\n"), 0o644)
	}
}

// waitingFor prefixes the record of an apply that is incomplete only
// because rootless workloads wait.
const waitingFor = "waiting: "

// Incomplete returns why the last apply up was incomplete, or "".
func (a *Applier) Incomplete() string {
	b, _ := os.ReadFile(filepath.Join(a.StateDir, "incomplete"))
	return strings.TrimSpace(string(b))
}

// Failed returns why the last apply up failed, or "" if it completed or
// only waits for rootless workloads.
func (a *Applier) Failed() string {
	if why := a.Incomplete(); failure(why) {
		return why
	}
	return ""
}

// up applies p. The caller holds the lock.
func (a *Applier) up(p *plan.Plan, waiting *[]string) error {
	if err := os.WriteFile(filepath.Join(a.StateDir, "node"), []byte(p.Node), 0o644); err != nil {
		return err
	}
	if err := a.requireJSON(); err != nil {
		return err
	}
	// The identity filter goes first, so no overlay address exists without it.
	err := a.loadFilter()
	if err == nil {
		// With the filter in place a withdrawal is over, whatever fails next.
		_ = os.Remove(filepath.Join(a.StateDir, withdrawnFile))
	}
	if err != nil {
		if errors.Is(err, errUnrecorded) {
			return err
		}
		return a.failClosed(p, err)
	}
	if err := a.dummy(); err != nil {
		return err
	}
	fresh, err := a.transport(p)
	if err != nil {
		return err
	}
	wired, w, err := a.namespaces(p)
	*waiting = w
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
	if err := a.flushRouting(); err != nil {
		return err
	}
	// -force goes on past a bad line, such as a next hop not reachable yet at
	// boot, so one failure costs only that route.
	batches := []string{"routes.batch"}
	for _, w := range wired {
		batches = append(batches, "routes-"+w+".batch")
	}
	var errs []error
	for _, b := range batches {
		if err := a.ip("-force", "-6", "-batch", filepath.Join(a.Dir, b)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b, err))
		}
	}
	if err := a.userTables(p, wired); err != nil {
		errs = append(errs, err)
	}
	if fresh {
		a.greet(p)
	}
	return errors.Join(errs...)
}

// greet pings each peer node once. A new WireGuard link has no sessions
// while peers still send with the old ones, and a peer re-handshakes only
// after about 15 s unanswered. A queued packet makes this node start the
// handshake now; no answer is needed.
func (a *Applier) greet(p *plan.Plan) {
	var wg sync.WaitGroup
	for _, peer := range p.WireGuard.Peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = a.Run.Run("ping", "-6", "-c1", "-W1", "-I", p.NodeAddress.String(), p.PeerAddresses[peer.Node].String())
		}()
	}
	wg.Wait()
}

// userTables fills each per-user table and adds its rule, one batch per
// table, built here: only apply knows which adopted namespaces are wired
// (routes through the others' veths would fail) and which tables are
// another tool's. The tables are the overlay's by number only: with its own
// routes flushed, anything left in one is someone else's, and a rule would
// send that user's traffic through it, so that workload gets no table and
// no rule, and only it.
func (a *Applier) userTables(p *plan.Plan, wired []string) error {
	unwired := map[string]bool{}
	for _, n := range p.Namespaces {
		if n.Waits() && !slices.Contains(wired, n.Workload) {
			unwired[n.Link] = true
		}
	}
	dir := filepath.Join(a.StateDir, "tables")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var errs []error
	for _, u := range p.UserRules {
		t := strconv.Itoa(u.Table)
		if out, err := a.Run.Run("ip", "-6", "route", "show", "table", t); err == nil && strings.TrimSpace(out) != "" {
			errs = append(errs, fmt.Errorf("workload %s: routing table %s holds routes the overlay did not add, "+
				"so its rule is not added: its connections leave from the node's address, and receivers, "+
				"whose flows name %s's address, refuse them", u.Workload, t, u.Workload))
			continue
		}
		var b strings.Builder
		for _, r := range u.Routes {
			if !unwired[r.Dev] {
				b.WriteString(r.Batch())
			}
		}
		b.WriteString(u.Batch())
		f := filepath.Join(dir, t+".batch")
		if err := os.WriteFile(f, []byte(b.String()), 0o644); err != nil {
			return err
		}
		if err := a.ip("-force", "-6", "-batch", f); err != nil {
			errs = append(errs, fmt.Errorf("workload %s's table %s: %w", u.Workload, t, err))
		}
	}
	return errors.Join(errs...)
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

// withdrawnFile marks an overlay a watcher withdrew while backing off. It
// is written before the withdrawal and removed once an apply up loads the
// filter, or by apply down. A watcher that starts and finds it re-applies.
const withdrawnFile = "withdrawn"

// Withdrawn reports whether a watcher withdrew the overlay and no apply has
// loaded the filter since.
func (a *Applier) Withdrawn() bool { return Exists(filepath.Join(a.StateDir, withdrawnFile)) }

// Exists reports whether path exists, whatever it is.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// flushRouting removes every route and rule of wlnet's protocol.
func (a *Applier) flushRouting() error {
	proto := strconv.Itoa(plan.RouteProtocol)
	if err := a.ip("-6", "rule", "flush", "protocol", proto); err != nil {
		return err
	}
	return a.ip("-6", "route", "flush", "table", "all", "proto", proto)
}

// namespacesOf returns the names of node's namespaces, by their prefix.
func (a *Applier) namespacesOf(node string) ([]string, error) {
	out, err := a.Run.Run("ip", "netns", "list")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], plan.NamespacePrefix+node+".") {
			names = append(names, f[0])
		}
	}
	return names, nil
}

// withdraw removes node's overlay addresses, namespace wiring, routes and
// rules, keeping links and namespace names so the workloads are wired again
// once the filter is back.
func (a *Applier) withdraw(node string) {
	_ = a.flushRouting()
	_ = a.ip("-6", "addr", "flush", "dev", plan.DummyLink, "scope", "global")
	names, _ := a.namespacesOf(node)
	for _, name := range names {
		_ = a.ip("-n", name, "link", "del", plan.NamespaceLink)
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

// transport reports whether it created the WireGuard link.
func (a *Applier) transport(p *plan.Plan) (bool, error) {
	wg := p.WireGuard
	if wg == nil || wg.External {
		_ = a.ip("link", "del", plan.WireGuardLink)
	}
	switch {
	case wg == nil:
		return false, nil
	case wg.External:
		return false, a.verifyLink(wg)
	}
	fresh := a.ip("link", "show", plan.WireGuardLink) != nil
	if fresh {
		if err := a.ip("link", "add", plan.WireGuardLink, "type", "wireguard"); err != nil {
			return false, err
		}
	}
	if err := a.ip("link", "set", plan.WireGuardLink, "mtu", strconv.Itoa(p.MTU)); err != nil {
		return false, err
	}
	// setconf would drop peers' sessions, cutting their traffic until they
	// re-handshake.
	for _, args := range [][]string{
		{"syncconf", plan.WireGuardLink, filepath.Join(a.Dir, "wireguard.conf")},
		{"set", plan.WireGuardLink, "private-key", filepath.Join(a.Dir, plan.KeyFile)},
	} {
		if _, err := a.Run.Run("wg", args...); err != nil {
			return false, err
		}
	}
	return fresh, a.ip("link", "set", plan.WireGuardLink, "up")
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
			"in the configuration that manages %s (every node must be a direct peer: a /64 reached "+
			"through a hub is not its node's)", wg.Link, strings.Join(missing, " "), wg.Link)
	}
	return nil
}

// namespaces wires every netns workload and removes this node's stale
// namespaces. It returns the adopted and rootless workloads it wired, whose
// routes are applied only then.
func (a *Applier) namespaces(p *plan.Plan) (wired, waiting []string, err error) {
	if len(p.Namespaces) > 0 {
		// Forwarding is host-wide and can stop router advertisements being
		// accepted on the underlay, so it is checked, never set.
		if !a.Forwarding() {
			return nil, nil, errors.New("namespaced workloads need IPv6 forwarding: set net.ipv6.conf.all.forwarding=1 " +
				"(and accept_ra=2 on the underlay interface if it relies on router advertisements)")
		}
	}
	planned := map[string]bool{}
	for _, n := range p.Namespaces {
		planned[n.Name] = true
		ok := true
		switch {
		case n.Runtime != "":
			ok, err = a.adopt(n)
		case n.OwnerUID != 0:
			var waits bool
			if ok, waits = a.own(n); waits {
				waiting = append(waiting, n.Workload)
			}
		default:
			if _, statErr := os.Stat(filepath.Join(a.NetnsDir, n.Name)); statErr != nil {
				err = a.ip("netns", "add", n.Name)
			}
		}
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		if err := a.wire(p, n); err != nil {
			return nil, nil, err
		}
		if n.Waits() {
			wired = append(wired, n.Workload)
		}
	}

	names, err := a.namespacesOf(p.Node)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		if !planned[name] {
			a.retire(name)
		}
	}
	return wired, waiting, nil
}

// own makes n's namespace one inside its owner's Podman user namespace, so
// that user's rootless containers can join it (--network ns:). The pause
// process holds that user namespace; when it is recreated (a reboot,
// podman system migrate), the old network namespace can no longer be
// joined, and is created again in place. It reports whether n is there to
// wire, and whether n waits: for a usable Podman user namespace, or for the
// processes still in a stale namespace to end. Nothing the user controls
// (their pause.pid, their processes) fails the apply: only n waits.
func (a *Applier) own(n plan.Namespace) (ok, waits bool) {
	userns, current, why := a.Owned(n)
	if userns == nil {
		// A user without lingering who logs out loses /run/user/<uid>, but
		// their containers keep running.
		if pid := a.InUse(n.Name); pid != "" {
			a.notice("%s: %s; kept as it is: process %s is in it", n.Workload, why, pid)
			return true, false
		}
		a.notice("%s: %s; wired once there is one", n.Workload, why)
		a.unplug(n.Name)
		return false, true
	}
	defer func() { _ = userns.Close() }()
	if current {
		return true, false
	}
	if pid := a.InUse(n.Name); pid != "" {
		a.notice("%s: user %s's Podman user namespace changed, but process %s is still in the old one: "+
			"kept until it is empty, and new containers cannot join until then", n.Workload, n.Owner, pid)
		return true, true
	}
	a.unwire(n.Name) // none yet, or a stale one: its user namespace is gone
	pid, release, err := hold(userns)
	if err == nil {
		defer release()
		err = a.ip("netns", "attach", n.Name, pid)
	}
	if err != nil {
		a.notice("%s: no namespace in user %s's Podman user namespace: %v", n.Workload, n.Owner, err)
		return false, true
	}
	return true, false
}

// Owned opens n's owner's Podman user namespace through the pause process
// and reports whether n's namespace is in it; the caller closes it. With
// none usable it returns nil and why. All checks run on the open handle, so
// a reused pause PID cannot swap the namespace.
func (a *Applier) Owned(n plan.Namespace) (userns *os.File, current bool, why string) {
	none := fmt.Sprintf("user %s has no Podman user namespace yet", n.Owner)
	b, err := os.ReadFile(filepath.Join(a.RunUser, strconv.Itoa(n.OwnerUID), "libpod/tmp/pause.pid"))
	if err != nil {
		return nil, false, none + " (no pause process)"
	}
	pid := strings.TrimSpace(string(b))
	if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
		return nil, false, fmt.Sprintf("%s (its pause.pid holds %q, not a process)", none, pid)
	}
	f, err := os.Open(filepath.Join(a.Proc, pid, "ns/user"))
	if err != nil {
		return nil, false, none + " (its pause process is gone)"
	}
	id := handleID(f)
	switch uid, err := usernsOwner(f); {
	case err != nil || uid != n.OwnerUID:
		_ = f.Close()
		return nil, false, fmt.Sprintf("%s (process %s is not in a user namespace of theirs)", none, pid)
	case id == NamespaceID(filepath.Join(a.Proc, "self/ns/user")):
		_ = f.Close()
		return nil, false, fmt.Sprintf("%s (process %s is in the host's user namespace)", none, pid)
	}
	return f, nsOwner(filepath.Join(a.NetnsDir, n.Name)) == id, ""
}

// handleID identifies the namespace of an open nsfs file.
func handleID(f *os.File) NSID {
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil {
		return NSID{}
	}
	return NSID{uint64(st.Dev), st.Ino}
}

// usernsOwner returns the uid owning a user namespace (NS_GET_OWNER_UID).
// It is a variable for tests.
var usernsOwner = func(f *os.File) (int, error) {
	const nsGetOwnerUID = 0xb704
	var uid uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), nsGetOwnerUID, uintptr(unsafe.Pointer(&uid))); errno != 0 {
		return 0, errno
	}
	return int(uid), nil
}

// nsOwner returns the user namespace owning the network namespace at path
// (NS_GET_USERNS). It is a variable for tests.
var nsOwner = func(path string) NSID {
	f, err := os.Open(path)
	if err != nil {
		return NSID{}
	}
	defer func() { _ = f.Close() }()
	const nsGetUserNS = 0xb701
	fd, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), nsGetUserNS, 0)
	if errno != 0 {
		return NSID{}
	}
	u := os.NewFile(fd, "userns")
	defer func() { _ = u.Close() }()
	return handleID(u)
}

// hold starts a process in a new network namespace inside userns for ip
// netns attach to name, so ip netns sets up /run/netns and ip netns del
// undoes it cleanly. release ends the process. It is a variable for tests.
var hold = func(userns *os.File) (pid string, release func(), err error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	cmd := exec.CommandContext(ctx, "nsenter", "--user=/proc/self/fd/3", "--", "unshare", "-n", "sleep", "60")
	cmd.ExtraFiles = []*os.File{userns}
	if err := cmd.Start(); err != nil {
		cancel()
		return "", nil, err
	}
	release = func() { cancel(); _ = cmd.Wait() }
	pid = strconv.Itoa(cmd.Process.Pid)
	self := NamespaceID("/proc/self/ns/net")
	for range 100 {
		if id := NamespaceID("/proc/" + pid + "/ns/net"); id != (NSID{}) && id != self {
			return pid, release, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	release()
	return "", nil, errors.New("the holder did not enter a new network namespace")
}

// Forwarding reports whether IPv6 forwarding is on.
func (a *Applier) Forwarding() bool {
	b, err := os.ReadFile(filepath.Join(a.Proc, "sys/net/ipv6/conf/all/forwarding"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// HolderPID returns the PID of the container n adopts, or "" if it is not
// running.
func (a *Applier) HolderPID(n plan.Namespace) string {
	out, err := a.Run.Run(n.Runtime, "inspect", "-f", "{{.State.Pid}}", n.Container)
	if pid := strings.TrimSpace(out); err == nil && pid != "0" {
		return pid
	}
	return ""
}

// adopt points the namespace's name at its container's current namespace,
// releasing a restarted container's old one. It reports whether there is
// something to wire.
func (a *Applier) adopt(n plan.Namespace) (bool, error) {
	pid := a.HolderPID(n)
	if pid == "" {
		a.notice("%s: %s container %s is not running; wired by apply up once it runs", n.Workload, n.Runtime, n.Container)
		a.unwire(n.Name)
		return false, nil
	}
	if cur := NamespaceID(filepath.Join(a.Proc, pid, "ns/net")); cur == (NSID{}) ||
		NamespaceID(filepath.Join(a.NetnsDir, n.Name)) != cur {
		a.unwire(n.Name)
		// The container may stop or its PID be reused between inspect and
		// attach, so the result is checked against a fresh inspect.
		attachErr := a.ip("netns", "attach", n.Name, pid)
		if attachErr != nil || a.HolderPID(n) != pid ||
			NamespaceID(filepath.Join(a.NetnsDir, n.Name)) != NamespaceID(filepath.Join(a.Proc, pid, "ns/net")) {
			a.notice("%s: %s container %s stopped or changed while being adopted; wired by the next apply up",
				n.Workload, n.Runtime, n.Container)
			a.unwire(n.Name)
			return false, nil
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
	if err := a.ip("-n", n.Name, "-6", "route", "replace", p.Identity.OverlayPrefix.String(),
		"via", "fe80::1", "dev", plan.NamespaceLink, "src", n.Addr.String()); err != nil {
		return err
	}
	return a.strongHost(n)
}

// strongHost loads a filter inside the namespace that accepts the overlay
// address only through the overlay link or loopback. Linux accepts a packet
// for any local address on any interface, so a namespace that also has a
// runtime's network would take overlay traffic from it with forged sources.
// Removing the filter takes CAP_NET_ADMIN in the namespace, and only weakens
// the workload's own protection.
func (a *Applier) strongHost(n plan.Namespace) error {
	dir := filepath.Join(a.StateDir, "netns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f := filepath.Join(dir, n.Name+".nft")
	if err := os.WriteFile(f, []byte(strongHostRuleset(n.Addr)), 0o644); err != nil {
		return err
	}
	_, err := a.Run.Run("ip", "netns", "exec", n.Name, "nft", "-f", f)
	return err
}

func strongHostRuleset(addr netip.Addr) string {
	return fmt.Sprintf(`table inet %[1]s {}
delete table inet %[1]s

table inet %[1]s {
	counter foreign_drops {}

	chain input {
		type filter hook input priority -150; policy accept;

		# the overlay address only through the overlay
		ip6 daddr %[2]s iifname != { "%[3]s", "lo" } counter name "foreign_drops" drop
	}
}
`, NamespaceTable, addr, plan.NamespaceLink)
}

// NamespaceTable is the table apply keeps inside each wired namespace.
const NamespaceTable = "wlnet_ns"

// unplug removes a namespace's veth and filter, keeping its name so the
// next apply up wires it again.
func (a *Applier) unplug(name string) {
	_, _ = a.Run.Run("ip", "netns", "exec", name, "nft", "delete", "table", "inet", NamespaceTable)
	_ = os.Remove(filepath.Join(a.StateDir, "netns", name+".nft"))
	_ = a.ip("-n", name, "link", "del", plan.NamespaceLink)
}

// unwire unplugs a namespace and drops its name, for adopted namespaces
// whose container restarted or stopped.
func (a *Applier) unwire(name string) {
	a.unplug(name)
	_ = a.ip("netns", "del", name)
}

// retire unplugs a namespace apply no longer wires and drops its name only
// if no process is in it, since its processes would otherwise be left in a
// namespace nothing can wire again.
func (a *Applier) retire(name string) {
	a.unplug(name)
	if pid := a.InUse(name); pid != "" {
		a.notice("namespace %s kept: process %s is in it", name, pid)
		return
	}
	_ = a.ip("netns", "del", name)
}

// InUse returns a process in the named namespace, or "".
func (a *Applier) InUse(name string) string {
	id := NamespaceID(filepath.Join(a.NetnsDir, name))
	if id == (NSID{}) {
		return ""
	}
	entries, _ := os.ReadDir(a.Proc)
	for _, e := range entries {
		if e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		if NamespaceID(filepath.Join(a.Proc, e.Name(), "ns/net")) == id {
			return e.Name()
		}
	}
	return ""
}

// NSID identifies a namespace by its nsfs device and inode.
type NSID struct{ Dev, Ino uint64 }

// NamespaceID returns the namespace at path, or the zero NSID.
func NamespaceID(path string) NSID {
	fi, err := os.Stat(path)
	if err != nil {
		return NSID{}
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return NSID{uint64(st.Dev), st.Ino}
	}
	return NSID{}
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
// markers alone, except the names of namespaces a process is still in: a
// workload in one is wired again by the next up (systemctl restart runs
// down, then up). The names of the others go: an adopted one would keep a
// stopped container's namespace alive, a created one is created again.
func (a *Applier) Down(node string) error {
	if node == "" {
		return errors.New("node unknown: no plan and no record of an earlier apply up; pass -node")
	}
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	_ = a.flushRouting()
	names, _ := a.namespacesOf(node)
	for _, name := range names {
		a.retire(name)
	}
	_ = a.ip("link", "del", plan.WireGuardLink)
	_ = a.ip("link", "del", plan.DummyLink)
	_, _ = a.Run.Run("nft", "delete", "table", "inet", plan.Table)
	for _, f := range []string{"wlnet.nft", "ruleset.sha256", "node", "incomplete", withdrawnFile} {
		_ = os.Remove(filepath.Join(a.StateDir, f))
	}
	return nil
}
