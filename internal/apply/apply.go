// Package apply brings a node to its plan using ip, nft and wg, from the
// plan and the files rendered next to it in Dir. Up is idempotent: every
// owned object (links wln*, namespaces wln-<node>.*, routes and rules of
// protocol 47, the table inet wlnet) ends up as planned without disturbing
// running workloads. Down removes them all.
package apply

import (
	"bytes"
	"cmp"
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
	"github.com/osservatorionessuno/wlnet/internal/render"
)

// Runner runs a command and returns its standard output.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

// Exec runs real commands; a failure's error carries the command's stderr.
// Every command has a deadline, since a hung one would hold the lock and,
// at boot, every unit ordered after wlnet. Container runtimes get a shorter
// one; callers treat their failure as "not running".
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
	Dir       string // plan.json and the rendered files (/etc/wlnet)
	StateDir  string // what apply remembers between runs (/run/wlnet)
	NetnsDir  string // named network namespaces (/run/netns)
	JoinDir   string // rootless workloads' namespaces for their users' containers (/run/wlnet/netns)
	HostsFile string // the host's hosts file (/etc/hosts)
	Proc      string // /proc
	RunUser   string // users' runtime directories (/run/user), for rootless Podman's pause PID
	Run       Runner
	Log       io.Writer // notices, such as workloads left unwired
}

// DefaultDir holds the compiled files and DefaultStateDir apply's state.
const DefaultDir, DefaultStateDir = "/etc/wlnet", "/run/wlnet"

// New returns an Applier for the host's standard paths.
func New(dir string) *Applier {
	return &Applier{Dir: dir, StateDir: DefaultStateDir, NetnsDir: "/run/netns", JoinDir: "/run/wlnet/netns", HostsFile: "/etc/hosts", Proc: "/proc",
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
	f, err := os.OpenFile(a.state(lockFile), os.O_CREATE|os.O_RDWR, 0o600)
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

// reapply is the watcher's Up. It applies only if the overlay is up, checked
// under the lock, so a watcher never undoes apply down or starts an overlay
// on its own. Up records the node before anything can fail, so a failed
// first apply up is still retried.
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
	if onlyIfUp && !a.isUp() {
		return errStopped
	}
	if a.Withdrawn() {
		// Recorded first, so an apply that dies halfway leaves a failure the
		// next watcher retries even though the mark is gone by then.
		a.record("putting back an overlay a watcher withdrew")
	}
	var waiting []string
	// Names first, so containers starting meanwhile see them: Podman
	// copies /etc/hosts when a container starts.
	namesErr := a.etcHosts(p)
	err = errors.Join(a.up(p, &waiting), namesErr)
	why := ""
	switch {
	case err != nil:
		why = err.Error()
	case len(waiting) > 0:
		why = waitingFor + strings.Join(waiting, ", ")
	}
	a.record(why)
	if err != nil && a.isUp() {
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
	if a.isUp() {
		a.record(why)
	}
}

// record keeps why an apply up was incomplete, for the watcher; "" clears
// it. The caller holds the lock.
func (a *Applier) record(why string) {
	f := a.state(incompleteFile)
	if why == "" {
		_ = os.Remove(f)
	} else {
		_ = os.WriteFile(f, []byte(why+"\n"), 0o644)
	}
}

// waitingFor prefixes the record of an apply that is incomplete only
// because rootless workloads wait.
const waitingFor = "waiting: "

// Incomplete returns why the last apply up was incomplete, or "".
func (a *Applier) Incomplete() string {
	b, _ := os.ReadFile(a.state(incompleteFile))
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
	if err := os.WriteFile(a.state(nodeFile), []byte(p.Node), 0o644); err != nil {
		return err
	}
	if err := a.requireJSON(); err != nil {
		return err
	}
	// The routing is recorded right after it is placed, so the watcher
	// repairs later differences but not this apply's own. An apply that
	// stops before then leaves no record; it is retried anyway.
	recorded := false
	defer func() {
		if !recorded {
			_ = os.Remove(a.state(routingDigest))
		}
	}()
	// Older kernels refuse an egress chain on a missing device: create the
	// transport (only) before the filter, else load the chain unhooked.
	fresh, linkErr := a.createLinks(p)
	_, old := a.kernelBefore(6, 17)
	unhooked := errors.Is(linkErr, errNoTransport) && old
	err := a.loadFilter(unhooked)
	if err != nil && linkErr != nil {
		err = errors.Join(linkErr, err)
	}
	if err == nil {
		// With the filter in place a withdrawal is over, whatever fails next.
		_ = os.Remove(a.state(withdrawnFile))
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
	created, err := a.transport(p)
	if err != nil {
		return err
	}
	fresh = fresh || created
	wired, w, failed, err := a.namespaces(p)
	*waiting = w
	if err != nil {
		return err
	}
	a.sweepVethEgress(false)
	var addrs []string
	for _, ad := range p.Addresses {
		addrs = append(addrs, ad.Prefix.String())
	}
	if err := a.syncAddrs("", plan.DummyLink, addrs); err != nil {
		return err
	}

	// Routes are replaced in place and rules added where missing; what the
	// plan no longer has is deleted after, so routes never go missing.
	oldRoutes, oldRules, err := a.routing()
	if err != nil {
		return err
	}
	// -force goes on past a bad line, such as a next hop not reachable yet at
	// boot, so one failure costs only that route.
	batches := []string{plan.RoutesBatch}
	for _, n := range p.Namespaces {
		if n.Waits() && slices.Contains(wired, n.Workload) {
			batches = append(batches, n.Batch())
		}
	}
	errs := []error{failed}
	if unhooked {
		errs = append(errs, fmt.Errorf("%s: transport link %s was missing when the filter loaded",
			notHooked, p.Identity.TransportLink))
	}
	failedBatch := map[string]bool{}
	for _, b := range batches {
		if err := a.ip("-force", "-6", "-batch", filepath.Join(a.Dir, b)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b, err))
			failedBatch[b] = true
		}
	}
	users, wanted, err := a.userTables(p, wired, oldRules)
	if err != nil {
		errs = append(errs, err)
	}
	a.pruneRouting(p, wanted, unwiredLinks(p, wired), oldRoutes, oldRules)
	a.holderNames(p, wired)
	// Recorded before greet, which takes up to a second: routes deleted
	// meanwhile would otherwise be recorded as what apply left.
	a.recordRouting()
	recorded = true
	// Something may have deleted routes between placing and recording them,
	// such as a network manager reacting to the new links. The record would
	// then lack them and the watcher never notice, so they are checked now.
	// Routes of failed batches are skipped: they are reported already.
	unwired := unwiredLinks(p, wired)
	var placed []plan.Route
	for _, r := range p.Routes {
		if !unwired[r.Dev] && !failedBatch[p.BatchOf(r.Dev)] {
			placed = append(placed, r)
		}
	}
	if err := a.verifyRouting(placed, users); err != nil {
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

// userTables fills each per-user table and adds its rule where missing
// from have, one batch per table. The batches are built here because only
// apply knows which adopted namespaces are wired. The tables are wlnet's by
// number only: one holding routes of another protocol belongs to another
// tool, so that workload gets no rule. It returns the rules placed, and
// those wanted, placed or not, with their routes over wired links.
func (a *Applier) userTables(p *plan.Plan, wired []string, have []map[string]any) (placed, wanted []plan.UserRule, err error) {
	// Wanted is complete before anything can fail, since prune keeps only
	// what it lists.
	unwired := unwiredLinks(p, wired)
	var errs []error
	for _, u := range p.UserRules {
		if t := strconv.Itoa(u.Table); a.foreignRoutes(t) {
			errs = append(errs, fmt.Errorf("workload %s: routing table %s holds routes wlnet did not add, "+
				"so its rule is not added: its connections leave from the node's address, and receivers, "+
				"whose flows name %s's address, refuse them", u.Workload, t, u.Workload))
			continue
		}
		w := u
		w.Routes = nil
		for _, r := range u.Routes {
			if !unwired[r.Dev] {
				w.Routes = append(w.Routes, r)
			}
		}
		wanted = append(wanted, w)
	}
	dir := a.state(tablesDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, wanted, errors.Join(append(errs, err)...)
	}
	for _, u := range wanted {
		var b strings.Builder
		for _, r := range u.Routes {
			b.WriteString(r.Batch())
		}
		if !slices.ContainsFunc(have, func(r map[string]any) bool { return ruleKey(r) == u.Key() }) {
			b.WriteString(u.Batch())
		}
		f := filepath.Join(dir, strconv.Itoa(u.Table)+".batch")
		if err := os.WriteFile(f, []byte(b.String()), 0o644); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := a.ip("-force", "-6", "-batch", f); err != nil {
			errs = append(errs, fmt.Errorf("workload %s's table %d: %w", u.Workload, u.Table, err))
			continue
		}
		placed = append(placed, u)
	}
	return placed, wanted, errors.Join(errs...)
}

// foreignRoutes reports whether table t holds routes of another protocol.
func (a *Applier) foreignRoutes(t string) bool {
	out, err := a.Run.Run("ip", "-N", "-6", "-j", "route", "show", "table", t)
	if err != nil {
		return false
	}
	var routes []map[string]any
	if json.Unmarshal([]byte(orEmpty(out)), &routes) != nil {
		return false
	}
	for _, r := range routes {
		if !ownProtocol(r) {
			return true
		}
	}
	return false
}

func ownProtocol(r map[string]any) bool {
	p := fmt.Sprint(r["protocol"])
	return p == strconv.Itoa(plan.RouteProtocol) || p == plan.RouteProtocolName
}

// pruneRouting deletes the routes and rules of wlnet's protocol, as read
// before placing, that the plan no longer has, rules first. A rule whose
// batch failed is still wanted: its table keeps its other routes.
func (a *Applier) pruneRouting(p *plan.Plan, wanted []plan.UserRule, unwired map[string]bool, oldRoutes, oldRules []map[string]any) {
	proto := strconv.Itoa(plan.RouteProtocol)
	keepRules, keepRoutes := map[string]bool{}, map[string]bool{}
	for _, u := range wanted {
		keepRules[u.Key()] = true
		for _, r := range u.Routes {
			keepRoutes[r.Key()] = true
		}
	}
	for _, r := range p.Routes {
		if !unwired[r.Dev] {
			keepRoutes[r.Key()] = true
		}
	}
	for _, r := range oldRules {
		if !keepRules[ruleKey(r)] {
			a.pruned(a.ip("-6", "rule", "del", "pref", fmt.Sprint(r["priority"]), "uidrange",
				fmt.Sprintf("%v-%v", r["uid_start"], r["uid_end"]), "lookup", fmt.Sprint(r["table"]), "protocol", proto))
		}
	}
	for _, r := range oldRoutes {
		if k := routeKey(r); !keepRoutes[k] {
			dst, table, _ := strings.Cut(k, " ")
			a.pruned(a.ip("-6", "route", "del", dst, "table", cmp.Or(table, "main"), "proto", proto))
		}
	}
}

// pruned reports a stale route or rule that could not be deleted, unless
// it was gone already.
func (a *Applier) pruned(err error) {
	if err != nil && !strings.Contains(err.Error(), "No such process") && !strings.Contains(err.Error(), "No such file") {
		a.notice("a route or rule the plan no longer has stays: %v", err)
	}
}

// routeKey names a route as ip -N -j prints it, like plan.Route.Key.
func routeKey(r map[string]any) string {
	t := fmt.Sprint(r["table"])
	if r["table"] == nil || t == "254" || t == "main" {
		t = ""
	}
	return fmt.Sprint(r["dst"]) + " " + t
}

// ruleKey names a rule as ip -N -j prints it, like plan.UserRule.Key.
func ruleKey(r map[string]any) string {
	return fmt.Sprintf("uid %v %v pref %v", r["uid_start"], r["table"], r["priority"])
}

// unwiredLinks returns the host ends of waiting namespaces that are not
// wired, which no route goes through.
func unwiredLinks(p *plan.Plan, wired []string) map[string]bool {
	unwired := map[string]bool{}
	for _, n := range p.Namespaces {
		if n.Waits() && !slices.Contains(wired, n.Workload) {
			unwired[n.Link] = true
		}
	}
	return unwired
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

func withCounters(ruleset string, counts map[string][2]uint64) string {
	return counterRE.ReplaceAllStringFunc(ruleset, func(m string) string {
		sub := counterRE.FindStringSubmatch(m)
		c, ok := counts[sub[2]]
		if !ok {
			return m
		}
		return fmt.Sprintf("%s { packets %d bytes %d }", sub[1], c[0], c[1])
	})
}

// loadFilter replaces the table atomically with nft -f every time, since a
// table whose rules were flushed still exists. The counters' current values
// are carried into the new ruleset. A digest of the loaded table is kept
// for wlnet check.
func (a *Applier) loadFilter(unhooked bool) error {
	b, err := os.ReadFile(filepath.Join(a.Dir, "wlnet.nft"))
	if err != nil {
		return err
	}
	ruleset := withCounters(string(b), a.counters(plan.Table, families...))
	loaded := a.state(loadedFile)
	load := func(ruleset string) error {
		if err := os.WriteFile(loaded, []byte(ruleset), 0o644); err != nil {
			return err
		}
		_, err := a.Run.Run("nft", "-f", loaded)
		return err
	}
	// Without device patterns the chain covers the transport only.
	if !a.devicePatterns() {
		ruleset = strings.Replace(ruleset, render.VethPattern, "", 1)
	}
	if unhooked {
		ruleset = egressHookRE.ReplaceAllString(ruleset, "")
	}
	if err := load(ruleset); err != nil {
		return a.kernelHint(err)
	}
	digest, err := a.Digest()
	if err != nil {
		return fmt.Errorf("%w: %v", errUnrecorded, err)
	}
	return os.WriteFile(a.state(rulesetDigest), []byte(digest), 0o644)
}

var egressHookRE = regexp.MustCompile(`(?m)^\s*type filter hook egress .*\n`)

// kernelHint names a kernel older than the netdev egress hook (Linux 5.16).
func (a *Applier) kernelHint(err error) error {
	release, old := a.kernelBefore(5, 16)
	if !old {
		return err
	}
	return fmt.Errorf("this kernel (%s) has no netdev egress hook, which wlnet needs from Linux 5.16: use a newer kernel: %w", release, err)
}

// kernelBefore reports whether the kernel predates major.minor; an
// unreadable release counts as newer.
func (a *Applier) kernelBefore(major, minor int) (release string, before bool) {
	b, _ := os.ReadFile(filepath.Join(a.Proc, "sys/kernel/osrelease"))
	release = strings.TrimSpace(string(b))
	var ma, mi int
	if _, err := fmt.Sscanf(release, "%d.%d", &ma, &mi); err != nil {
		return release, false
	}
	return release, ma < major || ma == major && mi < minor
}

// devicePatterns reports whether a chain's devices may be a pattern
// ("wlnv*"): Linux 6.17 and nft 1.1.6. Otherwise each veth gets a table.
// An older nft loads the pattern as a device name, which matches none.
func (a *Applier) devicePatterns() bool {
	if _, old := a.kernelBefore(6, 17); old {
		return false
	}
	out, _ := a.Run.Run("nft", "--version")
	var ma, mi, pa int
	if _, err := fmt.Sscanf(strings.TrimPrefix(strings.TrimSpace(out), "nftables "), "v%d.%d.%d", &ma, &mi, &pa); err != nil {
		return false
	}
	return ma > 1 || ma == 1 && (mi > 1 || mi == 1 && pa >= 6)
}

// failClosed handles a ruleset that did not load. nft -f is atomic, so the
// previous table is still in force unless another tool removed or altered
// it, or it cannot be verified. In that case the node withdraws from the
// overlay until an apply loads the filter again.
func (a *Applier) failClosed(p *plan.Plan, loadErr error) error {
	want, _ := a.recorded(rulesetDigest)
	got, digestErr := a.Digest()
	if digestErr == nil && want != "" && got == want {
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

// Files apply keeps in StateDir.
const (
	nodeFile       = "node"           // the node applied; the overlay is up while it exists
	incompleteFile = "incomplete"     // why the last apply up was incomplete
	loadedFile     = "wlnet.nft"      // the ruleset as last loaded
	rulesetDigest  = "ruleset.sha256" // the table as that load left it
	routingDigest  = "routing.sha256" // the routes and rules as the last apply placed them
	tablesDir      = "tables"         // users' routing tables, as batches
	filtersDir     = "filters"        // namespaces' own filters
	lockFile       = "lock"
	namesFile      = "names" // the holders' hosts files the last apply up wrote names in
)

// withdrawnFile marks an overlay a watcher withdrew while backing off. It
// is written before the withdrawal and removed once an apply up loads the
// filter, or by apply down. A watcher that starts and finds it re-applies.
const withdrawnFile = "withdrawn"

// Withdrawn reports whether a watcher withdrew the overlay and no apply has
// loaded the filter since.
func (a *Applier) Withdrawn() bool { return Exists(a.state(withdrawnFile)) }

func (a *Applier) state(name string) string { return filepath.Join(a.StateDir, name) }

// isUp reports whether apply up ran and apply down did not since.
func (a *Applier) isUp() bool { return Exists(a.state(nodeFile)) }

func (a *Applier) recorded(name string) (string, error) {
	b, err := os.ReadFile(a.state(name))
	return strings.TrimSpace(string(b)), err
}

// RecordedRuleset returns the table's digest as apply last loaded it.
func (a *Applier) RecordedRuleset() (string, error) { return a.recorded(rulesetDigest) }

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
	a.recordRouting() // the empty routing, so the watcher does not see drift
	names, _ := a.namespacesOf(node)
	for _, name := range names {
		_ = a.ip("-n", name, "link", "del", plan.NamespaceLink)
	}
}

var families = []string{"inet", "netdev"}

func (a *Applier) counters(table string, families ...string) map[string][2]uint64 {
	counts := map[string][2]uint64{}
	for _, family := range families {
		out, err := a.Run.Run("nft", "-j", "list", "counters", "table", family, table)
		if err != nil {
			continue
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
			continue
		}
		for _, e := range doc.Nftables {
			if c := e.Counter; c != nil {
				counts[c.Name] = [2]uint64{c.Packets, c.Bytes}
			}
		}
	}
	return counts
}

// Digest hashes both tables as the kernel holds them, including every set
// element, ignoring handles, counter values and the order of set elements.
// It fails only if table inet wlnet is gone.
func (a *Applier) Digest() (string, error) {
	var tables []map[string]any
	for _, family := range families {
		objs, err := a.tableObjs(family, plan.Table)
		switch {
		case err == nil:
			tables = append(tables, objs...)
		case family == "inet":
			return "", err
		default:
			tables = append(tables, map[string]any{"missing": family})
		}
	}
	return digestOf(tables), nil
}

func (a *Applier) vethDigest(link string) (string, error) {
	objs, err := a.tableObjs("netdev", link)
	if err != nil {
		return "", err
	}
	return digestOf(objs), nil
}

func (a *Applier) tableObjs(family, table string) ([]map[string]any, error) {
	out, err := a.Run.Run("nft", "-j", "list", "table", family, table)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, fmt.Errorf("nft -j list table %s %s: %w", family, table, err)
	}
	return doc.Nftables, nil
}

func digestOf(tables []map[string]any) string {
	var objs []any
	for _, o := range tables {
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
	return hex.EncodeToString(sum[:])
}

// RoutingDigest hashes the overlay's routes and rules as the kernel holds
// them, keeping only identifying fields: flags, preference and expiry
// change on their own.
func (a *Applier) RoutingDigest() (string, error) {
	routes, rules, err := a.routing()
	if err != nil {
		return "", err
	}
	keep := func(objs []map[string]any, fields ...string) []string {
		var out []string
		for _, o := range objs {
			k := map[string]any{}
			for _, f := range fields {
				if v, ok := o[f]; ok {
					k[f] = v
				}
			}
			out = append(out, canonical(k))
		}
		sort.Strings(out)
		return out
	}
	sum := sha256.Sum256([]byte(canonical([][]string{
		keep(routes, "type", "dst", "gateway", "dev", "table", "prefsrc", "metric"),
		keep(rules, "priority", "src", "srclen", "dst", "dstlen", "iif", "oif", "uid_start", "uid_end", "table"),
	})))
	return hex.EncodeToString(sum[:]), nil
}

// routing reads the overlay's routes and rules from the kernel. -N prints
// protocols and tables by number, whatever rt_protos and rt_tables name
// them.
func (a *Applier) routing() (routes, rules []map[string]any, err error) {
	proto := strconv.Itoa(plan.RouteProtocol)
	routesOut, err := a.Run.Run("ip", "-N", "-6", "-j", "route", "show", "table", "all", "proto", proto)
	if err != nil {
		return nil, nil, err
	}
	// Some iproute2 versions (6.1) ignore a protocol filter on ip rule.
	rulesOut, err := a.Run.Run("ip", "-N", "-6", "-j", "rule", "show")
	if err != nil {
		return nil, nil, err
	}
	// json.Number keeps numbers exact: as float64, a uid of a million or
	// more would print as 1.234567e+06.
	decode := func(out string, v any) error {
		d := json.NewDecoder(strings.NewReader(orEmpty(out)))
		d.UseNumber()
		return d.Decode(v)
	}
	var all []map[string]any
	if err := decode(routesOut, &routes); err != nil {
		return nil, nil, fmt.Errorf("ip -j route: %w", err)
	}
	if err := decode(rulesOut, &all); err != nil {
		return nil, nil, fmt.Errorf("ip -j rule: %w", err)
	}
	for _, r := range all {
		if p := fmt.Sprint(r["protocol"]); p == proto || p == plan.RouteProtocolName {
			rules = append(rules, r)
		}
	}
	return routes, rules, nil
}

// verifyRouting checks that the given routes and per-user rules are in the
// kernel, matching routes by destination and table and rules by uid, table
// and pref.
func (a *Applier) verifyRouting(routes []plan.Route, users []plan.UserRule) error {
	gotRoutes, gotRules, err := a.routing()
	if err != nil {
		return nil // recordRouting has reported it
	}
	have := map[string]bool{}
	for _, r := range gotRoutes {
		have[routeKey(r)] = true
	}
	for _, r := range gotRules {
		have[ruleKey(r)] = true
	}
	var missing []string
	for _, u := range users {
		routes = append(routes, u.Routes...)
		if !have[u.Key()] {
			missing = append(missing, fmt.Sprintf("rule for %s (table %d)", u.Workload, u.Table))
		}
	}
	for _, r := range routes {
		if !have[r.Key()] {
			m := "route " + r.Dst.String()
			if r.Table != 0 {
				m += " table " + strconv.Itoa(r.Table)
			}
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("placed, then gone before apply finished (another tool deleting them?): %s", strings.Join(missing, ", "))
	}
	return nil
}

// orEmpty handles ip -j printing nothing for an empty list on some
// versions.
func orEmpty(out string) string {
	if strings.TrimSpace(out) == "" {
		return "[]"
	}
	return out
}

// recordRouting keeps the routing digest for the watcher. If it cannot be
// computed, the stale record is removed and a notice says the routing is
// not watched.
func (a *Applier) recordRouting() {
	f := a.state(routingDigest)
	d, err := a.RoutingDigest()
	if err == nil {
		err = os.WriteFile(f, []byte(d), 0o644)
	}
	if err != nil {
		_ = os.Remove(f)
		a.notice("routes and rules not recorded, so not watched until an apply records them: %v", err)
	}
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

var errNoTransport = errors.New("does not exist")

const notHooked = "owner check not hooked"

// createLinks creates wlnet's own WireGuard link, unconfigured.
func (a *Applier) createLinks(p *plan.Plan) (fresh bool, err error) {
	if wg := p.WireGuard; wg != nil && !wg.External && a.ip("link", "show", plan.WireGuardLink) != nil {
		if err := a.ip("link", "add", plan.WireGuardLink, "type", "wireguard"); err != nil {
			return false, err
		}
		fresh = true
	}
	if a.ip("link", "show", p.Identity.TransportLink) != nil {
		return fresh, fmt.Errorf("transport link %s %w", p.Identity.TransportLink, errNoTransport)
	}
	return fresh, nil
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
func (a *Applier) namespaces(p *plan.Plan) (wired, waiting []string, failed, err error) {
	if len(p.Namespaces) > 0 {
		// Forwarding is host-wide and can stop router advertisements being
		// accepted on the underlay, so it is checked, never set.
		if !a.Forwarding() {
			return nil, nil, nil, errors.New("namespaced workloads need IPv6 forwarding: set net.ipv6.conf.all.forwarding=1 " +
				"(and accept_ra=2 on the underlay interface if it relies on router advertisements)")
		}
	}
	planned := map[string]bool{}
	var failures []error
	for _, n := range p.Namespaces {
		planned[n.Name] = true
		var ok bool
		switch {
		case n.Runtime != "":
			failures = append(failures, a.drop(n))
			ok, err = a.adopt(n)
		default:
			if n.OwnerUID == 0 {
				failures = append(failures, a.drop(n))
			}
			s := a.Stand(n)
			var waits bool
			var failed error
			ok, waits, failed, err = a.settle(n, s)
			s.Close()
			if waits {
				waiting = append(waiting, n.Workload)
			}
			failures = append(failures, failed)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		if !ok {
			continue
		}
		if err := a.wire(p, n); err != nil {
			return nil, nil, nil, err
		}
		if n.Waits() {
			wired = append(wired, n.Workload)
		}
	}

	names, err := a.namespacesOf(p.Node)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, name := range names {
		if !planned[name] {
			failures = append(failures, a.retire(name))
		}
	}
	failures = append(failures, a.sweep(p.Node)...)
	return wired, waiting, errors.Join(failures...), nil
}

// Action is what apply up does with a planned namespace. Adopted ones are
// handled by adopt.
type Action int

const (
	Wired  Action = iota // as planned: wired, and published if rootless
	Create               // missing or wrong: created, then wired
	Wait                 // rootless and empty, its user without a usable Podman user namespace: left unwired
	Kept                 // wrong but in use: kept as it is, and wired
)

// Standing is where a planned namespace stands and what apply up does about
// it. Apply up, the watcher and check share it.
type Standing struct {
	Do    Action
	Waits bool   // the workload waits on its user; not a failure
	Fails bool   // a failure the user did not cause; retried and reported
	Note  string // why, when not Wired
	// UserNS is the owner's Podman user namespace for a rootless namespace,
	// opened once by Owned. Close releases it.
	UserNS *os.File
}

// Close releases the user namespace handle, if any.
func (s Standing) Close() {
	if s.UserNS != nil {
		_ = s.UserNS.Close()
	}
}

// Publishes reports whether apply up publishes n at its JoinPath.
func (s Standing) Publishes(n plan.Namespace) bool { return n.OwnerUID != 0 && s.Do != Wait }

// Stand reads where n stands. A root namespace must be in the host's user
// namespace, since a user owning it could enter it. A rootless one must be
// in its owner's current Podman user namespace; after a reboot or podman
// system migrate the old one can no longer be joined. A namespace in use is
// never torn down. What the user controls only makes the workload wait;
// anything else is a failure.
func (a *Applier) Stand(n plan.Namespace) Standing {
	path := filepath.Join(a.NetnsDir, n.Name)
	if n.OwnerUID == 0 {
		switch {
		case !Exists(path):
			return Standing{Do: Create}
		case nsOwner(path) == NamespaceID(filepath.Join(a.Proc, "self/ns/user")):
			return Standing{Do: Wired}
		}
		what := "not a namespace in the host's user namespace"
		if pid := a.InUse(n.Name); pid != "" {
			return Standing{Do: Kept, Fails: true, Note: fmt.Sprintf("%s at %s, and process %s is in it: "+
				"stop it so the namespace can be created again; until then that process's user can act as %s",
				what, path, pid, n.Workload)}
		}
		return Standing{Do: Create, Note: what + " at " + path + ": to be created again"}
	}
	userns, current, why := a.Owned(n)
	if userns == nil {
		// A user without lingering who logs out loses /run/user/<uid>, but
		// their containers keep running.
		if pid := a.InUse(n.Name); pid != "" {
			return Standing{Do: Kept, Note: fmt.Sprintf("%s; kept as it is: process %s is in it, "+
				"but new containers cannot join it", why, pid)}
		}
		return Standing{Do: Wait, Waits: true, Note: why + "; wired once there is one"}
	}
	s := Standing{Do: Wired, UserNS: userns}
	if !current {
		if pid := a.InUse(n.Name); pid != "" {
			s.Do, s.Waits, s.Note = Kept, true, fmt.Sprintf("user %s's Podman user namespace changed, but process %s "+
				"is still in the old one: kept until it is empty, and new containers cannot join until then", n.Owner, pid)
		} else {
			s.Do = Create
			if Exists(path) {
				s.Note = fmt.Sprintf("not in user %s's current Podman user namespace: to be created again there", n.Owner)
			}
		}
	}
	return s
}

// settle does what s says for n. It reports whether n can be wired,
// whether it waits, and a failure to record while the rest is applied; err
// stops the apply.
func (a *Applier) settle(n plan.Namespace, s Standing) (ok, waits bool, failed, err error) {
	if s.Fails {
		failed = fmt.Errorf("%s: %s", n.Workload, s.Note)
	} else if s.Note != "" {
		a.notice("%s: %s", n.Workload, s.Note)
	}
	switch s.Do {
	case Wait:
		a.unplug(n.Name)
		return false, true, nil, nil
	case Create:
		// A mount left at the published path would keep the old namespace
		// alive for the user's containers.
		if n.OwnerUID != 0 {
			if err := a.unpublish(n.Name); err != nil {
				return false, false, fmt.Errorf("%s: kept as it is: %w", n.Workload, err), nil
			}
		}
		if Exists(filepath.Join(a.NetnsDir, n.Name)) {
			a.unwire(n.Name)
		}
		// The old veth's host end survives while the old namespace lives on,
		// and would keep the new one from being wired.
		if a.ip("link", "show", n.Link) == nil {
			_ = a.ip("link", "del", n.Link)
		}
		if n.OwnerUID == 0 {
			if err := a.ip("netns", "add", n.Name); err != nil {
				return false, false, nil, err
			}
			break
		}
		// A short-lived process enters the user namespace and a new network
		// namespace, which ip netns attach names.
		pid, release, err := hold(s.UserNS)
		if err == nil {
			defer release()
			err = a.ip("netns", "attach", n.Name, pid)
		}
		if err != nil {
			a.notice("%s: no namespace in user %s's Podman user namespace: %v", n.Workload, n.Owner, err)
			return false, true, nil, nil
		}
	}
	if s.Publishes(n) {
		if err := a.publish(n.Name); err != nil {
			failed = errors.Join(failed, fmt.Errorf("%s: not at %s for its user's containers: %w",
				n.Workload, a.JoinPath(n.Name), err))
		}
	}
	return true, s.Waits, failed, nil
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
		a.notice("%s: %s container %s already has an interface %s, not wlnet's",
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
	if err := a.vethEgress(n.Link); err != nil {
		return err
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
	dir := a.state(filtersDir)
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

func (a *Applier) vethEgress(link string) error {
	if a.devicePatterns() {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(a.Dir, render.VethEgressFile))
	if err != nil {
		return err
	}
	dir := a.state(filtersDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f := filepath.Join(dir, link+".nft")
	ruleset := withCounters(strings.ReplaceAll(string(b), render.VethName, link), a.counters(link, "netdev"))
	if err := os.WriteFile(f, []byte(ruleset), 0o644); err != nil {
		return err
	}
	if _, err := a.Run.Run("nft", "-f", f); err != nil {
		return err
	}
	digest, err := a.vethDigest(link)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, link+".sha256"), []byte(digest), 0o644)
}

// VethEgressHooks returns the veths whose own egress table is hooked.
func (a *Applier) VethEgressHooks() map[string]bool {
	hooked := map[string]bool{}
	out, err := a.Run.Run("nft", "-j", "list", "chains", "netdev")
	if err != nil {
		return hooked
	}
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Table string `json:"table"`
				Name  string `json:"name"`
				Hook  string `json:"hook"`
				Dev   any    `json:"dev"` // a name, or a list of names
			} `json:"chain"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return hooked
	}
	for _, e := range doc.Nftables {
		c := e.Chain
		if c == nil || c.Name != "egress" || c.Hook == "" || !vethTableRE.MatchString(c.Table) {
			continue
		}
		switch dev := c.Dev.(type) {
		case string:
			hooked[c.Table] = dev == c.Table
		case []any:
			hooked[c.Table] = slices.Contains(dev, any(c.Table))
		case nil:
			hooked[c.Table] = true // nft before 1.1 lists no devices in JSON
		}
	}
	return hooked
}

func (a *Applier) links() map[string]bool {
	names := map[string]bool{}
	out, err := a.Run.Run("ip", "-j", "link", "show")
	if err != nil {
		return names
	}
	var links []struct {
		Name string `json:"ifname"`
	}
	if json.Unmarshal([]byte(orEmpty(out)), &links) == nil {
		for _, l := range links {
			names[l.Name] = true
		}
	}
	return names
}

var vethTableRE = regexp.MustCompile(`^` + plan.WorkloadLinkPrefix + `[0-9a-f]{8}$`)

// sweepVethEgress deletes the veth tables no longer needed.
func (a *Applier) sweepVethEgress(all bool) {
	out, err := a.Run.Run("nft", "-j", "list", "tables", "netdev")
	if err != nil {
		return
	}
	var doc struct {
		Nftables []struct {
			Table *struct {
				Name string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return
	}
	patterns := a.devicePatterns()
	for _, e := range doc.Nftables {
		if e.Table == nil || !vethTableRE.MatchString(e.Table.Name) {
			continue
		}
		link := e.Table.Name
		if all || patterns || a.ip("link", "show", link) != nil {
			_, _ = a.Run.Run("nft", "delete", "table", "netdev", link)
			for _, ext := range []string{".nft", ".sha256"} {
				_ = os.Remove(filepath.Join(a.state(filtersDir), link+ext))
			}
		}
	}
}

// NamespaceTable is the table apply keeps inside each wired namespace.
const NamespaceTable = "wlnet_ns"

// unplug removes a namespace's veth and filter, keeping its name so the
// next apply up wires it again.
func (a *Applier) unplug(name string) {
	_, _ = a.Run.Run("ip", "netns", "exec", name, "nft", "delete", "table", "inet", NamespaceTable)
	_ = os.Remove(filepath.Join(a.state(filtersDir), name+".nft"))
	_ = a.ip("-n", name, "link", "del", plan.NamespaceLink)
}

// unwire unplugs a namespace and drops its name, for adopted namespaces
// whose container restarted or stopped.
func (a *Applier) unwire(name string) {
	a.unplug(name)
	_ = a.unpublish(name)
	_ = a.ip("netns", "del", name)
}

// JoinPath returns where a rootless workload's containers join its
// namespace.
func (a *Applier) JoinPath(name string) string { return filepath.Join(a.JoinDir, name) }

// publish bind-mounts a rootless workload's namespace at its JoinPath. The
// path under /run/netns does not work: ip netns makes /run/netns a mount of
// its own on first use, and a pause process whose mount namespace was
// copied before that sees only empty files there. Mounts under JoinDir
// propagate to every such copy.
func (a *Applier) publish(name string) error {
	src, dst := filepath.Join(a.NetnsDir, name), a.JoinPath(name)
	if id := NamespaceID(src); id != (NSID{}) && NamespaceID(dst) == id {
		return nil
	}
	// A plain file left by a lost mount is mounted over in place: removing it
	// would end the user's pasta, which quits when its path goes.
	created := false
	if fi, err := os.Lstat(dst); err != nil || !fi.Mode().IsRegular() || isNamespace(dst) {
		if err := a.unpublish(name); err != nil {
			return err
		}
		if err := os.MkdirAll(a.JoinDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, nil, 0); err != nil {
			return err
		}
		created = true
	}
	if _, err := a.Run.Run("mount", "--bind", src, dst); err != nil {
		if created {
			_ = os.Remove(dst)
		}
		return err
	}
	return nil
}

// isNamespace reports whether path is on nsfs.
var isNamespace = func(path string) bool {
	var s syscall.Statfs_t
	return syscall.Statfs(path, &s) == nil && s.Type == 0x6e736673 // NSFS_MAGIC
}

// unpublish removes a namespace's JoinPath: every mount on it, then the
// file. Only removing the file drops the mount's copies in pause processes'
// mount namespaces. Mounts are detached lazily, as ip netns del does,
// because a plain umount fails while anything (pasta, any user) holds the
// path open.
func (a *Applier) unpublish(name string) error {
	dst := a.JoinPath(name)
	if !Exists(dst) {
		return nil
	}
	for range 8 { // umount fails once no stacked mount is left
		if _, err := a.Run.Run("umount", "-l", dst); err != nil {
			break
		}
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot remove %s: %w", dst, err)
	}
	return nil
}

// sweep unpublishes node's namespaces whose name is gone, since each would
// keep an unwired namespace alive for its user's containers to join.
func (a *Applier) sweep(node string) (errs []error) {
	entries, _ := os.ReadDir(a.JoinDir)
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, plan.NamespacePrefix+node+".") && !Exists(filepath.Join(a.NetnsDir, name)) {
			errs = append(errs, a.unpublish(name))
		}
	}
	return errs
}

func (a *Applier) drop(n plan.Namespace) error {
	if err := a.unpublish(n.Name); err != nil {
		return fmt.Errorf("%s: %w", n.Workload, err)
	}
	return nil
}

// retire unplugs a namespace apply no longer wires and drops its name only
// if no process is in it, since its processes would otherwise be left in a
// namespace nothing can wire again.
func (a *Applier) retire(name string) error {
	a.unplug(name)
	if pid := a.InUse(name); pid != "" {
		a.notice("namespace %s kept: process %s is in it", name, pid)
		return nil
	}
	if err := a.unpublish(name); err != nil {
		return fmt.Errorf("namespace %s kept: %w", name, err)
	}
	_ = a.ip("netns", "del", name)
	return nil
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
	b, _ := os.ReadFile(a.state(nodeFile))
	return strings.TrimSpace(string(b))
}

// Down removes everything wlnet owns on node, found by ownership markers
// alone. Names of namespaces still in use stay, so a restart wires their
// workloads again.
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
	var errs []error
	for _, name := range names {
		errs = append(errs, a.retire(name))
	}
	errs = append(errs, a.sweep(node)...)
	if err := errors.Join(errs...); err != nil {
		a.notice("%v", err)
	}
	_ = a.ip("link", "del", plan.WireGuardLink)
	_ = a.ip("link", "del", plan.DummyLink)
	for _, family := range families {
		_, _ = a.Run.Run("nft", "delete", "table", family, plan.Table)
	}
	a.sweepVethEgress(true)
	// The hosts names stay, for whatever starts before the next apply up.
	for _, f := range []string{loadedFile, rulesetDigest, routingDigest, nodeFile, incompleteFile, withdrawnFile,
		tablesDir, filtersDir} {
		_ = os.RemoveAll(a.state(f))
	}
	return nil
}
