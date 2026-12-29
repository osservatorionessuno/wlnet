//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/e2e/lab"
)

// Lab is an overlay with probe traffic traced (but in a bench lab).
type Lab struct {
	*lab.Overlay
	Trace *Collector
	// monitors are the trace monitors by namespace, restarted retraces
	// times.
	monitors map[string]*exec.Cmd
	retraces int
}

// traced are the namespaces whose probe traffic is traced.
var traced = []string{"n1", "n2", "n3", "n2/api"}

var (
	bin    string // wlnet and the probe, readable by workload users
	docker bool   // E2E_DOCKER=1: db adopted from a Docker container
)

// live labs are taken down on SIGINT, SIGTERM or SIGHUP, which skip
// t.Cleanup; after a timeout the next run's Reclaim does.
var live = struct {
	sync.Mutex
	ids     map[string]bool
	closing bool // a signal came: no new labs
}{ids: map[string]bool{}}

// binLab owns bin, for Reclaim after a timeout.
var binLab *lab.Lab

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	docker = os.Getenv("E2E_DOCKER") == "1"
	binLab = lab.New(fmt.Sprintf("e2e-bin-%d", os.Getpid()))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		s := <-sig
		live.Lock() // after the build, which would recreate bin
		live.closing = true
		ids := slices.Collect(maps.Keys(live.ids))
		live.Unlock()
		for _, id := range ids {
			_ = lab.New(id).Down()
		}
		live.Lock()
		_ = binLab.Down() // last: labs coming up still run wlnet
		live.Unlock()
		fmt.Fprintf(os.Stderr, "e2e: %v: labs taken down\n", s)
		os.Exit(1)
	}()
	live.Lock()
	err := build()
	live.Unlock()
	defer func() {
		live.Lock()
		_ = binLab.Down()
		live.Unlock()
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		return 1
	}
	lab.Reclaim("e2e-", docker)
	return m.Run()
}

func build() error {
	dir, err := os.MkdirTemp(tmp(), lab.OwnedPrefix)
	if err != nil {
		return err
	}
	if err := binLab.Own(dir); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	bin = dir
	if err := os.Chmod(bin, 0o755); err != nil {
		return err
	}
	return lab.Build(bin)
}

func tmp() string {
	if base := os.Getenv("E2E_TMP"); base != "" {
		return base
	}
	return "/tmp"
}

// Up brings up suite's lab with mode's overlay and, but for the bench
// suite, tracing on, in a directory under E2E_TMP (default /tmp) that
// the lab owns.
func Up(t *testing.T, suite, mode string) *Lab {
	t.Helper()
	id := fmt.Sprintf("e2e-%s-%s-%d", suite, mode, os.Getpid())
	forget := func() {
		live.Lock()
		delete(live.ids, id)
		live.Unlock()
	}
	fresh := lab.New(id)
	// Owned before the handler can see it: its Down then waits for the lock.
	live.Lock()
	if live.closing {
		live.Unlock()
		t.Fatal("interrupted")
	}
	dir, err := os.MkdirTemp(tmp(), lab.OwnedPrefix)
	if err == nil {
		if err = fresh.Own(dir); err != nil {
			_ = os.RemoveAll(dir)
		}
	}
	if err == nil {
		live.ids[id] = true
	}
	live.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = fresh.Down()
		forget()
	})
	// Adoption doesn't depend on the transport: one lab is enough.
	o, err := fresh.UpOverlay(mode, dir, bin, os.Getenv("LAB_KERNEL"), docker && suite == "e2e" && mode == "wireguard")
	if err != nil {
		t.Fatalf("overlay %s: %v", mode, err)
	}
	l := &Lab{Overlay: o, Trace: newCollector()}
	t.Cleanup(func() { _ = o.Down() })
	// Monitor errors (lost events) could pin a drop on the wrong case.
	t.Cleanup(func() {
		l.Trace.mu.Lock()
		defer l.Trace.mu.Unlock()
		if len(l.Trace.notes) > 0 {
			t.Errorf("trace monitors:\n%s", strings.Join(l.Trace.notes, "\n"))
		}
	})
	if o.Docker {
		want, err := o.HolderNetns()
		if err != nil {
			t.Fatal(err)
		}
		if got := l.Run(t, "router", "stat", "-L", "-c", "net:[%i]", "/run/netns/"+strings.TrimPrefix(lab.WorkloadNS("n2", "db"), "n2/")); got != want {
			t.Fatalf("db not adopted: its namespace is %s, the holder's %s", got, want)
		}
	}

	if suite == "bench" { // tracing costs
		return l
	}
	for i, ns := range traced {
		l.traceNS(t, ns, sentinelSport+i)
	}
	return l
}

// retrace restarts the trace monitors. A monitor names rules by handle
// from the ruleset it saw at its start, so it must follow a ruleset that
// gained or lost chains, rules, sets or counters.
func (l *Lab) retrace(t *testing.T) {
	t.Helper()
	l.retraces++
	for i, ns := range traced {
		_ = syscall.Kill(-l.monitors[ns].Process.Pid, syscall.SIGKILL)
		l.traceNS(t, ns, sentinelSport+10*l.retraces+i)
	}
}

// flushPolicy leaves node's identity layer alone to decide.
func (l *Lab) flushPolicy(t *testing.T, node string) {
	for _, line := range strings.Split(l.Run(t, node, "nft", "list", "table", "inet", "wlnet"), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "chain" && strings.HasPrefix(f[1], "policy_") && f[1] != "policy_deny" {
			l.Run(t, node, "nft", "flush", "chain", "inet", "wlnet", f[1])
		}
	}
}

// Cmd runs argv in a node ("n2") or a workload's namespace ("n2/api").
func (l *Lab) Cmd(ns string, argv ...string) *exec.Cmd {
	if node, wl, ok := strings.Cut(ns, "/"); ok {
		ns = lab.WorkloadNS(node, wl)
	}
	return l.Overlay.Cmd(ns, argv...)
}

func (l *Lab) Run(t *testing.T, ns string, argv ...string) string {
	t.Helper()
	out, err := l.Cmd(ns, argv...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %s: %v\n%s", ns, strings.Join(argv, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// Start runs argv in ns until killed or the lab goes down, lines to fn.
func (l *Lab) Start(t *testing.T, ns string, fn func(string), argv ...string) *exec.Cmd {
	t.Helper()
	return l.StartCmd(t, l.Cmd(ns, argv...), fn)
}

// StartCmd starts c in a process group of its own, lines to fn.
func (l *Lab) StartCmd(t *testing.T, c *exec.Cmd, fn func(string)) *exec.Cmd {
	t.Helper()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	r, w := io.Pipe()
	c.Stdout, c.Stderr = w, w
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { // ends when the lab goes down, which kills it
		_ = c.Wait()
		_ = w.Close()
	}()
	go func() {
		s := bufio.NewScanner(r)
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			fn(s.Text())
		}
		// Don't block the writer after an overlong line.
		_, _ = io.Copy(io.Discard, r)
	}()
	return c
}

// Only traffic to or from port and the ports the e2e checks serve on is
// traced (keep tracedPorts in step with them); each case has its own
// source port, each monitor a sentinel one.
const (
	port          = 9121
	tracedPorts   = "9121, 2222, 3000, 5432, 6379, 8000, 8080, 9100, 9300"
	firstSport    = 41000
	sentinelSport = 40000
)

// traceNS traces probe traffic at the first hook of every path through
// ns. Tracing doesn't cross namespaces. The netdev rules leave a mark on
// the frame: harmless while wlnet uses no marks.
func (l *Lab) traceNS(t *testing.T, ns string, sentinel int) {
	t.Helper()
	l.traceTables(t, ns)
	if l.monitors == nil {
		l.monitors = map[string]*exec.Cmd{}
	}
	l.monitors[ns] = l.Start(t, ns, func(line string) { l.Trace.addTrace(ns, line) }, "nft", "monitor", "trace")

	// The monitor subscribes late: send until one is seen.
	seen := func(ev []Event, _ *Delivery) bool {
		for _, e := range ev {
			if e.NS == ns {
				return true
			}
		}
		return false
	}
	for range 50 {
		_ = l.Cmd(ns, l.Probe(), "send", "bind", "::1", "::1", fmt.Sprint(sentinel), fmt.Sprint(port), "ready").Run()
		if l.Trace.Wait(sentinel, "", 100*time.Millisecond, seen) {
			return
		}
	}
	t.Fatalf("%s: the trace monitor saw nothing", ns)
}

// traceTables loads ns's trace tables, again after a flush ruleset.
func (l *Lab) traceTables(t *testing.T, ns string) {
	t.Helper()
	var links []struct{ Ifname string }
	if err := json.Unmarshal([]byte(l.Run(t, ns, "ip", "-j", "link")), &links); err != nil {
		t.Fatal(err)
	}
	var devs []string
	for _, k := range links {
		devs = append(devs, strconv.Quote(k.Ifname))
	}
	rules := fmt.Sprintf(`table inet wlnet_trace {}
delete table inet wlnet_trace
table netdev wlnet_trace {}
delete table netdev wlnet_trace
table inet wlnet_trace {
	chain out {
		type filter hook output priority -500
		meta l4proto { tcp, udp } th dport { %[3]s } meta nftrace set 1
		meta l4proto { tcp, udp } th sport { %[3]s } meta nftrace set 1
	}
	chain pre {
		type filter hook prerouting priority -500
		meta l4proto { tcp, udp } th dport { %[3]s } meta nftrace set 1
		meta l4proto { tcp, udp } th sport { %[3]s } meta nftrace set 1
	}
}
# Packet-socket frames trace without headers: sport<<16|dport goes in the
# mark. Ethernet (14 bytes, 18 tagged) or WireGuard (network header).
table netdev wlnet_trace {
	chain egress {
		type filter hook egress devices = { %[2]s } priority -500
		meta oiftype { ether, loopback } @ll,160,8 17 @ll,448,16 %[1]d meta mark set @ll,432,32 meta nftrace set 1
		meta oiftype ether @ll,96,16 0x8100 @ll,192,8 17 @ll,480,16 %[1]d meta mark set @ll,464,32 meta nftrace set 1
		meta oiftype != { ether, loopback } @nh,48,8 17 @nh,336,16 %[1]d meta mark set @nh,320,32 meta nftrace set 1
	}
}
`, port, strings.Join(devs, ", "), tracedPorts)
	c := l.Cmd(ns, "nft", "-f", "-")
	c.Stdin = strings.NewReader(rules)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%s: trace tables: %v\n%s", ns, err, out)
	}
}

// Event is one step of a traced packet in a namespace.
type Event struct {
	NS, Family, Table, Chain string
	Rule, Verdict            string // Rule empty for a chain's policy
}

func (e Event) String() string {
	r := e.Rule
	if r == "" {
		r = "policy"
	}
	return fmt.Sprintf("%s %s %s %s: %s -> %s", e.NS, e.Family, e.Table, e.Chain, r, e.Verdict)
}

// Delivery is a probe datagram a receiver got.
type Delivery struct{ NS, From string }

// Collector gathers trace events by source port, and deliveries by tag.
type Collector struct {
	mu        sync.Mutex
	changed   chan struct{}
	sport     map[string]int // "ns id" -> sport
	events    map[int][]Event
	delivered map[string]Delivery
	notes     []string // monitors' other output: errors
}

func newCollector() *Collector {
	return &Collector{changed: make(chan struct{}), sport: map[string]int{},
		events: map[int][]Event{}, delivered: map[string]Delivery{}}
}

var (
	traceRe   = regexp.MustCompile(`^trace id (\S+) (\S+) (\S+) (\S+) (.*)$`)
	portsRe   = regexp.MustCompile(`(udp|tcp) sport (\d+) (?:udp |tcp )?dport (\d+)`)
	markRe    = regexp.MustCompile(`meta mark (0x[0-9a-f]+)`)
	ruleRe    = regexp.MustCompile(`^rule (.*) \(verdict (\w+)`)
	policyRe  = regexp.MustCompile(`^policy (\w+)`)
	verdictRe = regexp.MustCompile(`^verdict (\w+)`)
)

func (c *Collector) addTrace(ns, line string) {
	m := traceRe.FindStringSubmatch(line)
	if m == nil {
		if line = strings.TrimSpace(line); line != "" {
			c.mu.Lock()
			if len(c.notes) < 20 {
				c.notes = append(c.notes, ns+": "+line)
			}
			c.mu.Unlock()
		}
		return
	}
	id, rest := ns+" "+m[1], m[5]
	e := Event{NS: ns, Family: m[2], Table: m[3], Chain: m[4]}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Trace ids get reused: a packet is named, again at each chain that
	// prints its ports, by its source port; a server's reply by its
	// client's.
	if strings.HasPrefix(rest, "packet: ") {
		if s := portsRe.FindStringSubmatch(rest); s != nil {
			key := s[2]
			if strings.Contains(", "+tracedPorts+", ", ", "+s[2]+", ") {
				key = s[3]
			}
			c.sport[id], _ = strconv.Atoi(key)
		}
		return
	}
	// Frames without headers are flagged at netdev egress, where the
	// marking rule names them by their mark; anything else traced there
	// was flagged before, and keeps its name.
	if s := markRe.FindStringSubmatch(rest); s != nil {
		n, _ := strconv.ParseUint(s[1], 0, 32)
		c.sport[id] = int(n >> 16)
	}
	sp, ok := c.sport[id]
	if !ok {
		return
	}
	if r := ruleRe.FindStringSubmatch(rest); r != nil {
		e.Rule, e.Verdict = r[1], r[2]
	} else if p := policyRe.FindStringSubmatch(rest); p != nil {
		e.Verdict = p[1]
	} else if v := verdictRe.FindStringSubmatch(rest); v != nil {
		e.Verdict = v[1]
	} else {
		return
	}
	c.events[sp] = append(c.events[sp], e)
	c.notify()
}

func (c *Collector) addDelivery(ns, line string) {
	tag, from, ok := strings.Cut(line, " ")
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delivered[tag] = Delivery{NS: ns, From: from}
	c.notify()
}

func (c *Collector) notify() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// Wait calls done with sport's events and tag's delivery until it returns
// true or d passes.
func (c *Collector) Wait(sport int, tag string, d time.Duration, done func([]Event, *Delivery) bool) bool {
	deadline := time.After(d)
	for {
		c.mu.Lock()
		ev := append([]Event(nil), c.events[sport]...)
		var dl *Delivery
		if x, ok := c.delivered[tag]; ok {
			dl = &x
		}
		ch := c.changed
		c.mu.Unlock()
		if done(ev, dl) {
			return true
		}
		select {
		case <-ch:
		case <-deadline:
			return false
		}
	}
}

func (c *Collector) Describe(sport int, tag string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b bytes.Buffer
	for _, e := range c.events[sport] {
		fmt.Fprintf(&b, "    %s\n", e)
	}
	if d, ok := c.delivered[tag]; ok {
		fmt.Fprintf(&b, "    delivered in %s from %s\n", d.NS, d.From)
	}
	for _, n := range c.notes {
		fmt.Fprintf(&b, "    monitor %s\n", n)
	}
	if b.Len() == 0 {
		return "    (no trace, not delivered)\n"
	}
	return b.String()
}
