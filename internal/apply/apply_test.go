package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
	"github.com/osservatorionessuno/wlnet/internal/plan"
	"github.com/osservatorionessuno/wlnet/internal/render"
)

// fake is a runner that records commands. Commands starting with a prefix
// in fail fail, and out gives a command's output. With netns and proc set,
// `ip netns attach NAME PID` makes NAME PID's namespace, as it does for real.
type fake struct {
	mu          sync.Mutex // apply runs some commands concurrently
	calls       []string
	fail        []string
	failWith    map[string]string // prefix: the error ip prints, like fail
	out         map[string]string
	seq         map[string][]string // outputs for successive calls, before out
	netns, proc string
	hook        func(call string) // called before each command, outside the lock
	// routes and rules are the overlay's as the kernel would hold them
	// after the batches and flushes apply runs. ip -j route/rule show
	// answers from them unless out says otherwise.
	routes, rules map[string]map[string]any
	mounts        []string // mount --bind targets, until unmounted
}

// kernel updates routes and rules as ip would, from a batch file's lines
// and the flushes of protocol 47.
func (f *fake) kernel(c string) {
	switch {
	case c == "ip -6 rule flush protocol 47":
		f.rules = nil
	case c == "ip -6 route flush table all proto 47":
		f.routes = nil
	case strings.HasPrefix(c, "ip -6 route del "):
		w := strings.Fields(c)
		table := any(w[6])
		if w[6] == "main" {
			table = nil
		}
		delete(f.routes, fmt.Sprint(w[4], " ", table))
	case strings.HasPrefix(c, "ip -6 rule del "):
		w := strings.Fields(c) // ip -6 rule del pref P uidrange R lookup T protocol 47
		delete(f.rules, w[9])
	case strings.HasPrefix(c, "ip -force -6 -batch "):
		b, err := os.ReadFile(strings.TrimPrefix(c, "ip -force -6 -batch "))
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			w := strings.Fields(line)
			if len(w) < 3 {
				continue
			}
			arg := func(k string) string {
				if i := slices.Index(w, k); i >= 0 && i+1 < len(w) {
					return w[i+1]
				}
				return ""
			}
			switch w[0] + " " + w[1] {
			case "route replace":
				r := map[string]any{"dst": strings.TrimSuffix(w[2], "/128"), "metric": 1024, "flags": []any{}}
				for k, f := range map[string]string{"via": "gateway", "dev": "dev", "src": "prefsrc", "table": "table"} {
					if v := arg(k); v != "" {
						r[f] = v
					}
				}
				if f.routes == nil {
					f.routes = map[string]map[string]any{}
				}
				f.routes[fmt.Sprint(r["dst"], " ", r["table"])] = r
			case "rule add":
				lo, _, _ := strings.Cut(arg("uidrange"), "-")
				uid, _ := strconv.Atoi(lo)
				pref, _ := strconv.Atoi(arg("pref"))
				r := map[string]any{"priority": pref, "src": "all", "uid_start": uid, "uid_end": uid,
					"table": arg("lookup"), "protocol": "47"}
				if f.rules == nil {
					f.rules = map[string]map[string]any{}
				}
				f.rules[arg("lookup")] = r
			}
		}
	}
}

func values(m map[string]map[string]any) string {
	var l []map[string]any
	for _, v := range m {
		l = append(l, v)
	}
	b, _ := json.Marshal(l)
	return string(b)
}

func (f *fake) Run(name string, args ...string) (string, error) {
	if f.hook != nil {
		f.hook(name + " " + strings.Join(args, " "))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	for _, p := range f.fail {
		if strings.HasPrefix(c, p) {
			return "", errors.New("failed: " + c)
		}
	}
	for p, msg := range f.failWith {
		if strings.HasPrefix(c, p) {
			return "", errors.New(c + ": " + msg)
		}
	}
	if q := f.seq[c]; len(q) > 0 {
		f.seq[c] = q[1:]
		return q[0], nil
	}
	f.kernel(c)
	if _, set := f.out[c]; !set {
		switch c {
		case "ip -N -6 -j route show table all proto 47":
			return values(f.routes), nil
		case "ip -N -6 -j rule show":
			return values(f.rules), nil
		}
	}
	if len(args) == 3 && name == "mount" && args[0] == "--bind" {
		_ = os.Remove(args[2])
		_ = os.Link(args[1], args[2])
		f.mounts = append(f.mounts, args[2])
	}
	if name == "umount" && len(args) == 2 && args[0] == "-l" {
		i := slices.Index(f.mounts, args[1])
		if i < 0 {
			return "", errors.New("umount: not mounted")
		}
		f.mounts = slices.Delete(f.mounts, i, i+1)
	}
	if len(args) == 3 && name == "ip" && args[0] == "netns" && f.netns != "" {
		switch args[1] {
		case "del":
			_ = os.Remove(filepath.Join(f.netns, args[2]))
		case "add":
			_ = os.WriteFile(filepath.Join(f.netns, args[2]), nil, 0o644)
		}
	}
	if len(args) == 4 && name == "ip" && args[0] == "netns" && args[1] == "attach" && f.netns != "" {
		dst := filepath.Join(f.netns, args[2])
		_ = os.Remove(dst)
		_ = os.Link(filepath.Join(f.proc, args[3], "ns/net"), dst)
	}
	return f.out[c], nil
}

// index returns the index of the first call starting with prefix, or -1.
func (f *fake) index(prefix string) int {
	for i, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

// count is how many calls start with prefix.
func (f *fake) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fake) has(t *testing.T, prefixes ...string) {
	t.Helper()
	for _, p := range prefixes {
		if f.index(p) < 0 {
			t.Errorf("missing command %q in:\n%s", p, strings.Join(f.calls, "\n"))
		}
	}
}

func (f *fake) lacks(t *testing.T, prefixes ...string) {
	t.Helper()
	for _, p := range prefixes {
		if i := f.index(p); i >= 0 {
			t.Errorf("unexpected command %q", f.calls[i])
		}
	}
}

func (f *fake) ordered(t *testing.T, prefixes ...string) {
	t.Helper()
	last := -1
	for _, p := range prefixes {
		i := f.index(p)
		if i < 0 {
			t.Fatalf("missing command %q in:\n%s", p, strings.Join(f.calls, "\n"))
		}
		if i < last {
			t.Fatalf("%q out of order in:\n%s", p, strings.Join(f.calls, "\n"))
		}
		last = i
	}
}

// setup compiles and renders the lab for node into a temporary Dir, with
// forwarding on, and returns an Applier on a fake runner.
func setup(t *testing.T, node string, mut func(*decl.Declarations)) (*Applier, *plan.Plan, *fake, *bytes.Buffer) {
	t.Helper()
	d, f := labtest.Load(t)
	if mut != nil {
		mut(d)
	}
	p, err := compile.Compile(d, f, node)
	if err != nil {
		t.Fatal(err)
	}
	files, err := render.Files(p)
	if err != nil {
		t.Fatal(err)
	}
	root := realTemp(t)
	for path, file := range files {
		dst := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, file.Data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc := filepath.Join(root, "proc")
	writeFile(t, filepath.Join(proc, "sys/net/ipv6/conf/all/forwarding"), "1\n")
	writeFile(t, filepath.Join(root, "etc/hosts"), "127.0.0.1\tlocalhost\n")
	run := &fake{out: map[string]string{
		"nft --version":                  "nftables v1.1.7 (Commodore Bullmoose #8)",
		"nft -j list tables":             `{"nftables": [{"metainfo": {}}]}`,
		"nft -j list table inet wlnet":   `{"nftables": [{"metainfo": {}}, {"table": {}}, {"rule": {}}, {"rule": {}}]}`,
		"nft -j list table netdev wlnet": `{"nftables": [{"metainfo": {}}, {"table": {}}, {"rule": {}}]}`,
	}}
	var log bytes.Buffer
	a := &Applier{Dir: filepath.Join(root, "etc/wlnet"), StateDir: filepath.Join(root, "run/wlnet"),
		NetnsDir: filepath.Join(root, "run/netns"), HostsFile: filepath.Join(root, "etc/hosts"), Proc: proc, RunUser: filepath.Join(root, "run/user"), Run: run, Log: &log}
	run.netns, run.proc = a.NetnsDir, proc
	// The bind needs root: a symlink and a mount table line stand in.
	expose := exposeJoinDir
	t.Cleanup(func() { exposeJoinDir = expose })
	exposeJoinDir = func(staging, dir string) error {
		fd, err := openNoFollow(filepath.Dir(dir)) // as the real one
		if err != nil {
			return err
		}
		closeFD(fd)
		if err := os.Symlink(staging, dir); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info := filepath.Join(proc, "self/mountinfo")
		b, _ := os.ReadFile(info)
		if len(b) == 0 {
			b = []byte("1 0 0:1 / / rw - ext4 /dev/vda1 rw\n")
		}
		b = fmt.Appendf(b, "%d 1 0:1 %s %s rw shared:1 - ext4 /dev/vda1 rw\n", 100+strings.Count(string(b), "\n"), staging, dir)
		return os.WriteFile(info, b, 0o644)
	}
	if err := os.MkdirAll(a.NetnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range loaded.Namespaces {
		run.out["nft -j list table netdev "+n.Link] = `{"nftables": [{"metainfo": {}}, {"table": {}}]}`
	}
	return a, loaded, run, &log
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUpOrder(t *testing.T) {
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"ip link show wln0", "ip link show wlnwg"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	// The transport is created before the filter, whose egress chain names
	// it; it is configured, and addresses added, after it.
	run.ordered(t,
		"ip link add wlnwg type wireguard",
		"nft -f "+a.StateDir+"/wlnet.nft",
		"ip link add wln0 type dummy",
		"ip link set wlnwg mtu 1440",
		"wg syncconf wlnwg "+a.Dir+"/wireguard.conf",
		"wg set wlnwg private-key "+a.Dir+"/wireguard.key",
		"ip -6 addr replace fdca:cf60:e073:1::1/128 dev wln0 nodad",
		routesCmd,
		"ip -force -6 -batch "+a.Dir+"/routes.batch",
		"ip -force -6 -batch "+a.StateDir+"/tables/4700.batch",
	)
	// n1 has no namespaces: no forwarding needed, nothing created.
	run.lacks(t, "ip netns add")
	// Routes and rules are replaced, never flushed: no gap for traffic.
	run.lacks(t, "ip -6 rule flush", "ip -6 route flush")
}

func TestFilterAlwaysReloadedWithCounters(t *testing.T) {
	a, p, run, _ := setup(t, "n1", nil)
	run.out["nft -j list counters table inet wlnet"] = `{"nftables": [{"metainfo": {}},
		{"counter": {"family": "inet", "name": "spoof_drops", "table": "wlnet", "packets": 7, "bytes": 420}}]}`
	for i := 0; i < 2; i++ {
		run.calls = nil
		if err := a.Up(p); err != nil {
			t.Fatal(err)
		}
		// Counters are read every time, since a flushed table still exists
		// and must not be trusted.
		run.ordered(t, "nft -j list counters table inet wlnet", "nft -f "+a.StateDir+"/wlnet.nft",
			"nft -j list table inet wlnet")
	}
	loaded, err := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
	if err != nil {
		t.Fatal(err)
	}
	// The counters carry over; the rest is the rendered ruleset.
	if !strings.Contains(string(loaded), "counter spoof_drops { packets 7 bytes 420 }") ||
		!strings.Contains(string(loaded), "counter rpf_drops {}") {
		t.Errorf("loaded ruleset:\n%s", loaded)
	}
	if d, _ := os.ReadFile(filepath.Join(a.StateDir, "ruleset.sha256")); len(d) != 64 {
		t.Errorf("recorded digest: %q", d)
	}
	if a.Node() != "n1" {
		t.Errorf("recorded node: %q", a.Node())
	}

	// With no table (first apply, reboot), the rendered counters are loaded.
	run.fail = []string{"nft -j list counters"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	loaded, _ = os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
	if !strings.Contains(string(loaded), "counter spoof_drops {}") {
		t.Error("counters must start from the rendered ruleset without a table")
	}
}

func TestCreatedNamespace(t *testing.T) {
	a, p, run, _ := setup(t, "n2", nil)
	run.fail = []string{"ip link show wlnv", "docker inspect"}
	run.out["ip netns list"] = "wln-n2.gone\nwln-n1.keep (id: 3)\nwln-n2.api\n"
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.ordered(t,
		"nft -f",
		"ip netns add wln-n2.api",
		"ip link add wlnv673e8dc0 type veth peer name wln0 netns wln-n2.api",
		"ip -6 addr replace fe80::1/64 dev wlnv673e8dc0 nodad",
		"ip -n wln-n2.api -6 addr replace fdca:cf60:e073:2:673e:8dc0:9028:d2e2/128 dev wln0 nodad",
		"ip -n wln-n2.api -6 route replace fdca:cf60:e073::/48 via fe80::1 dev wln0 src fdca:cf60:e073:2:673e:8dc0:9028:d2e2",
		"ip netns exec wln-n2.api nft -f "+a.StateDir+"/filters/wln-n2.api.nft",
		"ip -force -6 -batch "+a.Dir+"/routes.batch",
	)
	// Inside the namespace, its address is reachable only through wln0, not
	// through a runtime's network it may also have.
	nsf, err := os.ReadFile(filepath.Join(a.StateDir, "filters/wln-n2.api.nft"))
	if err != nil {
		t.Fatal(err)
	}
	if want := `ip6 daddr fdca:cf60:e073:2:673e:8dc0:9028:d2e2 iifname != { "wln0", "lo" } counter name "foreign_drops" drop`; !strings.Contains(string(nsf), want) {
		t.Errorf("namespace filter lacks %q:\n%s", want, nsf)
	}
	// Only the overlay is routed; only wln0 is touched in a namespace.
	run.lacks(t, "ip -n wln-n2.api -6 route replace default", "ip -n wln-n2.api link del eth0")
	// This node's stale namespace goes; others' and planned ones stay.
	run.has(t, "ip netns exec wln-n2.gone nft delete table inet wlnet_ns",
		"ip -n wln-n2.gone link del wln0", "ip netns del wln-n2.gone")
	run.lacks(t, "ip netns del wln-n1.keep", "ip netns del wln-n2.api")

	// An existing namespace is reused.
	writeFile(t, filepath.Join(a.NetnsDir, "wln-n2.api"), "")
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.lacks(t, "ip netns add wln-n2.api")
	if a.namespacesChanged() {
		t.Error("the watcher would re-apply with every namespace in place")
	}

	// The watcher notices a namespace deleted outside wlnet.
	if err := os.Remove(filepath.Join(a.NetnsDir, "wln-n2.api")); err != nil {
		t.Fatal(err)
	}
	if !a.namespacesChanged() {
		t.Error("the watcher misses a namespace gone")
	}

	// When its name is gone but a process keeps it alive, the host end of
	// its veth is removed before the namespace is created again.
	run.fail = []string{"docker inspect"}
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.ordered(t, "ip link del wlnv673e8dc0", "ip netns add wln-n2.api")

	// A leftover published path from when it was rootless, which cannot be
	// removed (a non-empty directory, so not even by root), is a failure,
	// but the plain namespace is still created.
	if err := os.Remove(filepath.Join(a.NetnsDir, "wln-n2.api")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(a.StagingDir(1000), "wln-n2.api", "busy"), "")
	run.calls = nil
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "cannot remove") {
		t.Errorf("want the leftover path's failure, got %v", err)
	}
	run.has(t, "ip netns add wln-n2.api")
}

func TestBadRouteCostsOnlyItself(t *testing.T) {
	// When a route batch has a failing line (a next hop not reachable yet,
	// at boot), every other batch still runs, the rules included, and the
	// failure is reported.
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"ip -force -6 -batch " + a.Dir + "/routes.batch"}
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "routes.batch") {
		t.Fatalf("want the failing batch reported, got %v", err)
	}
	run.has(t, "ip -force -6 -batch "+a.StateDir+"/tables/4700.batch")
}

func TestForeignUserTable(t *testing.T) {
	// A per-user table already holds a route wlnet did not add, and a rule
	// would send that user's traffic through it. That workload gets no
	// table and no rule, with an explanation, and the rest goes in.
	a, p, run, _ := setup(t, "n1", nil)
	if len(p.UserRules) == 0 {
		t.Fatal("the lab plan has no per-user rules on n1")
	}
	table := fmt.Sprint(p.UserRules[0].Table)
	run.out["ip -N -6 -j route show table "+table] = `[{"dst": "default", "gateway": "fe80::99", "dev": "eth9", "protocol": "static"}]`
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "workload web: routing table "+table) ||
		!strings.Contains(err.Error(), "refuse them") {
		t.Fatalf("want the foreign table reported with its effect, got %v", err)
	}
	run.has(t, "ip -force -6 -batch "+a.Dir+"/routes.batch")
	run.lacks(t, "ip -force -6 -batch "+a.StateDir+"/tables/"+table+".batch")
}

func TestIncompleteRecorded(t *testing.T) {
	// A failed apply is recorded for the watcher to retry. A complete one
	// clears the record, and so does down, so a stopped overlay stays
	// stopped.
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"ip -force -6 -batch " + a.Dir + "/routes.batch"}
	if err := a.Up(p); err == nil || !strings.Contains(a.Incomplete(), "routes.batch") {
		t.Fatalf("a failed apply must be recorded: err %v, incomplete %q", err, a.Incomplete())
	}
	run.fail = nil
	if err := a.Up(p); err != nil || a.Incomplete() != "" {
		t.Fatalf("a complete apply must clear it: err %v, incomplete %q", err, a.Incomplete())
	}
	run.fail = []string{"ip -force -6 -batch " + a.Dir + "/routes.batch"}
	_ = a.Up(p)
	if err := a.Down(p.Node); err != nil || a.Incomplete() != "" {
		t.Fatalf("down must clear it: err %v, incomplete %q", err, a.Incomplete())
	}
}

func TestOwnedNamespace(t *testing.T) {
	// pod's namespace belongs to a rootless Podman user. It is created in
	// that user's Podman user namespace (the pause process's) once there is
	// one, and again whenever the pause process is recreated.
	uid := os.Getuid() // the test's own files stand in for the user's
	if uid == 0 {
		t.Skip("needs a non-root uid to stand in for the rootless user's")
	}
	a, p, run, log := setup(t, "n2", nil)
	var pod plan.Namespace
	for i := range p.Namespaces {
		if p.Namespaces[i].Workload == "pod" {
			p.Namespaces[i].OwnerUID = uid
			pod = p.Namespaces[i]
		}
	}
	// The plan is on disk too, where the watcher's check reads it.
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(a.Dir, "plan.json"), string(b))
	podNS, staged := filepath.Join(a.NetnsDir, pod.Name), filepath.Join(a.StagingDir(uid), pod.Name)
	owners := map[string]NSID{} // network namespace -> its user namespace
	ownerUID := uid             // the owner of every user namespace
	held := 0
	defer func(o func(string) NSID, u func(*os.File) (int, error), h func(*os.File) (string, func(), error), ns func(string) bool) {
		nsOwner, usernsOwner, hold, isNamespace = o, u, h, ns
	}(nsOwner, usernsOwner, hold, isNamespace)
	writeFile(t, filepath.Join(a.Proc, "self/ns/user"), "")
	host := NamespaceID(filepath.Join(a.Proc, "self/ns/user")) // the host's user namespace
	nsOwner = func(path string) NSID {
		if o, ok := owners[path]; ok {
			return o
		}
		return host
	}
	isNamespace = func(path string) bool { return slices.Contains(run.mounts, path) }
	usernsOwner = func(*os.File) (int, error) { return ownerUID, nil }
	hold = func(*os.File) (string, func(), error) {
		held++
		pid := fmt.Sprint(5000 + held)
		writeFile(t, filepath.Join(a.Proc, pid, "ns/net"), "")
		return pid, func() {}, nil
	}
	pauseFile := filepath.Join(a.RunUser, fmt.Sprint(uid), "libpod/tmp/pause.pid")
	pausePID := func(pid string) NSID {
		writeFile(t, pauseFile, pid+"\n")
		writeFile(t, filepath.Join(a.Proc, pid, "ns/user"), "")
		return NamespaceID(filepath.Join(a.Proc, pid, "ns/user"))
	}
	up := func() {
		t.Helper()
		log.Reset()
		run.calls = nil
		if err := a.Up(p); err != nil {
			t.Fatalf("pod's state must never fail the apply: %v", err)
		}
	}
	waits := func(why string) {
		t.Helper()
		if !strings.Contains(log.String(), why) || a.Incomplete() != "waiting: pod" {
			t.Errorf("want pod waiting (%q): notice %q, incomplete %q", why, log.String(), a.Incomplete())
		}
		run.lacks(t, "ip link add "+pod.Link, "ip -force -6 -batch "+a.Dir+"/routes-pod.batch")
		run.has(t, "ip -n wln-n2.api -6 route replace", "ip -force -6 -batch "+a.Dir+"/routes.batch")
	}

	// With no pause process yet, pod waits and the rest is applied.
	up()
	waits("pod: user dev has no Podman user namespace yet (no pause process)")

	// The user's pause.pid is controlled by the user, so a value that is
	// not a number, or a process outside their user namespaces, only makes
	// pod wait.
	writeFile(t, pauseFile, "../../run/user/x\n")
	up()
	waits(`its pause.pid holds "../../run/user/x", not a process`)
	pausePID("4141")
	ownerUID = uid + 1
	up()
	waits("process 4141 is not in a user namespace of theirs")
	ownerUID = uid

	// With a pause process of theirs, a namespace is created in its user
	// namespace, named by ip netns attach, wired, and its routes applied.
	userns := pausePID("4242")
	run.fail = []string{"ip link show " + pod.Link} // no veth yet: wire creates it
	up()
	run.ordered(t, "ip netns attach "+pod.Name+" 5001", "ip link add "+pod.Link,
		"ip -force -6 -batch "+a.Dir+"/routes-pod.batch")
	if a.Incomplete() != "" {
		t.Errorf("incomplete %q after wiring pod", a.Incomplete())
	}
	// Published where the user's containers join it, outside /run/netns.
	published := func() {
		t.Helper()
		if id := NamespaceID(podNS); id == (NSID{}) || NamespaceID(a.JoinPath(pod)) != id {
			t.Errorf("%s is not pod's namespace", a.JoinPath(pod))
		}
	}
	published()
	run.has(t, "mount --bind "+podNS+" "+staged)

	// A namespace already in that user namespace is kept as is.
	owners[podNS] = userns
	up()
	run.lacks(t, "ip netns attach", "ip netns del "+pod.Name, "mount", "umount")
	if a.namespacesChanged() {
		t.Error("the watcher would re-apply with pod current")
	}
	// When pod is recorded as waiting but would no longer wait (the pause
	// process is found again), the watcher re-applies.
	writeFile(t, filepath.Join(a.StateDir, "incomplete"), "waiting: pod\n")
	if !a.namespacesChanged() {
		t.Error("the watcher misses pod able to stop waiting")
	}
	up()
	if a.namespacesChanged() {
		t.Error("the watcher would re-apply once pod is wired")
	}

	// A namespace with a process (a container) in it is never torn down,
	// neither when the pause.pid goes (logging out without lingering) nor
	// when the pause process changes. pod then waits for it to end.
	writeFile(t, filepath.Join(a.Proc, "777/ns/net"), "")
	if err := os.Remove(podNS); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(a.Proc, "777/ns/net"), podNS); err != nil {
		t.Fatal(err)
	}
	owners[podNS] = userns
	if err := os.Remove(pauseFile); err != nil {
		t.Fatal(err)
	}
	up()
	run.lacks(t, "ip -n "+pod.Name+" link del wln0", "ip netns del "+pod.Name)
	if !strings.Contains(log.String(), "kept as it is: process 777 is in it") {
		t.Errorf("notice: %q", log.String())
	}
	// Logged out without lingering: nothing to bind onto, and no failure.
	if err := os.RemoveAll(filepath.Join(a.RunUser, fmt.Sprint(uid))); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(a.Proc, "self/mountinfo")); err != nil { // the bind went with it
		t.Fatal(err)
	}
	up()
	if a.Failed() != "" || a.namespacesChanged() {
		t.Errorf("logged out: failed %q, or the watcher would re-apply", a.Failed())
	}
	pausePID("4343")
	up()
	run.lacks(t, "ip netns del "+pod.Name, "ip netns attach")
	if !strings.Contains(log.String(), "process 777 is still in the old one") || a.Incomplete() != "waiting: pod" {
		t.Errorf("notice %q, incomplete %q", log.String(), a.Incomplete())
	}
	if a.namespacesChanged() {
		t.Error("the watcher would re-apply while a process holds the stale namespace")
	}

	// Once the containers stop, the watcher notices, and pod is created
	// again in the new user namespace, in place.
	if err := os.RemoveAll(filepath.Join(a.Proc, "777")); err != nil {
		t.Fatal(err)
	}
	if !a.namespacesChanged() {
		t.Error("the watcher misses a stale namespace now empty")
	}
	up()
	run.ordered(t, "umount -l "+staged, "ip netns del "+pod.Name, "ip netns attach "+pod.Name+" 5002",
		"mount --bind "+podNS+" "+staged, "ip link add "+pod.Link)
	if a.Incomplete() != "" {
		t.Errorf("incomplete %q after re-creating pod", a.Incomplete())
	}
	published()

	// When its mount is gone but the file remains, the watcher notices and
	// mounts over it in place, keeping the file, which pasta watches.
	if _, err := run.Run("umount", "-l", staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	writeFile(t, staged, "")
	if !a.namespacesChanged() {
		t.Error("the watcher misses pod's mount gone")
	}
	up()
	run.lacks(t, "umount")
	run.has(t, "mount --bind "+podNS+" "+staged)
	published()

	// Anything else at the path, such as a directory, is replaced.
	if _, err := run.Run("umount", "-l", staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	up()
	published()

	// The watcher notices a namespace unpublished (unmounted, removed).
	run.calls = nil
	if _, err := run.Run("umount", "-l", staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	if !a.namespacesChanged() {
		t.Error("the watcher misses pod's published path gone")
	}

	// A namespace that cannot be published is a failure, retried as one.
	// The rest is applied, and no empty file is left where the namespace
	// should be.
	run.fail = []string{"mount --bind"}
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "pod: not at "+a.JoinPath(pod)) {
		t.Errorf("want pod's publishing failed, got %v", err)
	}
	if Exists(a.JoinPath(pod)) || !strings.Contains(a.Failed(), "pod: not at") {
		t.Errorf("placeholder left, or no failure recorded (%q)", a.Failed())
	}
	run.has(t, "ip -force -6 -batch "+a.Dir+"/routes.batch")
	run.fail = nil
	up()
	published()

	// A mount that cannot be removed keeps the stale namespace and its name
	// as they are, rather than re-creating the namespace under it.
	if err := os.RemoveAll(filepath.Join(a.Proc, fmt.Sprint(5000+held))); err != nil { // the holder, gone
		t.Fatal(err)
	}
	pausePID("4444")
	run.fail = []string{"umount"}
	run.mounts = append(run.mounts, staged) // stacked
	if err := os.Chmod(a.StagingDir(uid), 0o555); err != nil {
		t.Fatal(err)
	}
	run.calls = nil
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "pod: kept as it is: cannot remove "+staged) {
		t.Errorf("want pod kept, a failure: %v", err)
	}
	run.lacks(t, "ip netns del "+pod.Name, "ip netns attach")
	// The failure is retried with backoff, not on every owners' check.
	if !strings.Contains(a.Failed(), "cannot remove") {
		t.Errorf("not recorded as a failure: %q", a.Incomplete())
	}
	if err := os.Chmod(a.StagingDir(uid), 0o755); err != nil {
		t.Fatal(err)
	}
	run.fail = nil

	// A rootless workload made rootful is no longer published. Its
	// namespace, still in the user's user namespace where they could enter
	// it, is a failure while a process is in it, then is created again.
	p.Namespaces[podIndex(p)].OwnerUID = 0
	writeFile(t, filepath.Join(a.Proc, "888/ns/net"), "")
	if err := os.Remove(podNS); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(a.Proc, "888/ns/net"), podNS); err != nil {
		t.Fatal(err)
	}
	owners[podNS] = userns
	run.calls = nil
	_, _, failed, err := a.namespaces(p)
	if err != nil {
		t.Fatal(err)
	}
	if Exists(a.JoinPath(pod)) {
		t.Error("still published once rootful")
	}
	if failed == nil || !strings.Contains(failed.Error(), "and process 888 is in it: stop it") {
		t.Errorf("want a failure naming process 888, got %v", failed)
	}
	run.lacks(t, "ip netns del "+pod.Name, "ip netns add "+pod.Name)
	if err := os.RemoveAll(filepath.Join(a.Proc, "888")); err != nil {
		t.Fatal(err)
	}
	run.calls = nil
	if _, _, _, err := a.namespaces(p); err != nil {
		t.Fatal(err)
	}
	run.ordered(t, "ip netns del "+pod.Name, "ip netns add "+pod.Name)
	delete(owners, podNS)
	p.Namespaces[podIndex(p)].OwnerUID = uid
	owners[podNS] = NSID{} // the plain one: not the user's; created again for them
	up()
	published()

	// A published path whose name was deleted outside wlnet is swept.
	orphan := filepath.Join(a.StagingDir(uid), plan.NamespacePrefix+"n2.gone")
	writeFile(t, orphan, "")
	up()
	if Exists(orphan) {
		t.Error("an orphaned published path was kept")
	}

	// Down unpublishes it with the namespace.
	run.out["ip netns list"] = pod.Name + "\n"
	for i := 1; i <= held; i++ { // the holders, gone
		_ = os.RemoveAll(filepath.Join(a.Proc, fmt.Sprint(5000+i)))
	}
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	if Exists(a.JoinPath(pod)) {
		t.Error("down left the published path")
	}
}

func podIndex(p *plan.Plan) int {
	return slices.IndexFunc(p.Namespaces, func(n plan.Namespace) bool { return n.Workload == "pod" })
}

func TestUserTables(t *testing.T) {
	// Each per-user table and its rule come from one batch apply builds:
	// the node's overlay routes with the workload's source, then the rule.
	a, p, _, _ := setup(t, "n1", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(a.StateDir, "tables/4700.batch"))
	if err != nil {
		t.Fatal(err)
	}
	web := p.UserRules[0].Routes[0].Src.String()
	for _, want := range []string{
		"route replace fdca:cf60:e073:3::/64 dev wlnwg src " + web + " table 4700 proto 47",
		"rule add uidrange 1001-1001 lookup 4700 pref 4700 protocol 47",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("table batch lacks %q:\n%s", want, b)
		}
	}
	// Only overlay routes, so anything else falls through to the main
	// table, the host's own routing.
	if strings.Contains(string(b), "::/0") {
		t.Errorf("a default route in a per-user table:\n%s", b)
	}
	// app binds its source, so it gets no table and no rule.
	if len(p.UserRules) != 1 {
		t.Errorf("want only web's rule, got %+v", p.UserRules)
	}
}

func TestGreetAfterNewLink(t *testing.T) {
	// A link apply creates has no sessions, while peers still send with the
	// old ones. One ping per peer starts the handshakes at once.
	// A client starts its own sessions, so only nodes are greeted.
	a, p, run, _ := setup(t, "n1", func(d *decl.Declarations) {
		d.Clients = map[string]decl.Client{"alice": {PublicKey: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}}
	})
	run.fail = []string{"ip link show wlnwg"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.has(t, "ping -6 -c1 -W1 -I fdca:cf60:e073:1::1 fdca:cf60:e073:2::1",
		"ping -6 -c1 -W1 -I fdca:cf60:e073:1::1 fdca:cf60:e073:3::1")
	if n := run.count("ping"); n != 2 {
		t.Errorf("%d pings, want one per node", n)
	}
	// A link that was already there keeps its sessions and is not greeted.
	run.fail, run.calls = nil, nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.lacks(t, "ping")
}

func TestForwardingOff(t *testing.T) {
	a, p, run, _ := setup(t, "n2", nil)
	writeFile(t, filepath.Join(a.Proc, "sys/net/ipv6/conf/all/forwarding"), "0\n")
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "need IPv6 forwarding") {
		t.Fatalf("want a forwarding refusal, got %v", err)
	}
	// The sysctl is checked, never set, and no overlay address exists.
	run.lacks(t, "sysctl", "ip -6 addr replace fdca:cf60:e073:2::1/128")
}

func TestAdoptedNamespace(t *testing.T) {
	// When the holder is not running, db and its routes are left unwired
	// with a notice, and the rest is wired.
	a, p, run, log := setup(t, "n2", nil)
	run.fail = []string{"docker inspect"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "db: docker container wln-db-ns is not running") {
		t.Errorf("notice: %q", log.String())
	}
	run.has(t, "ip netns del wln-n2.db", "ip -n wln-n2.api -6 route replace")
	run.lacks(t, "ip netns attach", "ip -force -6 -batch "+a.Dir+"/routes-db.batch")

	// A running holder is adopted, its routes after the main batch.
	a, p, run, _ = setup(t, "n2", nil)
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	run.fail = []string{"ip link show wlnv2c2b843e", "ip -n wln-n2.db link show wln0"}
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.ordered(t,
		"ip netns attach wln-n2.db 4242",
		"ip link add wlnv2c2b843e type veth peer name wln0 netns wln-n2.db",
		"ip netns exec wln-n2.db nft -f "+a.StateDir+"/filters/wln-n2.db.nft",
		"ip -force -6 -batch "+a.Dir+"/routes.batch",
		"ip -force -6 -batch "+a.Dir+"/routes-db.batch",
	)
	run.lacks(t, "ip netns add wln-n2.db")

	// An already adopted namespace (the attach above made the name the
	// holder's) is kept.
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.lacks(t, "ip netns attach", "ip netns del wln-n2.db")

	// A holder restarted with a new namespace: the old unwired, the new adopted.
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "5151\n"
	writeFile(t, filepath.Join(a.Proc, "5151/ns/net"), "")
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.ordered(t, "ip -n wln-n2.db link del wln0", "ip netns del wln-n2.db", "ip netns attach wln-n2.db 5151")

	// A wln0 wlnet did not create is refused, and nothing is wired.
	a, p, run, log = setup(t, "n2", nil)
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	run.fail = []string{"ip link show wlnv2c2b843e"}
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "already has an interface wln0, not wlnet's") {
		t.Errorf("notice: %q", log.String())
	}
	run.lacks(t, "ip link add wlnv2c2b843e", "ip -force -6 -batch "+a.Dir+"/routes-db.batch")
}

func TestExternalLink(t *testing.T) {
	ext := func(d *decl.Declarations) { d.Transport.Link = "wg0" }
	a, p, run, _ := setup(t, "n1", ext)
	keys := map[string]string{}
	for _, peer := range p.WireGuard.Peers {
		keys[peer.Node] = peer.PublicKey
	}
	run.out["wg show wg0 allowed-ips"] = keys["n2"] + "\t10.99.0.12/32 fdca:cf60:e073:2::/64\n" +
		keys["n3"] + "\t10.99.0.13/32\n"
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "wg0 lacks overlay AllowedIPs (node:prefix): n3:fdca:cf60:e073:3::/64") {
		t.Fatalf("want the missing /64 named, got %v", err)
	}
	// The link is only read, and refused before any overlay address.
	run.lacks(t, "wg syncconf", "wg set", "ip link add wg0", "ip link del wg0", "ip -6 addr replace")
	run.has(t, "ip link del wlnwg")

	run.out["wg show wg0 allowed-ips"] = keys["n2"] + "\tfdca:cf60:e073:2::/64\n" + keys["n3"] + "\tfdca:cf60:e073:3::/64\n"
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}

	run.fail = []string{"ip link show wg0"}
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "transport link wg0 does not exist") {
		t.Fatalf("want a missing-link refusal, got %v", err)
	}
}

func TestExternalLinkClients(t *testing.T) {
	// Over a link wlnet does not manage, a client's address is accepted
	// from the transport only while its own peer there carries it: else
	// another peer covering it, here a hub with ::/0, could send as it.
	const aliceKey, hubKey = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=", "aGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGg="
	a, p, run, log := setup(t, "n1", func(d *decl.Declarations) {
		d.Transport.Link = "wg0"
		d.Clients = map[string]decl.Client{"alice": {PublicKey: aliceKey}}
	})
	keys := map[string]string{}
	for _, peer := range p.WireGuard.Peers {
		keys[peer.Node] = peer.PublicKey
	}
	alice := netip.PrefixFrom(p.Identity.Clients[0].Addr, 128).String()
	element := render.ClientElement(p.Identity.Clients[0])
	nodes := keys["n2"] + "\tfdca:cf60:e073:2::/64\n" + keys["n3"] + "\tfdca:cf60:e073:3::/64\n" + hubKey + "\t::/0\n"
	loaded := func() string {
		b, err := os.ReadFile(a.state(loadedFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	run.out["wg show wg0 allowed-ips"] = nodes + aliceKey + "\t10.0.100.200/32\n"
	if err := a.Up(p); err != nil {
		t.Fatalf("a client missing from the link: %v", err)
	}
	if strings.Contains(loaded(), element) || !strings.Contains(log.String(), "client alice: "+alice+" is not in its peer's AllowedIPs on wg0") {
		t.Errorf("alice missing: element loaded %v, notice %q", strings.Contains(loaded(), element), log.String())
	}
	// A failed load leaves the table in force, which may accept alice: no
	// notice says otherwise.
	run.fail = []string{"nft -f " + a.state(loadedFile)}
	log.Reset()
	_ = a.Up(p)
	if strings.Contains(log.String(), "client alice") {
		t.Errorf("a notice after a failed load: %q", log.String())
	}
	run.fail = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	// Read before the filter loads.
	if i, j := run.index("wg show wg0 allowed-ips"), run.index("nft -f "+a.state(loadedFile)); i < 0 || j < 0 || i > j {
		t.Errorf("the link is read at %d, the filter loaded at %d", i, j)
	}

	// Only as its own /128: a peer carrying the clients' /64 could send as
	// every client.
	run.out["wg show wg0 allowed-ips"] = nodes + aliceKey + "\tfdca:cf60:e073::/64\n"
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(loaded(), element) {
		t.Error("alice's address loaded with her peer carrying only the clients' /64")
	}

	// Its peer may carry addresses of its own beside it.
	run.out["wg show wg0 allowed-ips"] = nodes + aliceKey + "\t10.0.100.200/32 " + alice + "\n"
	log.Reset()
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loaded(), element) || strings.Contains(log.String(), "client alice") {
		t.Errorf("alice on the link: element loaded %v, notice %q", strings.Contains(loaded(), element), log.String())
	}
	run.lacks(t, "wg syncconf", "wg set")
	b, err := os.ReadFile(filepath.Join(a.Dir, plan.RoutesBatch))
	if err != nil || !strings.Contains(string(b), "route replace fdca:cf60:e073::/64 dev wg0 src fdca:cf60:e073:1::1 proto 47") {
		t.Errorf("no route to the clients over wg0: %v\n%s", err, b)
	}

	// An unreadable link counts every client missing, said once.
	run.fail = []string{"wg show wg0 allowed-ips"}
	log.Reset()
	_ = a.Up(p)
	if strings.Contains(loaded(), element) || !strings.Contains(log.String(), "clients: cannot read wg0") ||
		strings.Contains(log.String(), "client alice") {
		t.Errorf("link unreadable: element loaded %v, notices %q", strings.Contains(loaded(), element), log.String())
	}
}

func TestAdoptRace(t *testing.T) {
	// The holder restarts between inspect and attach, so the PID the name
	// was attached to is no longer the container's. Nothing is wired.
	a, p, run, log := setup(t, "n2", nil)
	inspect := "docker inspect -f {{.State.Pid}} wln-db-ns"
	run.seq = map[string][]string{inspect: {"4242\n", "4343\n"}}
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	writeFile(t, filepath.Join(a.Proc, "4343/ns/net"), "")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	// After the attach, the PID is asked again and the name dropped.
	at := run.index("ip netns attach wln-n2.db 4242")
	if at < 0 || !slices.Contains(run.calls[at:], inspect) || !slices.Contains(run.calls[at:], "ip netns del wln-n2.db") {
		t.Errorf("after the attach, want the container asked again and the name dropped: %v", run.calls[max(at, 0):])
	}
	run.lacks(t, "ip link add wlnv2c2b843e", "ip -force -6 -batch "+a.Dir+"/routes-db.batch")
	if !strings.Contains(log.String(), "stopped or changed while being adopted") {
		t.Errorf("notice: %q", log.String())
	}
}

func TestAdoptHolderGone(t *testing.T) {
	// The holder stops between inspect and attach, so the attach fails.
	// Only db waits for the next apply, and everything else is applied.
	a, p, run, log := setup(t, "n2", nil)
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	run.fail = []string{"ip netns attach"}
	if err := a.Up(p); err != nil {
		t.Fatalf("a holder gone mid-apply must not fail the apply: %v", err)
	}
	if !strings.Contains(log.String(), "stopped or changed while being adopted") {
		t.Errorf("notice: %q", log.String())
	}
	run.lacks(t, "ip link add wlnv2c2b843e")
	run.has(t, "ip -n wln-n2.api -6 route replace", "ip -force -6 -batch "+a.Dir+"/routes.batch")
}

func TestDown(t *testing.T) {
	a, p, run, log := setup(t, "n2", nil)
	run.out["ip netns list"] = "wln-n2.api\nwln-n2.db\nwln-n1.keep\n"
	writeFile(t, filepath.Join(a.StateDir, "node"), "n2")
	// api has a process in it, so its name stays and the next up wires the
	// same namespace. db's is unused, so it goes.
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	if err := os.Link(filepath.Join(a.Proc, "4242/ns/net"), filepath.Join(a.NetnsDir, "wln-n2.api")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(a.NetnsDir, "wln-n2.db"), "")
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	run.has(t, "ip -6 rule flush protocol 47", "ip -6 route flush table all proto 47",
		"ip -n wln-n2.api link del wln0", "ip netns exec wln-n2.api nft delete table inet wlnet_ns",
		"ip netns del wln-n2.db", "ip link del wln0", "nft delete table inet wlnet", "nft delete table netdev wlnet")
	run.lacks(t, "ip netns del wln-n2.api", "ip netns del wln-n1.keep")
	if !strings.Contains(log.String(), "namespace wln-n2.api kept: process 4242 is in it") {
		t.Errorf("notice: %q", log.String())
	}
	if a.Node() != "" {
		t.Error("the state must go with the table")
	}
	// Without a node, nothing is guessed.
	if err := a.Down(""); err == nil {
		t.Error("down without a node must refuse")
	}
}

func TestPlanVersion(t *testing.T) {
	a, _, _, _ := setup(t, "n1", nil)
	writeFile(t, filepath.Join(a.Dir, "plan.json"), `{"Version": 99}`)
	if _, err := a.Load(); err == nil || !strings.Contains(err.Error(), "format version 99") {
		t.Fatalf("want a version refusal, got %v", err)
	}
}

func TestDigest(t *testing.T) {
	a, _, run, _ := setup(t, "n1", nil)
	table := func(elems, packets string) string {
		return `{"nftables": [{"metainfo": {"version": "1"}},
			{"table": {"family": "inet", "name": "wlnet", "handle": 7}},
			{"set": {"name": "flows", "handle": 3, "elem": [` + elems + `]}},
			{"counter": {"name": "spoof_drops", "handle": 4, "packets": ` + packets + `, "bytes": 9}},
			{"rule": {"chain": "spoof", "handle": 12, "expr": [{"drop": null}]}}]}`
	}
	digest := func(json string) string {
		run.out["nft -j list table inet wlnet"] = json
		d, err := a.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	base := digest(table(`"a", "b"`, "1"))
	// What changes on its own, or means nothing, does not count.
	if digest(table(`"b", "a"`, "500")) != base {
		t.Error("element order and counter values must not change the digest")
	}
	if digest(strings.ReplaceAll(table(`"a", "b"`, "1"), `"handle": 12`, `"handle": 99`)) != base {
		t.Error("handles must not change the digest")
	}
	// One more set element is a different policy.
	if digest(table(`"a", "b", "c"`, "1")) == base {
		t.Error("an added set element must change the digest")
	}
	// The netdev table counts too: gone, or a device dropped from its chain.
	run.fail = []string{"nft -j list table netdev wlnet"}
	if digest(table(`"a", "b"`, "1")) == base {
		t.Error("a missing netdev table must change the digest")
	}
	run.fail = nil
	chain := func(dev string) string {
		return `{"nftables": [{"table": {}}, {"chain": {"name": "egress", "handle": 2, "dev": ` + dev + `}}]}`
	}
	run.out["nft -j list table netdev wlnet"] = chain(`["wlnwg", "wlnv*"]`)
	both := digest(table(`"a", "b"`, "1"))
	run.out["nft -j list table netdev wlnet"] = chain(`"wlnwg"`)
	if digest(table(`"a", "b"`, "1")) == both {
		t.Error("a device dropped from the egress chain must change the digest")
	}
}

func TestEgressWithoutDevicePatterns(t *testing.T) {
	a, p, run, _ := setup(t, "n2", nil)
	run.out["nft -j list counters table netdev wlnet"] = `{"nftables": [{"metainfo": {}},
		{"counter": {"family": "netdev", "name": "egress_drops", "table": "wlnet", "packets": 3, "bytes": 180}}]}`
	veth := wiredOf(p)[0].Link
	run.out["nft -j list counters table netdev "+veth] = `{"nftables": [{"metainfo": {}},
		{"counter": {"family": "netdev", "name": "egress_drops", "table": "` + veth + `", "packets": 2, "bytes": 120}}]}`
	// Before 6.17 the main chain covers the transport alone, and each veth
	// gets a table of its own when it is wired.
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.12.0-1-amd64\n")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if n := run.count("nft -f " + filepath.Join(a.StateDir, "wlnet.nft")); n != 1 {
		t.Errorf("want one load of the main ruleset, got %d", n)
	}
	loaded, err := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(loaded), `devices = { "wlnwg" }`) || strings.Contains(string(loaded), "wlnv*") {
		t.Errorf("the load must leave the pattern out:\n%s", loaded)
	}
	if !strings.Contains(string(loaded), "counter egress_drops { packets 3 bytes 180 }") {
		t.Error("the netdev table's counters must carry over")
	}
	for _, n := range wiredOf(p) {
		f := filepath.Join(a.StateDir, "filters", n.Link+".nft")
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "table netdev "+n.Link+" {") ||
			!strings.Contains(string(b), `devices = { "`+n.Link+`" }`) {
			t.Errorf("%s: want its own table hooked on it:\n%s", n.Link, b)
		}
		// Loaded before the veth is up.
		run.ordered(t, "nft -f "+f, "ip link set "+n.Link+" mtu")
	}
	if b, _ := os.ReadFile(filepath.Join(a.StateDir, "filters", veth+".nft")); !strings.Contains(string(b), "counter egress_drops { packets 2 bytes 120 }") {
		t.Error("a veth table's counters must carry over")
	}
}

func TestVethEgressWatched(t *testing.T) {
	// Before 6.17 a wired veth without its hooked table reads as a namespace
	// not as planned, and an edited or deleted table as drift: the watcher
	// re-applies either.
	a, p, run, _ := setup(t, "n2", nil)
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.12.0-1-amd64\n")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	var links, chains []string
	for _, n := range wiredOf(p) {
		links = append(links, `{"ifname": "`+n.Link+`"}`)
		chains = append(chains, `{"chain": {"table": "`+n.Link+`", "name": "egress", "hook": "egress", "dev": "`+n.Link+`"}}`)
	}
	run.out["ip -j link show"] = "[" + strings.Join(links, ", ") + "]"
	run.out["nft -j list chains netdev"] = `{"nftables": [` + strings.Join(chains, ", ") + `]}`
	if a.namespacesChanged() || a.drifted() {
		t.Fatal("hooked tables as loaded read as changed")
	}
	veth := wiredOf(p)[0].Link
	run.out["nft -j list chains netdev"] = `{"nftables": [` + strings.Join(chains[1:], ", ") + `]}`
	if !a.namespacesChanged() {
		t.Error("an unhooked veth table must read as changed")
	}
	// nft before 1.1 lists a chain's hook but not its devices.
	run.out["nft -j list chains netdev"] = `{"nftables": [` + strings.Join(chains, ", ") + `]}`
	noDev := strings.ReplaceAll(run.out["nft -j list chains netdev"], `, "dev": "`, `, "x": "`)
	run.out["nft -j list chains netdev"] = noDev
	if a.namespacesChanged() {
		t.Error("hooked chains listed without devices must read as hooked")
	}
	// Hooked on another device: not this veth's check.
	run.out["nft -j list chains netdev"] = `{"nftables": [{"chain": {"table": "` + veth + `", "name": "egress", "hook": "egress", "dev": "eth0"}}]}`
	if !a.namespacesChanged() {
		t.Error("a veth table hooked elsewhere must read as changed")
	}
	run.out["nft -j list table netdev "+veth] = `{"nftables": [{"table": {}}, {"chain": {"name": "egress"}}]}`
	if !a.drifted() {
		t.Error("an edited veth table must read as drift")
	}
	// Gone meanwhile, or before: its chain went with it, no drift.
	run.fail = append(run.fail, "ip link show "+veth)
	if a.drifted() {
		t.Error("a veth deleted while its table was read must not read as drift")
	}
	run.fail = run.fail[:len(run.fail)-1]
	run.out["ip -j link show"] = "[]"
	if a.drifted() {
		t.Error("a recorded table whose veth is gone must not read as drift")
	}
	run.out["ip -j link show"] = "[" + strings.Join(links, ", ") + "]"
	run.fail = append(run.fail, "nft -j list table netdev "+veth)
	if !a.drifted() {
		t.Error("a deleted veth table must read as drift")
	}
	// From 6.17 the pattern covers the veths.
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.17.0\n")
	if a.namespacesChanged() {
		t.Error("from 6.17 veth tables are not needed")
	}
}

// wiredOf returns the namespaces the fixture wires: not the Docker holder,
// whose container is not running, nor the rootless one, which waits.
func wiredOf(p *plan.Plan) []plan.Namespace {
	var ns []plan.Namespace
	for _, n := range p.Namespaces {
		if n.Runtime == "" && n.OwnerUID == 0 {
			ns = append(ns, n)
		}
	}
	return ns
}

func TestVethEgressSweep(t *testing.T) {
	// Tables of veths that are gone are deleted, and all of them from 6.17
	// or on apply down; tables not named like a veth are left alone.
	a, p, run, _ := setup(t, "n2", nil)
	veth := wiredOf(p)[0].Link
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.12.0-1-amd64\n")
	run.out["nft -j list tables netdev"] = `{"nftables": [{"metainfo": {}}, {"table": {"name": "wlnet"}},
		{"table": {"name": "` + veth + `"}}, {"table": {"name": "wlnv0badc0de"}}, {"table": {"name": "wlnvmine"}}]}`
	run.fail = []string{"ip link show wlnv0badc0de", "ip link show wlnvmine"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.has(t, "nft delete table netdev wlnv0badc0de")
	run.lacks(t, "nft delete table netdev "+veth, "nft delete table netdev wlnet", "nft delete table netdev wlnvmine")
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.17.0\n")
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.has(t, "nft delete table netdev "+veth)
	run.lacks(t, "nft -f "+filepath.Join(a.StateDir, "filters", veth+".nft"))
	for _, ext := range []string{".nft", ".sha256"} {
		if _, err := os.Stat(filepath.Join(a.StateDir, "filters", veth+ext)); err == nil {
			t.Errorf("%s%s left behind", veth, ext)
		}
	}
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.12.0-1-amd64\n")
	run.calls, run.fail = nil, nil
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	run.has(t, "nft delete table netdev "+veth)
}

func TestEgressWithDevicePatterns(t *testing.T) {
	for _, release := range []string{"6.17.0", "7.3.5-arch1-1"} {
		a, p, run, _ := setup(t, "n2", nil)
		writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), release+"\n")
		run.fail = []string{"nft -f"}
		// A failed load is reported, never retried without the veths.
		if err := a.Up(p); err == nil {
			t.Fatal("want the failure")
		}
		loaded, err := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
		if err != nil {
			t.Fatal(err)
		}
		if n := run.count("nft -f"); n != 1 || !strings.Contains(string(loaded), `"wlnv*"`) {
			t.Errorf("%s: want one load with the pattern, got %d", release, n)
		}
	}
}

func TestEgressWithoutPatternSupportInNft(t *testing.T) {
	// On a new kernel an nft before 1.1.6 would load the pattern as a
	// device name: each veth gets its table instead.
	for _, version := range []string{"nftables v1.0.9 (Old Doc Yak #3)", "nftables v1.1.5 (Commodore Bullmoose #6)", ""} {
		a, p, run, _ := setup(t, "n2", nil)
		writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "7.0.0-1020-azure\n")
		run.out["nft --version"] = version
		if err := a.Up(p); err != nil {
			t.Fatal(err)
		}
		loaded, err := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(loaded), `"wlnv*"`) {
			t.Errorf("%q: the pattern loaded", version)
		}
		veth := wiredOf(p)[0].Link
		run.has(t, "nft -f "+filepath.Join(a.StateDir, "filters", veth+".nft"))
	}
}

func TestTransportFailureKeepsTheFilter(t *testing.T) {
	// A transport that fails to configure must not stop the filter: the
	// table may have been deleted, and the node would run without it.
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"wg syncconf"}
	if err := a.Up(p); err == nil {
		t.Fatal("want the transport failure")
	}
	run.ordered(t, "nft -f "+a.StateDir+"/wlnet.nft", "wg syncconf")
	// Nor an existing link that is missing.
	a, p, run, _ = setup(t, "n1", func(d *decl.Declarations) { d.Transport.Link = "wg0" })
	run.fail = []string{"ip link show wg0"}
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "wg0 does not exist") {
		t.Fatalf("want the missing link reported, got %v", err)
	}
	run.has(t, "nft -f "+a.StateDir+"/wlnet.nft")
	// From 6.17 the chain is hooked on a missing device all the same.
	if b, _ := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft")); !strings.Contains(string(b), `hook egress devices = { "wg0", "wlnv*" }`) {
		t.Errorf("want the chain hooked on the missing wg0:\n%s", b)
	}
	// A kernel that then refuses the chain hears why.
	run.fail = append(run.fail, "nft -f")
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "transport link wg0 does not exist") ||
		!strings.Contains(err.Error(), "nft -f") {
		t.Fatalf("want both the missing link and the load failure, got %v", err)
	}
}

func TestTransportGoneBeforeDevicePatterns(t *testing.T) {
	// Before 6.17 the chain goes with its device, and cannot be loaded on a
	// missing one. While the transport is missing it is loaded unhooked, and
	// the apply fails on the transport without withdrawing the node.
	a, p, run, _ := setup(t, "n1", func(d *decl.Declarations) { d.Transport.Link = "wg0" })
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.12.0-1-amd64\n")
	run.fail = []string{"ip link show wg0"}
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "wg0 does not exist") {
		t.Fatalf("want the missing link reported, got %v", err)
	}
	loaded, err := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(loaded), "hook egress") || !strings.Contains(string(loaded), "chain egress {") {
		t.Errorf("want the egress chain unhooked:\n%s", loaded)
	}
	if a.Withdrawn() {
		t.Error("a missing transport must not withdraw the node")
	}
	var allowed strings.Builder
	for _, peer := range p.WireGuard.Peers {
		allowed.WriteString(peer.PublicKey + "\t")
		for _, ip := range peer.AllowedIPs {
			allowed.WriteString(ip.String() + " ")
		}
		allowed.WriteString("\n")
	}
	run.out["wg show wg0 allowed-ips"] = allowed.String()
	// Back before the apply configures it: still a failure, so the watcher
	// retries and hooks the chain.
	run.hook = func(c string) {
		if strings.HasPrefix(c, "nft -f") {
			run.fail = nil
		}
	}
	run.fail = []string{"ip link show wg0"}
	run.calls = nil
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "owner check not hooked") {
		t.Fatalf("want the unhooked load reported, got %v", err)
	}
	run.hook = nil
	if b, _ := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft")); strings.Contains(string(b), "hook egress") {
		t.Errorf("want the chain unhooked in the race:\n%s", b)
	}
	run.has(t, "ip -6 addr replace") // the rest is applied
	// Back: hooked again.
	run.fail = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft")); !strings.Contains(string(loaded), `hook egress devices = { "wg0" }`) {
		t.Errorf("want the chain hooked on wg0:\n%s", loaded)
	}
}

func TestRoutedUnderlayMissing(t *testing.T) {
	// Routed mode checks no link of its own: an underlay missing when the
	// filter loads is still a failure before 6.17, retried when it is back.
	for _, c := range []struct {
		release string
		hooked  bool
	}{{"6.12.0", false}, {"6.17.0", true}} {
		a, p, run, _ := setup(t, "n1", func(d *decl.Declarations) { d.Transport.Mode = decl.ModeRouted })
		writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), c.release+"\n")
		u := p.Identity.TransportLink
		run.fail = []string{"ip link show " + u}
		_ = a.Up(p)
		b, _ := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft"))
		if hooked := strings.Contains(string(b), "hook egress"); hooked != c.hooked {
			t.Errorf("%s: hooked %v, want %v", c.release, hooked, c.hooked)
		}
		if failed := strings.Contains(a.Failed(), notHooked); failed == c.hooked {
			t.Errorf("%s: failure %q", c.release, a.Failed())
		}
		if a.Withdrawn() {
			t.Errorf("%s: withdrawn", c.release)
		}
		if c.hooked {
			continue
		}
		// The underlay back: the watcher re-applies at once, hooked.
		clock := time.Unix(1000, 0)
		k := keeperAt(&clock)
		run.out["ip -j addr show"] = `[]`
		a.step(k, onLink, "")
		run.fail = nil
		run.out["ip -j addr show"] = `[{"ifname": "` + u + `", "flags": ["UP", "LOWER_UP"], "addr_info": [{"family": "inet6", "scope": "global"}]}]`
		a.step(k, onLink, "")
		if b, _ := os.ReadFile(filepath.Join(a.StateDir, "wlnet.nft")); !strings.Contains(string(b), "hook egress") || a.Failed() != "" {
			t.Errorf("%s: after the underlay is back: hooked %v, failure %q", c.release, strings.Contains(string(b), "hook egress"), a.Failed())
		}
	}
}

func TestKernelWithoutEgressHook(t *testing.T) {
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"nft -f"}
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "5.15.0-91-generic\n")
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "this kernel (5.15.0-91-generic) has no netdev egress hook") {
		t.Fatalf("want the kernel named, got %v", err)
	}
	// A newer kernel's failure is not blamed on the hook.
	writeFile(t, filepath.Join(a.Proc, "sys/kernel/osrelease"), "6.12.0\n")
	if err := a.Up(p); err == nil || strings.Contains(err.Error(), "egress hook") {
		t.Fatalf("got %v", err)
	}
}

func TestDrifted(t *testing.T) {
	a, p, run, _ := setup(t, "n1", nil)
	// With nothing applied yet there is no record and nothing to restore.
	if a.drifted() {
		t.Error("no record is not drift")
	}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if a.drifted() {
		t.Error("the table as apply loaded it is not drift")
	}
	// A table edited (one more set element) or gone is drift.
	run.out["nft -j list table inet wlnet"] = `{"nftables": [{"table": {}}, {"rule": {}}, {"rule": {}}, {"rule": {}}]}`
	if !a.drifted() {
		t.Error("an edited table is drift")
	}
	run.fail = []string{"nft -j list table inet"}
	if !a.drifted() {
		t.Error("a deleted table is drift")
	}
}

// keeperAt returns a keeper on a clock the test moves.
func keeperAt(clock *time.Time) *keeper { return &keeper{now: func() time.Time { return *clock }} }

func TestKeeperTable(t *testing.T) {
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	up := observation{up: true}
	drift := observation{up: true, drifted: true}
	at := func(d time.Duration) time.Time { clock = clock.Add(d); return clock }

	// A tool reloading in steps gets burst repairs at once.
	for i := range burst {
		if act, _ := k.decide(at(time.Second), onTable, drift); act != doApply {
			t.Fatalf("repair %d: %v, want an apply", i+1, act)
		}
	}
	// One more means something keeps undoing it: the overlay is withdrawn.
	act, msg := k.decide(at(time.Second), onTable, drift)
	if act != doWithdraw || !strings.Contains(msg, "withdrawn") {
		t.Fatalf("past the burst: %v %q", act, msg)
	}
	withdrawn := observation{up: true, withdrawn: true, incomplete: "failed"}
	// Meanwhile nothing brings it back: not another undo, a retry due, a
	// container starting, or the time.
	for _, tr := range []trigger{onTable, onTick, onStart} {
		if act, _ := k.decide(at(time.Second), tr, withdrawn); act != none {
			t.Errorf("during the backoff, %v: %v", tr, act)
		}
	}
	if d := k.next(clock); d <= 0 || d > minGap {
		t.Errorf("next look %v, want within the backoff", d)
	}
	// Once the backoff is over, it is put back.
	if act, _ := k.decide(at(minGap), onTick, withdrawn); act != doApply {
		t.Errorf("after the backoff: %v, want an apply", act)
	}
	// Undone again at once, it is withdrawn again for longer.
	if act, _ := k.decide(at(time.Second), onTable, drift); act != doWithdraw || k.until.Sub(clock) <= minGap {
		t.Errorf("undone again: %v, until in %v", act, k.until.Sub(clock))
	}
	// A deploy puts it back during the backoff (the mark is gone), so it is
	// no longer withdrawn, and the tool still at it gets it withdrawn again.
	if act, _ := k.decide(at(time.Second), onTick, up); act != none || !k.until.IsZero() {
		t.Errorf("mark gone during the backoff: %v, until %v", act, k.until)
	}
	if act, _ := k.decide(at(time.Second), onTable, drift); act != doWithdraw {
		t.Errorf("still undone after a deploy: %v, want withdrawn again", act)
	}
	// After a quiet gap, burst repairs in a row at once again.
	at(2 * maxGap)
	for i := range burst {
		if act, _ := k.decide(at(time.Second), onTable, drift); act != doApply {
			t.Errorf("after a quiet gap, repair %d: %v", i+1, act)
		}
	}
	if act, _ := k.decide(at(time.Second), onTable, up); act != none {
		t.Errorf("no drift: %v", act)
	}
}

func TestKeeperStopped(t *testing.T) {
	// After apply down, or before any apply up, nothing is done whatever
	// happens, and nothing is kept for later.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	k.until, k.table.quick = clock.Add(time.Minute), 5
	for _, tr := range []trigger{onTable, onStart, onTick} {
		o := observation{withdrawn: true, drifted: true, adopted: true, namespaces: true, incomplete: "failed"}
		if act, _ := k.decide(clock, tr, o); act != none {
			t.Errorf("%v on a stopped overlay: %v", tr, act)
		}
	}
	if !k.until.IsZero() || k.table.quick != 0 {
		t.Error("state kept across a stop")
	}
}

func TestKeeperResumesAWithdrawal(t *testing.T) {
	// A mark this watcher did not leave is put back at once, then retried
	// as a failed apply is.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	o := observation{up: true, withdrawn: true}
	act, msg := k.decide(clock, onTick, o)
	if act != doApply || msg == "" {
		t.Fatalf("a mark left by a stopped watcher: %v %q", act, msg)
	}
	k.applied(clock, "", "a plan that does not load") // failed: still withdrawn, and on record
	o.incomplete = "a plan that does not load"
	if act, _ := k.decide(clock.Add(time.Second), onTable, o); act != none {
		t.Errorf("retried before its backoff: %v", act)
	}
	if act, msg := k.decide(clock.Add(minGap), onTick, o); act != doApply || msg != "" {
		t.Errorf("retry: %v %q (want an apply, logged only the first time)", act, msg)
	}
}

func TestKeeperRetries(t *testing.T) {
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	failed := observation{up: true, incomplete: "a next hop not reachable"}
	// A failure recorded elsewhere (the boot apply) is retried at once.
	if act, _ := k.decide(clock, onTick, failed); act != doApply {
		t.Fatalf("first retry: %v", act)
	}
	if msg := k.applied(clock, failed.incomplete, failed.incomplete); !strings.Contains(msg, "retrying") {
		t.Errorf("first failure not logged: %q", msg)
	}
	// Backoff waits minGap, then doubles, and is logged once.
	if act, _ := k.decide(clock.Add(time.Second), onTick, failed); act != none {
		t.Errorf("retried early: %v", act)
	}
	clock = clock.Add(minGap)
	if act, _ := k.decide(clock, onTick, failed); act != doApply {
		t.Errorf("retry due: %v", act)
	}
	if msg := k.applied(clock, failed.incomplete, failed.incomplete); msg != "" {
		t.Errorf("the same failure logged again: %q", msg)
	}
	if k.wait != 2*minGap {
		t.Errorf("wait %v, want %v", k.wait, 2*minGap)
	}
	if msg := k.applied(clock, failed.incomplete, ""); msg != "apply up complete again" || !k.retryAt.IsZero() {
		t.Errorf("recovery: %q, retry at %v", msg, k.retryAt)
	}
	// When a failure another apply recorded (the service's) is recovered
	// by this watcher's first retry, the recovery is logged too.
	other := keeperAt(&clock)
	if msg := other.applied(clock, failed.incomplete, ""); msg != "apply up complete again" {
		t.Errorf("recovery of a failure recorded elsewhere: %q", msg)
	}
	// Waiting rootless workloads are not failures and are applied only
	// when an owner changed.
	waiting := observation{up: true, incomplete: waitingFor + "pod"}
	if act, _ := k.decide(clock, onTick, waiting); act != none {
		t.Errorf("waiting, no owner change: %v", act)
	}
	waiting.namespaces = true
	if act, _ := k.decide(clock, onTick, waiting); act != doApply {
		t.Errorf("waiting, an owner changed: %v", act)
	}
}

func TestKeeperContainers(t *testing.T) {
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	if act, _ := k.decide(clock, onStart, observation{up: true, adopted: true}); act != doApply {
		t.Errorf("an adopted container started: %v", act)
	}
	if act, _ := k.decide(clock, onStart, observation{up: true}); act != none {
		t.Errorf("another container started: %v", act)
	}
}

func TestReapplyOnlyIfUp(t *testing.T) {
	// The watcher's applies never bring back a stopped overlay, nor start
	// one. A failed first apply is retried, since the node is recorded
	// first.
	a, p, run, _ := setup(t, "n2", nil)
	if err := a.reapply(p); !errors.Is(err, errStopped) {
		t.Errorf("before any apply up: %v", err)
	}
	run.fail = []string{"nft -f"}
	err := a.Up(p)
	var r *Retried
	if !errors.As(err, &r) {
		t.Errorf("a failed apply up after recording the node: %v, want Retried", err)
	}
	run.fail = nil
	run.calls = nil
	if err := a.reapply(p); err != nil {
		t.Errorf("retry of a failed first apply: %v", err)
	}
	run.has(t, "nft -f")
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	run.calls = nil
	if err := a.reapply(p); !errors.Is(err, errStopped) {
		t.Errorf("after apply down: %v", err)
	}
	run.lacks(t, "nft -f")
	if a.Incomplete() != "" {
		t.Errorf("a skipped reapply recorded %q", a.Incomplete())
	}
}

func TestWithdrawnMark(t *testing.T) {
	// The mark is on disk before anything is withdrawn and stays through
	// an apply that does not load the filter. It goes with one that does,
	// even if that apply fails later (recorded and retried as any failure),
	// and with apply down. An apply that starts on a withdrawn overlay
	// records a failure first, so one that dies half-way is retried.
	a, p, run, _ := setup(t, "n2", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(a.StateDir, withdrawnFile)
	markedFirst := false
	run.hook = func(c string) {
		if strings.HasPrefix(c, "ip -6 rule flush") && !markedFirst {
			markedFirst = Exists(mark)
		}
	}
	a.withdrawNow()
	run.hook = nil
	if !Exists(mark) || !markedFirst {
		t.Fatalf("mark after the withdrawal %v, before its first flush %v", Exists(mark), markedFirst)
	}
	recordedFirst := ""
	run.hook = func(c string) {
		if strings.HasPrefix(c, "nft -f") && recordedFirst == "" {
			recordedFirst = a.Incomplete()
		}
	}
	run.fail = []string{"nft -f"}
	_ = a.Up(p)
	run.hook, run.fail = nil, nil
	if !strings.Contains(recordedFirst, "withdrew") {
		t.Errorf("recorded before putting it back: %q", recordedFirst)
	}
	if !Exists(mark) {
		t.Fatal("mark gone after an apply that did not load the filter")
	}
	run.fail = []string{routesCmd}
	_ = a.Up(p)
	run.fail = nil
	if Exists(mark) {
		t.Error("mark left after an apply that loaded the filter")
	}
	if a.Failed() == "" {
		t.Error("the later failure not recorded")
	}
	a.withdrawNow()
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	if Exists(mark) {
		t.Error("mark left after apply down")
	}
	// With no overlay up there is nothing to withdraw and no mark.
	a.withdrawNow()
	if Exists(mark) {
		t.Error("a mark on a stopped overlay")
	}
}

func TestKeeperTick(t *testing.T) {
	// Events never push the tick back, so retries and rootless users are
	// looked at every minGap however busy nftables or the runtime are.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	if d := k.next(clock); d != 0 {
		t.Fatalf("first look in %v, want at once", d)
	}
	k.decide(clock, onTick, observation{up: true})
	for range 20 {
		clock = clock.Add(time.Second)
		k.decide(clock, onTable, observation{up: true})
		k.decide(clock, onStart, observation{up: true})
		if d := k.next(clock); d > minGap {
			t.Fatalf("next look in %v after an event", d)
		}
	}
	if d := k.next(clock); d != 0 {
		t.Errorf("after 20 s of events every second, next look in %v, want overdue (0)", d)
	}
	// A retry due sooner than the tick is looked at then.
	k.decide(clock, onTick, observation{up: true})
	k.retryAt = clock.Add(time.Second)
	if d := k.next(clock); d != time.Second {
		t.Errorf("retry due in 1 s, next look in %v", d)
	}
}

func TestStep(t *testing.T) {
	// What the loop observes, and acts on, per trigger.
	a, p, run, log := setup(t, "n2", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	table := "nft -j list table inet wlnet"

	// The table as loaded is looked at, and nothing is done.
	run.calls = nil
	a.step(k, onTable, "")
	run.has(t, table)
	run.lacks(t, "nft -f")

	// A container the plan does not adopt changes nothing.
	run.calls = nil
	a.step(k, onStart, "unrelated")
	run.lacks(t, "nft -f")

	// An altered table is re-applied with a notice.
	run.seq = map[string][]string{table: {`{"nftables": [{"table": {}}]}`}}
	run.calls = nil
	a.step(k, onTable, "")
	run.has(t, "nft -f")
	if !strings.Contains(log.String(), "are not what apply loaded") {
		t.Errorf("notice: %q", log.String())
	}

	// After this watcher withdraws the overlay, the table is not read.
	a.withdrawNow()
	k.until = clock.Add(time.Minute)
	run.calls = nil
	a.step(k, onTable, "")
	run.lacks(t, table, "nft -f")

	// An altered table and a plan that does not load: withdrawn.
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	*k = keeper{now: k.now}
	if err := os.Rename(filepath.Join(a.Dir, "plan.json"), filepath.Join(a.Dir, "plan.json.away")); err != nil {
		t.Fatal(err)
	}
	run.seq = map[string][]string{table: {`{"nftables": [{"table": {}}]}`}}
	a.step(k, onTable, "")
	if !a.Withdrawn() || a.Failed() == "" {
		t.Errorf("unloadable plan, table altered: withdrawn %v, failure %q", a.Withdrawn(), a.Failed())
	}
}

func TestFailClosed(t *testing.T) {
	// The reload fails but the table in force is the one apply loaded,
	// left intact by the atomic nft -f, so nothing is withdrawn.
	a, p, run, _ := setup(t, "n2", nil)
	run.fail = []string{"docker inspect"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.calls = nil
	run.fail = []string{"docker inspect", "nft -f"}
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "the previous one, intact, stays in force") {
		t.Fatalf("intact table: %v", err)
	}
	run.lacks(t, "ip -6 addr flush dev wln0 scope global", "ip -6 route flush")

	// The reload fails and the table is gone (a flushed ruleset), so the
	// node leaves the overlay, keeping namespaces, and says so.
	run.calls = nil
	run.fail = []string{"docker inspect", "nft -f", "nft -j list table inet"}
	run.out["ip netns list"] = "wln-n2.api\nwln-n1.keep\n"
	err = a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "withdrew this node from the overlay") {
		t.Fatalf("gone table: %v", err)
	}
	run.has(t, "ip -6 rule flush protocol 47", "ip -6 route flush table all proto 47",
		"ip -6 addr flush dev wln0 scope global", "ip -n wln-n2.api link del wln0")
	run.lacks(t, "ip netns del", "ip -n wln-n1.keep", "ip link del wln0", "ip link del wlnwg")

	// A table edited by someone is treated the same.
	run.calls = nil
	run.fail = []string{"docker inspect", "nft -f"}
	run.out["nft -j list table inet wlnet"] = `{"nftables": [{"table": {}}]}`
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "withdrew") {
		t.Fatalf("altered table: %v", err)
	}
	run.has(t, "ip -6 addr flush dev wln0 scope global")
}

func TestNftJSON(t *testing.T) {
	// Without JSON support, apply is refused before anything changes.
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"nft -j list tables"}
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "nft cannot list as JSON") {
		t.Fatalf("want a JSON refusal, got %v", err)
	}
	if len(run.calls) != 1 {
		t.Errorf("nothing may run after the refusal: %v", run.calls)
	}

	// When the table loads but the digest fails, the filter is in place,
	// so it is not withdrawn or reported as a gone table.
	a, p, run, _ = setup(t, "n1", nil)
	run.fail = []string{"nft -j list table inet wlnet"}
	err = a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "ruleset loaded, but not recorded") {
		t.Fatalf("want loaded-but-unrecorded, got %v", err)
	}
	run.has(t, "nft -f")
	run.lacks(t, "ip -6 addr flush dev wln0 scope global")

	// When the load fails and the table in force cannot be checked, the
	// overlay is withdrawn, saying the table could not be verified rather
	// than that it is gone.
	a, p, run, _ = setup(t, "n1", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.fail = []string{"nft -f", "nft -j list table inet wlnet"}
	err = a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "cannot be verified") || !strings.Contains(err.Error(), "withdrew") {
		t.Fatalf("want withdrawn as unverifiable, got %v", err)
	}
}

const (
	routesCmd = "ip -N -6 -j route show table all proto 47"
	rulesCmd  = "ip -N -6 -j rule show"
	route1    = `{"dst": "fd00:1::/64", "dev": "wlnwg", "prefsrc": "fd00:2::1", "metric": 1024, "flags": [], "pref": "medium"}`
	route2    = `{"dst": "fd00:3::/64", "gateway": "fd00:b::13", "dev": "eth0", "metric": 1024, "flags": [], "pref": "medium"}`
	ourRule   = `{"priority": 4700, "src": "all", "uid_start": 999, "uid_end": 999, "table": "4700", "protocol": "47"}`
	mainRule  = `{"priority": 32766, "src": "all", "table": "main"}`
)

func TestRoutingDigest(t *testing.T) {
	a, _, run, _ := setup(t, "n2", nil)
	digest := func(routes, rules string) string {
		t.Helper()
		run.out[routesCmd], run.out[rulesCmd] = routes, rules
		d, err := a.RoutingDigest()
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	base := digest("["+route1+","+route2+"]", "["+ourRule+","+mainRule+"]")

	// What changes on its own, the order, and others' rules do not count.
	linkdown := strings.Replace(route2, `"flags": []`, `"flags": ["linkdown"]`, 1)
	for name, d := range map[string]string{
		"linkdown flag":  digest("["+route1+","+linkdown+"]", "["+ourRule+","+mainRule+"]"),
		"order":          digest("["+route2+","+route1+"]", "["+mainRule+","+ourRule+"]"),
		"another's rule": digest("["+route1+","+route2+"]", "["+ourRule+`, {"priority": 100, "src": "all", "table": "9", "protocol": "static"}`+"]"),
	} {
		if d != base {
			t.Errorf("%s changed the digest", name)
		}
	}
	// A route or rule gone or changed counts.
	for name, d := range map[string]string{
		"route gone": digest("["+route1+"]", "["+ourRule+"]"),
		"rule gone":  digest("["+route1+","+route2+"]", "[]"),
		"no output":  digest("", ""),
		"gateway":    digest("["+route1+","+strings.Replace(route2, "fd00:b::13", "fd00:b::99", 1)+"]", "["+ourRule+"]"),
	} {
		if d == base {
			t.Errorf("%s: digest unchanged", name)
		}
	}
}

func TestRoutingRecord(t *testing.T) {
	a, p, run, _ := setup(t, "n2", nil)
	record := filepath.Join(a.StateDir, "routing.sha256")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if d, _ := os.ReadFile(record); len(d) != 64 {
		t.Fatalf("no routing record after apply up: %q", d)
	}
	if a.routingDrifted() {
		t.Error("drift right after apply up")
	}
	// A route deleted by another tool is drift, and ip failing is not.
	run.deleteRoute()
	if !a.routingDrifted() {
		t.Error("a deleted route is not drift")
	}
	run.fail = []string{routesCmd}
	if a.routingDrifted() {
		t.Error("ip failing read as drift")
	}
	run.fail = nil

	// After a deliberate withdrawal, what is left is recorded, not drift.
	a.withdrawNow()
	if a.routingDrifted() {
		t.Error("a withdrawal read as drift")
	}
	// After down there is no record, so nothing to compare.
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Errorf("routing record after apply down: %v", err)
	}
}

func TestRoutingRecordedOnFailure(t *testing.T) {
	// An apply that stops before placing the routing records nothing, so
	// its own changes, or someone else's, are never taken for what it left.
	a, p, run, _ := setup(t, "n2", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.deleteRoute()
	run.fail = []string{routesCmd}
	if err := a.Up(p); err == nil {
		t.Fatal("apply up did not fail")
	}
	run.fail = nil
	if _, err := os.Stat(filepath.Join(a.StateDir, "routing.sha256")); !os.IsNotExist(err) {
		t.Errorf("a routing record after an apply that stopped before placing it: %v", err)
	}
	if a.routingDrifted() {
		t.Error("drift without a record")
	}
}

func TestCarriers(t *testing.T) {
	a, p, run, _ := setup(t, "n1", func(d *decl.Declarations) { d.Transport.Mode = decl.ModeRouted })
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if links := carrierLinks(p); len(links) != 1 || !links["eth0"] {
		t.Fatalf("carrier links: %v, want the underlay only, needing an address (routed: next hops)", links)
	}
	show := func(links ...map[string]any) {
		b, _ := json.Marshal(links)
		run.out["ip -j addr show"] = string(b)
	}
	link := func(name string, flags []string, addrs ...string) map[string]any {
		var info []map[string]any
		for _, ad := range addrs {
			family := "inet6"
			if !strings.Contains(ad, ":") {
				family = "inet"
			}
			info = append(info, map[string]any{"family": family, "local": ad, "scope": "global"})
		}
		return map[string]any{"ifname": name, "flags": flags, "addr_info": info}
	}
	up := []string{"BROADCAST", "UP", "LOWER_UP"}

	show(link("eth0", []string{"BROADCAST", "UP"})) // no carrier
	down := a.carriers()
	show(link("eth0", up, "192.168.10.11")) // a carrier, no IPv6 address yet: not usable for a next hop
	carrier := a.carriers()
	show(link("eth0", up, "fd00:a::11"), link("wlnv12345678", up, "fd00:dead::1"))
	usable := a.carriers()
	if down["eth0"] || carrier["eth0"] || !usable["eth0"] {
		t.Errorf("usable: down %v, carrier only %v, addressed %v", down["eth0"], carrier["eth0"], usable["eth0"])
	}
	if usableAgain(down, carrier) || !usableAgain(carrier, usable) {
		t.Error("wake: only once usable")
	}
	if _, ok := usable["wlnv12345678"]; ok || usableAgain(usable, usable) || usableAgain(usable, down) {
		t.Error("a workload interface, no change, or going away must not wake")
	}
	// A link the overlay does not reach a next hop by is usable once up
	// (an external WireGuard link with IPv4 only).
	if links := carrierLinks(&plan.Plan{Identity: plan.Identity{TransportLink: "wg0"}}); links["wg0"] {
		t.Error("a transport link with no next hop needs no address")
	}
	run.fail = []string{"ip -j addr show"}
	if a.carriers() != nil {
		t.Error("an unreadable state is not nil")
	}
}

func TestRoutingRecordedBeforeGreet(t *testing.T) {
	// greet takes up to a second, and the record is taken before it, so a
	// deletion meanwhile is drift, not part of what apply left.
	a, p, run, _ := setup(t, "n2", nil)
	run.fail = []string{"ip link show wlnwg"} // a new link: greeted
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.ordered(t, routesCmd, "ping -6 -c1 -W1")
}

func TestKeeperRouting(t *testing.T) {
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	at := func(d time.Duration) time.Time { clock = clock.Add(d); return clock }
	drift := observation{up: true, routing: true}

	// Burst repairs happen at once, then a wait, never a withdrawal.
	for i := range burst {
		if act, _ := k.decide(at(time.Second), onRouting, drift); act != doApply {
			t.Fatalf("routing repair %d: %v", i+1, act)
		}
	}
	act, msg := k.decide(at(time.Second), onRouting, drift)
	if act != none || !strings.Contains(msg, "re-applying in") || k.routingAt.IsZero() {
		t.Fatalf("past the burst: %v %q, due %v", act, msg, k.routingAt)
	}
	// More drift meanwhile does nothing until the repair is due.
	if act, _ := k.decide(at(time.Second), onRouting, drift); act != none {
		t.Errorf("during the backoff: %v", act)
	}
	if d := k.next(clock); d > k.routingAt.Sub(clock) {
		t.Errorf("next look %v, after the repair is due", d)
	}
	// When due, routing still drifted is repaired, otherwise left alone.
	clock = k.routingAt
	if act, _ := k.decide(clock, onTick, drift); act != doApply || !k.routingAt.IsZero() {
		t.Errorf("due and drifted: %v", act)
	}
	k.routingAt = clock.Add(time.Second)
	if act, _ := k.decide(at(time.Second), onTick, observation{up: true}); act != none || !k.routingAt.IsZero() {
		t.Errorf("due, no drift: %v, due %v", act, k.routingAt)
	}
	// Any apply places the routing again, so a pending repair is moot.
	k.routingAt = clock.Add(time.Minute)
	k.applied(clock, "", "")
	if !k.routingAt.IsZero() {
		t.Error("a routing repair still pending after an apply")
	}
	// While withdrawn, routing events are not looked at.
	k.until = clock.Add(time.Minute)
	if act, _ := k.decide(at(time.Second), onRouting, observation{up: true, withdrawn: true, routing: true}); act != none {
		t.Errorf("routing drift while withdrawn: %v", act)
	}
}

func TestKeeperLinks(t *testing.T) {
	// A link the overlay routes over coming back cuts a failed apply's
	// backoff short. Nothing else does, and a working overlay is left alone.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	failed := "a next hop not reachable"
	down := map[string]bool{"eth0": false}
	back := map[string]bool{"eth0": true}
	k.decide(clock, onLink, observation{up: true, carriers: down}) // the first reading: a baseline
	k.retryAt, k.wait = clock.Add(maxGap), maxGap
	if act, _ := k.decide(clock, onLink, observation{up: true, incomplete: failed, carriers: down}); act != none {
		t.Errorf("no change: %v", act)
	}
	if act, _ := k.decide(clock, onLink, observation{up: true, incomplete: failed}); act != none {
		t.Errorf("unreadable: %v", act)
	}
	act, _ := k.decide(clock, onLink, observation{up: true, incomplete: failed, carriers: back})
	if act != doApply || !k.retryAt.Equal(clock) {
		t.Errorf("the link back, a failure pending: %v, retry at %v, want now", act, k.retryAt)
	}
	k.applied(clock, failed, failed)
	if k.wait != maxGap {
		t.Errorf("backoff after the wake: %v, want it kept growing (capped at %v)", k.wait, maxGap)
	}
	k.carriers = down
	if act, _ := k.decide(clock, onLink, observation{up: true, carriers: back}); act != none {
		t.Errorf("a link back with nothing failed: %v", act)
	}
}

func TestStepRouting(t *testing.T) {
	a, p, run, log := setup(t, "n2", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	// Routing as apply left it is looked at, and nothing is done.
	run.calls = nil
	a.step(k, onRouting, "")
	run.has(t, routesCmd)
	run.lacks(t, "nft -f")
	// A route deleted by someone else is re-applied with a notice.
	run.deleteRoute()
	run.calls = nil
	a.step(k, onRouting, "")
	run.has(t, "nft -f")
	if !strings.Contains(log.String(), "routes and rules not what apply left") {
		t.Errorf("notice: %q", log.String())
	}
	// Links are read once per event, with one ip call.
	run.out["ip -j addr show"] = `[{"ifname": "eth0", "flags": ["UP", "LOWER_UP"], "addr_info": []}]`
	run.calls = nil
	a.step(k, onLink, "")
	if n := strings.Count(strings.Join(run.calls, "\n"), "ip -j addr show"); n != 1 {
		t.Errorf("%d reads of the links, want 1", n)
	}
	if k.carriers == nil {
		t.Error("no baseline after the first link reading")
	}
}

// deleteRoute deletes one of the overlay's routes, as another tool would.
func (f *fake) deleteRoute() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.routes {
		delete(f.routes, k)
		return
	}
}

func TestRoutingVerified(t *testing.T) {
	// A route deleted between placing it and recording it (a network
	// manager reacting to the links apply created) would be recorded as
	// what apply left and never repaired, so the apply is incomplete
	// instead, and retried.
	a, p, run, _ := setup(t, "n1", nil) // n1: per-user rules too
	// The first read is before placing, the second records what apply left.
	reads := 0
	run.hook = func(c string) {
		if c == routesCmd {
			if reads++; reads == 2 {
				run.deleteRoute()
			}
		}
	}
	err := a.Up(p)
	run.hook = nil
	if err == nil || !strings.Contains(err.Error(), "gone before apply finished") {
		t.Fatalf("a route gone before recording: %v", err)
	}
	if a.Failed() == "" {
		t.Error("not recorded as a failure, so not retried")
	}
	// The retry places it again.
	if err := a.Up(p); err != nil {
		t.Errorf("retry: %v", err)
	}
	// Rules are verified too.
	reads = 0
	run.hook = func(c string) {
		if c == routesCmd {
			if reads++; reads == 2 {
				run.mu.Lock()
				run.rules = nil
				run.mu.Unlock()
			}
		}
	}
	err = a.Up(p)
	run.hook = nil
	if err == nil || !strings.Contains(err.Error(), "rule for") {
		t.Errorf("a rule gone before recording: %v", err)
	}
}

func TestSettled(t *testing.T) {
	// A burst is one signal; a burst that never pauses still signals.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in, out := make(chan struct{}, 1), make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { settled(ctx, 50*time.Millisecond, in, out); close(done) }()
	for range 5 {
		signal(in)
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-out:
	case <-time.After(time.Second):
		t.Fatal("no signal after a burst")
	}
	// Events every 20 ms for 1.5 s, never quiet for 50 ms, still signal.
	stop := time.After(1500 * time.Millisecond)
	got := false
	for !got {
		select {
		case <-stop:
			t.Fatal("no signal while events never paused")
		case <-out:
			got = true
		case <-time.After(20 * time.Millisecond):
			signal(in)
		}
	}
	cancel()
	<-done
}

func TestKeeperNeverSpins(t *testing.T) {
	// next is never 0 for a deadline decide would not act on, or the loop
	// would wake at once, over and over.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	k.decide(clock, onTick, observation{up: true})
	// A failure, then cleared by someone else (a reload) before its retry.
	k.applied(clock, "", "a next hop not reachable")
	clock = clock.Add(time.Minute)                 // past the retry
	k.decide(clock, onTick, observation{up: true}) // no failure on record any more
	if d := k.next(clock); d <= 0 {
		t.Errorf("after a failure cleared elsewhere: next look in %v", d)
	}
	// While withdrawn, with a routing repair and a retry due before the
	// backoff ends, only the backoff's end counts.
	k.until = clock.Add(time.Minute)
	k.routingAt, k.retryAt = clock.Add(time.Second), clock.Add(time.Second)
	clock = clock.Add(2 * time.Second)
	if act, _ := k.decide(clock, onTick, observation{up: true, withdrawn: true, incomplete: "x"}); act != none {
		t.Fatalf("during the backoff: %v", act)
	}
	if d := k.next(clock); d <= 0 || d > minGap {
		t.Errorf("withdrawn, other deadlines past: next look in %v, want the tick (the backoff ends later)", d)
	}
}

func TestKeeperWakeThrottle(t *testing.T) {
	// A link that flaps wakes a failure's retry at most once per backoff
	// period; the backoff keeps growing.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	failed := observation{up: true, incomplete: "a foreign route in table 4700"}
	down, back := map[string]bool{"eth0": false}, map[string]bool{"eth0": true}
	k.decide(clock, onTick, failed) // the first retry
	k.applied(clock, failed.incomplete, failed.incomplete)
	k.applied(clock, failed.incomplete, failed.incomplete) // backing off: 10 s
	k.decide(clock, onLink, observation{up: true, incomplete: failed.incomplete, carriers: down})
	wakes := 0
	for range 12 { // a flap every 6 s for over a minute
		clock = clock.Add(3 * time.Second)
		k.decide(clock, onLink, observation{up: true, incomplete: failed.incomplete, carriers: down})
		clock = clock.Add(3 * time.Second)
		if act, _ := k.decide(clock, onLink, observation{up: true, incomplete: failed.incomplete, carriers: back}); act == doApply {
			wakes++
			k.applied(clock, failed.incomplete, failed.incomplete)
		}
	}
	if wakes == 0 || wakes > 3 {
		t.Errorf("%d wakes in 72 s of flapping with a backoff growing from 10 s: want 1-3", wakes)
	}
	if k.wait != maxGap {
		t.Errorf("backoff %v after the flapping, want grown to %v", k.wait, maxGap)
	}
}

func TestRoutingSynced(t *testing.T) {
	// A re-apply replaces routes in place, adds only missing rules, and
	// deletes only what the plan no longer has.
	a, p, run, _ := setup(t, "n1", nil) // n1: per-user rules too
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.mu.Lock()
	run.routes["fdca:cf60:e073:9::/64 <nil>"] = map[string]any{"dst": "fdca:cf60:e073:9::/64", "dev": "wlnwg", "protocol": "47"}
	run.rules["4799"] = map[string]any{"priority": 4799, "src": "all", "uid_start": 1099, "uid_end": 1099,
		"table": "4799", "protocol": "47"}
	run.mu.Unlock()
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.has(t, "ip -6 route del fdca:cf60:e073:9::/64 table main proto 47",
		"ip -6 rule del pref 4799 uidrange 1099-1099 lookup 4799 protocol 47")
	run.ordered(t, "ip -6 rule del pref 4799", "ip -6 route del fdca:cf60:e073:9::/64")
	run.mu.Lock()
	_, rule := run.rules["4799"]
	_, route := run.routes["fdca:cf60:e073:9::/64 <nil>"]
	run.mu.Unlock()
	if rule || route {
		t.Errorf("stale rule left %v, stale route left %v", rule, route)
	}
	run.lacks(t, "ip -6 rule flush", "ip -6 route flush", "ip -6 route del fdca:cf60:e073::/48")
	// Deleted after the batches put the planned ones in place.
	run.ordered(t, "ip -force -6 -batch "+a.Dir+"/routes.batch", "ip -6 route del fdca:cf60:e073:9::/64")
	b, err := os.ReadFile(filepath.Join(a.StateDir, "tables", fmt.Sprint(p.UserRules[0].Table)+".batch"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "rule add") {
		t.Errorf("an existing rule added again:\n%s", b)
	}
	if a.routingDrifted() {
		t.Error("the synced routing reads as drift")
	}
}

func TestRoutingFailedTableKeepsRule(t *testing.T) {
	// A route line that fails in a user's table (a next hop not reachable
	// yet) must not cost that user its rule, which the batch no longer adds.
	a, p, run, _ := setup(t, "n1", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	u := p.UserRules[0]
	run.fail = []string{"ip -force -6 -batch " + filepath.Join(a.StateDir, "tables", fmt.Sprint(u.Table)+".batch")}
	run.calls = nil
	if err := a.Up(p); err == nil {
		t.Fatal("want the failed batch reported")
	}
	run.lacks(t, fmt.Sprintf("ip -6 rule del pref %d", u.Table), "ip -6 route del")
}

func TestRoutingForeignTable(t *testing.T) {
	// A table holding only wlnet's own routes is wlnet's; once another tool
	// adds routes to it, wlnet's rule and routes there go.
	a, p, run, _ := setup(t, "n1", nil)
	u := p.UserRules[0]
	table := fmt.Sprint(u.Table)
	run.out["ip -N -6 -j route show table "+table] = `[{"dst": "fdca:cf60:e073::/48", "dev": "wlnwg", "protocol": "47"}]`
	if err := a.Up(p); err != nil {
		t.Fatalf("own routes taken for another tool's: %v", err)
	}
	run.out["ip -N -6 -j route show table "+table] = `[{"dst": "default", "dev": "eth9", "protocol": "static"}]`
	run.calls = nil
	_ = a.Up(p)
	dst, _, _ := strings.Cut(u.Routes[0].Key(), " ")
	run.has(t, fmt.Sprintf("ip -6 rule del pref %d", u.Table), "ip -6 route del "+dst+" table "+table)
}

func TestRoutingTablesUnwritable(t *testing.T) {
	// A per-user batch that cannot be written does not cost any user its
	// rule: what is wanted is known before anything is written.
	a, p, run, _ := setup(t, "n1", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(a.StateDir, "tables")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "not a directory")
	run.calls = nil
	if err := a.Up(p); err == nil {
		t.Fatal("want the unwritable tables reported")
	}
	run.lacks(t, "ip -6 rule del", "ip -6 route del")
}

func TestRoutingUnwiredPruned(t *testing.T) {
	// The routes of a namespace no longer wired (its holder stopped) go.
	a, p, run, _ := setup(t, "n2", nil)
	inspect := "docker inspect -f {{.State.Pid}} wln-db-ns"
	run.out[inspect] = "4242\n"
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	var db plan.Route
	for _, r := range p.Routes {
		if r.Dev == "wlnv2c2b843e" {
			db = r
		}
	}
	if !db.Dst.IsValid() {
		t.Fatal("no route over db's veth in the plan")
	}
	delete(run.out, inspect)
	run.fail = append(run.fail, "docker inspect")
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	dst, _, _ := strings.Cut(db.Key(), " ")
	run.has(t, "ip -6 route del "+dst+" table main proto 47")
}

func TestRoutingPruneNotices(t *testing.T) {
	// A stale rule that cannot be deleted is reported, unless it was gone.
	a, p, run, log := setup(t, "n1", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	stale := func() {
		run.mu.Lock()
		run.rules["4799"] = map[string]any{"priority": 4799, "src": "all", "uid_start": 1099, "uid_end": 1099,
			"table": "4799", "protocol": "47"}
		run.mu.Unlock()
	}
	stale()
	run.failWith = map[string]string{"ip -6 rule del": "RTNETLINK answers: No such file or directory"}
	_ = a.Up(p)
	if strings.Contains(log.String(), "no longer has stays") {
		t.Errorf("a rule already gone reported: %q", log.String())
	}
	stale()
	run.failWith = map[string]string{"ip -6 rule del": "RTNETLINK answers: Operation not permitted"}
	_ = a.Up(p)
	if !strings.Contains(log.String(), "a route or rule the plan no longer has stays") {
		t.Errorf("a rule that could not be deleted not reported: %q", log.String())
	}
}

func TestKeeperWakeUnhooked(t *testing.T) {
	// An unhooked owner check is retried each time the transport is back,
	// throttle or not; another link coming back respects the throttle.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	why := notHooked + ": transport link wg0 was missing when the filter loaded"
	obs := func(wg0, eth1 bool) observation {
		return observation{up: true, incomplete: why, transport: "wg0", carriers: map[string]bool{"wg0": wg0, "eth1": eth1}}
	}
	k.decide(clock, onLink, obs(false, true))
	for i := range 2 {
		clock = clock.Add(time.Second)
		if act, _ := k.decide(clock, onLink, obs(true, true)); act != doApply {
			t.Errorf("transport back %d: not retried", i+1)
		}
		k.applied(clock, why, why)
		k.decide(clock, onLink, obs(false, true))
	}
	k.decide(clock, onLink, obs(false, false))
	clock = clock.Add(time.Second)
	if act, _ := k.decide(clock, onLink, obs(false, true)); act == doApply {
		t.Error("another link back within the throttle: retried")
	}
}

func TestKeepChecksTablesOnLinks(t *testing.T) {
	// On older kernels a deleted device takes its egress chain with it and no
	// nftables event: the watcher compares the tables after a link event.
	a, p, run, _ := setup(t, "n1", nil)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := signals{table: make(chan struct{}), routing: make(chan struct{}), links: make(chan struct{}), started: make(chan string)}
	done := make(chan struct{})
	go func() { a.keep(ctx, &keeper{now: time.Now}, s); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	wait("the first steps", func() bool { return run.count("ip -j addr show") > 0 })
	run.mu.Lock()
	run.calls = nil
	run.out["nft -j list table netdev wlnet"] = `{"nftables": [{"table": {}}]}`
	run.mu.Unlock()
	s.links <- struct{}{}
	wait("a re-apply", func() bool { return run.count("nft -f") > 0 })
}

func TestRoutingVerifiedLargeUID(t *testing.T) {
	// uids of a million and more (SSSD, FreeIPA, AD ranges) are
	// recognized as placed, not misread.
	a, p, _, _ := setup(t, "n1", nil)
	if len(p.UserRules) == 0 {
		t.Fatal("n1 has no per-user rules")
	}
	p.UserRules[0].UID = 1234567
	if err := a.Up(p); err != nil {
		t.Errorf("apply up with a uid of 1234567: %v", err)
	}
}

func TestRefusedNotGone(t *testing.T) {
	// A batch the kernel refused is reported as refused, not as routes
	// another tool deleted.
	a, p, run, _ := setup(t, "n2", nil)
	run.fail = []string{"ip -force -6 -batch " + filepath.Join(a.Dir, "routes.batch")}
	err := a.Up(p)
	if err == nil || !strings.Contains(err.Error(), "routes.batch") {
		t.Fatalf("a refused batch: %v", err)
	}
	if strings.Contains(err.Error(), "gone before apply finished") {
		t.Errorf("a refused batch reported as deleted: %v", err)
	}
}

func TestKeeperWakeAfterForeignFailure(t *testing.T) {
	// A failure recorded elsewhere (a reload during an outage), then a
	// wake and a failed retry, starts the backoff instead of leaving it at 0.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	failed := "a next hop not reachable"
	k.decide(clock, onTick, observation{up: true})
	k.decide(clock, onLink, observation{up: true, incomplete: failed, carriers: map[string]bool{"eth0": false}})
	act, _ := k.decide(clock, onLink, observation{up: true, incomplete: failed, carriers: map[string]bool{"eth0": true}})
	if act != doApply {
		t.Fatalf("wake: %v", act)
	}
	k.applied(clock, failed, failed)
	if k.wait != minGap {
		t.Errorf("wait after the woken retry failed: %v, want %v", k.wait, minGap)
	}
	if d := k.next(clock); d <= 0 {
		t.Errorf("next look in %v: retrying with no backoff", d)
	}
	if act, _ := k.decide(clock.Add(time.Second), onTick, observation{up: true, incomplete: failed}); act != none {
		t.Errorf("retried before its backoff: %v", act)
	}
}

func TestKeeperLinksWhileWithdrawn(t *testing.T) {
	// The links' baseline is kept current during a withdrawal, so a link
	// that went away meanwhile and comes back after is seen coming back.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	failed := "a next hop not reachable"
	up, down := map[string]bool{"eth0": true}, map[string]bool{"eth0": false}
	k.decide(clock, onLink, observation{up: true, carriers: up})
	k.until = clock.Add(time.Minute)
	if act, _ := k.decide(clock, onLink, observation{up: true, withdrawn: true, carriers: down}); act != none {
		t.Fatalf("a link event while withdrawn: %v", act)
	}
	k.until = time.Time{} // the withdrawal over (the mark gone)
	act, _ := k.decide(clock.Add(time.Minute), onLink, observation{up: true, incomplete: failed, carriers: up})
	if act != doApply {
		t.Errorf("the link back after the withdrawal: %v, want a wake", act)
	}
}

func TestStepLinksWithdrawnAndStopped(t *testing.T) {
	// The loop reads the links withdrawn and stopped too, so the baseline
	// is current when a link comes back after either.
	a, p, run, _ := setup(t, "n1", func(d *decl.Declarations) { d.Transport.Mode = decl.ModeRouted })
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	link := func(usable bool) {
		addrs := `[]`
		if usable {
			addrs = `[{"family": "inet6", "local": "fd00:a::11", "scope": "global"}]`
		}
		run.out["ip -j addr show"] = `[{"ifname": "eth0", "flags": ["UP", "LOWER_UP"], "addr_info": ` + addrs + `}]`
	}
	link(true)
	a.step(k, onLink, "")
	// While withdrawn, a link going away is recorded but not acted on.
	a.withdrawNow()
	k.until = clock.Add(time.Minute)
	link(false)
	a.step(k, onLink, "")
	if k.carriers["eth0"] {
		t.Error("withdrawn: the baseline did not follow the link going away")
	}
	// While stopped, the link coming back is recorded.
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	link(true)
	a.step(k, onLink, "")
	if !k.carriers["eth0"] {
		t.Error("stopped: the baseline did not follow the link coming back")
	}
}

func TestKeeperBaselineAcrossAStop(t *testing.T) {
	// While stopped the keeper resets on every look but keeps the links'
	// baseline. A link down while stopped, the service's apply up failing,
	// then the link back, is a wake.
	clock := time.Unix(1000, 0)
	k := keeperAt(&clock)
	failed := "a next hop not reachable"
	k.decide(clock, onLink, observation{carriers: map[string]bool{"eth0": false}}) // stopped, link down
	clock = clock.Add(minGap)
	k.decide(clock, onTick, observation{}) // stopped: reset
	act, _ := k.decide(clock.Add(time.Second), onLink,
		observation{up: true, incomplete: failed, carriers: map[string]bool{"eth0": true}})
	if act != doApply {
		t.Errorf("the link back after a stop, a failure on record: %v, want a wake", act)
	}
}
