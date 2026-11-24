package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	out         map[string]string
	seq         map[string][]string // outputs for successive calls, before out
	netns, proc string
	hook        func(call string) // called before each command, outside the lock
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
	if q := f.seq[c]; len(q) > 0 {
		f.seq[c] = q[1:]
		return q[0], nil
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
	files, err := render.Files(p, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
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
	run := &fake{out: map[string]string{
		"nft -j list tables":           `{"nftables": [{"metainfo": {}}]}`,
		"nft -j list table inet wlnet": `{"nftables": [{"metainfo": {}}, {"table": {}}, {"rule": {}}, {"rule": {}}]}`,
	}}
	var log bytes.Buffer
	a := &Applier{Dir: filepath.Join(root, "etc/wlnet"), StateDir: filepath.Join(root, "run/wlnet"),
		NetnsDir: filepath.Join(root, "run/netns"), Proc: proc, RunUser: filepath.Join(root, "run/user"), Run: run, Log: &log}
	run.netns, run.proc = a.NetnsDir, proc
	if err := os.MkdirAll(a.NetnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := a.Load()
	if err != nil {
		t.Fatal(err)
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
	// The identity filter is loaded before any overlay address exists.
	run.ordered(t,
		"nft -f "+a.StateDir+"/wlnet.nft",
		"ip link add wln0 type dummy",
		"ip link add wlnwg type wireguard",
		"ip link set wlnwg mtu 1440",
		"wg syncconf wlnwg "+a.Dir+"/wireguard.conf",
		"wg set wlnwg private-key "+a.Dir+"/wireguard.key",
		"ip -6 addr replace fdca:cf60:e073:1::1/128 dev wln0 nodad",
		"ip -6 rule flush protocol 47",
		"ip -6 route flush table all proto 47",
		"ip -force -6 -batch "+a.Dir+"/routes.batch",
		"ip -force -6 -batch "+a.StateDir+"/tables/4700.batch",
	)
	// n1 has no namespaces: no forwarding needed, nothing created.
	run.lacks(t, "ip netns add")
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
		"ip netns exec wln-n2.api nft -f "+a.StateDir+"/netns/wln-n2.api.nft",
		"ip -force -6 -batch "+a.Dir+"/routes.batch",
	)
	// Inside the namespace, its address is reachable only through wln0, not
	// through a runtime's network it may also have.
	nsf, err := os.ReadFile(filepath.Join(a.StateDir, "netns/wln-n2.api.nft"))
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
	// A per-user table already holds a route the overlay did not add:
	// a rule would send that user's traffic through it. That workload gets
	// no table and no rule, reported with what it means; the rest goes in.
	a, p, run, _ := setup(t, "n1", nil)
	if len(p.UserRules) == 0 {
		t.Fatal("the lab plan has no per-user rules on n1")
	}
	table := fmt.Sprint(p.UserRules[0].Table)
	run.out["ip -6 route show table "+table] = "default via fe80::99 dev eth9 proto static\n"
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
	a, p, run, log := setup(t, "n2", nil)
	uid := os.Getuid() // the test's own files stand in for the user's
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
	podNS := filepath.Join(a.NetnsDir, pod.Name)
	owners := map[string]NSID{} // network namespace -> its user namespace
	ownerUID := uid             // the owner of every user namespace
	held := 0
	defer func(o func(string) NSID, u func(*os.File) (int, error), h func(*os.File) (string, func(), error)) {
		nsOwner, usernsOwner, hold = o, u, h
	}(nsOwner, usernsOwner, hold)
	nsOwner = func(path string) NSID { return owners[path] }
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

	// A namespace already in that user namespace is kept as is.
	owners[podNS] = userns
	up()
	run.lacks(t, "ip netns attach", "ip netns del "+pod.Name)
	if a.ownersChanged() {
		t.Error("the watcher would re-apply with pod current")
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
	pausePID("4343")
	up()
	run.lacks(t, "ip netns del "+pod.Name, "ip netns attach")
	if !strings.Contains(log.String(), "process 777 is still in the old one") || a.Incomplete() != "waiting: pod" {
		t.Errorf("notice %q, incomplete %q", log.String(), a.Incomplete())
	}
	if a.ownersChanged() {
		t.Error("the watcher would re-apply while a process holds the stale namespace")
	}

	// Once the containers stop, the watcher notices, and pod is created
	// again in the new user namespace, in place.
	if err := os.RemoveAll(filepath.Join(a.Proc, "777")); err != nil {
		t.Fatal(err)
	}
	if !a.ownersChanged() {
		t.Error("the watcher misses a stale namespace now empty")
	}
	up()
	run.ordered(t, "ip netns del "+pod.Name, "ip netns attach "+pod.Name+" 5002", "ip link add "+pod.Link)
	if a.Incomplete() != "" {
		t.Errorf("incomplete %q after re-creating pod", a.Incomplete())
	}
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
	a, p, run, _ := setup(t, "n1", nil)
	run.fail = []string{"ip link show wlnwg"}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.has(t, "ping -6 -c1 -W1 -I fdca:cf60:e073:1::1 fdca:cf60:e073:2::1",
		"ping -6 -c1 -W1 -I fdca:cf60:e073:1::1 fdca:cf60:e073:3::1")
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
		"ip netns exec wln-n2.db nft -f "+a.StateDir+"/netns/wln-n2.db.nft",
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

	// An wln0 that is not ours: refused with the reason, nothing wired.
	a, p, run, log = setup(t, "n2", nil)
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	run.fail = []string{"ip link show wlnv2c2b843e"}
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "already has an interface wln0, not the overlay's") {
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
		"ip netns del wln-n2.db", "ip link del wln0", "nft delete table inet wlnet")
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
	k.until, k.quick = clock.Add(time.Minute), 5
	for _, tr := range []trigger{onTable, onStart, onTick} {
		o := observation{withdrawn: true, drifted: true, adopted: true, owners: true, incomplete: "failed"}
		if act, _ := k.decide(clock, tr, o); act != none {
			t.Errorf("%v on a stopped overlay: %v", tr, act)
		}
	}
	if !k.until.IsZero() || k.quick != 0 {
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
	k.applied(clock, "", "a plan that does not load") // failed: still withdrawn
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
	waiting.owners = true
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
	run.fail = []string{"ip -6 route flush"}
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
	if !strings.Contains(log.String(), "is not what apply loaded") {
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
