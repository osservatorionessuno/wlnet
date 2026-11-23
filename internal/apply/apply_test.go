package apply

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
	"github.com/osservatorionessuno/wlnet/internal/plan"
	"github.com/osservatorionessuno/wlnet/internal/render"
)

// fake records commands; those starting with a prefix in fail fail, and out
// gives a command's output.
type fake struct {
	calls []string
	fail  []string
	out   map[string]string
}

func (f *fake) Run(name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	for _, p := range f.fail {
		if strings.HasPrefix(c, p) {
			return "", errors.New("failed: " + c)
		}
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
		NetnsDir: filepath.Join(root, "run/netns"), Proc: proc, Run: run, Log: &log}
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
		"ip -6 -batch "+a.Dir+"/routes.batch",
		"ip -6 -batch "+a.Dir+"/rules.batch",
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
		"ip -6 -batch "+a.Dir+"/routes.batch",
	)
	// Only the overlay is routed; only wln0 is touched in a namespace.
	run.lacks(t, "ip -n wln-n2.api -6 route replace default", "ip -n wln-n2.api link del eth0")
	// This node's stale namespace goes; others' and planned ones stay.
	run.has(t, "ip -n wln-n2.gone link del wln0", "ip netns del wln-n2.gone")
	run.lacks(t, "ip netns del wln-n1.keep", "ip netns del wln-n2.api")

	// An existing namespace is reused.
	writeFile(t, filepath.Join(a.NetnsDir, "wln-n2.api"), "")
	run.calls = nil
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	run.lacks(t, "ip netns add wln-n2.api")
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
	run.lacks(t, "ip netns attach", "ip -6 -batch "+a.Dir+"/routes-db.batch")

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
		"ip -6 -batch "+a.Dir+"/routes.batch",
		"ip -6 -batch "+a.Dir+"/routes-db.batch",
		"ip -6 -batch "+a.Dir+"/rules.batch",
	)
	run.lacks(t, "ip netns add wln-n2.db")

	// Already adopted (the name is the holder's namespace): kept.
	if err := os.Link(filepath.Join(a.Proc, "4242/ns/net"), filepath.Join(a.NetnsDir, "wln-n2.db")); err != nil {
		t.Fatal(err)
	}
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
	run.lacks(t, "ip link add wlnv2c2b843e", "ip -6 -batch "+a.Dir+"/routes-db.batch")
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

func TestDown(t *testing.T) {
	a, p, run, _ := setup(t, "n2", nil)
	run.out["ip netns list"] = "wln-n2.api\nwln-n2.db\nwln-n1.keep\n"
	writeFile(t, filepath.Join(a.StateDir, "node"), "n2")
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	run.has(t, "ip -6 rule flush protocol 47", "ip -6 route flush table all proto 47",
		"ip netns del wln-n2.api", "ip netns del wln-n2.db", "ip link del wln0", "nft delete table inet wlnet")
	run.lacks(t, "ip netns del wln-n1.keep")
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
