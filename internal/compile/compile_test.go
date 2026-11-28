package compile

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

func lab(t *testing.T) (*decl.Declarations, *decl.Facts) {
	t.Helper()
	return labtest.Load(t)
}

func mustCompile(t *testing.T, d *decl.Declarations, f *decl.Facts, node string) *plan.Plan {
	t.Helper()
	p, err := Compile(d, f, node)
	if err != nil {
		t.Fatalf("compile %s: %v", node, err)
	}
	return p
}

// mustHosts returns every name's address, keyed by name without the domain.
func mustHosts(t *testing.T, d *decl.Declarations) map[string]netip.Addr {
	t.Helper()
	names, err := Names(d)
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]netip.Addr{}
	for n, a := range names {
		h[strings.TrimSuffix(n, "."+d.Overlay.Domain)] = a
	}
	return h
}

func wantErr(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), substr) {
		t.Fatalf("want error containing %q, got %v", substr, err)
	}
}

func setFacts(f *decl.Facts, node string, mod func(*decl.NodeFacts)) {
	nf := f.Nodes[node]
	mod(&nf)
	f.Nodes[node] = nf
}

var (
	pfx  = netip.MustParsePrefix
	addr = netip.MustParseAddr
)

func TestNodeSubnets(t *testing.T) {
	d, f := lab(t)
	p := mustCompile(t, d, f, "n3")
	if p.NodeSubnet != pfx("fdca:cf60:e073:3::/64") || p.NodeAddress != addr("fdca:cf60:e073:3::1") {
		t.Fatalf("n3: %s / %s", p.NodeSubnet, p.NodeAddress)
	}
	h := mustHosts(t, d)
	if h["n1"] != addr("fdca:cf60:e073:1::1") {
		t.Fatalf("n1: %s", h["n1"])
	}
}

func TestWorkloadAddressesAreHashedAndStable(t *testing.T) {
	d, _ := lab(t)
	before := mustHosts(t, d)

	for _, name := range []string{"web", "app", "db"} {
		a := before[name]
		node := d.Workloads[name].Node.Nodes(d)[0]
		if !nodeSubnets(d)[node].Contains(a) {
			t.Fatalf("%s: %s outside its node's subnet", name, a)
		}
		if iidOf(a) < reservedLowIID {
			t.Fatalf("%s: %s in the reserved low range", name, a)
		}
	}

	// Adding a workload, even one sorting first, moves nobody else.
	d.Workloads["aaa"] = decl.Workload{Node: decl.On("n1"), Kind: decl.KindProcess, User: "x"}
	after := mustHosts(t, d)
	for name, a := range before {
		if after[name] != a {
			t.Fatalf("%s moved from %s to %s after adding a workload", name, a, after[name])
		}
	}

	// Moving a workload to another node keeps its interface ID.
	w := d.Workloads["app"]
	w.Node = decl.On("n2")
	d.Workloads["app"] = w
	moved := mustHosts(t, d)
	if iidOf(moved["app"]) != iidOf(before["app"]) || !nodeSubnets(d)["n2"].Contains(moved["app"]) {
		t.Fatalf("app moved to n2: %s (was %s)", moved["app"], before["app"])
	}
}

func TestHashIIDSkipsReserved(t *testing.T) {
	for _, name := range []string{"a", "b", "web", "db", "x-1", "x-2"} {
		iid := hashIID(name)
		if iid < reservedLowIID || reservedIID(iid) {
			t.Fatalf("%s: reserved IID %x", name, iid)
		}
		if hashIID(name) != iid {
			t.Fatal("hash not deterministic")
		}
	}
}

func TestPinned(t *testing.T) {
	d, f := lab(t)
	if h := mustHosts(t, d); h["cache"] != addr("fdca:cf60:e073:3::cac:e") {
		t.Fatalf("pinned cache: %s", h["cache"])
	}

	pin := func(name, a string) {
		w := d.Workloads[name]
		w.Address = addr(a)
		d.Workloads[name] = w
	}
	pin("cache", "fdca:cf60:e073:1::cac:e")
	_, err := Compile(d, f, "n3")
	wantErr(t, err, "outside n3's subnet")

	d, f = lab(t)
	pin("cache", "fdca:cf60:e073:3::1")
	_, err = Compile(d, f, "n3")
	wantErr(t, err, "reserved for the node")

	// Pinning onto another workload's hashed address is a collision.
	d, f = lab(t)
	web := mustHosts(t, d)["web"]
	d.Workloads["dup"] = decl.Workload{Node: decl.On("n1"), Kind: decl.KindProcess, User: "x", Address: web}
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "pin one of them")
}

func TestAddressesOnDummy(t *testing.T) {
	d, f := lab(t)
	p := mustCompile(t, d, f, "n2")
	for _, a := range p.Addresses {
		if a.Workload == "db" {
			t.Fatal("docker workload address must not be on the dummy link")
		}
	}
	p = mustCompile(t, d, f, "n1")
	if len(p.Addresses) != 3 { // node, app, web
		t.Fatalf("n1 addresses: %+v", p.Addresses)
	}
	for _, a := range p.Addresses {
		if a.Link != plan.DummyLink || a.Prefix.Bits() != 128 {
			t.Fatalf("address %+v", a)
		}
	}
}

func TestWireGuard(t *testing.T) {
	d, f := lab(t)
	p := mustCompile(t, d, f, "n1")
	if p.MTU != 1440 {
		t.Fatalf("mtu %d", p.MTU)
	}
	if p.WireGuard == nil || len(p.WireGuard.Peers) != 2 {
		t.Fatalf("peers: %+v", p.WireGuard)
	}
	n3 := p.WireGuard.Peers[1]
	if n3.Node != "n3" || n3.Endpoint.String() != "192.168.20.13:51820" ||
		len(n3.AllowedIPs) != 1 || n3.AllowedIPs[0] != pfx("fdca:cf60:e073:3::/64") {
		t.Fatalf("peer n3: %+v", n3)
	}
	for _, r := range p.Routes {
		if r.Dev != plan.WireGuardLink || r.Src != addr("fdca:cf60:e073:1::1") {
			t.Fatalf("route %+v", r)
		}
	}
	// WireGuard needs no IPv6 on the underlay.
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay6 = netip.Prefix{} })
	mustCompile(t, d, f, "n1")
}

func TestWireGuardMTU(t *testing.T) {
	d, f := lab(t)
	// An IPv6 endpoint anywhere costs 20 more bytes.
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay = pfx("fd00:b::13/64") })
	if p := mustCompile(t, d, f, "n1"); p.MTU != 1420 {
		t.Fatalf("mtu %d", p.MTU)
	}
	// The smallest underlay in the mesh decides on every node, since n1
	// sends packets that must fit n2's underlay too.
	d, f = lab(t)
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.MTU = 1400 })
	for _, n := range []string{"n1", "n2", "n3"} {
		if p := mustCompile(t, d, f, n); p.MTU != 1400-60 {
			t.Fatalf("%s: mtu %d, want %d (n2's underlay)", n, p.MTU, 1400-60)
		}
	}
	// Below IPv6's minimum is refused.
	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.MTU = 1300 })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "below IPv6's minimum")
}

func TestWireGuardNeedsPeerKeys(t *testing.T) {
	d, f := lab(t)
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.WireGuardPublicKey = "" })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n2.wireguard_public_key: missing")
	mustCompile(t, d, f, "n2") // n2 does not need its own public key
}

func TestRoutedOnLinkAndOffLink(t *testing.T) {
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	p := mustCompile(t, d, f, "n1")
	if p.MTU != 1500 || p.WireGuard != nil || len(p.Warnings) == 0 {
		t.Fatalf("routed plan: mtu %d wg %v warnings %v", p.MTU, p.WireGuard, p.Warnings)
	}
	routes := map[netip.Prefix]plan.Route{}
	for _, r := range p.Routes {
		routes[r.Dst] = r
	}
	if r := routes[pfx("fdca:cf60:e073:2::/64")]; r.Via != addr("fd00:a::12") || r.Dev != "eth0" {
		t.Fatalf("to n2 (on-link): %+v", r)
	}
	if r := routes[pfx("fdca:cf60:e073:3::/64")]; r.Via != addr("fd00:a::1") {
		t.Fatalf("to n3 (off-link): %+v", r)
	}
	if len(p.ProviderRoutes) != 1 || p.ProviderRoutes[0].Dst != pfx("fdca:cf60:e073:3::/64") ||
		p.ProviderRoutes[0].Via != addr("fd00:b::13") {
		t.Fatalf("provider routes: %+v", p.ProviderRoutes)
	}
}

func TestRoutedNeedsIPv6Underlay(t *testing.T) {
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.Underlay6 = netip.Prefix{} })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n2.underlay6: routed mode needs an IPv6 address")
}

func TestLinkNameCollision(t *testing.T) {
	// x is pinned onto an address whose link name (the IID's top 32 bits)
	// is agent.n2's. agent runs on several nodes and cannot pin, so the
	// error must not suggest pinning it.
	d, f := lab(t)
	ag := mustHosts(t, d)["agent.n2"].As16()
	ag[15] ^= 1
	d.Workloads["x"] = decl.Workload{Node: d.Workloads["api"].Node, Kind: decl.KindNetns, Address: netip.AddrFrom16(ag)}
	_, err := Compile(d, f, "n2")
	wantErr(t, err, "would share link name")
	wantErr(t, err, "rename one of them, or pin the address of x")
	if strings.Contains(err.Error(), "of agent") {
		t.Errorf("suggests pinning a multi-node workload: %v", err)
	}
}

func TestRoutedRefusesLinkLocalUnderlay(t *testing.T) {
	// Two link-local addresses always look on-link, so a node on another
	// segment would get a dead "via fe80::" route instead of its gateway.
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay6 = netip.MustParsePrefix("fe80::13/64") })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n3.underlay6: fe80::13/64 is link-local")
}

func TestRoutedOffLinkNeedsGateway(t *testing.T) {
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Gateway6 = netip.Addr{} })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n3 is not on-link from n1")
}

func TestRoutedRefusesPublicUnderlay(t *testing.T) {
	// Routed traffic takes the IPv6 underlay, so a private IPv4 endpoint
	// with a public IPv6 address (common at hosting providers) is refused.
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay6 = pfx("2001:db8:3::13/64") })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "node n3 reaches the overlay over global 2001:db8:3::13")
	// A declared private network with global IPv6 is allowed, with a warning.
	d.Transport.Underlay = "private"
	if p := mustCompile(t, d, f, "n1"); len(p.Warnings) == 0 {
		t.Error("routed mode always warns about its trust")
	}

	d, f = lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Gateway6 = addr("2001:db8:3::1") })
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "over global 2001:db8:3::1")

	// The IPv4 WireGuard endpoint is irrelevant in routed mode.
	d, f = lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay = pfx("203.0.113.10/32") })
	mustCompile(t, d, f, "n1")
}

func TestFactsMustMatchNodes(t *testing.T) {
	d, f := lab(t)
	delete(f.Nodes, "n3")
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "facts: node n3 missing")

	d, f = lab(t)
	f.Nodes["ghost"] = f.Nodes["n1"]
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "ghost: not a declared node")
}

func TestIdentity(t *testing.T) {
	d, f := lab(t)
	p := mustCompile(t, d, f, "n1")
	id := p.Identity
	if id.OverlayPrefix != pfx("fdca:cf60:e073::/48") || id.TransportLink != plan.WireGuardLink {
		t.Fatalf("identity: %+v", id)
	}
	if len(id.PeerSubnets) != 2 || id.PeerSubnets[0] != pfx("fdca:cf60:e073:2::/64") {
		t.Fatalf("peer subnets: %v", id.PeerSubnets)
	}
	if len(id.UserSpoof) != 2 || len(id.LinkSpoof) != 0 {
		t.Fatalf("spoof: %+v", id)
	}
	for _, s := range id.UserSpoof {
		if s.Workload == "web" && (s.UID != 1001 || s.Addr != mustHosts(t, d)["web"]) {
			t.Fatalf("web: %+v", s)
		}
	}
	// web has a rule, and app's source is bound.
	if len(p.UserRules) != 1 || p.UserRules[0].Workload != "web" {
		t.Fatalf("user rules: %+v", p.UserRules)
	}
	for _, u := range p.UserRules {
		for _, r := range u.Routes {
			if r.Table != u.Table {
				t.Fatalf("%s route %+v", u.Workload, r)
			}
		}
	}

	// In routed mode the underlay interface is the transport link.
	d.Transport.Mode = decl.ModeRouted
	if p := mustCompile(t, d, f, "n1"); p.Identity.TransportLink != "eth0" {
		t.Fatalf("routed transport link %q", p.Identity.TransportLink)
	}

	// Namespaced workloads (db, api, pod, agent.n2) are identified by their
	// veth, with no user rule, pod's owner included.
	p = mustCompile(t, d, f, "n2")
	if len(p.Identity.LinkSpoof) != 4 || !strings.HasPrefix(p.Identity.LinkSpoof[0].Link, plan.WorkloadLinkPrefix) ||
		len(p.Identity.LinkSpoof[0].Link) != len(plan.WorkloadLinkPrefix)+8 || len(p.UserRules) != 0 {
		t.Fatalf("n2: %+v / %+v", p.Identity, p.UserRules)
	}
}

func TestUsersFacts(t *testing.T) {
	d, f := lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { delete(nf.Users, "app") })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, `no uid for user "app"`)

	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Users["app"] = 0 })
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "root cannot be a workload's user")

	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Users["app"] = 1001 })
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "share uid 1001")

	// Only this node's users matter, so n2 compiles without n1's.
	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Users = nil })
	mustCompile(t, d, f, "n2")
}

// A wildcard on the workload veth prefix must never match another owned link.
func TestWorkloadLinkPrefixIsUnique(t *testing.T) {
	for _, l := range []string{plan.DummyLink, plan.WireGuardLink} {
		if strings.HasPrefix(l, plan.WorkloadLinkPrefix) {
			t.Fatalf("link %s starts with the workload veth prefix %s", l, plan.WorkloadLinkPrefix)
		}
	}
}

func TestNamespaceKind(t *testing.T) {
	d, f := lab(t)
	p := mustCompile(t, d, f, "n2")
	if len(p.Namespaces) != 4 {
		t.Fatalf("namespaces: %+v", p.Namespaces)
	}
	byName := map[string]plan.Namespace{}
	for _, n := range p.Namespaces {
		byName[n.Workload] = n
	}
	ns := byName["api"]
	if ns.Name != "wln-n2.api" || !strings.HasPrefix(ns.Link, plan.WorkloadLinkPrefix) ||
		ns.MTU != p.MTU || ns.Addr != mustHosts(t, d)["api"] || ns.Runtime != "" {
		t.Fatalf("namespace: %+v", ns)
	}
	// db's namespace is adopted from its holder, with the same wiring.
	if db := byName["db"]; db.Name != "wln-n2.db" || db.Runtime != "docker" || db.Container != "wln-db-ns" {
		t.Fatalf("adopted namespace: %+v", db)
	}
	// Host route to the namespace, sourced from the node's own address.
	found := false
	for _, r := range p.Routes {
		if r.Dst == netip.PrefixFrom(ns.Addr, 128) && r.Dev == ns.Link && r.Src == p.NodeAddress {
			found = true
		}
	}
	if !found {
		t.Fatalf("no host route to %s: %+v", ns.Addr, p.Routes)
	}
	// It is identified by its veth, and its address is not on wln0.
	if len(p.Identity.LinkSpoof) != 4 { // db, api, pod and agent.n2
		t.Fatalf("link spoof: %+v", p.Identity.LinkSpoof)
	}
	for _, a := range p.Addresses {
		if a.Workload == "api" {
			t.Fatal("namespace workload address on the dummy link")
		}
	}

	// A user's table on a node with a namespaced workload routes to it with
	// the user's workload as source.
	d.Workloads["api"] = decl.Workload{Node: decl.On("n1"), Kind: decl.KindNetns, Ports: map[string]decl.Port{"http": {Port: 8000, Proto: "tcp"}}}
	p = mustCompile(t, d, f, "n1")
	api := mustHosts(t, d)["api"]
	for _, u := range p.UserRules {
		ok := false
		for _, r := range u.Routes {
			if r.Dst == netip.PrefixFrom(api, 128) && r.Src != p.NodeAddress {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("table %d (%s): no route to api with the workload's source", u.Table, u.Workload)
		}
	}

	// A user on a namespaced workload owns its namespace (rootless Podman).
	// It needs a uid in the facts, never 0, and is the workload's identity
	// on the node, shared with no other workload.
	d, f = lab(t)
	d.Workloads["api"] = decl.Workload{Node: decl.On("n2"), Kind: decl.KindNetns, User: "x", Ports: map[string]decl.Port{"http": {Port: 8000, Proto: "tcp"}}}
	_, err := Compile(d, f, "n2")
	wantErr(t, err, `no uid for user "x"`)
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.Users["x"] = 0 })
	_, err = Compile(d, f, "n2")
	wantErr(t, err, "root cannot be a workload's user")
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.Users["x"] = 1005 })
	p = mustCompile(t, d, f, "n2")
	owned := 0
	for _, n := range p.Namespaces {
		if n.Owner == "x" {
			if n.OwnerUID != 1005 || !n.Waits() {
				t.Errorf("%s: owner uid %d, waits %v", n.Workload, n.OwnerUID, n.Waits())
			}
			owned++
		}
	}
	if owned != 1 || len(p.UserRules) != 0 {
		t.Errorf("%d namespaces owned by x, want 1; per-user rules %+v, want none", owned, p.UserRules)
	}
	// A second workload of the same user would be the same identity.
	d.Workloads["pod2"] = decl.Workload{Node: decl.On("n2"), Kind: decl.KindNetns, User: "x"}
	_, err = Compile(d, f, "n2")
	wantErr(t, err, "share uid 1005: one user is one identity on a node")
}

func TestPolicyElements(t *testing.T) {
	d, f := lab(t)
	h := mustHosts(t, d)
	has := func(list []plan.Flow, want plan.Flow) bool {
		for _, e := range list {
			e.Comment = ""
			if e == want {
				return true
			}
		}
		return false
	}
	flow := func(src string, uid int, dst, proto string, port int) plan.Flow {
		fl := plan.Flow{UID: uid, Dst: h[dst], Proto: proto, Port: port}
		if src != "" {
			fl.Src = h[src]
		}
		return fl
	}

	// n1 sends web -> app, web -> api, app -> db and app -> cache (both
	// ports) by uid, and receives web -> app by address.
	p := mustCompile(t, d, f, "n1")
	if p.Policy.Mode != decl.PolicyEnforce {
		t.Fatalf("mode %q", p.Policy.Mode)
	}
	for _, want := range []plan.Flow{
		flow("", 1001, "app", "tcp", 3000),
		flow("", 1001, "api", "tcp", 8000),
		flow("", 1002, "db", "tcp", 5432),
		flow("", 1002, "cache", "tcp", 6379),
		flow("", 1002, "cache", "udp", 9121),
	} {
		if !has(p.Policy.UIDFlows, want) {
			t.Errorf("n1 uid flows: missing %+v in %+v", want, p.Policy.UIDFlows)
		}
	}
	if len(p.Policy.UIDFlows) != 6 || len(p.Policy.Flows) != 1 || !has(p.Policy.Flows, flow("web", 0, "app", "tcp", 3000)) {
		t.Errorf("n1: %d uid flows, flows %+v", len(p.Policy.UIDFlows), p.Policy.Flows)
	}

	// n2 receives web -> api and app -> db, and its namespaced api sends
	// to cache by address, with no uid.
	p = mustCompile(t, d, f, "n2")
	for _, want := range []plan.Flow{
		flow("web", 0, "api", "tcp", 8000),
		flow("app", 0, "db", "tcp", 5432),
		flow("api", 0, "cache", "tcp", 6379),
		flow("cache", 0, "agent.n2", "tcp", 9100),
	} {
		if !has(p.Policy.Flows, want) {
			t.Errorf("n2 flows: missing %+v", want)
		}
	}
	if len(p.Policy.UIDFlows) != 0 {
		t.Errorf("n2 has no process workloads, got uid flows %+v", p.Policy.UIDFlows)
	}
	// api -> cache:metrics is not declared (only :redis).
	if has(p.Policy.Flows, flow("api", 0, "cache", "udp", 9121)) {
		t.Error("n2: undeclared api -> cache:metrics allowed")
	}

	// n3 receives app -> cache (tcp and udp), api -> cache:redis and
	// cache -> agent.n3, and sends cache -> each agent instance by uid.
	p = mustCompile(t, d, f, "n3")
	if len(p.Policy.Flows) != 4 || !has(p.Policy.Flows, flow("cache", 0, "agent.n3", "tcp", 9100)) ||
		len(p.Policy.UIDFlows) != 2 || !has(p.Policy.UIDFlows, flow("", 1003, "agent.n2", "tcp", 9100)) ||
		!has(p.Policy.UIDFlows, flow("", 1003, "agent.n3", "tcp", 9100)) {
		t.Errorf("n3: flows %+v uid %+v", p.Policy.Flows, p.Policy.UIDFlows)
	}
}

func TestPolicyModes(t *testing.T) {
	d, f := lab(t)
	n := d.Nodes["n3"]
	n.Policy = decl.PolicyLog
	d.Nodes["n3"] = n
	if p := mustCompile(t, d, f, "n3"); p.Policy.Mode != decl.PolicyLog {
		t.Fatalf("n3 override: %q", p.Policy.Mode)
	}
	if p := mustCompile(t, d, f, "n1"); p.Policy.Mode != decl.PolicyEnforce {
		t.Fatalf("n1 keeps the global mode: %q", p.Policy.Mode)
	}
	d.Policy.Mode = decl.PolicyOff
	if p := mustCompile(t, d, f, "n1"); p.Policy.Mode != decl.PolicyOff || len(p.Policy.Flows)+len(p.Policy.UIDFlows) != 0 {
		t.Fatalf("off: %+v", p.Policy)
	}
	d.Policy.Mode = ""
	if p := mustCompile(t, d, f, "n1"); p.Policy.Mode != decl.PolicyEnforce {
		t.Fatalf("default: %q", p.Policy.Mode)
	}
}

func TestBoundSource(t *testing.T) {
	d, f := lab(t)
	rules := func() []string {
		var names []string
		for _, u := range mustCompile(t, d, f, "n1").UserRules {
			names = append(names, u.Workload)
		}
		return names
	}
	if got := rules(); len(got) != 1 || got[0] != "web" {
		t.Fatalf("bound app: rules %v", got)
	}
	w := d.Workloads["app"]
	w.Source = ""
	d.Workloads["app"] = w
	if got := rules(); len(got) != 2 {
		t.Fatalf("unbound app: rules %v", got)
	}
}

func TestExternalWireGuardLink(t *testing.T) {
	d, f := lab(t)
	d.Transport.Link = "wg0"
	// The external link knows its own endpoints: no underlay fact needed.
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.Underlay = netip.Prefix{} })
	p := mustCompile(t, d, f, "n1")

	if p.WireGuard == nil || !p.WireGuard.External || p.WireGuard.Link != "wg0" {
		t.Fatalf("wireguard: %+v", p.WireGuard)
	}
	for _, l := range p.Links {
		if l.Name == plan.WireGuardLink {
			t.Fatal("no wlnet-owned WireGuard device with an external link")
		}
	}
	if p.Identity.TransportLink != "wg0" || p.MTU != 1420 {
		t.Fatalf("transport link %q, mtu %d", p.Identity.TransportLink, p.MTU)
	}
	for _, r := range p.Routes {
		if r.Dst.Bits() == 64 && r.Dev != "wg0" {
			t.Fatalf("route %+v", r)
		}
	}
	// Each peer must carry its node's /64, which apply verifies.
	n3 := p.WireGuard.Peers[1]
	if n3.Node != "n3" || n3.PublicKey != f.Nodes["n3"].WireGuardPublicKey ||
		len(n3.AllowedIPs) != 1 || n3.AllowedIPs[0] != pfx("fdca:cf60:e073:3::/64") {
		t.Fatalf("peer n3: %+v", n3)
	}

	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.LinkMTU = 1380 })
	if p := mustCompile(t, d, f, "n1"); p.MTU != 1380 {
		t.Fatalf("link_mtu: %d", p.MTU)
	}
	// Peer keys are still required, since they identify the peers to verify.
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.WireGuardPublicKey = "" })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n3.wireguard_public_key: missing")
}

func TestAddressesFromDeclarations(t *testing.T) {
	d, f := lab(t)
	nodes, workloads, err := Addresses(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"n1", "n2", "n3"} {
		p := mustCompile(t, d, f, node)
		if nodes[node] != p.NodeAddress {
			t.Errorf("%s: %s, compile says %s", node, nodes[node], p.NodeAddress)
		}
		for _, w := range p.Workloads {
			if got := workloads[w.Name][node]; got != w.Address {
				t.Errorf("%s: %+v, compile says %s on %s", w.Name, got, w.Address, node)
			}
		}
	}
}

func TestMultiNodeWorkload(t *testing.T) {
	d, f := lab(t)
	h := mustHosts(t, d)
	// One instance per node, with the same interface ID in each node's /64.
	a2, a3 := h["agent.n2"], h["agent.n3"]
	if !nodeSubnets(d)["n2"].Contains(a2) || !nodeSubnets(d)["n3"].Contains(a3) || iidOf(a2) != iidOf(a3) {
		t.Fatalf("agent instances: %s, %s", a2, a3)
	}
	if _, ok := h["agent"]; ok {
		t.Error("a multi-node workload has no bare name")
	}
	if _, ok := h["agent.n1"]; ok {
		t.Error("agent is not on n1")
	}
	for _, n := range mustCompile(t, d, f, "n3").Namespaces {
		if n.Workload == "agent" && n.Name != "wln-n3.agent" {
			t.Fatalf("namespace %+v", n)
		}
	}

	// "*" means every declared node, each instance with its own uid.
	d.Workloads["exporter"] = decl.Workload{Node: decl.OnEach("*"), Kind: decl.KindProcess, User: "exporter",
		Ports: map[string]decl.Port{"metrics": {Port: 9100, Proto: "tcp"}}}
	for i, n := range []string{"n1", "n2", "n3"} {
		setFacts(f, n, func(nf *decl.NodeFacts) {
			if nf.Users == nil {
				nf.Users = map[string]int{}
			}
			nf.Users["exporter"] = 2001 + i
		})
	}
	h = mustHosts(t, d)
	for i, n := range []string{"n1", "n2", "n3"} {
		if !nodeSubnets(d)[n].Contains(h["exporter."+n]) {
			t.Errorf("exporter.%s: %s", n, h["exporter."+n])
		}
		found := false
		for _, s := range mustCompile(t, d, f, n).Identity.UserSpoof {
			if s.Workload == "exporter" && s.UID == 2001+i && s.Addr == h["exporter."+n] {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: exporter not bound to uid %d", n, 2001+i)
		}
	}
	// Adding a node adds an instance.
	d.Nodes["n4"] = decl.Node{Index: 4}
	if _, ok := mustHosts(t, d)["exporter.n4"]; !ok {
		t.Error(`"*" does not follow the node list`)
	}
}

func TestFactsValidation(t *testing.T) {
	for _, c := range []struct {
		mut  func(*decl.NodeFacts)
		want string
	}{
		{func(nf *decl.NodeFacts) { nf.WireGuardPublicKey = "not-a-key" }, "n2.wireguard_public_key: not a WireGuard key"},
		{func(nf *decl.NodeFacts) { nf.WireGuardPublicKey = "AAAA" }, "n2.wireguard_public_key: not a WireGuard key"},
		{func(nf *decl.NodeFacts) { nf.Interface = "eth0/x" }, `n2.interface: "eth0/x" is not a valid interface name`},
		{func(nf *decl.NodeFacts) { nf.Interface = "averyveryverylongname" }, "is not a valid interface name"},
		{func(nf *decl.NodeFacts) { nf.WireGuardPort = 70000 }, "n2.wireguard_port: 70000 out of range"},
		{func(nf *decl.NodeFacts) { nf.MTU = 600 }, "n2.mtu: 600 out of range"},
		{func(nf *decl.NodeFacts) { nf.Users = map[string]int{"x": -1} }, "n2.users.x: uid -1 out of range"},
	} {
		d, f := lab(t)
		setFacts(f, "n2", c.mut)
		_, err := Compile(d, f, "n1")
		wantErr(t, err, c.want)
	}

	// In routed mode only the local interface is used, never a peer's.
	d, f := lab(t)
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.Interface = "" })
	mustCompile(t, d, f, "n1")
	d.Transport.Mode = decl.ModeRouted
	mustCompile(t, d, f, "n1")
	_, err := Compile(d, f, "n2")
	wantErr(t, err, "n2.interface: missing (routed mode routes over it)")
}

func TestRoutesNameTheirPeer(t *testing.T) {
	d, f := lab(t)
	for _, mode := range []decl.Mode{decl.ModeWireGuard, decl.ModeRouted} {
		d.Transport.Mode = mode
		peers := map[string]netip.Prefix{}
		for _, r := range mustCompile(t, d, f, "n1").Routes {
			if r.Node != "" {
				peers[r.Node] = r.Dst
			}
		}
		if len(peers) != 2 || peers["n2"] != pfx("fdca:cf60:e073:2::/64") || peers["n3"] != pfx("fdca:cf60:e073:3::/64") {
			t.Errorf("%s: %v", mode, peers)
		}
	}
}

func TestTransportLinkName(t *testing.T) {
	for link, want := range map[string]string{
		"wg0":   "",
		"wlnwg": "starts with wln",
		"a/b":   "not a valid interface name",
		"a:b":   "not a valid interface name",
	} {
		d, f := lab(t)
		d.Transport.Link = link
		_, err := Compile(d, f, "n1")
		if want == "" {
			if err != nil {
				t.Errorf("link %q: %v", link, err)
			}
			continue
		}
		wantErr(t, err, want)
	}
}
