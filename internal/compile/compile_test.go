package compile

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

func lab(t *testing.T) (*decl.Declarations, *decl.Facts) {
	t.Helper()
	d, err := decl.LoadDeclarations("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts("../../testdata/lab/facts.yml")
	if err != nil {
		t.Fatal(err)
	}
	return d, f
}

func mustCompile(t *testing.T, d *decl.Declarations, f *decl.Facts, node string) *plan.Plan {
	t.Helper()
	p, err := Compile(d, f, node)
	if err != nil {
		t.Fatalf("compile %s: %v", node, err)
	}
	return p
}

func mustHosts(t *testing.T, d *decl.Declarations, f *decl.Facts) map[string]netip.Addr {
	t.Helper()
	h, err := Hosts(d, f)
	if err != nil {
		t.Fatal(err)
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
	h := mustHosts(t, d, f)
	if h["n1"] != addr("fdca:cf60:e073:1::1") {
		t.Fatalf("n1: %s", h["n1"])
	}
}

func TestWorkloadAddressesAreHashedAndStable(t *testing.T) {
	d, f := lab(t)
	before := mustHosts(t, d, f)

	for _, name := range []string{"web", "app", "db"} {
		a := before[name]
		node := d.Workloads[name].Node
		if !nodeSubnets(d)[node].Contains(a) {
			t.Fatalf("%s: %s outside its node's subnet", name, a)
		}
		if iidOf(a) < reservedLowIID {
			t.Fatalf("%s: %s in the reserved low range", name, a)
		}
	}

	// Adding a workload, even one sorting first, moves nobody else.
	d.Workloads["aaa"] = decl.Workload{Node: "n1", Kind: decl.KindProcess, User: "x"}
	after := mustHosts(t, d, f)
	for name, a := range before {
		if after[name] != a {
			t.Fatalf("%s moved from %s to %s after adding a workload", name, a, after[name])
		}
	}

	// Moving a workload to another node keeps its interface ID.
	w := d.Workloads["app"]
	w.Node = "n2"
	d.Workloads["app"] = w
	moved := mustHosts(t, d, f)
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
	if h := mustHosts(t, d, f); h["cache"] != addr("fdca:cf60:e073:3::cac:e") {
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
	web := mustHosts(t, d, f)["web"]
	d.Workloads["dup"] = decl.Workload{Node: "n1", Kind: decl.KindProcess, User: "x", Address: web}
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "pin one of them")
}

func TestPublicEgress(t *testing.T) {
	d, f := lab(t)
	p := mustCompile(t, d, f, "n1")
	var web plan.Workload
	for _, w := range p.Workloads {
		if w.Name == "web" {
			web = w
		}
		if w.Name == "app" && w.PublicAddress.IsValid() {
			t.Fatal("app has no public_egress")
		}
	}
	if !pfx("2001:db8:1:1::/64").Contains(web.PublicAddress) || iidOf(web.PublicAddress) != iidOf(web.Address) {
		t.Fatalf("web public %s vs overlay %s", web.PublicAddress, web.Address)
	}
	found := false
	for _, a := range p.Addresses {
		if a.Prefix.Addr() == web.PublicAddress && a.Link == plan.DummyLink && a.Prefix.Bits() == 128 {
			found = true
		}
	}
	if !found {
		t.Fatalf("public address not on %s: %+v", plan.DummyLink, p.Addresses)
	}
	// Public addresses are not names: nothing should connect to them.
	for _, a := range mustHosts(t, d, f) {
		if a == web.PublicAddress {
			t.Fatal("public address in hosts")
		}
	}

	// public_egress without the node's public prefix fact.
	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.PublicPrefix = netip.Prefix{} })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "public_egress needs facts.nodes.n1.public_prefix")

	// A ULA is not a public prefix.
	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.PublicPrefix = pfx("fd00:1::/64") })
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "not a global IPv6 prefix")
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
	if len(p.Addresses) != 4 { // node + app + web + web's public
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
	if p.Trust != "authenticated" || p.MTU != 1440 {
		t.Fatalf("trust %s mtu %d", p.Trust, p.MTU)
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
		if r.Dev != plan.WireGuardLink || r.Src != addr("fdca:cf60:e073:1::1") || r.Protocol != plan.RouteProtocol {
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
	if p.Trust != "underlay" || p.MTU != 1500 || p.WireGuard != nil || len(p.Warnings) == 0 {
		t.Fatalf("routed plan: trust %s mtu %d wg %v warnings %v", p.Trust, p.MTU, p.WireGuard, p.Warnings)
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

func TestRoutedOffLinkNeedsGateway(t *testing.T) {
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Gateway6 = netip.Addr{} })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n3 is not on-link from n1")
}

func TestRoutedRefusesPublicUnderlay(t *testing.T) {
	d, f := lab(t)
	d.Transport.Mode = decl.ModeRouted
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay = pfx("203.0.113.10/32") })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "public underlay")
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
	if len(id.UserSpoof) != 2 || len(id.LinkSpoof) != 0 || len(id.PublicAddrs) != 1 {
		t.Fatalf("spoof: %+v", id)
	}
	for _, s := range id.UserSpoof {
		if s.Workload == "web" && (s.UID != 1001 || len(s.Addrs) != 2) {
			t.Fatalf("web: %+v", s) // ULA and public address
		}
	}
	// web has a rule, and app's source is bound.
	if len(p.UserRules) != 1 || p.UserRules[0].Workload != "web" {
		t.Fatalf("user rules: %+v", p.UserRules)
	}
	for _, u := range p.UserRules {
		for _, r := range u.Routes {
			if r.Table != u.Table || r.Protocol != plan.RouteProtocol {
				t.Fatalf("%s route %+v", u.Workload, r)
			}
		}
	}

	// In routed mode the underlay interface is the transport link.
	d.Transport.Mode = decl.ModeRouted
	if p := mustCompile(t, d, f, "n1"); p.Identity.TransportLink != "eth0" {
		t.Fatalf("routed transport link %q", p.Identity.TransportLink)
	}

	// Namespaced workloads (db: docker, api: namespace): identified by their
	// veth, no user rule.
	p = mustCompile(t, d, f, "n2")
	if len(p.Identity.LinkSpoof) != 2 || !strings.HasPrefix(p.Identity.LinkSpoof[0].Link, plan.WorkloadLinkPrefix) ||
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
	wantErr(t, err, "root cannot be a workload identity")

	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Users["app"] = 1001 })
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "share uid 1001")

	// Only this node's users matter, so n2 compiles without n1's.
	d, f = lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.Users = nil })
	mustCompile(t, d, f, "n2")
}

func TestPublicGatewayFact(t *testing.T) {
	d, f := lab(t)
	setFacts(f, "n1", func(nf *decl.NodeFacts) { nf.PublicGateway = netip.Addr{} })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "n1.public_gateway: missing")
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
	if len(p.Namespaces) != 2 {
		t.Fatalf("namespaces: %+v", p.Namespaces)
	}
	byName := map[string]plan.Namespace{}
	for _, n := range p.Namespaces {
		byName[n.Workload] = n
	}
	ns := byName["api"]
	if ns.Name != "wln-n2.api" || !strings.HasPrefix(ns.Link, plan.WorkloadLinkPrefix) ||
		ns.MTU != p.MTU || len(ns.Addrs) != 1 || ns.Runtime != "" {
		t.Fatalf("namespace: %+v", ns)
	}
	// db's namespace is adopted from its holder, with the same wiring.
	if db := byName["db"]; db.Name != "wln-n2.db" || db.Runtime != "docker" || db.Container != "wln-db-ns" {
		t.Fatalf("adopted namespace: %+v", db)
	}
	// Host route to the namespace, sourced from the node's own address.
	found := false
	for _, r := range p.Routes {
		if r.Dst == netip.PrefixFrom(ns.Addrs[0], 128) && r.Dev == ns.Link && r.Src == p.NodeAddress {
			found = true
		}
	}
	if !found {
		t.Fatalf("no host route to %s: %+v", ns.Addrs[0], p.Routes)
	}
	// It is identified by its veth, and its address is not on wln0.
	if len(p.Identity.LinkSpoof) != 2 { // db and api
		t.Fatalf("link spoof: %+v", p.Identity.LinkSpoof)
	}
	for _, a := range p.Addresses {
		if a.Workload == "api" {
			t.Fatal("namespace workload address on the dummy link")
		}
	}

	// A user's table on a node with a namespaced workload routes to it with
	// the user's workload as source.
	d.Workloads["api"] = decl.Workload{Node: "n1", Kind: decl.KindNetns, Ports: map[string]decl.Port{"http": {Port: 8000, Proto: "tcp"}}}
	p = mustCompile(t, d, f, "n1")
	api := mustHosts(t, d, f)["api"]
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

	// No user for namespaced workloads.
	d, f = lab(t)
	d.Workloads["api"] = decl.Workload{Node: "n2", Kind: decl.KindNetns, User: "x", Ports: map[string]decl.Port{"http": {Port: 8000, Proto: "tcp"}}}
	_, err := Compile(d, f, "n2")
	wantErr(t, err, "user does not apply to kind netns")
}

func TestPolicyElements(t *testing.T) {
	d, f := lab(t)
	h := mustHosts(t, d, f)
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
	if len(p.Policy.UIDFlows) != 5 || len(p.Policy.Flows) != 1 || !has(p.Policy.Flows, flow("web", 0, "app", "tcp", 3000)) {
		t.Errorf("n1: %d uid flows, flows %+v", len(p.Policy.UIDFlows), p.Policy.Flows)
	}

	// n2 receives web -> api and app -> db, and its namespaced api sends
	// to cache by address, with no uid.
	p = mustCompile(t, d, f, "n2")
	for _, want := range []plan.Flow{
		flow("web", 0, "api", "tcp", 8000),
		flow("app", 0, "db", "tcp", 5432),
		flow("api", 0, "cache", "tcp", 6379),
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

	// n3 only receives: app -> cache (tcp and udp), api -> cache:redis.
	p = mustCompile(t, d, f, "n3")
	if len(p.Policy.Flows) != 3 || len(p.Policy.UIDFlows) != 0 {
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
	// With two addresses, one bound source cannot cover both: app needs its rule.
	w := d.Workloads["app"]
	w.PublicEgress = true
	d.Workloads["app"] = w
	if got := rules(); len(got) != 2 {
		t.Fatalf("bound app with public egress: rules %v", got)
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

func TestAddressesWithoutFacts(t *testing.T) {
	d, f := lab(t)
	nodes, workloads, err := Addresses(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"n1", "n2", "n3"} {
		p := mustCompile(t, d, f, node)
		if nodes[node] != p.NodeAddress {
			t.Errorf("%s: %s, compile says %s", node, nodes[node], p.NodeAddress)
		}
		for _, w := range p.Workloads {
			if got := workloads[w.Name]; got.Address != w.Address || got.Node != node {
				t.Errorf("%s: %+v, compile says %s on %s", w.Name, got, w.Address, node)
			}
		}
	}
	if workloads["web"].PublicAddress.IsValid() {
		t.Error("no public address without facts")
	}
	_, workloads, err = Addresses(d, f)
	if err != nil {
		t.Fatal(err)
	}
	if got := workloads["web"].PublicAddress; got != addr("2001:db8:1:1:16af:c4f0:db67:1349") {
		t.Errorf("web's public address with facts: %s", got)
	}
}
