package compile

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

const (
	aliceKey = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
	bobKey   = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI="
)

// withClients adds alice and bob to the lab, and a group of alice and web
// allowed to api and to cache's redis.
func withClients(t *testing.T) (*decl.Declarations, *decl.Facts) {
	t.Helper()
	d, f := lab(t)
	d.Clients = map[string]decl.Client{"alice": {PublicKey: aliceKey}, "bob": {PublicKey: bobKey}}
	d.Groups = map[string]decl.StringList{"ops": {"alice", "web"}}
	d.Flows = append(d.Flows, decl.Flow{From: decl.StringList{"ops"}, To: decl.StringList{"api", "cache:redis"}})
	return d, f
}

func TestClientAddresses(t *testing.T) {
	d, _ := withClients(t)
	if got := ClientSubnet(d); got != pfx("fdca:cf60:e073::/64") {
		t.Fatalf("clients' subnet %s", got)
	}
	h := mustHosts(t, d)
	for _, c := range []string{"alice", "bob"} {
		if !ClientSubnet(d).Contains(h[c]) || iidOf(h[c]) < reservedLowIID {
			t.Errorf("%s: %s", c, h[c])
		}
	}
	if h["alice"] == h["bob"] {
		t.Fatal("alice and bob share an address")
	}
	_, _, clients, err := Addresses(d)
	if err != nil || clients["alice"] != h["alice"] {
		t.Fatalf("Addresses: %v %v", clients, err)
	}
	// Clients take no connections: no name resolves to one.
	names, err := Names(d)
	if err != nil {
		t.Fatal(err)
	}
	for n, a := range names {
		if ClientSubnet(d).Contains(a) {
			t.Errorf("name %s for a client's address %s", n, a)
		}
	}
}

func TestClientsOnEveryNode(t *testing.T) {
	d, f := withClients(t)
	h := mustHosts(t, d)
	clients := ClientSubnet(d)
	for _, node := range []string{"n1", "n2", "n3"} {
		p := mustCompile(t, d, f, node)
		var got []plan.Peer
		for _, pe := range p.WireGuard.Peers {
			if pe.Client != "" {
				got = append(got, pe)
			}
		}
		if len(got) != 2 || got[0].Client != "alice" || got[1].Client != "bob" {
			t.Fatalf("%s: client peers %+v", node, got)
		}
		for _, pe := range got {
			if pe.Node != "" || pe.Endpoint.IsValid() ||
				!slices.Equal(pe.AllowedIPs, []netip.Prefix{netip.PrefixFrom(h[pe.Client], 128)}) {
				t.Errorf("%s: peer %+v", node, pe)
			}
		}
		// Each client's own address, and no other client source.
		if want := []plan.Spoof{{Workload: "alice", Addr: h["alice"]}, {Workload: "bob", Addr: h["bob"]}}; !slices.Equal(p.Identity.Clients, want) {
			t.Errorf("%s: clients %+v, want %+v", node, p.Identity.Clients, want)
		}
		if slices.ContainsFunc(p.Identity.PeerSubnets, func(s netip.Prefix) bool { return s.Overlaps(clients) }) {
			t.Errorf("%s: peer subnets %v accept the clients' subnet", node, p.Identity.PeerSubnets)
		}
		i := slices.IndexFunc(p.Routes, func(r plan.Route) bool { return r.Dst == clients })
		if i < 0 || p.Routes[i].Dev != plan.WireGuardLink || p.Routes[i].Src != p.NodeAddress {
			t.Errorf("%s: route to the clients: %+v", node, p.Routes)
		}
		// Replies from a process workload leave by its user's table.
		for _, u := range p.UserRules {
			i := slices.IndexFunc(u.Routes, func(r plan.Route) bool { return r.Dst == clients })
			if i < 0 || u.Routes[i].Src != h[u.Workload] {
				t.Errorf("%s: %s's table: %+v", node, u.Workload, u.Routes)
			}
		}
	}
}

func TestClientFlows(t *testing.T) {
	d, f := withClients(t)
	h := mustHosts(t, d)
	flows := func(node string) []plan.Flow {
		var out []plan.Flow
		for _, e := range mustCompile(t, d, f, node).Policy.Flows {
			e.Comment = ""
			out = append(out, e)
		}
		return out
	}
	alice := func(dst string, port int) plan.Flow {
		return plan.Flow{Src: h["alice"], Dst: h[dst], Proto: "tcp", Port: port}
	}
	// Receivers check a client's flows; the client has no sender side.
	if !slices.Contains(flows("n2"), alice("api", 8000)) || !slices.Contains(flows("n3"), alice("cache", 6379)) {
		t.Fatal("alice's flows missing on their receivers")
	}
	if slices.Contains(flows("n3"), alice("cache", 9121)) {
		t.Fatal("cache:redis allowed cache's other ports")
	}
	for _, e := range flows("n1") {
		if e.Src == h["alice"] || e.Src == h["bob"] {
			t.Fatalf("n1 has a client's flow %+v, but none of its workloads receives one", e)
		}
	}
	// The group's workload member gets both sides as usual.
	web := plan.Flow{Src: h["web"], Dst: h["api"], Proto: "tcp", Port: 8000}
	if !slices.Contains(flows("n1"), web) || !slices.Contains(flows("n2"), web) {
		t.Fatal("web, through ops, lacks its flow to api")
	}
	for _, n := range []string{"n1", "n2", "n3"} {
		for _, e := range flows(n) {
			if e.Src == h["bob"] {
				t.Fatalf("%s: bob has no flows, got %+v", n, e)
			}
		}
	}
}

func TestClientConfig(t *testing.T) {
	d, f := withClients(t)
	h := mustHosts(t, d)
	c, err := Client(d, f, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if c.Address != h["alice"] || c.MTU != 1440 || len(c.Peers) != 3 {
		t.Fatalf("config %+v", c)
	}
	n3 := c.Peers[2]
	if n3.Node != "n3" || n3.Endpoint != netip.MustParseAddrPort("192.168.20.13:51820") ||
		!slices.Equal(n3.AllowedIPs, []netip.Prefix{pfx("fdca:cf60:e073:3::/64")}) ||
		n3.PublicKey != f.Nodes["n3"].WireGuardPublicKey {
		t.Fatalf("peer n3: %+v", n3)
	}

	// A declared endpoint wins over the underlay, which a client then does
	// not need. An IPv6 one costs every node and client 20 bytes of MTU.
	n := d.Nodes["n3"]
	n.Endpoint = "[2001:db8::13]:51821"
	d.Nodes["n3"] = n
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay = netip.Prefix{} })
	c, err = Client(d, f, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if c.Peers[2].Endpoint != netip.MustParseAddrPort(n.Endpoint) || c.MTU != 1420 {
		t.Fatalf("with an endpoint: %+v", c)
	}
	// Nodes still reach n3 at its underlay.
	_, err = Compile(d, f, "n1")
	wantErr(t, err, "facts.nodes.n3.underlay: missing")
	setFacts(f, "n3", func(nf *decl.NodeFacts) { nf.Underlay = pfx("192.168.20.13/24") })
	if p := mustCompile(t, d, f, "n1"); p.MTU != 1420 {
		t.Fatalf("node mtu %d with an IPv6 client endpoint", p.MTU)
	}

	_, err = Client(d, f, "carol")
	wantErr(t, err, `client "carol" not declared`)
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.WireGuardPublicKey = "" })
	_, err = Client(d, f, "alice")
	wantErr(t, err, "n2.wireguard_public_key: missing (needed by a client's peer list)")
}

func TestClientKeyIsNotANodes(t *testing.T) {
	d, f := withClients(t)
	setFacts(f, "n2", func(nf *decl.NodeFacts) { nf.WireGuardPublicKey = bobKey })
	_, err := Compile(d, f, "n1")
	wantErr(t, err, "facts.nodes.n2.wireguard_public_key: client bob has the same key")
}

func TestClientsOverLink(t *testing.T) {
	d, f := withClients(t)
	d.Transport.Link = "wg0"
	for n := range f.Nodes {
		setFacts(f, n, func(nf *decl.NodeFacts) { nf.Underlay, nf.LinkMTU = netip.Prefix{}, 1380 })
	}
	// Nodes carry the client peers for apply to check, and the route.
	p := mustCompile(t, d, f, "n1")
	if !p.WireGuard.External || !slices.ContainsFunc(p.WireGuard.Peers, func(pe plan.Peer) bool { return pe.Client == "alice" }) ||
		!slices.ContainsFunc(p.Routes, func(r plan.Route) bool { return r.Dst == ClientSubnet(d) && r.Dev == "wg0" }) {
		t.Fatalf("over wg0: peers %+v, routes %+v", p.WireGuard.Peers, p.Routes)
	}
	// A client reaches only nodes with a declared endpoint, at the link's MTU.
	n := d.Nodes["n2"]
	n.Endpoint = "203.0.113.12:51821"
	d.Nodes["n2"] = n
	c, err := Client(d, f, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != 1380 || c.Peers[1].Endpoint != netip.MustParseAddrPort(n.Endpoint) ||
		!slices.Equal(c.NoEndpoint(), []string{"n1", "n3"}) {
		t.Fatalf("config %+v, no endpoint %v", c, c.NoEndpoint())
	}
}
