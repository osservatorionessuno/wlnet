package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

func renderLab(t *testing.T, mode decl.Mode, node string) map[string]File {
	t.Helper()
	d, f := labtest.Load(t)
	d.Transport.Mode = mode
	p, err := compile.Compile(d, f, node)
	if err != nil {
		t.Fatal(err)
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// filesOf renders the files for node.
func filesOf(t *testing.T, d *decl.Declarations, f *decl.Facts, node string) map[string]File {
	t.Helper()
	p, err := compile.Compile(d, f, node)
	if err != nil {
		t.Fatal(err)
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func contains(t *testing.T, files map[string]File, path string, wants ...string) {
	t.Helper()
	f, ok := files[path]
	if !ok {
		var have []string
		for p := range files {
			have = append(have, p)
		}
		t.Fatalf("missing %s; have %v", path, have)
	}
	for _, w := range wants {
		if !strings.Contains(string(f.Data), w) {
			t.Errorf("%s: missing %q in:\n%s", path, w, f.Data)
		}
	}
}

func lacks(t *testing.T, files map[string]File, path string, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(string(files[path].Data), u) {
			t.Errorf("%s: unexpected %q", path, u)
		}
	}
}

const (
	web = "fdca:cf60:e073:1:16af:c4f0:db67:1349"
	app = "fdca:cf60:e073:1:1ca8:cc84:b384:9450"
)

func TestModes(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	for path, mode := range map[string]uint32{
		"etc/wlnet/plan.json":      0o644,
		"etc/wlnet/wireguard.conf": 0o600,
		"etc/wlnet/wlnet.nft":      0o644,
	} {
		if files[path].Mode != mode {
			t.Errorf("%s: mode %o, want %o", path, files[path].Mode, mode)
		}
	}
}

func TestPlan(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	var p plan.Plan
	if err := json.Unmarshal(files["etc/wlnet/plan.json"].Data, &p); err != nil {
		t.Fatal(err)
	}
	if p.Version != plan.Version || p.Node != "n1" {
		t.Fatalf("plan.json: version %d, node %q", p.Version, p.Node)
	}
	// Rendered output is configuration only; the units ship with the
	// binary in dist/systemd.
	for path := range files {
		if strings.HasPrefix(path, "etc/systemd/") {
			t.Errorf("%s rendered: units ship with the binary", path)
		}
	}
}

func TestWireGuardFiles(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	contains(t, files, "etc/wlnet/wireguard.conf",
		"ListenPort = 51820", "PublicKey = kjwM9lDFZg4C6jNLwSfd7z4pVk3Zdb6Or1pG3D9ichg=",
		"Endpoint = 192.168.20.13:51820", "AllowedIPs = fdca:cf60:e073:3::/64")
	lacks(t, files, "etc/wlnet/wireguard.conf", "PrivateKey")
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:3::/64 dev wlnwg src fdca:cf60:e073:1::1 proto 47")
	contains(t, files, "etc/wlnet/hosts", "fdca:cf60:e073:3::cac:e\tcache.wln", "fdca:cf60:e073:3::1\tn3.wln")
	if _, ok := files["etc/wlnet/provider-routes.txt"]; ok {
		t.Error("no provider routes expected in wireguard mode")
	}
}

func TestRoutedFiles(t *testing.T) {
	files := renderLab(t, decl.ModeRouted, "n1")
	if _, ok := files["etc/wlnet/wireguard.conf"]; ok {
		t.Error("no wireguard config in routed mode")
	}
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:2::/64 via fd00:a::12 dev eth0 src fdca:cf60:e073:1::1 proto 47",
		"route replace fdca:cf60:e073:3::/64 via fd00:a::1 dev eth0 src fdca:cf60:e073:1::1 proto 47")
	contains(t, files, "etc/wlnet/provider-routes.txt", "fdca:cf60:e073:3::/64 via fd00:b::13")
	// The underlay interface is the transport link in routed mode.
	contains(t, files, "etc/wlnet/wlnet.nft",
		`ip6 daddr fdca:cf60:e073:1::/64 iifname "eth0" ip6 saddr @peer_subnets accept`)
}

func TestIdentityFilter(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	nft := "etc/wlnet/wlnet.nft"
	contains(t, files, nft,
		"table inet wlnet {}\ndelete table inet wlnet",
		"elements = { fdca:cf60:e073:2::/64, fdca:cf60:e073:3::/64 }",
		`ip6 saddr fdca:cf60:e073::/48 iifname != "lo" fib saddr . iif oif missing counter name "rpf_drops" drop`,
		`ip6 daddr fdca:cf60:e073:1::1 meta l4proto != ipv6-icmp counter name "entry_drops" drop`,
		`ip6 daddr fdca:cf60:e073::/48 iifname "lo" accept`,
		`ip6 daddr fdca:cf60:e073:1::/64 iifname "wlnwg" ip6 saddr @peer_subnets accept`,
		// Only the node's own subnet, since a node is not a transit router
		// between peers. ICMPv6 errors are accepted from any source on the
		// path, because the underlay's router sends "Packet too big".
		`ip6 daddr fdca:cf60:e073:1::/64 iifname "wlnwg" icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept`,
		`ip6 daddr fdca:cf60:e073::/48 counter name "entry_drops" drop`,
		// A workload's veth carries only the overlay: not the host's
		// services on fe80::1, not whatever a route in the namespace
		// reaches, and not IPv4. Hence positive matches, then a drop.
		"iifname @local_workload_links ip6 daddr fdca:cf60:e073::/48 accept\n\t\tiifname @local_workload_links counter name \"outside_drops\" drop",
		`iifname @local_workload_links iifname . ip6 saddr != @link_addrs counter name "spoof_drops" drop`,
		// Same-node traffic: the sender named by SNAT on the socket owner,
		// then checked; frames injected on lo, without a conntrack entry,
		// dropped before conntrack.
		"type nat hook postrouting priority srcnat; policy accept;\n\t\toifname \"lo\" ip6 daddr fdca:cf60:e073::/48 meta skuid 0-4294967295 jump lo_source",
		"ip6 saddr . meta skuid @addr_owner return\n\t\tmeta skuid @uid_addr snat ip6 to meta skuid map @uid_addr\n\t\tmeta l4proto ipv6-icmp snat ip6 to fdca:cf60:e073:1::1\n\t}",
		"type filter hook postrouting priority srcnat + 10; policy accept;\n\t\toifname \"lo\" ip6 saddr fdca:cf60:e073::/48 meta skuid 0-4294967295 jump lo_owner_check",
		"ip6 saddr fdca:cf60:e073:1::1 meta l4proto ipv6-icmp return\n\t\tip6 saddr . meta skuid @addr_owner return\n\t\tcounter name \"spoof_drops\" drop",
		"type filter hook prerouting priority -310; policy accept;\n\t\tiifname \"lo\" ip6 saddr fdca:cf60:e073::/48 ct state invalid counter name \"spoof_drops\" drop",
		"1001 comment \"web\" : "+web,
		"1002 comment \"app\" : "+app,
		// Link-local from a veth: neighbor discovery passes, and the rest
		// is dropped uncounted, since router solicitations are not spoofing.
		`iifname @local_workload_links ip6 saddr fe80::/10 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept`,
		`iifname @local_workload_links ip6 saddr { ::, fe80::/10 } drop`,
		web+" . 1001 comment \"web\"",
		app+" . 1002 comment \"app\"",
	)
	// The output spoof chain is gone: the egress owner check covers it.
	if strings.Contains(string(files[nft].Data), "chain spoof") {
		t.Error("an output spoof chain")
	}
	// The reverse-path check comes before any accept.
	s := string(files[nft].Data)
	if strings.Index(s, "fib saddr") > strings.Index(s, `iifname "lo" accept`) {
		t.Error("reverse-path check must precede the accepts")
	}
	// n1 has no netns workload, so the veth set is declared but empty.
	contains(t, files, nft, "set local_workload_links {\n\t\ttype ifname;\n\t}")
}

func TestAdoptedNamespaceFiles(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n2")
	// A namespace's routes go in their own file, applied once it is wired,
	// never in routes.batch.
	contains(t, files, "etc/wlnet/routes-db.batch", "# db (namespace)\nroute replace fdca:cf60:e073:2:")
	lacks(t, files, "etc/wlnet/routes.batch", "# db")
	contains(t, files, "etc/wlnet/wlnet.nft", `comment "db"`)
}

func TestNamespaceFiles(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n2")
	contains(t, files, "etc/wlnet/routes.batch", "# api (namespace)\nroute replace fdca:cf60:e073:2:",
		"/128 dev wlnv", "src fdca:cf60:e073:2::1 proto 47")
	contains(t, files, "etc/wlnet/wlnet.nft", `comment "api"`)
}

func TestUserRules(t *testing.T) {
	// Per-user tables and rules are built by apply, once it knows which
	// tables are free, so the rendered batches have none.
	files := renderLab(t, decl.ModeWireGuard, "n1")
	lacks(t, files, "etc/wlnet/routes.batch", "table 4700", "src "+web)
	if _, ok := files["etc/wlnet/rules.batch"]; ok {
		t.Error("rules.batch is rendered: the rules are apply's")
	}
}

func TestPolicyChains(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	nft := string(files["etc/wlnet/wlnet.nft"].Data)
	// Base chains jump to the checks only on a positive match for overlay
	// traffic, so IPv4 and non-overlay IPv6 keep the default accept.
	for _, hook := range []string{"out", "in", "fwd"} {
		want := "ip6 daddr fdca:cf60:e073::/48 jump policy_" + hook + "_overlay"
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Same-node traffic is judged at input, after lo's SNAT, by address.
	if !strings.Contains(nft, `oifname != "lo" ip6 daddr fdca:cf60:e073::/48 jump policy_out_overlay`) {
		t.Error("policy_out judges same-node traffic, before its source is named")
	}
	if strings.Contains(nft, "uid_flows") || strings.Contains(chainBody(t, nft, "policy_in_overlay"), `"lo"`) {
		t.Error("policy still matches same-node traffic by uid, or lets lo through")
	}
	if strings.Contains(nft, `ip6 daddr fdca:cf60:e073::/48 iifname "wlnwg"`) {
		t.Error("the transport accepts the whole prefix: a node would forward between its peers")
	}
	if strings.Contains(nft, "ip6 daddr != ") {
		t.Error("negated ip6 match in the ruleset: it never matches IPv4 packets, which then fall through")
	}
	for _, want := range []string{
		web + " . " + app + " . tcp . 3000 comment \"web -> app:http\"",
		app + " . fdca:cf60:e073:3::cac:e . udp . 9121 comment \"app -> cache:metrics\"",
		"counter name \"policy_denied\"",
		// Denials sent off the machine name the sending uid too.
		"log prefix \"wlnet policy denied: \" level info flags skuid",
		"\t\tdrop\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestPolicyModes(t *testing.T) {
	d, f := labtest.Load(t)
	render := func() string { return string(filesOf(t, d, f, "n3")["etc/wlnet/wlnet.nft"].Data) }
	n := d.Nodes["n3"]
	n.Policy = decl.PolicyLog
	d.Nodes["n3"] = n
	if s := render(); !strings.Contains(s, "accept # mode log") || strings.Contains(s, "\t\tdrop\n") {
		t.Error("mode log: deny must count and accept")
	}
	n.Policy = decl.PolicyOff
	d.Nodes["n3"] = n
	if s := render(); strings.Contains(s, "policy_") || !strings.Contains(s, "chain entry") {
		t.Error("mode off: no policy chains, identity chains kept")
	}
}

func TestConntrackWithoutPolicy(t *testing.T) {
	d, f := labtest.Load(t)
	d.Policy.Mode = decl.PolicyOff
	nft := func(node string) string { return string(filesOf(t, d, f, node)["etc/wlnet/wlnet.nft"].Data) }
	// Same-node identity needs connection tracking whatever the policy; with
	// policy off, only lo's rule matches on it.
	for _, n := range []string{"n1", "n2", "n3"} {
		s := nft(n)
		if strings.Contains(s, "policy_") || !strings.Contains(s, "chain lo_snat") ||
			!strings.Contains(chainBody(t, s, "lo_injected"), "ct state invalid") ||
			strings.Count(s, "ct state") != strings.Count(chainBody(t, s, "lo_injected"), "ct state") {
			t.Errorf("%s with policy off: want lo's rules only", n)
		}
	}
}

// chainBody returns chain name's rules in nft.
func chainBody(t *testing.T, nft, name string) string {
	t.Helper()
	i := strings.Index(nft, "\tchain "+name+" {\n")
	if i < 0 {
		t.Fatalf("no chain %s", name)
	}
	j := strings.Index(nft[i:], "\n\t}\n")
	return nft[i : i+j]
}

func TestExternalWireGuardFiles(t *testing.T) {
	d, f := labtest.Load(t)
	d.Transport.Link = "wg0"
	files := filesOf(t, d, f, "n1")
	if _, ok := files["etc/wlnet/wireguard.conf"]; ok {
		t.Error("no wireguard.conf: the link is managed elsewhere")
	}
	contains(t, files, "etc/wlnet/routes.batch", "dev wg0 src fdca:cf60:e073:1::1 proto 47")
	contains(t, files, "etc/wlnet/wlnet.nft", `iifname "wg0" ip6 saddr @peer_subnets accept`)
}

func TestEgressCheck(t *testing.T) {
	// The owner check at netdev egress: on the transport and the veths, the
	// node address for ICMPv6, a process workload's address for its uid.
	files := renderLab(t, decl.ModeWireGuard, "n1")
	contains(t, files, "etc/wlnet/wlnet.nft",
		"table netdev wlnet {}\ndelete table netdev wlnet",
		`devices = { "wlnwg", "wlnv*" }`,
		"meta protocol ip6 ip6 saddr fdca:cf60:e073::/48 meta skuid 0-4294967295 jump owner",
		"ip6 saddr fdca:cf60:e073:1::1 ip6 nexthdr ipv6-icmp return",
		`counter name "egress_drops" drop`,
		// Raw-keyed: process workloads' addresses for their uid.
		"typeof @ll,176,128 . meta skuid",
		"0xfdcacf60e073000116afc4f0db671349 . 1001",
		"@nh,64,128 . meta skuid @addr_owner return",
		// On Ethernet, read by link-layer offset whatever the label says,
		// untagged or behind one VLAN tag; the rest from a socket dropped.
		"meta oiftype ether meta skuid 0-4294967295 jump ether_socket",
		"chain owner_untagged {\n\t\t@ll,176,48 != 0xfdcacf60e073 accept",
		"chain owner_tagged {\n\t\t@ll,208,48 != 0xfdcacf60e073 accept",
		"@ll,176,128 0xfdcacf60e07300010000000000000001 @ll,160,8 58 accept",
		"@ll,208,128 0xfdcacf60e07300010000000000000001 @ll,192,8 58 accept",
		"@ll,176,128 0xfdcacf60e07300010000000000000001 @ll,160,8 44 @ll,432,8 58 accept",
		"@ll,208,128 0xfdcacf60e07300010000000000000001 @ll,192,8 44 @ll,464,8 58 accept",
		"ip6 saddr fdca:cf60:e073:1::1 ip6 nexthdr 44 @nh,320,8 58 return",
		"@ll,208,128 . meta skuid @addr_owner accept")
	// Routed: the underlay interface is the transport.
	contains(t, renderLab(t, decl.ModeRouted, "n1"), "etc/wlnet/wlnet.nft", `devices = { "eth0", "wlnv*" }`)
	// Before 6.17 apply loads the same check for each veth, from a template.
	if _, ok := files["etc/wlnet/"+VethEgressFile]; ok {
		t.Error("n1 has no namespaced workloads: no veth template")
	}
	contains(t, renderLab(t, decl.ModeWireGuard, "n2"), "etc/wlnet/"+VethEgressFile,
		"table netdev @veth@ {}\ndelete table netdev @veth@",
		`devices = { "@veth@" }`,
		"jump ether_socket",
		`counter name "egress_drops" drop`)
}

const aliceKey = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="

func TestClientFiles(t *testing.T) {
	d, f := labtest.Load(t)
	d.Clients = map[string]decl.Client{"alice": {PublicKey: aliceKey}}
	_, _, clients, err := compile.Addresses(d)
	if err != nil {
		t.Fatal(err)
	}
	alice := clients["alice"].String()
	files := filesOf(t, d, f, "n1")
	contains(t, files, "etc/wlnet/wireguard.conf",
		"# client alice\n[Peer]\nPublicKey = "+aliceKey+"\nAllowedIPs = "+alice+"/128\n")
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073::/64 dev wlnwg src fdca:cf60:e073:1::1 proto 47")
	nft := string(files["etc/wlnet/wlnet.nft"].Data)
	set := nft[strings.Index(nft, "set peer_subnets {"):]
	if set = set[:strings.Index(set, "}")]; strings.Contains(set, "fdca:cf60:e073::") {
		t.Errorf("peer_subnets: the clients' subnet in the set itself:\n%s", set)
	}
	contains(t, files, "etc/wlnet/wlnet.nft", "\nadd element inet wlnet peer_subnets { "+alice+"/128 }\n")
	contains(t, files, "etc/wlnet/wlnet.nft",
		"type filter hook postrouting priority filter; policy accept;\n\t\tip6 daddr fdca:cf60:e073::/64 jump to_client",
		"chain to_client {\n\t\tct state established,related accept\n\t\tmeta l4proto ipv6-icmp accept\n\t\tcounter name \"client_drops\" drop",
		"counter client_drops {}")
	lacks(t, files, "etc/wlnet/hosts", alice) // clients have no name
	// Whatever the policy mode.
	d.Policy.Mode = decl.PolicyOff
	contains(t, filesOf(t, d, f, "n1"), "etc/wlnet/wlnet.nft", "jump to_client")
	d.Policy.Mode = ""
	// Without clients, no such chain.
	d.Clients = nil
	lacks(t, filesOf(t, d, f, "n1"), "etc/wlnet/wlnet.nft", "to_client", "client_drops")
	d.Clients = map[string]decl.Client{"alice": {PublicKey: aliceKey}}

	n := d.Nodes["n2"]
	n.Endpoint = "203.0.113.12:51821"
	d.Nodes["n2"] = n
	c, err := compile.Client(d, f, "alice")
	if err != nil {
		t.Fatal(err)
	}
	conf := ClientConf(c).String()
	for _, want := range []string{
		"[Interface]\nPrivateKey = <this device's private key>\nAddress = " + alice + "/128\nMTU = 1440\n",
		"\n# n1\n[Peer]\nPublicKey = " + f.Nodes["n1"].WireGuardPublicKey +
			"\nEndpoint = 192.168.10.11:51820\nAllowedIPs = fdca:cf60:e073:1::/64\nPersistentKeepalive = 25\n",
		"\n# n2\n[Peer]\nPublicKey = " + f.Nodes["n2"].WireGuardPublicKey +
			"\nEndpoint = 203.0.113.12:51821\nAllowedIPs = fdca:cf60:e073:2::/64\nPersistentKeepalive = 25\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("client config: missing %q in:\n%s", want, conf)
		}
	}
	if strings.Count(conf, "[Peer]") != 3 {
		t.Errorf("client config: want a peer per node:\n%s", conf)
	}
	merge := ClientMerge(c).String()
	for _, want := range []string{
		"# [Interface]: add to Address, and keep MTU at most 1440\nAddress = " + alice + "/128\n",
		"\n# n2, the [Peer] with PublicKey = " + f.Nodes["n2"].WireGuardPublicKey +
			": add to AllowedIPs, and keep\n# PersistentKeepalive set: nodes never start a session\nAllowedIPs = fdca:cf60:e073:2::/64\n",
	} {
		if !strings.Contains(merge, want) {
			t.Errorf("client -merge: missing %q in:\n%s", want, merge)
		}
	}
	if strings.Contains(merge, "Endpoint") || strings.Contains(merge, "PrivateKey") {
		t.Errorf("client -merge: only additions, got:\n%s", merge)
	}
}

// nft refuses an element comment over 128 characters, and with it the
// whole ruleset: flows between long names are labelled cut short.
func TestLongCommentsClipped(t *testing.T) {
	d, f := labtest.Load(t)
	long := strings.Repeat("w", decl.MaxName)
	w := d.Workloads["web"]
	delete(d.Workloads, "web")
	d.Workloads[long] = w
	for i, fl := range d.Flows {
		for j, s := range fl.From {
			if s == "web" {
				d.Flows[i].From[j] = long
			}
		}
	}
	// web -> app becomes a 135-character comment.
	long2 := strings.Repeat("a", decl.MaxName)
	d.Workloads[long2] = d.Workloads["app"]
	delete(d.Workloads, "app")
	for i, fl := range d.Flows {
		for j, s := range fl.From {
			if s == "app" {
				d.Flows[i].From[j] = long2
			}
		}
		for j, s := range fl.To {
			if s == "app:http" {
				d.Flows[i].To[j] = long2 + ":http"
			}
		}
	}
	nft := string(filesOf(t, d, f, "n1")["etc/wlnet/wlnet.nft"].Data)
	n := 0
	for _, line := range strings.Split(nft, "\n") {
		if i := strings.Index(line, ` comment "`); i >= 0 {
			c := line[i+len(` comment "`):]
			c = c[:strings.Index(c, `"`)]
			if len(c) > maxComment {
				t.Errorf("comment of %d characters: %s", len(c), line)
			}
			if len(c) == maxComment {
				n++
			}
		}
	}
	if n == 0 {
		t.Errorf("no comment reached %d characters, so none was clipped:\n%s", maxComment, nft)
	}
}
