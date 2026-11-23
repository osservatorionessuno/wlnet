package render

import (
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
)

func renderLab(t *testing.T, mode decl.Mode, node string) map[string]File {
	t.Helper()
	d, err := decl.LoadDeclarations("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts("../../testdata/lab/facts.yml")
	if err != nil {
		t.Fatal(err)
	}
	d.Transport.Mode = mode
	p, err := compile.Compile(d, f, node)
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := compile.Hosts(d, f)
	if err != nil {
		t.Fatal(err)
	}
	files, err := Files(p, hosts, d.Overlay.Domain)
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
	web  = "fdca:cf60:e073:1:16af:c4f0:db67:1349"
	app  = "fdca:cf60:e073:1:1ca8:cc84:b384:9450"
	webP = "2001:db8:1:1:16af:c4f0:db67:1349"
)

func TestModes(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	for path, mode := range map[string]uint32{
		"etc/wlnet/apply":                  0o755,
		"etc/wlnet/wireguard.conf":         0o600,
		"etc/wlnet/wlnet.nft":              0o644,
		"etc/systemd/system/wlnet.service": 0o644,
	} {
		if files[path].Mode != mode {
			t.Errorf("%s: mode %o, want %o", path, files[path].Mode, mode)
		}
	}
}

func TestApplyOrder(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	script := string(files["etc/wlnet/apply"].Data)
	// The identity filter must be loaded before any overlay address exists.
	order := []string{
		`nft -f "$D/wlnet.nft"`,
		"ip link add wln0 type dummy",
		"wg syncconf wlnwg",
		"sync_addrs - wln0 ",
		"ip -6 route flush table all proto 47",
		`ip -6 -batch "$D/routes.batch"`,
		`ip -6 -batch "$D/rules.batch"`,
	}
	last := -1
	for _, step := range order {
		i := strings.Index(script, step)
		if i < 0 {
			t.Fatalf("apply: missing %q", step)
		}
		if i < last {
			t.Fatalf("apply: %q out of order", step)
		}
		last = i
	}
	contains(t, files, "etc/systemd/system/wlnet.service",
		"ExecStart=/etc/wlnet/apply up", "ExecStop=/etc/wlnet/apply down")
}

func TestWireGuardFiles(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	contains(t, files, "etc/wlnet/wireguard.conf",
		"ListenPort = 51820", "PublicKey = kjwM9lDFZg4C6jNLwSfd7z4pVk3Zdb6Or1pG3D9ichg=",
		"Endpoint = 192.168.20.13:51820", "AllowedIPs = fdca:cf60:e073:3::/64")
	lacks(t, files, "etc/wlnet/wireguard.conf", "PrivateKey")
	contains(t, files, "etc/wlnet/apply", "ip link set wlnwg mtu 1440", `wg set wlnwg private-key "$D/wireguard.key"`)
	contains(t, files, "etc/wlnet/apply",
		"sync_addrs - wln0 fdca:cf60:e073:1::1/128 ", webP+"/128")
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:3::/64 dev wlnwg src fdca:cf60:e073:1::1 proto 47")
	contains(t, files, "etc/wlnet/hosts", "fdca:cf60:e073:3::cac:e\tcache.wln", "fdca:cf60:e073:3::1\tn3.wln")
	lacks(t, files, "etc/wlnet/hosts", "2001:db8")
	if _, ok := files["etc/wlnet/provider-routes.txt"]; ok {
		t.Error("no provider routes expected in wireguard mode")
	}
}

func TestRoutedFiles(t *testing.T) {
	files := renderLab(t, decl.ModeRouted, "n1")
	if _, ok := files["etc/wlnet/wireguard.conf"]; ok {
		t.Error("no wireguard config in routed mode")
	}
	contains(t, files, "etc/wlnet/apply", "ip link del wlnwg 2>/dev/null || true")
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:2::/64 via fd00:a::12 dev eth0 src fdca:cf60:e073:1::1 proto 47",
		"route replace fdca:cf60:e073:3::/64 via fd00:a::1 dev eth0 src fdca:cf60:e073:1::1 proto 47")
	contains(t, files, "etc/wlnet/provider-routes.txt", "fdca:cf60:e073:3::/64 via fd00:b::13")
	// The underlay interface is the transport link in routed mode.
	contains(t, files, "etc/wlnet/wlnet.nft",
		`ip6 daddr fdca:cf60:e073::/48 iifname "eth0" ip6 saddr @peer_subnets accept`)
}

func TestIdentityFilter(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	nft := "etc/wlnet/wlnet.nft"
	contains(t, files, nft,
		"table inet wlnet {}\ndelete table inet wlnet",
		"elements = { fdca:cf60:e073:2::/64, fdca:cf60:e073:3::/64 }",
		"elements = { "+webP+" }",
		`ip6 saddr fdca:cf60:e073::/48 iifname != "lo" fib saddr . iif oif missing counter name "rpf_drops" drop`,
		`ip6 daddr fdca:cf60:e073::/48 iifname "lo" accept`,
		`ip6 daddr fdca:cf60:e073::/48 iifname "wlnwg" ip6 saddr @peer_subnets accept`,
		`ip6 daddr fdca:cf60:e073::/48 counter name "entry_drops" drop`,
		"ip6 daddr @public_addrs ct state established,related accept",
		// Anti-spoofing: one set lookup per direction, whatever the count.
		`oifname != "lo" ip6 saddr @workload_addrs ip6 saddr . meta skuid != @addr_owner counter name "spoof_drops" drop`,
		`iifname @local_workload_links iifname . ip6 saddr != @link_addrs counter name "spoof_drops" drop`,
		// Link-local from a veth: neighbor discovery passes, and the rest
		// is dropped uncounted, since router solicitations are not spoofing.
		`iifname @local_workload_links ip6 saddr fe80::/10 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept`,
		`iifname @local_workload_links ip6 saddr { ::, fe80::/10 } drop`,
		web+" . 1001 comment \"web\"",
		webP+" . 1001 comment \"web\"",
		app+" . 1002 comment \"app\"",
	)
	if n := strings.Count(string(files[nft].Data), "meta skuid !="); n != 1 {
		t.Errorf("%d skuid rules, want exactly 1 (set lookup)", n)
	}
	// The reverse-path check comes before any accept.
	s := string(files[nft].Data)
	if strings.Index(s, "fib saddr") > strings.Index(s, `iifname "lo" accept`) {
		t.Error("reverse-path check must precede the accepts")
	}
	// n1 has no netns workload, so the veth set is declared but empty.
	contains(t, files, nft, "set local_workload_links {\n\t\ttype ifname;\n\t}")
}

func TestAdoptedNamespace(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n2")
	apply := string(files["etc/wlnet/apply"].Data)
	for _, want := range []string{
		`pid=$("${WLNET_DOCKER:-docker}" inspect -f '{{.State.Pid}}' wln-db-ns 2>/dev/null) || pid=0`,
		"docker container wln-db-ns is not running; wired by apply up once it runs",
		`[ "$(nsid /run/netns/wln-n2.db)" = "$(nsid /proc/$pid/ns/net)" ] || { unwire wln-n2.db; ip netns attach wln-n2.db "$pid"; }`,
		"already has an eth0; start it with no network (--network none)",
		"type veth peer name eth0 netns wln-n2.db",
		"sync_addrs wln-n2.db eth0 fdca:cf60:e073:2:",
		`WIRED="$WIRED db"`,
		`for w in $WIRED; do ip -6 -batch "$D/routes-$w.batch"; done`,
		`exec 9<"$0"; flock 9`,
	} {
		if !strings.Contains(apply, want) {
			t.Errorf("apply: missing %q", want)
		}
	}
	if strings.Contains(apply, "ip netns add wln-n2.db") {
		t.Error("an adopted namespace is never created")
	}
	// Its routes only once wired: in their own file, after the main batch
	// (which follows a flush), never in routes.batch.
	contains(t, files, "etc/wlnet/routes-db.batch", "# db (namespace)\nroute replace fdca:cf60:e073:2:")
	lacks(t, files, "etc/wlnet/routes.batch", "# db")
	if strings.Index(apply, `"$D/routes.batch"`) > strings.Index(apply, `"$D/routes-$w.batch"`) {
		t.Error("adopted routes must follow the flush and the main batch")
	}
	contains(t, files, "etc/wlnet/wlnet.nft", `comment "db"`)
	contains(t, files, "etc/wlnet/watch",
		`"${WLNET_DOCKER:-docker}" events --since "$since" --filter type=container --filter event=start`,
		"--filter container=wln-db-ns", `"$D/apply" up`)
	contains(t, files, "etc/systemd/system/wlnet-watch.service", "ExecStart=/etc/wlnet/watch", "Restart=always")

	// No adopted namespace, no watcher.
	files = renderLab(t, decl.ModeWireGuard, "n1")
	if _, ok := files["etc/wlnet/watch"]; ok {
		t.Error("watch rendered without adopted namespaces")
	}
}

func TestNamespaceWorkload(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n2")
	apply := string(files["etc/wlnet/apply"].Data)
	for _, want := range []string{
		`NAMESPACES="wln-n2.db wln-n2.api"`,
		"[ -e /run/netns/wln-n2.api ] || ip netns add wln-n2.api",
		"type veth peer name eth0 netns wln-n2.api",
		"ip link set wlnv",
		"ip -6 addr replace fe80::1/64 dev wlnv",
		"sync_addrs wln-n2.api eth0 fdca:cf60:e073:2:",
		"ip -n wln-n2.api -6 route replace default via fe80::1 dev eth0",
		"net.ipv6.conf.all.forwarding",
		"wln-n2.*) ;;",
	} {
		if !strings.Contains(apply, want) {
			t.Errorf("apply: missing %q", want)
		}
	}
	// Namespaces are wired after the filter and before routes reference their veths.
	if strings.Index(apply, "nft -f") >= strings.Index(apply, "ip netns add") ||
		strings.Index(apply, "ip netns add") >= strings.Index(apply, `ip -6 -batch "$D/routes.batch"`) {
		t.Error("apply: namespaces out of order")
	}
	contains(t, files, "etc/wlnet/routes.batch", "# api (namespace)\nroute replace fdca:cf60:e073:2:",
		"/128 dev wlnv", "src fdca:cf60:e073:2::1 proto 47")
	contains(t, files, "etc/wlnet/wlnet.nft", `comment "api"`)

	// A node without namespaced workloads has no forwarding requirement.
	files = renderLab(t, decl.ModeWireGuard, "n1")
	lacks(t, files, "etc/wlnet/apply", "net.ipv6.conf.all.forwarding", "ip netns add")
}

func TestUserRules(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	contains(t, files, "etc/wlnet/rules.batch",
		"rule add uidrange 1001-1001 lookup 4700 pref 4700 protocol 47")
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:3::/64 dev wlnwg src "+web+" table 4700 proto 47",
		"route replace ::/0 via fe80::1 dev eth0 src "+webP+" table 4700 proto 47")
	// app's source is bound: no rule.
	lacks(t, files, "etc/wlnet/rules.batch", "uidrange 1002-1002")
	lacks(t, files, "etc/wlnet/routes.batch", "src "+app)
	// app has no public egress: exactly one default route, web's.
	if n := strings.Count(string(files["etc/wlnet/routes.batch"].Data), "route replace ::/0"); n != 1 {
		t.Errorf("%d default routes, want 1 (web's)", n)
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
	if strings.Contains(nft, "ip6 daddr != ") {
		t.Error("negated ip6 match in the ruleset: it never matches IPv4 packets, which then fall through")
	}
	for _, want := range []string{
		"1001 . fdca:cf60:e073:1:1ca8:cc84:b384:9450 . tcp . 3000 comment \"web -> app:http\"",
		"1002 . fdca:cf60:e073:3::cac:e . udp . 9121 comment \"app -> cache:metrics\"",
		"counter name \"policy_denied\"",
		// Same-node traffic carries the destination's address as its
		// source, so the log names the sending uid too.
		"log prefix \"wlnet policy denied: \" level info flags skuid",
		"\t\tdrop\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestPolicyModes(t *testing.T) {
	d, err := decl.LoadDeclarations("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts("../../testdata/lab/facts.yml")
	if err != nil {
		t.Fatal(err)
	}
	render := func() string {
		p, err := compile.Compile(d, f, "n3")
		if err != nil {
			t.Fatal(err)
		}
		files, err := Files(p, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		return string(files["etc/wlnet/wlnet.nft"].Data)
	}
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

func TestConntrackOnlyWhenNeeded(t *testing.T) {
	d, err := decl.LoadDeclarations("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts("../../testdata/lab/facts.yml")
	if err != nil {
		t.Fatal(err)
	}
	d.Policy.Mode = decl.PolicyOff
	nft := func(node string) string {
		p, err := compile.Compile(d, f, node)
		if err != nil {
			t.Fatal(err)
		}
		files, err := Files(p, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		return string(files["etc/wlnet/wlnet.nft"].Data)
	}
	// Any ct match enables connection tracking for the whole namespace.
	if s := nft("n2"); strings.Contains(s, "ct state") {
		t.Error("n2 has no public egress and no policy: no ct match expected")
	}
	if s := nft("n1"); !strings.Contains(s, "ip6 daddr @public_addrs ct state established,related accept") {
		t.Error("n1 has public egress: replies-only rule expected")
	}
}

func TestExternalWireGuardFiles(t *testing.T) {
	d, err := decl.LoadDeclarations("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts("../../testdata/lab/facts.yml")
	if err != nil {
		t.Fatal(err)
	}
	d.Transport.Link = "wg0"
	p, err := compile.Compile(d, f, "n1")
	if err != nil {
		t.Fatal(err)
	}
	files, err := Files(p, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["etc/wlnet/wireguard.conf"]; ok {
		t.Error("no wireguard.conf: the link is managed elsewhere")
	}
	contains(t, files, "etc/wlnet/apply",
		"ip link del wlnwg 2>/dev/null || true",
		`ip link show wg0 >/dev/null 2>&1 || { echo "apply: transport link wg0 does not exist" >&2; exit 1; }`,
		"wg show wg0 allowed-ips",
		`-v a="fdca:cf60:e073:3::/64"`,
		"lacks overlay AllowedIPs")
	// Read-only towards the external link.
	lacks(t, files, "etc/wlnet/apply", "wg syncconf", "wg set", "ip link add wg0", "ip link del wg0")
	// The check runs before any overlay address exists.
	apply := string(files["etc/wlnet/apply"].Data)
	if strings.Index(apply, "wg show wg0") > strings.Index(apply, "sync_addrs - wln0") {
		t.Error("verification must precede the addresses")
	}
	contains(t, files, "etc/wlnet/routes.batch", "dev wg0 src fdca:cf60:e073:1::1 proto 47")
	contains(t, files, "etc/wlnet/wlnet.nft", `iifname "wg0" ip6 saddr @peer_subnets accept`)
}
