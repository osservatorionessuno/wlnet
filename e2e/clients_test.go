//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/e2e/lab"
)

// clients joins alice and bob as WireGuard peers of every node, each in a
// namespace of its own on n1's segment, configured from wlnet client as wg-quick
// would. alice, through the group ops, may reach api and cache's redis;
// bob has no flows. Needs the policy step's servers.
func (l *Lab) clients(t *testing.T) {
	keys := map[string]string{}
	for _, c := range []string{"alice", "bob"} {
		out, err := exec.Command("wg", "genkey").Output()
		if err != nil {
			t.Fatal(err)
		}
		keys[c] = strings.TrimSpace(string(out))
	}
	pub := func(c string) string {
		cmd := exec.Command("wg", "pubkey")
		cmd.Stdin = strings.NewReader(keys[c])
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	withClients := func(d string) string {
		return strings.TrimRight(d, "\n") + "\n  - { from: ops, to: [api, cache:redis] }\n" +
			fmt.Sprintf("clients:\n  alice: { public_key: %q }\n  bob: { public_key: %q }\n", pub("alice"), pub("bob")) +
			"groups:\n  ops: [alice]\n"
	}
	if err := l.Variant("clients", withClients, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.Variant("clients-off", func(d string) string {
		d = withClients(d)
		for _, n := range []string{"n1", "n2"} {
			node := fmt.Sprintf("  %s: { index: %s }", n, n[1:])
			if !strings.Contains(d, node) {
				t.Fatalf("no %s in the declarations", n)
			}
			d = strings.Replace(d, node, strings.TrimSuffix(node, " }")+", policy: off }", 1)
		}
		return d
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Clients add chains and a counter: the trace monitors follow.
	t.Cleanup(func() {
		for _, n := range lab.Nodes {
			l.apply(t, l.Mode, n)
		}
		l.retrace(t)
	})
	for _, n := range lab.Nodes {
		l.apply(t, "clients", n)
	}
	l.retrace(t)

	addr := map[string]string{}
	for i, c := range []string{"alice", "bob"} {
		addr[c] = l.client(t, c, keys[c], fmt.Sprintf("192.168.10.%d/24", 51+i))
	}
	a := l.Addr

	for _, f := range []struct {
		name, ns, dst string
		port          int
		want          string
	}{
		{"alice->api:http", "cl-alice", "api", 8000, "allow"},
		{"alice->cache:redis(other segment)", "cl-alice", "cache", 6379, "allow"},
		{"alice->web:http", "cl-alice", "web", 8080, "deny"},
		{"bob->api:http", "cl-bob", "api", 8000, "deny"},
	} {
		if got := l.flow(t, f.ns, nil, "tcp", a[f.dst], f.port, ""); got != f.want {
			t.Errorf("%s: %s, want %s", f.name, got, f.want)
		}
	}

	// bob's key is pinned to bob's address: n2's WireGuard drops the rest,
	// before any hook, as receive errors.
	l.Run(t, "cl-bob", "ip", "-6", "addr", "add", addr["alice"]+"/128", "dev", "wgc", "nodad")
	errs := l.rxErrors(t, "n2", "wlnwg")
	if got, _ := l.connect(t, "cl-bob", nil, "tcp", a["api"], 8000, addr["alice"]); got == "reached" {
		t.Error("bob reached api as alice")
	}
	if l.rxErrors(t, "n2", "wlnwg") == errs {
		t.Error("n2's WireGuard took bob's packets as alice's")
	}
	l.Run(t, "cl-bob", "ip", "-6", "addr", "del", addr["alice"]+"/128", "dev", "wgc")

	// A node is no transit hop between clients, even when a client routes
	// another's address through it.
	l.Run(t, "cl-bob", "wg", "set", "wgc", "peer", l.Run(t, "n2", "wg", "show", "wlnwg", "public-key"),
		"allowed-ips", netip.PrefixFrom(netip.MustParseAddr(a["n2"]), 64).Masked().String()+","+addr["alice"]+"/128")
	l.Run(t, "cl-bob", "ip", "-6", "route", "add", addr["alice"]+"/128", "dev", "wgc")
	before := l.counter(t, "n2", "inet", "entry_drops")
	if l.ping("cl-bob", nil, "-I", addr["bob"], addr["alice"]) {
		t.Error("n2 forwarded bob's ping to alice")
	}
	if after := l.counter(t, "n2", "inet", "entry_drops"); after == before {
		t.Errorf("bob's ping to alice not dropped at n2's entry (entry_drops %d)\n%s\n%s", after,
			l.Run(t, "cl-bob", "wg", "show", "wgc"), l.Run(t, "cl-bob", "ip", "-6", "route"))
	}

	// Only declared clients' addresses are accepted from the transport:
	// with bob's peer on n2 widened by hand to the clients' subnet, a
	// source no client holds stops at n2's entry. The next apply puts the
	// peer back.
	stray := netip.PrefixFrom(netip.MustParseAddr(addr["bob"]), 64).Masked().Addr().Next().String()
	l.Run(t, "n2", "wg", "set", "wlnwg", "peer", pub("bob"), "allowed-ips",
		netip.PrefixFrom(netip.MustParseAddr(addr["bob"]), 64).Masked().String())
	l.Run(t, "cl-bob", "ip", "-6", "addr", "add", stray+"/128", "dev", "wgc", "nodad")
	before = l.counter(t, "n2", "inet", "entry_drops")
	if !l.noPing("cl-bob", nil, "-I", stray, a["api"]) || l.counter(t, "n2", "inet", "entry_drops") == before {
		t.Errorf("n2 took %s, a clients' address no client holds, from the transport", stray)
	}
	l.Run(t, "cl-bob", "ip", "-6", "addr", "del", stray+"/128", "dev", "wgc")
	l.apply(t, "clients", "n2")

	// Nothing starts a connection toward a client, even with policy off on
	// the sender's node, forwarded (api) or sent by the node (web); alice's
	// own connections still pass.
	stop := l.listen(t, "cl-alice", nil, "tcp", addr["alice"], 9100)
	for _, n := range []string{"n1", "n2"} {
		l.apply(t, "clients-off", n)
	}
	l.retrace(t)
	if got, e := l.connect(t, "n2/api", nil, "tcp", addr["alice"], 9100, ""); !dropped(e, "n2", "to_client", "client_drops") {
		t.Errorf("api -> alice with policy off: %s %v, want dropped by client_drops", got, e)
	}
	if got, e := l.connect(t, "n1", l.wl("web"), "tcp", addr["alice"], 9100, ""); !dropped(e, "n1", "to_client", "client_drops") {
		t.Errorf("web -> alice with policy off: %s %v, want dropped by client_drops", got, e)
	}
	if got := l.flow(t, "cl-alice", nil, "tcp", a["api"], 8000, ""); got != "allow" {
		t.Errorf("alice -> api with policy off on n2: %s", got)
	}
	stop()
	for _, n := range []string{"n1", "n2"} {
		l.apply(t, "clients", n)
	}
	l.retrace(t)

	// Re-applying syncs the peers, which keeps the endpoint a client last
	// used: nodes can answer it without its next handshake.
	endpoint := func() string {
		for _, line := range strings.Split(l.Run(t, "n2", "wg", "show", "wlnwg", "endpoints"), "\n") {
			if k, e, _ := strings.Cut(line, "\t"); k == pub("alice") {
				return e
			}
		}
		return ""
	}
	was := endpoint()
	l.apply(t, "clients", "n2")
	if now := endpoint(); was == "" || was == "(none)" || now != was {
		t.Errorf("alice's endpoint on n2: %q before re-apply, %q after", was, now)
	}
}

// client configures a client's namespace cl-<name> on n1's segment at underlay
// from wlnet client's configuration, with key as its private key, and
// returns the client's overlay address.
func (l *Lab) client(t *testing.T, name, key, underlay string) string {
	conf, err := l.ClientConf("clients", name)
	if err != nil {
		t.Fatal(err)
	}
	seg := l.Net("n1")
	ns, veth := "cl-"+name, seg.Segment+"-"+name
	l.Run(t, "router", "ip", "netns", "add", ns)
	t.Cleanup(func() { _, _ = l.Overlay.Run("router", "ip", "netns", "delete", ns) })
	l.Run(t, "router", "ip", "link", "add", veth, "type", "veth", "peer", "name", "eth0", "netns", ns)
	l.Run(t, "router", "ip", "link", "set", veth, "master", seg.Segment, "up")
	l.Run(t, ns, "ip", "addr", "add", underlay, "dev", "eth0")
	l.Run(t, ns, "ip", "link", "set", "eth0", "up")
	l.Run(t, ns, "ip", "link", "set", "lo", "up")
	l.Run(t, ns, "ip", "route", "add", "default", "via", seg.Gw4)

	// What wg-quick does: Address, MTU and the routes are its own keys,
	// the rest is wg's.
	var wg []string
	var address, mtu string
	var routes []string
	for _, line := range strings.Split(conf, "\n") {
		k, v, _ := strings.Cut(line, " = ")
		switch k {
		case "Address":
			address = v
		case "MTU":
			mtu = v
		case "PrivateKey":
			wg = append(wg, "PrivateKey = "+key)
		case "AllowedIPs":
			routes = append(routes, strings.Split(v, ", ")...)
			wg = append(wg, line)
		default:
			wg = append(wg, line)
		}
	}
	file := filepath.Join(l.Dir, "client-"+name+".conf")
	if err := os.WriteFile(file, []byte(strings.Join(wg, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	l.Run(t, ns, "ip", "link", "add", "wgc", "type", "wireguard")
	l.Run(t, ns, "wg", "setconf", "wgc", file)
	l.Run(t, ns, "ip", "-6", "addr", "add", address, "dev", "wgc", "nodad")
	l.Run(t, ns, "ip", "link", "set", "wgc", "mtu", mtu, "up")
	for _, r := range routes {
		l.Run(t, ns, "ip", "-6", "route", "add", r, "dev", "wgc")
	}
	// The keepalive starts every session at once; a lost handshake would
	// be retried only after 5 s.
	if !eventually(10*time.Second, func() bool {
		return !strings.Contains(l.Run(t, ns, "wg", "show", "wgc", "latest-handshakes"), "\t0")
	}) {
		t.Fatalf("%s: no handshake with every node:\n%s", name, l.Run(t, ns, "wg", "show", "wgc"))
	}
	return strings.TrimSuffix(address, "/128")
}

// rxErrors is dev's receive errors in ns.
func (l *Lab) rxErrors(t *testing.T, ns, dev string) int {
	var links []struct {
		Stats64 struct{ Rx struct{ Errors int } } `json:"stats64"`
	}
	if err := json.Unmarshal([]byte(l.Run(t, ns, "ip", "-j", "-s", "link", "show", dev)), &links); err != nil || len(links) != 1 {
		t.Fatalf("%s: %s: %v", ns, dev, err)
	}
	return links[0].Stats64.Rx.Errors
}
