//go:build e2e

package e2e

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/e2e/lab"
	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// TestE2E applies testdata/lab, policy enforced, and checks transport,
// identity, namespaced workloads, policy, tampering and repairs. The
// checks change the lab, so they run in order; those that don't involve
// the transport run in wireguard only.
func TestE2E(t *testing.T) {
	for _, mode := range lab.Modes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			l := Up(t, "e2e", mode)
			l.e2e(t)
		})
	}
}

func (l *Lab) e2e(t *testing.T) {
	routed, wg := l.Mode == "routed", l.Mode != "routed"
	local := l.Mode == "wireguard" // checks a node keeps to itself: one transport is enough
	a := l.Addr
	step := func(name string, on bool, f func(t *testing.T)) {
		if on {
			t.Run(name, f)
		}
	}

	step("reach", true, func(t *testing.T) {
		for _, n := range lab.Nodes {
			for name, addr := range a {
				if !l.ping(n, nil, addr) {
					t.Errorf("%s cannot reach %s (%s)", n, name, addr)
				}
			}
		}
	})

	step("names", true, func(t *testing.T) {
		if routed {
			if b := l.hostsBlocks(t); b != 0 {
				t.Errorf("%d wlnet blocks in /etc/hosts with overlay.hosts off", b)
			}
			return
		}
		if got := strings.Fields(l.Run(t, "n2/api", "getent", "-s", "files", "ahosts", "web.wln")); len(got) == 0 || got[0] != a["web"] {
			t.Errorf("web.wln in api's namespace: %v, want %s", got, a["web"])
		}
	})

	step("names-switched", local, func(t *testing.T) {
		l.variant(t, "nohosts", regexp.MustCompile(`(?m)^  hosts: true.*\n`), "")
		l.apply(t, "nohosts", "n1")
		off := l.hostsBlocks(t)
		l.apply(t, l.Mode, "n1")
		if on := l.hostsBlocks(t); off != 0 || on != 1 {
			t.Errorf("wlnet blocks in /etc/hosts with overlay.hosts off then on: %d, %d", off, on)
		}
	})

	step("routes", true, func(t *testing.T) {
		for _, n := range lab.Nodes {
			routes := strings.Split(l.Run(t, n, "ip", "-6", "route", "show", "proto", strconv.Itoa(plan.RouteProtocol)), "\n")
			nodes := 0
			for _, r := range routes {
				if strings.Contains(r, "/64 ") {
					nodes++
				}
				if !strings.Contains(r, "src "+a[n]+" ") {
					t.Errorf("%s: route without src %s: %s", n, a[n], r)
				}
			}
			if nodes != len(lab.Nodes)-1 {
				t.Errorf("%s: %d routes to other nodes' /64:\n%s", n, nodes, strings.Join(routes, "\n"))
			}
		}
	})

	link := plan.WireGuardLink
	if l.Mode == "byo" {
		link = "wg0"
	}
	step("handshakes", wg, func(t *testing.T) {
		for _, n := range lab.Nodes {
			for _, line := range strings.Split(l.Run(t, n, "wg", "show", link, "latest-handshakes"), "\n") {
				if f := strings.Fields(line); len(f) != 2 || f[1] == "0" {
					t.Errorf("%s: no handshake: %s", n, line)
				}
			}
		}
	})

	step("mtu", wg, func(t *testing.T) {
		var links []struct{ MTU int }
		if err := json.Unmarshal([]byte(l.Run(t, "n1", "ip", "-j", "link", "show", link)), &links); err != nil || len(links) == 0 {
			t.Fatalf("%s: %v", link, err)
		}
		mtu := links[0].MTU
		payload := mtu - 40 - 8 // IPv6 and ICMPv6 headers
		if !l.ping("n1", nil, "-M", "do", "-s", strconv.Itoa(payload), a["n3"]) ||
			!l.noPing("n1", nil, "-M", "do", "-s", strconv.Itoa(payload+1), a["n3"]) {
			t.Errorf("MTU %d not exact on n1 -> n3", mtu)
		}
		// Fragmented ICMPv6 from the node's address leaves too.
		if !l.ping("n1", nil, "-s", strconv.Itoa(mtu*2), a["n3"]) {
			t.Error("a fragmented ping from n1's address does not reach n3")
		}
	})

	// The router's link to n3's segment shrinks: its Packet Too Big, from
	// outside the overlay, must reach n1, which caches the path MTU.
	step("path-mtu", routed, func(t *testing.T) {
		dev := l.routeField(t, "router", "dev", underlay6(l, "n3"))
		l.Run(t, "router", "ip", "link", "set", dev, "mtu", "1400")
		t.Cleanup(func() { l.Run(t, "router", "ip", "link", "set", dev, "mtu", "1500") })
		before := l.counter(t, "n1", "inet", "entry_drops")
		l.ping("n1", nil, "-M", "do", "-s", "1452", a["n3"])
		if got := l.routeField(t, "n1", "mtu", a["n3"]); got != "1400" || l.counter(t, "n1", "inet", "entry_drops") != before {
			t.Errorf("n1's path MTU towards n3 is %q, want 1400; entry_drops %d -> %d", got, before, l.counter(t, "n1", "inet", "entry_drops"))
		}
	})

	web, app := l.wl("web"), l.wl("app")
	step("source", true, func(t *testing.T) {
		if got := l.routeField(t, "n1", "src", a["n2"], "uid", strconv.Itoa(l.WorkloadUID("web"))); got != a["web"] || !l.ping("n1", web, a["n2"]) {
			t.Errorf("web's user, unbound: source %s, want %s, and a reply", got, a["web"])
		}
		if !l.ping("n1", web, "-I", a["web"], a["n2"]) {
			t.Error("web's user cannot use web's address")
		}
		before := l.counter(t, "n1", "netdev", "egress_drops")
		if !l.noPing("n1", app, "-I", a["web"], a["n2"]) || l.counter(t, "n1", "netdev", "egress_drops") == before {
			t.Error("app's user could use web's address")
		}
		// Internet egress is the host's: from the node's address.
		out := l.Net("n3").Gw6
		if got := l.routeField(t, "n1", "src", out, "uid", strconv.Itoa(l.WorkloadUID("web"))); got != underlay6(l, "n1") || !l.ping("n1", web, out) {
			t.Errorf("web's user to %s: source %s, want %s, and a reply", out, got, underlay6(l, "n1"))
		}
	})

	// On the same node a source is rewritten to its sender's own; policy is
	// flushed, since app -> app is no flow.
	step("same-node", local, func(t *testing.T) {
		l.Run(t, "n1", "nft", "flush", "chain", "inet", "wlnet", "policy_in")
		t.Cleanup(func() { l.apply(t, l.Mode, "n1") })
		l.listen(t, "n1", app, "udp", a["app"], 9300)
		recv := l.Start(t, "n1", func(line string) { l.Trace.addDelivery("n1", line) }, append(app, l.Probe(), "recv", a["app"], strconv.Itoa(port))...)
		defer func() { _ = recv.Process.Kill() }()
		l.waitPort(t, "n1", "udp", port)
		sport := strconv.Itoa(newSport())
		l.Run(t, "n1", append(app, l.Probe(), "send", "freebind", a["web"], a["app"], sport, strconv.Itoa(port), "snat")...)
		if !l.Trace.Wait(0, "snat", 2*time.Second, func(_ []Event, d *Delivery) bool { return d != nil && d.From == a["app"] }) {
			t.Errorf("app's user sending from web's address: %s", l.Trace.Describe(0, "snat"))
		}
		// A connected client (a resolver's way) is answered by a server
		// bound to its address, not from [::] without IPV6_PKTINFO.
		if got, _ := l.connect(t, "n1", web, "udp", a["app"], 9300, ""); got != "reached" {
			t.Errorf("a connected UDP client to a server bound to app's address: %s", got)
		}
	})

	// Forged packets to n1's underlay interface from the router, standing
	// in for a neighbour on the provider network.
	step("forged-underlay", true, func(t *testing.T) {
		l.Run(t, "router", "ip", "-6", "route", "replace", inSubnet(a["web"], "")+"/64", "via", underlay6(l, "n1"))
		forged := func(src string) bool { // delivered?
			l.Run(t, "router", "ip", "-6", "addr", "replace", src+"/128", "dev", "lo", "nodad")
			before := l.inEchos(t)
			l.ok("router", "ping", "-6", "-c1", "-W1", "-I", src, a["n1"])
			return l.inEchos(t) > before
		}
		if !routed {
			// A peer's /64 belongs on the transport: the reverse path check.
			before := l.counter(t, "n1", "inet", "rpf_drops")
			if forged(inSubnet(a["n2"], "f00")) || l.counter(t, "n1", "inet", "rpf_drops") == before {
				t.Error("a source of n2's /64 via eth0: delivered, or not dropped by the reverse path check")
			}
			return
		}
		if forged(inSubnet(a["n1"], "f00")) {
			t.Error("a source of n1's own /64 via eth0: delivered")
		}
		// Routed mode's documented limit.
		if !forged(inSubnet(a["n2"], "f00")) {
			t.Error("a source of n2's /64 via eth0: dropped (did the limit change?)")
		}
	})

	step("namespace", local, func(t *testing.T) {
		if got := l.routeField(t, "n2/api", "src", a["n1"]); got != a["api"] || !l.ping("n2/api", nil, a["n1"]) {
			t.Errorf("api's namespace: source %s, want %s, and a reply", got, a["api"])
		}
		if d := l.Run(t, "n2/api", "ip", "-6", "route", "show", "default"); d != "" || !l.noPing("n2/api", nil, l.Net("n3").Gw6) {
			t.Errorf("api's namespace: reaches outside the overlay; default route %q", d)
		}
		bad := inSubnet(a["api"], "bad")
		l.Run(t, "n2/api", "ip", "-6", "addr", "add", bad+"/128", "dev", plan.NamespaceLink, "nodad")
		t.Cleanup(func() { l.Run(t, "n2/api", "ip", "-6", "addr", "del", bad+"/128", "dev", plan.NamespaceLink) })
		before := l.counter(t, "n2", "inet", "spoof_drops")
		if !l.noPing("n2/api", nil, "-I", bad, a["n1"]) || l.counter(t, "n2", "inet", "spoof_drops") == before {
			t.Error("api's veth: a foreign source address got through")
		}
	})

	// A host service on [::] is not reachable from api through fe80::1,
	// nor the node's other addresses through a default route it adds.
	step("veth-overlay-only", local, func(t *testing.T) {
		l.listen(t, "n2", nil, "tcp", "::", 2222)
		// From api's address; from its link-local one, entry drops it
		// uncounted.
		if got, e := l.connect(t, "n2/api", nil, "tcp", "fe80::1%"+plan.NamespaceLink, 2222, a["api"]); !dropped(e, "n2", "entry", "outside_drops") {
			t.Errorf("api to a host service through fe80::1: %s, %v", got, e)
		}
		l.Run(t, "n2/api", "ip", "-6", "route", "add", "default", "via", "fe80::1", "dev", plan.NamespaceLink, "src", a["api"])
		defer l.Run(t, "n2/api", "ip", "-6", "route", "del", "default")
		if got, e := l.connect(t, "n2/api", nil, "tcp", underlay6(l, "n2"), 2222, ""); !dropped(e, "n2", "entry", "outside_drops") {
			t.Errorf("api to n2's underlay address through a default route: %s, %v", got, e)
		}
	})

	// Re-applying keeps traffic flowing both ways, and removes a foreign
	// address from api's namespace.
	step("reapply", true, func(t *testing.T) {
		l.Run(t, "n2/api", "ip", "-6", "addr", "add", inSubnet(a["api"], "bad")+"/128", "dev", plan.NamespaceLink, "nodad")
		pings := []*lines{
			l.ping30(t, "n2/api", "-I", a["api"], a["n1"]),
			l.ping30(t, "n1", a["api"]),
		}
		l.apply(t, l.Mode, "n2")
		for _, p := range pings {
			if loss := p.loss(); loss != "0%" {
				t.Errorf("re-applying during traffic: %s lost", loss)
			}
		}
		if got := l.Run(t, "n2/api", "ip", "-6", "-o", "addr", "show", "dev", plan.NamespaceLink, "scope", "global"); strings.Count(got, "\n") != 0 || !strings.Contains(got, a["api"]+"/128") {
			t.Errorf("api's addresses after re-applying:\n%s", got)
		}
	})

	// The nodes share /run/netns: another node's namespaces stay.
	step("stale-namespaces", local, func(t *testing.T) {
		l.Run(t, "n2", "ip", "netns", "add", plan.NamespacePrefix+"n2.gone")
		l.Run(t, "n2", "ip", "netns", "add", plan.NamespacePrefix+"n1.keep")
		defer l.Run(t, "n2", "ip", "netns", "del", plan.NamespacePrefix+"n1.keep")
		l.apply(t, l.Mode, "n2")
		for name, want := range map[string]bool{"n2.gone": false, "n1.keep": true, "n2.api": true} {
			if got := l.ok("n2", "test", "-e", "/run/netns/"+plan.NamespacePrefix+name); got != want {
				t.Errorf("namespace %s kept: %v, want %v", name, got, want)
			}
		}
	})

	// A service restart (down, then up) keeps a running workload.
	step("restart", true, func(t *testing.T) {
		in := l.sleeper(t, "n2/api")
		down, _ := l.Wlnet("n2", "apply", "down").CombinedOutput()
		ns := plan.NamespacePrefix + "n2.api"
		if !strings.Contains(string(down), "namespace "+ns+" kept") || !l.ok("n2", "test", "-e", "/run/netns/"+ns) {
			t.Errorf("down did not keep api's namespace:\n%s", down)
		}
		l.apply(t, l.Mode, "n2")
		if !l.ok("n2", "nsenter", "-t", strconv.Itoa(in.Process.Pid), "-n", "ping", "-6", "-c1", "-W2", a["n1"]) {
			t.Error("the process in api's namespace does not reach n1 after up")
		}
	})

	step("forwarding-off", local, func(t *testing.T) {
		const fwd = "net.ipv6.conf.all.forwarding"
		l.Run(t, "n2", "sysctl", "-qw", fwd+"=0")
		t.Cleanup(func() { l.Run(t, "n2", "sysctl", "-qw", fwd+"=1") })
		out, err := l.Wlnet("n2", "apply", "up").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "need IPv6 forwarding") || l.Run(t, "n2", "sysctl", "-n", fwd) != "0" {
			t.Errorf("apply with IPv6 forwarding off: %v\n%s", err, out)
		}
	})

	// Servers, as their workloads: their uid, or in their namespace.
	servers := []func(){
		l.listen(t, "n1", web, "tcp", a["web"], 8080),
		l.listen(t, "n1", app, "tcp", a["app"], 3000),
		l.listen(t, "n2/api", nil, "tcp", a["api"], 8000),
		l.listen(t, "n3", l.wl("cache"), "tcp", a["cache"], 6379),
		l.listen(t, "n3", l.wl("cache"), "udp", a["cache"], 9121),
		l.listen(t, "n2/agent", nil, "tcp", a["agent.n2"], 9100),
		l.listen(t, "n3/agent", nil, "tcp", a["agent.n3"], 9100),
	}

	// Denied flows end in policy_deny. app is declared source: bound.
	step("policy", true, func(t *testing.T) {
		for _, f := range []struct {
			name, ns, who, proto, dst string
			port                      int
			want                      string
		}{
			{"web->app:http(same-node)", "n1", "web", "tcp", "app", 3000, "allow"},
			{"web->api:http(ns)", "n1", "web", "tcp", "api", 8000, "allow"},
			{"app->cache:redis", "n1", "app", "tcp", "cache", 6379, "allow"},
			{"app->cache:metrics(udp)", "n1", "app", "udp", "cache", 9121, "allow"},
			{"api->cache:redis(from-ns)", "n2/api", "", "tcp", "cache", 6379, "allow"},
			{"web->cache:redis", "n1", "web", "tcp", "cache", 6379, "deny"},
			{"web->cache:metrics(udp)", "n1", "web", "udp", "cache", 9121, "deny"},
			{"app->web:http(same-node)", "n1", "app", "tcp", "web", 8080, "deny"},
			{"api->app:http(from-ns)", "n2/api", "", "tcp", "app", 3000, "deny"},
			{"cache->api:http", "n3", "cache", "tcp", "api", 8000, "deny"},
			{"root@n1->cache:redis", "n1", "", "tcp", "cache", 6379, "deny"},
			{"cache->agent.n2:scrape(multi-node)", "n3", "cache", "tcp", "agent.n2", 9100, "allow"},
			{"cache->agent.n3:scrape(same-node)", "n3", "cache", "tcp", "agent.n3", 9100, "allow"},
			{"web->agent.n2:scrape", "n1", "web", "tcp", "agent.n2", 9100, "deny"},
			{"agent.n2->cache:redis(from-ns)", "n2/agent", "", "tcp", "cache", 6379, "deny"},
		} {
			var as []string
			src := ""
			if f.who != "" {
				as = l.wl(f.who)
			}
			if f.who == "app" {
				src = a["app"]
			}
			if got := l.flow(t, f.ns, as, f.proto, a[f.dst], f.port, src); got != f.want {
				t.Errorf("%s: %s, want %s", f.name, got, f.want)
			}
		}
	})

	// Clients are peers of wlnet's own WireGuard link only.
	step("clients", local, l.clients)

	// The lab's nodes share the host's systemd: its networkd warnings don't count.
	step("check-healthy", true, func(t *testing.T) {
		for node, want := range map[string][]string{
			"n1": {"web:http (tcp 8080): listening"},
			"n3": {"cache:metrics (udp 9121): listening", "agent.n3:scrape (tcp 9100): listening"},
		} {
			out := l.wlnetCheck(node)
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "WARN") && !strings.HasPrefix(line, "WARN  systemd-networkd:") {
					t.Errorf("%s: %s", node, line)
				}
			}
			for _, w := range want {
				if !strings.Contains(out, w) {
					t.Errorf("%s: no %q in:\n%s", node, w, out)
				}
			}
		}
	})

	// Without the sender's check, the receiver still denies.
	step("receiver-denies", true, func(t *testing.T) {
		l.Run(t, "n1", "nft", "flush", "chain", "inet", "wlnet", "policy_out")
		t.Cleanup(func() { l.apply(t, l.Mode, "n1") })
		if got, e := l.connect(t, "n1", web, "tcp", a["cache"], 6379, ""); e == nil || e.NS != "n3" || e.Chain != "policy_deny" {
			t.Errorf("web->cache:redis without n1's policy: %s, %v", got, e)
		}
	})

	// n1's policy_out flushed, so n3 alone decides, in log or off.
	step("policy-log-off", local, func(t *testing.T) {
		for _, m := range []string{"log", "off"} {
			l.variant(t, m, regexp.MustCompile(`(?m)^  n3: \{ index: 3 \}`), "  n3: { index: 3, policy: "+m+" }")
		}
		l.Run(t, "n1", "nft", "flush", "chain", "inet", "wlnet", "policy_out")
		t.Cleanup(func() { l.apply(t, l.Mode, "n1"); l.apply(t, l.Mode, "n3") })
		l.apply(t, "log", "n3")
		before := l.counter(t, "n3", "inet", "policy_denied")
		if got, _ := l.connect(t, "n1", web, "tcp", a["cache"], 6379, ""); got != "reached" || l.counter(t, "n3", "inet", "policy_denied") == before {
			t.Errorf("policy log: an undeclared flow %s, policy_denied %d -> %d", got, before, l.counter(t, "n3", "inet", "policy_denied"))
		}
		l.apply(t, "off", "n3")
		if got, _ := l.connect(t, "n1", web, "tcp", a["cache"], 6379, ""); got != "reached" || l.ok("n3", "nft", "list", "chain", "inet", "wlnet", "policy_in") {
			t.Errorf("policy off: an undeclared flow %s, or policy chains left", got)
		}
	})

	// The impostors and root-made sockets below take these addresses.
	for _, stop := range servers {
		stop()
	}

	// Tampering: a flushed table is reported, and apply up restores it with
	// its counters. A frame injected on lo shows the identity filter.
	step("tamper-flush", local, func(t *testing.T) {
		injected := func() bool {
			sport := newSport()
			l.Run(t, "n1", l.Probe(), "send", "packet", a["app"], a["web"], strconv.Itoa(sport), strconv.Itoa(port), "tamper", "lo", "00:00:00:00:00:00")
			return l.Trace.Wait(sport, "", 2*time.Second, func(ev []Event, _ *Delivery) bool {
				for _, e := range ev {
					if e.Verdict == "drop" {
						return e.Chain == "lo_injected"
					}
				}
				return false
			})
		}
		if !injected() {
			t.Fatal("a frame injected on lo was not dropped by lo_injected")
		}
		drops := l.counter(t, "n1", "inet", "spoof_drops")
		l.Run(t, "n1", "nft", "flush", "table", "inet", "wlnet")
		if out := l.wlnetCheck("n1"); !strings.Contains(out, "WARN  ruleset: the tables differ from what apply loaded") {
			t.Errorf("check on a flushed table:\n%s", out)
		}
		l.apply(t, l.Mode, "n1")
		if got := l.counter(t, "n1", "inet", "spoof_drops"); got < drops || !injected() {
			t.Errorf("after apply up: spoof_drops %d -> %d, or the filter not back", drops, got)
		}
	})

	// One set element gives app's address to another uid, no rule
	// touched: each table on its own is reported. The netdev one lets
	// the uid's ping out; apply up takes it back.
	step("tamper-element", local, func(t *testing.T) {
		user := l.as(l.Nobody())
		addr := netip.MustParseAddr(a["app"])
		for _, el := range [][2]string{
			{"netdev", fmt.Sprintf("{ 0x%s . %d }", hex.EncodeToString(addr.AsSlice()), l.Nobody())},
			{"inet", fmt.Sprintf("{ %s . %d }", addr, l.Nobody())},
		} {
			l.Run(t, "n1", "nft", "add", "element", el[0], "wlnet", "addr_owner", el[1])
			if !strings.Contains(l.wlnetCheck("n1"), "WARN  ruleset: the tables differ from what apply loaded") {
				t.Errorf("an element added to the %s table: not reported", el[0])
			}
			if el[0] == "netdev" && !l.ping("n1", user, "-I", a["app"], a["n2"]) {
				t.Error("an element added to the netdev table: not in effect")
			}
			l.apply(t, l.Mode, "n1")
		}
		before := l.counter(t, "n1", "netdev", "egress_drops")
		if !l.noPing("n1", user, "-I", a["app"], a["n2"]) || l.counter(t, "n1", "netdev", "egress_drops") == before ||
			!strings.Contains(l.wlnetCheck("n1"), "ok    ruleset: as loaded by apply") {
			t.Error("an added set element: still in effect after apply up")
		}
	})

	// A stock nftables.service restart flushes the ruleset: the watcher
	// puts the table back, and retries a failed apply up.
	step("watch", local, func(t *testing.T) {
		w := l.watch(t, "n1")
		for _, how := range []string{"flush ruleset", "flush table inet wlnet"} {
			l.Run(t, "n1", "nft", how)
			if !eventually(10*time.Second, func() bool { return strings.Contains(l.wlnetCheck("n1"), "ok    ruleset: as loaded by apply") }) {
				t.Errorf("after nft %s: the table not back; watch:\n%s", how, w)
			}
			before := l.counter(t, "n1", "netdev", "egress_drops")
			if !l.noPing("n1", app, "-I", a["web"], a["n2"]) || l.counter(t, "n1", "netdev", "egress_drops") == before {
				t.Errorf("after nft %s: app's user can use web's address", how)
			}
			l.traceTables(t, "n1")
		}
		// A route in web's table that wlnet did not add fails apply up.
		table := strconv.Itoa(l.userTable(t, "n1", "web"))
		l.Run(t, "n1", "ip", "-6", "route", "add", "fd00:dead::/64", "dev", "lo", "table", table)
		out, err := l.Wlnet("n1", "apply", "up").CombinedOutput()
		l.Run(t, "n1", "ip", "-6", "route", "del", "fd00:dead::/64", "dev", "lo", "table", table)
		if err == nil || !strings.Contains(string(out), "workload web: routing table "+table) {
			t.Fatalf("apply up with a foreign route in web's table: %v\n%s", err, out)
		}
		if !eventually(15*time.Second, func() bool {
			return strings.Contains(l.Run(t, "n1", "ip", "-6", "rule", "show"), "lookup "+table) && strings.Contains(w.String(), "apply up complete again")
		}) {
			t.Errorf("the failed apply not retried; watch:\n%s", w)
		}
	})

	// A ruleset that does not load fails closed: with the table intact
	// nothing changes; with it gone, the node leaves the overlay.
	step("fail-closed", true, func(t *testing.T) {
		broken := filepath.Join(l.Dir, "broken", "n1")
		if err := os.CopyFS(broken, os.DirFS(filepath.Join(l.Dir, l.Mode, "n1"))); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(broken, "etc/wlnet/wlnet.nft"), os.O_APPEND|os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteString("this is not nftables\n")
			_ = f.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		global := func() string {
			return l.Run(t, "n1", "ip", "-6", "addr", "show", "dev", plan.NamespaceLink, "scope", "global")
		}
		out, err := l.WlnetIn("broken", "n1", "apply", "up").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "the previous one, intact, stays in force") || global() == "" {
			t.Errorf("a broken ruleset, the table intact: %v\n%s", err, out)
		}
		l.Run(t, "n1", "nft", "flush", "ruleset")
		out, err = l.WlnetIn("broken", "n1", "apply", "up").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "withdrew this node from the overlay") || global() != "" ||
			l.Run(t, "n1", "ip", "-6", "route", "show", "proto", strconv.Itoa(plan.RouteProtocol)) != "" ||
			l.ok("n2", "ping", "-6", "-c1", "-W1", a["web"]) {
			t.Errorf("a broken ruleset, the table gone: %v\n%s", err, out)
		}
		l.apply(t, l.Mode, "n1")
		l.traceTables(t, "n1")
		if !l.ping("n2", nil, a["web"]) || !strings.Contains(l.wlnetCheck("n1"), "ok    ruleset: as loaded by apply") {
			t.Error("n1 did not rejoin with a ruleset that loads")
		}
	})

	// Another firewall on a hook wlnet uses is noted if it can drop.
	step("other-firewall", local, func(t *testing.T) {
		c := l.Cmd("n2", "nft", "-f", "-")
		c.Stdin = strings.NewReader(`table inet other {
	chain input { type filter hook input priority 0; policy accept; tcp dport 9 drop; }
}
table inet quiet {
	chain input { type filter hook input priority 0; policy accept; accept; }
}
`)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Cleanup(func() {
			l.Run(t, "n2", "nft", "delete", "table", "inet", "other")
			l.Run(t, "n2", "nft", "delete", "table", "inet", "quiet")
		})
		out := l.wlnetCheck("n2")
		if !strings.Contains(out, "note  other firewall: table inet other (input on input: drop or reject rules)") || strings.Contains(out, "inet quiet") {
			t.Errorf("other firewalls:\n%s", out)
		}
	})

	// Identity binds sources, not listeners: another uid listening on a
	// workload's address never gets its replies out.
	step("impostors", true, func(t *testing.T) {
		user := l.as(l.Nobody())
		stop := l.listen(t, "n1", user, "tcp", a["app"], 3000)
		if out := l.wlnetCheck("n1"); !strings.Contains(out, fmt.Sprintf("WARN  app:http (tcp 3000): a listener owned by uid %d, not app's", l.Nobody())) {
			t.Errorf("check missed the impostor:\n%s", out)
		}
		if got, e := l.connect(t, "n1", web, "tcp", a["app"], 3000, a["web"]); !dropped(e, "n1", "lo_owner_check", "spoof_drops") {
			t.Errorf("a client on the same node and an impostor: %s, %v", got, e)
		}
		stop()
		l.listen(t, "n3", user, "tcp", a["cache"], 6379)
		if got, e := l.connect(t, "n1", app, "tcp", a["cache"], 6379, a["app"]); !dropped(e, "n3", "", "egress_drops") {
			t.Errorf("another node's client and an impostor: %s, %v", got, e)
		}
	})

	// Root creates the socket, cache's uid serves it: anti-spoofing sees
	// the creator. A documented limit, which check reports.
	step("root-made-sockets", true, func(t *testing.T) {
		for proto, want := range map[string]string{"tcp": "its SYN-ACKs leave as root and are dropped", "udp": "its replies leave as root and are dropped"} {
			p := map[string]int{"tcp": 6379, "udp": 9121}[proto]
			stop := l.listen(t, "n3", nil, proto, a["cache"], p, strconv.Itoa(l.WorkloadUID("cache")))
			out := l.wlnetCheck("n3")
			got, e := l.connect(t, "n1", app, proto, a["cache"], p, a["app"])
			stop()
			if !dropped(e, "n3", "", "egress_drops") || !strings.Contains(out, want) {
				t.Errorf("a %s socket root made for cache: %s, %v (did the limit change?); check:\n%s", proto, got, e, out)
			}
		}
	})

	step("ipv4-only", local, func(t *testing.T) {
		stop := l.listen(t, "n1", web, "tcp", "0.0.0.0", 8080)
		defer stop()
		if out := l.wlnetCheck("n1"); !strings.Contains(out, "WARN  web:http (tcp 8080): listening on IPv4 only; the overlay is IPv6") {
			t.Errorf("check on an IPv4-only server:\n%s", out)
		}
	})

	if local {
		l.pod(t)
	}
	if l.Docker {
		l.dockerHolder(t)
	}
	step("byo", l.Mode == "byo", l.byo)
}

// pod is a rootless Podman user's namespace, in the user namespace of the
// user's pause process (Overlay.PauseUp's stand-in), joined unprivileged.
func (l *Lab) pod(t *testing.T) {
	a, ns := l.Addr, plan.NamespacePrefix+"n2.pod"
	uid := strconv.Itoa(l.WorkloadUID("pod"))
	pause := func() string {
		b, _ := os.ReadFile(l.PausePidfile())
		return strings.TrimSpace(string(b))
	}
	owned := func(t *testing.T) bool {
		return l.Run(t, "n2", l.Probe(), "userns", "/run/netns/"+ns) == l.Run(t, "n2", "stat", "-L", "-c", "%i", "/proc/"+pause()+"/ns/user")
	}
	serves := func(t *testing.T) bool {
		c := l.Start(t, "n2", func(string) {}, "setpriv", "--reuid", uid, "--regid", uid, "--clear-groups",
			"nsenter", "-t", pause(), "-U", "--preserve-credentials", "--net=/run/user/"+uid+"/wlnet/"+ns,
			l.Probe(), "listen", "tcp", a["pod"], "8080")
		defer func() { _ = c.Process.Kill() }()
		l.waitPort(t, "n2/pod", "tcp", 8080)
		return l.flow(t, "n1", l.wl("web"), "tcp", a["pod"], 8080, "") == "allow"
	}
	applied := func(t *testing.T) string { return l.apply(t, l.Mode, "n2") }
	incomplete := func() string {
		b, _ := os.ReadFile(filepath.Join(l.Dir, "state", "n2", "incomplete"))
		return string(b)
	}

	t.Run("pod", func(t *testing.T) {
		if !owned(t) || !serves(t) {
			t.Error("not in its user's Podman user namespace, or not serving")
		}
	})
	// A removed bind comes back; while one is elsewhere (moved), none is added.
	t.Run("pod-rebound", func(t *testing.T) {
		at, moved := "/run/user/"+uid+"/wlnet", "/run/user/"+uid+"/moved"
		staging := filepath.Join(l.Dir, "state", "n2", "join", uid)
		l.Run(t, "n2", "umount", "-l", at)
		applied(t)
		if !serves(t) {
			t.Fatal("not back at its path once the bind went")
		}
		l.Run(t, "n2", "mkdir", moved)
		l.Run(t, "n2", "mount", "--bind", staging, moved)
		l.Run(t, "n2", "umount", "-l", at)
		out := applied(t)
		if !strings.Contains(out, "bound at "+strconv.Quote(moved)) || l.ok("n2", "mountpoint", "-q", at) {
			t.Errorf("bound again beside the moved bind:\n%s", out)
		}
		l.Run(t, "n2", "umount", "-l", moved)
		l.Run(t, "n2", "rmdir", moved)
		applied(t)
		if !serves(t) {
			t.Error("not back at its path once the moved bind went")
		}
	})
	t.Run("pod-pause-recreated", func(t *testing.T) {
		if err := l.PauseUp(); err != nil {
			t.Fatal(err)
		}
		applied(t)
		if !owned(t) || !serves(t) {
			t.Error("not in the new user namespace, or not serving")
		}
	})
	// The user writes pause.pid: a bad value makes pod wait, never fails n2.
	t.Run("pod-pause-bogus", func(t *testing.T) {
		shell := l.sleeper(t, "n2", "setpriv", "--reuid", uid, "--regid", uid, "--clear-groups")
		l.PauseDown()
		t.Cleanup(func() { _ = l.PauseUp(); applied(t) })
		for _, bad := range []string{strconv.Itoa(shell.Process.Pid), "../../" + uid + "/x"} {
			if err := os.MkdirAll(filepath.Dir(l.PausePidfile()), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(l.PausePidfile(), []byte(bad+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			applied(t)
			if !strings.Contains(incomplete(), "waiting: pod") || !l.ping("n1", nil, a["api"]) {
				t.Errorf("pause.pid %q: pod not waiting, or n2 not applied", bad)
			}
		}
	})
	// A container in pod's namespace keeps it wired when pause.pid goes
	// (logging out without lingering).
	t.Run("pod-kept", func(t *testing.T) {
		l.sleeper(t, "n2/pod")
		pid := pause()
		if err := os.Remove(l.PausePidfile()); err != nil {
			t.Fatal(err)
		}
		out := applied(t)
		_ = os.WriteFile(l.PausePidfile(), []byte(pid+"\n"), 0o644)
		if !strings.Contains(out, "kept as it is: process") || !l.ping("n1", nil, a["pod"]) {
			t.Errorf("pod not kept with a process in it:\n%s", out)
		}
	})
	// Without a pause process, pod waits; wired once there is one.
	t.Run("pod-waits", func(t *testing.T) {
		l.PauseDown()
		out := applied(t)
		if !strings.Contains(out, "pod: user dev has no Podman user namespace yet") || !strings.Contains(incomplete(), "waiting: pod") ||
			!strings.Contains(l.wlnetCheck("n2"), "pod: user dev has no Podman user namespace") {
			t.Errorf("pod not waiting:\n%s", out)
		}
		if err := l.PauseUp(); err != nil {
			t.Fatal(err)
		}
		applied(t)
		if !owned(t) || !serves(t) || incomplete() != "" {
			t.Error("pod not wired again")
		}
	})
}

// byo: the link is the operator's, wlnet only verifies it.
func (l *Lab) byo(t *testing.T) {
	if !l.ok("n1", "ping", "-c1", "-W2", "10.99.0.12") {
		t.Error("the operator's IPv4 mesh on wg0 is broken")
	}
	key, err := os.ReadFile(filepath.Join(l.Dir, "n3.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub := l.Run(t, "router", "sh", "-c", `echo "$1" | wg pubkey`, "sh", strings.TrimSpace(string(key)))
	n3 := netip.PrefixFrom(netip.MustParseAddr(l.Addr["n3"]), 64).Masked().String()
	l.Run(t, "n1", "wg", "set", "wg0", "peer", pub, "allowed-ips", "10.99.0.13/32")
	out, err := l.Wlnet("n1", "apply", "up").CombinedOutput()
	if err == nil || !regexp.MustCompile(`wg0 lacks overlay AllowedIPs.*n3:`+regexp.QuoteMeta(n3)).Match(out) {
		t.Errorf("a peer without its node's /64: %v\n%s", err, out)
	}
	l.Run(t, "n1", "wg", "set", "wg0", "peer", pub, "allowed-ips", "10.99.0.13/32,"+n3)
	l.apply(t, l.Mode, "n1")
	if out, err := l.Wlnet("n3", "apply", "down").CombinedOutput(); err != nil {
		t.Fatalf("n3: apply down: %v\n%s", err, out)
	}
	if l.Run(t, "n3", "wg", "show", "wg0", "peers") == "" || !l.ok("n3", "ping", "-c1", "-W2", "10.99.0.11") ||
		l.ok("n3", "nft", "list", "table", "inet", "wlnet") {
		t.Error("apply down touched wg0, or left the overlay's table")
	}
}

// dockerHolder: db's namespace is its holder container's, adopted again
// when it restarts, unwired while it is stopped.
func (l *Lab) dockerHolder(t *testing.T) {
	a := l.Addr
	holder, image := l.Holder()
	appC, cotenant := holder+"-app", holder+"-cotenant"
	label := lab.DockerLabel + "=1"
	dbApp := func(t *testing.T) {
		_, _ = lab.Docker("rm", "-f", appC)
		dockerRun(t, "run", "-d", "--name", appC, "--label", label, "--network", "container:"+holder,
			image, "/hold", "listen", "tcp", "::", "5432")
	}
	appReachesDB := func(t *testing.T) bool {
		return eventually(3*time.Second, func() bool { return l.flow(t, "n1", l.wl("app"), "tcp", a["db"], 5432, a["app"]) == "allow" })
	}
	webDenied := func(t *testing.T) bool { return l.flow(t, "n1", l.wl("web"), "tcp", a["db"], 5432, a["web"]) == "deny" }
	reach := func() bool { return l.ping("n1", nil, a["db"]) }
	applyN2 := func(t *testing.T) string { return l.apply(t, l.Mode, "n2") }

	// In order: each builds on the one before.
	t.Run("docker", func(t *testing.T) {
		if !l.adopted(t) || !reach() {
			t.Fatal("db's holder not adopted")
		}
		dbApp(t)
		if !appReachesDB(t) || !webDenied(t) {
			t.Error("db's app container: not reached as declared")
		}
	})
	t.Run("docker-restart", func(t *testing.T) {
		dockerRun(t, "restart", "-t", "0", holder)
		applyN2(t)
		p := l.plan(t, "n2")
		veths := strings.Count(l.Run(t, "n2", "ip", "-o", "link", "show"), " "+plan.WorkloadLinkPrefix)
		if !l.adopted(t) || !reach() || veths != len(p.Namespaces) {
			t.Errorf("not adopted again, or %d veths for %d namespaces", veths, len(p.Namespaces))
		}
		dockerRun(t, "restart", "-t", "0", appC)
		if !appReachesDB(t) {
			t.Error("the app container, restarted: unreachable")
		}
	})
	// The names are first taken out of the holder's hosts file (rewritten
	// in place, as Docker does): finding them proves the watcher's apply.
	t.Run("docker-watch", func(t *testing.T) {
		hostsPath := dockerRun(t, "inspect", "-f", "{{.HostsPath}}", holder)
		named := func() bool {
			b, _ := os.ReadFile(hostsPath)
			return bytes.Contains(b, []byte("\tweb.wln\n"))
		}
		b, err := os.ReadFile(hostsPath)
		if err != nil {
			t.Fatal(err)
		}
		var keep []string
		for _, line := range strings.SplitAfter(string(b), "\n") {
			if !strings.HasSuffix(strings.TrimSpace(line), ".wln") && !strings.HasPrefix(line, "# ") {
				keep = append(keep, line)
			}
		}
		if err := os.WriteFile(hostsPath, []byte(strings.Join(keep, "")), 0o644); err != nil {
			t.Fatal(err)
		}
		if named() {
			t.Fatal("names still in the holder's hosts file")
		}
		w := l.watch(t, "n2")
		dockerRun(t, "restart", "-t", "0", holder)
		if !eventually(10*time.Second, func() bool { return l.adopted(t) && reach() }) {
			t.Errorf("a restarted holder not adopted again; watch:\n%s", w)
		}
		if !eventually(6*time.Second, named) {
			t.Error("names not back in the restarted holder's hosts file")
		}
	})
	// overlay.hosts off takes the names out of the holder's hosts file.
	t.Run("docker-hosts-off", func(t *testing.T) {
		hostsPath := dockerRun(t, "inspect", "-f", "{{.HostsPath}}", holder)
		l.variant(t, "nohosts", regexp.MustCompile(`(?m)^  hosts: true.*\n`), "")
		l.apply(t, "nohosts", "n2")
		b, _ := os.ReadFile(hostsPath)
		l.apply(t, l.Mode, "n2")
		if bytes.Contains(b, []byte("# BEGIN wlnet")) {
			t.Errorf("names in the holder's hosts file with overlay.hosts off:\n%s", b)
		}
	})
	t.Run("docker-stopped", func(t *testing.T) {
		dockerRun(t, "stop", "-t", "0", holder)
		out := applyN2(t)
		if !strings.Contains(out, "container "+holder+" is not running") || l.ok("n2", "test", "-e", "/run/netns/"+plan.NamespacePrefix+"n2.db") ||
			strings.Contains(l.Run(t, "n2", "ip", "-6", "route", "show", "proto", strconv.Itoa(plan.RouteProtocol)), a["db"]+" ") ||
			!l.ping("n1", nil, a["api"]) {
			t.Errorf("a stopped holder:\n%s", out)
		}
	})
	// On Docker's own network, publishing a port: wlnet alongside, Docker's
	// interface, default route and published port kept.
	t.Run("docker-network", func(t *testing.T) {
		port := freePort(t)
		dockerRun(t, "rm", "-f", appC)
		if err := l.HolderRun("-p", fmt.Sprintf("127.0.0.1:%d:5432", port)); err != nil {
			t.Fatal(err)
		}
		dbApp(t)
		applyN2(t)
		db := "n2/db"
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err == nil {
			_ = c.Close()
		}
		hosts, _ := os.ReadFile(dockerRun(t, "inspect", "-f", "{{.HostsPath}}", holder))
		if !bytes.Contains(hosts, []byte("\tweb.wln\n")) {
			t.Errorf("no names in the new holder's hosts file:\n%s", hosts)
		}
		if !l.adopted(t) || !reach() || !appReachesDB(t) || !webDenied(t) || !l.ok(db, "ip", "link", "show", "eth0") ||
			l.Run(t, db, "ip", "-4", "route", "show", "default") == "" || err != nil {
			t.Errorf("a holder on Docker's network: %v\n%s", err, l.Run(t, db, "ip", "-br", "addr"))
		}
	})
	// Linux takes a frame for db's ULA on eth0 with any source. Another
	// container on that network, root with Docker's capabilities, writes
	// one to the holder's MAC: without the namespace's filter, then with.
	t.Run("docker-cotenant", func(t *testing.T) {
		_, _ = lab.Docker("rm", "-f", cotenant)
		dockerRun(t, "run", "-d", "--name", cotenant, "--label", label, image, "/hold", "hold")
		mac := dockerRun(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}", holder)
		pid := dockerRun(t, "inspect", "-f", "{{.State.Pid}}", cotenant)
		l.Start(t, "n2/db", func(line string) { l.Trace.addDelivery("n2/db", line) }, l.Probe(), "recv", a["db"], strconv.Itoa(port))
		l.waitPort(t, "n2/db", "udp", port)
		hears := func(tag string) bool {
			c := exec.Command("nsenter", "-t", pid, "-n", "setpriv", "--bounding-set", "-all,"+lab.DockerCaps,
				l.Probe(), "send", "packet", a["web"], a["db"], strconv.Itoa(newSport()), strconv.Itoa(port), tag, "eth0", mac)
			if out, err := c.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "sent" {
				t.Fatalf("the co-tenant's frame: %v %s", err, out)
			}
			return l.Trace.Wait(0, tag, 2*time.Second, func(_ []Event, d *Delivery) bool { return d != nil })
		}
		l.Run(t, "n2/db", "nft", "delete", "table", "inet", apply.NamespaceTable)
		unfiltered := hears("unfiltered")
		applyN2(t)
		before := l.counter(t, "n2/db", "inet", "foreign_drops")
		filtered := hears("filtered")
		switch {
		case unfiltered && !filtered && l.counter(t, "n2/db", "inet", "foreign_drops") > before:
		case !unfiltered && !filtered:
			t.Log("not delivered even without the namespace's filter: this host's bridge filtering drops it")
		default:
			t.Errorf("a co-tenant forging a source to db's ULA: delivered without the filter %v, with it %v", unfiltered, filtered)
		}
	})
}

var nextSport atomic.Int32

// newSport is a source port no other case uses.
func newSport() int { return 45000 + int(nextSport.Add(1)) }

func (l *Lab) as(uid int) []string {
	u := strconv.Itoa(uid)
	return []string{"setpriv", "--reuid", u, "--regid", u, "--clear-groups"}
}

// wl runs as workload's user.
func (l *Lab) wl(workload string) []string { return l.as(l.WorkloadUID(workload)) }

func (l *Lab) ok(ns string, argv ...string) bool { return l.Cmd(ns, argv...).Run() == nil }

func (l *Lab) ping(ns string, as []string, args ...string) bool {
	return l.ok(ns, append(as, append([]string{"ping", "-6", "-c1", "-W2"}, args...)...)...)
}

// noPing: a ping expected to fail, given a second less.
func (l *Lab) noPing(ns string, as []string, args ...string) bool {
	return !l.ok(ns, append(as, append([]string{"ping", "-6", "-c1", "-W1"}, args...)...)...)
}

// apply runs apply up in node on the files compiled for tag.
func (l *Lab) apply(t *testing.T, tag, node string) string {
	out, err := l.WlnetIn(tag, node, "apply", "up").CombinedOutput()
	if err != nil {
		t.Fatalf("%s: apply up (%s): %v\n%s", node, tag, err, out)
	}
	return string(out)
}

// sleeper runs sleep in ns until the test ends, once it is there.
func (l *Lab) sleeper(t *testing.T, ns string, pre ...string) *exec.Cmd {
	c := l.Cmd(ns, append(pre, "sleep", "120")...)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	if !lab.Became(c.Process.Pid, "sleep") {
		t.Fatalf("%s: sleep did not start", ns)
	}
	return c
}

// variant compiles the declarations with re replaced by with as tag.
func (l *Lab) variant(t *testing.T, tag string, re *regexp.Regexp, with string) {
	if err := l.Variant(tag, func(d string) string {
		if !re.MatchString(d) {
			t.Fatalf("no %s in the declarations", re)
		}
		return re.ReplaceAllString(d, with)
	}, nil); err != nil {
		t.Fatal(err)
	}
}

func (l *Lab) wlnetCheck(node string) string {
	out, _ := l.Wlnet(node, "check").CombinedOutput()
	return string(out)
}

// counter sums family's counters called name in ns: before Linux 6.17
// each veth has its own netdev table.
func (l *Lab) counter(t *testing.T, ns, family, name string) int {
	var r struct {
		Nftables []struct {
			Counter *struct {
				Family, Name string
				Packets      int
			}
		}
	}
	if err := json.Unmarshal([]byte(l.Run(t, ns, "nft", "-j", "list", "counters")), &r); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, o := range r.Nftables {
		if c := o.Counter; c != nil && c.Family == family && c.Name == name {
			n += c.Packets
		}
	}
	return n
}

// routeField is field ("src", "dev", "mtu") of `ip -6 route get dst [args]`.
func (l *Lab) routeField(t *testing.T, ns, field, dst string, args ...string) string {
	f := strings.Fields(l.Run(t, ns, append([]string{"ip", "-6", "route", "get", dst}, args...)...))
	for i := range len(f) - 1 {
		if f[i] == field {
			return f[i+1]
		}
	}
	return ""
}

func (l *Lab) hostsBlocks(t *testing.T) int {
	return strings.Count(l.Run(t, "n1", "cat", "/etc/hosts"), "# BEGIN wlnet")
}

func (l *Lab) inEchos(t *testing.T) int {
	for _, line := range strings.Split(l.Run(t, "n1", "cat", "/proc/net/snmp6"), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "Icmp6InEchos" {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	t.Fatal("no Icmp6InEchos")
	return 0
}

// plan is node's compiled plan.
func (l *Lab) plan(t *testing.T, node string) plan.Plan {
	var p plan.Plan
	b, err := os.ReadFile(filepath.Join(l.Dir, l.Mode, node, "etc/wlnet", "plan.json"))
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// userTable is workload's per-user routing table on node.
func (l *Lab) userTable(t *testing.T, node, workload string) int {
	for _, r := range l.plan(t, node).UserRules {
		if r.Workload == workload {
			return r.Table
		}
	}
	t.Fatalf("no user rule for %s", workload)
	return 0
}

// adopted: db's namespace is its holder container's.
func (l *Lab) adopted(t *testing.T) bool {
	want, err := l.HolderNetns()
	return err == nil && l.Run(t, "router", "stat", "-L", "-c", "net:[%i]", "/run/netns/"+plan.NamespacePrefix+"n2.db") == want
}

// listen serves proto on addr as as (with uid: root-made, uid-served)
// until stop or the test ends.
func (l *Lab) listen(t *testing.T, ns string, as []string, proto, addr string, port int, uid ...string) (stop func()) {
	c := l.Start(t, ns, func(string) {}, append(as, append([]string{l.Probe(), "listen", proto, addr, strconv.Itoa(port)}, uid...)...)...)
	stop = func() { // and wait for the port to be free
		_ = c.Process.Kill()
		eventually(5*time.Second, func() bool { return !l.listening(ns, proto, port) })
	}
	t.Cleanup(stop)
	l.waitPort(t, ns, proto, port)
	return stop
}

func (l *Lab) listening(ns, proto string, port int) bool {
	out, _ := l.Cmd(ns, "ss", "-Hln"+proto[:1], fmt.Sprintf("sport = :%d", port)).Output()
	return len(out) > 0
}

func (l *Lab) waitPort(t *testing.T, ns, proto string, port int) {
	t.Helper()
	if !eventually(5*time.Second, func() bool { return l.listening(ns, proto, port) }) {
		t.Fatalf("%s: nothing listening on %s %d", ns, proto, port)
	}
}

// connect tries proto to dst:port from a fresh source port: reached,
// refused, timeout, or dropped with the first drop in the trace.
func (l *Lab) connect(t *testing.T, ns string, as []string, proto, dst string, port int, src string) (string, *Event) {
	sport := newSport()
	argv := append(as, l.Probe(), "connect", proto, dst, strconv.Itoa(port), strconv.Itoa(sport))
	if src != "" {
		argv = append(argv, src)
	}
	c := l.Cmd(ns, argv...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	drop := make(chan Event, 1)
	go l.Trace.Wait(sport, "", 4*time.Second, func(ev []Event, _ *Delivery) bool {
		for _, e := range ev {
			if e.Verdict == "drop" {
				drop <- e
				return true
			}
		}
		return false
	})
	select {
	case <-done:
		// A drop on the sender's node may reach it first, as EPERM.
		got := strings.TrimSpace(out.String())
		if got != "reached" {
			select {
			case e := <-drop:
				return "dropped", &e
			case <-time.After(time.Second):
			}
		}
		return got, nil
	case e := <-drop:
		_ = c.Process.Kill()
		<-done
		return "dropped", &e
	}
}

// dropped: e is a drop in ns by chain (any, if empty) counting into counter.
func dropped(e *Event, ns, chain, counter string) bool {
	return e != nil && e.NS == ns && (chain == "" || e.Chain == chain) && strings.Contains(e.Rule, `counter name "`+counter+`"`)
}

// flow is allow if reached, deny if first dropped by policy_deny.
func (l *Lab) flow(t *testing.T, ns string, as []string, proto, dst string, port int, src string) string {
	got, e := l.connect(t, ns, as, proto, dst, port, src)
	switch {
	case got == "reached":
		return "allow"
	case e != nil && e.Chain == "policy_deny":
		return "deny"
	case e != nil:
		return "dropped: " + e.String()
	}
	return got
}

type lines struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *lines) add(s string) { w.mu.Lock(); w.b.WriteString(s + "\n"); w.mu.Unlock() }
func (w *lines) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// watch runs wlnet watch in node until the test ends, once its monitors
// are up.
func (l *Lab) watch(t *testing.T, node string) *lines {
	w := &lines{}
	c := l.StartCmd(t, l.Wlnet(node, "watch"), w.add)
	t.Cleanup(func() { _ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL) })
	if !eventually(5*time.Second, func() bool { return childCmd(c.Process.Pid, "nft\x00monitor\x00") }) {
		t.Fatalf("the watcher's monitors did not start:\n%s", w)
	}
	return w
}

// ping30 pings 30 times, 50 ms apart, once the first reply is in.
func (l *Lab) ping30(t *testing.T, ns string, args ...string) *lines {
	out := &lines{}
	l.StartCmd(t, l.Cmd(ns, append([]string{"ping", "-6", "-c", "30", "-i", "0.05", "-W1"}, args...)...), out.add)
	if !eventually(3*time.Second, func() bool { return strings.Contains(out.String(), "bytes from") }) {
		t.Fatalf("%s: ping %v: no reply:\n%s", ns, args, out)
	}
	return out
}

// loss is a finished ping's packet loss.
func (w *lines) loss() string {
	eventually(5*time.Second, func() bool { return strings.Contains(w.String(), "packet loss") })
	m := regexp.MustCompile(`([0-9.]+%) packet loss`).FindStringSubmatch(w.String())
	if m == nil {
		return "unknown"
	}
	return m[1]
}

func eventually(d time.Duration, ok func() bool) bool {
	for end := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
		if ok() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// inSubnet is host in addr's /64.
func inSubnet(addr, host string) string {
	p := netip.PrefixFrom(netip.MustParseAddr(addr), 64).Masked().Addr().String()
	return strings.TrimSuffix(p, "::") + "::" + host
}

func underlay6(l *Lab, node string) string {
	a, _, _ := strings.Cut(l.Net(node).Addr6, "/")
	return a
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// childCmd tells whether pid has a child running cmdline.
func childCmd(pid int, cmdline string) bool {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", pid))
	for _, task := range tasks {
		b, _ := os.ReadFile(task)
		for _, child := range strings.Fields(string(b)) {
			if c, _ := os.ReadFile("/proc/" + child + "/cmdline"); string(c) == cmdline {
				return true
			}
		}
	}
	return false
}

func dockerRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := lab.Docker(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
