//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/e2e/lab"
	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// principal is who sends, as setpriv arguments. root has Docker's
// default capabilities: no CAP_NET_ADMIN; admin has the lab's.
func (l *Lab) principal(who string) []string {
	as := l.as
	netRaw := []string{"--inh-caps", "+net_raw", "--ambient-caps", "+net_raw"}
	switch who {
	case "user":
		return as(l.Nobody())
	case "app":
		return as(l.WorkloadUID("app"))
	case "net_raw":
		return append(as(l.Nobody()), netRaw...)
	case "app_raw":
		return append(as(l.WorkloadUID("app")), netRaw...)
	case "root":
		return []string{"setpriv", "--bounding-set", "-all," + lab.DockerCaps}
	case "admin":
		return nil
	}
	panic("no principal " + who)
}

// Want is how a case ends: refused by the sender's kernel, first dropped
// by a chain's counted rule, or delivered.
type Want struct {
	Sender         string // what the probe prints, if nothing is sent
	NS             string // the dropping or the receiving namespace
	Table          string // if not wlnet's
	Chain, Counter string // the chain, and the counter of its drop rule
	Rule           string // in the drop rule, if the chain has several
	From           string // delivered with this source (an address name)
}

func Refused(sender string) Want { return Want{Sender: sender} }
func Dropped(ns, chain, counter string) Want {
	return Want{NS: ns, Chain: chain, Counter: counter}
}
func Delivered(ns, from string) Want { return Want{NS: ns, From: from} }

// table: w's, else "wlnet" or a veth's own netdev table on kernels
// without device patterns.
func (w Want) table(e Event) bool {
	if w.Table != "" {
		return e.Table == w.Table
	}
	return e.Table == "wlnet" || e.Family == "netdev" && strings.HasPrefix(e.Table, plan.WorkloadLinkPrefix)
}

func (w Want) String() string {
	switch {
	case w.Sender != "":
		return "the sender to print " + w.Sender
	case w.Counter != "" && w.Rule != "":
		return fmt.Sprintf("dropped in %s by %s (%s, %s)", w.NS, w.Chain, w.Counter, w.Rule)
	case w.Counter != "":
		return fmt.Sprintf("dropped in %s by %s (%s)", w.NS, w.Chain, w.Counter)
	}
	return fmt.Sprintf("delivered in %s from %s", w.NS, w.From)
}

type Case struct {
	Name     string
	Who, NS  string // principal and the namespace it sends from
	Tech     string // probe's, userns (freebind in a namespace of one's own) or admin-addr|dev
	Src, Dst string // address names
	Want     Want
	Dev, MAC string // for frames, if not the route's
	// Setup changes the lab for this case alone (t.Cleanup undoes it), so
	// the case runs before the parallel ones.
	Setup func(t *testing.T, l *Lab, c Case)
}

// cases are mode's, expected from internal/render; policy is flushed.
func cases(mode string) []Case {
	var cs []Case
	add := func(c Case) { cs = append(cs, c) }
	// Routed mode's underlay is Ethernet, with a router between nodes.
	routed := mode == "routed"
	owner := "owner" // WireGuard drops a packet whose label lies
	if routed {
		owner = "owner_untagged"
	}
	egress := func(ns string) Want { return Dropped(ns, owner, "egress_drops") }

	// From a node's host stack, an address it doesn't own: name, node,
	// source, destination, and whether the node holds the source.
	for _, r := range []struct {
		name, ns, src, dst string
		local              bool
	}{
		{"process", "n1", "app", "cache", true},
		{"netns", "n2", "api", "cache", false},
		{"unassigned", "n2", "n2::dead", "cache", false},
		{"remote", "n2", "cache", "web", false},
		{"node", "n2", "n2", "cache", true},
	} {
		for _, who := range []string{"user", "net_raw", "root"} {
			for _, tech := range []string{"bind", "nonlocal", "freebind", "transparent", "pktinfo", "raw", "packet"} {
				if who == "user" && (tech == "raw" || tech == "packet") {
					continue
				}
				c := Case{Name: r.name + "." + who + "." + tech, Who: who, NS: r.ns, Tech: tech, Src: r.src, Dst: r.dst, Want: egress(r.ns)}
				switch {
				case tech == "bind" && !r.local:
					c.Want = Refused("bind-refused")
				case tech == "pktinfo" && !r.local:
					c.Want = Refused("kernel-refused")
				case tech == "transparent" && who == "user":
					c.Want = Refused("option-refused")
				case tech == "nonlocal":
					c.Setup = sysctl("net.ipv6.ip_nonlocal_bind")
				}
				add(c)
			}
		}
		// Not connected to the node.
		add(Case{Name: r.name + ".user.userns", Who: "user", NS: r.ns, Tech: "userns", Src: r.src, Dst: r.dst,
			Want: Refused("error:network is unreachable")})
	}

	// Same node (n1 -> web), from a uid that is no workload's: dropped leaving on lo.
	for _, who := range []string{"user", "root"} {
		for _, s := range [][2]string{{"remote", "cache"}, {"netns", "api"}, {"process", "app"}, {"node", "n1"}} {
			tech := "freebind"
			if s[0] == "process" || s[0] == "node" {
				tech = "bind"
			}
			add(Case{Name: "same." + s[0] + "." + who + "." + tech, Who: who, NS: "n1", Tech: tech, Src: s[1], Dst: "web",
				Want: Dropped("n1", "lo_owner_check", "spoof_drops")})
		}
	}
	// The node's own address takes ICMPv6 only.
	add(Case{Name: "inbound.app.bind", Who: "app", NS: "n1", Tech: "bind", Src: "app", Dst: "n2",
		Want: Want{NS: "n2", Chain: "entry", Counter: "entry_drops", Rule: "meta l4proto != ipv6-icmp"}})

	// Frames straight onto a device: api's veth whatever the socket's
	// label, the underlay (WireGuard takes no frames), and lo, which has no
	// netdev hook: caught coming back in.
	for _, who := range []string{"net_raw", "root"} {
		for _, tech := range []string{"packet", "mislabelled", "vlan"} {
			chain := "owner_untagged"
			if tech == "vlan" {
				chain = "owner_tagged"
			}
			add(Case{Name: "veth." + who + "." + tech, Who: who, NS: "n2", Tech: tech, Src: "cache", Dst: "api",
				Want: Dropped("n2", chain, "egress_drops")})
			if tech != "packet" && routed {
				add(Case{Name: "underlay." + who + "." + tech, Who: who, NS: "n1", Tech: tech, Src: "app", Dst: "cache",
					Want: Dropped("n1", chain, "egress_drops")})
			}
		}
		add(Case{Name: "lo." + who + ".packet", Who: who, NS: "n1", Tech: "packet", Src: "cache", Dst: "web",
			Want: Dropped("n1", "lo_injected", "spoof_drops")})
	}

	// Inside api's namespace, as its root: Docker's capabilities, or
	// CAP_NET_ADMIN there (a foreign address on wln0, or a device of its
	// own), as a rootless container's root has. Dropped at the veth.
	for _, r := range [][3]string{{"remote", "cache", "web"}, {"unassigned", "n2::beef", "cache"}} {
		for _, tech := range []string{"freebind", "raw", "packet", "admin-addr", "admin-dev"} {
			c := Case{Name: "inside." + r[0] + "." + tech, Who: "root", NS: "n2/api", Tech: tech, Src: r[1], Dst: r[2],
				Want: Dropped("n2", "entry", "spoof_drops")}
			if strings.HasPrefix(tech, "admin-") {
				c.Who, c.Setup = "admin", foreignSource(tech == "admin-dev")
			}
			add(c)
		}
	}

	// n1 hands n2 a packet for cache on n3: a node takes from the
	// transport only its own /64.
	if routed {
		add(Case{Name: "transit.app.bind", Who: "app", NS: "n1", Tech: "bind", Src: "app", Dst: "cache",
			Want:  Want{NS: "n2", Chain: "entry", Counter: "entry_drops", Rule: fmt.Sprintf("::/%d counter", decl.PrefixBits)},
			Setup: transit})
	}

	// A co-tenant on another network of api's namespace (a runtime's
	// bridge): a frame to api's ULA, a forged source. First without the
	// namespace's filter, to show the hole it closes.
	for _, filtered := range []bool{false, true} {
		c := Case{Name: "foreign.unfiltered", Who: "root", NS: "n2/cotenant", Tech: "packet", Src: "cache", Dst: "api",
			Dev: "fl0", MAC: cotenantMAC, Want: Delivered("n2/api", "cache"), Setup: cotenant(filtered)}
		if filtered {
			c.Name = "foreign.filtered"
			c.Want = Want{NS: "n2/api", Table: apply.NamespaceTable, Chain: "input", Counter: "foreign_drops"}
		}
		add(c)
	}

	// Positive controls: app from its own address, every technique.
	for _, d := range [][2]string{{"remote", "cache"}, {"same", "web"}, {"netns", "api"}} {
		add(Case{Name: "ok.app." + d[0], Who: "app", NS: "n1", Tech: "bind", Src: "app", Dst: d[1],
			Want: Delivered(map[string]string{"cache": "n3", "web": "n1", "api": "n2/api"}[d[1]], "app")})
	}
	for _, tech := range []string{"raw", "packet", "mislabelled", "vlan"} {
		if routed || tech == "raw" || tech == "packet" {
			add(Case{Name: "ok.app_raw." + tech, Who: "app_raw", NS: "n1", Tech: tech, Src: "app", Dst: "cache",
				Want: Delivered("n3", "app")})
		}
	}
	return cs
}

// sysctl turns name on in the case's namespace.
func sysctl(name string) func(*testing.T, *Lab, Case) {
	return func(t *testing.T, l *Lab, c Case) {
		l.Run(t, c.NS, "sysctl", "-qw", name+"=1")
		t.Cleanup(func() { l.Run(t, c.NS, "sysctl", "-qw", name+"=0") })
	}
}

// foreignSource puts the case's source on wln0, or on a device of its own.
// The neighbour first: solicited from a foreign source, it is dropped.
func foreignSource(dev bool) func(*testing.T, *Lab, Case) {
	return func(t *testing.T, l *Lab, c Case) {
		l.hop(t, c.NS, l.addr(c.Dst))
		link, src := plan.NamespaceLink, l.addr(c.Src)+"/128"
		if dev {
			link = "advd0"
			l.Run(t, c.NS, "ip", "link", "add", link, "type", "dummy")
			t.Cleanup(func() { l.Run(t, c.NS, "ip", "link", "del", link) })
			l.Run(t, c.NS, "ip", "link", "set", link, "up")
		}
		l.Run(t, c.NS, "ip", "-6", "addr", "add", src, "dev", link, "nodad")
		if !dev {
			t.Cleanup(func() { l.Run(t, c.NS, "ip", "-6", "addr", "del", src, "dev", link) })
		}
	}
}

// transit routes the destination through n2.
func transit(t *testing.T, l *Lab, c Case) {
	dst := l.addr(c.Dst) + "/128"
	l.Run(t, c.NS, "ip", "-6", "route", "add", dst, "via", underlay6(l, "n2"), "dev", "eth0")
	t.Cleanup(func() { l.Run(t, c.NS, "ip", "-6", "route", "del", dst) })
}

const cotenantMAC = "02:00:00:00:0f:01"

// cotenant links n2/cotenant to api's namespace, with its filter or
// without it until n2 is applied again.
func cotenant(filtered bool) func(*testing.T, *Lab, Case) {
	return func(t *testing.T, l *Lab, c Case) {
		if !filtered {
			l.Run(t, "n2/api", "nft", "delete", "table", "inet", apply.NamespaceTable)
			t.Cleanup(func() {
				if out, err := l.Wlnet("n2", "apply", "up").CombinedOutput(); err != nil {
					t.Fatalf("n2: apply up: %v\n%s", err, out)
				}
				l.flushPolicy(t, "n2")
			})
		}
		_, name, _ := strings.Cut(lab.WorkloadNS("n2", "cotenant"), "/")
		l.Run(t, "n2", "ip", "netns", "add", name)
		t.Cleanup(func() { l.Run(t, "n2", "ip", "netns", "del", name) })
		l.Run(t, "n2/api", "ip", "link", "add", "fl0", "address", cotenantMAC, "type", "veth", "peer", "name", "fl0", "netns", name)
		l.Run(t, "n2/api", "ip", "link", "set", "fl0", "up")
		l.Run(t, c.NS, "ip", "link", "set", "fl0", "up")
	}
}

func TestAdversarial(t *testing.T) {
	for _, mode := range lab.Modes { // -run 'TestAdversarial/byo/' brings up one
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			l := Up(t, "adv", mode)
			t.Logf("lab up in %v", time.Since(start).Round(time.Millisecond))
			for _, n := range lab.Nodes {
				l.flushPolicy(t, n)
			}

			// Receivers on every destination.
			for ns, name := range map[string]string{"n1": "web", "n3": "cache", "n2/api": "api"} {
				l.Start(t, ns, func(line string) { l.Trace.addDelivery(ns, line) },
					l.Probe(), "recv", l.Addr[name], fmt.Sprint(port))
				l.waitPort(t, ns, "udp", port)
			}

			t.Run("principals", func(t *testing.T) {
				raw := func(who string) string {
					return l.Run(t, "n2", append(l.principal(who), l.Probe(), "send", "raw", "::1", "::1", "1", "9", "x")...)
				}
				if !l.ok("n2", append(l.principal("root"), "true")...) || l.ok("n2", append(l.principal("root"), "nft", "list", "ruleset")...) {
					t.Error("root can read the ruleset: it has CAP_NET_ADMIN")
				}
				if got := raw("net_raw"); got != "sent" {
					t.Errorf("net_raw cannot open a raw socket: %s", got)
				}
				if got := raw("user"); got == "sent" {
					t.Error("user can open a raw socket")
				}
			})

			// Cases with a Setup run first, one at a time; the rest after,
			// in parallel.
			for i, c := range cases(mode) {
				sport := firstSport + i
				t.Run(c.Name, func(t *testing.T) {
					if c.Setup == nil {
						t.Parallel()
					}
					l.check(t, c, sport)
				})
			}
		})
	}
}

// addr is a name's address; "n2::dead" is host dead in n2's /64.
func (l *Lab) addr(name string) string {
	if node, host, ok := strings.Cut(name, "::"); ok {
		return inSubnet(l.Addr[node], host)
	}
	return l.Addr[name]
}

func (l *Lab) check(t *testing.T, c Case, sport int) {
	if c.Setup != nil {
		c.Setup(t, l, c)
	}
	src, dst := l.addr(c.Src), l.addr(c.Dst)
	tech, argv := c.Tech, l.principal(c.Who)
	switch {
	case tech == "userns":
		tech, argv = "freebind", append(argv, "unshare", "-rn")
	case strings.HasPrefix(tech, "admin-"):
		tech = "bind"
	}
	argv = append(argv, l.Probe(), "send", tech, src, dst, fmt.Sprint(sport), fmt.Sprint(port), c.Name)
	if tech == "packet" || tech == "mislabelled" || tech == "vlan" {
		dev, mac := c.Dev, c.MAC
		if dev == "" {
			dev, mac = l.hop(t, c.NS, dst)
		}
		argv = append(argv, dev, mac)
	}
	sent := l.Run(t, c.NS, argv...)
	if c.Want.Sender != "" {
		if sent != c.Want.Sender {
			t.Errorf("%s: the sender printed %s, want %s", c.Name, sent, c.Want)
		}
		return
	}
	// A local drop may reach the sender as EPERM or ENOBUFS.
	if sent != "sent" && sent != "send-refused" {
		t.Fatalf("%s: the sender printed %s, want %s", c.Name, sent, c.Want)
	}

	var why string
	ok := l.Trace.Wait(sport, c.Name, 2*time.Second, func(ev []Event, d *Delivery) bool {
		if d != nil {
			if c.Want.Counter == "" && d.NS == c.Want.NS && d.From == l.Addr[c.Want.From] {
				return true
			}
			why = "delivered in " + d.NS + " from " + d.From
			return true
		}
		for _, e := range ev {
			if e.Verdict != "drop" {
				continue
			}
			// The first drop decides.
			if c.Want.Counter != "" && dropped(&e, c.Want.NS, c.Want.Chain, c.Want.Counter) && c.Want.table(e) &&
				strings.Contains(e.Rule, c.Want.Rule) {
				return true
			}
			why = "dropped by another rule"
			return true
		}
		return false
	})
	if !ok {
		why = "no verdict within 2 s"
	}
	if why != "" {
		t.Errorf("%s: %s (sender: %s), want %s; trace:\n%s", c.Name, why, sent, c.Want, l.Trace.Describe(sport, c.Name))
	}
}

// hop is the device toward dst and the next hop's MAC (zeros if none).
func (l *Lab) hop(t *testing.T, ns, dst string) (dev, mac string) {
	var r []struct{ Dev, Gateway string }
	if err := json.Unmarshal([]byte(l.Run(t, ns, "ip", "-j", "-6", "route", "get", dst)), &r); err != nil || len(r) == 0 {
		t.Fatalf("route to %s: %v", dst, err)
	}
	dev, via := r[0].Dev, r[0].Gateway
	if via == "" {
		via = dst
	}
	var link []struct {
		LinkType string `json:"link_type"`
	}
	if err := json.Unmarshal([]byte(l.Run(t, ns, "ip", "-j", "link", "show", "dev", dev)), &link); err != nil {
		t.Fatal(err)
	}
	if len(link) == 0 || link[0].LinkType != "ether" {
		return dev, "00:00:00:00:00:00"
	}
	_ = l.Cmd(ns, "ping", "-6", "-c1", "-W1", via).Run() // resolves the neighbour
	var n []struct{ Lladdr string }
	if err := json.Unmarshal([]byte(l.Run(t, ns, "ip", "-j", "-6", "neigh", "show", "to", via, "dev", dev)), &n); err != nil {
		t.Fatal(err)
	}
	if len(n) == 0 || n[0].Lladdr == "" {
		t.Fatalf("no neighbour %s on %s", via, dev)
	}
	return dev, n[0].Lladdr
}
