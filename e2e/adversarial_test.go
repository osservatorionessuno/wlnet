//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/e2e/lab"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// principal is who sends, as setpriv arguments. root has Docker's
// default capabilities: no CAP_NET_ADMIN.
func (l *Lab) principal(who string) []string {
	as := func(uid int) []string {
		u := strconv.Itoa(uid)
		return []string{"setpriv", "--reuid", u, "--regid", u, "--clear-groups"}
	}
	switch who {
	case "user":
		return as(l.Nobody())
	case "app":
		return as(l.WorkloadUID("app"))
	case "net_raw":
		return append(as(l.Nobody()), "--inh-caps", "+net_raw", "--ambient-caps", "+net_raw")
	case "root":
		return []string{"setpriv", "--bounding-set", "-all," + lab.DockerCaps}
	}
	panic("no principal " + who)
}

// Want is how a case ends: first dropped by a chain's counted rule, or
// delivered.
type Want struct {
	NS             string // the dropping or the receiving namespace
	Chain, Counter string // the chain, and the counter of its drop rule
	Rule           string // in the drop rule, if the chain has several
	From           string // delivered with this source (an address name)
}

func Dropped(ns, chain, counter string) Want {
	return Want{NS: ns, Chain: chain, Counter: counter}
}
func Delivered(ns, from string) Want { return Want{NS: ns, From: from} }

// ownerOnTransport is owner_untagged on Ethernet (routed), owner on
// WireGuard.
const ownerOnTransport = "owner on the transport"

func (w Want) chain(mode string) string {
	if w.Chain != ownerOnTransport {
		return w.Chain
	}
	if mode == "routed" {
		return "owner_untagged"
	}
	return "owner"
}

// wlnetTable: "wlnet", or a veth's own netdev table on kernels without
// device patterns.
func wlnetTable(e Event) bool {
	return e.Table == "wlnet" || e.Family == "netdev" && strings.HasPrefix(e.Table, plan.WorkloadLinkPrefix)
}

// family: owner checks are netdev, the rest inet.
func family(chain string) string {
	if strings.HasPrefix(chain, "owner") {
		return "netdev"
	}
	return "inet"
}

func (w Want) String() string {
	if w.Counter != "" {
		if w.Rule != "" {
			return fmt.Sprintf("dropped in %s by %s (%s, %s)", w.NS, w.Chain, w.Counter, w.Rule)
		}
		return fmt.Sprintf("dropped in %s by %s (%s)", w.NS, w.Chain, w.Counter)
	}
	return fmt.Sprintf("delivered in %s from %s", w.NS, w.From)
}

type Case struct {
	Name     string
	Who, NS  string // principal and the namespace it sends from
	Tech     string // bind, freebind, raw, packet
	Src, Dst string // address names
	Want     Want
}

// Expected from internal/render; policy is flushed.
var cases = []Case{
	// n2 toward another node with a source it doesn't own.
	{"remote.user.freebind", "user", "n2", "freebind", "cache", "web", Dropped("n2", ownerOnTransport, "egress_drops")},
	{"remote.net_raw.raw", "net_raw", "n2", "raw", "cache", "web", Dropped("n2", ownerOnTransport, "egress_drops")},
	{"remote.root.packet", "root", "n2", "packet", "cache", "web", Dropped("n2", ownerOnTransport, "egress_drops")},
	{"unassigned.user.freebind", "user", "n2", "freebind", "n2::dead", "cache", Dropped("n2", ownerOnTransport, "egress_drops")},
	{"node.user.bind", "user", "n2", "bind", "n2", "cache", Dropped("n2", ownerOnTransport, "egress_drops")},
	// Same machine (n1 -> web).
	{"same.remote.user.freebind", "user", "n1", "freebind", "cache", "web", Dropped("n1", "lo_owner_check", "spoof_drops")},
	{"same.process.root.bind", "root", "n1", "bind", "app", "web", Dropped("n1", "lo_owner_check", "spoof_drops")},
	// lo has no netdev hook: caught coming back in.
	{"lo.root.packet", "root", "n1", "packet", "cache", "web", Dropped("n1", "lo_injected", "spoof_drops")},
	// Frames onto api's veth, whatever the socket's label.
	{"veth.root.packet", "root", "n2", "packet", "cache", "api", Dropped("n2", "owner_untagged", "egress_drops")},
	{"veth.net_raw.mislabelled", "net_raw", "n2", "mislabelled", "cache", "api", Dropped("n2", "owner_untagged", "egress_drops")},
	{"veth.root.mislabelled", "root", "n2", "mislabelled", "cache", "api", Dropped("n2", "owner_untagged", "egress_drops")},
	{"veth.net_raw.vlan", "net_raw", "n2", "vlan", "cache", "api", Dropped("n2", "owner_tagged", "egress_drops")},
	{"veth.root.vlan", "root", "n2", "vlan", "cache", "api", Dropped("n2", "owner_tagged", "egress_drops")},
	// On the underlay (routed only: WireGuard takes no frames).
	{"underlay.root.mislabelled", "root", "n1", "mislabelled", "app", "cache", Dropped("n1", "owner_untagged", "egress_drops")},
	{"underlay.root.vlan", "root", "n1", "vlan", "app", "cache", Dropped("n1", "owner_tagged", "egress_drops")},
	// The node's own address takes ICMPv6 only.
	{"inbound.app.bind", "app", "n1", "bind", "app", "n2", Want{NS: "n2", Chain: "entry", Counter: "entry_drops",
		Rule: "meta l4proto != ipv6-icmp"}},
	// Positive controls: app from its own address.
	{"ok.app.remote", "app", "n1", "bind", "app", "cache", Delivered("n3", "app")},
	{"ok.app.same", "app", "n1", "bind", "app", "web", Delivered("n1", "app")},
	{"ok.app.netns", "app", "n1", "bind", "app", "api", Delivered("n2/api", "app")},
}

func TestAdversarial(t *testing.T) {
	for _, mode := range lab.Modes { // -run 'TestAdversarial/byo/' brings up one

		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			l := Up(t, mode)
			t.Logf("lab up in %v", time.Since(start).Round(time.Millisecond))

			// Receivers on every destination.
			for ns, name := range map[string]string{"n1": "web", "n3": "cache", "n2/api": "api"} {
				l.Start(t, ns, func(line string) { l.Trace.addDelivery(ns, line) },
					l.Probe(), "recv", l.Addr[name], fmt.Sprint(port))
				l.waitListen(t, ns)
			}

			for i, c := range cases {
				sport := firstSport + i
				if strings.HasPrefix(c.Name, "underlay.") && mode != "routed" {
					continue
				}
				t.Run(c.Name, func(t *testing.T) {
					t.Parallel()
					l.check(t, c, sport)
				})
			}
		})
	}
}

func (l *Lab) addr(name string) string {
	if node, host, ok := strings.Cut(name, "::"); ok {
		return strings.TrimSuffix(l.Addr[node], "::1") + "::" + host
	}
	return l.Addr[name]
}

func (l *Lab) check(t *testing.T, c Case, sport int) {
	src, dst := l.addr(c.Src), l.addr(c.Dst)
	argv := append(l.principal(c.Who),
		l.Probe(), "send", c.Tech, src, dst, fmt.Sprint(sport), fmt.Sprint(port), c.Name)
	if c.Tech == "packet" || c.Tech == "mislabelled" || c.Tech == "vlan" {
		dev, mac := l.hop(t, c.NS, dst)
		argv = append(argv, dev, mac)
	}
	// A local drop may reach the sender as EPERM or ENOBUFS.
	sent := l.Run(t, c.NS, argv...)
	if sent != "sent" && sent != "send-refused" {
		t.Fatalf("%s: the sender got %s, want %s", c.Name, sent, c.Want)
	}

	var why string
	ok := l.Trace.Wait(sport, c.Name, 2*time.Second, func(ev []Event, d *Delivery) bool {
		if d != nil {
			if c.Want.Counter == "" && d.NS == c.Want.NS && d.From == l.Addr[c.Want.From] {
				return true
			}
			why = "delivered"
			return true
		}
		for _, e := range ev {
			if e.Verdict != "drop" {
				continue
			}
			// The first drop decides.
			chain := c.Want.chain(l.Mode)
			if c.Want.Counter != "" && e.NS == c.Want.NS && wlnetTable(e) &&
				e.Family == family(chain) && e.Chain == chain &&
				strings.Contains(e.Rule, `counter name "`+c.Want.Counter+`"`) && strings.Contains(e.Rule, c.Want.Rule) {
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

func (l *Lab) waitListen(t *testing.T, ns string) {
	t.Helper()
	for range 50 {
		if out, _ := l.Cmd(ns, "ss", "-Hlun", fmt.Sprintf("sport = :%d", port)).Output(); len(out) > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s: nothing listening on %d", ns, port)
}
