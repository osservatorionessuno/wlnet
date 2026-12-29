// Package check verifies on a node what wlnet apply cannot see: that the
// node matches the plan, and that the operator's side is in place, such as
// servers listening as their workload's uid, Docker holders running, IPv6
// forwarding, reachable peers, and systemd-networkd leaving the overlay's
// routing alone. It only reports. Other firewalls on the overlay's hooks
// are noted, since it cannot tell whether they let overlay traffic through.
package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// Level is a finding's severity. Only Warn means the node needs attention.
type Level int

const (
	OK   Level = iota
	Note       // worth knowing, not wrong as far as the check can tell
	Warn
)

// Finding is one check's result.
type Finding struct {
	Level  Level
	Detail string
}

func (f Finding) String() string {
	return [...]string{OK: "ok    ", Note: "note  ", Warn: "WARN  "}[f.Level] + f.Detail
}

type checker struct {
	a        *apply.Applier
	p        *plan.Plan
	findings []Finding
}

func (c *checker) add(l Level, format string, args ...any) {
	c.findings = append(c.findings, Finding{l, fmt.Sprintf(format, args...)})
}

func (c *checker) ok(format string, args ...any)   { c.add(OK, format, args...) }
func (c *checker) note(format string, args ...any) { c.add(Note, format, args...) }
func (c *checker) warn(format string, args ...any) { c.add(Warn, format, args...) }

// Run checks the node against plan p, using a's paths and runner.
func Run(a *apply.Applier, p *plan.Plan) []Finding {
	c := &checker{a: a, p: p}
	// Never look at an apply halfway: it would read as drift.
	if unlock, err := a.Shared(); err == nil {
		defer unlock()
	} else {
		c.warn("lock: %v: an apply may be in progress", err)
	}
	c.ruleset()
	c.applied()
	c.peers()
	c.clients()
	if len(p.Namespaces) > 0 {
		c.forwarding()
	}
	c.egress(len(p.Namespaces) > 0)
	c.holders()
	c.names()
	c.joinShared()
	c.listeners()
	c.networkd()
	c.firewalls()
	return c.findings
}

// egress checks the hook and the veths it covers. A pattern is confirmed
// attached: an nft without device patterns takes it as a plain name.
func (c *checker) egress(veths bool) {
	out, err := c.a.Run.Run("nft", "-j", "list", "table", "netdev", plan.Table)
	if err != nil {
		return // ruleset reports the missing table
	}
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Name string `json:"name"`
				Hook string `json:"hook"`
				Dev  any    `json:"dev"` // a name, or a list of names
			} `json:"chain"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return
	}
	for _, e := range doc.Nftables {
		if e.Chain == nil || e.Chain.Name != "egress" {
			continue
		}
		switch {
		case e.Chain.Hook == "":
			c.warn("egress: the owner check is not hooked: the transport was missing when apply loaded it, and " +
				"before Linux 6.17 wlnet hooks no chain on a missing device; the watcher re-applies " +
				"when it is back")
			return
		case !veths:
			return
		}
		if strings.Contains(fmt.Sprint(e.Chain.Dev), plan.WorkloadLinkPattern) {
			c.vethAttached()
		} else {
			c.vethTables()
		}
		return
	}
	c.warn("egress: the owner check is gone (no egress chain in table netdev %s): on older kernels it can go "+
		"with the transport when that is deleted; the watcher re-applies, or run wlnet apply up once the "+
		"transport is back", plan.Table)
}

func (c *checker) vethTables() {
	hooked := c.a.VethEgressHooks()
	var up, missing []string
	for _, n := range c.p.Namespaces {
		if _, err := c.a.Run.Run("ip", "link", "show", "dev", n.Link); err != nil {
			continue
		}
		up = append(up, n.Link)
		if !hooked[n.Link] {
			missing = append(missing, n.Link)
		}
	}
	if len(missing) > 0 {
		c.warn("egress: no owner check on %s (a table per veth before Linux 6.17 or nft 1.1.6, missing or unhooked), so a "+
			"process with CAP_NET_RAW can inject frames toward those workloads: run wlnet apply up",
			strings.Join(missing, ", "))
		return
	}
	if len(up) == 0 {
		c.ok("egress: owner check on the transport and the workload veths (a table per veth; none is up to confirm it)")
		return
	}
	c.ok("egress: owner check on the transport and the workload veths (a table per veth)")
}

func (c *checker) vethAttached() {
	for _, n := range c.p.Namespaces {
		if _, err := c.a.Run.Run("ip", "link", "show", "dev", n.Link); err != nil {
			continue
		}
		out, err := c.a.Run.Run("nft", "list", "hooks", "netdev", "device", n.Link)
		switch {
		case err != nil:
			c.note("egress: cannot list %s's hooks to confirm the owner check there: %v", n.Link, err)
		case strings.Contains(out, "chain netdev "+plan.Table+" egress"):
			c.ok("egress: owner check on the transport and the workload veths")
		default:
			c.warn("egress: the chain names the workload veths by pattern, but %s has no egress hook: this nft "+
				"passes the pattern as a plain name (it needs nftables with device patterns), so a process with "+
				"CAP_NET_RAW can inject frames toward this node's namespaced workloads", n.Link)
		}
		return
	}
	c.ok("egress: owner check on the transport and the workload veths (none is up to confirm it)")
}

// applied warns if the last apply up failed or the watcher withdrew the
// overlay. Either leaves the node short of its plan while the service is
// active.
func (c *checker) applied() {
	if c.a.Withdrawn() {
		c.warn("withdrawn: wlnet watch took the overlay off this node rather than leave it without its filter: "+
			"something kept undoing tables inet and netdev %s, or the plan does not load (its journal says which); "+
			"it is put back when that clears", plan.Table)
	}
	if why := c.a.Failed(); why != "" {
		c.warn("apply up incomplete, wlnet watch retrying: %s", why)
	}
}

// ruleset checks that the table holds what apply loaded, set elements
// included: one added element can change the policy without changing a
// rule.
func (c *checker) ruleset() {
	got, err := c.a.Digest()
	if err != nil {
		c.warn("ruleset: table inet %s not loaded: run wlnet apply up", plan.Table)
		return
	}
	want, err := c.a.RecordedRuleset()
	switch {
	case err != nil:
		c.warn("ruleset: loaded, but not by wlnet apply up (no record): run it")
	case got != want:
		c.warn("ruleset: the tables differ from what apply loaded (rules, set elements or devices changed): run wlnet apply up")
	default:
		c.ok("ruleset: as loaded by apply (rules and set elements)")
	}
}

// peers pings every other node's address over the overlay (ICMPv6 always
// passes policy), which also brings WireGuard sessions up.
func (c *checker) peers() {
	for _, n := range slices.Sorted(maps.Keys(c.p.PeerAddresses)) {
		addr := c.p.PeerAddresses[n]
		if _, err := c.a.Run.Run("ping", "-6", "-c1", "-W2", addr.String()); err != nil {
			c.warn("peer %s (%s): unreachable over the overlay", n, addr)
		} else {
			c.ok("peer %s (%s): reachable", n, addr)
		}
	}
}

// clients checks, over a link wlnet does not manage, that each client's
// peer there carries its address, and that apply has since accepted it.
func (c *checker) clients() {
	wg := c.p.WireGuard
	if wg == nil || !wg.External || len(c.p.Identity.Clients) == 0 {
		return
	}
	missing, err := c.a.MissingClients(c.p)
	if err != nil {
		c.warn("clients: %v, so whether each client's peer carries its address is unknown", err)
		return
	}
	accepted := c.acceptedSources()
	for _, cl := range c.p.Identity.Clients {
		addr := netip.PrefixFrom(cl.Addr, 128)
		switch onLink := !slices.Contains(missing, cl); {
		case !onLink && accepted[cl.Addr]:
			// Another peer covering the address could send as the client.
			c.warn("client %s: %s is accepted, but no longer in its peer's AllowedIPs on %s: "+
				"run wlnet apply up", cl.Workload, addr, wg.Link)
		case !onLink:
			c.warn("client %s: %s is not in its peer's AllowedIPs on %s as its own /128, so nothing from it is accepted: "+
				"add it there, then apply", cl.Workload, addr, wg.Link)
		case !accepted[cl.Addr]:
			c.warn("client %s: %s is on its peer on %s, but no apply has accepted it yet: run wlnet apply up", cl.Workload, addr, wg.Link)
		default:
			c.ok("client %s: on %s", cl.Workload, wg.Link)
		}
	}
}

// acceptedSources returns the single addresses in the loaded peer_subnets
// set, as nft lists its elements.
func (c *checker) acceptedSources() map[netip.Addr]bool {
	out, err := c.a.Run.Run("nft", "-j", "list", "set", "inet", plan.Table, "peer_subnets")
	if err != nil {
		return nil
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	got := map[netip.Addr]bool{}
	for _, o := range doc.Nftables {
		if o.Set == nil {
			continue
		}
		for _, raw := range o.Set.Elem {
			// A bare address, or one with a comment; prefixes are nodes'.
			var s string
			var e struct {
				Elem struct{ Val string } `json:"elem"`
			}
			if json.Unmarshal(raw, &s) != nil && json.Unmarshal(raw, &e) == nil {
				s = e.Elem.Val
			}
			if a, err := netip.ParseAddr(s); err == nil {
				got[a] = true
			}
		}
	}
	return got
}

func (c *checker) forwarding() {
	if !c.a.Forwarding() {
		c.warn("IPv6 forwarding: off, but namespaced workloads need it (net.ipv6.conf.all.forwarding=1)")
		return
	}
	c.ok("IPv6 forwarding: on")
}

// LingerDir is where logind records users whose session outlives logging
// out. SystemdDir exists only on hosts booted with systemd.
var (
	LingerDir  = "/var/lib/systemd/linger"
	SystemdDir = "/run/systemd/system"
)

// joinShared: only propagation reaches older pause processes.
func (c *checker) joinShared() {
	var dirs []string
	for _, n := range c.p.Namespaces {
		if n.OwnerUID == 0 {
			continue
		}
		for _, d := range []string{c.a.StagingDir(n.OwnerUID), filepath.Dir(filepath.Dir(c.a.JoinPath(n)))} {
			if !slices.Contains(dirs, d) && (d == c.a.StagingDir(n.OwnerUID) || apply.Exists(d)) {
				dirs = append(dirs, d)
			}
		}
	}
	if len(dirs) == 0 {
		return
	}
	b, err := os.ReadFile(filepath.Join(c.a.Proc, "self/mountinfo"))
	if err != nil {
		c.warn("mounts: %v", err)
		return
	}
	for _, dir := range dirs {
		// dir's mount is the longest mount point it is under.
		at, shared := "", false
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			sep := slices.Index(f, "-") // ends mountinfo's optional fields, which start at the 7th
			if sep < 6 {
				continue
			}
			mp := f[4]
			if (dir == mp || strings.HasPrefix(dir, strings.TrimSuffix(mp, "/")+"/")) && len(mp) >= len(at) {
				at = mp
				shared = slices.ContainsFunc(f[6:sep], func(o string) bool { return strings.HasPrefix(o, "shared:") })
			}
		}
		if shared {
			c.ok("mount %s is shared: rootless namespaces reach their users' containers through %s", at, dir)
		} else {
			c.warn("mount %s is not shared: namespaces published through %s do not reach rootless containers "+
				"whose Podman started earlier (on systemd hosts it is shared)", at, dir)
		}
	}
}

// names checks the block in /etc/hosts and in every holder hosts file
// apply recorded writing: the plan's names if it installs them, otherwise
// none, and none in a holder no longer adopted. A holder started but not
// yet wired is reported by holders.
func (c *checker) names() {
	want := ""
	if c.p.InstallNames {
		want = plan.HostsLines(c.p.Names)
	}
	switch got, err := apply.HostsBlock(c.a.HostsFile); {
	case want == "" && got == "" && (err == nil || !errors.Is(err, apply.ErrDamaged)):
		// Not installing names, an unreadable /etc/hosts is not wlnet's concern.
	default:
		c.namesIn(c.a.HostsFile, want, got, err)
	}
	written := c.a.HolderHostsWritten()
	if len(written) == 0 {
		return
	}
	running, stopped := map[string]bool{}, map[string]bool{}
	unknown := false
	for _, n := range c.p.Namespaces {
		if n.Runtime == "" {
			continue
		}
		f, err := c.a.HostsPath(n)
		if err != nil {
			c.warn("names: %v", err)
			unknown = true
			continue
		}
		running[f] = c.a.HolderPID(n) != ""
		stopped[f] = !running[f]
	}
	for _, f := range written {
		switch {
		case stopped[f]:
			continue // Docker rewrites it when the holder starts
		case running[f]:
		case unknown || !apply.Exists(f):
			continue // may belong to a holder whose path is unknown, or is gone
		}
		w := ""
		if running[f] {
			w = want
		}
		got, err := apply.HolderHostsBlock(f)
		c.namesIn(f, w, got, err)
	}
}

// namesIn reports block got, or the error reading it, in hosts file f,
// which should hold want.
func (c *checker) namesIn(f, want, got string, err error) {
	switch {
	case err != nil:
		c.warn("names in %s: %v", f, err)
	case want == "" && got != "":
		c.warn("names in %s, though overlay.hosts is off or the holder no longer adopted: run wlnet apply up", f)
	case got != want:
		c.warn("names in %s: not the overlay's: run wlnet apply up", f)
	case want != "":
		c.ok("names in %s", f)
	}
}

// planned reports a namespace wlnet creates, as apply up sees it (Stand).
func (c *checker) planned(n plan.Namespace) {
	s := c.a.Stand(n)
	defer s.Close()
	switch {
	case s.Do == apply.Create && s.Note == "":
		c.warn("%s: no namespace: the next apply up creates it (the watcher's, or run wlnet apply up)", n.Workload)
	case s.Do == apply.Create:
		c.warn("%s: %s by the next apply up (the watcher's, or run wlnet apply up)", n.Workload, s.Note)
	case s.Do != apply.Wired:
		c.warn("%s: %s", n.Workload, s.Note)
	case n.OwnerUID != 0:
		c.ok("%s: in user %s's Podman user namespace", n.Workload, n.Owner)
	}
	if id := apply.NamespaceID(filepath.Join(c.a.NetnsDir, n.Name)); s.Publishes(n) && id != (apply.NSID{}) {
		switch e, where := c.a.Exposure(n.OwnerUID); {
		case e == apply.Moved || e == apply.Blocked:
			c.warn("%s: user %s: %s", n.Workload, n.Owner, apply.ExposureNote(e, where, filepath.Dir(c.a.JoinPath(n))))
		case !c.a.Published(n, id):
			c.warn("%s: its namespace is not at %s, where user %s's containers join it: run wlnet apply up",
				n.Workload, c.a.JoinPath(n), n.Owner)
		}
	}
	// On systemd hosts, logging out without lingering removes
	// /run/user/<uid>, which apply finds the user namespace by.
	if n.OwnerUID != 0 && apply.Exists(SystemdDir) && !apply.Exists(filepath.Join(LingerDir, n.Owner)) {
		c.warn("%s: user %s does not linger (loginctl enable-linger %s): when they log out, "+
			"their Podman user namespace can no longer be found", n.Workload, n.Owner, n.Owner)
	}
}

func (c *checker) holders() {
	for _, n := range c.p.Namespaces {
		if n.Runtime == "" {
			c.planned(n)
			continue
		}
		pid := c.a.HolderPID(n)
		switch {
		case pid == "":
			c.warn("%s: %s holder %s not running: %s is not on the overlay", n.Workload, n.Runtime, n.Container, n.Workload)
		case apply.NamespaceID(filepath.Join(c.a.NetnsDir, n.Name)) != apply.NamespaceID(filepath.Join(c.a.Proc, pid, "ns/net")):
			c.warn("%s: holder %s runs, but its namespace is not the adopted one: run wlnet apply up", n.Workload, n.Container)
		default:
			c.ok("%s: holder %s running and adopted", n.Workload, n.Container)
		}
	}
}

// socket is a listening socket from ss.
type socket struct {
	addr netip.Addr // invalid for ss's "*", an IPv6 wildcard that also takes IPv4
	port int
	uid  int // -1 if ss shows none, meaning root
}

// anyIPv6 reports whether s is bound to every IPv6 address ([::] or "*").
// 0.0.0.0 takes no IPv6.
func (s socket) anyIPv6() bool {
	return !s.addr.IsValid() || (s.addr.Is6() && s.addr.IsUnspecified())
}

func (c *checker) sockets(ns, proto string) []socket {
	args := []string{"-H", "-l", "-n", "-e", "-" + proto[:1]}
	if ns != "" {
		args = append([]string{"-N", ns}, args...)
	}
	out, err := c.a.Run.Run("ss", args...)
	if err != nil {
		return nil
	}
	var socks []socket
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		host := strings.Trim(strings.TrimSuffix(local[:i], "%lo"), "[]")
		if j := strings.Index(host, "%"); j >= 0 {
			host = host[:j]
		}
		s := socket{port: port, uid: -1}
		if host != "*" {
			if s.addr, err = netip.ParseAddr(host); err != nil {
				continue
			}
		}
		for _, x := range f[4:] {
			if v, ok := strings.CutPrefix(x, "uid:"); ok {
				s.uid, _ = strconv.Atoi(v)
			}
		}
		socks = append(socks, s)
	}
	return socks
}

// listeners checks that every declared port of this node's workloads has
// an IPv6 server and, for process workloads, that the workload's uid
// created the socket. ss shows no uid for root-created sockets, as with
// socket activation or a root master. Anti-spoofing matches the socket's
// creator, so such a socket's SYN-ACKs and UDP replies leave as root and
// are dropped (see "Known limits" in the threat model).
func (c *checker) listeners() {
	ns := map[string]string{}
	for _, n := range c.p.Namespaces {
		ns[n.Workload] = n.Name
	}
	cache := map[string][]socket{}
	for _, w := range c.p.Workloads {
		for _, pn := range slices.Sorted(maps.Keys(w.Ports)) {
			port := w.Ports[pn]
			key := ns[w.Name] + "/" + port.Proto
			if _, ok := cache[key]; !ok {
				cache[key] = c.sockets(ns[w.Name], port.Proto)
			}
			where := fmt.Sprintf("%s:%s (%s %d)", w.Host, pn, port.Proto, port.Port)
			var serving []socket // on the workload's address, or an IPv6 wildcard
			ipv4 := false
			for _, s := range cache[key] {
				switch {
				case s.port != port.Port:
				case s.addr == w.Address, s.anyIPv6():
					serving = append(serving, s)
				case s.addr.Is4():
					ipv4 = true
				}
			}
			if len(serving) == 0 {
				if ipv4 {
					c.warn("%s: listening on IPv4 only; the overlay is IPv6: listen on [%s] or [::]", where, w.Address)
				} else {
					c.warn("%s: nothing listening on %s or [::]", where, w.Address)
				}
				continue
			}
			if w.Kind != decl.KindProcess {
				c.ok("%s: listening", where)
				continue
			}
			problem := ""
			for _, s := range serving {
				switch {
				case s.uid == w.UID:
				case s.uid < 0 && port.Proto == "tcp":
					problem = fmt.Sprintf("the socket was created by root (socket activation, a root master): "+
						"its SYN-ACKs leave as root and are dropped, so no client can connect; "+
						"create it as %s (uid %d)", w.User, w.UID)
				case s.uid < 0:
					problem = fmt.Sprintf("the socket was created by root: its replies leave as root and are dropped; "+
						"create it as %s (uid %d), not through socket activation", w.User, w.UID)
				default:
					problem = fmt.Sprintf("a listener owned by uid %d, not %s's (uid %d): its replies are dropped, "+
						"so %s's clients get no answer", s.uid, w.User, w.UID, w.Name)
				}
			}
			switch {
			case problem != "":
				c.warn("%s: %s", where, problem)
			case port.Proto == "udp" && slices.ContainsFunc(serving, socket.anyIPv6):
				c.note("%s: listening on [::]: same-machine clients get an answer only if the server uses "+
					"IPV6_PKTINFO; otherwise bind %s (workloads: process: the host's network)", where, w.Address)
			default:
				c.ok("%s: listening", where)
			}
		}
	}
}

// networkd checks that systemd-networkd will not delete the overlay's
// routing. By default it deletes foreign routes and rules whenever it
// configures a link. At risk are routed mode's routes on the underlay and
// process workloads' per-user rules; other routes are on wlnet's own links,
// which networkd does not manage.
func (c *checker) networkd() {
	var keys []string
	if c.p.Transport == decl.ModeRouted {
		keys = append(keys, "ManageForeignRoutes")
	}
	if len(c.p.UserRules) > 0 {
		keys = append(keys, "ManageForeignRoutingPolicyRules")
	}
	if len(keys) == 0 {
		return
	}
	if _, err := c.a.Run.Run("systemctl", "is-active", "--quiet", "systemd-networkd"); err != nil {
		return
	}
	// The merged configuration with drop-ins; the last assignment wins.
	conf, _ := c.a.Run.Run("systemd-analyze", "cat-config", "systemd/networkd.conf")
	set := map[string]string{}
	section := ""
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			section = line
		case section == "[Network]":
			if k, v, ok := strings.Cut(line, "="); ok {
				set[strings.TrimSpace(k)] = strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	var on []string
	for _, k := range keys {
		switch set[k] {
		case "no", "false", "off", "0":
		default:
			on = append(on, k)
		}
	}
	if len(on) == 0 {
		c.ok("systemd-networkd: leaves the overlay's routes and rules alone")
		return
	}
	c.warn("systemd-networkd: deletes the overlay's routing whenever it configures a link (networkctl reload, netplan apply): "+
		"set %s=no under [Network] in /etc/systemd/networkd.conf.d/ (operations: When things go wrong)",
		strings.Join(on, "=no, "))
}

const legacyNote = "iptables-legacy rules are not visible to this check"

// firewalls notes other tables' filter chains that can drop overlay
// traffic: in nftables, a drop in any base chain on the same hook is final
// whatever the overlay's table accepts. Only inet and ip6 chains see
// overlay packets; an ip chain blocking WireGuard's outer packets shows as
// an unreachable peer instead. A chain counts if its policy drops or it, or
// a chain it jumps to, drops or rejects.
func (c *checker) firewalls() {
	out, err := c.a.Run.Run("nft", "-j", "list", "ruleset")
	if err != nil {
		c.warn("other firewalls: cannot list the nftables ruleset: %v", err)
		return
	}
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
				Type   string `json:"type"`
				Hook   string `json:"hook"`
				Policy string `json:"policy"`
			} `json:"chain"`
			Rule *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Chain  string `json:"chain"`
				Expr   any    `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		c.warn("other firewalls: %v", err)
		return
	}
	type key struct{ family, table, chain string }
	drops := map[key]bool{}     // a rule of the chain drops or rejects
	jumps := map[key][]string{} // chains its rules jump or go to
	for _, e := range doc.Nftables {
		if r := e.Rule; r != nil {
			k := key{r.Family, r.Table, r.Chain}
			walkVerdicts(r.Expr, func(verdict, target string) {
				switch verdict {
				case "drop", "reject":
					drops[k] = true
				case "jump", "goto":
					jumps[k] = append(jumps[k], target)
				}
			})
		}
	}
	var dropsAny func(k key, seen map[key]bool) bool
	dropsAny = func(k key, seen map[key]bool) bool {
		if seen[k] {
			return false
		}
		seen[k] = true
		if drops[k] {
			return true
		}
		for _, t := range jumps[k] {
			if dropsAny(key{k.family, k.table, t}, seen) {
				return true
			}
		}
		return false
	}
	var tables []string             // in the ruleset's order
	chains := map[string][]string{} // table -> "chain on hook (how)"
	for _, e := range doc.Nftables {
		ch := e.Chain
		switch {
		case ch == nil || ch.Hook == "" || ch.Type != "filter":
			continue
		case ch.Family == "inet" && ch.Table == plan.Table:
			continue
		case ch.Family != "inet" && ch.Family != "ip6":
			continue
		case ch.Hook != "input" && ch.Hook != "forward" && ch.Hook != "output" && ch.Hook != "prerouting":
			continue
		}
		how := ""
		switch {
		case ch.Policy == "drop":
			how = "policy drop"
		case dropsAny(key{ch.Family, ch.Table, ch.Name}, map[key]bool{}):
			how = "drop or reject rules"
		default:
			continue
		}
		t := ch.Family + " " + ch.Table
		if chains[t] == nil {
			tables = append(tables, t)
		}
		chains[t] = append(chains[t], fmt.Sprintf("%s on %s: %s", ch.Name, ch.Hook, how))
	}
	for _, t := range tables {
		c.note("other firewall: table %s (%s) can drop overlay traffic unless it allows it "+
			"(adopting: Firewalls already on the machines); %s", t, strings.Join(chains[t], "; "), legacyNote)
	}
	var untracked []string
	for _, e := range doc.Nftables {
		if r := e.Rule; r != nil && (r.Family != "inet" || r.Table != plan.Table) {
			if b, _ := json.Marshal(r.Expr); strings.Contains(string(b), `"notrack"`) {
				untracked = append(untracked, r.Family+" "+r.Table+" "+r.Chain)
			}
		}
	}
	if len(untracked) > 0 {
		slices.Sort(untracked)
		c.note("notrack in %s: same-machine traffic it exempts from connection tracking is not rewritten to its "+
			"sender's address, and connections to process workloads fail", strings.Join(slices.Compact(untracked), ", "))
	}
	if len(tables) == 0 {
		c.ok("other firewalls: no other IPv6 filter chain on the overlay's hooks drops traffic (%s)", legacyNote)
	}
}

// walkVerdicts calls f for every verdict in a rule's expression tree,
// including verdict map values.
func walkVerdicts(v any, f func(verdict, target string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			switch k {
			case "drop", "reject":
				f(k, "")
			case "jump", "goto":
				if m, ok := e.(map[string]any); ok {
					if t, ok := m["target"].(string); ok {
						f(k, t)
					}
				}
			}
			walkVerdicts(e, f)
		}
	case []any:
		for _, e := range x {
			walkVerdicts(e, f)
		}
	}
}
