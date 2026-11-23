// Package compile turns declarations and facts into one node's plan. The
// same inputs always produce the same plan. Addressing:
//
//	overlay prefix   fdca:cf60:e073::/48            (declared, ULA)
//	node subnet      fdca:cf60:e073:<index>::/64    (index declared per node)
//	node address     <node subnet>::1
//	workload         <node subnet> + IID(name)      (IID = 64-bit hash of the name)
//	public egress    <node public /64> + IID(name)  (same IID; fact public_prefix)
package compile

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

const (
	defaultUnderlayMTU   = 1500
	defaultWireGuardPort = 51820
	defaultLinkMTU       = 1420 // wg-quick's default, for an external link
	// WireGuard overhead is the outer IP header, UDP (8) and WireGuard's
	// header and tag (32).
	wireGuardOverhead4 = 20 + 8 + 32
	wireGuardOverhead6 = 40 + 8 + 32
	minIPv6MTU         = 1280
	// Interface IDs below this are reserved for the node itself (::1) and
	// infrastructure. Hashed IDs never land there.
	reservedLowIID = 0x10000
	// Generated on the node; never leaves it.
	PrivateKeyFile = "/etc/wlnet/wireguard.key"
)

// Compile returns the plan for node.
func Compile(d *decl.Declarations, f *decl.Facts, node string) (*plan.Plan, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if _, ok := d.Nodes[node]; !ok {
		return nil, fmt.Errorf("node %q not declared", node)
	}

	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	routed := d.Transport.Mode == decl.ModeRouted
	for _, n := range decl.SortedKeys(d.Nodes) {
		nf, ok := f.Nodes[n]
		if !ok {
			add("facts: node %s missing", n)
			continue
		}
		// An external WireGuard link knows its own endpoints.
		if !nf.Underlay.IsValid() && (routed || d.Transport.Link == "") {
			add("facts.nodes.%s.underlay: missing or invalid", n)
		}
		if nf.Interface == "" {
			add("facts.nodes.%s.interface: missing", n)
		}
		if !routed && n != node && nf.WireGuardPublicKey == "" {
			add("facts.nodes.%s.wireguard_public_key: missing (needed by %s's peer list)", n, node)
		}
		if routed && (!nf.Underlay6.IsValid() || !nf.Underlay6.Addr().Is6()) {
			add("facts.nodes.%s.underlay6: routed mode needs an IPv6 address on the underlay "+
				"(an IPv6 route cannot use an IPv4 next hop); use wireguard on IPv4-only underlays", n)
		}
		if nf.PublicPrefix.IsValid() {
			a := nf.PublicPrefix.Addr()
			switch {
			case nf.PublicPrefix.Bits() != decl.NodeBits:
				add("facts.nodes.%s.public_prefix: must be a /%d", n, decl.NodeBits)
			case !a.Is6() || !a.IsGlobalUnicast() || a.IsPrivate():
				add("facts.nodes.%s.public_prefix: %s is not a global IPv6 prefix", n, nf.PublicPrefix)
			}
		}
	}
	for _, n := range decl.SortedKeys(f.Nodes) {
		if _, ok := d.Nodes[n]; !ok {
			add("facts.nodes.%s: not a declared node", n)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	subnets := nodeSubnets(d)
	self := f.Nodes[node]
	p := &plan.Plan{
		Node:        node,
		Transport:   d.Transport.Mode,
		NodeSubnet:  subnets[node],
		NodeAddress: withIID(subnets[node], 1),
	}

	workloads, err := allocate(d, f, subnets)
	if err != nil {
		return nil, err
	}

	p.Links = append(p.Links, plan.Link{Name: plan.DummyLink, Kind: "dummy"})

	switch d.Transport.Mode {
	case decl.ModeRouted:
		p.Trust = "underlay"
		p.MTU = orDefault(self.MTU, defaultUnderlayMTU)
		if d.Transport.MTU != 0 {
			p.MTU = d.Transport.MTU
		}
		// Routed mode puts overlay addresses on the underlay unauthenticated:
		// refuse it the moment any node is reached over a public address.
		for _, n := range decl.SortedKeys(d.Nodes) {
			if a := f.Nodes[n].Underlay.Addr(); !a.IsPrivate() && !a.IsLinkLocalUnicast() {
				add("transport routed: node %s has public underlay %s; routed mode only "+
					"works (and is only safe) on a private network; use wireguard", n, a)
			}
		}
		p.Warnings = append(p.Warnings, "transport routed: trust is \"underlay\": any host on "+
			"the underlay network can send packets with any overlay source address")

		for _, peer := range decl.SortedKeys(d.Nodes) {
			if peer == node {
				continue
			}
			pf := f.Nodes[peer]
			dst := subnets[peer]
			if self.Underlay6.Contains(pf.Underlay6.Addr()) {
				p.Routes = append(p.Routes, plan.Route{
					Dst: dst, Via: pf.Underlay6.Addr(), Dev: self.Interface, Src: p.NodeAddress,
					Protocol: plan.RouteProtocol, Comment: peer + " (on-link)",
				})
				continue
			}
			// An off-link peer goes via the segment's router, which must
			// carry a route for the peer's /64.
			if !self.Gateway6.IsValid() {
				add("transport routed: %s is not on-link from %s (%s vs %s) and facts.nodes.%s.gateway6 "+
					"is unset", peer, node, pf.Underlay6, self.Underlay6, node)
				continue
			}
			p.Routes = append(p.Routes, plan.Route{
				Dst: dst, Via: self.Gateway6, Dev: self.Interface, Src: p.NodeAddress,
				Protocol: plan.RouteProtocol, Comment: peer + " (off-link, via underlay gateway)",
			})
			p.ProviderRoutes = append(p.ProviderRoutes, plan.Route{
				Dst: dst, Via: pf.Underlay6.Addr(),
				Comment: fmt.Sprintf("needed on %s's gateway %s to reach %s", node, self.Gateway6, peer),
			})
		}

	case decl.ModeWireGuard:
		p.Trust = "authenticated"
		overhead := wireGuardOverhead4
		for _, n := range decl.SortedKeys(d.Nodes) {
			if a := f.Nodes[n].Underlay.Addr(); a.Is6() && !a.Is4In6() {
				overhead = wireGuardOverhead6
			}
		}
		p.MTU = orDefault(self.MTU, defaultUnderlayMTU) - overhead
		wg := &plan.WireGuard{
			Link:           plan.WireGuardLink,
			ListenPort:     orDefault(self.WireGuardPort, defaultWireGuardPort),
			PrivateKeyFile: PrivateKeyFile,
		}
		if l := d.Transport.Link; l != "" {
			p.MTU = orDefault(self.LinkMTU, defaultLinkMTU)
			wg = &plan.WireGuard{Link: l, External: true}
		} else {
			p.Links = append(p.Links, plan.Link{Name: plan.WireGuardLink, Kind: "wireguard"})
		}
		if d.Transport.MTU != 0 {
			p.MTU = d.Transport.MTU
		}
		if !wg.External {
			p.Links[len(p.Links)-1].MTU = p.MTU
		}
		for _, peer := range decl.SortedKeys(d.Nodes) {
			if peer == node {
				continue
			}
			pf := f.Nodes[peer]
			pe := plan.Peer{
				Node:      peer,
				PublicKey: pf.WireGuardPublicKey,
				// Cryptokey routing: the peer may only send from its /64.
				AllowedIPs: []netip.Prefix{subnets[peer]},
			}
			if !wg.External {
				pe.Endpoint = netip.AddrPortFrom(pf.Underlay.Addr(),
					uint16(orDefault(pf.WireGuardPort, defaultWireGuardPort)))
			}
			wg.Peers = append(wg.Peers, pe)
			p.Routes = append(p.Routes, plan.Route{
				Dst: subnets[peer], Dev: wg.Link, Src: p.NodeAddress,
				Protocol: plan.RouteProtocol, Comment: peer,
			})
		}
		p.WireGuard = wg
	}
	if p.MTU < minIPv6MTU {
		add("node %s: overlay MTU %d is below IPv6's minimum of %d", node, p.MTU, minIPv6MTU)
	}

	p.Addresses = append(p.Addresses, plan.Address{
		Link: plan.DummyLink, Prefix: netip.PrefixFrom(p.NodeAddress, 128),
	})
	uidOwner := map[int]string{}
	linkOwner := map[string]string{}
	for i, w := range workloads[node] {
		switch w.Kind {
		case decl.KindDocker, decl.KindNamespace:
			w.Link = fmt.Sprintf("%s%08x", plan.WorkloadLinkPrefix, iidOf(w.Address)>>32)
			if w.Kind == decl.KindNamespace {
				w.Netns = plan.NamespacePrefix + node + "." + w.Name
			}
			if other, dup := linkOwner[w.Link]; dup {
				add("workloads %s and %s on %s would share link name %s; pin one of their addresses",
					other, w.Name, node, w.Link)
			}
			linkOwner[w.Link] = w.Name
		default:
			uid, ok := self.Users[w.User]
			switch {
			case !ok:
				add("facts.nodes.%s.users: no uid for user %q (workload %s)", node, w.User, w.Name)
			case uid == 0:
				// The kernel's own route lookups (forwarding, reverse-path
				// checks) run as uid 0: a per-user rule for it would reroute
				// everything, and root may use any address anyway.
				add("workloads.%s: user %q is uid 0; root cannot be a workload identity", w.Name, w.User)
				ok = false
			}
			w.UID = uid
			if other, dup := uidOwner[uid]; dup && ok {
				add("workloads %s and %s on %s share uid %d: each process workload needs "+
					"its own user, its identity on the node", other, w.Name, node, uid)
			}
			uidOwner[uid] = w.Name
		}
		workloads[node][i] = w
	}
	for _, w := range workloads[node] {
		p.Workloads = append(p.Workloads, w)
		switch w.Kind {
		case decl.KindNamespace:
			// Without src the host could pick another workload's address on
			// wln0, which anti-spoofing would drop.
			p.Namespaces = append(p.Namespaces, plan.Namespace{
				Name: w.Netns, Workload: w.Name, Link: w.Link, MTU: p.MTU, Addrs: w.Addrs(),
			})
			for _, a := range w.Addrs() {
				p.Routes = append(p.Routes, plan.Route{
					Dst: netip.PrefixFrom(a, 128), Dev: w.Link, Src: p.NodeAddress,
					Protocol: plan.RouteProtocol, Comment: w.Name + " (namespace)",
				})
			}
			continue
		case decl.KindDocker:
			// Wired by the Docker watcher, not by apply.
			continue
		}
		p.Addresses = append(p.Addresses, plan.Address{
			Link: plan.DummyLink, Prefix: netip.PrefixFrom(w.Address, 128), Workload: w.Name,
		})
		if w.PublicAddress.IsValid() {
			p.Addresses = append(p.Addresses, plan.Address{
				Link: plan.DummyLink, Prefix: netip.PrefixFrom(w.PublicAddress, 128),
				Workload: w.Name + " (public egress)",
			})
		}
	}

	id := plan.Identity{OverlayPrefix: d.Overlay.Prefix}
	if routed {
		id.TransportLink = self.Interface
	} else {
		id.TransportLink = p.WireGuard.Link
	}
	for _, peer := range decl.SortedKeys(d.Nodes) {
		if peer != node {
			id.PeerSubnets = append(id.PeerSubnets, subnets[peer])
		}
	}
	needGateway := false
	for i, w := range p.Workloads {
		if w.PublicAddress.IsValid() {
			id.PublicAddrs = append(id.PublicAddrs, w.PublicAddress)
			needGateway = true
		}
		if w.Kind == decl.KindDocker || w.Kind == decl.KindNamespace {
			id.LinkSpoof = append(id.LinkSpoof, plan.Spoof{Workload: w.Name, Link: w.Link, Addrs: w.Addrs()})
			continue
		}
		id.UserSpoof = append(id.UserSpoof, plan.Spoof{Workload: w.Name, UID: w.UID, Addrs: w.Addrs()})

		if w.Source == decl.SourceBound && !w.PublicAddress.IsValid() {
			continue
		}
		// The table holds the node's overlay routes with this workload's
		// source. Addresses on wln0 are local and never reach it; same-node
		// traffic is identified by socket owner instead.
		rule := plan.UserRule{Workload: w.Name, User: w.User, UID: w.UID, Table: plan.UserTableBase + i}
		for _, r := range p.Routes {
			r.Src, r.Table = w.Address, rule.Table
			rule.Routes = append(rule.Routes, r)
		}
		if w.PublicAddress.IsValid() && self.PublicGateway.IsValid() {
			rule.Routes = append(rule.Routes, plan.Route{
				Dst: netip.MustParsePrefix("::/0"), Via: self.PublicGateway, Dev: self.Interface,
				Src: w.PublicAddress, Table: rule.Table, Protocol: plan.RouteProtocol,
				Comment: w.Name + " internet egress",
			})
		}
		p.UserRules = append(p.UserRules, rule)
	}
	if needGateway && !self.PublicGateway.IsValid() {
		add("facts.nodes.%s.public_gateway: missing (needed by public_egress workloads)", node)
	}
	p.Identity = id

	p.Policy = compilePolicy(d, node, workloads, p.Workloads)

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return p, nil
}

// compilePolicy returns this node's set elements: the receiver side for
// flows into its workloads, and the sender side for flows out of them, by
// uid for process workloads and by address for namespaced ones.
func compilePolicy(d *decl.Declarations, node string, all map[string][]plan.Workload, local []plan.Workload) plan.Policy {
	pol := plan.Policy{Mode: d.Policy.Mode}
	if m := d.Nodes[node].Policy; m != "" {
		pol.Mode = m
	}
	if pol.Mode == "" {
		pol.Mode = decl.PolicyEnforce
	}
	if pol.Mode == decl.PolicyOff {
		return pol
	}

	byName := map[string]plan.Workload{}
	for _, ws := range all {
		for _, w := range ws {
			byName[w.Name] = w
		}
	}
	for _, w := range local { // carries this node's uids and links
		byName[w.Name] = w
	}
	nodeOf := func(name string) string { return d.Workloads[name].Node }

	seen := map[plan.Flow]bool{}
	addFlow := func(list *[]plan.Flow, f plan.Flow) {
		key := f
		key.Comment = ""
		if !seen[key] {
			seen[key] = true
			*list = append(*list, f)
		}
	}
	for _, f := range d.Flows {
		for _, srcName := range f.From {
			src := byName[srcName]
			for _, to := range f.To {
				dstName, portName, _ := strings.Cut(to, ":")
				dst := byName[dstName]
				var names []string
				if portName != "" {
					names = []string{portName}
				} else {
					names = decl.SortedKeys(d.Workloads[dstName].Ports)
				}
				for _, pn := range names {
					port := d.Workloads[dstName].Ports[pn]
					comment := fmt.Sprintf("%s -> %s:%s", srcName, dstName, pn)
					el := plan.Flow{Src: src.Address, Dst: dst.Address, Proto: port.Proto, Port: port.Port, Comment: comment}
					if nodeOf(dstName) == node {
						addFlow(&pol.Flows, el) // receiver side
					}
					if nodeOf(srcName) == node {
						switch src.Kind {
						case decl.KindProcess:
							u := el
							u.Src, u.UID = netip.Addr{}, src.UID
							addFlow(&pol.UIDFlows, u) // sender side, by socket owner
						default:
							addFlow(&pol.Flows, el) // sender side, by (veth-bound) address
						}
					}
				}
			}
		}
	}
	return pol
}

// nodeSubnets maps each node to <prefix>:<index>::/64.
func nodeSubnets(d *decl.Declarations) map[string]netip.Prefix {
	out := map[string]netip.Prefix{}
	base := d.Overlay.Prefix.Addr().As16()
	for name, n := range d.Nodes {
		b := base
		binary.BigEndian.PutUint16(b[6:8], uint16(n.Index))
		out[name] = netip.PrefixFrom(netip.AddrFrom16(b), decl.NodeBits)
	}
	return out
}

// withIID puts a 64-bit interface ID into a /64.
func withIID(subnet netip.Prefix, iid uint64) netip.Addr {
	b := subnet.Addr().As16()
	binary.BigEndian.PutUint64(b[8:], iid)
	return netip.AddrFrom16(b)
}

func iidOf(a netip.Addr) uint64 {
	b := a.As16()
	return binary.BigEndian.Uint64(b[8:])
}

// hashIID derives a workload's interface ID from its name alone, so an
// address never depends on which other workloads exist. It rehashes past
// the reserved low range and RFC 5453 reserved IDs.
func hashIID(name string) uint64 {
	for i := 0; ; i++ {
		h := sha256.Sum256(fmt.Appendf(nil, "overlay/workload/%s/%d", name, i))
		iid := binary.BigEndian.Uint64(h[:8])
		if iid >= reservedLowIID && !reservedIID(iid) {
			return iid
		}
	}
}

// reservedIID reports whether iid is an RFC 5453 reserved interface ID
// (fdff:ffff:ffff:ff80 to fdff:ffff:ffff:ffff).
func reservedIID(iid uint64) bool {
	return iid >= 0xfdffffffffffff80 && iid <= 0xfdffffffffffffff
}

// allocate assigns every workload its ULA address and, with public_egress,
// its public address with the same interface ID.
func allocate(d *decl.Declarations, f *decl.Facts, subnets map[string]netip.Prefix) (map[string][]plan.Workload, error) {
	var errs []error
	out := map[string][]plan.Workload{}
	for _, node := range decl.SortedKeys(d.Nodes) {
		subnet := subnets[node]
		used := map[netip.Addr]string{withIID(subnet, 1): "the node"}
		for _, name := range decl.SortedKeys(d.Workloads) {
			w := d.Workloads[name]
			if w.Node != node {
				continue
			}
			a, pinned := w.Address, w.Address.IsValid()
			if pinned {
				switch iid := iidOf(a); {
				case !subnet.Contains(a):
					errs = append(errs, fmt.Errorf("workloads.%s.address: %s is outside %s's subnet %s",
						name, a, node, subnet))
					continue
				case iid < reservedLowIID:
					errs = append(errs, fmt.Errorf("workloads.%s.address: interface IDs below ::1:0 are "+
						"reserved for the node", name))
					continue
				}
			} else {
				a = withIID(subnet, hashIID(name))
			}
			if other, taken := used[a]; taken {
				errs = append(errs, fmt.Errorf("workloads.%s: address %s is already %s; pin one of them",
					name, a, other))
				continue
			}
			used[a] = "workload " + name

			pw := plan.Workload{Name: name, Kind: w.Kind, Address: a, Pinned: pinned, User: w.User, Source: w.Source,
				Ports: map[string]decl.Port{}}
			for k, v := range w.Ports {
				pw.Ports[k] = v
			}
			if w.PublicEgress && f != nil {
				pub := f.Nodes[node].PublicPrefix
				if !pub.IsValid() {
					errs = append(errs, fmt.Errorf("workloads.%s: public_egress needs "+
						"facts.nodes.%s.public_prefix", name, node))
					continue
				}
				pw.PublicAddress = withIID(pub, iidOf(a))
			}
			out[node] = append(out[node], pw)
		}
		slices.SortFunc(out[node], func(x, y plan.Workload) int { return x.Address.Compare(y.Address) })
	}
	return out, errors.Join(errs...)
}

// Hosts maps every node and workload name to its overlay address. Public
// egress addresses are left out: nothing should connect to them.
func Hosts(d *decl.Declarations, f *decl.Facts) (map[string]netip.Addr, error) {
	nodes, workloads, err := Addresses(d, f)
	if err != nil {
		return nil, err
	}
	out := map[string]netip.Addr{}
	for n, a := range nodes {
		out[n] = a
	}
	for n, w := range workloads {
		out[n] = w.Address
	}
	return out, nil
}

// WorkloadAddresses: a workload's addresses, as Addresses reports them.
type WorkloadAddresses struct {
	Node          string     `json:"node"`
	Address       netip.Addr `json:"address"`
	PublicAddress netip.Addr `json:"public_address,omitzero"`
}

// Addresses computes every node's and workload's overlay address from the
// declarations alone: f is needed only for public egress addresses, which
// are left out when f is nil.
func Addresses(d *decl.Declarations, f *decl.Facts) (map[string]netip.Addr, map[string]WorkloadAddresses, error) {
	subnets := nodeSubnets(d)
	all, err := allocate(d, f, subnets)
	if err != nil {
		return nil, nil, err
	}
	nodes := map[string]netip.Addr{}
	workloads := map[string]WorkloadAddresses{}
	for node, subnet := range subnets {
		nodes[node] = withIID(subnet, 1)
		for _, w := range all[node] {
			workloads[w.Name] = WorkloadAddresses{Node: node, Address: w.Address, PublicAddress: w.PublicAddress}
		}
	}
	return nodes, workloads, nil
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}
