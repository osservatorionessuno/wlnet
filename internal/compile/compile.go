// Package compile turns declarations and facts into one node's plan. The
// same inputs always produce the same plan. Addressing:
//
//	overlay prefix   fdca:cf60:e073::/48            (declared, ULA)
//	node subnet      fdca:cf60:e073:<index>::/64    (index declared per node)
//	node address     <node subnet>::1
//	workload         <node subnet> + IID(name)      (IID = 64-bit hash of the name)
//	clients' subnet  fdca:cf60:e073:0::/64          (subnet 0, never a node's)
//	client           <clients' subnet> + IID(name)
package compile

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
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
)

// Compile returns the plan for node.
func Compile(d *decl.Declarations, f *decl.Facts, node string) (*plan.Plan, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if _, ok := d.Nodes[node]; !ok {
		return nil, fmt.Errorf("node %q not declared", node)
	}

	errs := checkFacts(d, f, node)
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	routed := d.Transport.Mode == decl.ModeRouted

	subnets := nodeSubnets(d)
	self := f.Nodes[node]
	p := &plan.Plan{
		Version:     plan.Version,
		Node:        node,
		Transport:   d.Transport.Mode,
		NodeSubnet:  subnets[node],
		NodeAddress: withIID(subnets[node], 1),
	}
	for n, s := range subnets {
		if n != node {
			if p.PeerAddresses == nil {
				p.PeerAddresses = map[string]netip.Addr{}
			}
			p.PeerAddresses[n] = withIID(s, 1)
		}
	}

	workloads, err := allocate(d, subnets)
	if err != nil {
		return nil, err
	}
	clients, err := clientAddresses(d)
	if err != nil {
		return nil, err
	}

	if p.Names, err = Names(d); err != nil {
		return nil, err
	}
	p.InstallNames = d.Overlay.Hosts

	p.Links = append(p.Links, plan.Link{Name: plan.DummyLink, Kind: "dummy"})

	switch d.Transport.Mode {
	case decl.ModeRouted:
		p.MTU = orDefault(self.MTU, defaultUnderlayMTU)
		if d.Transport.MTU != 0 {
			p.MTU = d.Transport.MTU
		}
		// Routed mode puts overlay addresses on the underlay unauthenticated,
		// so it is refused if any node is reached over a global address.
		// Routed traffic uses underlay6 and gateway6, so a private IPv4
		// underlay proves nothing. A VPC with global IPv6 is declared
		// private explicitly.
		for _, n := range slices.Sorted(maps.Keys(d.Nodes)) {
			if d.Transport.Underlay == "private" {
				break
			}
			nf := f.Nodes[n]
			for _, a := range []netip.Addr{nf.Underlay6.Addr(), nf.Gateway6} {
				if a.IsValid() && !a.IsPrivate() && !a.IsLinkLocalUnicast() {
					add("transport routed: node %s reaches the overlay over global %s; routed mode is only "+
						"safe on a private network; use wireguard, or declare transport.underlay: private "+
						"if this is one (a VPC with global IPv6)", n, a)
				}
			}
		}
		p.Warnings = append(p.Warnings, "transport routed: trust is \"underlay\": any host on "+
			"the underlay network can send packets with any overlay source address")

		for _, peer := range slices.Sorted(maps.Keys(d.Nodes)) {
			if peer == node {
				continue
			}
			pf := f.Nodes[peer]
			dst := subnets[peer]
			if self.Underlay6.Contains(pf.Underlay6.Addr()) {
				p.Routes = append(p.Routes, plan.Route{
					Dst: dst, Via: pf.Underlay6.Addr(), Dev: self.Interface, Src: p.NodeAddress, Node: peer,
					Comment: peer + " (on-link)",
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
				Dst: dst, Via: self.Gateway6, Dev: self.Interface, Src: p.NodeAddress, Node: peer,
				Comment: peer + " (off-link, via underlay gateway)",
			})
			p.ProviderRoutes = append(p.ProviderRoutes, plan.Route{
				Dst: dst, Via: pf.Underlay6.Addr(),
				Comment: fmt.Sprintf("needed on %s's gateway %s to reach %s", node, self.Gateway6, peer),
			})
		}

	case decl.ModeWireGuard:
		p.MTU = overlayMTU(d, f)
		wg := &plan.WireGuard{
			Link:       plan.WireGuardLink,
			ListenPort: orDefault(self.WireGuardPort, defaultWireGuardPort),
		}
		if l := d.Transport.Link; l != "" {
			wg = &plan.WireGuard{Link: l, External: true}
		} else {
			p.Links = append(p.Links, plan.Link{Name: plan.WireGuardLink, Kind: "wireguard", MTU: p.MTU})
		}
		for _, peer := range slices.Sorted(maps.Keys(d.Nodes)) {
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
				Dst: subnets[peer], Dev: wg.Link, Src: p.NodeAddress, Node: peer, Comment: peer,
			})
		}
		// Each client is a peer pinned to its address, so one route covers
		// them all: WireGuard picks the peer.
		for _, c := range slices.Sorted(maps.Keys(clients)) {
			wg.Peers = append(wg.Peers, plan.Peer{
				Client: c, PublicKey: d.Clients[c].PublicKey,
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(clients[c], 128)},
			})
		}
		if len(clients) > 0 {
			p.Routes = append(p.Routes, plan.Route{
				Dst: ClientSubnet(d), Dev: wg.Link, Src: p.NodeAddress, Comment: "clients",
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
	uidOf := func(w plan.Workload) (int, bool) {
		uid, ok := self.Users[w.User]
		switch {
		case !ok:
			add("facts.nodes.%s.users: no uid for user %q (workload %s)", node, w.User, w.Name)
		case uid == 0:
			// The kernel's own route lookups (forwarding, reverse-path
			// checks) run as uid 0, so a per-user rule for it would reroute
			// everything. A namespace owned by root declares no user.
			add("workloads.%s: user %q is uid 0; root cannot be a workload's user", w.Name, w.User)
			ok = false
		}
		return uid, ok
	}
	for i, w := range workloads[node] {
		switch w.Kind {
		case decl.KindNetns:
			w.Link = fmt.Sprintf("%s%08x", plan.WorkloadLinkPrefix, iidOf(w.Address)>>32)
			w.Netns = plan.NamespacePrefix + node + "." + w.Name
			if other, dup := linkOwner[w.Link]; dup {
				// Only a single-node workload can pin its address. Renaming
				// works for any, since the name decides the hashed address.
				fix := "rename one of them"
				var pinnable []string
				for _, n := range []string{other, w.Name} {
					if !d.Workloads[n].Node.Multi() {
						pinnable = append(pinnable, n)
					}
				}
				if len(pinnable) > 0 {
					fix += ", or pin the address of " + strings.Join(pinnable, " or ")
				}
				add("workloads %s and %s on %s would share link name %s; %s", other, w.Name, node, w.Link, fix)
			}
			linkOwner[w.Link] = w.Name
		}
		// A user is one identity on the node whatever the kind: a process
		// workload's address is its uid's, and a rootless user is root in
		// its user namespace, so it can enter every namespace it owns.
		if w.User != "" {
			uid, ok := uidOf(w)
			w.UID = uid
			if other, dup := uidOwner[uid]; dup && ok {
				add("workloads %s and %s on %s share uid %d: one user is one identity on a node, "+
					"each workload needs its own", other, w.Name, node, uid)
			}
			uidOwner[uid] = w.Name
		}
		workloads[node][i] = w
	}
	for _, w := range workloads[node] {
		p.Workloads = append(p.Workloads, w)
		switch w.Kind {
		case decl.KindNetns:
			ns := plan.Namespace{Name: w.Netns, Workload: w.Name, Link: w.Link, MTU: p.MTU, Addr: w.Address,
				Owner: w.User, OwnerUID: w.UID}
			ns.Runtime, ns.Container, _ = strings.Cut(d.Workloads[w.Name].NetnsFrom, ":")
			p.Namespaces = append(p.Namespaces, ns)
			// Without src the host could pick another workload's address on
			// wln0, which anti-spoofing would drop.
			p.Routes = append(p.Routes, plan.Route{
				Dst: netip.PrefixFrom(w.Address, 128), Dev: w.Link, Src: p.NodeAddress, Comment: w.Name + " (namespace)",
			})
			continue
		}
		p.Addresses = append(p.Addresses, plan.Address{
			Link: plan.DummyLink, Prefix: netip.PrefixFrom(w.Address, 128), Workload: w.Name,
		})
	}

	id := plan.Identity{OverlayPrefix: d.Overlay.Prefix}
	if routed {
		id.TransportLink = self.Interface
	} else {
		id.TransportLink = p.WireGuard.Link
	}
	for _, peer := range slices.Sorted(maps.Keys(d.Nodes)) {
		if peer != node {
			id.PeerSubnets = append(id.PeerSubnets, subnets[peer])
		}
	}
	// Each client's own address: a source no declared client holds is not
	// accepted from the transport.
	for _, c := range slices.Sorted(maps.Keys(clients)) {
		id.Clients = append(id.Clients, plan.Spoof{Workload: c, Addr: clients[c]})
	}
	if len(clients) > 0 {
		id.ClientSubnet = ClientSubnet(d)
	}
	for i, w := range p.Workloads {
		if w.Kind == decl.KindNetns {
			id.LinkSpoof = append(id.LinkSpoof, plan.Spoof{Workload: w.Name, Link: w.Link, Addr: w.Address})
			continue
		}
		id.UserSpoof = append(id.UserSpoof, plan.Spoof{Workload: w.Name, UID: w.UID, Addr: w.Address})

		if w.Source == decl.SourceBound {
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
		p.UserRules = append(p.UserRules, rule)
	}
	p.Identity = id

	p.Policy = compilePolicy(d, node, workloads, p.Workloads, clients)

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return p, nil
}

// overlayMTU is the overlay MTU in wireguard mode: transport.mtu if set,
// else over transport.link the smallest link_mtu, else wireGuardMTU.
func overlayMTU(d *decl.Declarations, f *decl.Facts) int {
	if d.Transport.Link == "" || d.Transport.MTU != 0 {
		return wireGuardMTU(d, f)
	}
	mtu := 0
	for _, n := range slices.Sorted(maps.Keys(d.Nodes)) {
		if m := orDefault(f.Nodes[n].LinkMTU, defaultLinkMTU); mtu == 0 || m < mtu {
			mtu = m
		}
	}
	return mtu
}

// wireGuardMTU is the overlay MTU over wlnet's WireGuard link: the
// smallest underlay MTU across the mesh, since a packet sent here must fit
// every peer's underlay and inner MTUs must agree, less the overhead of
// IPv6 if any node is reached over it, by nodes or clients.
func wireGuardMTU(d *decl.Declarations, f *decl.Facts) int {
	if d.Transport.MTU != 0 {
		return d.Transport.MTU
	}
	overhead, underlayMTU := wireGuardOverhead4, 0
	for _, n := range slices.Sorted(maps.Keys(d.Nodes)) {
		nf := f.Nodes[n]
		for _, a := range []netip.Addr{nf.Underlay.Addr(), d.Nodes[n].ClientEndpoint().Addr()} {
			if a.Is6() && !a.Is4In6() {
				overhead = wireGuardOverhead6
			}
		}
		if m := orDefault(nf.MTU, defaultUnderlayMTU); underlayMTU == 0 || m < underlayMTU {
			underlayMTU = m
		}
	}
	return underlayMTU - overhead
}

// checkFacts returns what is wrong with the facts for node's plan, or for
// a client's config if node is empty.
func checkFacts(d *decl.Declarations, f *decl.Facts, node string) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	of := node
	if node == "" {
		of = "a client"
	}
	clientKeys := map[string]string{}
	for name, c := range d.Clients {
		clientKeys[c.PublicKey] = name
	}

	if err := plan.CheckTransportLink(d.Transport.Link); err != nil {
		add("transport.link: %v", err)
	}
	routed := d.Transport.Mode == decl.ModeRouted
	for _, n := range slices.Sorted(maps.Keys(d.Nodes)) {
		nf, ok := f.Nodes[n]
		if !ok {
			add("facts: node %s missing", n)
			continue
		}
		// An external WireGuard link knows its own endpoints, and a client
		// reaches a node at its declared endpoint, if any.
		if !nf.Underlay.IsValid() && (routed || d.Transport.Link == "") &&
			(node != "" || d.Nodes[n].Endpoint == "") {
			add("facts.nodes.%s.underlay: missing or invalid", n)
		}
		// Only routed mode uses the underlay interface, and only this node's.
		if routed && n == node && nf.Interface == "" {
			add("facts.nodes.%s.interface: missing (routed mode routes over it)", n)
		}
		if nf.Interface != "" && !plan.ValidIfname(nf.Interface) {
			add("facts.nodes.%s.interface: %q is not a valid interface name", n, nf.Interface)
		}
		switch c, isClient := clientKeys[nf.WireGuardPublicKey]; {
		case !routed && n != node && nf.WireGuardPublicKey == "":
			add("facts.nodes.%s.wireguard_public_key: missing (needed by %s's peer list)", n, of)
		case nf.WireGuardPublicKey != "" && !decl.ValidWireGuardKey(nf.WireGuardPublicKey):
			add("facts.nodes.%s.wireguard_public_key: not a WireGuard key (base64 of 32 bytes, as wg pubkey prints)", n)
		case isClient:
			add("facts.nodes.%s.wireguard_public_key: client %s has the same key; each peer needs its own", n, c)
		}
		if p := nf.WireGuardPort; p < 0 || p > 65535 {
			add("facts.nodes.%s.wireguard_port: %d out of range", n, p)
		}
		if m := nf.MTU; m != 0 && (m < minIPv6MTU || m > 65535) {
			add("facts.nodes.%s.mtu: %d out of range", n, m)
		}
		if m := nf.LinkMTU; m != 0 && (m < minIPv6MTU || m > 65535) {
			add("facts.nodes.%s.link_mtu: %d out of range", n, m)
		}
		for _, u := range slices.Sorted(maps.Keys(nf.Users)) {
			// uid 0 is refused later, where a workload uses it.
			if uid := nf.Users[u]; uid < 0 || uid > maxUID {
				add("facts.nodes.%s.users.%s: uid %d out of range", n, u, uid)
			}
		}
		if routed && (!nf.Underlay6.IsValid() || !nf.Underlay6.Addr().Is6()) {
			add("facts.nodes.%s.underlay6: routed mode needs an IPv6 address on the underlay "+
				"(an IPv6 route cannot use an IPv4 next hop); use wireguard on IPv4-only underlays", n)
		} else if routed && nf.Underlay6.Addr().IsLinkLocalUnicast() {
			// Every link-local address is in fe80::/64, so the on-link test
			// would take every peer for a neighbour.
			add("facts.nodes.%s.underlay6: %s is link-local, which cannot tell whether two nodes "+
				"share a segment; give the underlay a global or unique-local address", n, nf.Underlay6)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(f.Nodes)) {
		if _, ok := d.Nodes[n]; !ok {
			add("facts.nodes.%s: not a declared node", n)
		}
	}

	return errs
}

// compilePolicy returns this node's set elements: the receiver side for
// flows into its workloads, and the sender side for flows out of them.
// Groups stand for each of their members.
func compilePolicy(d *decl.Declarations, node string, all map[string][]plan.Workload, local []plan.Workload,
	clients map[string]netip.Addr) plan.Policy {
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

	// Every instance of each workload. Only this node's carry uids and links.
	instances := map[string][]plan.Workload{}
	for _, n := range slices.Sorted(maps.Keys(all)) {
		if n == node {
			continue
		}
		for _, w := range all[n] {
			instances[w.Name] = append(instances[w.Name], w)
		}
	}
	for _, w := range local {
		instances[w.Name] = append(instances[w.Name], w)
	}
	// A client is on no node: only receivers check its flows.
	for c, a := range clients {
		instances[c] = []plan.Workload{{Name: c, Host: c, Address: a}}
	}

	seen := map[plan.Flow]bool{}
	addFlow := func(list *[]plan.Flow, f plan.Flow) {
		key := f
		key.Comment = ""
		if !seen[key] {
			seen[key] = true
			*list = append(*list, f)
		}
	}
	type dest struct{ name, port string }
	for _, f := range d.Flows {
		var srcs []string
		for _, s := range f.From {
			srcs = append(srcs, d.Members(s)...)
		}
		var dsts []dest
		for _, to := range f.To {
			name, port, _ := strings.Cut(to, ":")
			for _, m := range d.Members(name) {
				dsts = append(dsts, dest{m, port})
			}
		}
		for _, srcName := range srcs {
			for _, to := range dsts {
				dstName := to.name
				var names []string
				if to.port != "" {
					names = []string{to.port}
				} else {
					names = slices.Sorted(maps.Keys(d.Workloads[dstName].Ports))
				}
				for _, src := range instances[srcName] {
					for _, dst := range instances[dstName] {
						if src.Node != node && dst.Node != node {
							continue
						}
						for _, pn := range names {
							port := d.Workloads[dstName].Ports[pn]
							comment := fmt.Sprintf("%s -> %s:%s", src.Host, dst.Host, pn)
							el := plan.Flow{Src: src.Address, Dst: dst.Address, Proto: port.Proto, Port: port.Port, Comment: comment}
							addFlow(&pol.Flows, el)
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

// allocate assigns every workload its address.
func allocate(d *decl.Declarations, subnets map[string]netip.Prefix) (map[string][]plan.Workload, error) {
	var errs []error
	out := map[string][]plan.Workload{}
	for _, node := range slices.Sorted(maps.Keys(d.Nodes)) {
		subnet := subnets[node]
		used := map[netip.Addr]string{withIID(subnet, 1): "the node"}
		for _, name := range slices.Sorted(maps.Keys(d.Workloads)) {
			w := d.Workloads[name]
			if !w.Node.Has(d, node) {
				continue
			}
			host := name
			if w.Node.Multi() {
				host = name + "." + node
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

			pw := plan.Workload{Name: name, Node: node, Host: host, Kind: w.Kind, Address: a,
				User: w.User, Source: w.Source, Ports: map[string]decl.Port{}}
			for k, v := range w.Ports {
				pw.Ports[k] = v
			}
			out[node] = append(out[node], pw)
		}
		slices.SortFunc(out[node], func(x, y plan.Workload) int { return x.Address.Compare(y.Address) })
	}
	return out, errors.Join(errs...)
}

// ClientSubnet is the /64 of every client: subnet 0, which no node has.
func ClientSubnet(d *decl.Declarations) netip.Prefix {
	return netip.PrefixFrom(d.Overlay.Prefix.Addr(), decl.NodeBits)
}

// clientAddresses gives each client its address in the clients' subnet,
// hashed from its name like a workload's.
func clientAddresses(d *decl.Declarations) (map[string]netip.Addr, error) {
	var errs []error
	out := map[string]netip.Addr{}
	used := map[netip.Addr]string{}
	for _, c := range slices.Sorted(maps.Keys(d.Clients)) {
		a := withIID(ClientSubnet(d), hashIID(c))
		if other, taken := used[a]; taken {
			errs = append(errs, fmt.Errorf("clients.%s: address %s is already %s's; rename one of them", c, a, other))
			continue
		}
		used[a] = c
		out[c] = a
	}
	return out, errors.Join(errs...)
}

// Client returns client name's side of the overlay: every node as a peer,
// reached at its declared endpoint, or else at its underlay address. Over
// transport.link only declared endpoints are known; a peer without one
// has none.
func Client(d *decl.Declarations, f *decl.Facts, name string) (*plan.ClientConfig, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if _, ok := d.Clients[name]; !ok {
		return nil, fmt.Errorf("client %q not declared", name)
	}
	if errs := checkFacts(d, f, ""); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	clients, err := clientAddresses(d)
	if err != nil {
		return nil, err
	}
	c := &plan.ClientConfig{Name: name, Address: clients[name], MTU: overlayMTU(d, f)}
	if c.MTU < minIPv6MTU {
		return nil, fmt.Errorf("overlay MTU %d is below IPv6's minimum of %d", c.MTU, minIPv6MTU)
	}
	subnets := nodeSubnets(d)
	for _, n := range slices.Sorted(maps.Keys(d.Nodes)) {
		nf := f.Nodes[n]
		e := d.Nodes[n].ClientEndpoint()
		if !e.IsValid() && d.Transport.Link == "" {
			e = netip.AddrPortFrom(nf.Underlay.Addr(), uint16(orDefault(nf.WireGuardPort, defaultWireGuardPort)))
		}
		c.Peers = append(c.Peers, plan.Peer{
			Node: n, PublicKey: nf.WireGuardPublicKey, Endpoint: e,
			AllowedIPs: []netip.Prefix{subnets[n]},
		})
	}
	return c, nil
}

// Names maps every node's, workload's and client's name, under the
// overlay's domain, to its overlay address.
func Names(d *decl.Declarations) (map[string]netip.Addr, error) {
	subnets := nodeSubnets(d)
	all, err := allocate(d, subnets)
	if err != nil {
		return nil, err
	}
	clients, err := clientAddresses(d)
	if err != nil {
		return nil, err
	}
	fqdn := func(n string) string {
		if d.Overlay.Domain == "" {
			return n
		}
		return n + "." + d.Overlay.Domain
	}
	out := map[string]netip.Addr{}
	for node, subnet := range subnets {
		out[fqdn(node)] = withIID(subnet, 1)
		for _, w := range all[node] {
			out[fqdn(w.Host)] = w.Address
		}
	}
	for c, a := range clients {
		out[fqdn(c)] = a
	}
	return out, nil
}

// Addresses computes every node's address, every workload's on each of
// its nodes, and every client's, from the declarations alone.
func Addresses(d *decl.Declarations) (nodes map[string]netip.Addr, workloads map[string]map[string]netip.Addr,
	clients map[string]netip.Addr, err error) {
	subnets := nodeSubnets(d)
	all, err := allocate(d, subnets)
	if err != nil {
		return nil, nil, nil, err
	}
	if clients, err = clientAddresses(d); err != nil {
		return nil, nil, nil, err
	}
	nodes, workloads = map[string]netip.Addr{}, map[string]map[string]netip.Addr{}
	for node, subnet := range subnets {
		nodes[node] = withIID(subnet, 1)
		for _, w := range all[node] {
			if workloads[w.Name] == nil {
				workloads[w.Name] = map[string]netip.Addr{}
			}
			workloads[w.Name][node] = w.Address
		}
	}
	return nodes, workloads, clients, nil
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// maxUID is the largest valid uid, since (uid_t)-1 means no uid.
const maxUID = 1<<32 - 2
