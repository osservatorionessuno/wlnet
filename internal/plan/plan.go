// Package plan is one node's complete desired state. Applying it twice is a
// no-op, and owned objects the plan does not list must not exist.
//
// Apply installs the identity filter first, since no overlay address may
// exist without it, then links, addresses, routes and per-user rules.
// Removal goes in reverse.
package plan

import (
	"net/netip"

	"github.com/osservatorionessuno/wlnet/internal/decl"
)

// Ownership markers. Everything wlnet creates carries one, so apply never
// touches anything else.
const (
	// LinkPrefix starts every interface wlnet owns.
	LinkPrefix = "wln"
	// RouteProtocol tags every route and rule wlnet owns. It is unused in
	// the kernel's RTPROT_* list and iproute2's rt_protos, and unrelated to
	// IP protocol 47 (GRE).
	RouteProtocol = 47
	// Table is the single inet nftables table wlnet owns.
	Table = "wlnet"
)

const (
	DummyLink     = LinkPrefix + "0"  // holds node and process/rootless workload addresses (ULA and public)
	WireGuardLink = LinkPrefix + "wg" // wireguard transport
	// WorkloadLinkPrefix + 8 hex digits of the workload's interface ID: the
	// host side of a namespaced workload's veth. No other owned link may
	// start with it, so "wlnv*" matches workload veths and nothing else
	// (an "wlnw" prefix once matched the WireGuard link "wlnwg" too).
	WorkloadLinkPrefix = LinkPrefix + "v"
)

// UserTableBase is the first per-user routing table and rule ID on a
// node; each workload adds its position on the node.
const UserTableBase = 4700

type Plan struct {
	Node      string
	Transport decl.Mode
	// Trust is derived from the transport: "authenticated" (wireguard) or
	// "underlay" (routed: anything on the underlay can spoof).
	Trust string
	// NodeSubnet is the overlay /64 this node owns, NodeAddress its own
	// address in it (interface ID ::1).
	NodeSubnet  netip.Prefix
	NodeAddress netip.Addr
	MTU         int

	Links     []Link
	WireGuard *WireGuard

	Addresses []Address
	Routes    []Route
	// ProviderRoutes are routes the underlay, such as a VPC route table,
	// must carry for routed-mode traffic to reach off-link nodes. Apply does
	// not install them.
	ProviderRoutes []Route

	// Workloads on this node with their allocated addresses (all kinds,
	// including docker, whose address lives inside the container).
	Workloads []Workload

	// 3. identity: the filter (loaded first) and the per-user routing
	// rules that make unbound sockets pick their workload's addresses.
	Identity  Identity
	UserRules []UserRule

	// 4. policy: TODO (roadmap step 8).

	Warnings []string
}

// Identity is what makes overlay addresses trustworthy on this node:
// nothing reaches them except through the transport, and nothing leaves the
// node with a workload's address except that workload.
type Identity struct {
	OverlayPrefix netip.Prefix
	// TransportLink is the only non-local interface overlay traffic may
	// arrive on: wlnwg, or the underlay interface in routed mode.
	TransportLink string
	// PeerSubnets are the other nodes' /64s, the only sources accepted from
	// the transport.
	PeerSubnets []netip.Prefix
	// PublicAddrs: this node's public egress addresses: replies only.
	PublicAddrs []netip.Addr
	// UserSpoof: process/rootless workloads; their addresses may leave the
	// node only from sockets of their uid.
	UserSpoof []Spoof
	// LinkSpoof lists namespaced workloads, whose veth may send only their
	// addresses.
	LinkSpoof []Spoof
}

type Spoof struct {
	Workload string
	UID      int    // UserSpoof
	Link     string // LinkSpoof
	Addrs    []netip.Addr
}

// UserRule is `ip -6 rule add uidrange UID-UID lookup Table pref Table
// protocol 47`, with Routes in Table carrying the workload's source.
type UserRule struct {
	Workload string
	User     string
	UID      int
	Table    int
	Routes   []Route
}

type Link struct {
	Name string
	Kind string // "dummy", "wireguard"
	MTU  int
}

type Address struct {
	Link     string
	Prefix   netip.Prefix
	Workload string // empty for the node's own address
}

type Route struct {
	Dst      netip.Prefix
	Via      netip.Addr // zero: directly on Dev
	Dev      string     // empty with Via set: the interface holding Via's subnet
	Src      netip.Addr // preferred source; keeps replies inside AllowedIPs
	Table    int        // 0: main
	Protocol int
	Comment  string
}

type WireGuard struct {
	Link           string
	ListenPort     int
	PrivateKeyFile string
	Peers          []Peer
}

type Peer struct {
	Node       string
	PublicKey  string
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
}

type Workload struct {
	Name    string
	Kind    decl.Kind
	Address netip.Addr // ULA: identity, overlay traffic
	Pinned  bool
	// PublicAddress: provider-routed, internet egress only (zero if the
	// workload has no public_egress).
	PublicAddress netip.Addr
	User          string // process, rootless
	UID           int    // process, rootless (fact)
	Link          string // docker: host side of its veth
	Ports         map[string]int
}

// Addrs: the workload's addresses (ULA, and public if any).
func (w Workload) Addrs() []netip.Addr {
	if w.PublicAddress.IsValid() {
		return []netip.Addr{w.Address, w.PublicAddress}
	}
	return []netip.Addr{w.Address}
}
