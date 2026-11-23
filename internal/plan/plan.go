// Package plan is one node's complete desired state, as typed data.
//
// A plan is a description of the end state, never a script or a diff:
// applying it twice is a no-op, and objects the tool owns but the plan does
// not list must not exist. Two appliers consume it: render (files, static
// mode) and reconcile (netlink, agent mode). See docs/design.md.
//
// The field order of Plan is the apply order: transport, then addresses and
// routes, then (later) anti-spoofing and policy. Removal goes in reverse.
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
	// RouteProtocol tags every route the tool owns (ip route ... proto 77),
	// the way BIRD and FRR mark theirs. Register a name for it in
	// /etc/iproute2/rt_protos.d/wlnet.conf: "77 wlnet".
	RouteProtocol = 77
	// Table is the single inet nftables table wlnet owns.
	Table = "wlnet"
)

const (
	DummyLink     = LinkPrefix + "0"  // holds node and process/rootless workload addresses (ULA and public)
	WireGuardLink = LinkPrefix + "wg" // wireguard transport
)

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

	// 3. anti-spoofing, 4. policy: TODO (roadmap steps 4-8).

	Warnings []string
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
	Ports         map[string]int
}
