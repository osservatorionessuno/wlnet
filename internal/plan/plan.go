// Package plan is one node's complete desired state. Applying it twice is a
// no-op, and owned objects the plan does not list must not exist.
//
// Apply installs the identity filter first, since no overlay address may
// exist without it, then links, addresses, routes and per-user rules.
// Removal goes in reverse.
package plan

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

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
	// RouteProtocolName is RouteProtocol's name in
	// /etc/iproute2/rt_protos.d, as ip prints it.
	RouteProtocolName = "wlnet"
	// Table is the single inet nftables table wlnet owns.
	Table = "wlnet"
)

const (
	DummyLink = LinkPrefix + "0" // holds node and process workload addresses
	// NamespaceLink is a netns workload's side of its veth, next to
	// whatever else is in the namespace, such as a runtime's eth0.
	NamespaceLink = LinkPrefix + "0"
	WireGuardLink = LinkPrefix + "wg" // wireguard transport
	// NamespacePrefix starts "<node>.<workload>" namespace names. The node
	// in the name lets apply remove only this node's stale namespaces.
	NamespacePrefix = LinkPrefix + "-"
	// WorkloadLinkPrefix and 8 hex digits of the interface ID name a
	// namespaced workload's host-side veth. No other owned link may start
	// with it.
	WorkloadLinkPrefix  = LinkPrefix + "v"
	WorkloadLinkPattern = WorkloadLinkPrefix + "*"
)

// ValidIfname reports whether s can name a network interface.
func ValidIfname(s string) bool {
	return s != "" && len(s) <= 15 && s != "." && s != ".." && !strings.ContainsAny(s, "/: \t\n")
}

// CheckTransportLink returns why l cannot be transport.link, the existing
// WireGuard link the overlay runs over. An empty l means none.
func CheckTransportLink(l string) error {
	switch {
	case l == "":
		return nil
	case strings.HasPrefix(l, LinkPrefix):
		return fmt.Errorf("%q starts with %s, the prefix of links wlnet owns and removes", l, LinkPrefix)
	case !ValidIfname(l):
		return fmt.Errorf("%q is not a valid interface name", l)
	}
	return nil
}

// HostsLines returns names as /etc/hosts lines, sorted by address, then
// name.
func HostsLines(names map[string]netip.Addr) string {
	keys := slices.SortedFunc(maps.Keys(names), func(a, b string) int {
		if c := names[a].Compare(names[b]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	var b strings.Builder
	for _, n := range keys {
		fmt.Fprintf(&b, "%s\t%s\n", names[n], n)
	}
	return b.String()
}

// UserTableBase is the first per-user routing table and rule ID on a
// node; each workload adds its position on the node.
const UserTableBase = 4700

// Version is the plan format's version. Apply refuses a plan with another.
const Version = 1

// Files next to the plan, besides those the plan renders.
const (
	// KeyFile is the node's WireGuard private key, generated on the node.
	// It never leaves it.
	KeyFile = "wireguard.key"
	// RoutesBatch holds the routes apply runs as a whole. A namespace that
	// waits has its own batch (Namespace.Batch), run once it is wired.
	RoutesBatch = "routes.batch"
)

type Plan struct {
	Version   int
	Node      string
	Transport decl.Mode
	// NodeSubnet is the overlay /64 this node owns, NodeAddress its own
	// address in it (interface ID ::1).
	NodeSubnet  netip.Prefix
	NodeAddress netip.Addr
	// PeerAddresses holds every other node's overlay address, by node.
	PeerAddresses map[string]netip.Addr
	// Names maps every node's and workload's name, under the overlay's
	// domain, to its address. InstallNames is overlay.hosts.
	Names        map[string]netip.Addr
	InstallNames bool
	MTU          int

	Links     []Link
	WireGuard *WireGuard

	Addresses []Address
	Routes    []Route
	// ProviderRoutes are routes the underlay, such as a VPC route table,
	// must carry for routed-mode traffic to reach off-link nodes. Apply does
	// not install them.
	ProviderRoutes []Route

	Workloads []Workload
	// Namespaces are the netns workloads' namespaces apply creates or
	// adopts, and wires.
	Namespaces []Namespace

	Identity  Identity
	UserRules []UserRule

	Policy Policy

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
	// PeerSubnets are the other nodes' /64s and, with Clients, the only
	// sources accepted from the transport.
	PeerSubnets []netip.Prefix
	// Clients lists each client's address, accepted from the transport
	// beside PeerSubnets. Over transport.link apply leaves out those whose
	// peer on the link lacks them.
	Clients []Spoof `json:",omitempty"`
	// UserSpoof lists process workloads, whose addresses may leave the
	// node only from sockets of their uid.
	UserSpoof []Spoof
	// LinkSpoof lists namespaced workloads, whose veth may send only their
	// addresses.
	LinkSpoof []Spoof
	// ClientSubnet is the clients' /64, if any are declared. Nothing starts
	// a connection toward it, whatever the policy mode.
	ClientSubnet netip.Prefix `json:",omitzero"`
}

// Policy holds the allowed flows as set elements. Traffic into the overlay
// that matches none and is not a reply or ICMPv6 is denied as Mode says.
type Policy struct {
	Mode decl.PolicyMode
	// Flows match src . dst . proto . port, for traffic arriving for this
	// node's workloads and traffic its workloads send.
	Flows []Flow
}

// Flow is one allowed source, destination, protocol and port.
type Flow struct {
	Src     netip.Addr
	Dst     netip.Addr
	Proto   string
	Port    int
	Comment string
}

// Namespace is /run/netns/Name with a veth pair: Link on the host side
// holds fe80::1 and the route to Addr, and the inside holds Addr and a
// default route via fe80::1.
type Namespace struct {
	Name     string
	Workload string
	Link     string
	MTU      int
	Addr     netip.Addr
	// Runtime and Container name the running container the namespace is
	// adopted from (netns_from). Unset, apply creates it.
	Runtime   string `json:",omitempty"`
	Container string `json:",omitempty"`
	// Owner and OwnerUID name a rootless Podman user, inside whose Podman
	// user namespace apply creates the namespace so their containers can
	// join it. Unset, it is root's.
	Owner    string `json:",omitempty"`
	OwnerUID int    `json:",omitempty"`
}

// Waits reports whether the namespace, and its routes, are wired only once
// the container it is adopted from or its owner's Podman user namespace
// exists.
func (n Namespace) Waits() bool { return n.Runtime != "" || n.OwnerUID != 0 }

// Batch returns the file holding the routes of a namespace that waits.
func (n Namespace) Batch() string { return "routes-" + n.Workload + ".batch" }

// BatchOf returns the file holding the routes over dev.
func (p *Plan) BatchOf(dev string) string {
	for _, n := range p.Namespaces {
		if n.Waits() && n.Link == dev {
			return n.Batch()
		}
	}
	return RoutesBatch
}

type Spoof struct {
	Workload string
	UID      int    // UserSpoof
	Link     string // LinkSpoof
	Addr     netip.Addr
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
	// Node is the peer whose /64 this is, on routes to other nodes.
	Node    string `json:",omitempty"`
	Dst     netip.Prefix
	Via     netip.Addr // zero: directly on Dev
	Dev     string     // empty with Via set: the interface holding Via's subnet
	Src     netip.Addr // preferred source; keeps replies inside AllowedIPs
	Table   int        // 0: main
	Comment string
}

// Batch is the route as `ip -6 -batch` input, with its comment.
func (r Route) Batch() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\nroute replace %s", r.Comment, r.Dst)
	if r.Via.IsValid() {
		fmt.Fprintf(&b, " via %s", r.Via)
	}
	if r.Dev != "" {
		fmt.Fprintf(&b, " dev %s", r.Dev)
	}
	if r.Src.IsValid() {
		// Without src, traffic would leave with the node's underlay
		// address, outside the peer's AllowedIPs.
		fmt.Fprintf(&b, " src %s", r.Src)
	}
	if r.Table != 0 {
		fmt.Fprintf(&b, " table %d", r.Table)
	}
	fmt.Fprintf(&b, " proto %d\n", RouteProtocol)
	return b.String()
}

// Key names the route as apply compares it with ip's: a host route prints
// without its length, and the main table as none.
func (r Route) Key() string {
	dst := r.Dst.String()
	if r.Dst.IsSingleIP() {
		dst = r.Dst.Addr().String()
	}
	if r.Table == 0 {
		return dst + " "
	}
	return dst + " " + strconv.Itoa(r.Table)
}

// Key names the rule as apply compares it with ip's.
func (u UserRule) Key() string {
	return fmt.Sprintf("uid %d %d pref %d", u.UID, u.Table, u.Table)
}

// Batch is the rule as `ip -6 -batch` input. Sockets of the uid that do not
// choose a source get the workload's address from Table.
func (u UserRule) Batch() string {
	return fmt.Sprintf("# %s\nrule add uidrange %d-%d lookup %d pref %d protocol %d\n",
		u.Workload, u.UID, u.UID, u.Table, u.Table, RouteProtocol)
}

type WireGuard struct {
	Link string
	// External means Link is managed elsewhere: wlnet only checks that
	// each peer's AllowedIPs carry the peer's /64.
	External   bool
	ListenPort int
	Peers      []Peer
}

// Peer is another node, or a client (Client set, Node empty). A client
// has no endpoint: it roams, and always starts the session.
type Peer struct {
	Node       string `json:",omitempty"`
	Client     string `json:",omitempty"`
	PublicKey  string
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
}

// ClientConfig is a client's side of the overlay, as wlnet client prints
// it for wg-quick: its address, and every node as a peer (Node set).
type ClientConfig struct {
	Name    string
	Address netip.Addr
	MTU     int
	Peers   []Peer
}

// NoEndpoint lists the nodes the configuration has no endpoint for: over
// transport.link, those without nodes.<name>.endpoint.
func (c *ClientConfig) NoEndpoint() []string {
	var out []string
	for _, p := range c.Peers {
		if !p.Endpoint.IsValid() {
			out = append(out, p.Node)
		}
	}
	return out
}

// ClientKeepalive keeps a client's sessions, and the NAT mappings in front
// of it, alive: nodes never start one toward a client.
const ClientKeepalive = 25

type Workload struct {
	Name    string // the declared workload; one instance per node
	Node    string
	Host    string // name in the hosts file: Name, or Name.Node for a multi-node workload
	Kind    decl.Kind
	Address netip.Addr  // ULA: identity, overlay traffic
	User    string      // process
	UID     int         // process (fact)
	Source  decl.Source // process: bound means no per-user rule
	Link    string      // netns: host side of its veth
	Netns   string      // netns: /run/netns/<Netns>
	Ports   map[string]decl.Port
}
