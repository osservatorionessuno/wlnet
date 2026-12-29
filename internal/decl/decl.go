// Package decl holds the compiler's inputs: declarations, written by
// people, and facts, discovered on the machines. Unknown keys are errors,
// so a typo never silently becomes a default.
package decl

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Mode is the node-to-node transport.
type Mode string

const (
	ModeRouted    Mode = "routed"
	ModeWireGuard Mode = "wireguard"
)

// Kind is how a workload attaches to the overlay.
type Kind string

const (
	// KindProcess is an address on wln0 bound to a user's processes.
	KindProcess Kind = "process"
	// KindNetns is a network namespace at /run/netns/wln-<node>.<workload>,
	// created by apply and joined by path (podman --network ns:, systemd
	// NetworkNamespacePath=), or adopted from a container (NetnsFrom).
	KindNetns Kind = "netns"
)

// NetnsRuntime is the runtime whose containers' namespaces netns_from
// adopts.
const NetnsRuntime = "docker"

// Declarations describe the overlay, written by people.
type Declarations struct {
	Overlay   Overlay             `yaml:"overlay"`
	Transport Transport           `yaml:"transport"`
	Policy    Policy              `yaml:"policy"`
	Nodes     map[string]Node     `yaml:"nodes"`
	Workloads map[string]Workload `yaml:"workloads"`
	Clients   map[string]Client   `yaml:"clients"`
	// Groups name lists of workloads and clients, usable in flows.
	Groups map[string]StringList `yaml:"groups"`
	Flows  []Flow                `yaml:"flows"`
}

// Client is a device outside the overlay, such as a person's laptop, that
// joins as a WireGuard peer of every node. Its private key stays on it.
type Client struct {
	PublicKey string `yaml:"public_key"`
}

// Overlay is the IPv6-only addressing: a ULA /48 (RFC 4193), one /64 per
// node.
type Overlay struct {
	// Prefix is a randomly generated ULA /48, e.g. fdca:cf60:e073::/48:
	// printf 'fd%s:%s%s:%s%s::/48\n' $(od -An -N5 -tx1 /dev/urandom)
	Prefix netip.Prefix `yaml:"prefix"`
	Domain string       `yaml:"domain"` // the names' suffix, e.g. wln for db.wln
	// Hosts makes apply up keep the names in /etc/hosts and in adopted
	// Docker holders' hosts files.
	Hosts bool `yaml:"hosts"`
}

// PrefixBits is the required length of Overlay.Prefix; nodes get /64s.
const (
	PrefixBits = 48
	NodeBits   = 64
)

type Transport struct {
	Mode Mode `yaml:"mode"`
	MTU  int  `yaml:"mtu"` // 0: the smallest underlay MTU minus transport overhead
	// Underlay "private" (routed only) declares a private underlay whose
	// IPv6 addresses are global, as in a VPC. Unset, routed mode refuses
	// global underlay addresses, which it cannot tell from the internet.
	Underlay string `yaml:"underlay"`
	// Link (wireguard only) names an existing WireGuard device managed
	// elsewhere. The overlay routes over it but never configures it, so the
	// operator adds each node's /64 to that node's peer AllowedIPs.
	Link string `yaml:"link"`
}

type Node struct {
	// Index is the node's 16-bit subnet ID: node 1 owns <prefix>:1::/64.
	// It is explicit so adding a node never renumbers the others. 0 is
	// reserved.
	Index int `yaml:"index"`
	// Policy overrides Policy.Mode for this node (e.g. log during a rollout).
	Policy PolicyMode `yaml:"policy"`
	// Endpoint is where clients reach this node's WireGuard, an address and
	// port, when it is not the underlay address other nodes use, such as a
	// private one. ClientEndpoint parses it.
	Endpoint string `yaml:"endpoint"`
}

// ClientEndpoint is Endpoint parsed, or the zero AddrPort if unset or
// invalid (Validate reports it).
func (n Node) ClientEndpoint() netip.AddrPort {
	e, _ := netip.ParseAddrPort(n.Endpoint)
	return e
}

// PolicyMode is what happens to traffic into the overlay that no flow
// allows.
type PolicyMode string

const (
	PolicyEnforce PolicyMode = "enforce" // dropped (default)
	PolicyLog     PolicyMode = "log"     // counted and logged, let through
	PolicyOff     PolicyMode = "off"     // identity layer only
)

type Policy struct {
	Mode PolicyMode `yaml:"mode"` // empty = enforce
}

// Port is a declared port, in YAML either a number (TCP) or
// { port: N, proto: tcp|udp }.
type Port struct {
	Port  int    `yaml:"port"`
	Proto string `yaml:"proto"`
}

func (p *Port) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		p.Proto = "tcp"
		return n.Decode(&p.Port)
	}
	// Node.Decode does not inherit the decoder's KnownFields, so a typo
	// would silently mean tcp.
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Value != "port" && k.Value != "proto" {
				return fmt.Errorf("line %d: field %s not found in a port (port, proto)", k.Line, k.Value)
			}
		}
	}
	type plain Port
	var v plain
	if err := n.Decode(&v); err != nil {
		return err
	}
	*p = Port(v)
	if p.Proto == "" {
		p.Proto = "tcp"
	}
	return nil
}

type Source string

const SourceBound Source = "bound"

type Workload struct {
	// Node is one node, a list, or "*" for every declared node. A list or
	// "*" declares one instance per node, named <workload>.<node>.
	Node NodeSelector `yaml:"node"`
	Kind Kind         `yaml:"kind"`
	// User is, for process, the identity the address is bound to. For
	// netns, it is the rootless Podman user whose user namespace owns the
	// namespace, unset for root's.
	User string `yaml:"user"`
	// Source "bound" (process only) says the application binds its
	// connections to its ULA itself, so it needs no per-user routing rule.
	Source Source          `yaml:"source"`
	Ports  map[string]Port `yaml:"ports"`
	// Address pins the workload's overlay address inside its node's /64.
	// Unset, the interface ID is hashed from the workload's name, so it
	// never depends on which other workloads exist.
	Address netip.Addr `yaml:"address"`
	// NetnsFrom (netns only) is "<runtime>:<container>": apply adopts that
	// running container's network namespace instead of creating one, for
	// runtimes that cannot join one by path. With Docker, the app container
	// then uses --network container:<container>.
	NetnsFrom string `yaml:"netns_from"`
}

// Flow allows traffic from one or more workloads to one or more
// destinations, each "workload" (all its ports) or "workload:port".
type Flow struct {
	From StringList `yaml:"from"`
	To   StringList `yaml:"to"`
}

// NodeSelector is a workload's node: a name, a list of names, or "*".
type NodeSelector struct {
	names []string
	multi bool // declared as a list or "*": instances are named per node
}

// On selects a single node.
func On(node string) NodeSelector { return NodeSelector{names: []string{node}} }

// OnEach selects several nodes ("*" for every declared one).
func OnEach(nodes ...string) NodeSelector { return NodeSelector{names: nodes, multi: true} }

func (s *NodeSelector) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Value != "*" {
		*s = On(n.Value)
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		*s = OnEach("*")
		return nil
	}
	var names []string
	if err := n.Decode(&names); err != nil {
		return err
	}
	*s = OnEach(names...)
	return nil
}

// Multi reports whether the workload has one instance per node, named
// <workload>.<node>.
func (s NodeSelector) Multi() bool { return s.multi }

// Nodes returns the selected nodes among d's, sorted.
func (s NodeSelector) Nodes(d *Declarations) []string {
	if s.multi && len(s.names) == 1 && s.names[0] == "*" {
		return slices.Sorted(maps.Keys(d.Nodes))
	}
	out := slices.Clone(s.names)
	slices.Sort(out)
	return out
}

// Has reports whether the workload has an instance on node.
func (s NodeSelector) Has(d *Declarations, node string) bool {
	return slices.Contains(s.Nodes(d), node)
}

// StringList accepts a scalar or a sequence.
type StringList []string

func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*s = StringList{n.Value}
		return nil
	case yaml.SequenceNode:
		var l []string
		if err := n.Decode(&l); err != nil {
			return err
		}
		*s = l
		return nil
	}
	return fmt.Errorf("line %d: expected a string or a list of strings", n.Line)
}

// Facts holds what only the machines know, as wlnet facts discovers it.
type Facts struct {
	Nodes map[string]NodeFacts `yaml:"nodes"`
}

type NodeFacts struct {
	// Underlay is the address other nodes reach this one at, of either
	// family, with its prefix, e.g. 203.0.113.10/32.
	Underlay netip.Prefix `yaml:"underlay"`
	// Interface carries the underlay, e.g. eth0.
	Interface string `yaml:"interface"`
	MTU       int    `yaml:"mtu"` // underlay MTU; 0 = 1500
	// LinkMTU is transport.link's MTU on this node; 0 = 1420, as wg-quick.
	LinkMTU int `yaml:"link_mtu"`

	// Routed mode only. An IPv6 route needs an IPv6 next hop, so the
	// underlay segment must carry global or unique-local IPv6 (link-local
	// cannot tell whether two nodes share a segment). Underlay6 is this
	// node's address there with its on-link prefix, e.g. fd00:a::11/64.
	// Gateway6 is the segment's router, possibly link-local, which must
	// route off-link nodes' /64s.
	Underlay6 netip.Prefix `yaml:"underlay6"`
	Gateway6  netip.Addr   `yaml:"gateway6"`

	// Users maps each workload user on this node to its numeric uid.
	Users map[string]int `yaml:"users"`

	WireGuardPublicKey string `yaml:"wireguard_public_key"`
	WireGuardPort      int    `yaml:"wireguard_port"` // 0 = 51820
}

func LoadDeclarations(path string) (*Declarations, error) {
	var d Declarations
	if err := loadStrict(path, &d); err != nil {
		return nil, err
	}
	if err := d.Validate(); err != nil {
		return nil, fmt.Errorf("%s:\n%w", path, err)
	}
	return &d, nil
}

func LoadFacts(path string) (*Facts, error) {
	var f Facts
	if err := loadStrict(path, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func loadStrict(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

var containerRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// maxHostname is the longest name in a hosts file, as DNS.
const maxHostname = 253

// MaxName is the longest name of a node, workload, client, group or port:
// a DNS label, as names become labels in hosts files (web.node1.wln).
const MaxName = 63

// checkName returns why n cannot be a name.
func checkName(n string) error {
	switch {
	case !nameRE.MatchString(n):
		return errors.New("invalid name (lowercase letters, digits, '-')")
	case len(n) > MaxName:
		return fmt.Errorf("name longer than %d characters (names are DNS labels)", MaxName)
	}
	return nil
}

// checkDomain returns why d cannot be the names' suffix in hosts files.
// The last label must start with a letter, or a name under it could read
// as an IPv4 address (10.0x1f is 10.0.0.31).
func checkDomain(d string) error {
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if len(l) > 63 || !nameRE.MatchString(l) || strings.HasSuffix(l, "-") {
			return errors.New("not a domain name (labels of a-z, 0-9 and -, at most 63 characters, separated by dots)")
		}
	}
	switch last := labels[len(labels)-1]; {
	case len(d) > 253:
		return errors.New("longer than 253 characters")
	case last[0] < 'a' || last[0] > 'z':
		return errors.New("its last label must start with a letter, or names under it could read as IPv4 addresses")
	case last == "localhost":
		return errors.New("localhost names are answered by resolvers themselves, never from a hosts file")
	}
	return nil
}

func hasKey[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

// Members returns the workloads and clients a flow's name stands for: a
// group's members, or the name itself.
func (d *Declarations) Members(name string) []string {
	if g, ok := d.Groups[name]; ok {
		return g
	}
	return []string{name}
}

// ValidWireGuardKey reports whether s is a WireGuard key as wg prints it.
func ValidWireGuardKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// Validate checks the declarations without facts and returns every
// problem found.
func (d *Declarations) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	o := d.Overlay
	switch {
	case !o.Prefix.IsValid():
		add("overlay.prefix: missing or invalid")
	case !o.Prefix.Addr().Is6() || o.Prefix.Addr().Is4In6():
		add("overlay.prefix: must be IPv6 (the overlay is IPv6-only)")
	case o.Prefix.Bits() != PrefixBits:
		add("overlay.prefix: must be a /%d, got /%d", PrefixBits, o.Prefix.Bits())
	case o.Prefix != o.Prefix.Masked():
		add("overlay.prefix: %s has host bits set (did you mean %s?)", o.Prefix, o.Prefix.Masked())
	case o.Prefix.Addr().As16()[0] != 0xfd:
		add("overlay.prefix: %s is not a ULA (fd00::/8); generate a random one", o.Prefix)
	case o.Prefix.Addr().As16()[1] == 0 && o.Prefix.Addr().As16()[2] == 0 &&
		o.Prefix.Addr().As16()[3] == 0 && o.Prefix.Addr().As16()[4] == 0 && o.Prefix.Addr().As16()[5] == 0:
		add("overlay.prefix: fd00::/48 has no random Global ID; generate one (RFC 4193)")
	}

	var domainErr error
	if o.Domain != "" {
		if domainErr = checkDomain(o.Domain); domainErr != nil {
			add("overlay.domain: %q: %v", o.Domain, domainErr)
		}
	}
	if o.Hosts && o.Domain == "" {
		add("overlay.hosts: needs overlay.domain (bare names could shadow the machines' own)")
	}

	modes := map[string]PolicyMode{"policy.mode": d.Policy.Mode}
	for _, n := range slices.Sorted(maps.Keys(d.Nodes)) {
		modes["nodes."+n+".policy"] = d.Nodes[n].Policy
	}
	for _, where := range slices.Sorted(maps.Keys(modes)) {
		switch modes[where] {
		case "", PolicyEnforce, PolicyLog, PolicyOff:
		default:
			add("%s: %q, want enforce, log or off", where, modes[where])
		}
	}

	switch d.Transport.Mode {
	case ModeRouted, ModeWireGuard:
	default:
		add("transport.mode: %q, want %q or %q", d.Transport.Mode, ModeRouted, ModeWireGuard)
	}
	if d.Transport.Link != "" && d.Transport.Mode != ModeWireGuard {
		add("transport.link: only with mode wireguard")
	}
	switch u := d.Transport.Underlay; {
	case u != "" && u != "private":
		add("transport.underlay: %q, want private or unset", u)
	case u != "" && d.Transport.Mode != ModeRouted:
		add("transport.underlay: only with mode routed")
	}
	if d.Transport.MTU != 0 && (d.Transport.MTU < 1280 || d.Transport.MTU > 9000) {
		add("transport.mtu: %d out of range (1280, the IPv6 minimum, to 9000; or 0 for auto)", d.Transport.MTU)
	}

	if len(d.Nodes) == 0 {
		add("nodes: none declared")
	}
	const maxIndex = 1<<(NodeBits-PrefixBits) - 1
	byIndex := map[int]string{}
	for _, name := range slices.Sorted(maps.Keys(d.Nodes)) {
		n := d.Nodes[name]
		if err := checkName(name); err != nil {
			add("nodes.%s: %v", name, err)
		}
		if n.Index < 1 || n.Index > maxIndex {
			add("nodes.%s: index %d out of range 1-%d", name, n.Index, maxIndex)
		}
		if other, dup := byIndex[n.Index]; dup {
			add("nodes.%s: index %d already used by %s", name, n.Index, other)
		}
		byIndex[n.Index] = name
	}

	for _, name := range slices.Sorted(maps.Keys(d.Workloads)) {
		w := d.Workloads[name]
		where := "workloads." + name
		if err := checkName(name); err != nil {
			add("%s: %v", where, err)
		}
		if _, clash := d.Nodes[name]; clash {
			add("%s: name clashes with a node (they share the overlay's name space)", where)
		}
		seen := map[string]bool{}
		switch {
		case len(w.Node.names) == 0:
			add("%s: node missing", where)
		case w.Node.multi && slices.Contains(w.Node.names, "*") && len(w.Node.names) > 1:
			add("%s.node: \"*\" is every node; it cannot be combined with names", where)
		default:
			for _, n := range w.Node.Nodes(d) {
				if _, ok := d.Nodes[n]; !ok {
					add("%s: node %q not declared", where, n)
				}
				if seen[n] {
					add("%s.node: %q listed twice", where, n)
				}
				seen[n] = true
			}
		}
		if w.Address.IsValid() && w.Node.multi {
			add("%s.address: a pin names one node's address; not with a list of nodes or \"*\"", where)
		}
		switch w.Kind {
		case KindProcess:
			if w.User == "" {
				add("%s: kind %s needs user (the identity its address is bound to)", where, w.Kind)
			}
		case KindNetns:
			if w.User != "" && w.NetnsFrom != "" {
				add("%s: user and netns_from exclude each other: an adopted namespace is its container's", where)
			}
		default:
			add("%s: kind %q, want process or netns", where, w.Kind)
		}
		if w.NetnsFrom != "" {
			rt, c, _ := strings.Cut(w.NetnsFrom, ":")
			switch {
			case w.Kind != KindNetns:
				add("%s.netns_from: only for kind netns", where)
			case rt != NetnsRuntime:
				add("%s.netns_from: runtime %q, want %s (as %s:container)", where, rt, NetnsRuntime, NetnsRuntime)
			case !containerRE.MatchString(c):
				add("%s.netns_from: %q is not a container name", where, c)
			}
		}
		switch {
		case w.Source != "" && w.Source != SourceBound:
			add("%s.source: %q, want bound or unset", where, w.Source)
		case w.Source != "" && w.Kind != KindProcess:
			add("%s.source: only for kind process", where)
		}
		for p, port := range w.Ports {
			if err := checkName(p); err != nil {
				add("%s.ports: %q: %v", where, p, err)
			}
			if port.Port < 1 || port.Port > 65535 {
				add("%s.ports.%s: %d out of range", where, p, port.Port)
			}
			if port.Proto != "tcp" && port.Proto != "udp" {
				add("%s.ports.%s: proto %q, want tcp or udp", where, p, port.Proto)
			}
		}
		if w.Address.IsValid() && (!w.Address.Is6() || w.Address.Is4In6()) {
			add("%s.address: must be IPv6", where)
		}
	}

	// Hosts files name <node>.<domain> and <workload>[.<node>].<domain>,
	// at most 253 characters each, as DNS. With an invalid domain, only
	// the domain's error is reported.
	fqdn := func(n string) string {
		if o.Domain == "" {
			return n
		}
		return n + "." + o.Domain
	}
	for _, name := range slices.Sorted(maps.Keys(d.Nodes)) {
		if domainErr != nil {
			break
		}
		if l := len(fqdn(name)); l > maxHostname {
			add("nodes.%s: its name with the domain is %d characters, over %d", name, l, maxHostname)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Workloads)) {
		if domainErr != nil {
			break
		}
		w := d.Workloads[name]
		for _, n := range w.Node.Nodes(d) {
			host := name
			if w.Node.Multi() {
				host += "." + n
			}
			if l := len(fqdn(host)); l > maxHostname {
				add("workloads.%s: its name %s with the domain is %d characters, over %d", name, host, l, maxHostname)
				break
			}
		}
	}

	wireguard := d.Transport.Mode == ModeWireGuard
	for _, name := range slices.Sorted(maps.Keys(d.Nodes)) {
		s := d.Nodes[name].Endpoint
		if s == "" {
			continue
		}
		e, err := netip.ParseAddrPort(s)
		a := e.Addr()
		switch {
		case !wireguard:
			add("nodes.%s.endpoint: only with mode wireguard (clients use it)", name)
		case err != nil:
			add("nodes.%s.endpoint: %q is not an address and port, such as 203.0.113.10:51820 "+
				"or [2001:db8::10]:51820 (names are not supported)", name, s)
		case e.Port() == 0:
			add("nodes.%s.endpoint: %s has no port", name, e)
		case a.Is4In6():
			add("nodes.%s.endpoint: %s is an IPv4 address; write it as %s", name, e,
				netip.AddrPortFrom(a.Unmap(), e.Port()))
		case a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() ||
			a.IsLinkLocalUnicast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
			add("nodes.%s.endpoint: %s is not an address a client can reach", name, e)
		}
	}

	if len(d.Clients) > 0 && !wireguard {
		add("clients: only with mode wireguard (each client is a WireGuard peer of every node)")
	}
	keyOwner := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(d.Clients)) {
		c := d.Clients[name]
		where := "clients." + name
		if err := checkName(name); err != nil {
			add("%s: %v", where, err)
		}
		if _, clash := d.Nodes[name]; clash {
			add("%s: name clashes with a node (they share the overlay's name space)", where)
		}
		if _, clash := d.Workloads[name]; clash {
			add("%s: name clashes with a workload (they share the overlay's name space)", where)
		}
		switch other, dup := keyOwner[c.PublicKey]; {
		case !ValidWireGuardKey(c.PublicKey):
			add("%s.public_key: not a WireGuard key (base64 of 32 bytes, as wg pubkey prints)", where)
		case dup:
			add("%s.public_key: already %s's; each client needs its own key", where, other)
		}
		keyOwner[c.PublicKey] = name
	}

	for _, name := range slices.Sorted(maps.Keys(d.Groups)) {
		where := "groups." + name
		if err := checkName(name); err != nil {
			add("%s: %v", where, err)
		}
		switch {
		case hasKey(d.Nodes, name):
			add("%s: name clashes with a node (they share the overlay's name space)", where)
		case hasKey(d.Workloads, name):
			add("%s: name clashes with a workload (they share the overlay's name space)", where)
		case hasKey(d.Clients, name):
			add("%s: name clashes with a client (they share the overlay's name space)", where)
		}
		if len(d.Groups[name]) == 0 {
			add("%s: no members", where)
		}
		seen := map[string]bool{}
		for _, m := range d.Groups[name] {
			if !hasKey(d.Workloads, m) && !hasKey(d.Clients, m) {
				add("%s: unknown member %q (a workload or client)", where, m)
			}
			if seen[m] {
				add("%s: %q listed twice", where, m)
			}
			seen[m] = true
		}
	}

	for i, f := range d.Flows {
		where := fmt.Sprintf("flows[%d]", i)
		if len(f.From) == 0 || len(f.To) == 0 {
			add("%s: needs from and to", where)
		}
		for _, s := range f.From {
			if !hasKey(d.Workloads, s) && !hasKey(d.Clients, s) && !hasKey(d.Groups, s) {
				add("%s: unknown source %q (a workload, client or group)", where, s)
			}
		}
		for _, t := range f.To {
			name, port, hasPort := strings.Cut(t, ":")
			if members, ok := d.Groups[name]; ok {
				if hasPort {
					add("%s: %q: a group takes no port; it means every port of each member", where, t)
				}
				for i, m := range members {
					if !hasKey(d.Workloads, m) && !hasKey(d.Clients, m) || slices.Contains(members[:i], m) {
						continue // reported with the group
					}
					if hasKey(d.Clients, m) {
						add("%s: destination group %q has client %q, and clients take no connections", where, name, m)
					} else if len(d.Workloads[m].Ports) == 0 {
						add("%s: destination group %q has %q, which has no ports", where, name, m)
					}
				}
				continue
			}
			if hasKey(d.Clients, name) {
				add("%s: destination %q is a client, and clients take no connections", where, name)
				continue
			}
			w, ok := d.Workloads[name]
			if !ok {
				add("%s: unknown destination %q (a workload or group)", where, name)
				continue
			}
			if len(w.Ports) == 0 {
				add("%s: destination %q has no ports", where, name)
			}
			if hasPort {
				if _, ok := w.Ports[port]; !ok {
					add("%s: %q has no port named %q", where, name, port)
				}
			}
		}
	}

	return errors.Join(errs...)
}
