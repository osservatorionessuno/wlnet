// Package facts discovers on a node the facts compile needs from it: its
// underlay interface and addresses and MTU (or, over an existing WireGuard
// link, that link's MTU), the uids of its workloads' users and its
// WireGuard public key. The only thing it may create is the node's
// WireGuard private key, when asked to.
package facts

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// cgnat is the shared address space (RFC 6598), as unreachable to a peer
// as RFC 1918.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Discoverer discovers one node's facts.
type Discoverer struct {
	Run apply.Runner
	// LookupUID returns a user's numeric uid.
	LookupUID func(name string) (int, error)
	// Interface overrides the default route's interface.
	Interface string
	// Underlay overrides the address peers reach, which a node behind 1:1
	// NAT cannot see on its interface.
	Underlay netip.Prefix
	// KeyFile is the node's WireGuard private key; GenKey creates it if missing.
	KeyFile string
	GenKey  bool
}

// New returns a Discoverer for the host.
func New() *Discoverer {
	return &Discoverer{Run: apply.Exec{}, KeyFile: filepath.Join(apply.DefaultDir, plan.KeyFile), LookupUID: func(name string) (int, error) {
		u, err := user.Lookup(name)
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(u.Uid)
	}}
}

// Result holds the discovered facts and warnings about what could not be
// discovered.
type Result struct {
	Facts    decl.NodeFacts
	Warnings []string
}

type route struct {
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
}

type link struct {
	MTU      int `json:"mtu"`
	AddrInfo []struct {
		Family     string `json:"family"`
		Local      string `json:"local"`
		PrefixLen  int    `json:"prefixlen"`
		Scope      string `json:"scope"`
		Temporary  bool   `json:"temporary"`
		Deprecated bool   `json:"deprecated"`
	} `json:"addr_info"`
}

func (x *Discoverer) json(out any, args ...string) error {
	s, err := x.Run.Run("ip", args...)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(s), out)
}

// Discover returns node's facts under declarations d.
func (x *Discoverer) Discover(d *decl.Declarations, node string) (*Result, error) {
	if _, ok := d.Nodes[node]; !ok {
		return nil, fmt.Errorf("node %q not declared", node)
	}
	r := &Result{}
	f := &r.Facts
	warn := func(format string, a ...any) { r.Warnings = append(r.Warnings, fmt.Sprintf(format, a...)) }

	// An existing link knows its peers' endpoints: the underlay is not needed.
	if d.Transport.Link == "" {
		if err := x.underlay(d, f, warn); err != nil {
			return nil, err
		}
	} else {
		var unused []string
		if x.Interface != "" {
			unused = append(unused, "-interface")
		}
		if x.Underlay.IsValid() {
			unused = append(unused, "-underlay")
		}
		if x.GenKey {
			unused = append(unused, "-genkey")
		}
		if len(unused) > 0 {
			warn("%s: not used with transport.link", strings.Join(unused, ", "))
		}
	}

	for _, name := range slices.Sorted(maps.Keys(d.Workloads)) {
		w := d.Workloads[name]
		// A user is a process workload's identity or a rootless workload's
		// namespace owner.
		if w.User == "" || !w.Node.Has(d, node) {
			continue
		}
		uid, err := x.LookupUID(w.User)
		if err != nil {
			warn("user %s (workload %s): %v", w.User, name, err)
			continue
		}
		if f.Users == nil {
			f.Users = map[string]int{}
		}
		f.Users[w.User] = uid
	}

	if d.Transport.Mode == decl.ModeWireGuard {
		if err := plan.CheckTransportLink(d.Transport.Link); err != nil {
			return nil, fmt.Errorf("transport.link: %w", err)
		}
		if l := d.Transport.Link; l != "" {
			key, err := x.Run.Run("wg", "show", l, "public-key")
			if err != nil {
				return nil, fmt.Errorf("transport link %s: %w", l, err)
			}
			f.WireGuardPublicKey = strings.TrimSpace(key)
			var ls []link
			switch err := x.json(&ls, "-j", "link", "show", "dev", l); {
			case err != nil:
				warn("transport link %s: MTU unknown (%v), compile assumes 1420", l, err)
			case len(ls) == 0 || ls[0].MTU == 0:
				warn("transport link %s: MTU unknown, compile assumes 1420", l)
			default:
				f.LinkMTU = ls[0].MTU
			}
		} else {
			pub, err := x.publicKey()
			if err != nil {
				return nil, err
			}
			f.WireGuardPublicKey = pub
		}
	}
	return r, nil
}

// publicKey derives the public key from the node's private key, creating the
// private key first when GenKey is set.
func (x *Discoverer) publicKey() (string, error) {
	b, err := os.ReadFile(x.KeyFile)
	if errors.Is(err, os.ErrNotExist) && x.GenKey {
		// As wg genkey does: 32 random bytes, clamped for X25519.
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		k[0] &= 248
		k[31] = k[31]&127 | 64
		b = []byte(base64.StdEncoding.EncodeToString(k) + "\n")
		if err := os.MkdirAll(filepath.Dir(x.KeyFile), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(x.KeyFile, b, 0o600); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", fmt.Errorf("WireGuard private key: %w (create it with wg genkey, or pass -genkey)", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("%s: not a WireGuard private key (base64 of 32 bytes)", x.KeyFile)
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// Write prints r as a facts.yml fragment for node, ready to merge into the
// facts of every node. Warnings become comments.
func Write(w io.Writer, node string, r *Result) error {
	f := r.Facts
	var b strings.Builder
	b.WriteString("# Discovered by wlnet facts. Merge into facts.yml under nodes:.\n")
	for _, s := range r.Warnings {
		fmt.Fprintf(&b, "# warning: %s\n", s)
	}
	fmt.Fprintf(&b, "nodes:\n  %s:\n", node)
	field := func(k string, v any) { fmt.Fprintf(&b, "    %s: %v\n", k, v) }
	if f.Underlay.IsValid() {
		field("underlay", f.Underlay)
	}
	if f.Interface != "" {
		field("interface", f.Interface)
	}
	if f.Underlay6.IsValid() {
		field("underlay6", f.Underlay6)
	}
	if f.Gateway6.IsValid() {
		field("gateway6", f.Gateway6)
	}
	if f.MTU != 0 {
		field("mtu", f.MTU)
	}
	if f.LinkMTU != 0 {
		field("link_mtu", f.LinkMTU)
	}
	if len(f.Users) > 0 {
		var us []string
		for _, u := range slices.Sorted(maps.Keys(f.Users)) {
			us = append(us, fmt.Sprintf("%s: %d", u, f.Users[u]))
		}
		field("users", "{ "+strings.Join(us, ", ")+" }")
	}
	if f.WireGuardPublicKey != "" {
		field("wireguard_public_key", f.WireGuardPublicKey)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// underlay discovers the interface peers reach this node on, its addresses,
// MTU and IPv6 gateway.
func (x *Discoverer) underlay(d *decl.Declarations, f *decl.NodeFacts, warn func(string, ...any)) error {
	var def4, def6 []route
	_ = x.json(&def4, "-j", "route", "show", "default")
	_ = x.json(&def6, "-j", "-6", "route", "show", "default")
	f.Interface = x.Interface
	switch {
	case f.Interface != "":
	case len(def4) > 0:
		f.Interface = def4[0].Dev
	case len(def6) > 0:
		f.Interface = def6[0].Dev
	default:
		return errors.New("no default route to find the underlay interface: pass -interface")
	}

	var links []link
	if err := x.json(&links, "-j", "addr", "show", "dev", f.Interface); err != nil {
		return fmt.Errorf("interface %s: %w", f.Interface, err)
	}
	if len(links) == 0 {
		return fmt.Errorf("interface %s: not found", f.Interface)
	}
	f.MTU = links[0].MTU
	var v4, v6 netip.Prefix
	for _, a := range links[0].AddrInfo {
		p, err := netip.ParsePrefix(a.Local + "/" + strconv.Itoa(a.PrefixLen))
		if err != nil || a.Scope != "global" || a.Temporary || a.Deprecated {
			continue
		}
		switch {
		case a.Family == "inet" && !v4.IsValid():
			v4 = p
		case a.Family == "inet6" && !v6.IsValid():
			v6 = p
		}
	}
	f.Underlay, f.Underlay6 = v4, v6
	if !v4.IsValid() {
		f.Underlay = v6
	}
	switch a := f.Underlay.Addr(); {
	case x.Underlay.IsValid():
		f.Underlay = x.Underlay
	case !f.Underlay.IsValid():
		warn("no global address on %s: underlay unknown", f.Interface)
	case d.Transport.Mode == decl.ModeWireGuard && (a.IsPrivate() || cgnat.Contains(a)):
		warn("underlay %s is a private address: if peers reach this node through NAT (most clouds), "+
			"set underlay to its public address (-underlay)", a)
	}
	if d.Transport.Mode == decl.ModeRouted && v6.IsValid() && v6.Bits() == 128 {
		warn("underlay6 %s is a /128: no peer will look on-link, so every route goes via gateway6; "+
			"set the segment's prefix if the nodes share one", v6)
	}
	for _, rt := range def6 {
		if rt.Dev == f.Interface {
			f.Gateway6, _ = netip.ParseAddr(rt.Gateway)
			break
		}
	}
	return nil
}
