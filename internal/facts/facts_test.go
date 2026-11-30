package facts

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
)

type fake struct {
	out map[string]string
}

// A key pair from RFC 7748, section 6.1, in WireGuard's encoding.
const (
	priv = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
	pub  = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
)

func (f *fake) Run(name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	if o, ok := f.out[c]; ok {
		return o, nil
	}
	return "", errors.New("unexpected: " + c)
}

const (
	def4 = `[{"dst":"default","gateway":"192.168.10.1","dev":"eth0"}]`
	def6 = `[{"dst":"default","gateway":"fd00:a::1","dev":"eth0"}]`
	eth0 = `[{"ifname":"eth0","mtu":1500,"addr_info":[
		{"family":"inet","local":"192.168.10.11","prefixlen":24,"scope":"global"},
		{"family":"inet6","local":"2001:db8::99","prefixlen":64,"scope":"global","temporary":true},
		{"family":"inet6","local":"fd00:a::11","prefixlen":64,"scope":"global"},
		{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}]`
)

func lab(t *testing.T) *decl.Declarations {
	t.Helper()
	d, _ := labtest.Load(t)
	return d
}

func discoverer(t *testing.T) (*Discoverer, *fake) {
	f := &fake{out: map[string]string{
		"ip -j route show default":    def4,
		"ip -j -6 route show default": def6,
		"ip -j addr show dev eth0":    eth0,
	}}
	key := filepath.Join(t.TempDir(), "wireguard.key")
	return &Discoverer{Run: f, KeyFile: key, LookupUID: func(name string) (int, error) {
		if uid, ok := map[string]int{"www-data": 33, "app": 1002, "dev": 1004}[name]; ok {
			return uid, nil
		}
		return 0, errors.New("unknown user " + name)
	}}, f
}

func TestDiscover(t *testing.T) {
	x, _ := discoverer(t)
	if err := os.WriteFile(x.KeyFile, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := x.Discover(lab(t), "n1")
	if err != nil {
		t.Fatal(err)
	}
	f := r.Facts
	if f.Interface != "eth0" || f.Underlay.String() != "192.168.10.11/24" || f.MTU != 1500 ||
		f.Underlay6.String() != "fd00:a::11/64" || f.Gateway6.String() != "fd00:a::1" {
		t.Fatalf("network facts: %+v", f)
	}
	// Only the users that n1's workloads declare are looked up.
	if len(f.Users) != 2 || f.Users["www-data"] != 33 || f.Users["app"] != 1002 {
		t.Fatalf("users: %v", f.Users)
	}
	// On n2, a rootless workload's owner is looked up too.
	r2, err := x.Discover(lab(t), "n2")
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Facts.Users) != 1 || r2.Facts.Users["dev"] != 1004 {
		t.Fatalf("n2 users: %v", r2.Facts.Users)
	}
	if f.WireGuardPublicKey != pub {
		t.Fatalf("key: %q", f.WireGuardPublicKey)
	}

	var b bytes.Buffer
	if err := Write(&b, "n1", r); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "facts.yml")
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := decl.LoadFacts(path)
	if err != nil {
		t.Fatalf("%v in:\n%s", err, b.String())
	}
	if got := loaded.Nodes["n1"]; got.Underlay != f.Underlay || got.Users["app"] != 1002 || got.WireGuardPublicKey != pub {
		t.Fatalf("reloaded: %+v", got)
	}
}

func TestDiscoverWarningsAndKeys(t *testing.T) {
	// A declared user missing on the node is a warning, not an error.
	x, _ := discoverer(t)
	x.LookupUID = func(string) (int, error) { return 0, errors.New("unknown user") }
	x.GenKey = true
	r, err := x.Discover(lab(t), "n1")
	if err != nil {
		t.Fatal(err)
	}
	users := 0
	for _, w := range r.Warnings {
		if strings.HasPrefix(w, "user ") {
			users++
		}
	}
	if users != 2 || len(r.Facts.Users) != 0 {
		t.Fatalf("warnings %v users %v", r.Warnings, r.Facts.Users)
	}
	// -genkey creates a root-only private key, and the public key is
	// derived from it as wg pubkey would.
	if fi, err := os.Stat(x.KeyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("genkey: %v %v", fi, err)
	}
	b, _ := os.ReadFile(x.KeyFile)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 32 || raw[0]&7 != 0 || raw[31]&192 != 64 {
		t.Fatalf("generated key %q: not a clamped X25519 key", b)
	}
	k, _ := ecdh.X25519().NewPrivateKey(raw)
	if want := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()); r.Facts.WireGuardPublicKey != want {
		t.Fatalf("public key %q, want %q", r.Facts.WireGuardPublicKey, want)
	}

	// -genkey on a fresh node, where the key's directory does not exist yet.
	x, _ = discoverer(t)
	x.KeyFile = filepath.Join(t.TempDir(), "etc/wlnet/wireguard.key")
	x.GenKey = true
	if _, err := x.Discover(lab(t), "n1"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Dir(x.KeyFile)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("key directory: %v %v", fi, err)
	}

	// No key and no -genkey.
	x, _ = discoverer(t)
	if _, err := x.Discover(lab(t), "n1"); err == nil || !strings.Contains(err.Error(), "-genkey") {
		t.Fatalf("missing key: %v", err)
	}

	// An existing link supplies its key and MTU, so no private key is
	// needed, and the underlay is not looked at: the fake answers nothing
	// about it, and nothing about it is reported.
	x, f := discoverer(t)
	f.out = map[string]string{
		"wg show wg0 public-key":  "LINKPUB\n",
		"ip -j link show dev wg0": `[{"ifname":"wg0","mtu":1420}]`,
	}
	d := lab(t)
	d.Transport.Link = "wg0"
	r, err = x.Discover(d, "n1")
	if err != nil {
		t.Fatal(err)
	}
	want := decl.NodeFacts{WireGuardPublicKey: "LINKPUB", LinkMTU: 1420, Users: map[string]int{"www-data": 33, "app": 1002}}
	if !reflect.DeepEqual(r.Facts, want) || len(r.Warnings) != 0 {
		t.Fatalf("existing link: %+v %v", r.Facts, r.Warnings)
	}
	var out bytes.Buffer
	if err := Write(&out, "n1", r); err != nil || strings.Contains(out.String(), "interface") {
		t.Fatalf("written: %v\n%s", err, out.String())
	}
	// Underlay flags have nothing to override there; the warning names
	// the ones given.
	x.Interface = "eth0"
	if r, err = x.Discover(d, "n1"); err != nil || len(r.Warnings) != 1 || r.Warnings[0] != "-interface: not used with transport.link" {
		t.Fatalf("-interface with a link: %v %v", err, r.Warnings)
	}
	x.Interface, x.Underlay = "", netip.MustParsePrefix("203.0.113.7/32")
	if r, err = x.Discover(d, "n1"); err != nil || len(r.Warnings) != 1 || r.Warnings[0] != "-underlay: not used with transport.link" {
		t.Fatalf("-underlay with a link: %v %v", err, r.Warnings)
	}
	x.Interface, x.GenKey = "eth0", true
	if r, err = x.Discover(d, "n1"); err != nil || len(r.Warnings) != 1 || r.Warnings[0] != "-interface, -underlay, -genkey: not used with transport.link" {
		t.Fatalf("all flags with a link: %v %v", err, r.Warnings)
	}
	if _, err := os.Stat(x.KeyFile); !os.IsNotExist(err) {
		t.Fatalf("-genkey with a link created a key: %v", err)
	}
	// A link whose MTU cannot be read is reported with the cause, not
	// silently assumed.
	x.Interface, x.Underlay, x.GenKey = "", netip.Prefix{}, false
	delete(f.out, "ip -j link show dev wg0")
	if r, err = x.Discover(d, "n1"); err != nil || r.Facts.LinkMTU != 0 || len(r.Warnings) != 1 ||
		r.Warnings[0] != "transport link wg0: MTU unknown (unexpected: ip -j link show dev wg0), compile assumes 1420" {
		t.Fatalf("unreadable link MTU: %v %+v %v", err, r.Facts, r.Warnings)
	}
	for _, out := range []string{`[]`, `[{"ifname":"wg0"}]`, `[{"ifname":"wg0","mtu":0}]`} {
		f.out["ip -j link show dev wg0"] = out
		if r, err = x.Discover(d, "n1"); err != nil || r.Facts.LinkMTU != 0 || len(r.Warnings) != 1 ||
			r.Warnings[0] != "transport link wg0: MTU unknown, compile assumes 1420" {
			t.Fatalf("link without an MTU (%s): %v %+v %v", out, err, r.Facts, r.Warnings)
		}
	}

	// Routed mode needs no key at all.
	x, _ = discoverer(t)
	d = lab(t)
	d.Transport.Mode = decl.ModeRouted
	if r, err = x.Discover(d, "n1"); err != nil || r.Facts.WireGuardPublicKey != "" {
		t.Fatalf("routed: %v %+v", err, r)
	}
}

func TestUnderlayWarnings(t *testing.T) {
	has := func(r *Result, part string) bool {
		for _, w := range r.Warnings {
			if strings.Contains(w, part) {
				return true
			}
		}
		return false
	}
	// A private endpoint in wireguard mode may be behind NAT, which is warned about.
	x, _ := discoverer(t)
	if err := os.WriteFile(x.KeyFile, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := x.Discover(lab(t), "n1")
	if err != nil || !has(r, "underlay 192.168.10.11 is a private address") {
		t.Fatalf("%v %v", err, r.Warnings)
	}
	// A given public address is used without a warning.
	x.Underlay = netip.MustParsePrefix("203.0.113.7/32")
	if r, err = x.Discover(lab(t), "n1"); err != nil || r.Facts.Underlay.String() != "203.0.113.7/32" || has(r, "private") {
		t.Fatalf("override: %v %+v %v", err, r.Facts.Underlay, r.Warnings)
	}
	// Routed mode never uses the IPv4 endpoint; a /128 underlay6 hides peers.
	x, f := discoverer(t)
	f.out["ip -j addr show dev eth0"] = strings.Replace(eth0, `"local":"fd00:a::11","prefixlen":64`, `"local":"fd00:a::11","prefixlen":128`, 1)
	d := lab(t)
	d.Transport.Mode = decl.ModeRouted
	if r, err = x.Discover(d, "n1"); err != nil || has(r, "private") || !has(r, "underlay6 fd00:a::11/128 is a /128") {
		t.Fatalf("routed: %v %v", err, r.Warnings)
	}
}

func TestNotAKey(t *testing.T) {
	x, _ := discoverer(t)
	if err := os.WriteFile(x.KeyFile, []byte("PRIV\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Discover(lab(t), "n1"); err == nil || !strings.Contains(err.Error(), "not a WireGuard private key") {
		t.Fatalf("got %v", err)
	}
}

func TestTransportLinkRefused(t *testing.T) {
	// wlnet's own link is never the transport link, so it is refused
	// before its key is reported as the link's.
	x, _ := discoverer(t)
	d := lab(t)
	d.Transport.Link = "wlnwg"
	if _, err := x.Discover(d, "n1"); err == nil || !strings.Contains(err.Error(), "starts with wln") {
		t.Fatalf("got %v", err)
	}
}
