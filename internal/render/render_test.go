package render

import (
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
)

func renderLab(t *testing.T, mode decl.Mode, node string) map[string]string {
	t.Helper()
	d, err := decl.LoadDeclarations("../../testdata/lab/decl.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts("../../testdata/lab/facts.yml")
	if err != nil {
		t.Fatal(err)
	}
	d.Transport.Mode = mode
	p, err := compile.Compile(d, f, node)
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := compile.Hosts(d, f)
	if err != nil {
		t.Fatal(err)
	}
	files, err := Files(p, hosts, d.Overlay.Domain)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, v := range files {
		out[k] = string(v)
	}
	return out
}

func contains(t *testing.T, files map[string]string, path string, wants ...string) {
	t.Helper()
	body, ok := files[path]
	if !ok {
		t.Fatalf("missing %s; have %v", path, keys(files))
	}
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("%s: missing %q in:\n%s", path, w, body)
		}
	}
}

func keys(m map[string]string) []string {
	var k []string
	for p := range m {
		k = append(k, p)
	}
	return k
}

func TestWireGuardFiles(t *testing.T) {
	files := renderLab(t, decl.ModeWireGuard, "n1")
	contains(t, files, "etc/systemd/network/20-wlnwg.netdev",
		"Kind=wireguard", "MTUBytes=1440", "ListenPort=51820",
		"PublicKey=kjwM9lDFZg4C6jNLwSfd7z4pVk3Zdb6Or1pG3D9ichg=", "Endpoint=192.168.20.13:51820",
		"AllowedIPs=fdca:cf60:e073:3::/64")
	contains(t, files, "etc/systemd/network/10-wln0.network",
		"Address=fdca:cf60:e073:1::1/128", "# workload app", "# workload web (public egress)",
		"Address=2001:db8:1:1:", "IPv6AcceptRA=no")
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:3::/64 dev wlnwg src fdca:cf60:e073:1::1 proto 77")
	contains(t, files, "etc/systemd/system/wlnet-routes.service",
		"ExecStart=/usr/sbin/ip -6 -batch /etc/wlnet/routes.batch",
		"ExecStop=/usr/sbin/ip -6 route flush proto 77")
	contains(t, files, "etc/wlnet/hosts", "fdca:cf60:e073:3::cac:e\tcache.wln", "fdca:cf60:e073:3::1\tn3.wln")
	if strings.Contains(files["etc/wlnet/hosts"], "2001:db8") {
		t.Error("public egress addresses must not be in hosts")
	}
	if _, ok := files["etc/wlnet/provider-routes.txt"]; ok {
		t.Error("no provider routes expected in wireguard mode")
	}
}

func TestRoutedFiles(t *testing.T) {
	files := renderLab(t, decl.ModeRouted, "n1")
	if _, ok := files["etc/systemd/network/20-wlnwg.netdev"]; ok {
		t.Error("no wireguard device in routed mode")
	}
	contains(t, files, "etc/wlnet/routes.batch",
		"route replace fdca:cf60:e073:2::/64 via fd00:a::12 dev eth0 src fdca:cf60:e073:1::1 proto 77",
		"route replace fdca:cf60:e073:3::/64 via fd00:a::1 dev eth0 src fdca:cf60:e073:1::1 proto 77")
	contains(t, files, "etc/wlnet/provider-routes.txt", "fdca:cf60:e073:3::/64 via fd00:b::13")
}
