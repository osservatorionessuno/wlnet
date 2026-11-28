package decl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, yml string) (*Declarations, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "decl.yml")
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	return LoadDeclarations(path)
}

const valid = `
overlay: { prefix: "fdca:cf60:e073::/48" }
transport: { mode: wireguard }
nodes: { a: { index: 1 }, b: { index: 2 } }
workloads:
  web: { node: a, kind: process, user: www-data, ports: { http: 80 } }
  db:  { node: b, kind: netns, netns_from: "docker:db-ns", ports: { sql: 5432 } }
flows:
  - { from: web, to: db:sql }
`

func TestValid(t *testing.T) {
	d, err := load(t, valid)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Flows[0].To; len(got) != 1 || got[0] != "db:sql" { // scalar accepted as a list
		t.Fatalf("flow to: %v", got)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	_, err := load(t, strings.Replace(valid, "prefix:", "prefx:", 1))
	if err == nil || !strings.Contains(err.Error(), "prefx") {
		t.Fatalf("want unknown-key error, got %v", err)
	}
}

// A port mapping has its own UnmarshalYAML, which does not inherit the
// decoder's strictness, so a misspelled key must still be refused.
func TestUnknownPortKeyRejected(t *testing.T) {
	_, err := load(t, strings.Replace(valid, "ports: { sql: 5432 }", "ports: { sql: { port: 5432, protcol: udp } }", 1))
	if err == nil || !strings.Contains(err.Error(), "protcol") {
		t.Fatalf("want unknown-key error, got %v", err)
	}
	if _, err := load(t, strings.Replace(valid, "ports: { sql: 5432 }", "ports: { sql: { port: 5432, proto: udp } }", 1)); err != nil {
		t.Fatalf("a valid port mapping refused: %v", err)
	}
}

func TestAllErrorsReported(t *testing.T) {
	_, err := load(t, `
overlay: { prefix: "fdca:cf60:e073:1::/48" }
transport: { mode: vxlan }
nodes: { a: { index: 1 }, b: { index: 1 } }
workloads:
  web: { node: c, kind: process, ports: { http: 80 } }
  db:  { node: b, kind: netns, user: root, netns_from: "docker:db-ns" }
  a:   { node: a, kind: process, user: x }
flows:
  - { from: web, to: [db:sql, nope] }
`)
	if err == nil {
		t.Fatal("want errors")
	}
	for _, want := range []string{
		"host bits set (did you mean fdca:cf60:e073::/48?)",
		`transport.mode: "vxlan"`,
		"index 1 already used",
		`node "c" not declared`,
		"needs user",
		"user and netns_from exclude each other",
		"clashes with a node",
		`destination "db" has no ports`,
		`unknown destination workload "nope"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error %q in:\n%v", want, err)
		}
	}
}

func TestOverlayPrefix(t *testing.T) {
	for yml, want := range map[string]string{
		`10.200.0.0/16`:          "must be IPv6",
		`"fdca:cf60::/32"`:       "must be a /48",
		`"2001:db8:1::/48"`:      "not a ULA",
		`"fd00::/48"`:            "no random Global ID",
		`"fdca:cf60:e073::1/48"`: "host bits set",
	} {
		_, err := load(t, strings.Replace(valid, `"fdca:cf60:e073::/48"`, yml, 1))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("prefix %s: want %q, got %v", yml, want, err)
		}
	}
}

func TestPortsAndPolicy(t *testing.T) {
	d, err := load(t, strings.Replace(valid, "ports: { sql: 5432 }",
		"ports: { sql: 5432, stats: { port: 9121, proto: udp }, admin: { port: 9000 } }", 1))
	if err != nil {
		t.Fatal(err)
	}
	ports := d.Workloads["db"].Ports
	if ports["sql"] != (Port{5432, "tcp"}) || ports["stats"] != (Port{9121, "udp"}) || ports["admin"] != (Port{9000, "tcp"}) {
		t.Fatalf("ports: %+v", ports)
	}

	_, err = load(t, strings.Replace(valid, "ports: { sql: 5432 }", "ports: { sql: { port: 5432, proto: sctp } }", 1))
	if err == nil || !strings.Contains(err.Error(), `proto "sctp"`) {
		t.Fatalf("want proto error, got %v", err)
	}

	_, err = load(t, valid+"policy: { mode: strict }\n")
	if err == nil || !strings.Contains(err.Error(), `policy.mode: "strict"`) {
		t.Fatalf("want mode error, got %v", err)
	}
	_, err = load(t, strings.Replace(valid, "b: { index: 2 }", "b: { index: 2, policy: maybe }", 1))
	if err == nil || !strings.Contains(err.Error(), `nodes.b.policy: "maybe"`) {
		t.Fatalf("want node mode error, got %v", err)
	}
}

func TestTransportLink(t *testing.T) {
	_, err := load(t, strings.Replace(valid, "transport: { mode: wireguard }",
		"transport: { mode: routed, link: wg0 }", 1))
	if err == nil || !strings.Contains(err.Error(), "only with mode wireguard") {
		t.Errorf("routed with link: got %v", err)
	}
}

func TestSource(t *testing.T) {
	const web = "web: { node: a, kind: process, user: www-data, ports: { http: 80 } }"
	for repl, want := range map[string]string{
		"web: { node: a, kind: process, user: www-data, source: bound }": "",
		"web: { node: a, kind: process, user: www-data, source: rule }":  `source: "rule", want bound or unset`,
		"web: { node: a, kind: netns, source: bound }":                   "source: only for kind process",
		"web: { node: a, kind: rootless, user: www-data }":               `kind "rootless", want process or netns`,
	} {
		_, err := load(t, strings.Replace(valid, web, repl, 1))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: want %q, got %v", repl, want, err)
		}
	}
}

func TestNetnsFrom(t *testing.T) {
	const db = `db:  { node: b, kind: netns, netns_from: "docker:db-ns", ports: { sql: 5432 } }`
	for repl, want := range map[string]string{
		db: "",
		`db:  { node: b, kind: netns, netns_from: "podman:db-ns", ports: { sql: 5432 } }`: `runtime "podman", want docker`,
		`db:  { node: b, kind: netns, netns_from: "docker:", ports: { sql: 5432 } }`:      `"" is not a container name`,
		`db:  { node: b, kind: netns, netns_from: "docker:a b", ports: { sql: 5432 } }`:   `"a b" is not a container name`,
		`db:  { node: b, kind: process, user: x, netns_from: "docker:db-ns" }`:            "netns_from: only for kind netns",
		`db:  { node: b, kind: docker, ports: { sql: 5432 } }`:                            `kind "docker", want process or netns`,
	} {
		_, err := load(t, strings.Replace(valid, db, repl, 1))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: want %q, got %v", repl, want, err)
		}
	}
}

// Internet egress belongs to the host or the runtime, not to wlnet.
func TestNoPublicEgress(t *testing.T) {
	_, err := load(t, strings.Replace(valid, "ports: { http: 80 } }", "ports: { http: 80 }, public_egress: true }", 1))
	if err == nil || !strings.Contains(err.Error(), "public_egress") {
		t.Errorf("public_egress: got %v", err)
	}
	path := filepath.Join(t.TempDir(), "facts.yml")
	if err := os.WriteFile(path, []byte("nodes: { a: { public_prefix: \"2001:db8::/64\" } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFacts(path); err == nil || !strings.Contains(err.Error(), "public_prefix") {
		t.Errorf("public_prefix: got %v", err)
	}
}

func TestNodeSelector(t *testing.T) {
	const web = "web: { node: a, kind: process, user: www-data, ports: { http: 80 } }"
	for node, want := range map[string]string{
		`"*"`:      "",
		"[a, b]":   "",
		"[a]":      "",
		`[a, "*"]`: `"*" is every node`,
		"[a, c]":   `node "c" not declared`,
		"[a, a]":   `"a" listed twice`,
		"[]":       "node missing",
	} {
		d, err := load(t, strings.Replace(valid, web, "web: { node: "+node+", kind: process, user: www-data, ports: { http: 80 } }", 1))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("node %s: want %q, got %v", node, want, err)
			continue
		}
		if want == "" && !d.Workloads["web"].Node.Multi() {
			t.Errorf("node %s: a list or \"*\" declares instances", node)
		}
	}
	d, err := load(t, valid)
	if err != nil {
		t.Fatal(err)
	}
	if d.Workloads["web"].Node.Multi() || !d.Workloads["web"].Node.Has(d, "a") {
		t.Error("a scalar node is a single instance")
	}
	if got := OnEach("*").Nodes(d); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf(`"*": %v`, got)
	}
	_, err = load(t, strings.Replace(valid, web, `web: { node: [a, b], kind: process, user: x, address: "fdca:cf60:e073:1::1:5" }`, 1))
	if err == nil || !strings.Contains(err.Error(), "a pin names one node's address") {
		t.Errorf("pin with a list: got %v", err)
	}
}

func TestTransportUnderlay(t *testing.T) {
	for tr, want := range map[string]string{
		"{ mode: routed, underlay: private }":    "",
		"{ mode: routed, underlay: public }":     `"public", want private or unset`,
		"{ mode: wireguard, underlay: private }": "only with mode routed",
	} {
		_, err := load(t, strings.Replace(valid, "transport: { mode: wireguard }", "transport: "+tr, 1))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: want %q, got %v", tr, want, err)
		}
	}
}

func TestHostsNeedsDomain(t *testing.T) {
	_, err := load(t, strings.Replace(valid, `overlay: { prefix: "fdca:cf60:e073::/48" }`,
		`overlay: { prefix: "fdca:cf60:e073::/48", hosts: true }`, 1))
	if err == nil || !strings.Contains(err.Error(), "overlay.hosts: needs overlay.domain") {
		t.Fatalf("got %v", err)
	}
	if _, err := load(t, strings.Replace(valid, `overlay: { prefix: "fdca:cf60:e073::/48" }`,
		`overlay: { prefix: "fdca:cf60:e073::/48", domain: wln, hosts: true }`, 1)); err != nil {
		t.Fatal(err)
	}
}

func TestDomain(t *testing.T) {
	for domain, ok := range map[string]bool{
		"wln": true, "overlay.example": true, "wln localhost": false, "wln #x": false,
		".wln": false, "wln.": false, "WLN": false, "a-.b": false,
		"0.0.1": false, "wln.42": false, "42.wln": true, "localhost": false, "wln.localhost": false,
		"0x1f": false, "wln.0x1f": false, "x0.wln": true, "localhost.wln": true,
		strings.Repeat("a", 63): true, strings.Repeat("a", 64): false,
		strings.Repeat("a.", 126) + "a": true, strings.Repeat("a.", 126) + "ab": false,
	} {
		_, err := load(t, strings.Replace(valid, `overlay: { prefix: "fdca:cf60:e073::/48" }`,
			`overlay: { prefix: "fdca:cf60:e073::/48", domain: "`+domain+`" }`, 1))
		if ok != (err == nil) {
			t.Errorf("domain %q: %v", domain, err)
		}
	}
}
