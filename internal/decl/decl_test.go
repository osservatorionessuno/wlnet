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
  db:  { node: b, kind: docker, ports: { sql: 5432 } }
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

func TestAllErrorsReported(t *testing.T) {
	_, err := load(t, `
overlay: { prefix: "fdca:cf60:e073:1::/48" }
transport: { mode: vxlan }
nodes: { a: { index: 1 }, b: { index: 1 } }
workloads:
  web: { node: c, kind: process, ports: { http: 80 } }
  db:  { node: b, kind: docker, user: root }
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
		"user does not apply to kind docker",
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
