package check

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
	"github.com/osservatorionessuno/wlnet/internal/render"
)

type fake struct {
	out  map[string]string
	fail []string
}

func (f *fake) Run(name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	for _, p := range f.fail {
		if strings.HasPrefix(c, p) {
			return "", errors.New("failed")
		}
	}
	return f.out[c], nil
}

// setup renders node's lab files, marks the ruleset as loaded, and returns
// an Applier on a fake runner.
func setup(t *testing.T, node string) (*apply.Applier, *fake) {
	t.Helper()
	d, f := labtest.Load(t)
	p, err := compile.Compile(d, f, node)
	if err != nil {
		t.Fatal(err)
	}
	files, err := render.Files(p, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(path, data string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, file := range files {
		write(filepath.Join(root, path), string(file.Data))
	}
	write(filepath.Join(root, "proc/sys/net/ipv6/conf/all/forwarding"), "1\n")
	run := &fake{out: map[string]string{
		"nft -j list table inet wlnet": `{"nftables": [{"table": {}}, {"set": {"name": "flows", "elem": ["a"]}}, {"rule": {}}]}`,
		"nft -j list ruleset": `{"nftables": [{"metainfo": {}},
		{"chain": {"family": "inet", "table": "wlnet", "name": "entry", "type": "filter", "hook": "prerouting", "policy": "accept"}},
		{"rule": {"family": "inet", "table": "wlnet", "chain": "entry", "expr": [{"drop": null}]}}]}`},
		fail: []string{"systemctl is-active --quiet systemd-networkd"}}
	a := &apply.Applier{Dir: filepath.Join(root, "etc/wlnet"), StateDir: filepath.Join(root, "run/wlnet"),
		NetnsDir: filepath.Join(root, "run/netns"), Proc: filepath.Join(root, "proc"), Run: run}
	// apply records the digest after loading.
	digest, err := a.Digest()
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "run/wlnet/ruleset.sha256"), digest)
	return a, run
}

func findings(t *testing.T, a *apply.Applier) string {
	t.Helper()
	p, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, f := range Run(a, p) {
		lines = append(lines, f.String())
	}
	return strings.Join(lines, "\n")
}

func has(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

func TestHealthyNode(t *testing.T) {
	a, run := setup(t, "n1")
	run.out["ss -H -l -n -e -t"] = "LISTEN 0 4096 [fdca:cf60:e073:1:16af:c4f0:db67:1349]:8080 [::]:* uid:1001 ino:1 sk:1\n" +
		"LISTEN 0 4096 *:3000 *:* uid:1002 ino:2 sk:2\n"
	out := findings(t, a)
	has(t, out, "ok    ruleset: as loaded by apply",
		"ok    peer n2 (fdca:cf60:e073:2::1): reachable", "ok    peer n3 (fdca:cf60:e073:3::1): reachable",
		"ok    web:http (tcp 8080): listening", "ok    app:http (tcp 3000): listening",
		"ok    other firewalls: no other IPv6 filter chain on the overlay's hooks drops traffic")
	if strings.Contains(out, "WARN") {
		t.Errorf("unexpected warnings:\n%s", out)
	}
}

func TestProblems(t *testing.T) {
	a, run := setup(t, "n1")
	// app's address is served by another uid (an impostor), web's by none.
	run.out["ss -H -l -n -e -t"] = "LISTEN 0 4096 [fdca:cf60:e073:1:1ca8:cc84:b384:9450]:3000 [::]:* uid:1005 ino:1 sk:1\n"
	run.out["nft -j list ruleset"] = `{"nftables": [{"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "policy": "drop"}}]}`
	run.fail = []string{"ping -6 -c1 -W2 fdca:cf60:e073:3::1", "nft -j list table"}
	out := findings(t, a)
	has(t, out,
		"WARN  ruleset: table inet wlnet not loaded",
		"WARN  peer n3 (fdca:cf60:e073:3::1): unreachable",
		"WARN  app:http (tcp 3000): a listener owned by uid 1005, not app's (uid 1002): it answers for app",
		"WARN  web:http (tcp 8080): nothing listening",
		"note  other firewall: table inet filter (input on input: policy drop)", "iptables-legacy rules are not visible")
}

func TestNamespacesAndHolders(t *testing.T) {
	a, run := setup(t, "n2")
	// Namespaced servers may have any owner, and ss runs in the namespace.
	run.out["ss -N wln-n2.api -H -l -n -e -t"] = "LISTEN 0 4096 [::]:8000 [::]:* ino:1 sk:1\n"
	run.fail = []string{"docker inspect"}
	if err := os.WriteFile(filepath.Join(a.Proc, "sys/net/ipv6/conf/all/forwarding"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := findings(t, a)
	has(t, out, "ok    api:http (tcp 8000): listening",
		"WARN  agent.n2:scrape (tcp 9100): nothing listening",
		"WARN  IPv6 forwarding: off",
		"WARN  db: docker holder wln-db-ns not running")
}

func TestTamperedTable(t *testing.T) {
	// A flushed table, and a policy widened by one set element without
	// touching a rule.
	for _, table := range []string{
		`{"nftables": [{"table": {}}, {"set": {"name": "flows", "elem": ["a"]}}]}`,
		`{"nftables": [{"table": {}}, {"set": {"name": "flows", "elem": ["a", "attacker"]}}, {"rule": {}}]}`,
	} {
		a, run := setup(t, "n1")
		run.out["nft -j list table inet wlnet"] = table
		has(t, findings(t, a), "WARN  ruleset: the table differs from what apply loaded")
	}
}

func TestFirewalls(t *testing.T) {
	a, run := setup(t, "n1")
	run.out["nft -j list ruleset"] = `{"nftables": [
		{"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT", "type": "filter", "hook": "input", "policy": "accept"}},
		{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"jump": {"target": "filter_INPUT_ZONES"}}]}},
		{"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT_ZONES"}},
		{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT_ZONES", "expr": [{"reject": {"type": "icmpx"}}]}},
		{"chain": {"family": "ip6", "table": "filter", "name": "FORWARD", "type": "filter", "hook": "forward", "policy": "drop"}},
		{"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "type": "filter", "hook": "forward", "policy": "drop"}},
		{"chain": {"family": "ip", "table": "nat", "name": "PREROUTING", "type": "nat", "hook": "prerouting", "policy": "accept"}},
		{"chain": {"family": "ip6", "table": "nat", "name": "POSTROUTING", "type": "nat", "hook": "postrouting", "policy": "accept"}},
		{"chain": {"family": "inet", "table": "quiet", "name": "input", "type": "filter", "hook": "input", "policy": "accept"}},
		{"rule": {"family": "inet", "table": "quiet", "chain": "input", "expr": [{"accept": null}]}}]}`
	out := findings(t, a)
	// Drops reached through a jump, and a policy drop on IPv6, give one
	// note per table: the rules may well allow the overlay.
	has(t, out, "note  other firewall: table inet firewalld (filter_INPUT on input: drop or reject rules)",
		"note  other firewall: table ip6 filter (FORWARD on forward: policy drop)")
	if strings.Contains(out, "WARN  other firewall") {
		t.Errorf("a firewall warned:\n%s", out)
	}
	// IPv4-only, nat, and accept-only chains cannot drop overlay traffic.
	for _, quiet := range []string{"ip filter", "nat", "quiet"} {
		if strings.Contains(out, "table "+quiet+" ") {
			t.Errorf("%q reported:\n%s", quiet, out)
		}
	}
}

func TestNetworkd(t *testing.T) {
	const active, conf = "systemctl is-active --quiet systemd-networkd", "systemd-analyze cat-config systemd/networkd.conf"
	// n1 has process workloads (per-user rules) and routes over WireGuard.
	a, run := setup(t, "n1")
	run.fail = nil
	run.out[conf] = "# /etc/systemd/networkd.conf\n[Network]\n#ManageForeignRoutes=yes\n"
	has(t, findings(t, a), "WARN  systemd-networkd: deletes the overlay's routing",
		"set ManageForeignRoutingPolicyRules=no under [Network]")
	if out := findings(t, a); strings.Contains(out, "ManageForeignRoutes=") {
		t.Errorf("routes in WireGuard mode are on the overlay's own links:\n%s", out)
	}
	// A drop-in turns it off, and the last assignment wins.
	run.out[conf] += "\n# /etc/systemd/networkd.conf.d/wlnet.conf\n[Network]\nManageForeignRoutingPolicyRules = no\n"
	has(t, findings(t, a), "ok    systemd-networkd: leaves the overlay's routes and rules alone")
	// With networkd not running there is nothing to report.
	run.fail = []string{active}
	if out := findings(t, a); strings.Contains(out, "systemd-networkd") {
		t.Errorf("networkd inactive, reported:\n%s", out)
	}
}

func TestListenerKinds(t *testing.T) {
	a, run := setup(t, "n1")
	// web listens on IPv4 only. app's socket was created by root (socket
	// activation), so its SYN-ACKs are dropped. cache's udp port is on n3,
	// tested below.
	run.out["ss -H -l -n -e -t"] = "LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* uid:1001 ino:1 sk:1\n" +
		"LISTEN 0 4096 [fdca:cf60:e073:1:1ca8:cc84:b384:9450]:3000 [::]:* ino:2 sk:2\n"
	out := findings(t, a)
	has(t, out, "WARN  web:http (tcp 8080): listening on IPv4 only; the overlay is IPv6",
		"WARN  app:http (tcp 3000): the socket was created by root (socket activation, a root master): "+
			"its SYN-ACKs leave as root and are dropped, so other nodes cannot connect")

	// A root-created UDP socket replies as root and is dropped.
	a, run = setup(t, "n3")
	run.out["ss -H -l -n -e -t"] = "LISTEN 0 4096 [::]:6379 [::]:* uid:1003 ino:1 sk:1\n"
	run.out["ss -H -l -n -e -u"] = "UNCONN 0 0 [fdca:cf60:e073:3::cac:e]:9121 [::]:* ino:3 sk:3\n"
	out = findings(t, a)
	has(t, out, "ok    cache:redis (tcp 6379): listening",
		"WARN  cache:metrics (udp 9121): the socket was created by root: its replies leave as root and are dropped")
}

func TestApplied(t *testing.T) {
	// A recorded failure and a withdrawal are warned about. Waiting
	// rootless workloads are not, since they have their own line.
	a, _ := setup(t, "n1")
	state := func(name, content string) {
		if err := os.WriteFile(filepath.Join(a.StateDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	state("incomplete", "waiting: pod\n")
	if out := findings(t, a); strings.Contains(out, "apply up incomplete") || strings.Contains(out, "withdrawn:") {
		t.Errorf("waiting reported as a failure:\n%s", out)
	}
	state("incomplete", "a next hop not reachable\n")
	state("withdrawn", "")
	has(t, findings(t, a), "WARN  apply up incomplete, wlnet watch retrying: a next hop not reachable",
		"WARN  withdrawn: wlnet watch took the overlay off this node")
}

func TestPublished(t *testing.T) {
	// pod is rootless (its user's uid is a fact), so its namespace must be
	// at its JoinPath, on a shared mount.
	a, _ := setup(t, "n2")
	a.JoinDir = filepath.Join(a.StateDir, "../join")
	name := "wln-n2.pod"
	for _, f := range []string{filepath.Join(a.NetnsDir, name), filepath.Join(a.Proc, "self/mountinfo")} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mountinfo := func(run string) {
		t.Helper()
		info := "22 1 0:21 / / rw shared:1 - ext4 /dev/vda1 rw\n" +
			"25 22 0:24 / " + filepath.Dir(a.JoinDir) + " rw,nosuid " + run + " - tmpfs tmpfs rw\n"
		if err := os.WriteFile(filepath.Join(a.Proc, "self/mountinfo"), []byte(info), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mountinfo("shared:5")
	// With no Podman user namespace and nothing in it, the workload waits
	// and apply would not publish it, so check says only that.
	if out := findings(t, a); strings.Contains(out, "is not at") {
		t.Errorf("advice apply would not follow:\n%s", out)
	}
	// With a process in it (a kept container), apply publishes it.
	if err := os.MkdirAll(filepath.Join(a.Proc, "777/ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(a.NetnsDir, name), filepath.Join(a.Proc, "777/ns/net")); err != nil {
		t.Fatal(err)
	}
	has(t, findings(t, a), "WARN  pod: its namespace is not at "+a.JoinPath(name))
	// Published, as the same file a bind mount would give.
	if err := os.MkdirAll(a.JoinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(a.NetnsDir, name), a.JoinPath(name)); err != nil {
		t.Fatal(err)
	}
	out := findings(t, a)
	if strings.Contains(out, "is not at") || strings.Contains(out, "is not shared") {
		t.Errorf("published on a shared mount, yet:\n%s", out)
	}
	mountinfo("master:3")
	has(t, findings(t, a), "WARN  mount "+filepath.Dir(a.JoinDir)+" is not shared")
}
