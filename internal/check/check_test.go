package check

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/apply"
	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/labtest"
	"github.com/osservatorionessuno/wlnet/internal/plan"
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
	files, err := render.Files(p)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
		"nft -j list table inet wlnet":   `{"nftables": [{"table": {}}, {"set": {"name": "flows", "elem": ["a"]}}, {"rule": {}}]}`,
		"nft -j list table netdev wlnet": `{"nftables": [{"table": {}}, {"chain": {"name": "egress", "hook": "egress", "dev": ["wlnwg", "wlnv*"]}}]}`,
		"nft -j list ruleset": `{"nftables": [{"metainfo": {}},
		{"chain": {"family": "inet", "table": "wlnet", "name": "entry", "type": "filter", "hook": "prerouting", "policy": "accept"}},
		{"rule": {"family": "inet", "table": "wlnet", "chain": "entry", "expr": [{"drop": null}]}}]}`},
		fail: []string{"systemctl is-active --quiet systemd-networkd"}}
	a := &apply.Applier{Dir: filepath.Join(root, "etc/wlnet"), StateDir: filepath.Join(root, "run/wlnet"),
		NetnsDir: filepath.Join(root, "run/netns"), Proc: filepath.Join(root, "proc"), RunUser: filepath.Join(root, "run/user"),
		HostsFile: filepath.Join(root, "etc/hosts"), Run: run}
	// The names are installed as apply writes them.
	write(a.HostsFile, "127.0.0.1\tlocalhost\n"+namesBlock(p))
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
		"WARN  app:http (tcp 3000): a listener owned by uid 1005, not app's (uid 1002): its replies are dropped, so app's clients get no answer",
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
		has(t, findings(t, a), "WARN  ruleset: the tables differ from what apply loaded")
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
			"its SYN-ACKs leave as root and are dropped, so no client can connect")

	// A root-created UDP socket replies as root and is dropped.
	a, run = setup(t, "n3")
	run.out["ss -H -l -n -e -t"] = "LISTEN 0 4096 [::]:6379 [::]:* uid:1003 ino:1 sk:1\n"
	run.out["ss -H -l -n -e -u"] = "UNCONN 0 0 [fdca:cf60:e073:3::cac:e]:9121 [::]:* ino:3 sk:3\n"
	out = findings(t, a)
	has(t, out, "ok    cache:redis (tcp 6379): listening",
		"WARN  cache:metrics (udp 9121): the socket was created by root: its replies leave as root and are dropped")

	// A UDP server on [::] answers same-machine clients only with
	// IPV6_PKTINFO; bound to its address, it is fine.
	run.out["ss -H -l -n -e -u"] = "UNCONN 0 0 [::]:9121 [::]:* uid:1003 ino:3 sk:3\n"
	has(t, findings(t, a), "note  cache:metrics (udp 9121): listening on [::]: same-machine clients get an answer only if the server uses IPV6_PKTINFO")
	run.out["ss -H -l -n -e -u"] = "UNCONN 0 0 [fdca:cf60:e073:3::cac:e]:9121 [::]:* uid:1003 ino:3 sk:3\n"
	has(t, findings(t, a), "ok    cache:metrics (udp 9121): listening")
}

func TestNotrack(t *testing.T) {
	// Another table's notrack keeps same-machine traffic from being rewritten.
	a, run := setup(t, "n1")
	run.out["nft -j list ruleset"] = `{"nftables": [{"rule": {"family": "inet", "table": "raw", "chain": "pre",
		"expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"notrack": null}]}}]}`
	has(t, findings(t, a), "note  notrack in inet raw pre: same-machine traffic it exempts from connection tracking")
	run.out["nft -j list ruleset"] = `{"nftables": []}`
	if strings.Contains(findings(t, a), "notrack") {
		t.Error("no notrack, no note")
	}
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
	// pod is rootless: published in staging, bound at its JoinPath, on shared mounts.
	a, _ := setup(t, "n2")
	p, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	var pod plan.Namespace
	for _, n := range p.Namespaces {
		if n.Workload == "pod" {
			pod = n
		}
	}
	name, join := pod.Name, filepath.Dir(a.JoinPath(pod))
	runtime, staging := filepath.Dir(join), a.StagingDir(pod.OwnerUID)
	for _, d := range []string{runtime, staging, a.NetnsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a.NetnsDir, name), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	mountinfo := func(rootProp, runProp, boundAt string) {
		t.Helper()
		info := "22 1 0:21 / / rw " + rootProp + " - ext4 /dev/vda1 rw\n" +
			"25 22 0:24 / " + runtime + " rw,nosuid " + runProp + " - tmpfs tmpfs rw\n"
		if boundAt != "" {
			info += "30 25 0:21 " + staging + " " + boundAt + " rw shared:1 - ext4 /dev/vda1 rw\n"
		}
		if err := os.MkdirAll(filepath.Join(a.Proc, "self"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(a.Proc, "self/mountinfo"), []byte(info), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mountinfo("shared:1", "shared:5", "")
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
	has(t, findings(t, a), "WARN  pod: its namespace is not at "+a.JoinPath(pod))
	// Published.
	if err := os.Link(filepath.Join(a.NetnsDir, name), filepath.Join(staging, name)); err != nil {
		t.Fatal(err)
	}
	mountinfo("shared:1", "shared:5", join)
	out := findings(t, a)
	if strings.Contains(out, "is not at") || strings.Contains(out, "is not shared") || strings.Contains(out, "bound at") {
		t.Errorf("published on shared mounts, yet:\n%s", out)
	}
	// The user moved the bind.
	mountinfo("shared:1", "shared:5", runtime+"/moved")
	has(t, findings(t, a), `WARN  pod: user dev: its namespaces are bound at "`+runtime+`/moved"`)
	// A file where the bind goes.
	mountinfo("shared:1", "shared:5", "")
	if err := os.WriteFile(join, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	has(t, findings(t, a), "WARN  pod: user dev: something else is at "+join)
	if err := os.Remove(join); err != nil {
		t.Fatal(err)
	}
	// Either mount not shared.
	mountinfo("shared:1", "master:3", join)
	has(t, findings(t, a), "WARN  mount "+runtime+" is not shared")
	mountinfo("master:1", "shared:5", join)
	has(t, findings(t, a), "WARN  mount / is not shared")
}

func TestNames(t *testing.T) {
	a, _ := setup(t, "n1")
	a.HostsFile = filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(a.HostsFile, []byte("127.0.0.1\tlocalhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	run := func() string {
		var lines []string
		for _, f := range Run(a, p) {
			lines = append(lines, f.String())
		}
		return strings.Join(lines, "\n")
	}
	// Off and no names installed.
	p.InstallNames = false
	if out := run(); strings.Contains(out, "names in") {
		t.Errorf("names off:\n%s", out)
	}
	// On, but not installed yet.
	p.InstallNames = true
	has(t, run(), "WARN  names in "+a.HostsFile+": not the overlay's")
	// Installed as apply would write them.
	if err := os.WriteFile(a.HostsFile, []byte("127.0.0.1\tlocalhost\n"+namesBlock(p)), 0o644); err != nil {
		t.Fatal(err)
	}
	has(t, run(), "ok    names in "+a.HostsFile)
	// Off again, with the names still there.
	p.InstallNames = false
	has(t, run(), "WARN  names in "+a.HostsFile+", though overlay.hosts is off")
	// Off, with a damaged wlnet block, which is reported. A missing
	// /etc/hosts is not wlnet's to report.
	if err := os.WriteFile(a.HostsFile, []byte("127.0.0.1\tlocalhost\n"+apply.HostsEnd+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	has(t, run(), "WARN  names in "+a.HostsFile+": its wlnet block is damaged")
	if err := os.Remove(a.HostsFile); err != nil {
		t.Fatal(err)
	}
	if out := run(); strings.Contains(out, "names in") {
		t.Errorf("off, no /etc/hosts:\n%s", out)
	}
}

func TestHolderNames(t *testing.T) {
	// n2's db is adopted from a running Docker holder, whose hosts file
	// must hold the names. A file written earlier for a holder no longer
	// adopted must hold none.
	a, run := setup(t, "n2")
	p, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	holder, gone := filepath.Join(dir, "holder"), filepath.Join(dir, "gone")
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	run.out["docker inspect -f {{.HostsPath}} wln-db-ns"] = holder + "\n"
	if err := os.WriteFile(holder, []byte("127.0.0.1\tlocalhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gone, []byte("127.0.0.1\tlocalhost\n"+namesBlock(p)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.StateDir, "names"), []byte(holder+"\n"+gone+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := findings(t, a)
	has(t, out, "WARN  names in "+holder+": not the overlay's",
		"WARN  names in "+gone+", though overlay.hosts is off or the holder no longer adopted")
	if err := os.WriteFile(holder, []byte("127.0.0.1\tlocalhost\n"+namesBlock(p)), 0o644); err != nil {
		t.Fatal(err)
	}
	has(t, findings(t, a), "ok    names in "+holder)

	// The holder's file is unknown (dockerd busy). That is reported, and the
	// recorded files are not taken for those of holders no longer adopted.
	run.fail = []string{"docker inspect -f {{.HostsPath}} wln-db-ns"}
	out = findings(t, a)
	has(t, out, "WARN  names: wln-db-ns's hosts file: failed")
	if strings.Contains(out, "names in "+holder) {
		t.Errorf("a holder whose file is not known:\n%s", out)
	}
	run.fail = nil

	// A symlink in place of the file is reported, since apply refuses it.
	if err := os.Rename(holder, holder+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(holder+".real", holder); err != nil {
		t.Fatal(err)
	}
	has(t, findings(t, a), "WARN  names in "+holder+": open "+holder+": too many levels of symbolic links")
	// A stopped holder's file is unused until Docker rewrites it at start.
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "0\n"
	if out := findings(t, a); strings.Contains(out, "names in "+holder) {
		t.Errorf("a stopped holder's file:\n%s", out)
	}
	// A recorded file that is gone (its container removed) is not reported.
	if err := os.WriteFile(filepath.Join(a.StateDir, "names"), []byte(holder+"\n"+filepath.Join(dir, "removed")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := findings(t, a); strings.Contains(out, "removed") {
		t.Errorf("a recorded file gone:\n%s", out)
	}
	// A running holder apply has not written to is left to the holders' check.
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	if err := os.WriteFile(filepath.Join(a.StateDir, "names"), []byte(gone+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := findings(t, a); strings.Contains(out, "names in "+holder) {
		t.Errorf("a holder apply did not write:\n%s", out)
	}
}

// namesBlock returns p's names as apply writes them in a hosts file.
func namesBlock(p *plan.Plan) string {
	return apply.HostsBegin + "\n" + plan.HostsLines(p.Names) + apply.HostsEnd + "\n"
}

func TestEgressVeths(t *testing.T) {
	a, run := setup(t, "n2")
	p, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	hooks := "nft list hooks netdev device " + p.Namespaces[0].Link
	run.out[hooks] = "family netdev {\n\thook egress device " + p.Namespaces[0].Link +
		" {\n\t\t 0000000000 chain netdev wlnet egress [nf_tables]\n\t}\n}\n"
	has(t, findings(t, a), "ok    egress: owner check on the transport and the workload veths")
	// The pattern listed but attached nowhere: an nft that passed it as a name.
	run.out[hooks] = ""
	has(t, findings(t, a), "WARN  egress: the chain names the workload veths by pattern, but "+p.Namespaces[0].Link+" has no egress hook")
	// Before 6.17 the chain covers the transport, and each veth has a table.
	run.out["nft -j list table netdev wlnet"] = `{"nftables": [{"table": {}}, {"chain": {"name": "egress", "hook": "egress", "dev": "wlnwg"}}]}`
	chains := func(links ...string) string {
		var c []string
		for _, l := range links {
			c = append(c, `{"chain": {"table": "`+l+`", "name": "egress", "hook": "egress", "dev": "`+l+`"}}`)
		}
		return `{"nftables": [` + strings.Join(c, ", ") + `]}`
	}
	var all []string
	for _, n := range p.Namespaces {
		all = append(all, n.Link)
	}
	run.out["nft -j list chains netdev"] = chains(all...)
	has(t, findings(t, a), "ok    egress: owner check on the transport and the workload veths (a table per veth)")
	run.out["nft -j list chains netdev"] = chains(all[1:]...)
	has(t, findings(t, a), "WARN  egress: no owner check on "+all[0]+" (a table per veth")
	// A veth that is not there is not reported.
	run.fail = append(run.fail, "ip link show dev "+all[0])
	if strings.Contains(findings(t, a), "no owner check") {
		t.Error("a veth that does not exist must not be reported")
	}
	for _, l := range all[1:] {
		run.fail = append(run.fail, "ip link show dev "+l)
	}
	has(t, findings(t, a), "(a table per veth; none is up to confirm it)")
	// n1 has no namespaced workloads: nothing to say.
	a1, run1 := setup(t, "n1")
	if strings.Contains(findings(t, a1), "egress:") {
		t.Error("no veths, no egress finding")
	}
	// Loaded unhooked while the transport is missing, before Linux 6.17.
	run1.out["nft -j list table netdev wlnet"] = `{"nftables": [{"table": {}}, {"chain": {"name": "egress"}}]}`
	has(t, findings(t, a1), "WARN  egress: the owner check is not hooked: the transport was missing when apply loaded it")
	// Gone with its device, before Linux 6.17, and not yet put back.
	run1.out["nft -j list table netdev wlnet"] = `{"nftables": [{"table": {}}]}`
	has(t, findings(t, a1), "WARN  egress: the owner check is gone")
}

func TestClientsOnExternalLink(t *testing.T) {
	a, run := setup(t, "n1")
	p, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	const key = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
	alice := netip.MustParseAddr("fdca:cf60:e073::a")
	bob := netip.MustParseAddr("fdca:cf60:e073::b")
	p.WireGuard = &plan.WireGuard{Link: "wg0", External: true, Peers: []plan.Peer{
		{Client: "alice", PublicKey: key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(alice, 128)}},
		{Client: "bob", PublicKey: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=", AllowedIPs: []netip.Prefix{netip.PrefixFrom(bob, 128)}},
	}}
	p.Identity.Clients = []plan.Spoof{{Workload: "alice", Addr: alice}, {Workload: "bob", Addr: bob}}
	run.out["wg show wg0 allowed-ips"] = key + "\tfdca:cf60:e073::a/128\n"
	var lines []string
	for _, f := range Run(a, p) {
		lines = append(lines, f.String())
	}
	out := strings.Join(lines, "\n")
	has(t, out, "WARN  client alice: fdca:cf60:e073::a/128 is on its peer on wg0, but no apply has accepted it yet: run wlnet apply up",
		"WARN  client bob: fdca:cf60:e073::b/128 is not in its peer's AllowedIPs on wg0 as its own /128")
	// The loaded set, as nft -j lists it: alice, bob though his peer no
	// longer carries him, and a node's /64, which is no client's.
	run.out["nft -j list set inet wlnet peer_subnets"] = `{"nftables": [{"metainfo": {}}, {"set": {"elem": [` +
		`{"elem": {"val": "fdca:cf60:e073::a", "comment": "alice"}}, {"elem": {"val": "fdca:cf60:e073::b", "comment": "bob"}}, ` +
		`{"prefix": {"addr": "fdca:cf60:e073:2::", "len": 64}}]}}]}`
	lines = nil
	for _, f := range Run(a, p) {
		lines = append(lines, f.String())
	}
	out = strings.Join(lines, "\n")
	has(t, out, "ok    client alice: on wg0",
		"WARN  client bob: fdca:cf60:e073::b/128 is accepted, but no longer in its peer's AllowedIPs on wg0: run wlnet apply up")
	// An address that only starts like a client's is not that client's.
	run.out["nft -j list set inet wlnet peer_subnets"] = `{"nftables": [{"set": {"elem": ["fdca:cf60:e073::ab"]}}]}`
	lines = nil
	for _, f := range Run(a, p) {
		lines = append(lines, f.String())
	}
	has(t, strings.Join(lines, "\n"), "WARN  client alice: fdca:cf60:e073::a/128 is on its peer on wg0, but no apply has accepted it yet")

	// An unreadable link is one finding, not one per client.
	run.fail = append(run.fail, "wg show wg0 allowed-ips")
	lines = nil
	for _, f := range Run(a, p) {
		lines = append(lines, f.String())
	}
	out = strings.Join(lines, "\n")
	has(t, out, "WARN  clients: cannot read wg0")
	if strings.Contains(out, "client alice") || strings.Contains(out, "client bob") {
		t.Errorf("per-client findings with wg0 unreadable:\n%s", out)
	}
}
