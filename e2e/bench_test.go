//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestBench, with E2E_BENCH=1, measures what the identity layer and policy
// cost: web's user on n1 to a bench workload on n2 (the whole path) and on
// n1 (same machine), for each variant. DUR seconds per run, REPS runs per
// cell (median); BENCH_MD also writes a Markdown table. TCP_CRR opens a
// connection per transaction, where policy's cost shows. Lab numbers are
// relative: veth pairs on one machine, no NIC.
func TestBench(t *testing.T) {
	if os.Getenv("E2E_BENCH") != "1" {
		t.Skip("E2E_BENCH=1 runs it")
	}
	for _, tool := range []string{"iperf3", "netperf", "netserver"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s not installed", tool)
		}
	}
	dur, reps := envInt(t, "DUR", 5), envInt(t, "REPS", 3)
	t.Logf("DUR=%ds REPS=%d (median); lab numbers are relative", dur, reps)
	md := []string{
		"### Bench: cost of the identity layer and policy", "",
		fmt.Sprintf("DUR=%ds, REPS=%d (median). Lab numbers are relative: compare variants, not machines.", dur, reps), "",
		"| transport | path | variant | Gbit/s | vs none | tx cpu | RR/s | vs none | lat µs | CRR/s | vs none |",
		"|---|---|---|---|---|---|---|---|---|---|---|",
	}
	// One at a time: they share the CPU they measure.
	for _, mode := range []string{"routed", "wireguard"} {
		t.Run(mode, func(t *testing.T) {
			l := Up(t, "bench", mode)
			md = append(md, l.bench(t, dur, reps)...)
		})
	}
	if f := os.Getenv("BENCH_MD"); f != "" {
		if err := os.WriteFile(f, []byte(strings.Join(md, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Variants, all rendered by wlnet: none deletes wlnet's tables (the
// baseline), +100 adds 100 workloads per node and 100 flows.
var variants = []struct {
	name, policy string
	extra        int
}{{"none", "off", 0}, {"identity", "off", 0}, {"policy", "enforce", 0}, {"+100", "enforce", 100}}

const benchPorts = "{ iperf: 5201, netctl: 12865, netdata: 12866 }"

// bench measures each path and variant; it returns the Markdown rows.
func (l *Lab) bench(t *testing.T, dur, reps int) []string {
	paths := []struct{ name, node, addr string }{
		{"n1->n2", "n2", inSubnet(l.Addr["n2"], "be:4c")},
		{"same node", "n1", inSubnet(l.Addr["n1"], "be:4c")},
	}
	uid := map[string]int{"n2": 3000, "n1": 3001}
	for _, v := range variants[1:] {
		users := map[string]map[string]int{"n1": {"bench1": uid["n1"]}, "n2": {"bench2": uid["n2"]}}
		ws := []string{
			fmt.Sprintf(`  bench2: { node: n2, kind: process, user: bench2, address: "%s", ports: %s }`, paths[0].addr, benchPorts),
			fmt.Sprintf(`  bench1: { node: n1, kind: process, user: bench1, address: "%s", ports: %s }`, paths[1].addr, benchPorts),
		}
		flows := []string{"  - { from: web, to: [bench1, bench2] }"}
		for i := 1; i <= v.extra; i++ {
			users["n1"][fmt.Sprintf("u%d", 2000+i)] = 2000 + i
			ws = append(ws, fmt.Sprintf("  b%03d: { node: n1, kind: process, user: u%d, ports: { p: 9000 } }", i, 2000+i),
				fmt.Sprintf("  d%03d: { node: n2, kind: netns, ports: { p: 9000 } }", i))
			flows = append(flows, fmt.Sprintf("  - { from: b%03d, to: [d%03d] }", i, i))
		}
		once := func(d, old, new string) string {
			if !strings.Contains(d, old) {
				t.Fatalf("no %q in the declarations", old)
			}
			return strings.Replace(d, old, new, 1)
		}
		if err := l.Variant(v.name, func(d string) string {
			d = once(d, "policy:\n  mode: enforce", "policy:\n  mode: "+v.policy)
			d = once(d, "\nworkloads:\n", "\nworkloads:\n"+strings.Join(ws, "\n")+"\n")
			return strings.TrimRight(d, "\n") + "\n" + strings.Join(flows, "\n") + "\n"
		}, users); err != nil {
			t.Fatal(err)
		}
	}

	l.apply(t, "identity", "n1")
	l.apply(t, "identity", "n2")
	for _, p := range paths {
		as := l.as(uid[p.node])
		l.serve(t, p.node, as, 5201, "iperf3", "-6", "-s", "-B", p.addr)
		// -N: no debug file, which it would write to the lab's read-only /tmp.
		l.serve(t, p.node, as, 12865, "netserver", "-N", "-6", "-L", p.addr, "-p", "12865", "-D")
	}

	var rows []string
	for _, p := range paths {
		var base result
		for _, v := range variants {
			tag := v.name
			if tag == "none" {
				tag = "identity"
			}
			for _, n := range []string{"n1", "n2"} {
				l.apply(t, tag, n)
				if v.name == "none" {
					l.deleteTables(t, n)
				}
			}
			var runs []result
			for range reps {
				r, err := l.measure(t, p.addr, dur)
				if err != nil {
					t.Errorf("%s, %s: %v", p.name, v.name, err)
					break
				}
				runs = append(runs, r)
			}
			if len(runs) < reps {
				rows = append(rows, fmt.Sprintf("| %s | %s | %s | STALL: a run failed | | | | | | | |", l.Mode, p.name, v.name))
				continue
			}
			r := median(runs)
			if v.name == "none" {
				base = r
			}
			t.Logf("%-9s %-8s %6.2f Gbit/s %7s  cpu %3.0f%%  RR %7.0f/s %7s  %6.1f µs  CRR %6.0f/s %7s", p.name, v.name,
				r.gbps, pct(r.gbps, base.gbps), r.cpu, r.rr, pct(r.rr, base.rr), r.lat, r.crr, pct(r.crr, base.crr))
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | %.2f | %s | %.0f%% | %.0f | %s | %.1f | %.0f | %s |", l.Mode, p.name, v.name,
				r.gbps, pct(r.gbps, base.gbps), r.cpu, r.rr, pct(r.rr, base.rr), r.lat, r.crr, pct(r.crr, base.crr)))
		}
	}
	return rows
}

// serve runs a server as as on node until the test ends.
func (l *Lab) serve(t *testing.T, node string, as []string, port int, argv ...string) {
	c := l.Start(t, node, func(string) {}, append(as, argv...)...)
	t.Cleanup(func() { _ = c.Process.Kill() })
	l.waitPort(t, node, "tcp", port)
}

// deleteTables leaves node without wlnet's filter: every table it loads.
func (l *Lab) deleteTables(t *testing.T, node string) {
	l.Run(t, node, "nft", "delete", "table", "inet", "wlnet")
	for _, line := range strings.Split(l.Run(t, node, "nft", "list", "tables", "netdev"), "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			l.Run(t, node, "nft", "delete", "table", "netdev", f[2])
		}
	}
}

type result struct{ gbps, cpu, rr, lat, crr float64 }

// measure runs iperf3, netperf TCP_RR and TCP_CRR as web's user, bounded:
// a variant dropping legitimate traffic would hang them. netperf's data
// connections use the declared port 12866, not a random one.
func (l *Lab) measure(t *testing.T, addr string, dur int) (result, error) {
	run := func(argv ...string) (string, error) {
		c := l.Cmd("n1", append(append(l.wl("web"), "timeout", strconv.Itoa(dur+10)), argv...)...)
		var stderr strings.Builder
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			err = fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
		}
		return strings.TrimSpace(string(out)), err
	}
	var r result
	out, err := run("iperf3", "-6", "-c", addr, "-t", strconv.Itoa(dur), "-J")
	if err != nil {
		return r, fmt.Errorf("iperf3: %v", err)
	}
	var j struct {
		End struct {
			SumReceived struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
			CPU struct {
				HostTotal float64 `json:"host_total"`
			} `json:"cpu_utilization_percent"`
		}
	}
	if err := json.Unmarshal([]byte(out), &j); err != nil {
		return r, err
	}
	r.gbps, r.cpu = j.End.SumReceived.BitsPerSecond/1e9, j.End.CPU.HostTotal
	netperf := func(test, output string) ([]float64, error) {
		out, err := run("netperf", "-6", "-H", addr, "-p", "12865", "-l", strconv.Itoa(dur), "-t", test, "-P", "0", "--", "-P", ",12866", "-o", output)
		if err != nil {
			return nil, fmt.Errorf("netperf %s: %v", test, err)
		}
		var v []float64
		for _, f := range strings.Split(out, ",") {
			x, err := strconv.ParseFloat(f, 64)
			if err != nil {
				return nil, fmt.Errorf("netperf %s: %q", test, out)
			}
			v = append(v, x)
		}
		return v, nil
	}
	rr, err := netperf("TCP_RR", "THROUGHPUT,MEAN_LATENCY")
	if err != nil {
		return r, err
	}
	crr, err := netperf("TCP_CRR", "THROUGHPUT")
	if err != nil {
		return r, err
	}
	r.rr, r.lat, r.crr = rr[0], rr[1], crr[0]
	return r, nil
}

func median(rs []result) result {
	m := func(f func(result) float64) float64 {
		v := make([]float64, len(rs))
		for i, r := range rs {
			v[i] = f(r)
		}
		slices.Sort(v)
		return v[(len(v)-1)/2]
	}
	return result{m(func(r result) float64 { return r.gbps }), m(func(r result) float64 { return r.cpu }),
		m(func(r result) float64 { return r.rr }), m(func(r result) float64 { return r.lat }), m(func(r result) float64 { return r.crr })}
}

// pct is a against b, the baseline; n/a if it stalled.
func pct(a, b float64) string {
	if b == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%+.1f%%", (a-b)/b*100)
}

func envInt(t *testing.T, name string, def int) int {
	s := os.Getenv(name)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}
