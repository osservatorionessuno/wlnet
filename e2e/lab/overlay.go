//go:build linux

package lab

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// Root is the repository, where this file was compiled.
var Root = func() string {
	_, here, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(here), "../..")
}()

// Preflight checks what an overlay needs.
func Preflight() error {
	if err := HostSupport(); err != nil {
		return err
	}
	if err := userns(); err != nil { // the Podman stand-in's, also as root
		return err
	}
	for _, t := range []string{"go", "wg", "ip", "ping", "nft", "setpriv", "nsenter", "unshare"} {
		if _, err := exec.LookPath(t); err != nil {
			return fmt.Errorf("%s not installed", t)
		}
	}
	if os.Getuid() != 0 {
		for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
			if _, err := subidRange(f); err != nil {
				return fmt.Errorf("needs a subordinate range in %s (workloads run as real users), or root", f)
			}
		}
	}
	return nil
}

// Modes are the transports; byo is wireguard over an existing wg0.
var Modes = []string{"routed", "wireguard", "byo"}

// Overlay is testdata/lab applied in one mode on a fresh lab.
type Overlay struct {
	*Lab
	Mode   string
	Dir    string            // compiled files, state
	Bin    string            // Build's
	Docker bool              // db's namespace adopted from a real holder container
	Addr   map[string]string // overlay addresses by name: nodes, workloads, agent.n2
	decl   *decl.Declarations
	uids   map[string]int // testdata/lab's users
	pause  *exec.Cmd
}

// Build puts wlnet and the probe in bin. The probe is static: it is also
// db's Docker container.
func Build(bin string) error {
	bin, err := filepath.Abs(bin) // built from Root
	if err != nil {
		return err
	}
	c := exec.Command("go", "build", "-o", bin+"/", "./cmd/wlnet", "./e2e/probe")
	c.Dir = Root
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %v\n%s", err, out)
	}
	return nil
}

// UpOverlay, after Own, brings up a lab with testdata/lab applied in mode,
// its files in dir, with Build's binaries in bin. On failure, Down clears up.
func (l *Lab) UpOverlay(mode, dir, bin, kernel string, docker bool) (*Overlay, error) {
	defer l.unlock() // Own's
	if !slices.Contains(Modes, mode) {
		return nil, fmt.Errorf("mode must be one of %s", strings.Join(Modes, ", "))
	}
	dir, err := filepath.Abs(dir) // commands in the lab run in /
	if err == nil {
		bin, err = filepath.Abs(bin)
	}
	if err != nil {
		return nil, err
	}
	if err := Preflight(); err != nil {
		return nil, err
	}
	o := &Overlay{Lab: l, Mode: mode, Dir: dir, Bin: bin, Docker: docker}
	if o.decl, err = decl.LoadDeclarations(filepath.Join(Root, "testdata/lab/decl.yml")); err != nil {
		return nil, err
	}
	o.uids = map[string]int{}
	for _, nf := range labFacts.Nodes {
		maps.Copy(o.uids, nf.Users)
	}
	if err := l.Up(kernel, docker); err != nil {
		return nil, err
	}
	steps := []func() error{func() error { return l.writable(o.Dir) },
		func() error { return l.addUsers(o.uids) },
		o.writeDecl, o.addresses, o.byoLink, o.facts, o.compile,
		o.holderUp, o.pauseUp, o.apply, o.providerRoutes}
	for _, step := range steps {
		if err := step(); err != nil {
			_ = o.Down()
			return nil, err
		}
	}
	return o, nil
}

// Down ends the overlay's helpers and the lab.
func (o *Overlay) Down() error {
	if o.pause != nil {
		_ = o.pause.Process.Kill()
		_ = o.pause.Wait()
	}
	return o.Lab.Down()
}

// WorkloadUID is workload's user's uid.
func (o *Overlay) WorkloadUID(workload string) int { return o.uids[o.decl.Workloads[workload].User] }

// Nobody is a uid no workload has.
func (o *Overlay) Nobody() int { return slices.Max(slices.Collect(maps.Values(o.uids))) + 1 }

// out is where node's files are compiled.
func (o *Overlay) out(node string) string { return filepath.Join(o.Dir, o.Mode, node) }

func (o *Overlay) declFile() string  { return filepath.Join(o.Dir, "decl-"+o.Mode+".yml") }
func (o *Overlay) factsFile() string { return filepath.Join(o.Dir, "facts-"+o.Mode+".yml") }
func (o *Overlay) wlnet() string     { return filepath.Join(o.Bin, "wlnet") }

// Probe is the probe binary.
func (o *Overlay) Probe() string { return filepath.Join(o.Bin, "probe") }

// Wlnet runs wlnet in node on its compiled files, with per-node state.
func (o *Overlay) Wlnet(node string, args ...string) *exec.Cmd {
	argv := []string{o.wlnet(), args[0],
		"-d", filepath.Join(o.out(node), "etc/wlnet"),
		"-state", filepath.Join(o.Dir, "state", node),
		"-run-user", filepath.Join(o.Dir, "run-user")}
	return o.Cmd(node, append(argv, args[1:]...)...)
}

// WorkloadNS names a workload's namespace for Cmd: "n2/wln-n2.api".
func WorkloadNS(node, workload string) string {
	return node + "/" + plan.NamespacePrefix + node + "." + workload
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

// writeDecl adapts testdata/lab's declarations to mode and Docker.
func (o *Overlay) writeDecl() error {
	d, err := os.ReadFile(filepath.Join(Root, "testdata/lab/decl.yml"))
	if err != nil {
		return err
	}
	s := string(d)
	mode := o.Mode
	if mode == "byo" {
		mode = "wireguard\n  link: wg0"
	}
	s = replaceOnce(s, "  mode: wireguard ", "  mode: "+mode+" ")
	if o.Mode == "routed" {
		s = replaceOnce(s, "  hosts: true", "  hosts: false")
	}
	if o.Docker {
		s = replaceOnce(s, "docker:wln-db-ns", "docker:"+holderContainer(o.ID))
	} else {
		s = replaceOnce(s, `netns_from: "docker:wln-db-ns" `, "")
	}
	return os.WriteFile(o.declFile(), []byte(s), 0o644)
}

func replaceOnce(s, old, new string) string {
	if !strings.Contains(s, old) {
		panic("testdata/lab no longer contains " + strconv.Quote(old))
	}
	return strings.Replace(s, old, new, 1)
}

// addresses come from wlnet hosts; multi-node workloads as agent.n2.
func (o *Overlay) addresses() error {
	out, err := o.Run("router", o.wlnet(), "hosts", "-d", o.declFile(), "-json")
	if err != nil {
		return err
	}
	var h struct {
		Nodes     map[string]string
		Workloads map[string]map[string]string
	}
	if err := json.Unmarshal([]byte(out), &h); err != nil {
		return err
	}
	o.Addr = maps.Clone(h.Nodes)
	for w, on := range h.Workloads {
		for node, a := range on {
			if len(on) == 1 {
				o.Addr[w] = a
			} else {
				o.Addr[w+"."+node] = a
			}
		}
	}
	return nil
}

// facts runs wlnet facts on every node and checks it against
// testdata/lab's, which the lab is built from.
func (o *Overlay) facts() error {
	var b strings.Builder
	b.WriteString("nodes:\n")
	for _, n := range Nodes {
		args := []string{"facts", "-d", o.declFile(), "-n", n}
		if o.Mode == "wireguard" {
			key := filepath.Join(o.out(n), "etc/wlnet", plan.KeyFile)
			if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
				return err
			}
			args = append(args, "-key", key, "-genkey")
		}
		out, err := o.Run(n, append([]string{o.wlnet()}, args...)...)
		if err != nil {
			return err
		}
		// Warnings (private underlay) dropped; the check below decides.
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "  ") {
				b.WriteString(line + "\n")
			}
		}
	}
	if err := os.WriteFile(o.factsFile(), []byte(b.String()), 0o644); err != nil {
		return err
	}
	got, err := decl.LoadFacts(o.factsFile())
	if err != nil {
		return err
	}
	for _, n := range Nodes {
		g, w := got.Nodes[n], labFacts.Nodes[n]
		if !maps.Equal(g.Users, w.Users) {
			return fmt.Errorf("wlnet facts on %s: users %v, testdata/lab's %v", n, g.Users, w.Users)
		}
		if o.Mode == "byo" { // the link knows its peers
			continue
		}
		if g.Underlay != w.Underlay || g.Interface != w.Interface || g.Underlay6 != w.Underlay6 || g.Gateway6 != w.Gateway6 {
			return fmt.Errorf("wlnet facts on %s: underlay %v %s %v %v, testdata/lab's %v %s %v %v", n,
				g.Underlay, g.Interface, g.Underlay6, g.Gateway6, w.Underlay, w.Interface, w.Underlay6, w.Gateway6)
		}
	}
	return nil
}

func (o *Overlay) compile() error {
	for _, n := range Nodes {
		if _, err := o.Run("router", o.wlnet(), "compile", "-d", o.declFile(), "-f", o.factsFile(), "-n", n, "-o", o.out(n)); err != nil {
			return err
		}
	}
	return nil
}

// byoLink is the operator's own wg0 mesh, peers' AllowedIPs including
// their overlay /64.
func (o *Overlay) byoLink() error {
	if o.Mode != "byo" {
		return nil
	}
	pub := map[string]string{}
	for _, n := range Nodes {
		priv, err := run("wg", "genkey")
		if err != nil {
			return err
		}
		key := filepath.Join(o.Dir, n+".key")
		if err := os.WriteFile(key, []byte(priv+"\n"), 0o600); err != nil {
			return err
		}
		c := exec.Command("wg", "pubkey")
		c.Stdin = strings.NewReader(priv)
		out, err := c.Output()
		if err != nil {
			return fmt.Errorf("wg pubkey: %v", err)
		}
		pub[n] = strings.TrimSpace(string(out))
	}
	for i, n := range Nodes {
		if _, err := o.Run(n, "sh", "-ec", `ip link add wg0 type wireguard
wg set wg0 private-key "$1" listen-port 51820
ip addr add "10.99.0.$2/24" dev wg0
ip link set wg0 mtu 1420 up`, "sh", filepath.Join(o.Dir, n+".key"), strconv.Itoa(11+i)); err != nil {
			return err
		}
	}
	for _, n := range Nodes {
		for j, m := range Nodes {
			if m == n {
				continue
			}
			addr, err := netip.ParseAddr(o.Addr[m])
			if err != nil {
				return err
			}
			subnet := netip.PrefixFrom(addr, 64).Masked().String()
			underlay, _, _ := strings.Cut(nets[m].Addr4, "/")
			if _, err := o.Run(n, "wg", "set", "wg0", "peer", pub[m], "endpoint", underlay+":51820",
				"allowed-ips", fmt.Sprintf("10.99.0.%d/32,%s", 11+j, subnet)); err != nil {
				return err
			}
		}
	}
	return nil
}

// holder is db's Docker container and its image.
func (o *Overlay) holder() (container, image string) {
	return holderContainer(o.ID), holderImageTag(o.ID)
}

// holderUp starts db's container from a local image of the static probe
// (hold): nothing is pulled.
func (o *Overlay) holderUp() error {
	if !o.Docker {
		return nil
	}
	container, image := o.holder()
	if err := o.recordDocker(container, image); err != nil {
		return err
	}
	b, err := os.ReadFile(o.Probe())
	if err != nil {
		return err
	}
	var rootfs bytes.Buffer
	tw := tar.NewWriter(&rootfs)
	if err := tw.WriteHeader(&tar.Header{Name: "hold", Mode: 0o755, Size: int64(len(b))}); err != nil {
		return err
	}
	_, _ = tw.Write(b)
	if err := tw.Close(); err != nil {
		return err
	}
	if _, err := dockerIn(&rootfs, "import", "--change", "LABEL "+dockerLabel+"=1", "-", image); err != nil {
		return err
	}
	_, _ = docker("rm", "-f", container)
	if _, err := docker("run", "-d", "--pull", "never", "--label", dockerLabel+"=1",
		"--name", container, "--network", "none", image, "/hold", "hold"); err != nil {
		return err
	}
	// wlnet writes the overlay's names there.
	hosts, err := docker("inspect", "-f", "{{.HostsPath}}", container)
	if err != nil {
		return err
	}
	return o.writable(hosts)
}

// HolderNetns is db's container's netns ("net:[inode]").
func (o *Overlay) HolderNetns() (string, error) {
	container, _ := o.holder()
	pid, err := docker("inspect", "-f", "{{.State.Pid}}", container)
	if err != nil {
		return "", err
	}
	return os.Readlink("/proc/" + pid + "/ns/net")
}

func (o *Overlay) podUID() string { return strconv.Itoa(o.WorkloadUID("pod")) }

// pausePidfile is Podman's pause pid file for the pod workload's user.
func (o *Overlay) pausePidfile() string {
	return filepath.Join(o.Dir, "run-user", o.podUID(), "libpod/tmp/pause.pid")
}

// pauseUp stands in for the pause process: the user holding a userns.
func (o *Overlay) pauseUp() error {
	f := o.pausePidfile()
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	uid := o.podUID()
	// Each execs the next: the pid is sleep's.
	o.pause = o.Cmd("n2", "setpriv", "--reuid", uid, "--regid", uid, "--clear-groups",
		"unshare", "-U", "-r", "sleep", "infinity")
	if err := o.pause.Start(); err != nil {
		return err
	}
	for range 30 {
		if comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", o.pause.Process.Pid)); strings.TrimSpace(string(comm)) == "sleep" {
			return os.WriteFile(f, []byte(strconv.Itoa(o.pause.Process.Pid)+"\n"), 0o644)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the Podman pause stand-in did not start")
}

func (o *Overlay) apply() error {
	for _, n := range Nodes {
		if out, err := o.Wlnet(n, "apply", "up").CombinedOutput(); err != nil {
			return fmt.Errorf("%s: apply up: %v\n%s", n, err, out)
		}
	}
	return nil
}

// providerRoutes puts the provider routes on the router, as a VPC would.
func (o *Overlay) providerRoutes() error {
	if o.Mode != "routed" {
		return nil
	}
	seen := map[string]bool{}
	for _, n := range Nodes {
		b, err := os.ReadFile(filepath.Join(o.out(n), "etc/wlnet/provider-routes.txt"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || strings.HasPrefix(f[0], "#") || seen[f[0]] {
				continue
			}
			seen[f[0]] = true
			if _, err := o.Run("router", "ip", "-6", "route", "replace", f[0], "via", f[2]); err != nil {
				return err
			}
		}
	}
	return nil
}
