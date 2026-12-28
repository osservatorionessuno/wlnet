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

	"go.yaml.in/yaml/v3"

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
		func() error { return l.addUsers(o.uids) }, o.runUser,
		o.writeDecl, o.addresses, o.byoLink, o.facts, o.compile,
		o.holderUp, o.PauseUp, o.apply, o.providerRoutes}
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
	o.PauseDown()
	return o.Lab.Down()
}

// WorkloadUID is workload's user's uid.
func (o *Overlay) WorkloadUID(workload string) int { return o.uids[o.decl.Workloads[workload].User] }

// Nobody is a uid no workload has.
func (o *Overlay) Nobody() int { return slices.Max(slices.Collect(maps.Values(o.uids))) + 1 }

// out is where node's files are compiled.
func (o *Overlay) out(node string) string { return o.outIn(o.Mode, node) }

// outIn is where node's files are compiled for the mode or a Variant.
func (o *Overlay) outIn(tag, node string) string { return filepath.Join(o.Dir, tag, node) }

func (o *Overlay) declFile() string  { return filepath.Join(o.Dir, "decl-"+o.Mode+".yml") }
func (o *Overlay) factsFile() string { return filepath.Join(o.Dir, "facts-"+o.Mode+".yml") }
func (o *Overlay) wlnet() string     { return filepath.Join(o.Bin, "wlnet") }

// Probe is the probe binary.
func (o *Overlay) Probe() string { return filepath.Join(o.Bin, "probe") }

// Wlnet runs wlnet in node on its compiled files, with per-node state.
func (o *Overlay) Wlnet(node string, args ...string) *exec.Cmd {
	return o.WlnetIn(o.Mode, node, args...)
}

// WlnetIn is Wlnet on the files in Dir/tag: a Variant's, or a copy.
func (o *Overlay) WlnetIn(tag, node string, args ...string) *exec.Cmd {
	argv := []string{o.wlnet(), args[0],
		"-d", filepath.Join(o.outIn(tag, node), "etc/wlnet"),
		"-state", filepath.Join(o.Dir, "state", node),
		"-run-user", "/run/user"}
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
		if o.Mode == "byo" { // the link knows its peers: no underlay, the link's MTU and key
			var link []struct{ MTU int }
			out, err := o.Run(n, "ip", "-j", "link", "show", "wg0")
			if err == nil {
				err = json.Unmarshal([]byte(out), &link)
			}
			if err != nil || len(link) != 1 {
				return fmt.Errorf("%s: wg0: %v", n, err)
			}
			key, err := o.Run(n, "wg", "show", "wg0", "public-key")
			if err != nil {
				return err
			}
			if g.Underlay.IsValid() || g.Interface != "" || g.Underlay6.IsValid() || g.Gateway6.IsValid() ||
				g.LinkMTU != link[0].MTU || g.WireGuardPublicKey != key {
				return fmt.Errorf("wlnet facts on %s: %+v, over wg0 (MTU %d, key %s)", n, g, link[0].MTU, key)
			}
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

// Variant compiles the mode's declarations, edited, into Dir/tag, with
// users added to the nodes' facts and the nodes' WireGuard keys.
func (o *Overlay) Variant(tag string, edit func(decl string) string, users map[string]map[string]int) error {
	d, err := os.ReadFile(o.declFile())
	if err != nil {
		return err
	}
	declFile := filepath.Join(o.Dir, "decl-"+tag+".yml")
	if err := os.WriteFile(declFile, []byte(edit(string(d))), 0o644); err != nil {
		return err
	}
	facts := o.factsFile()
	if users != nil {
		f, err := decl.LoadFacts(facts)
		if err != nil {
			return err
		}
		for n, us := range users {
			nf := f.Nodes[n]
			if nf.Users == nil {
				nf.Users = map[string]int{}
			}
			maps.Copy(nf.Users, us)
			f.Nodes[n] = nf
		}
		b, err := yaml.Marshal(f)
		if err != nil {
			return err
		}
		facts = filepath.Join(o.Dir, "facts-"+tag+".yml")
		if err := os.WriteFile(facts, b, 0o644); err != nil {
			return err
		}
	}
	for _, n := range Nodes {
		if _, err := o.Run("router", o.wlnet(), "compile", "-d", declFile, "-f", facts, "-n", n, "-o", o.outIn(tag, n)); err != nil {
			return err
		}
		key, err := os.ReadFile(filepath.Join(o.out(n), "etc/wlnet", plan.KeyFile))
		if err == nil {
			err = os.WriteFile(filepath.Join(o.outIn(tag, n), "etc/wlnet", plan.KeyFile), key, 0o600)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// ClientConf is wlnet client's configuration of client, from the files of
// a Variant without users of its own.
func (o *Overlay) ClientConf(tag, client string) (string, error) {
	return o.Run("router", o.wlnet(), "client", "-d", filepath.Join(o.Dir, "decl-"+tag+".yml"),
		"-f", o.factsFile(), "-c", client)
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

// Holder is db's Docker container and its image.
func (o *Overlay) Holder() (container, image string) {
	return holderContainer(o.ID), holderImageTag(o.ID)
}

// holderUp starts db's container from a local image of the static probe
// (hold): nothing is pulled.
func (o *Overlay) holderUp() error {
	if !o.Docker {
		return nil
	}
	container, image := o.Holder()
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
	if _, err := dockerIn(&rootfs, "import", "--change", "LABEL "+DockerLabel+"=1", "-", image); err != nil {
		return err
	}
	return o.HolderRun("--network", "none")
}

// HolderRun starts db's container afresh, with args for docker run.
func (o *Overlay) HolderRun(args ...string) error {
	container, image := o.Holder()
	_, _ = Docker("rm", "-f", container)
	run := append([]string{"run", "-d", "--pull", "never", "--label", DockerLabel + "=1", "--name", container}, args...)
	if _, err := Docker(append(run, image, "/hold", "hold")...); err != nil {
		return err
	}
	// wlnet writes the overlay's names there.
	hosts, err := Docker("inspect", "-f", "{{.HostsPath}}", container)
	if err != nil {
		return err
	}
	return o.writable(hosts)
}

// HolderNetns is db's container's netns ("net:[inode]").
func (o *Overlay) HolderNetns() (string, error) {
	container, _ := o.Holder()
	pid, err := Docker("inspect", "-f", "{{.State.Pid}}", container)
	if err != nil {
		return "", err
	}
	return os.Readlink("/proc/" + pid + "/ns/net")
}

func (o *Overlay) podUID() string { return strconv.Itoa(o.WorkloadUID("pod")) }

// runUser binds Dir/run-user at /run/user: users can't traverse Dir.
func (o *Overlay) runUser() error {
	dir := filepath.Join(o.Dir, "run-user")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	_, err := o.Run("router", "sh", "-ec", `mkdir -p /run/user && mount --bind "$1" /run/user`, "sh", dir)
	return err
}

// PausePidfile is the pod user's pause pid file, as the host sees it.
func (o *Overlay) PausePidfile() string {
	return filepath.Join(o.Dir, "run-user", o.podUID(), "libpod/tmp/pause.pid")
}

// PauseDown ends the pause stand-in and removes its pid file.
func (o *Overlay) PauseDown() {
	if o.pause != nil {
		_ = o.pause.Process.Kill()
		_ = o.pause.Wait()
		o.pause = nil
	}
	_ = os.Remove(o.PausePidfile())
}

// PauseUp stands in for the pause process, anew: the user holding a userns.
func (o *Overlay) PauseUp() error {
	o.PauseDown()
	f := o.PausePidfile()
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
	if !Became(o.pause.Process.Pid, "sleep") {
		return errors.New("the Podman pause stand-in did not start")
	}
	return os.WriteFile(f, []byte(strconv.Itoa(o.pause.Process.Pid)+"\n"), 0o644)
}

// Became waits up to 3 s for pid to exec comm: a Cmd's chain of nsenter
// and setpriv has then joined its namespaces.
func Became(pid int, comm string) bool {
	for range 30 {
		if c, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); strings.TrimSpace(string(c)) == comm {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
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
