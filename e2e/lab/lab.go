//go:build linux

// Package lab is a throwaway network of testdata/lab's nodes on one
// machine, for wlnet's e2e tests and for trying wlnet by hand.
//
// A holder process keeps the lab's namespaces (net, mount, UTS, IPC, and
// user when rootless; not as root, which Docker adoption needs). Inside,
// the host's filesystem is read-only but for an overlay's directory, so
// are /proc/sys (but net.*) and /proc/sysrq-trigger; /run, /dev/shm and
// $TMPDIR are private tmpfs; commands have reduced capabilities. The rest
// of /proc and /dev is the host's, writable as root. The nodes share
// /etc/hosts, /etc/passwd and /run.
//
//	            ┌──────── router (the lab's root netns) ────────┐
//	            │  segA 192.168.10.1/24      segB 192.168.20.1/24 │
//	            │       fd00:a::1/64              fd00:b::1/64    │
//	            └───────┬────────────────────────────┬──────────┘
//	          bridge segA                       bridge segB
//	          ┌────┴────┐                            │
//	    n1 eth0      n2 eth0                    n3 eth0
//	192.168.10.11  192.168.10.12             192.168.20.13
//	fd00:a::11     fd00:a::12                fd00:b::13
//
// Nodes with the same gateway6 share a segment; n3 is a routed hop away,
// so routed mode needs the router to carry routes, as a VPC would.
package lab

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/decl"
)

// Net is a node's place on the underlay.
type Net struct {
	Segment    string
	Addr4, Gw4 string // Addr4 with its prefix length
	Addr6, Gw6 string // Addr6 with its prefix length
}

// Nodes and their underlay, from testdata/lab/facts.yml.
var (
	Nodes    []string
	nets     map[string]Net
	labFacts *decl.Facts
	netsErr  error
)

func init() {
	if labFacts, netsErr = decl.LoadFacts(filepath.Join(Root, "testdata/lab/facts.yml")); netsErr == nil {
		Nodes, nets, netsErr = topology(labFacts)
	}
}

func topology(f *decl.Facts) ([]string, map[string]Net, error) {
	nodes := slices.Sorted(maps.Keys(f.Nodes))
	var gws []string
	for _, n := range nodes {
		if gw := f.Nodes[n].Gateway6.String(); !slices.Contains(gws, gw) {
			gws = append(gws, gw)
		}
	}
	slices.Sort(gws)
	nets := map[string]Net{}
	for _, n := range nodes {
		nf := f.Nodes[n]
		if !nf.Underlay.Addr().Is4() || !nf.Underlay6.IsValid() || !nf.Gateway6.IsValid() {
			return nil, nil, fmt.Errorf("testdata/lab/facts.yml: %s needs an IPv4 underlay, underlay6 and gateway6", n)
		}
		nets[n] = Net{
			Segment: "seg" + string(rune('A'+slices.Index(gws, nf.Gateway6.String()))),
			Addr4:   nf.Underlay.String(),
			Gw4:     nf.Underlay.Masked().Addr().Next().String(),
			Addr6:   nf.Underlay6.String(),
			Gw6:     nf.Gateway6.String(),
		}
	}
	return nodes, nets, nil
}

// Lab is one instance, named by its ID ("" for the default one).
type Lab struct {
	ID   string
	dir  string // state: pids, the mount namespace, what Down removes
	root bool
	lock *os.File // held from Own or Up to the end of bringing it up
}

// stateBase is root's /run (not sudo -E's XDG_RUNTIME_DIR), else
// XDG_RUNTIME_DIR, else /tmp. A var for tests.
var stateBase = func() string {
	if os.Getuid() == 0 {
		return "/run"
	}
	if run := os.Getenv("XDG_RUNTIME_DIR"); run != "" {
		return run
	}
	return "/tmp"
}

func statePrefix() string { return fmt.Sprintf("wlnet-golab-%d", os.Getuid()) }

// New returns the lab named id, running or not.
func New(id string) *Lab {
	name := statePrefix()
	if id != "" {
		name += "-" + id
	}
	return &Lab{ID: id, dir: filepath.Join(stateBase(), name), root: os.Getuid() == 0}
}

var (
	ErrNotRunning = errors.New("not running")
	// Not the caller's lab: don't Down it.
	ErrRunning = errors.New("already running; down first")
	errBusy    = errors.New("being brought up elsewhere")
)

// acquire takes the lab's lock unless already held; true if it did. wait
// is Down's: it waits and doesn't create the state directory.
func (l *Lab) acquire(wait bool) (bool, error) {
	if l.lock != nil {
		return false, nil
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	for range 3 {
		if !wait {
			if err := os.MkdirAll(l.dir, 0o700); err != nil {
				return false, err
			}
		}
		f, err := os.Open(l.dir)
		if wait && errors.Is(err, os.ErrNotExist) {
			return false, ErrNotRunning
		}
		if err != nil {
			continue // removed meanwhile by a Reclaim
		}
		if syscall.Flock(int(f.Fd()), how) != nil {
			_ = f.Close()
			return false, errBusy
		}
		// Not a directory a Reclaim removed meanwhile.
		var held, now syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &held) == nil && syscall.Stat(l.dir, &now) == nil && held.Ino == now.Ino {
			l.lock = f
			return true, nil
		}
		_ = f.Close()
	}
	return false, fmt.Errorf("%s: kept disappearing", l.dir)
}

func (l *Lab) unlock() {
	if l.lock != nil {
		_ = l.lock.Close()
		l.lock = nil
	}
}

// pid is the holder's, if the recorded process is still it.
func (l *Lab) pid() (int, error) {
	pid, ok := l.recorded("holder")
	if !ok || !isHolder(pid) {
		return 0, ErrNotRunning
	}
	return pid, nil
}

// recorded is the pid in file name, if its identity still matches.
func (l *Lab) recorded(name string) (int, bool) {
	b, err := os.ReadFile(filepath.Join(l.dir, name))
	if err != nil {
		return 0, false
	}
	pidStr, want, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		return 0, false
	}
	id, err := identity(pid)
	return pid, err == nil && id == want
}

func (l *Lab) record(name string, pid int) error {
	id, err := identity(pid)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(l.dir, name), []byte(fmt.Sprintf("%d %s\n", pid, id)), 0o600)
}

// identity is boot id and start time: stable across pid reuse.
func identity(pid int) (string, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	// starttime is field 22, after the command (which may hold ")").
	i := strings.LastIndexByte(string(stat), ')')
	if i < 0 {
		return "", fmt.Errorf("pid %d: unexpected stat", pid)
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 20 {
		return "", fmt.Errorf("pid %d: unexpected stat", pid)
	}
	return strings.TrimSpace(string(boot)) + ":" + f[19], nil
}

func isHolder(pid int) bool {
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil || strings.TrimSpace(string(comm)) != "sleep" {
		return false
	}
	theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return false
	}
	ours, err := os.Readlink("/proc/self/ns/net")
	return err == nil && theirs != ours
}

// Running tells whether the lab is up.
func (l *Lab) Running() bool { _, err := l.pid(); return err == nil }

// Net is node's place on the underlay.
func (l *Lab) Net(node string) Net { return nets[node] }

// HostSupport checks what the lab needs of this machine.
func HostSupport() error {
	if netsErr != nil {
		return netsErr
	}
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return err
	}
	var rel []byte
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		rel = append(rel, byte(c))
	}
	if !atLeast(string(rel), 5, 16) {
		return fmt.Errorf("kernel %s: needs 5.16 or later (netdev egress hook)", rel)
	}
	out, err := exec.Command("mount", "--version").Output()
	if err != nil {
		return fmt.Errorf("mount: %v", err)
	}
	if _, v, ok := strings.Cut(string(out), "util-linux "); !ok || !atLeast(v, 2, 38) {
		return fmt.Errorf("%s: needs util-linux 2.38 or later (ro=recursive)", strings.TrimSpace(string(out)))
	}
	if os.Getuid() != 0 {
		if err := userns(); err != nil {
			return err
		}
		for _, t := range []string{"newuidmap", "newgidmap"} {
			if _, err := exec.LookPath(t); err != nil {
				return fmt.Errorf("%s not installed (uidmap)", t)
			}
		}
	}
	return nil
}

// userns fails on Ubuntu's default, which breaks rootless labs and the
// Podman stand-in.
func userns() error {
	if b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil && strings.TrimSpace(string(b)) == "1" {
		return errors.New("kernel.apparmor_restrict_unprivileged_userns=1: the lab needs unprivileged user namespaces; set it to 0")
	}
	return nil
}

// atLeast tells whether v ("6.1.2-arch1") is maj.min or later.
func atLeast(v string, maj, min int) bool {
	p := strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' })
	if len(p) < 2 {
		return false
	}
	a, _ := strconv.Atoi(p[0])
	b, _ := strconv.Atoi(p[1])
	return a > maj || a == maj && b >= min
}

// Up builds the lab, owned by this process. kernel fakes the release wlnet
// reads (older kernels' code paths); docker binds the Docker socket in.
func (l *Lab) Up(kernel string, docker bool) error {
	if err := HostSupport(); err != nil {
		return err
	}
	acquired, err := l.acquire(false)
	if err != nil {
		return err
	}
	if acquired {
		defer l.unlock()
	}
	if l.Running() {
		return ErrRunning
	}
	if acquired { // else Own's, which cleared it
		if l.owned() {
			return ErrRunning
		}
		if err := l.clear(true); err != nil {
			return err
		}
	}

	argv := []string{"unshare", "-nmui", "--propagation", "private"}
	if !l.root {
		// Without a subordinate range only uid 0 exists.
		argv = []string{"unshare", "-rnmui", "--propagation", "private"}
		uid, uerr := subidRange("/etc/subuid")
		gid, gerr := subidRange("/etc/subgid")
		if uerr == nil && gerr == nil {
			argv = append(argv, "--map-users=1:"+uid, "--map-groups=1:"+gid)
		} else {
			fmt.Fprintln(os.Stderr, "lab: no /etc/subuid range: only uid 0 in the lab")
		}
	}
	argv = append(argv, "sh", "-ec", holderScript(docker))
	logPath := filepath.Join(l.dir, "holder.log")
	log, err := os.Create(logPath)
	if err != nil {
		return err
	}
	mark := fmt.Sprintf("%s %d", l.dir, time.Now().UnixNano())
	holder := exec.Command(argv[0], argv[1:]...)
	holder.Env = append(os.Environ(), "WLNET_GOLAB_MARK="+mark)
	holder.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	holder.Stdout, holder.Stderr = log, log
	err = holder.Start()
	_ = log.Close()
	if err != nil {
		return err
	}
	pid := holder.Process.Pid
	go func() { _ = holder.Wait() }() // reaped if it ends while we run
	// Not Down: it may still be in our namespaces. Process.Kill, not by pid.
	abort := func(err error) error {
		_ = holder.Process.Kill()
		if b, _ := os.ReadFile(logPath); len(b) > 0 {
			err = fmt.Errorf("%w\n%s", err, b)
		}
		files := []string{"holder", "holder.log", "ns"}
		if _, serr := os.Stat(filepath.Join(l.dir, "owned")); serr != nil {
			files = append(files, "owner") // not Own's
		}
		for _, f := range files {
			_ = os.Remove(filepath.Join(l.dir, f))
		}
		_ = os.Remove(l.dir) // if empty
		return err
	}
	// unshare and sh exec the next: the pid stays the holder's.
	if err := l.record("holder", pid); err != nil {
		return abort(err)
	}
	if err := l.record("owner", os.Getpid()); err != nil {
		return abort(err)
	}

	// sleep means its mounts are set.
	ready := false
	for range 50 {
		if ready = isHolder(pid); ready {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		return abort(errors.New("the lab's holder did not start"))
	}
	var mnt syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/ns/mnt", pid), &mnt); err != nil {
		return abort(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, "ns"), []byte(fmt.Sprintf("%d %d %s\n", mnt.Dev, mnt.Ino, mark)), 0o600); err != nil {
		return abort(err)
	}
	if kernel != "" {
		if out, err := l.Cmd("router", "sh", "-c",
			`echo "$1" >/run/wlnet/.osrelease && mount --bind /run/wlnet/.osrelease /proc/sys/kernel/osrelease`,
			"sh", kernel).CombinedOutput(); err != nil {
			return abort(fmt.Errorf("cannot set the lab's kernel release: %v\n%s", err, out))
		}
	}
	if out, err := l.Cmd("router", "sh", "-ec", setupScript()).CombinedOutput(); err != nil {
		return abort(fmt.Errorf("lab setup: %v\n%s", err, out))
	}
	return nil
}

// holderScript mounts the lab and holds it (sh -e: one command per line).
// --rbind: a userns can't drop /proc/sys's locked mounts; fd 3 keeps the
// host's /run for the Docker socket.
func holderScript(docker bool) string {
	s := `exec 3</run
mount -o remount,bind,ro=recursive /
mount -o remount,bind,rw /proc
mount --rbind /proc/sys /proc/sys
mount -o remount,bind,ro=recursive /proc/sys
mount --bind /proc/sys/net /proc/sys/net
mount -o remount,bind,rw /proc/sys/net
mount --bind /proc/sysrq-trigger /proc/sysrq-trigger
mount -o remount,bind,ro /proc/sysrq-trigger
awk 'BEGIN { want["/proc/sys"] = "ro"; want["/proc/sys/net"] = "rw"; want["/proc/sysrq-trigger"] = "ro" }
	{ o[$5] = $6 }
	END { for (m in want) { split(o[m], f, ","); if (f[1] != want[m]) { print m " not " want[m]; exit 1 } } }' /proc/self/mountinfo
mount -t tmpfs tmpfs /run
mount --make-rshared /
echo "$WLNET_GOLAB_MARK" >/run/.wlnet-golab
mkdir /run/netns /run/wlnet /run/tmp
chmod 1777 /run/tmp
mount -t tmpfs tmpfs /dev/shm
cp /etc/hosts /run/hosts
mount --bind /run/hosts /etc/hosts
cp /etc/passwd /run/passwd
mount --bind /run/passwd /etc/passwd
`
	if docker {
		// -c: don't canonicalize to the new tmpfs's /run.
		s += `if [ -S /proc/self/fd/3/docker.sock ]; then
	touch /run/docker.sock
	mount -c --bind /proc/self/fd/3/docker.sock /run/docker.sock
fi
`
	}
	return s + `exec 3<&-
exec sleep infinity`
}

// writable makes path writable in the lab.
func (l *Lab) writable(path string) error {
	_, err := l.Run("router", "sh", "-ec", `mount -c --bind "$1" "$1" && mount -o remount,bind,rw "$1"`, "sh", path)
	return err
}

// addUsers puts users in the lab's /etc/passwd, replacing clashes.
func (l *Lab) addUsers(users map[string]int) error {
	cur, err := l.Run("router", "cat", "/etc/passwd")
	if err != nil {
		return err
	}
	uids := map[string]bool{}
	for _, uid := range users {
		uids[strconv.Itoa(uid)] = true
	}
	var b strings.Builder
	for _, line := range strings.Split(cur, "\n") {
		f := strings.Split(line, ":")
		if _, ok := users[f[0]]; ok || len(f) > 2 && uids[f[2]] {
			continue
		}
		b.WriteString(line + "\n")
	}
	for _, name := range slices.Sorted(maps.Keys(users)) {
		fmt.Fprintf(&b, "%s:x:%d:%d::/nonexistent:/usr/sbin/nologin\n", name, users[name], users[name])
	}
	c := l.Cmd("router", "sh", "-c", "cat >/etc/passwd")
	c.Stdin = strings.NewReader(b.String())
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("/etc/passwd: %v\n%s", err, out)
	}
	return nil
}

// setupScript builds the topology.
func setupScript() string {
	var b strings.Builder
	b.WriteString(`ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv6.conf.all.forwarding=1
# No DAD: tentative addresses stall the first packets across the router.
sysctl -qw net.ipv6.conf.default.accept_dad=0
# The highest gid mapped into the lab (0 without a subordinate range).
maxgid=$(awk '{ m = $1 + $3 - 1 } m > x { x = m } END { print x + 0 }' /proc/self/gid_map)
`)
	// A bridge takes its lowest port's MAC unless given one, so a port
	// added later (a test's client) would change the router's address
	// under the nodes' neighbour caches.
	seen := map[string]bool{}
	for _, n := range Nodes {
		t := nets[n]
		if seen[t.Segment] {
			continue
		}
		seen[t.Segment] = true
		fmt.Fprintf(&b, `ip link add %[1]s address 02:00:00:00:00:%02[6]x type bridge && ip link set %[1]s up
ip addr add %[2]s/%[3]d dev %[1]s && ip addr add %[4]s/%[5]d dev %[1]s
`, t.Segment, t.Gw4, netip.MustParsePrefix(t.Addr4).Bits(), t.Gw6, netip.MustParsePrefix(t.Addr6).Bits(), len(seen))
	}
	for _, n := range Nodes {
		t := nets[n]
		fmt.Fprintf(&b, `ip netns add %[1]s
ip netns exec %[1]s sysctl -qw net.ipv6.conf.default.accept_dad=0
ip -n %[1]s link set lo up
ip link add eth0 netns %[1]s type veth peer name %[2]s-%[1]s
ip link set %[2]s-%[1]s master %[2]s up
ip -n %[1]s addr add %[3]s dev eth0
ip -n %[1]s addr add %[4]s dev eth0
ip -n %[1]s link set eth0 up
ip -n %[1]s route add default via %[5]s
ip -n %[1]s -6 route add default via %[6]s
ip netns exec %[1]s sysctl -qw net.ipv4.ip_forward=1
ip netns exec %[1]s sysctl -qw net.ipv6.conf.all.forwarding=1
# Unprivileged ping for workload users.
ip netns exec %[1]s sysctl -qw net.ipv4.ping_group_range="0 $maxgid"
`, n, t.Segment, t.Addr4, t.Addr6, t.Gw4, t.Gw6)
	}
	return b.String()
}

// subidRange is "start:count" of the user's range in file, at most 65535.
func subidRange(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	names := map[string]bool{strconv.Itoa(os.Getuid()): true}
	if u, err := user.Current(); err == nil {
		names[u.Username] = true
	}
	s := bufio.NewScanner(f)
	for s.Scan() {
		p := strings.Split(s.Text(), ":")
		if len(p) == 3 && names[p[0]] {
			count, _ := strconv.Atoi(p[2])
			return fmt.Sprintf("%s:%d", p[1], min(count, 65535)), nil
		}
	}
	return "", fmt.Errorf("no range for this user in %s", file)
}

// OwnedPrefix starts the name of an owned directory; Down removes no other.
const OwnedPrefix = "wlnet-golab."

// Own records dir for Down to remove and this process as owner, and
// takes the lab's lock until UpOverlay ends.
func (l *Lab) Own(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	// Retried: a concurrent Reclaim may hold it a moment.
	for i := 0; ; i++ {
		_, err = l.acquire(false)
		if err != errBusy || i == 10 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	if l.Running() || l.owned() {
		l.unlock()
		return ErrRunning
	}
	if err := l.clear(true); err != nil {
		l.unlock()
		return err
	}
	if err := l.record("owner", os.Getpid()); err != nil {
		l.unlock()
		return err
	}
	return os.WriteFile(filepath.Join(l.dir, "owned"), []byte(dir+"\n"), 0o600)
}

// Reclaim takes down prefix* labs whose owner is gone, and withDocker
// their leftover Docker holders.
func Reclaim(prefix string, withDocker bool) {
	entries, _ := os.ReadDir(stateBase())
	for _, e := range entries {
		if id, ok := strings.CutPrefix(e.Name(), statePrefix()+"-"); ok && strings.HasPrefix(id, prefix) {
			reclaim(New(id))
		}
	}
	if !withDocker {
		return
	}
	out, err := Docker("image", "ls", "--filter", "label="+DockerLabel, "--format", "{{.Repository}}:{{.Tag}}")
	if err != nil {
		return
	}
	for _, image := range strings.Fields(out) {
		if id, ok := strings.CutPrefix(image, holderImage+":"); ok && strings.HasPrefix(id, prefix) {
			if l := New(id); !l.owned() {
				c := holderContainer(id)
				_, _ = Docker("rm", "-f", c, c+"-app", c+"-cotenant")
				_, _ = Docker("rmi", image)
			}
		}
	}
}

// Docker runs a Docker command, given up on after a minute, in its own
// process group: a Ctrl-C doesn't cut a request in half.
func Docker(args ...string) (string, error) { return dockerIn(nil, args...) }

func dockerIn(stdin io.Reader, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "docker", args...)
	c.Stdin = stdin
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("docker %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}

func reclaim(l *Lab) {
	if _, err := l.acquire(false); err != nil {
		return // being brought up
	}
	defer l.unlock()
	if !l.owned() {
		_ = l.Down()
	}
}

func (l *Lab) owned() bool { _, ok := l.recorded("owner"); return ok }

// Docker holders are labelled DockerLabel=1 for Reclaim.
const (
	DockerLabel = "wlnet-golab"
	holderImage = "wlnet-golab-holder"
)

func holderContainer(id string) string {
	if id == "" {
		return "wln-golab-db"
	}
	return "wln-golab-" + id + "-db"
}

func holderImageTag(id string) string {
	if id == "" {
		return holderImage + ":default"
	}
	return holderImage + ":" + id
}

// recordDocker has Down remove a container and its image.
func (l *Lab) recordDocker(container, image string) error {
	return os.WriteFile(filepath.Join(l.dir, "docker"), []byte(container+" "+image+"\n"), 0o600)
}

// Down kills everything in the lab and removes what it owns, once it is
// no longer being brought up.
func (l *Lab) Down() error {
	if _, err := l.acquire(true); err != nil {
		return err
	}
	defer l.unlock()
	running := l.Running()
	if err := l.clear(false); err != nil || running {
		return err
	}
	return ErrNotRunning
}

// clear kills what is left of the lab and removes its state, but the
// directory if keep (it holds the lock, which is the caller's). The state
// stays if the holder lives but is out of reach.
func (l *Lab) clear(keep bool) error {
	pid, err := l.pid()
	if p, alive := l.recorded("holder"); alive && err != nil {
		return fmt.Errorf("holder %d alive but out of reach (from another user namespace?)", p)
	}
	l.killInside(pid)
	if err == nil {
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			return fmt.Errorf("holder %d: %v", pid, err)
		}
	}
	if b, rerr := os.ReadFile(filepath.Join(l.dir, "docker")); rerr == nil {
		if f := strings.Fields(string(b)); len(f) == 2 {
			// With the containers tests add, named after it.
			_, _ = Docker("rm", "-f", f[0], f[0]+"-app", f[0]+"-cotenant")
			_, _ = Docker("rmi", f[1])
		}
	}
	if b, rerr := os.ReadFile(filepath.Join(l.dir, "owned")); rerr == nil {
		if d := strings.TrimSpace(string(b)); filepath.IsAbs(d) && strings.HasPrefix(filepath.Base(d), OwnedPrefix) {
			_ = os.RemoveAll(d)
		}
	}
	for _, f := range []string{"holder", "holder.log", "owner", "docker", "owned", "ns"} {
		_ = os.Remove(filepath.Join(l.dir, f))
	}
	if !keep {
		_ = os.Remove(l.dir) // if empty
	}
	return nil
}

// killInside kills the processes in the lab's mount namespace, recorded
// at Up, and in its network namespaces, even with the holder (pid, or 0)
// gone. The marker in /run tells it from a reused namespace id.
func (l *Lab) killInside(holder int) {
	b, err := os.ReadFile(filepath.Join(l.dir, "ns"))
	if err != nil {
		return
	}
	f := strings.SplitN(strings.TrimSpace(string(b)), " ", 3)
	if len(f) != 3 {
		return
	}
	type nsID struct{ dev, ino uint64 }
	ns := func(pid, kind string) (nsID, bool) {
		var st syscall.Stat_t
		if syscall.Stat("/proc/"+pid+"/ns/"+kind, &st) != nil {
			return nsID{}, false
		}
		return nsID{st.Dev, st.Ino}, true
	}
	dev, _ := strconv.ParseUint(f[0], 10, 64)
	ino, _ := strconv.ParseUint(f[1], 10, 64)
	labMnt, mark := nsID{dev, ino}, f[2]+"\n"
	inLab := func(pid string) bool {
		m, ok := ns(pid, "mnt")
		if !ok || m != labMnt {
			return false
		}
		b, err := os.ReadFile("/proc/" + pid + "/root/run/.wlnet-golab")
		return err == nil && string(b) == mark
	}
	procs, _ := filepath.Glob("/proc/[0-9]*")
	var victims []string
	nets := map[nsID]bool{}
	for _, p := range procs {
		pid := filepath.Base(p)
		if !inLab(pid) {
			continue
		}
		victims = append(victims, pid)
		// The lab's network namespaces: its processes', and those in its /run.
		net, ok := ns(pid, "net")
		if !ok {
			continue
		}
		nets[net] = true
		dir := p + "/root/run/netns"
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			var st syscall.Stat_t
			if syscall.Stat(filepath.Join(dir, e.Name()), &st) == nil {
				nets[nsID{st.Dev, st.Ino}] = true
			}
		}
	}
	if self, ok := ns("self", "net"); ok {
		delete(nets, self)
	}
	for _, p := range procs {
		pid := filepath.Base(p)
		if n, ok := ns(pid, "net"); ok && nets[n] && !slices.Contains(victims, pid) {
			victims = append(victims, pid)
		}
	}
	for _, v := range victims {
		if pid, _ := strconv.Atoi(v); pid != holder && pid != os.Getpid() {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// DockerCaps is Docker's default capability set, for setpriv.
const DockerCaps = "+chown,+dac_override,+fowner,+fsetid,+kill,+setgid,+setuid,+setpcap," +
	"+net_bind_service,+net_raw,+sys_chroot,+mknod,+audit_write,+setfcap"

// capabilities: Docker's default set plus what wlnet needs.
const capabilities = "-all," + DockerCaps + ",+net_admin,+sys_admin,+sys_ptrace"

// Cmd runs argv in "router", a node ("n1") or a node's namespace
// ("n2/wln-n2.api"). nsenter, not `ip netns exec`, whose own mount
// namespace would hide namespaces the node creates.
func (l *Lab) Cmd(ns string, argv ...string) *exec.Cmd {
	pid, err := l.pid()
	if err != nil {
		return exec.Command("sh", "-c", `echo "lab: not running" >&2; exit 1`)
	}
	pre := []string{"nsenter", "-t", strconv.Itoa(pid), "-n", "-m", "-u", "-i"}
	if !l.root {
		pre = append(pre, "-U", "--preserve-credentials")
	}
	pre = append(pre, "--")
	if ns != "router" {
		node, inner, _ := strings.Cut(ns, "/")
		if inner == "" {
			inner = node
		}
		pre = append(pre, "nsenter", "--net=/run/netns/"+inner, "--")
	}
	pre = append(pre, "setpriv", "--bounding-set", capabilities, "--inh-caps", "-all", "--")
	c := exec.Command(pre[0], append(pre[1:], argv...)...)
	c.Env = append(os.Environ(), "TMPDIR=/run/tmp")
	return c
}

// Run runs argv in ns and returns its trimmed output.
func (l *Lab) Run(ns string, argv ...string) (string, error) {
	out, err := l.Cmd(ns, argv...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %s: %v\n%s", ns, strings.Join(argv, " "), err, out)
	}
	return strings.TrimSpace(string(out)), nil
}
