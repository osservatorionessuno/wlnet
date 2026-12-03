package apply

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// JoinPath is where pasta's AppArmor profile lets it open.
func (a *Applier) JoinPath(n plan.Namespace) string {
	return filepath.Join(a.runtimeDir(n.OwnerUID), "wlnet", n.Name)
}

// Bases are resolved: mountinfo has real paths, openNoFollow refuses symlinks.
func (a *Applier) runtimeDir(uid int) string {
	return filepath.Join(realPath(a.RunUser), strconv.Itoa(uid))
}

// StagingDir is root's: the user can move anything in its runtime directory.
func (a *Applier) StagingDir(uid int) string {
	return filepath.Join(realPath(a.StateDir), "join", strconv.Itoa(uid))
}

func (a *Applier) stagingDirs() []string {
	var dirs []string
	entries, _ := os.ReadDir(filepath.Join(a.StateDir, "join"))
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			dirs = append(dirs, filepath.Join(a.StateDir, "join", e.Name()))
		}
	}
	return dirs
}

// Exposure is where a user's staging directory is bound.
type Exposure int

const (
	Exposed   Exposure = iota
	NoRuntime          // logged out without lingering
	Moved              // by the user
	Blocked            // by a file or symlink the user put there
	Unexposed
)

// Exposure reads the mount table: the user's directory could hang or mislead.
func (a *Applier) Exposure(uid int) (Exposure, []string) {
	runtime, staging := a.runtimeDir(uid), a.StagingDir(uid)
	if !Exists(runtime) {
		return NoRuntime, nil
	}
	mounts, at := a.mounts(), filepath.Join(runtime, "wlnet")
	dev, root, ok := mounts.source(staging)
	ours := func(m mount) bool { return ok && m.dev == dev && m.root == root }
	if on := mounts.under(at); on.point == at {
		if ours(on) {
			return Exposed, nil
		}
		return Blocked, []string{at}
	}
	var visible, all []string
	for _, m := range mounts {
		if !ours(m) || within(m.point, staging) {
			continue
		}
		all = append(all, m.point)
		if strings.HasPrefix(m.point, runtime+"/") && mounts.under(m.point).id == m.id {
			visible = append(visible, m.point)
		}
	}
	if len(visible) > 0 {
		return Moved, visible
	}
	// Two at most, however moved or hidden: one under a later tmpfs, and its replacement.
	if len(all) >= 2 {
		return Moved, all
	}
	if fi, err := os.Lstat(at); err == nil && !fi.IsDir() {
		return Blocked, []string{at}
	}
	return Unexposed, nil
}

func realPath(dir string) string {
	if c, err := filepath.EvalSymlinks(dir); err == nil {
		return c
	}
	return dir
}

// Published is also true when only the user can make the bind possible.
func (a *Applier) Published(n plan.Namespace, id NSID) bool {
	if NamespaceID(filepath.Join(a.StagingDir(n.OwnerUID), n.Name)) != id {
		return false
	}
	e, _ := a.Exposure(n.OwnerUID)
	return e != Unexposed
}

type mount struct {
	id, parent, dev, root, point string
}

type mountTable []mount

func (a *Applier) mounts() mountTable {
	b, _ := os.ReadFile(filepath.Join(a.Proc, "self/mountinfo"))
	var t mountTable
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 4 {
			t = append(t, mount{f[0], f[1], f[2], unescapeMount(f[3]), unescapeMount(f[4])})
		}
	}
	return t
}

// source is the device and root a bind of dir shows.
func (t mountTable) source(dir string) (dev, root string, ok bool) {
	on := t.under(dir)
	if on.id == "" {
		return "", "", false
	}
	return on.dev, path.Join(on.root, strings.TrimPrefix(dir, on.point)), true
}

// under is the mount dir resolves to, walked from / as the kernel does.
func (t mountTable) under(dir string) mount {
	var on mount
	for _, m := range t {
		if m.point == "/" && !t.has(m.parent) {
			on = t.topOf(m)
		}
	}
	for on.id != "" {
		var next mount
		for _, m := range t {
			if m.parent == on.id && m.point != on.point && within(dir, m.point) && (next.id == "" || len(m.point) < len(next.point)) {
				next = m
			}
		}
		if next.id == "" {
			break
		}
		on = t.topOf(next)
	}
	return on
}

func within(dir, point string) bool {
	return dir == point || strings.HasPrefix(dir, strings.TrimSuffix(point, "/")+"/")
}

func (t mountTable) has(id string) bool {
	for _, m := range t {
		if m.id == id {
			return true
		}
	}
	return false
}

// topOf is the last mount stacked on m.
func (t mountTable) topOf(m mount) mount {
	for {
		over := false
		for _, o := range t {
			if o.parent == m.id && o.point == m.point {
				m, over = o, true
				break
			}
		}
		if !over {
			return m
		}
	}
}

// publish stages n; propagation carries it into the user's bind.
func (a *Applier) publish(n plan.Namespace) error {
	staging := a.StagingDir(n.OwnerUID)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return err
	}
	src, dst := filepath.Join(a.NetnsDir, n.Name), filepath.Join(staging, n.Name)
	if id := NamespaceID(src); id == (NSID{}) || NamespaceID(dst) != id {
		if err := a.stage(src, dst, n.Name); err != nil {
			return err
		}
	}
	return a.expose(n.OwnerUID)
}

// stage mounts over a file left by a lost mount: removing it would end pasta.
func (a *Applier) stage(src, dst, name string) error {
	created := false
	if fi, err := os.Lstat(dst); err != nil || !fi.Mode().IsRegular() || isNamespace(dst) {
		if err := a.unpublish(name); err != nil {
			return err
		}
		if err := os.WriteFile(dst, nil, 0); err != nil {
			return err
		}
		created = true
	}
	if _, err := a.Run.Run("mount", "--bind", src, dst); err != nil {
		if created {
			_ = os.Remove(dst)
		}
		return err
	}
	return nil
}

func (a *Applier) expose(uid int) error {
	e, where := a.Exposure(uid)
	switch e {
	case Exposed, NoRuntime:
		return nil
	case Unexposed:
		at := filepath.Join(a.runtimeDir(uid), "wlnet")
		err := exposeJoinDir(a.StagingDir(uid), at)
		if !errors.Is(err, errInTheWay) {
			return err
		}
		e, where = Blocked, []string{at}
	}
	if a.told[uid] {
		return nil
	}
	a.told[uid] = true
	a.notice("user %d: %s", uid, ExposureNote(e, where, filepath.Join(a.runtimeDir(uid), "wlnet")))
	return nil
}

// ExposureNote quotes the paths the user chose.
func ExposureNote(e Exposure, where []string, at string) string {
	q := make([]string, len(where))
	for i, w := range where {
		q[i] = strconv.Quote(w)
	}
	if e == Moved {
		return fmt.Sprintf("its namespaces are bound at %s, not at %s: unmount it, and apply binds them again",
			strings.Join(q, ", "), at)
	}
	return fmt.Sprintf("something else is at %s, where its namespaces go: remove it", at)
}

var errInTheWay = errors.New("in the way")

const oPath = 0x200000 // O_PATH

// exposeJoinDir mounts through a descriptor: no symlink is followed.
var exposeJoinDir = func(staging, dir string) error {
	parent, err := openNoFollow(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer closeFD(parent)
	name := filepath.Base(dir)
	if err := syscall.Mkdirat(parent, name, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("%s: %w", dir, err)
	}
	// The user's doing, not a failure.
	inTheWay := func(err error) bool {
		return errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOENT)
	}
	fd, err := syscall.Openat(parent, name, oPath|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if inTheWay(err) {
		return fmt.Errorf("%s: %w", dir, errInTheWay)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer closeFD(fd)
	err = syscall.Mount(staging, fmt.Sprintf("/proc/self/fd/%d", fd), "", syscall.MS_BIND|syscall.MS_REC, "")
	if inTheWay(err) {
		return fmt.Errorf("%s: %w", dir, errInTheWay)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return nil
}

func closeFD(fd int) { _ = syscall.Close(fd) }

// openNoFollow refuses a symlink in any component.
func openNoFollow(path string) (int, error) {
	fd, err := syscall.Open("/", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, c := range strings.Split(strings.Trim(filepath.Clean(path), "/"), "/") {
		if c == "" {
			continue
		}
		next, err := syscall.Openat(fd, c, oPath|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		closeFD(fd)
		if err != nil {
			return -1, fmt.Errorf("%s: %w", path, err)
		}
		fd = next
	}
	return fd, nil
}

// readUserFile: a symlink, FIFO or device would make root follow, block or read on.
func readUserFile(path string) ([]byte, error) {
	dir, err := openNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer closeFD(dir)
	fd, err := syscall.Openat(dir, filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer closeFD(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b := make([]byte, 64)
	n, err := syscall.Read(fd, b)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

var isNamespace = func(path string) bool {
	var s syscall.Statfs_t
	return syscall.Statfs(path, &s) == nil && s.Type == 0x6e736673 // NSFS_MAGIC
}

// unpublish removes the file too, dropping the mount's copies in pause processes.
func (a *Applier) unpublish(name string) error {
	for _, dir := range a.stagingDirs() {
		dst := filepath.Join(dir, name)
		if !Exists(dst) {
			continue
		}
		for range 8 { // umount fails once no stacked mount is left
			if _, err := a.Run.Run("umount", "-l", dst); err != nil {
				break
			}
		}
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot remove %s: %w", dst, err)
		}
	}
	return nil
}

// sweep unpublishes namespaces whose name is gone, which would stay joinable.
func (a *Applier) sweep(node string) (errs []error) {
	for _, dir := range a.stagingDirs() {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, plan.NamespacePrefix+node+".") && !Exists(filepath.Join(a.NetnsDir, name)) {
				errs = append(errs, a.unpublish(name))
			}
		}
	}
	return errs
}
