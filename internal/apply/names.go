package apply

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// Markers of the block apply keeps in /etc/hosts and in adopted Docker
// holders' hosts files. Docker never copies the host's /etc/hosts, so a
// holder's own file is what its joined containers read.
const (
	HostsBegin = "# BEGIN wlnet: the overlay's names, kept by wlnet apply up"
	HostsEnd   = "# END wlnet"
)

// maxHolderHosts bounds what is read from a holder's hosts file, which
// its containers can write.
const maxHolderHosts = 1 << 20

// marker returns the marker l is, ignoring trailing blanks and CR, or "".
func marker(l string) string {
	switch t := strings.TrimRight(l, " \t\r\n"); t {
	case HostsBegin, HostsEnd:
		return t
	}
	return ""
}

// splitHosts splits a hosts file into the block (a BEGIN line up to the
// first END) and the rest. Any other marker line, such as a lone END or a
// second block, makes the file damaged.
func splitHosts(s string) (rest, block string, damaged bool) {
	var r, blk strings.Builder
	in, blocks := false, 0
	for _, l := range strings.SplitAfter(s, "\n") {
		switch m := marker(l); {
		case m == HostsBegin && !in:
			in = true
			blocks++
		case m == HostsEnd && in:
			in = false
		case m != "":
			damaged = true
		case in:
			blk.WriteString(l)
		default:
			r.WriteString(l)
		}
	}
	return r.String(), blk.String(), damaged || in || blocks > 1
}

// withBlock appends lines to rest as the block; empty lines means none.
func withBlock(rest, lines string) string {
	if lines == "" {
		return rest
	}
	if rest != "" && !strings.HasSuffix(rest, "\n") {
		rest += "\n"
	}
	return rest + HostsBegin + "\n" + lines + HostsEnd + "\n"
}

// ErrDamaged reports a block whose markers were edited by hand.
var ErrDamaged = errors.New("its wlnet block is damaged (a marker line alone, or two blocks): fix it by hand")

// HostsBlock returns the lines of path's block, or "" if it has none.
func HostsBlock(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	_, block, damaged := splitHosts(string(b))
	if damaged {
		return block, ErrDamaged
	}
	return block, nil
}

// replaceHosts sets the block of the host's hosts file by renaming a new
// file over it, so readers never see a partial file. A symlink's target is
// replaced; a mount point cannot be renamed over and is rewritten in
// place. A damaged block is refused, and a file changed by another tool
// meanwhile is read again.
func replaceHosts(path, lines string, mountPoint func(string) bool) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if mountPoint(path) {
		_, err := rewriteInPlace(path, lines, false)
		return err
	}
	dir := filepath.Dir(path)
	// Left by an apply that died before renaming; applies hold a lock.
	old, _ := filepath.Glob(filepath.Join(dir, tempHosts+"*"))
	for _, f := range old {
		_ = os.Remove(f)
	}
	for range 3 {
		done, err := replaceOnce(path, lines)
		if done || err != nil {
			return err
		}
	}
	return errors.New("kept changing while being replaced")
}

// replaceOnce is one attempt of replaceHosts. It is not done if path
// changed between reading it and renaming over it.
func replaceOnce(path, lines string) (done bool, err error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return false, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	rest, _, damaged := splitHosts(string(b))
	if damaged {
		return false, ErrDamaged
	}
	out := withBlock(rest, lines)
	if out == string(b) {
		return true, nil
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tempHosts)
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	err = writeLike(f, out, &st, path)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	beforeWrite()
	if !unchanged(path, &st) {
		return false, nil
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	err = d.Sync()
	return true, errors.Join(err, d.Close())
}

func unchanged(path string, st *syscall.Stat_t) bool {
	var now syscall.Stat_t
	return syscall.Stat(path, &now) == nil && sameFile(&now, st)
}

func sameFile(a, b *syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

const tempHosts = ".hosts.wlnet-"

// writeLike writes out to f and syncs it, with like's owner, mode and
// SELinux label (Fedora confines /etc/hosts readers by it).
func writeLike(f *os.File, out string, like *syscall.Stat_t, likePath string) error {
	if _, err := f.WriteString(out); err != nil {
		return err
	}
	if err := f.Chmod(os.FileMode(like.Mode & 0o7777)); err != nil {
		return err
	}
	if err := f.Chown(int(like.Uid), int(like.Gid)); err != nil {
		return err
	}
	n, err := syscall.Getxattr(likePath, "security.selinux", nil)
	switch {
	case errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.EOPNOTSUPP):
	case err != nil:
		return fmt.Errorf("reading its security label: %w", err)
	case n > 0:
		label := make([]byte, n)
		if n, err = syscall.Getxattr(likePath, "security.selinux", label); err != nil {
			return fmt.Errorf("reading its security label: %w", err)
		}
		if err := syscall.Setxattr(f.Name(), "security.selinux", label[:n], 0); err != nil {
			return fmt.Errorf("keeping its security label: %w", err)
		}
	}
	return f.Sync()
}

var geteuid = os.Geteuid

// holderOK accepts a holder's hosts file only if it is a regular file
// owned by wlnet's user and at most maxHolderHosts, since its containers
// can write it.
func holderOK(st *syscall.Stat_t) error {
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != uint32(geteuid()):
		return errors.New("not a regular file of wlnet's user")
	case st.Size > maxHolderHosts:
		return fmt.Errorf("larger than %d bytes", maxHolderHosts)
	}
	return nil
}

// openHolder opens a holder's hosts file without following links or
// blocking on a FIFO, and checks it with holderOK.
func openHolder(path string, flags int) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, st, err
	}
	if err = syscall.Fstat(int(f.Fd()), &st); err == nil {
		err = holderOK(&st)
	}
	if err != nil {
		_ = f.Close()
		return nil, st, err
	}
	return f, st, nil
}

// HolderHostsBlock is HostsBlock for a holder's hosts file, read under the
// rules apply writes it by.
func HolderHostsBlock(path string) (string, error) {
	f, st, err := openHolder(path, os.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.NewSectionReader(f, 0, min(st.Size+1, maxHolderHosts)))
	if err != nil {
		return "", err
	}
	_, block, damaged := splitHosts(string(b))
	if damaged {
		return block, ErrDamaged
	}
	return block, nil
}

// Test hooks around writing a hosts file, to simulate concurrent writers.
var beforeWrite, afterWrite = func() {}, func() {}

// rewriteInPlace sets path's block keeping its inode, which bind mounts
// refer to, and retries if the file changes meanwhile. For a holder's
// file, a damaged block is replaced (and reported) rather than refused.
func rewriteInPlace(path, lines string, holder bool) (damaged bool, err error) {
	var f *os.File
	if holder {
		f, _, err = openHolder(path, os.O_RDWR)
	} else {
		f, err = os.OpenFile(path, os.O_RDWR, 0)
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	stat := func() (syscall.Stat_t, error) {
		var st syscall.Stat_t
		err := syscall.Fstat(int(f.Fd()), &st)
		if err == nil && holder {
			err = holderOK(&st)
		}
		return st, err
	}
	read := func(n int64) (string, error) {
		b, err := io.ReadAll(io.NewSectionReader(f, 0, n))
		return string(b), err
	}
	for range 3 {
		st, err := stat()
		if err != nil {
			return false, err
		}
		b, err := read(st.Size + 1)
		if err != nil {
			return false, err
		}
		rest, _, dmg := splitHosts(b)
		if dmg && !holder {
			return false, ErrDamaged
		}
		out := withBlock(rest, lines)
		if out == b {
			return dmg, nil
		}
		beforeWrite()
		if now, err := stat(); err != nil || !sameFile(&now, &st) {
			continue
		}
		// Write before truncating, so readers never see an empty file and a
		// full disk fails before anything is lost. Truncating only a longer
		// file never pads a concurrent shorter rewrite with zeros.
		if _, err := f.WriteAt([]byte(out), 0); err != nil {
			return dmg, err
		}
		if now, err := stat(); err != nil {
			return dmg, err
		} else if now.Size > int64(len(out)) {
			if err := f.Truncate(int64(len(out))); err != nil {
				return dmg, err
			}
		}
		if err := f.Sync(); err != nil {
			return dmg, err
		}
		afterWrite()
		if now, err := read(int64(len(out)) + 1); err == nil && now == out {
			return dmg, nil
		}
	}
	return false, errors.New("kept changing while being rewritten")
}

// mountPoint reports whether path is a mount point in apply's mount
// namespace.
func (a *Applier) mountPoint(path string) bool {
	b, err := os.ReadFile(filepath.Join(a.Proc, "self/mountinfo"))
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 4 && unescapeMount(f[4]) == path {
			return true
		}
	}
	return false
}

// unescapeMount decodes mountinfo's octal escapes, such as \040.
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			var c byte
			if _, err := fmt.Sscanf(s[i+1:i+4], "%03o", &c); err == nil {
				b.WriteByte(c)
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// HostsPath returns the hosts file of the container n adopts.
func (a *Applier) HostsPath(n plan.Namespace) (string, error) {
	out, err := a.Run.Run(n.Runtime, "inspect", "-f", "{{.HostsPath}}", n.Container)
	if f := strings.TrimSpace(out); err == nil && f == "" {
		err = errors.New("none")
	}
	if err != nil {
		return "", fmt.Errorf("%s's hosts file: %w", n.Container, err)
	}
	return strings.TrimSpace(out), nil
}

func marked(s string) bool {
	return slices.ContainsFunc(strings.SplitAfter(s, "\n"), func(l string) bool { return marker(l) != "" })
}

// etcHosts keeps the plan's names in /etc/hosts. With overlay.hosts off it
// only removes a block left from before, never fails, and leaves a damaged
// block to check to report.
func (a *Applier) etcHosts(p *plan.Plan) error {
	if p.InstallNames {
		if err := replaceHosts(a.HostsFile, plan.HostsLines(p.Names), a.mountPoint); err != nil {
			return fmt.Errorf("names in %s: %w", a.HostsFile, err)
		}
		return nil
	}
	if b, err := os.ReadFile(a.HostsFile); err != nil || !marked(string(b)) {
		return nil
	}
	if err := replaceHosts(a.HostsFile, "", a.mountPoint); err != nil && !errors.Is(err, ErrDamaged) {
		a.notice("names in %s (overlay.hosts off): not taken out: %v", a.HostsFile, err)
	}
	return nil
}

// holderNames keeps the plan's names in each wired holder's hosts file and
// removes them from files recorded earlier whose holder is no longer
// adopted. With overlay.hosts off it only touches files with a marker.
// Containers can write these files, so problems are notices, not failures.
// The files that hold a block, or may, are recorded.
func (a *Applier) holderNames(p *plan.Plan, wired []string) {
	lines := ""
	if p.InstallNames {
		lines = plan.HostsLines(p.Names)
	}
	rewrite := func(f, lines string) error {
		damaged, err := rewriteInPlace(f, lines, true)
		if damaged {
			a.notice("names in %s: its wlnet block was damaged (edited from a container?): replaced", f)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			a.notice("names in %s: %v", f, err)
			return err
		}
		return nil
	}
	var files, record []string
	unknown := false
	for _, n := range p.Namespaces {
		if n.Runtime == "" || !slices.Contains(wired, n.Workload) {
			continue
		}
		f, err := a.HostsPath(n)
		if err != nil {
			if lines != "" {
				a.notice("names: %v", err)
			}
			unknown = true
			continue
		}
		files = append(files, f)
		switch {
		case lines != "":
			_ = rewrite(f, lines)
			record = append(record, f)
		case holderMarked(f) && rewrite(f, "") != nil:
			record = append(record, f)
		}
	}
	for _, f := range a.HolderHostsWritten() {
		switch {
		case slices.Contains(files, f):
		case unknown:
			// Maybe the file of the holder that could not be inspected.
			record = append(record, f)
		case rewrite(f, "") != nil:
			record = append(record, f)
		}
	}
	if err := a.recordHolderHosts(record); err != nil {
		a.notice("names: %v", err)
	}
}

func holderMarked(path string) bool {
	f, st, err := openHolder(path, os.O_RDONLY)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.NewSectionReader(f, 0, st.Size))
	return err == nil && marked(string(b))
}

// HolderHostsWritten returns the holders' hosts files recorded by the last
// apply.
func (a *Applier) HolderHostsWritten() []string {
	b, _ := os.ReadFile(a.state(namesFile))
	return slices.DeleteFunc(strings.Split(string(b), "\n"), func(s string) bool { return s == "" })
}

func (a *Applier) recordHolderHosts(files []string) error {
	if len(files) == 0 {
		if err := os.Remove(a.state(namesFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(a.state(namesFile), []byte(strings.Join(files, "\n")+"\n"), 0o644)
}
