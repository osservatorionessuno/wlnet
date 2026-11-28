package apply

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/plan"
)

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const ownHosts = "127.0.0.1\tlocalhost\n::1\tlocalhost"

func noMount(string) bool { return false }

func TestReplaceHosts(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "hosts")
	writeFile(t, f, ownHosts) // no newline at the end: kept apart from the block
	if err := os.Chmod(f, 0o640); err != nil {
		t.Fatal(err)
	}
	lines := "fd00::1\tn1.wln\n"

	if err := replaceHosts(f, lines, noMount); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, f), ownHosts+"\n"+HostsBegin+"\n"+lines+HostsEnd+"\n"; got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want the file's 0640", fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("left beside it: %v", entries)
	}

	// A file edited by another tool between reading and renaming is read
	// again, keeping the edit.
	func() {
		defer func(h func()) { beforeWrite = h }(beforeWrite)
		writeFile(t, f, ownHosts)
		tries := 0
		beforeWrite = func() {
			if tries++; tries == 1 {
				time.Sleep(10 * time.Millisecond)
				writeFile(t, f, ownHosts+"\n10.9.9.9\tedited\n")
			}
		}
		if err := replaceHosts(f, lines, noMount); err != nil {
			t.Fatal(err)
		}
		if got := read(t, f); got != ownHosts+"\n10.9.9.9\tedited\n"+HostsBegin+"\n"+lines+HostsEnd+"\n" || tries != 2 {
			t.Errorf("after %d tries:\n%s", tries, got)
		}
		writeFile(t, f, ownHosts)
		beforeWrite = func() { tries++; writeFile(t, f, ownHosts+strings.Repeat("\n", tries)) }
		if err := replaceHosts(f, lines, noMount); err == nil || !strings.Contains(err.Error(), "kept changing") {
			t.Errorf("want given up, got %v", err)
		}
		writeFile(t, f, ownHosts+"\n"+HostsBegin+"\n"+lines+HostsEnd+"\n")
	}()

	// Lines added after the block stay, moved before it, and the block is
	// replaced rather than added again.
	writeFile(t, f, read(t, f)+"10.0.0.1\tother\n")
	if err := replaceHosts(f, "fd00::2\tn2.wln\n", noMount); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f); got != ownHosts+"\n10.0.0.1\tother\n"+HostsBegin+"\nfd00::2\tn2.wln\n"+HostsEnd+"\n" {
		t.Errorf("after replacing:\n%s", got)
	}

	// An unchanged file is not replaced.
	ino := inode(t, f)
	if err := replaceHosts(f, "fd00::2\tn2.wln\n", noMount); err != nil || inode(t, f) != ino {
		t.Errorf("an unchanged file was replaced: %v", err)
	}

	// No names leaves no block and the rest as it was.
	if err := replaceHosts(f, "", noMount); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f); got != ownHosts+"\n10.0.0.1\tother\n" {
		t.Errorf("after removing:\n%q", got)
	}

	// Markers with CRLF and trailing blanks still delimit the block, which
	// is replaced rather than kept above a new one.
	writeFile(t, f, ownHosts+"\r\n"+HostsBegin+" \r\nfd00::9\told.wln\r\n"+HostsEnd+"\r\n")
	if err := replaceHosts(f, lines, noMount); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f); strings.Contains(got, "old.wln") || strings.Count(got, HostsBegin) != 1 {
		t.Errorf("CRLF block kept:\n%q", got)
	}

	// A symlinked hosts file has its target replaced and the link kept.
	target := filepath.Join(dir, "real-hosts")
	writeFile(t, target, ownHosts+"\n")
	link := filepath.Join(dir, "linked-hosts")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := replaceHosts(link, lines, noMount); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file")
	}
	if got, err := HostsBlock(target); err != nil || got != lines {
		t.Errorf("target: block %q, %v", got, err)
	}

	// A mount point, such as a container's /etc/hosts, is rewritten in
	// place on the same inode, with nothing created beside it.
	mounted := filepath.Join(t.TempDir(), "hosts")
	writeFile(t, mounted, ownHosts+"\n")
	ino = inode(t, mounted)
	if err := replaceHosts(mounted, lines, func(p string) bool { return p == mounted }); err != nil {
		t.Fatal(err)
	}
	if got, err := HostsBlock(mounted); err != nil || got != lines || inode(t, mounted) != ino {
		t.Errorf("mount point: block %q, %v, same inode %v", got, err, inode(t, mounted) == ino)
	}
	if entries, _ := os.ReadDir(filepath.Dir(mounted)); len(entries) != 1 {
		t.Errorf("created beside a mount point: %v", entries)
	}

	// A replacement left by an apply that died is removed by the next one.
	writeFile(t, filepath.Join(dir, tempHosts+"123"), "partial")
	if err := replaceHosts(f, "fd00::3\tn3.wln\n", noMount); err != nil {
		t.Fatal(err)
	}
	if Exists(filepath.Join(dir, tempHosts+"123")) {
		t.Error("a dead apply's replacement left")
	}

	// A damaged file (a lone marker, two blocks) is refused, untouched.
	for _, damaged := range []string{
		ownHosts + "\n" + HostsBegin + "\nfd00::9\tx.wln\n",
		ownHosts + "\n" + HostsBegin + "\n" + HostsEnd + "\n10.0.0.1\tmine\n" + HostsEnd + "\n",
		ownHosts + "\n" + HostsBegin + "\n" + HostsEnd + "\n" + HostsBegin + "\n" + HostsEnd + "\n",
	} {
		writeFile(t, f, damaged)
		if err := replaceHosts(f, lines, noMount); err != ErrDamaged {
			t.Errorf("%q: want refused, got %v", damaged, err)
		}
		if got := read(t, f); got != damaged {
			t.Errorf("touched:\n%s", got)
		}
	}
}

// A reader sees the old file or the new one whole, never part of either.
func TestReplaceHostsWhole(t *testing.T) {
	f := filepath.Join(t.TempDir(), "hosts")
	writeFile(t, f, ownHosts+"\n")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 300 {
			if err := replaceHosts(f, strings.Repeat("fd00::1\tn.wln\n", i%7+1), noMount); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue // between rename's steps, on some filesystems: never seen on Linux
		}
		if rest, _, damaged := splitHosts(string(b)); damaged || rest != ownHosts+"\n" {
			t.Fatalf("a reader saw:\n%q", b)
		}
	}
}

func TestRewriteHolderHosts(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "hosts")
	const own = "127.0.0.1\tlocalhost\n172.17.0.2\tabc123\n"
	writeFile(t, f, own)
	ino := inode(t, f)
	lines := "fd00::1\tn1.wln\n"

	// Rewritten in place, so a container's bind mount sees the new content.
	if damaged, err := rewriteInPlace(f, lines, true); err != nil || damaged {
		t.Fatal(damaged, err)
	}
	if got := read(t, f); got != own+HostsBegin+"\n"+lines+HostsEnd+"\n" || inode(t, f) != ino {
		t.Errorf("got (same inode %v):\n%s", inode(t, f) == ino, got)
	}

	// A file damaged from inside a container is replaced, with a notice.
	writeFile(t, f, read(t, f)+HostsEnd+"\n"+HostsBegin+"\n")
	if damaged, err := rewriteInPlace(f, lines, true); err != nil || !damaged {
		t.Errorf("damaged %v, %v", damaged, err)
	}
	if got, err := HostsBlock(f); err != nil || got != lines {
		t.Errorf("block %q, %v", got, err)
	}

	// Another user's file is refused.
	defer func(g func() int) { geteuid = g }(geteuid)
	geteuid = func() int { return os.Geteuid() + 1 }
	if _, err := rewriteInPlace(f, lines, true); err == nil || !strings.Contains(err.Error(), "not a regular file of wlnet's user") {
		t.Errorf("another user's file: %v", err)
	}
	geteuid = os.Geteuid

	// A link is not followed, and a file that is too large is not read.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	if _, err := rewriteInPlace(link, lines, true); err == nil {
		t.Error("followed a link")
	}
	if _, err := HolderHostsBlock(link); err == nil {
		t.Error("read through a link")
	}
	writeFile(t, f, strings.Repeat("#\n", maxHolderHosts))
	if _, err := rewriteInPlace(f, lines, true); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("want refused, got %v", err)
	}
	if _, err := HolderHostsBlock(f); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("want unread, got %v", err)
	}

	// A file written by its runtime between reading and writing is read
	// again, keeping that write and adding the block.
	writeFile(t, f, own)
	defer func(h func()) { beforeWrite = h }(beforeWrite)
	const rewritten = "127.0.0.1\tlocalhost\n172.17.0.3\tdef456\n"
	writes := 0
	beforeWrite = func() {
		if writes++; writes == 1 {
			time.Sleep(10 * time.Millisecond) // a later mtime, on coarse clocks too
			writeFile(t, f, rewritten)
		}
	}
	if _, err := rewriteInPlace(f, lines, true); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f); got != rewritten+HostsBegin+"\n"+lines+HostsEnd+"\n" || writes != 2 {
		t.Errorf("after %d tries:\n%s", writes, got)
	}
	// A file grown past the limit from inside a container while being read
	// is not written.
	writeFile(t, f, own)
	func() {
		defer func(h func()) { beforeWrite = h }(beforeWrite)
		beforeWrite = func() { writeFile(t, f, strings.Repeat("#\n", maxHolderHosts)) }
		if _, err := rewriteInPlace(f, lines, true); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("grown meanwhile: %v", err)
		}
	}()

	// A file its runtime writes right after is written again from that.
	writeFile(t, f, own)
	after := 0
	func() {
		defer func(h func()) { afterWrite = h }(afterWrite)
		afterWrite = func() {
			if after++; after == 1 {
				writeFile(t, f, rewritten)
			}
		}
		if _, err := rewriteInPlace(f, lines, true); err != nil {
			t.Fatal(err)
		}
	}()
	if got := read(t, f); got != rewritten+HostsBegin+"\n"+lines+HostsEnd+"\n" || after != 2 {
		t.Errorf("after %d writes:\n%s", after, got)
	}
	// A file written every time meanwhile is given up on, with an error.
	writeFile(t, f, own)
	beforeWrite = func() { writeFile(t, f, own+"#"+strings.Repeat(" ", writes)+"\n"); writes++ }
	if _, err := rewriteInPlace(f, lines, true); err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Errorf("want given up, got %v", err)
	}
}

func TestHolderFIFO(t *testing.T) {
	// A FIFO in place of a holder's file is refused, not waited on.
	fifo := filepath.Join(t.TempDir(), "hosts")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { _, err := HolderHostsBlock(fifo); done <- err }()
	go func() { _, err := rewriteInPlace(fifo, "", true); done <- err }()
	for range 2 {
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("a FIFO: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("waited on a FIFO")
		}
	}
	if holderMarked(fifo) {
		t.Error("a FIFO marked")
	}
}

func TestMountPoint(t *testing.T) {
	a := &Applier{Proc: t.TempDir()}
	writeFile(t, filepath.Join(a.Proc, "self/mountinfo"),
		"22 1 0:21 / / rw - ext4 /dev/sda1 rw\n"+
			"30 22 0:5 /hosts /etc/hosts rw - ext4 /dev/sda1 rw\n"+
			"31 22 0:5 /x /srv/a\\040b/hosts rw - ext4 /dev/sda1 rw\n"+
			"32 22 0:5 /y /srv/c\\134d rw - ext4 /dev/sda1 rw\n")
	for path, want := range map[string]bool{
		"/etc/hosts": true, "/srv/a b/hosts": true, `/srv/c\d`: true,
		"/etc": false, `/srv/a\040b/hosts`: false, "/srv/a": false,
	} {
		if got := a.mountPoint(path); got != want {
			t.Errorf("%q: mount point %v, want %v", path, got, want)
		}
	}
}

func TestNames(t *testing.T) {
	// db is adopted from a Docker holder. Once it is wired, the names go
	// into /etc/hosts and into the holder's hosts file, which the
	// containers joining it share.
	a, p, run, log := setup(t, "n2", nil)
	holder := filepath.Join(t.TempDir(), "holder-hosts")
	const holderOwn = "127.0.0.1\tlocalhost\n172.17.0.2\tabc123\n"
	writeFile(t, holder, holderOwn)
	run.out["docker inspect -f {{.State.Pid}} wln-db-ns"] = "4242\n"
	run.out["docker inspect -f {{.HostsPath}} wln-db-ns"] = holder + "\n"
	writeFile(t, filepath.Join(a.Proc, "4242/ns/net"), "")
	want := plan.HostsLines(p.Names)
	if !p.InstallNames || !strings.Contains(want, "\tdb.wln\n") || !strings.Contains(want, "\tn1.wln\n") {
		t.Fatalf("names (installed %v): %q", p.InstallNames, want)
	}
	has := func(f, want string) {
		t.Helper()
		if got, err := HostsBlock(f); err != nil || got != want {
			t.Errorf("%s: block %q, %v", f, got, err)
		}
	}
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	has(a.HostsFile, want)
	has(holder, want)

	// Down keeps the names, which are declared rather than running state
	// and needed at the next boot. It also keeps their record, so the names
	// leave a holder dropped meanwhile.
	if err := a.Down(p.Node); err != nil {
		t.Fatal(err)
	}
	has(a.HostsFile, want)
	has(holder, want)
	if recorded(t, a) != holder+"\n" {
		t.Errorf("down: recorded %q", recorded(t, a))
	}

	// A holder file damaged from inside a container is rewritten with a
	// notice, never failing the node.
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	writeFile(t, holder, read(t, holder)+HostsEnd+"\n")
	log.Reset()
	if err := a.Up(p); err != nil {
		t.Errorf("a container's file failed the node: %v", err)
	}
	has(holder, want)
	if !strings.Contains(log.String(), "names in "+holder+": its wlnet block was damaged") {
		t.Errorf("no notice: %q", log.String())
	}

	// A holder no longer adopted loses the names from its file, while
	// /etc/hosts keeps them.
	adopted := p.Namespaces
	p.Namespaces = nil
	for _, n := range adopted {
		if n.Runtime == "" {
			p.Namespaces = append(p.Namespaces, n)
		}
	}
	a.holderNames(p, nil)
	has(holder, "")
	has(a.HostsFile, want)
	p.Namespaces = adopted

	// Names no longer installed are removed from /etc/hosts and from the
	// wired holder's file, even with no record of either (a reboot lost
	// /run).
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(a.StateDir, namesFile)); err != nil {
		t.Fatal(err)
	}
	p.InstallNames = false
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	has(a.HostsFile, "")
	has(holder, "")
	if b, err := os.ReadFile(filepath.Join(a.StateDir, namesFile)); err == nil {
		t.Errorf("off, the block taken out: still recorded: %q", b)
	}

	// With names off, a block that cannot be taken out of a holder's file
	// (its runtime writes it all the time) is recorded and tried again
	// next time.
	writeFile(t, holder, holderOwn+namesBlockOf(want))
	func() {
		defer func(h func()) { beforeWrite = h }(beforeWrite)
		n := 0
		beforeWrite = func() { n++; writeFile(t, holder, holderOwn+namesBlockOf(want)+strings.Repeat("#\n", n)) }
		log.Reset()
		if err := a.Up(p); err != nil {
			t.Fatal(err)
		}
	}()
	if recorded(t, a) != holder+"\n" || !strings.Contains(log.String(), "kept changing") {
		t.Errorf("off, a block left: recorded %q, notice %q", recorded(t, a), log.String())
	}
	if err := a.Up(p); err != nil || recorded(t, a) != "" {
		t.Errorf("off, taken out the next time: %v, recorded %q", err, recorded(t, a))
	}
	has(holder, "")

	// With names off, a holder's file without a block is not wlnet's: one
	// it would refuse is left alone, silently and without a record.
	writeFile(t, holder, strings.Repeat("#\n", maxHolderHosts))
	log.Reset()
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	if namesNotice(log.String()) || recorded(t, a) != "" {
		t.Errorf("off, a large holder file: %q, recorded %q", log.String(), recorded(t, a))
	}
	writeFile(t, holder, holderOwn)

	// With names off, /etc/hosts is not wlnet's. Whether it is missing,
	// large or has someone's marker lines, nothing fails and nothing is
	// logged (check reports a damaged block), and only wlnet's own block
	// is touched.
	ino := inode(t, a.HostsFile)
	if err := a.Up(p); err != nil || inode(t, a.HostsFile) != ino {
		t.Errorf("off, no block: %v, replaced %v", err, inode(t, a.HostsFile) != ino)
	}
	for _, hosts := range []string{"", strings.Repeat("0.0.0.0\tads.example\n", 100000),
		"127.0.0.1\tlocalhost\n" + HostsEnd + "\n"} {
		if hosts == "" {
			_ = os.Remove(a.HostsFile)
		} else {
			writeFile(t, a.HostsFile, hosts)
		}
		log.Reset()
		if err := a.Up(p); err != nil {
			t.Errorf("off, /etc/hosts %.30q…: %v", hosts, err)
		}
		if hosts != "" && read(t, a.HostsFile) != hosts {
			t.Errorf("off, /etc/hosts %.30q… changed", hosts)
		}
		if namesNotice(log.String()) {
			t.Errorf("off, /etc/hosts %.30q…: %q", hosts, log.String())
		}
	}
	// With names off and the wired holder's file briefly unknown, nothing
	// is logged and the recorded files, perhaps that holder's, are kept.
	writeFile(t, holder, holderOwn+namesBlockOf(want))
	writeFile(t, filepath.Join(a.StateDir, namesFile), holder+"\n")
	run.fail = []string{"docker inspect -f {{.HostsPath}} wln-db-ns"}
	log.Reset()
	if err := a.Up(p); err != nil || namesNotice(log.String()) || recorded(t, a) != holder+"\n" {
		t.Errorf("off, a holder's file unknown: %v, %q, recorded %q", err, log.String(), recorded(t, a))
	}
	has(holder, want)
	run.fail = nil
	if err := a.Up(p); err != nil || recorded(t, a) != "" {
		t.Errorf("off, known again: %v, recorded %q", err, recorded(t, a))
	}
	has(holder, "")
	writeFile(t, a.HostsFile, "127.0.0.1\tlocalhost\n")
	p.InstallNames = true

	// After another tool (cloud-init, config management, Docker) rewrites
	// the file, the next apply puts the names back.
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	writeFile(t, a.HostsFile, "127.0.0.1\tlocalhost\n")
	writeFile(t, holder, holderOwn)
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	has(a.HostsFile, want)
	has(holder, want)

	// When the wired holder's file is briefly unknown (dockerd busy), its
	// names and record are left as they are, with a notice.
	run.fail = []string{"docker inspect -f {{.HostsPath}} wln-db-ns"}
	log.Reset()
	if err := a.Up(p); err != nil {
		t.Fatal(err)
	}
	has(holder, want)
	if recorded(t, a) != holder+"\n" || !strings.Contains(log.String(), "names: wln-db-ns's hosts file") {
		t.Errorf("recorded %q, notice %q", recorded(t, a), log.String())
	}
	run.fail = nil

	// An /etc/hosts that cannot take the names fails, while the rest of
	// the node is applied and the holder's file written.
	writeFile(t, a.HostsFile, "127.0.0.1\tlocalhost\n"+HostsBegin+"\n")
	writeFile(t, holder, holderOwn)
	run.calls = nil
	if err := a.Up(p); err == nil || !strings.Contains(err.Error(), "names in "+a.HostsFile) {
		t.Errorf("want the hosts file's failure, got %v", err)
	}
	has(holder, want)
	run.has(t, "ip -force -6 -batch "+a.Dir+"/routes.batch")
}

// recorded returns the holders' hosts files apply recorded.
func recorded(t *testing.T, a *Applier) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(a.StateDir, namesFile))
	return string(b)
}

// namesBlockOf returns lines as the block apply writes.
func namesBlockOf(lines string) string { return HostsBegin + "\n" + lines + HostsEnd + "\n" }

// namesNotice reports whether log has a notice about the names.
func namesNotice(log string) bool {
	return strings.Contains(log, "names in ") || strings.Contains(log, "names: ")
}
