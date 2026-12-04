package apply

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// realTemp is a temporary directory with no symlink in its path.
func realTemp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOpenNoFollow(t *testing.T) {
	root := realTemp(t)
	if err := os.MkdirAll(filepath.Join(root, "a/b"), 0o755); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{"c": "a", "a/l": "b"} {
		if err := os.Symlink(to, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := openNoFollow(filepath.Join(root, "a/b"))
	if err != nil {
		t.Fatal(err)
	}
	closeFD(fd)
	for _, p := range []string{"c/b", "a/l"} {
		if fd, err := openNoFollow(filepath.Join(root, p)); err == nil {
			closeFD(fd)
			t.Errorf("%s: a symlink followed", p)
		}
	}
}

func TestExposure(t *testing.T) {
	root := realTemp(t)
	a := &Applier{StateDir: filepath.Join(root, "state"), RunUser: filepath.Join(root, "user"), Proc: filepath.Join(root, "proc")}
	staging, runtime := a.StagingDir(1001), filepath.Join(root, "user/1001")
	at := filepath.Join(runtime, "wlnet")
	table := func(lines ...string) {
		t.Helper()
		lines = append([]string{"1 0 0:1 / / rw - ext4 /dev/vda1 rw"}, lines...)
		writeFile(t, filepath.Join(a.Proc, "self/mountinfo"), strings.Join(lines, "\n")+"\n")
	}
	bind := func(id, parent, point string) string {
		return id + " " + parent + " 0:1 " + staging + " " + point + " rw shared:1 - ext4 /dev/vda1 rw"
	}
	check := func(want Exposure, wantWhere ...string) {
		t.Helper()
		got, where := a.Exposure(1001)
		if got != want || strings.Join(where, " ") != strings.Join(wantWhere, " ") {
			t.Errorf("got %v %v, want %v %v", got, where, want, wantWhere)
		}
	}
	table(bind("5", "1", at))
	check(NoRuntime)
	if err := os.MkdirAll(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	table()
	check(Unexposed)
	table(bind("5", "1", at))
	check(Exposed)
	// Covered by the user's own mount.
	table(bind("5", "1", at), "6 5 0:9 / "+at+" rw - tmpfs tmpfs rw")
	check(Blocked, at)
	// Moved, with an escaped path.
	table(bind("5", "1", strings.ReplaceAll(runtime+"/a b", " ", "\\040")))
	check(Moved, runtime+"/a b")
	// Another directory, or a FUSE mount.
	table("5 1 0:1 /elsewhere " + at + " rw - ext4 /dev/vda1 rw")
	check(Blocked, at)
	// A bind on a FUSE mount there.
	table("5 1 0:9 / "+at+" rw - fuse fuse rw", bind("6", "5", at))
	check(Exposed)
	// Bound, then hidden by a tmpfs mounted on the runtime directory.
	table(bind("5", "1", at), "6 1 0:9 / "+runtime+" rw - tmpfs tmpfs rw")
	check(Unexposed)
	table("6 1 0:9 / "+runtime+" rw - tmpfs tmpfs rw", bind("7", "6", at))
	check(Exposed)
	// Two binds at most: here both hidden by the user's FUSE mount.
	table("8 1 0:9 / "+runtime+"/d rw - fuse fuse rw",
		bind("5", "1", runtime+"/d/x1"), bind("6", "1", runtime+"/d/x2"))
	check(Moved, runtime+"/d/x1", runtime+"/d/x2")
	// Moved out of the runtime directory still counts.
	table(bind("5", "1", root+"/elsewhere/x1"), bind("6", "1", runtime+"/d/x2"), "8 1 0:9 / "+runtime+"/d rw - fuse fuse rw")
	check(Moved, root+"/elsewhere/x1", runtime+"/d/x2")
	// One hidden: its replacement may be added.
	table("8 1 0:9 / "+runtime+"/d rw - fuse fuse rw", bind("5", "1", runtime+"/d/x1"))
	check(Unexposed)
	// A file the user put there.
	table()
	writeFile(t, at, "")
	check(Blocked, at)
}

func TestPublishedNeedsStaging(t *testing.T) {
	root := realTemp(t)
	a := &Applier{StateDir: filepath.Join(root, "state"), RunUser: filepath.Join(root, "user"), Proc: filepath.Join(root, "proc")}
	n := plan.Namespace{Name: "wln-n2.pod", OwnerUID: 1001}
	runtime, staging := filepath.Join(root, "user/1001"), a.StagingDir(1001)
	if err := os.MkdirAll(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(a.Proc, "self/mountinfo"), "1 0 0:1 / / rw - ext4 /dev/vda1 rw\n"+
		"5 1 0:1 "+staging+" "+runtime+"/moved rw shared:1 - ext4 /dev/vda1 rw\n")
	ns := filepath.Join(root, "ns")
	writeFile(t, ns, "")
	id := NamespaceID(ns)
	if a.Published(n, id) {
		t.Error("published with nothing in staging")
	}
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ns, filepath.Join(staging, n.Name)); err != nil {
		t.Fatal(err)
	}
	if !a.Published(n, id) {
		t.Error("in staging, the bind moved by the user: nothing apply could do")
	}
}

func TestExposeRefusesWhatTheUserPlanted(t *testing.T) {
	// Refused before any mount.
	root := realTemp(t)
	staging := filepath.Join(root, "staging")
	if err := os.Mkdir(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	file, link := filepath.Join(root, "file"), filepath.Join(root, "link")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(staging, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{file, link} {
		if err := exposeJoinDir(staging, dir); !errors.Is(err, errInTheWay) {
			t.Errorf("%s: want a refusal, got %v", dir, err)
		}
	}
}

func TestReadUserFile(t *testing.T) {
	root := realTemp(t)
	file, fifo, link := filepath.Join(root, "pid"), filepath.Join(root, "fifo"), filepath.Join(root, "link")
	writeFile(t, file, "4242\n")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if b, err := readUserFile(file); err != nil || string(b) != "4242\n" {
		t.Errorf("a regular file: %q, %v", b, err)
	}
	for _, p := range []string{fifo, link} {
		if _, err := readUserFile(p); err == nil {
			t.Errorf("%s: read", p)
		}
	}
}

func TestExposeBlocked(t *testing.T) {
	// A notice, once, and no failure.
	root := realTemp(t)
	var log strings.Builder
	a := &Applier{StateDir: filepath.Join(root, "state"), RunUser: filepath.Join(root, "user"), Proc: filepath.Join(root, "proc"),
		Log: &log, told: map[int]bool{}}
	writeFile(t, filepath.Join(root, "user/1001/wlnet"), "")
	for range 2 {
		if err := a.expose(1001); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Count(log.String(), "something else is at") != 1 {
		t.Errorf("notices: %q", log.String())
	}
}

func TestExposureThroughSymlinks(t *testing.T) {
	// -state /var/run/wlnet, with /var/run a symlink.
	root := realTemp(t)
	for _, d := range []string{"real/state", "real/user/1001"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	a := &Applier{StateDir: filepath.Join(root, "link/state"), RunUser: filepath.Join(root, "link/user"), Proc: filepath.Join(root, "proc")}
	writeFile(t, filepath.Join(a.Proc, "self/mountinfo"), "1 0 0:1 / / rw - ext4 /dev/vda1 rw\n"+
		"5 1 0:1 "+root+"/real/state/join/1001 "+root+"/real/user/1001/wlnet rw shared:1 - ext4 /dev/vda1 rw\n")
	if e, _ := a.Exposure(1001); e != Exposed {
		t.Errorf("got %v, want Exposed", e)
	}
}
