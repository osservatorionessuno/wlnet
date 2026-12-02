//go:build linux

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// tempState keeps the test's labs out of the real state directory.
func tempState(t *testing.T) {
	dir := t.TempDir()
	saved := stateBase
	stateBase = func() string { return dir }
	t.Cleanup(func() { stateBase = saved })
}

func start(t *testing.T, argv ...string) int {
	t.Helper()
	c := exec.Command(argv[0], argv[1:]...)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return c.Process.Pid
}

// Only the recorded holder counts: anything else may be the host or
// another lab.
func TestStaleHolder(t *testing.T) {
	tempState(t)
	l := New("stale")
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, v string) {
		if err := os.WriteFile(filepath.Join(l.dir, name), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Looks like a holder (sleep, own netns).
	other := start(t, "unshare", "-rn", "sleep", "10")
	for i := 0; !isHolder(other); i++ {
		if i == 50 {
			t.Skip("cannot create a network namespace")
		}
		time.Sleep(100 * time.Millisecond)
	}
	id, err := identity(other)
	if err != nil {
		t.Fatal(err)
	}
	write("holder", strconv.Itoa(other)+" "+id)
	if !l.Running() {
		t.Fatal("the recorded holder not taken for the lab's")
	}
	write("holder", strconv.Itoa(other)+" another-boot:1")
	if l.Running() {
		t.Error("a sleep in another namespace, not the recorded one, taken for the lab's holder")
	}

	// Recorded, but in our own network namespace.
	sleep := start(t, "sleep", "10")
	for _, pid := range []int{sleep, os.Getpid()} {
		id, err := identity(pid)
		if err != nil {
			t.Fatal(err)
		}
		write("holder", strconv.Itoa(pid)+" "+id)
		if l.Running() {
			t.Errorf("pid %d: in our namespace, taken for the lab's holder", pid)
		}
	}
	write("holder", strconv.Itoa(1<<30)+" "+id)
	if l.Running() {
		t.Error("a missing pid taken for the lab's holder")
	}
}

func TestReclaim(t *testing.T) {
	tempState(t)
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	// A prefix no real lab or Docker holder has.
	prefix := fmt.Sprintf("unit-%d-", os.Getpid())
	labs := map[string]int{prefix + "gone": gone.Process.Pid, prefix + "live": os.Getpid(), "other": gone.Process.Pid}
	dirs := map[string]string{}
	for id, owner := range labs {
		l := New(id)
		dir, err := os.MkdirTemp(t.TempDir(), OwnedPrefix)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Own(dir); err != nil {
			t.Fatal(err)
		}
		l.unlock() // as when its UpOverlay ended
		if owner != os.Getpid() {
			// A dead owner: identity no longer matching.
			if err := os.WriteFile(filepath.Join(l.dir, "owner"), []byte(strconv.Itoa(owner)+" x:1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		dirs[id] = dir
	}
	Reclaim(prefix, false)
	for id, want := range map[string]bool{prefix + "gone": false, prefix + "live": true, "other": true} {
		if _, err := os.Stat(dirs[id]); (err == nil) != want {
			t.Errorf("%s: owned directory kept = %v, want %v", id, err == nil, want)
		}
	}
}
