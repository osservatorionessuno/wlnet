// Package labtest loads the lab's declarations and facts (testdata/lab)
// for the other packages' tests.
package labtest

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/osservatorionessuno/wlnet/internal/decl"
)

// Load returns the lab's declarations and facts, fresh for each call.
func Load(t testing.TB) (*decl.Declarations, *decl.Facts) {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(here), "../../testdata/lab")
	d, err := decl.LoadDeclarations(filepath.Join(dir, "decl.yml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := decl.LoadFacts(filepath.Join(dir, "facts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return d, f
}
