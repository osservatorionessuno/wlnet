// Command wlnet compiles overlay declarations into per-node configuration.
//
//	wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]
//
// Without -o, the rendered files are printed to stdout; with -o they are
// written under DIR (paths relative to /). -plan prints the plan as JSON
// instead of rendering it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/osservatorionessuno/wlnet/internal/compile"
	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/render"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "compile":
		if err := cmdCompile(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "wlnet:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]\n       wlnet version")
	os.Exit(2)
}

func cmdCompile(args []string) error {
	fs := flag.NewFlagSet("compile", flag.ExitOnError)
	declPath := fs.String("d", "", "declarations file")
	factsPath := fs.String("f", "", "facts file")
	node := fs.String("n", "", "node to compile for")
	outDir := fs.String("o", "", "write files under this directory instead of printing them")
	asPlan := fs.Bool("plan", false, "print the plan as JSON instead of rendering it")
	_ = fs.Parse(args)
	if *declPath == "" || *factsPath == "" || *node == "" {
		fs.Usage()
		os.Exit(2)
	}

	d, err := decl.LoadDeclarations(*declPath)
	if err != nil {
		return err
	}
	f, err := decl.LoadFacts(*factsPath)
	if err != nil {
		return err
	}
	p, err := compile.Compile(d, f, *node)
	if err != nil {
		return err
	}
	for _, w := range p.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}

	if *asPlan {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}

	hosts, err := compile.Hosts(d, f)
	if err != nil {
		return err
	}
	files, err := render.Files(p, hosts, d.Overlay.Domain)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	if *outDir == "" {
		for _, path := range paths {
			fmt.Printf("==> /%s (%04o) <==\n%s\n", path, files[path].Mode, files[path].Data)
		}
		return nil
	}
	for _, path := range paths {
		dst := filepath.Join(*outDir, path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f := files[path]
		if err := os.WriteFile(dst, f.Data, os.FileMode(f.Mode)); err != nil {
			return err
		}
		// WriteFile keeps an existing file's mode.
		if err := os.Chmod(dst, os.FileMode(f.Mode)); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "wrote", dst)
	}
	return nil
}
