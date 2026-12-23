// Command dearpost-sync-vectors writes the conformance vectors of the
// synchronisation between the owner's devices (SYNC.md 11) and checks an
// implementation's results against them.
//
//	dearpost-sync-vectors gen [dir]                write the vector files (default ../testvectors/sync)
//	dearpost-sync-vectors run [dir] > results.json the reference implementation's results
//	dearpost-sync-vectors check [dir] results.json compare an implementation's results with the vectors
//	dearpost-sync-vectors self [dir]               run and check the reference implementation
//
// results.json is an object with five maps keyed by vector name:
//
//	{"merge":      {name: {"state": hex, "view": view}},
//	 "scenarios":  {name: [{"state": hex, "view": view}, ...]},   one per expect step
//	 "decoding":   {name: true|false},
//	 "schedule":   {name: [{"due": ms, "next": ms, "shows_before": ms,
//	                         "shown": [id, ...], "delivered": [id, ...]}, ...]},   one per step
//	 "newest":     {name: schedule|null}}
//
// It is read strictly: an unknown or a missing field fails the check.
// transport.json, add-computer.json and content.json have no results: a client checks them in its own tests.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	_ "time/tzdata" // the delivery hours must not depend on this machine's zones

	"github.com/DearPost/protocol/go/devicesync"
)

const defaultDir = "../testvectors/sync"

func usage() {
	fmt.Fprintln(os.Stderr, "usage: dearpost-sync-vectors gen|run|self [dir] | check [dir] results.json")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func read(dir string) *devicesync.Vectors {
	v, err := devicesync.ReadVectorFiles(func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) })
	if err != nil {
		fail(err)
	}
	return v
}

func report(bad []string) {
	for _, b := range bad {
		fmt.Println(b)
	}
	if len(bad) > 0 {
		fmt.Printf("%d differences\n", len(bad))
		os.Exit(1)
	}
	fmt.Println("all vectors match")
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	dir := defaultDir
	switch os.Args[1] {
	case "gen":
		if len(args) > 0 {
			dir = args[0]
		}
		v := devicesync.BuildVectors()
		if err := devicesync.Fill(v); err != nil {
			fail(err)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail(err)
		}
		files := devicesync.VectorFiles(v)
		names := make([]string, 0, len(files))
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(dir, name), files[name], 0o644); err != nil {
				fail(err)
			}
			fmt.Println("wrote", filepath.Join(dir, name))
		}
	case "run":
		if len(args) > 0 {
			dir = args[0]
		}
		r, err := devicesync.Run(read(dir))
		if err != nil {
			fail(err)
		}
		out, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(out))
	case "self":
		if len(args) > 0 {
			dir = args[0]
		}
		v := read(dir)
		r, err := devicesync.Run(v)
		if err != nil {
			fail(err)
		}
		report(devicesync.Compare(v, r))
	case "check":
		var resultsPath string
		switch len(args) {
		case 1:
			resultsPath = args[0]
		case 2:
			dir, resultsPath = args[0], args[1]
		default:
			usage()
		}
		v := read(dir)
		b, err := os.ReadFile(resultsPath)
		if err != nil {
			fail(err)
		}
		r, err := devicesync.DecodeResults(b)
		if err != nil {
			fail(fmt.Errorf("%s: %w", resultsPath, err))
		}
		report(devicesync.Compare(v, r))
	default:
		usage()
	}
}
