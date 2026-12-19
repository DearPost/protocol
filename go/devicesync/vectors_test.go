package devicesync

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	_ "time/tzdata"
)

// The hand-written expectations hold, and running the vectors again gives
// exactly the recorded outputs.
func TestVectors(t *testing.T) {
	v := BuildVectors()
	if err := Fill(v); err != nil {
		t.Fatal(err)
	}
	r, err := Run(v)
	if err != nil {
		t.Fatal(err)
	}
	if bad := Compare(v, r); len(bad) > 0 {
		t.Fatalf("%d differences, first: %s", len(bad), bad[0])
	}
	// A wrong result is caught.
	for name, cp := range r.Merge {
		cp.View.Contacts = append(cp.View.Contacts, ContactView{Address: "nobody@b.test"})
		r.Merge[name] = cp
		break
	}
	if len(Compare(v, r)) != 1 {
		t.Fatal("a wrong view was not caught")
	}
}

// The files in testvectors/sync are the ones this code writes.
func TestVectorFilesAreCurrent(t *testing.T) {
	v := BuildVectors()
	if err := Fill(v); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("..", "..", "testvectors", "sync")
	for name, want := range VectorFiles(v) {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v (run: go run ./cmd/dearpost-sync-vectors gen)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s is stale (run: go run ./cmd/dearpost-sync-vectors gen)", name)
		}
	}
}

func TestVectorFilesRoundTrip(t *testing.T) {
	v := BuildVectors()
	if err := Fill(v); err != nil {
		t.Fatal(err)
	}
	back, err := ReadVectorFiles(func(name string) ([]byte, error) { return VectorFiles(v)[name], nil })
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(back)
	if err != nil {
		t.Fatal(err)
	}
	if bad := Compare(back, r); len(bad) > 0 {
		t.Fatal(bad[0])
	}
	js, _ := json.Marshal(r)
	var r2 Results
	if err := json.Unmarshal(js, &r2); err != nil {
		t.Fatal(err)
	}
	if bad := Compare(back, &r2); len(bad) > 0 {
		t.Fatal(bad[0])
	}
}
