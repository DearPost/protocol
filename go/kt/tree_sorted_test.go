package kt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"sort"
	"testing"
)

// TestSortedBuilder checks that building from sorted leaves gives the same
// root and branching nodes as Build, for sets with close and far indexes.
func TestSortedBuilder(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(1, 2))
	for _, n := range []int{0, 1, 2, 3, 17, 300} {
		var idxs []Index
		seen := map[Index]bool{}
		for len(idxs) < n {
			var x Index
			if len(idxs) > 0 && rng.IntN(3) == 0 {
				// A neighbour: differs from an earlier index in the last bits.
				x = idxs[rng.IntN(len(idxs))]
				x[31] ^= byte(1 + rng.IntN(255))
			} else {
				binary.BigEndian.PutUint64(x[:8], rng.Uint64())
				binary.BigEndian.PutUint64(x[8:16], rng.Uint64())
			}
			if !seen[x] {
				seen[x] = true
				idxs = append(idxs, x)
			}
		}
		sort.Slice(idxs, func(i, j int) bool { return bytes.Compare(idxs[i][:], idxs[j][:]) < 0 })
		st := NewMemStore()
		var changes []Change
		got := map[string]Hash{}
		sb := NewSortedBuilder(func(w NodeWrite) error {
			k := string(w.Key.Bytes())
			if _, ok := got[k]; ok {
				t.Fatalf("node %x emitted twice", k)
			}
			got[k] = w.Hash
			return nil
		})
		for i, x := range idxs {
			l := Leaf{Version: uint64(i + 1), RecordHash: sha256.Sum256(x[:])}
			if err := st.PutLeaf(x, l); err != nil {
				t.Fatal(err)
			}
			changes = append(changes, Change{Index: x, New: l})
			if err := sb.Add(x, l); err != nil {
				t.Fatal(err)
			}
		}
		root, size, err := sb.Finish()
		if err != nil || size != uint64(n) {
			t.Fatal(size, err)
		}
		if n == 0 {
			if !root.IsZero() {
				t.Fatal("empty tree root")
			}
			continue
		}
		b, err := Build(ctx, st, 0, changes)
		if err != nil {
			t.Fatal(err)
		}
		if b.NewRoot != root {
			t.Fatalf("n=%d: root %x, Build gives %x", n, root, b.NewRoot)
		}
		if len(b.Nodes) != len(got) {
			t.Fatalf("n=%d: %d nodes, Build gives %d", n, len(got), len(b.Nodes))
		}
		for _, w := range b.Nodes {
			if got[string(w.Key.Bytes())] != w.Hash {
				t.Fatalf("n=%d: node at depth %d differs", n, w.Key.Depth)
			}
		}
	}
	sb := NewSortedBuilder(func(NodeWrite) error { return nil })
	var a, b Index
	b[0] = 1
	if sb.Add(b, Leaf{}) != nil || sb.Add(a, Leaf{}) == nil {
		t.Fatal("out-of-order leaves accepted")
	}
}
