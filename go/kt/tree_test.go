package kt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math/rand"
	"sort"
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

type entry struct {
	x Index
	v Hash
}

// naiveRoot computes a root straight from the definition in section 16.4.
func naiveRoot(es []entry, d int) Hash {
	if len(es) == 0 {
		return zero
	}
	if d == 256 {
		return es[0].v
	}
	i := sort.Search(len(es), func(i int) bool { return bit(&es[i].x, d) == 1 })
	return node(naiveRoot(es[:i], d+1), naiveRoot(es[i:], d+1))
}

func stateEntries(s *MemStore, e uint64) []entry {
	var out []entry
	for _, x := range s.idx {
		if l, ok, _ := s.Leaf(context.Background(), x, e); ok {
			out = append(out, entry{x, l.Hash(x)})
		}
	}
	return out
}

func randIndex(r *rand.Rand) Index {
	var x Index
	r.Read(x[:])
	return x
}

// nearIndex returns an index that shares a long prefix with x.
func nearIndex(r *rand.Rand, x Index) Index {
	y := x
	d := 200 + r.Intn(56)
	y[d>>3] ^= 0x80 >> uint(d&7)
	for j := d + 1; j < 256; j++ {
		if r.Intn(2) == 0 {
			y[j>>3] ^= 0x80 >> uint(j&7)
		}
	}
	return y
}

func hashOf(parts ...uint64) Hash {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint64(b, p)
	}
	return sha256.Sum256(b)
}

func TestBuildAndProve(t *testing.T) {
	ctx := context.Background()
	r := rand.New(rand.NewSource(1))
	s := NewMemStore()
	var roots []Hash
	roots = append(roots, zero) // epoch 0: empty
	for e := uint64(1); e <= 25; e++ {
		// Choose changes: new leaves (some near existing ones) and updates.
		chosen := map[Index]bool{}
		var changes []Change
		nNew := r.Intn(30)
		if e == 1 {
			nNew = 1
		}
		for i := 0; i < nNew; i++ {
			var x Index
			if len(s.idx) > 0 && r.Intn(3) == 0 {
				x = nearIndex(r, s.idx[r.Intn(len(s.idx))])
			} else {
				x = randIndex(r)
			}
			if chosen[x] || len(s.leaves[x]) > 0 {
				continue
			}
			chosen[x] = true
			changes = append(changes, Change{Index: x, New: Leaf{Version: 1, Epoch: e, RecordHash: hashOf(e, uint64(i))}})
		}
		for i := 0; i < r.Intn(10) && len(s.idx) > 0; i++ {
			x := s.idx[r.Intn(len(s.idx))]
			if chosen[x] {
				continue
			}
			chosen[x] = true
			old, _, _ := s.Leaf(ctx, x, e-1)
			changes = append(changes, Change{Index: x, Old: &old, New: Leaf{Version: old.Version + 1, Epoch: e, RecordHash: hashOf(e, 1000+uint64(i)), Prev: old.History()}})
		}
		sort.Slice(changes, func(i, j int) bool { return bytes.Compare(changes[i].Index[:], changes[j].Index[:]) < 0 })
		if len(changes) == 0 {
			roots = append(roots, roots[e-1])
			continue
		}
		for _, c := range changes {
			if err := s.PutLeaf(c.Index, c.New); err != nil {
				t.Fatal(err)
			}
		}
		b, err := Build(ctx, s, e, changes)
		if err != nil {
			t.Fatalf("epoch %d: %v", e, err)
		}
		if b.OldRoot != roots[e-1] {
			t.Fatalf("epoch %d: old root differs", e)
		}
		want := naiveRoot(stateEntries(s, e), 0)
		if b.NewRoot != want {
			t.Fatalf("epoch %d: new root differs", e)
		}
		s.PutNodes(e, b.Nodes)
		roots = append(roots, b.NewRoot)
		if got, err := Root(ctx, s, e); err != nil || got != want {
			t.Fatalf("epoch %d: Root() %v", e, err)
		}
		// The multi-index path verifies both roots.
		idx := make([]Index, len(changes))
		olds := make([]Hash, len(changes))
		news := make([]Hash, len(changes))
		for i, c := range changes {
			idx[i] = c.Index
			if c.Old != nil {
				olds[i] = c.Old.Hash(c.Index)
			}
			news[i] = c.New.Hash(c.Index)
		}
		o, n, err := UpdateRoots(idx, olds, news, b.Path)
		if err != nil || o != b.OldRoot || n != b.NewRoot {
			t.Fatalf("epoch %d: update path: %v", e, err)
		}
	}
	// Proofs at every epoch, for present and absent indexes.
	for e := uint64(0); e < uint64(len(roots)); e++ {
		probe := append([]Index(nil), s.idx...)
		for i := 0; i < 20; i++ {
			probe = append(probe, randIndex(r))
			if len(s.idx) > 0 {
				probe = append(probe, nearIndex(r, s.idx[r.Intn(len(s.idx))]))
			}
		}
		for _, x := range probe {
			leaf, path, err := Prove(ctx, s, e, x)
			if err != nil {
				t.Fatalf("prove at %d: %v", e, err)
			}
			want, ok, _ := s.Leaf(ctx, x, e)
			if ok != (leaf != nil) || (ok && *leaf != want) {
				t.Fatalf("epoch %d: wrong leaf", e)
			}
			v := zero
			if leaf != nil {
				v = leaf.Hash(x)
			}
			root, err := PathRoot(x, v, path)
			if err != nil || root != roots[e] {
				t.Fatalf("epoch %d: path does not give the root: %v", e, err)
			}
			if len(path.Bitmap) != 32 {
				t.Fatal("single path bitmap must be 32 bytes")
			}
			// A path for a present leaf does not prove absence, and the
			// other way round.
			alt := zero
			if leaf == nil {
				alt = hashOf(1)
			}
			if r2, _ := PathRoot(x, alt, path); r2 == roots[e] && !(leaf == nil && roots[e] == zero && alt == zero) {
				t.Fatalf("epoch %d: path proves another value", e)
			}
		}
	}
}

func TestPathRejectsNonCanonical(t *testing.T) {
	ctx := context.Background()
	s := NewMemStore()
	a := Index{0x10}
	b := Index{0x90}
	for _, x := range []Index{a, b} {
		s.PutLeaf(x, Leaf{Version: 1, Epoch: 1, RecordHash: hashOf(uint64(x[0]))})
	}
	ch := []Change{{Index: a, New: Leaf{Version: 1, Epoch: 1, RecordHash: hashOf(0x10)}}, {Index: b, New: Leaf{Version: 1, Epoch: 1, RecordHash: hashOf(0x90)}}}
	built, err := Build(ctx, s, 1, ch)
	if err != nil {
		t.Fatal(err)
	}
	s.PutNodes(1, built.Nodes)
	leaf, p, err := Prove(ctx, s, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	root, err := PathRoot(a, leaf.Hash(a), p)
	if err != nil || root != built.NewRoot {
		t.Fatal(err)
	}
	bad := []func(p dearpost.KTPath) dearpost.KTPath{
		func(p dearpost.KTPath) dearpost.KTPath { p.Bitmap = append(p.Bitmap, 0); return p },
		func(p dearpost.KTPath) dearpost.KTPath { p.Bitmap = p.Bitmap[:31]; return p },
		func(p dearpost.KTPath) dearpost.KTPath {
			p.Siblings = append(p.Siblings, make([]byte, 32)...)
			return p
		},
		func(p dearpost.KTPath) dearpost.KTPath { p.Siblings = p.Siblings[:len(p.Siblings)-1]; return p },
		func(p dearpost.KTPath) dearpost.KTPath { p.Siblings = make([]byte, len(p.Siblings)); return p },
	}
	for i, f := range bad {
		q := dearpost.KTPath{Bitmap: append([]byte(nil), p.Bitmap...), Siblings: append([]byte(nil), p.Siblings...)}
		if r, err := PathRoot(a, leaf.Hash(a), f(q)); err == nil && r == root {
			t.Fatalf("mutation %d accepted", i)
		}
	}
	// Padding bits in a multi-index path must be zero.
	o, n, err := UpdateRoots([]Index{a, b}, []Hash{zero, zero}, []Hash{ch[0].New.Hash(a), ch[1].New.Hash(b)}, built.Path)
	if err != nil || o != zero || n != built.NewRoot {
		t.Fatalf("update path: %v", err)
	}
	if nb := len(built.Path.Bitmap) * 8; nb%8 == 0 {
		// 255+255 bits: one padding bit in the last byte.
		pp := dearpost.KTPath{Bitmap: append([]byte(nil), built.Path.Bitmap...), Siblings: built.Path.Siblings}
		pp.Bitmap[len(pp.Bitmap)-1] |= 1
		if _, _, err := UpdateRoots([]Index{a, b}, []Hash{zero, zero}, []Hash{ch[0].New.Hash(a), ch[1].New.Hash(b)}, pp); err == nil {
			t.Fatal("padding bit accepted")
		}
	}
	if _, _, err := UpdateRoots([]Index{b, a}, []Hash{zero, zero}, []Hash{zero, zero}, built.Path); err == nil {
		t.Fatal("unsorted indexes accepted")
	}
}
