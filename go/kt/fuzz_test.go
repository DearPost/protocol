package kt

import (
	"context"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// fuzzTree returns a small tree, the root and a proof for one of its leaves.
func fuzzTree(f *testing.F) (Index, Hash, Hash, dearpost.KTPath) {
	ctx := context.Background()
	s := NewMemStore()
	var changes []Change
	for _, b := range []byte{0x10, 0x11, 0x80, 0xf0} {
		x := Index{b, 1}
		l := Leaf{Version: 1, Epoch: 1, RecordHash: hashOf(uint64(b))}
		if err := s.PutLeaf(x, l); err != nil {
			f.Fatal(err)
		}
		changes = append(changes, Change{Index: x, New: l})
	}
	b, err := Build(ctx, s, 1, changes)
	if err != nil {
		f.Fatal(err)
	}
	s.PutNodes(1, b.Nodes)
	x := Index{0x11, 1}
	leaf, p, err := Prove(ctx, s, 1, x)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(p.Bitmap, p.Siblings)
	f.Add(b.Path.Bitmap, b.Path.Siblings)
	return x, leaf.Hash(x), b.NewRoot, p
}

func FuzzPathRoot(f *testing.F) {
	x, v, root, good := fuzzTree(f)
	f.Fuzz(func(t *testing.T, bitmap, siblings []byte) {
		p := dearpost.KTPath{Bitmap: bitmap, Siblings: siblings}
		r, err := PathRoot(x, v, p)
		if err != nil {
			return
		}
		// A path is canonical: only the path that was made proves the root.
		if r == root && (string(bitmap) != string(good.Bitmap) || string(siblings) != string(good.Siblings)) {
			t.Fatal("a second path proves the same value")
		}
	})
}

func FuzzUpdateRoots(f *testing.F) {
	fuzzTree(f)
	idx := []Index{{0x10, 1}, {0x11, 1}, {0x80, 1}, {0xf0, 1}}
	vals := make([]Hash, len(idx))
	for i := range idx {
		vals[i] = hashOf(uint64(i))
	}
	f.Fuzz(func(t *testing.T, bitmap, siblings []byte) {
		for n := 1; n <= len(idx); n++ {
			_, _, _ = UpdateRoots(idx[:n], vals[:n], vals[:n], dearpost.KTPath{Bitmap: bitmap, Siblings: siblings})
		}
	})
}

// FuzzObjects decodes key transparency objects from arbitrary bytes and runs
// every check on them: nothing may panic, and nothing random may pass.
func FuzzObjects(f *testing.F) {
	now := time.Unix(1_900_000_000, 0)
	k, err := dearpost.NewSigningKey()
	if err != nil {
		f.Fatal(err)
	}
	l := newTestLog(f, "example.org", k, &now)
	d, _ := dearpost.NewDevice("anna@example.org", nil, now)
	rec, _ := dearpost.NewRecord(d.Identity, d.Address, 1, []dearpost.DeviceCertificate{d.Cert}, nil)
	l.put(rec)
	now = now.Add(time.Hour)
	l.close()
	r, p := l.lookup(d.Address, 0)
	f.Add(dearpost.MustMarshal(p), dearpost.MustMarshal(*r))
	f.Add(dearpost.MustMarshal(l.upd[1]), []byte{})
	f.Add(dearpost.MustMarshal(dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: l.desc}), []byte{})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		v := NewVerifier()
		v.Now = func() time.Time { return now }
		var proof dearpost.KTProof
		var rec dearpost.AddressRecord
		if dearpost.Unmarshal(a, &proof) == nil {
			if dearpost.Unmarshal(b, &rec) == nil {
				_, _ = v.VerifyLookup(d.Address, &rec, &proof)
			}
			_, _ = v.VerifyLookup(d.Address, nil, &proof)
		}
		var u dearpost.KTUpdate
		if dearpost.Unmarshal(a, &u) == nil {
			_ = CheckUpdate(l.heads[0].Head, k.Public(), u, now)
		}
		var ev dearpost.KTEvidence
		if dearpost.Unmarshal(a, &ev) == nil {
			if VerifyEvidence(ev, k.Public()) == nil && ev.Kind == dearpost.EvidenceSplitView {
				t.Fatal("random split-view evidence verified")
			}
		}
		var hist dearpost.KTHistoryResponse
		if dearpost.Unmarshal(a, &hist) == nil {
			_, _ = v.VerifyHistory(Owner{Address: d.Address, Identity: d.Identity.Public()}, 0, hist)
		}
		var hr dearpost.KTHeadsResponse
		if dearpost.Unmarshal(a, &hr) == nil {
			_ = CheckChain(hr.Heads)
		}
	})
}

// FuzzHistoryHeads feeds history answers and heads to the check of a
// device back after a month away, whose answers may start late and need
// heads (section 16.8). Every alarm it raises must carry evidence that
// verifies.
func FuzzHistoryHeads(f *testing.F) {
	now := time.Unix(1_900_000_000, 0)
	k, _ := dearpost.NewSigningKey()
	l := newTestLog(f, "example.org", k, &now)
	d, _ := dearpost.NewDevice("anna@example.org", nil, now)
	mk := func(v uint64) dearpost.AddressRecord {
		r, _ := dearpost.NewRecord(d.Identity, d.Address, v, []dearpost.DeviceCertificate{d.Cert}, nil)
		return r
	}
	l.put(mk(1))
	now = now.Add(time.Hour)
	l.close()
	v0 := NewVerifier()
	v0.Now = func() time.Time { return now }
	owner := Owner{Address: d.Address, Identity: d.Identity.Public(), Self: d.ID}
	if _, err := v0.VerifyHistory(owner, 0, l.history(d.Address, 0)); err != nil {
		f.Fatal(err)
	}
	state, err := v0.Export()
	if err != nil {
		f.Fatal(err)
	}
	now = now.Add(31 * 24 * time.Hour)
	l.close()
	for i := uint64(2); i <= 4; i++ {
		l.put(mk(i))
		now = now.Add(time.Hour)
		l.close()
	}
	top := l.head().Head.Epoch
	heads := dearpost.MustMarshal(l.headRange(top-8, top))
	full := l.history(d.Address, 1)
	f.Add(dearpost.MustMarshal(full), heads)
	late := full
	late.From, late.Base, late.Versions = 2, hb(l.recs[d.Address][1].history), full.Versions[1:]
	f.Add(dearpost.MustMarshal(late), heads)
	f.Fuzz(func(t *testing.T, a, b []byte) {
		v := NewVerifier()
		v.Now = func() time.Time { return now }
		if err := v.Import(state); err != nil {
			t.Fatal(err)
		}
		var hist dearpost.KTHistoryResponse
		if dearpost.Unmarshal(a, &hist) != nil {
			return
		}
		var hr dearpost.KTHeadsResponse
		_ = dearpost.Unmarshal(b, &hr)
		hs := hr.Heads
		if hs == nil {
			hs = []dearpost.TreeHead{}
		}
		check := func(ev []Event) {
			for _, e := range ev {
				if !e.Alarm() {
					continue
				}
				if e.Evidence == nil {
					t.Fatalf("alarm %s without evidence", e.Kind)
				}
				if err := VerifyEvidence(*e.Evidence, k.Public()); err != nil {
					t.Fatalf("alarm %s with evidence that does not verify: %v", e.Kind, err)
				}
			}
		}
		ev, _ := v.VerifyHistoryHeads(owner, 1, hist, hs)
		check(ev)
		ev, _ = v.VerifyHistory(owner, v.MonitorSince(d.Address), hist)
		check(ev)
		_ = v.OwnOverdue(d.Address)
	})
}
