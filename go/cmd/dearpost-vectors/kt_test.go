package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
	"github.com/DearPost/protocol/go/vrf"
)

// TestKTVectors reloads testvectors/kt-v0.1.json and checks every vector
// against the reference implementation.
func TestKTVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testvectors", "kt-v0.1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v ktVectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	un := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// decode decodes CBOR and checks that it encodes back to the same bytes.
	decode := func(s string, out any) {
		t.Helper()
		b := un(s)
		if err := dearpost.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(dearpost.MustMarshal(reflect.ValueOf(out).Elem().Interface()), b) {
			t.Fatalf("%T does not encode back to the same bytes", out)
		}
	}
	key := func(seedHex, publicHex string) *dearpost.SigningKey {
		t.Helper()
		k, err := dearpost.SigningKeyFromSeed(un(seedHex))
		if err != nil {
			t.Fatal(err)
		}
		if cborHex(k.Public()) != publicHex {
			t.Fatal("public key does not derive from its seed")
		}
		return k
	}

	t.Run("keys", func(t *testing.T) {
		domain := key(v.Keys.DomainSeed, v.Keys.DomainPublic)
		key(v.Keys.WitnessSeed, v.Keys.WitnessPublic)
		if len(v.Keys.ExtraWitnesses) != 2 {
			t.Fatal("extra witnesses")
		}
		for _, w := range v.Keys.ExtraWitnesses {
			key(w.Seed, w.Public)
		}
		twinKey, _ := dearpost.SigningKeyFromSeed(un(v.Keys.TwinDomainSeed))
		k, err := vrf.NewPrivateKey(un(v.Keys.VRFSeed))
		if err != nil || hx(k.Public()) != v.Keys.VRFPublic {
			t.Fatal("VRF public key does not derive from its seed")
		}
		now := time.Unix(int64(v.Signed.CheckTime), 0)
		for _, c := range []struct {
			hex string
			key *dearpost.SigningKey
		}{{v.Keys.Descriptor, domain}, {v.Keys.TwinDescriptor, twinKey}} {
			var d dearpost.OfficeDescriptor
			decode(c.hex, &d)
			if err := d.Verify(now); err != nil || !d.DomainKey.Equal(c.key.Public()) || d.KTLog != v.Keys.Log || !d.KT ||
				hx(d.VRFKey) != v.Keys.VRFPublic || d.ValidUntil != v.Keys.DescriptorValid {
				t.Fatalf("descriptor: %v", err)
			}
		}
	})

	t.Run("vrf", func(t *testing.T) {
		for i, c := range v.VRF.RFC9381 {
			k, err := vrf.NewPrivateKey(un(c.SK))
			if err != nil || hx(k.Public()) != c.PK {
				t.Fatalf("RFC example %d: key", i)
			}
			if pi := k.Prove(un(c.Alpha)); hx(pi) != c.Pi {
				t.Fatalf("RFC example %d: proof", i)
			}
			if beta, err := vrf.Verify(k.Public(), un(c.Alpha), un(c.Pi)); err != nil || hx(beta) != c.Beta {
				t.Fatalf("RFC example %d: output", i)
			}
		}
		if len(v.VRF.RFC9381) != 3 || len(v.VRF.Index) < 3 {
			t.Fatal("missing VRF vectors")
		}
		for _, c := range v.VRF.Index {
			k, err := vrf.NewPrivateKey(un(c.VRFSeed))
			if err != nil {
				t.Fatal(err)
			}
			if hx(kt.Alpha(c.Address)) != c.Alpha {
				t.Fatalf("%s: alpha", c.Address)
			}
			idx, pi := kt.ProveIndex(k, c.Address)
			if hx(pi) != c.Proof || hx(idx[:]) != c.Index || c.Output[:64] != c.Index {
				t.Fatalf("%s: index", c.Address)
			}
			if got, err := kt.VerifyIndex(k.Public(), c.Address, un(c.Proof)); err != nil || got != idx {
				t.Fatalf("%s: verify: %v", c.Address, err)
			}
			if beta, _ := vrf.ProofToHash(pi); hx(beta) != c.Output {
				t.Fatalf("%s: output", c.Address)
			}
		}
	})

	t.Run("hashes", func(t *testing.T) {
		h32 := func(s string) kt.Hash {
			h, err := kt.HashFrom(un(s))
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		for _, c := range v.Hashes.Record {
			var rec dearpost.AddressRecord
			decode(c.Record, &rec)
			if h := kt.RecordHashBytes(un(c.Record)); hx(h[:]) != c.Hash {
				t.Fatal("record hash")
			}
		}
		for i, c := range v.Hashes.History {
			if h := kt.HistoryHash(c.Version, c.Epoch, h32(c.RecordHash), h32(c.Prev)); hx(h[:]) != c.History {
				t.Fatalf("history %d", i)
			}
			if i > 0 && c.Prev != v.Hashes.History[i-1].History {
				t.Fatalf("history %d does not chain", i)
			}
		}
		for _, c := range v.Hashes.Leaf {
			idx, _ := kt.IndexFrom(un(c.Index))
			if h := kt.LeafHash(idx, h32(c.History)); hx(h[:]) != c.Hash {
				t.Fatal("leaf hash")
			}
		}
		for _, c := range v.Hashes.Node {
			if hx(nodeHash(h32(c.Left), h32(c.Right))) != c.Hash {
				t.Fatal("node hash")
			}
		}
		for i, c := range v.Hashes.Head {
			var h dearpost.TreeHead
			decode(c.Head, &h)
			if hx(h.Chain()) != c.Chain {
				t.Fatalf("head %d: chain", i)
			}
			var cp dearpost.Checkpoint
			decode(c.Checkpoint, &cp)
			if !reflect.DeepEqual(cp, h.Checkpoint()) {
				t.Fatalf("head %d: checkpoint", i)
			}
			sb, _ := dearpost.KTSignedBytes(dearpost.TypeKTCheckpoint, cp)
			cb, _ := dearpost.CosignedBytes(cp, v.Keys.Witness)
			if hx(sb) != c.SignedBytes || hx(cb) != c.CosignedBytes {
				t.Fatalf("head %d: signed bytes", i)
			}
			if i > 0 && hx(h.Prev) != v.Hashes.Head[i-1].Chain {
				t.Fatalf("head %d does not chain", i)
			}
		}
	})

	t.Run("tree", func(t *testing.T) {
		// The tree is fully deterministic: the generator must give the
		// same vectors.
		if got := genTree(ctx); !reflect.DeepEqual(got, v.Tree) {
			t.Fatal("the tree vectors differ from what the generator makes")
		}
		root, _ := kt.HashFrom(un(v.Tree.Root))
		st := kt.NewMemStore()
		var changes []kt.Change
		for _, l := range v.Tree.Leaves {
			idx, _ := kt.IndexFrom(un(l.Index))
			var w dearpost.KTLeaf
			decode(l.Leaf, &w)
			leaf, err := kt.LeafFromWire(&w)
			if err != nil {
				t.Fatal(err)
			}
			if h := leaf.Hash(idx); hx(h[:]) != l.Hash {
				t.Fatal("leaf value")
			}
			if err := st.PutLeaf(idx, leaf); err != nil {
				t.Fatal(err)
			}
			changes = append(changes, kt.Change{Index: idx, New: leaf})
		}
		sort.Slice(changes, func(i, j int) bool { return bytes.Compare(changes[i].Index[:], changes[j].Index[:]) < 0 })
		b, err := kt.Build(ctx, st, 1, changes)
		if err != nil || b.NewRoot != root {
			t.Fatalf("root: %v", err)
		}
		for _, p := range append(v.Tree.Proofs, v.Tree.Empty) {
			idx, _ := kt.IndexFrom(un(p.Index))
			var path dearpost.KTPath
			decode(p.Path, &path)
			value := kt.Hash{}
			if p.Leaf != "" {
				var w dearpost.KTLeaf
				decode(p.Leaf, &w)
				l, err := kt.LeafFromWire(&w)
				if err != nil {
					t.Fatal(err)
				}
				value = l.Hash(idx)
			}
			got, err := kt.PathRoot(idx, value, path)
			if err != nil || hx(got[:]) != p.Root {
				t.Fatalf("%s: %v", p.Name, err)
			}
			// The same path with a leaf added or removed must not verify.
			other := kt.Hash{1}
			if p.Leaf != "" {
				other = kt.Hash{}
			}
			if got, err := kt.PathRoot(idx, other, path); err == nil && hx(got[:]) == p.Root {
				t.Fatalf("%s: proves the opposite too", p.Name)
			}
		}
		var wire []dearpost.KTChange
		decode(v.Tree.Update.Changes, &wire)
		var path dearpost.KTPath
		decode(v.Tree.Update.Path, &path)
		idxs := make([]kt.Index, len(wire))
		olds := make([]kt.Hash, len(wire))
		news := make([]kt.Hash, len(wire))
		for i, c := range wire {
			idxs[i], _ = kt.IndexFrom(c.Index)
			if c.Old != nil {
				o, _ := kt.LeafFromWire(c.Old)
				olds[i] = o.Hash(idxs[i])
			}
			n, _ := kt.LeafFromWire(&c.New)
			news[i] = n.Hash(idxs[i])
		}
		or, nr, err := kt.UpdateRoots(idxs, olds, news, path)
		if err != nil || hx(or[:]) != v.Tree.Update.OldRoot || hx(nr[:]) != v.Tree.Update.NewRoot || v.Tree.Update.OldRoot != v.Tree.Root {
			t.Fatalf("update: %v", err)
		}
	})

	t.Run("signed", func(t *testing.T) {
		var d dearpost.OfficeDescriptor
		decode(v.Keys.Descriptor, &d)
		var wk dearpost.HybridPublicKey
		decode(v.Keys.WitnessPublic, &wk)
		var h dearpost.SignedHead
		decode(v.Signed.Head, &h)
		if err := h.Verify(d.DomainKey); err != nil {
			t.Fatal(err)
		}
		cp := h.Head.Checkpoint()
		sb, _ := dearpost.KTSignedBytes(dearpost.TypeKTCheckpoint, cp)
		cb, _ := dearpost.CosignedBytes(cp, v.Keys.Witness)
		if hx(sb) != v.Signed.HeadSignedBytes || hx(cb) != v.Signed.CosignedBytes {
			t.Fatal("signed bytes")
		}
		if len(h.Cosigs) != 1 || h.Cosigs[0].Witness != v.Keys.Witness || h.Cosigs[0].Verify(wk, cp) != nil {
			t.Fatal("cosignature")
		}
		var pb dearpost.PendingBinding
		decode(v.Signed.Pending, &pb)
		pbb, _ := dearpost.KTSignedBytes(dearpost.TypeKTPending, pb)
		if pb.Verify(d.DomainKey) != nil || hx(pbb) != v.Signed.PendingSignedBytes || pb.Log != v.Keys.Log {
			t.Fatal("pending binding")
		}
		var s dearpost.SeenHead
		decode(v.Signed.SeenHead, &s)
		if s.Verify(d.DomainKey) != nil || !reflect.DeepEqual(s.Checkpoint(), cp) {
			t.Fatal("seen head")
		}
		var st dearpost.KTSteps
		decode(v.Signed.Steps, &st)
		stb, _ := dearpost.KTSignedBytes(dearpost.TypeKTSteps, st)
		if st.Verify(d.DomainKey) != nil || hx(stb) != v.Signed.StepsSignedBytes || st.Log != v.Keys.Log || len(st.Steps) == 0 {
			t.Fatal("steps")
		}
		st.Steps[0].Epoch++
		if st.Verify(d.DomainKey) == nil {
			t.Fatal("changed steps verify")
		}
	})

	t.Run("lookups", func(t *testing.T) {
		checks := map[int]bool{}
		for _, c := range v.Lookups {
			if err := ktRunCase(c); err != nil {
				t.Error(err)
			}
			for _, s := range c.Steps {
				if s.Expect != "accept" {
					if s.Proof == nil {
						// Refused before any check.
						if s.Error != "no-proof" || s.Check != 0 {
							t.Errorf("%s: an answer without proof fails with %s at check %d", c.Name, s.Error, s.Check)
						}
						continue
					}
					if s.Check < 1 || s.Check > 8 {
						t.Errorf("%s: a failing step names no check", c.Name)
					}
					checks[s.Check] = true
				}
			}
		}
		for i := 1; i <= 8; i++ {
			if !checks[i] {
				t.Errorf("no case fails check %d", i)
			}
		}
	})

	t.Run("split view", func(t *testing.T) {
		var d dearpost.OfficeDescriptor
		decode(v.Keys.Descriptor, &d)
		var a, b dearpost.SeenHead
		decode(v.SplitView.A, &a)
		decode(v.SplitView.B, &b)
		if a.Verify(d.DomainKey) != nil || b.Verify(d.DomainKey) != nil || a.Log != b.Log || a.Epoch != b.Epoch || bytes.Equal(a.Chain, b.Chain) {
			t.Fatal("seen heads")
		}
		var ev dearpost.KTEvidence
		decode(v.SplitView.Evidence, &ev)
		if ev.Kind != dearpost.EvidenceSplitView || kt.VerifyEvidence(ev, d.DomainKey) != nil {
			t.Fatal("evidence")
		}
		var twin dearpost.OfficeDescriptor
		decode(v.Keys.TwinDescriptor, &twin)
		if kt.VerifyEvidence(ev, twin.DomainKey) == nil {
			t.Fatal("evidence proves something under a key the client does not trust")
		}
	})

	t.Run("evidence", func(t *testing.T) {
		var d dearpost.OfficeDescriptor
		decode(v.Keys.Descriptor, &d)
		kinds := map[string]bool{}
		for _, c := range v.Evidence {
			var ev dearpost.KTEvidence
			decode(c.Evidence, &ev)
			err := kt.VerifyEvidence(ev, d.DomainKey)
			if (err == nil) != c.Valid {
				t.Errorf("%s: %v, want valid=%v", c.Name, err, c.Valid)
			}
			if c.Valid {
				kinds[ev.Kind] = true
			}
		}
		for _, k := range []string{dearpost.EvidenceSplitView, dearpost.EvidenceBadChain, dearpost.EvidenceBrokenPromise,
			dearpost.EvidenceRewrittenHistory, dearpost.EvidenceBadGeneration} {
			if !kinds[k] {
				t.Errorf("no valid evidence of kind %s", k)
			}
		}
	})

	t.Run("history", func(t *testing.T) {
		var d dearpost.OfficeDescriptor
		decode(v.Keys.Descriptor, &d)
		cases := map[string]ktHistoryCase{}
		for _, hc := range v.History {
			cases[hc.Name] = hc
			got, err := ktRunHistory(&hc, d.DomainKey)
			if err != nil {
				t.Fatal(err)
			}
			for i, c := range hc.Checks {
				if len(got[i]) != len(c.Events) {
					t.Fatalf("%s check %d: events %+v, want %+v", hc.Name, i, got[i], c.Events)
				}
				for j, e := range got[i] {
					w := c.Events[j]
					if e.Kind != w.Kind || e.Version != w.Version || e.DeviceID != w.DeviceID || (w.Evidence != "") != (e.Evidence != "") {
						t.Fatalf("%s check %d event %d: %+v, want %+v", hc.Name, i, j, e, w)
					}
					if w.Evidence != "" {
						var ev dearpost.KTEvidence
						decode(w.Evidence, &ev)
						if kt.VerifyEvidence(ev, d.DomainKey) != nil {
							t.Fatalf("%s check %d event %d: evidence", hc.Name, i, j)
						}
					}
				}
			}
		}
		has := func(evs []ktEventVec, kind kt.EventKind) bool {
			for _, e := range evs {
				if e.Kind == string(kind) {
					return true
				}
			}
			return false
		}
		// The device's own upload is not reported back; the unknown device
		// is unconfirmed first and an alarm after the grace period.
		m := cases["monitor"].Checks
		if len(m) != 4 || len(m[0].Events) != 0 || !has(m[1].Events, kt.EventDeviceUnconfirmed) || has(m[1].Events, kt.AlarmUnknownDevice) ||
			!has(m[2].Events, kt.AlarmUnknownDevice) || len(m[3].Events) != 0 {
			t.Fatalf("monitor: %+v", m)
		}
		// A skipped history fails, and the current record is reported.
		s := cases["skipped"].Checks
		if len(s) != 2 || s[1].Expect != "skipped" || !has(s[1].Events, kt.EventDeviceAdded) {
			t.Fatalf("skipped: %+v", s)
		}
		// A restored address: ask again from the start, then the event.
		r := cases["restored"].Checks
		if len(r) != 3 || r[1].Expect != "restart" || r[2].Expect != "accept" || !has(r[2].Events, kt.EventRestored) {
			t.Fatalf("restored: %+v", r)
		}
	})
}
