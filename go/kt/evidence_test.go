package kt

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Misbehaviour that a log must not get past a client: each attack here
// is named after the rule that stops it.

// A promise must fall due soon: a forged version promised for a far epoch
// would otherwise be accepted and never checked (section 16.6).
func TestPromiseBound(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()

	eve := newPerson(t, anna.address, f.now)
	eve.version = 1
	forged := eve.next(t)
	forge := func(epoch uint64) *dearpost.KTProof {
		_, p := f.log.lookup(anna.address, 0)
		leaf, _ := LeafFromWire(p.Leaf)
		idx, _ := ProveIndex(f.log.vrf, anna.address)
		h := HistoryHash(2, epoch, RecordHash(forged), leaf.History())
		pb := dearpost.PendingBinding{Log: f.log.name, Index: idx[:], Version: 2, History: h[:], Epoch: epoch}
		if err := pb.Sign(f.key); err != nil {
			t.Fatal(err)
		}
		p.Pending = &pb
		return p
	}
	head := f.log.head().Head.Epoch
	for _, far := range []uint64{head + 1_000_000, head + MaxPromiseAhead + 1} {
		if _, err := f.verifier().VerifyLookup(anna.address, &forged, forge(far)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("promise for epoch %d after head %d accepted: %v", far, head, err)
		}
	}
	// The furthest allowed promise falls due within MaxPromiseAhead epochs,
	// and the sender checks it then without sending anything.
	sender := f.verifier()
	if _, err := sender.VerifyLookup(anna.address, &forged, forge(head+MaxPromiseAhead)); err != nil {
		t.Fatalf("promise at the bound refused: %v", err)
	}
	if due := sender.DuePromises(); len(due) != 0 {
		t.Fatalf("due too early: %v", due)
	}
	for i := 0; i < MaxPromiseAhead; i++ {
		f.tick()
	}
	f.now = f.now.Add(PromiseCheckDelay)
	if due := sender.DuePromises(); len(due) != 1 || due[0] != anna.address {
		t.Fatalf("due %v", due)
	}
	rec, p := f.log.lookup(anna.address, sender.Since(anna.address))
	_, err := sender.VerifyLookup(anna.address, rec, p)
	ev := mustAlarm(t, err, dearpost.EvidenceBrokenPromise, f.key.Public())
	if ev.First.Promise == nil || ev.First.Promise.Version != 2 {
		t.Fatalf("evidence %+v", ev.First)
	}
}

// Evidence of a broken promise can only be made of what the log signed:
// steps back that the log did not sign prove nothing (section 16.11).
func TestForgedBrokenPromise(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	pb1 := f.log.put(anna.next(t))
	f.tick()
	f.log.put(anna.next(t))
	f.tick()
	f.log.put(anna.next(t))
	f.tick() // the leaf is at version 3; every promise was kept
	_, p := f.log.lookup(anna.address, 1)
	if p.Back == nil {
		t.Fatal("no steps back")
	}
	idx, _ := ProveIndex(f.log.vrf, anna.address)
	head := f.log.head()
	ev := dearpost.KTEvidence{Kind: dearpost.EvidenceBrokenPromise, Descriptor: f.log.desc, Index: idx[:],
		First:  &dearpost.KTStatement{Promise: &pb1},
		Second: &dearpost.KTStatement{Head: &head, Path: &p.Path, Leaf: p.Leaf, Steps: p.Back}}
	key := f.key.Public()
	if err := VerifyEvidence(ev, key); !errors.Is(err, ErrNotEvidence) {
		t.Fatalf("kept promise counted as broken: %v", err)
	}
	// Invented steps: re-signed by someone else, or changed after signing.
	other, _ := dearpost.NewSigningKey()
	forged := *p.Back
	forged.Steps = []dearpost.KTStep{{Epoch: 99, RecordHash: make([]byte, 32)}}
	if err := forged.Sign(other); err != nil {
		t.Fatal(err)
	}
	ev.Second.Steps = &forged
	if err := VerifyEvidence(ev, key); !errors.Is(err, ErrNotEvidence) {
		t.Fatalf("steps signed by another key accepted: %v", err)
	}
	changed := *p.Back
	changed.Steps = []dearpost.KTStep{{Epoch: 99, RecordHash: make([]byte, 32)}}
	ev.Second.Steps = &changed
	if err := VerifyEvidence(ev, key); !errors.Is(err, ErrNotEvidence) {
		t.Fatalf("changed steps accepted: %v", err)
	}
	// Steps the log did sign but that do not lead to its own leaf are
	// evidence on their own.
	lying := *p.Back
	lying.Steps = []dearpost.KTStep{{Epoch: 99, RecordHash: make([]byte, 32)}}
	if err := lying.Sign(f.key); err != nil {
		t.Fatal(err)
	}
	ev.Second.Steps = &lying
	if err := VerifyEvidence(ev, key); err != nil {
		t.Fatalf("signed steps that contradict the leaf: %v", err)
	}
}

// Evidence is checked against the key the verifier trusts for the log,
// never against a descriptor the evidence brings (section 16.11).
func TestEvidenceNeedsTrustedKey(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	k, _ := dearpost.NewSigningKey()
	real, _ := dearpost.NewSigningKey()
	d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: "dearpost.org", API: "https://x", DomainKey: k.Public(),
		VRFKey: make([]byte, 32), KT: true, KTLog: "dearpost.org", ValidUntil: uint64(now.Add(time.Hour).Unix())}
	if err := d.Sign(k); err != nil {
		t.Fatal(err)
	}
	mk := func(b byte) *dearpost.SeenHead {
		c := dearpost.Checkpoint{Log: "dearpost.org", Epoch: 5, Chain: make([]byte, 32)}
		c.Chain[0] = b
		sig, err := dearpost.SignCheckpoint(k, c)
		if err != nil {
			t.Fatal(err)
		}
		return &dearpost.SeenHead{Log: c.Log, Epoch: c.Epoch, Chain: c.Chain, Sig: sig}
	}
	ev := dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: d, A: mk(1), B: mk(2)}
	if err := VerifyEvidence(ev, real.Public()); !errors.Is(err, ErrNotEvidence) {
		t.Fatalf("evidence with a self-made descriptor accepted: %v", err)
	}
}

// A log that rewrites a version a client verified, or drops an address it
// showed, is caught with evidence, not as a retryable error (section
// 16.7, step 8).
func TestRewrittenHistory(t *testing.T) {
	cases := map[string]func(t *testing.T, f *fixture, fork *testLog, anna *person){
		"same version, other history": func(t *testing.T, f *fixture, fork *testLog, anna *person) {
			evil := newPerson(t, anna.address, f.now)
			fork.put(evil.next(t))
		},
		"address removed": func(t *testing.T, f *fixture, fork *testLog, anna *person) {},
		"history below the leaf": func(t *testing.T, f *fixture, fork *testLog, anna *person) {
			evil := newPerson(t, anna.address, f.now)
			fork.put(evil.next(t))
			fork.close()
			evil.identity, evil.devices = anna.identity, anna.devices
			fork.put(evil.next(t))
			fork.close()
			fork.put(evil.next(t))
		},
	}
	for name, rewrite := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			fork := newTestLog(t, f.log.name, f.key, &f.now)
			anna := newPerson(t, "anna@example.org", f.now)
			f.log.put(anna.next(t))
			rewrite(t, f, fork, anna)
			f.tick()
			v := f.verifier()
			rec, p := f.log.lookup(anna.address, 0)
			if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
				t.Fatal(err)
			}
			for fork.open() <= f.log.open() {
				fork.close()
			}
			rec, p = fork.lookup(anna.address, v.Since(anna.address))
			_, err := v.VerifyLookup(anna.address, rec, p)
			mustAlarm(t, err, dearpost.EvidenceRewrittenHistory, f.key.Public())
		})
	}
}

// An owner's device that cannot check its address for OwnCheckOverdue
// while its post office answers raises an alarm (section 16.8).
func TestOwnOverdue(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	const me = "anna@example.org"
	v.WatchOwn(me)
	// Checks fail every hour from now on.
	failing := func(d time.Duration) {
		for end := f.now.Add(d); f.now.Before(end); {
			f.now = f.now.Add(time.Hour)
			v.CheckFailed(me)
		}
	}
	v.CheckFailed(me)
	if err := v.OwnOverdue(me); err != nil {
		t.Fatalf("first failure: %v", err)
	}
	failing(OwnCheckOverdue - time.Hour)
	v.NoteAnswer("example.org")
	if err := v.OwnOverdue(me); err != nil {
		t.Fatalf("too early: %v", err)
	}
	// An office that cannot be reached is an outage, not hiding.
	failing(2 * time.Hour)
	if err := v.OwnOverdue(me); err != nil {
		t.Fatalf("no answer counted: %v", err)
	}
	v.NoteAnswer("example.org")
	var a *AlarmError
	if err := v.OwnOverdue(me); !errors.As(err, &a) {
		t.Fatalf("overdue: %v", err)
	}
	// A successful check resets the clock.
	anna := newPerson(t, me, f.now)
	f.log.put(anna.next(t))
	f.tick()
	owner := Owner{Address: me, Identity: anna.identity.Public(), KnownDevice: func([]byte) bool { return true }}
	if _, err := v.VerifyHistory(owner, 0, f.log.history(me, 0)); err != nil {
		t.Fatal(err)
	}
	v.NoteAnswer("example.org")
	if err := v.OwnOverdue(me); err != nil {
		t.Fatalf("after a check: %v", err)
	}
	// A gap without checks adds RunBreak to the run at most, and does not
	// end it.
	v.CheckFailed(me)
	failing(OwnCheckOverdue - RunBreak - 2*time.Hour)
	f.now = f.now.Add(3 * RunBreak)
	v.CheckFailed(me)
	v.NoteAnswer("example.org")
	if err := v.OwnOverdue(me); err != nil {
		t.Fatalf("a gap counted as more than RunBreak: %v", err)
	}
	failing(2 * time.Hour)
	v.NoteAnswer("example.org")
	if err := v.OwnOverdue(me); !errors.As(err, &a) {
		t.Fatalf("overdue across a gap: %v", err)
	}
}

// Heads that link by hash but break the rules are evidence, not a
// retryable error (section 16.10).
func TestBadChain(t *testing.T) {
	f := newFixture(t)
	f.tick()
	v := f.verifier()
	if err := v.LearnLog(f.log.name, dearpost.KTLogResponse{Descriptor: f.log.desc, Head: f.log.head()}); err != nil {
		t.Fatal(err)
	}
	// The log signs a head whose time goes back, linked to the head the
	// client has.
	prev := f.log.head().Head
	bad := prev
	bad.Epoch, bad.Time, bad.Prev = prev.Epoch+1, prev.Time-10, prev.Chain()
	sh := dearpost.SignedHead{Head: bad}
	if err := sh.Sign(f.key); err != nil {
		t.Fatal(err)
	}
	seen := sh.Seen()
	need, err := v.CheckSeen(seen)
	if err != nil || need == nil {
		t.Fatalf("need %+v %v", need, err)
	}
	err = v.CheckLink(seen, []dearpost.TreeHead{prev, bad}, nil)
	mustAlarm(t, err, dearpost.EvidenceBadChain, f.key.Public())
	// Heads that do not link at all are no evidence without a signed end.
	other := bad
	other.Prev = make([]byte, 32)
	if err := v.CheckLink(seen, []dearpost.TreeHead{prev, other}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unlinked heads: %v", err)
	}
}

// A signed head whose history holds a head of another log or generation, or
// that names another one than the head behind its chain, is evidence of a
// bad chain too (section 16.11): only the links count.
func TestBadChainOfAnotherLog(t *testing.T) {
	f := newFixture(t)
	f.tick()
	prev := f.log.head().Head
	after := func(h dearpost.TreeHead) dearpost.TreeHead {
		n := h
		n.Epoch, n.Time, n.Prev = h.Epoch+1, h.Time+3600, h.Chain()
		return n
	}
	seen := func(h dearpost.TreeHead) dearpost.SeenHead {
		s := (&dearpost.SignedHead{Head: h}).Seen()
		s.Log, s.Gen = prev.Log, prev.Gen
		sig, err := dearpost.SignCheckpoint(f.key, s.Checkpoint())
		if err != nil {
			t.Fatal(err)
		}
		s.Sig = sig
		return s
	}
	for name, change := range map[string]func(*dearpost.TreeHead){
		"log":        func(h *dearpost.TreeHead) { h.Log = "other.test" },
		"generation": func(h *dearpost.TreeHead) { h.Gen++ },
	} {
		odd := after(prev)
		change(&odd)
		back := after(odd)
		back.Log, back.Gen = prev.Log, prev.Gen
		for _, heads := range [][]dearpost.TreeHead{{prev, odd, back}, {prev, odd}} {
			v := f.verifier()
			if err := v.LearnLog(f.log.name, dearpost.KTLogResponse{Descriptor: f.log.desc, Head: f.log.head()}); err != nil {
				t.Fatal(err)
			}
			s := seen(heads[len(heads)-1])
			if need, err := v.CheckSeen(s); err != nil || need == nil {
				t.Fatalf("%s: need %+v %v", name, need, err)
			}
			mustAlarm(t, v.CheckLink(s, heads, nil), dearpost.EvidenceBadChain, f.key.Public())
			// Heads nobody signed prove nothing.
			unsigned := slices.Clone(heads)
			unsigned[len(unsigned)-1].Size++
			if err := v.CheckLink(s, unsigned, nil); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: heads that do not end at the seen head: %v", name, err)
			}
		}
		// Such a head follows no other one for a witness or an owner.
		if CheckNext(prev, odd) == nil || CheckChain([]dearpost.TreeHead{prev, odd}) == nil {
			t.Fatalf("%s: a head of another %s follows", name, name)
		}
	}
}

// A head counts only with cosignatures of a strict majority of the
// office's listed witnesses (section 16.9).
func TestMajority(t *testing.T) {
	for n, want := range map[int]int{0: 1, 1: 1, 2: 2, 3: 2, 4: 3, 5: 3, 6: 4} {
		if got := Majority(n); got != want {
			t.Errorf("Majority(%d) = %d, want %d", n, got, want)
		}
	}
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	keys := map[string]dearpost.HybridPublicKey{}
	signers := map[string]*dearpost.SigningKey{}
	for _, w := range []string{"w1.org", "w2.org", "w3.org", "w4.org"} {
		k, _ := dearpost.NewSigningKey()
		keys[w], signers[w] = k.Public(), k
	}
	pol := WitnessPolicy{Keys: keys, Quorum: Majority(len(keys))}
	v := f.verifier()
	v.Policy = func(string) Policy { return Policy{Witnesses: pol} }
	rec, p := f.log.lookup(anna.address, 0)
	cp := p.Head.Head.Checkpoint()
	for _, w := range []string{"w1.org", "w2.org"} {
		c, _ := dearpost.Cosign(signers[w], w, cp)
		p.Head.Cosigs = append(p.Head.Cosigs, c)
	}
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("two of four accepted: %v", err)
	}
	c, _ := dearpost.Cosign(signers["w3.org"], "w3.org", cp)
	p.Head.Cosigs = append(p.Head.Cosigs, c)
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("three of four: %v", err)
	}
}

// An invalid cosignature counts as a missing one (section 16.9): a head
// passes with a strict majority of valid ones whatever else it carries, and
// with nothing less.
func TestInvalidCosignatureIsMissing(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	keys := map[string]dearpost.HybridPublicKey{}
	valid, newKey := map[string]dearpost.Cosignature{}, map[string]dearpost.Cosignature{}
	rec, p := f.log.lookup(anna.address, 0)
	cp := p.Head.Head.Checkpoint()
	other := cp
	other.Epoch++
	var elsewhere dearpost.Cosignature // of w3.org, on another head
	for _, w := range []string{"w1.org", "w2.org", "w3.org"} {
		listed, _ := dearpost.NewSigningKey()
		changed, _ := dearpost.NewSigningKey()
		keys[w] = listed.Public()
		valid[w], _ = dearpost.Cosign(listed, w, cp)
		newKey[w], _ = dearpost.Cosign(changed, w, cp) // its key changed after the directory was signed
		elsewhere, _ = dearpost.Cosign(listed, w, other)
	}
	for _, tc := range []struct {
		name   string
		cosigs []dearpost.Cosignature
		ok     bool
	}{
		{"two valid, one under a new key", []dearpost.Cosignature{valid["w1.org"], valid["w2.org"], newKey["w3.org"]}, true},
		{"the invalid one first", []dearpost.Cosignature{newKey["w3.org"], valid["w1.org"], valid["w2.org"]}, true},
		{"two valid, one of another head", []dearpost.Cosignature{valid["w1.org"], valid["w2.org"], elsewhere}, true},
		{"a witness with a valid one after an invalid one", []dearpost.Cosignature{newKey["w1.org"], valid["w1.org"], valid["w2.org"]}, true},
		{"one valid, two under new keys", []dearpost.Cosignature{valid["w1.org"], newKey["w2.org"], newKey["w3.org"]}, false},
		{"one valid, one of another head", []dearpost.Cosignature{valid["w1.org"], elsewhere}, false},
		{"one valid, copied under the other names", []dearpost.Cosignature{valid["w1.org"], {Witness: "w2.org", Sig: valid["w1.org"].Sig}, {Witness: "w3.org", Sig: valid["w1.org"].Sig}}, false},
		{"one valid, three times", []dearpost.Cosignature{valid["w1.org"], valid["w1.org"], valid["w1.org"]}, false},
		{"none valid", []dearpost.Cosignature{newKey["w1.org"], newKey["w2.org"], newKey["w3.org"]}, false},
	} {
		v := f.verifier()
		v.Policy = func(string) Policy { return Policy{Witnesses: WitnessPolicy{Keys: keys, Quorum: Majority(len(keys))}} }
		p.Head.Cosigs = tc.cosigs
		_, err := v.VerifyLookup(anna.address, rec, p)
		if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrWitnesses) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// An office the directory lists with one witness needs that witness's
// cosignature, and no other witness's counts in its place (section 16.9).
func TestMajorityOfOne(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	listed, _ := dearpost.NewSigningKey()
	other, _ := dearpost.NewSigningKey()
	keys := map[string]dearpost.HybridPublicKey{"w1.org": listed.Public()}
	v := f.verifier()
	v.Policy = func(string) Policy { return Policy{Witnesses: WitnessPolicy{Keys: keys, Quorum: Majority(len(keys))}} }
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("head without a cosignature accepted: %v", err)
	}
	cp := p.Head.Head.Checkpoint()
	c, _ := dearpost.Cosign(other, "w2.org", cp)
	p.Head.Cosigs = append(p.Head.Cosigs, c)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("cosignature of a witness not listed for the office counted: %v", err)
	}
	c, _ = dearpost.Cosign(listed, "w1.org", cp)
	p.Head.Cosigs = append(p.Head.Cosigs, c)
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("one of one: %v", err)
	}
}

// The directory's fingerprint of the domain key replaces trust on first
// use (section 16.1).
func TestDirectoryFingerprint(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	other, _ := dearpost.NewSigningKey()
	v := f.verifier()
	v.Policy = func(string) Policy { return Policy{DomainKeyFingerprint: other.Public().Fingerprint()} }
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("key that the directory does not list accepted: %v", err)
	}
	v.Policy = func(string) Policy { return Policy{DomainKeyFingerprint: f.key.Public().Fingerprint()} }
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
}

// A new generation of a log is accepted only if it started after every
// head the client verified of the old one (section 16.12).
func TestGenerations(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	r1 := anna.next(t)
	f.log.put(r1)
	f.tick()
	v := f.verifier()
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}

	// Started before a head the client verified: an alarm.
	early := f.now.Add(-time.Minute)
	bad := newTestLogGen(t, f.log.name, f.key, &early, 1, []dearpost.AddressRecord{r1})
	bad.now = &f.now
	bad.close()
	rec, p = bad.lookup(anna.address, v.Since(anna.address))
	_, err := v.VerifyLookup(anna.address, rec, p)
	mustAlarm(t, err, dearpost.EvidenceBadGeneration, f.key.Public())

	// Started later, with the record the client knew: accepted as is by
	// a client that first looked the address up long before. One that
	// first looked it up less than NewContactGap before is shown the
	// address like a key change: the old generation may have shown it a
	// key the owner never checked, and the owner can no longer check it.
	f.now = f.now.Add(NewContactGap)
	f.log.close()
	u := f.verifier()
	rec, p = f.log.lookup(anna.address, 0)
	if _, err := u.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	next := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{r1})
	f.now = f.now.Add(time.Hour)
	next.close()
	rec, p = next.lookup(anna.address, v.Since(anna.address))
	res, err := v.VerifyLookup(anna.address, rec, p)
	if err != nil || res.Relinked {
		t.Fatalf("new generation: %+v %v", res, err)
	}
	rec, p = next.lookup(anna.address, u.Since(anna.address))
	if res, err := u.VerifyLookup(anna.address, rec, p); err != nil || !res.Relinked {
		t.Fatalf("new generation an hour after the first lookup: relinked %v, %v", res != nil && res.Relinked, err)
	}
	if a, _ := u.Anchor(anna.address); a.First != uint64(f.now.Add(-2*time.Hour).Unix()) {
		t.Fatalf("first lookup %d moved", a.First)
	}
	// The old generation is no longer accepted.
	rec, p = f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old generation accepted: %v", err)
	}

	// A generation that lost the version a client knew is shown as such.
	w := f.verifier()
	r2 := anna.next(t)
	next.put(r2)
	rec, p = next.lookup(anna.address, 0)
	if _, err := w.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	lost := newTestLogGen(t, f.log.name, f.key, &f.now, 2, []dearpost.AddressRecord{r1})
	f.now = f.now.Add(time.Hour)
	lost.close()
	rec, p = lost.lookup(anna.address, w.Since(anna.address))
	if res, err := w.VerifyLookup(anna.address, rec, p); err != nil || !res.Relinked {
		t.Fatalf("lost version: %+v %v", res, err)
	}
}

// A device's first check starts at the version that added it, and devices
// its siblings know a little later raise nothing (section 16.8).
func TestMonitorNewDevice(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	f.log.put(anna.next(t, second.Cert))
	f.tick()
	// The new device does not know the first one yet: its copy is late.
	known := map[string]bool{string(second.ID): true}
	owner := Owner{Address: anna.address, Identity: anna.identity.Public(), Self: second.ID,
		KnownDevice: func(id []byte) bool { return known[string(id)] }}
	v := f.verifier()
	ev, err := v.VerifyHistory(owner, 0, f.log.history(anna.address, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		if e.Kind == EventDeviceUnconfirmed || e.Alarm() {
			t.Fatalf("first check of a new device: %+v", ev)
		}
	}
	// A third device its siblings learn within the grace period.
	third, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	f.log.put(anna.next(t, third.Cert))
	f.tick()
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address)))
	if err != nil || !hasEvent(ev, EventDeviceUnconfirmed) {
		t.Fatalf("third device: %+v %v", ev, err)
	}
	known[string(third.ID)] = true
	f.now = f.now.Add(DeviceGrace)
	f.log.close()
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address)))
	if err != nil || len(ev) != 0 {
		t.Fatalf("after the siblings learnt it: %+v %v", ev, err)
	}
}
