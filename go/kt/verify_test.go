package kt

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

type fixture struct {
	now time.Time
	key *dearpost.SigningKey
	log *testLog
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Unix(1_900_000_000, 0)}
	k, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	f.key = k
	f.log = newTestLog(t, "example.org", k, &f.now)
	return f
}

func (f *fixture) verifier() *Verifier {
	v := NewVerifier()
	v.Now = func() time.Time { return f.now }
	return v
}

func (f *fixture) tick() {
	f.now = f.now.Add(time.Hour)
	f.log.close()
}

func mustAlarm(t *testing.T, err error, kind string, key dearpost.HybridPublicKey) *dearpost.KTEvidence {
	t.Helper()
	var a *AlarmError
	if !errors.As(err, &a) {
		t.Fatalf("want alarm %s, got %v", kind, err)
	}
	if a.Evidence == nil || a.Evidence.Kind != kind {
		t.Fatalf("want %s evidence, got %+v", kind, a.Evidence)
	}
	if err := VerifyEvidence(*a.Evidence, key); err != nil {
		t.Fatalf("evidence does not verify: %v", err)
	}
	// Evidence survives encoding.
	var back dearpost.KTEvidence
	if err := dearpost.Unmarshal(dearpost.MustMarshal(*a.Evidence), &back); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEvidence(back, key); err != nil {
		t.Fatalf("decoded evidence does not verify: %v", err)
	}
	return a.Evidence
}

func TestLookupLifecycle(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	v := f.verifier()

	// Absent address: proof of an empty index.
	rec, p := f.log.lookup(anna.address, 0)
	if rec != nil {
		t.Fatal("unexpected record")
	}
	if _, err := v.VerifyLookup(anna.address, nil, p); err != nil {
		t.Fatalf("absent: %v", err)
	}

	// Registration: version 1 is promised for epoch 1.
	f.log.put(anna.next(t))
	rec, p = f.log.lookup(anna.address, 0)
	res, err := v.VerifyLookup(anna.address, rec, p)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	if res.Pending == nil || res.Pending.Epoch != 1 {
		t.Fatal("want a promise for epoch 1")
	}

	// Two more versions before the epoch closes wait for epochs 2 and 3.
	f.log.put(anna.next(t))
	f.log.put(anna.next(t))
	rec, p = f.log.lookup(anna.address, v.Since(anna.address))
	if len(p.Ahead) != 2 || p.Pending.Epoch != 3 {
		t.Fatalf("ahead %d, promise %d", len(p.Ahead), p.Pending.Epoch)
	}
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("ahead: %v", err)
	}

	for i := 0; i < 3; i++ {
		f.tick()
		rec, p = f.log.lookup(anna.address, v.Since(anna.address))
		if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
			t.Fatalf("epoch %d: %v", i+1, err)
		}
	}
	a, _ := v.Anchor(anna.address)
	if a.Version != 3 || a.Promise != nil || a.Epoch != 3 {
		t.Fatalf("anchor %+v", a)
	}

	// Many versions later, a client that knew version 3 gets the steps back.
	other := f.verifier()
	rec, p = f.log.lookup(anna.address, 0)
	if _, err := other.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		f.log.put(anna.next(t))
		f.tick()
	}
	rec, p = f.log.lookup(anna.address, v.Since(anna.address))
	if p.Back == nil || len(p.Back.Steps) != 3 {
		t.Fatalf("back %+v", p.Back)
	}
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("back: %v", err)
	}
	// Without the steps the answer is refused.
	rec, p = f.log.lookup(anna.address, other.Since(anna.address))
	p.Back = nil
	if _, err := other.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing back accepted: %v", err)
	}
	// With wrong steps too.
	rec, p = f.log.lookup(anna.address, other.Since(anna.address))
	p.Back.Steps[0].Epoch++
	if _, err := other.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong back accepted: %v", err)
	}

	// The state survives export and import.
	data, err := v.Export()
	if err != nil {
		t.Fatal(err)
	}
	w := f.verifier()
	if err := w.Import(data); err != nil {
		t.Fatal(err)
	}
	f.log.put(anna.next(t))
	rec, p = f.log.lookup(anna.address, w.Since(anna.address))
	if _, err := w.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("after import: %v", err)
	}
}

func TestKeyNotInTree(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	v := f.verifier()

	// The office shows a record that is not in the tree, for example with
	// an identity key of its own.
	evil := newPerson(t, "anna@example.org", f.now)
	fake := evil.next(t)
	_, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, &fake, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("record outside the tree accepted: %v", err)
	}
	// Claiming it is only pending needs a signed promise that matches.
	_, p = f.log.lookup(anna.address, 0)
	fake.Version = 2
	if err := fake.Sign(evil.identity); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLookup(anna.address, &fake, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unpromised record accepted: %v", err)
	}
	// A record of another address does not pass either.
	bob := newPerson(t, "bob@example.org", f.now)
	f.log.put(bob.next(t))
	f.tick()
	rec, _ := f.log.lookup(bob.address, 0)
	_, p = f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("other address accepted: %v", err)
	}
	// Nor an index proof for another address.
	rec, _ = f.log.lookup(anna.address, 0)
	_, pb := f.log.lookup(bob.address, 0)
	_, p = f.log.lookup(anna.address, 0)
	p.VRFProof = pb.VRFProof
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong VRF proof accepted: %v", err)
	}
	// Claiming an existing address is absent fails: the path shows a leaf.
	_, p = f.log.lookup(anna.address, 0)
	p.Leaf = nil
	if _, err := v.VerifyLookup(anna.address, nil, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("hidden address accepted: %v", err)
	}
	// A proof stays required once the domain is known.
	rec, p = f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLookup(bob.address, rec, nil); !errors.Is(err, ErrNoProof) {
		t.Fatalf("missing proof accepted: %v", err)
	}
	// A stale or future head is refused.
	f.now = f.now.Add(3 * time.Hour)
	rec, p = f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale head accepted: %v", err)
	}
}

// Every post office keeps a log, so an answer without a proof is refused
// from the first contact with a domain on: a record, the record of a
// prekey claim (the same check) and no-such-address alike. Otherwise the
// sender's own post office, which relays the lookup, could make up a record
// for anybody on a domain the client has not met yet, by leaving the proof
// out (section 16.7).
func TestNoProofAtFirstContact(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	rec, p := f.log.lookup(anna.address, 0)
	v := f.verifier()
	if v.KnowsDomain("example.org") {
		t.Fatal("a domain known before any answer")
	}
	if res, err := v.VerifyLookup(anna.address, rec, nil); !errors.Is(err, ErrNoProof) || res != nil {
		t.Fatalf("record without proof at first contact: %v", err)
	}
	if res, err := v.VerifyLookup("nobody@example.org", nil, nil); !errors.Is(err, ErrNoProof) || res != nil {
		t.Fatalf("no-such-address without proof at first contact: %v", err)
	}
	// Nothing was kept from the refused answers.
	if _, ok := v.Anchor(anna.address); ok || v.Since(anna.address) != 0 || v.KnowsDomain("example.org") {
		t.Fatal("state kept from an answer without proof")
	}
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("the same record with its proof: %v", err)
	}
}

func TestBrokenPromise(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	v := f.verifier()
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	// Version 2 is promised for epoch 2, then left out of the tree.
	f.log.put(anna.next(t))
	rec, p = f.log.lookup(anna.address, v.Since(anna.address))
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	f.log.drop[anna.address] = true
	f.tick()
	rec, p = f.log.lookup(anna.address, v.Since(anna.address))
	_, err := v.VerifyLookup(anna.address, rec, p)
	ev := mustAlarm(t, err, dearpost.EvidenceBrokenPromise, f.key.Public())
	if ev.First.Promise.Version != 2 {
		t.Fatal("evidence names the wrong promise")
	}
	// A kept promise is not evidence.
	g := newFixture(t)
	bob := newPerson(t, "bob@example.org", g.now)
	pb := g.log.put(bob.next(t))
	g.tick()
	_, p = g.log.lookup(bob.address, 0)
	kept := dearpost.KTEvidence{Kind: dearpost.EvidenceBrokenPromise, Descriptor: g.log.desc, Index: pb.Index,
		First: &dearpost.KTStatement{Promise: &pb}, Second: &dearpost.KTStatement{Head: &p.Head, Leaf: p.Leaf, Path: &p.Path}}
	if err := VerifyEvidence(kept, g.key.Public()); !errors.Is(err, ErrNotEvidence) {
		t.Fatalf("kept promise counted as broken: %v", err)
	}
}

func TestSplitView(t *testing.T) {
	f := newFixture(t)
	// The same office keeps two trees and shows one to Anna's contacts and
	// the other to everyone else.
	fork := newTestLog(t, f.log.name, f.key, &f.now)
	anna := newPerson(t, "anna@example.org", f.now)
	evil := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	fork.put(evil.next(t))
	f.tick()
	fork.close()

	alice, bob := f.verifier(), f.verifier()
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := alice.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	rec, p = fork.lookup(anna.address, 0)
	if _, err := bob.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	// Alice writes to Bob; her letter carries the head she saw.
	seen := alice.SeenHeads(f.log.name)
	if len(seen) != 1 {
		t.Fatal("no seen head")
	}
	_, err := bob.CheckSeen(seen[0])
	mustAlarm(t, err, dearpost.EvidenceSplitView, f.key.Public())

	// Heads of different epochs: the fork shows Bob a later head.
	fork.put(newPerson(t, "carl@example.org", f.now).next(t))
	f.tick()
	fork.close()
	carl := f.verifier()
	rec, p = fork.lookup("carl@example.org", 0)
	if _, err := carl.VerifyLookup("carl@example.org", rec, p); err != nil {
		t.Fatal(err)
	}
	need, err := carl.CheckSeen(seen[0])
	if err != nil || need == nil || need.From != 1 || need.To != 2 {
		t.Fatalf("need %+v, %v", need, err)
	}
	// The fork serves its own heads: they do not start at Alice's head.
	hr := fork.headRange(need.From, need.To)
	err = carl.CheckLink(seen[0], hr.Heads, hr.Last)
	mustAlarm(t, err, dearpost.EvidenceSplitView, f.key.Public())
	// If it serves the honest heads, its last head contradicts Carl's.
	hr = f.log.headRange(need.From, need.To)
	err = carl.CheckLink(seen[0], hr.Heads, hr.Last)
	mustAlarm(t, err, dearpost.EvidenceSplitView, f.key.Public())

	// An honest log links.
	dave := f.verifier()
	rec, p = f.log.lookup(anna.address, 0)
	if _, err := dave.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}
	need, err = dave.CheckSeen(seen[0])
	if err != nil || need == nil {
		t.Fatalf("need %+v, %v", need, err)
	}
	hr = f.log.headRange(need.From, need.To)
	if err := dave.CheckLink(seen[0], hr.Heads, hr.Last); err != nil {
		t.Fatalf("honest heads: %v", err)
	}
	// A seen head with a bad signature is ignored.
	bad := seen[0]
	bad.Epoch++
	if _, err := dave.CheckSeen(bad); !errors.Is(err, ErrIgnored) {
		t.Fatalf("bad seen head: %v", err)
	}
}

func TestLearnLog(t *testing.T) {
	f := newFixture(t)
	f.tick()
	v := f.verifier()
	need, err := v.CheckSeen(f.log.head().Seen())
	if err != nil || need == nil || !need.UnknownLog {
		t.Fatalf("need %+v, %v", need, err)
	}
	if err := v.LearnLog(f.log.name, dearpost.KTLogResponse{Descriptor: f.log.desc, Head: f.log.head()}); err != nil {
		t.Fatal(err)
	}
	if need, err := v.CheckSeen(f.log.head().Seen()); err != nil || need != nil {
		t.Fatalf("need %+v, %v", need, err)
	}
	// Another key for the same domain waits (section 5.1).
	k2, _ := dearpost.NewSigningKey()
	other := newTestLog(t, f.log.name, k2, &f.now)
	if err := v.LearnLog(f.log.name, dearpost.KTLogResponse{Descriptor: other.desc, Head: other.head()}); !errors.Is(err, ErrKeyWaits) {
		t.Fatalf("pin change accepted: %v", err)
	}
}

func TestWitnessPolicy(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	w1, _ := dearpost.NewSigningKey()
	w2, _ := dearpost.NewSigningKey()
	pol := WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w1.org": w1.Public(), "w2.org": w2.Public()}, Quorum: 2}
	v := f.verifier()
	v.Policy = func(string) Policy { return Policy{Witnesses: pol} }
	if _, err := v.VerifyLookup(anna.address, nil, nil); !errors.Is(err, ErrNoProof) {
		t.Fatal("required proof not enforced")
	}
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("head without cosignatures accepted: %v", err)
	}
	cp := p.Head.Head.Checkpoint()
	c1, _ := dearpost.Cosign(w1, "w1.org", cp)
	c2, _ := dearpost.Cosign(w2, "w2.org", cp)
	p.Head.Cosigs = []dearpost.Cosignature{c1, c1}
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("one witness twice accepted: %v", err)
	}
	p.Head.Cosigs = []dearpost.Cosignature{c1, {Witness: "w2.org", Sig: c1.Sig}}
	if _, err := v.VerifyLookup(anna.address, rec, p); err == nil {
		t.Fatal("forged cosignature accepted")
	}
	p.Head.Cosigs = []dearpost.Cosignature{c2, c1}
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("quorum: %v", err)
	}
}

func TestMonitor(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	v := f.verifier()
	known := map[string]bool{string(anna.dev.ID): true}
	owner := Owner{Address: anna.address, Identity: anna.identity.Public(), KnownDevice: func(id []byte) bool { return known[string(id)] }}

	ev, err := v.VerifyHistory(owner, 0, f.log.history(anna.address, 0))
	if err != nil || len(ev) != 0 {
		t.Fatalf("first check: %v %+v", err, ev)
	}
	f.tick()
	// A second device of Anna's.
	second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	known[string(second.ID)] = true
	f.log.put(anna.next(t, second.Cert))
	f.tick()
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address)))
	if err != nil || len(ev) != 1 || ev[0].Kind != EventDeviceAdded || ev[0].Alarm() {
		t.Fatalf("added device: %v %+v", err, ev)
	}

	// The office binds the address to its own identity key.
	evil := newPerson(t, anna.address, f.now)
	evil.version = anna.version
	bad := evil.next(t)
	f.log.put(bad)
	resp := f.log.history(anna.address, v.MonitorSince(anna.address))
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), resp)
	if err != nil {
		t.Fatal(err)
	}
	var alarms []Event
	for _, e := range ev {
		if e.Alarm() {
			alarms = append(alarms, e)
		}
	}
	// The new identity is an alarm at once; the unknown device waits for
	// the owner's devices to learn it.
	if len(alarms) != 1 || alarms[0].Kind != AlarmIdentityChanged || !hasEvent(ev, EventDeviceUnconfirmed) {
		t.Fatalf("events %+v", ev)
	}
	if err := VerifyEvidence(*alarms[0].Evidence, f.key.Public()); err != nil {
		t.Fatalf("pending evidence: %v", err)
	}
	// Once it is in the tree the evidence is a path.
	f.tick()
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address)))
	if err != nil || len(ev) != 0 {
		t.Fatalf("after the epoch: %v %+v", err, ev)
	}
	// Still unknown after the grace period: an alarm with evidence.
	f.now = f.now.Add(DeviceGrace)
	f.log.close()
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address)))
	if err != nil || len(ev) != 1 || ev[0].Kind != AlarmUnknownDevice {
		t.Fatalf("after the grace period: %v %+v", err, ev)
	}
	if err := VerifyEvidence(*ev[0].Evidence, f.key.Public()); err != nil {
		t.Fatalf("unknown device evidence: %v", err)
	}
	other := f.verifier()
	ev, err = other.VerifyHistory(owner, 0, f.log.history(anna.address, 0))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ev {
		if e.Kind == AlarmIdentityChanged {
			found = true
			if e.Evidence.First.Promise != nil {
				t.Fatal("version in the tree proved by a promise")
			}
			if err := VerifyEvidence(*e.Evidence, f.key.Public()); err != nil {
				t.Fatalf("tree evidence: %v", err)
			}
		}
	}
	if !found {
		t.Fatal("foreign version not reported")
	}

	// A history that hides a version does not verify.
	resp = f.log.history(anna.address, 0)
	resp.Versions = append(resp.Versions[:1], resp.Versions[2:]...)
	if _, err := f.verifier().VerifyHistory(owner, 0, resp); !errors.Is(err, ErrInvalid) {
		t.Fatalf("hidden version accepted: %v", err)
	}
}

func TestCheckUpdate(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 5; i++ {
		f.log.put(newPerson(t, "person-"+string(rune('a'+i))+"@example.org", f.now).next(t))
	}
	f.tick()
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	f.log.put(anna.next(t))
	f.tick()
	f.tick() // an epoch without changes
	key := f.key.Public()
	for e := uint64(1); e < f.log.open(); e++ {
		if err := CheckUpdate(f.log.heads[e-1].Head, key, f.log.upd[e], f.now); err != nil {
			t.Fatalf("epoch %d: %v", e, err)
		}
	}
	u := f.log.upd[3]
	if len(u.Changes) != 1 || u.Changes[0].Old == nil {
		t.Fatal("epoch 3 should update one leaf")
	}
	resign := func(u dearpost.KTUpdate) dearpost.KTUpdate {
		if err := u.Head.Sign(f.key); err != nil {
			t.Fatal(err)
		}
		return u
	}
	prev := f.log.heads[2].Head
	cases := map[string]func(u dearpost.KTUpdate) dearpost.KTUpdate{
		"skipped version": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			c := u.Changes[0]
			n := c.New
			n.Version++
			u.Changes = []dearpost.KTChange{{Index: c.Index, Old: c.Old, New: n}}
			return u
		},
		"history rewritten": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			c := u.Changes[0]
			n := c.New
			n.Prev = make([]byte, 32)
			u.Changes = []dearpost.KTChange{{Index: c.Index, Old: c.Old, New: n}}
			return u
		},
		"leaf replaced as new": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			c := u.Changes[0]
			n := c.New
			n.Prev = make([]byte, 32)
			u.Changes = []dearpost.KTChange{{Index: c.Index, New: n}}
			u.Head.Head.Size++
			return resign(u)
		},
		"wrong root": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			u.Head.Head.Root = make([]byte, 32)
			return resign(u)
		},
		"wrong size": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			u.Head.Head.Size++
			return resign(u)
		},
		"unsigned": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			u.Head.Head.Time++
			return u
		},
		"hidden change": func(u dearpost.KTUpdate) dearpost.KTUpdate {
			u.Changes = nil
			return u
		},
	}
	for name, mutate := range cases {
		if err := CheckUpdate(prev, key, mutate(f.log.upd[3]), f.now); !errors.Is(err, ErrRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A new leaf is version 1 (section 16.3): a log that lets an address
	// enter at version 2 is refused, though its path and roots agree.
	g := newFixture(t)
	bea := newPerson(t, "bea@example.org", g.now)
	bea.next(t)
	g.log.put(bea.next(t))
	g.tick()
	if err := CheckUpdate(g.log.heads[0].Head, g.key.Public(), g.log.upd[1], g.now); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "version 1") {
		t.Fatalf("new leaf above version 1: %v", err)
	}
	// A fork is caught by the chain: an update of epoch 3 does not follow
	// any other head of epoch 2.
	other := prev
	other.Time++
	if err := CheckUpdate(other, key, f.log.upd[3], f.now); !errors.Is(err, ErrRejected) {
		t.Fatalf("update after another head accepted: %v", err)
	}
}

func hasEvent(ev []Event, kind EventKind) bool {
	for _, e := range ev {
		if e.Kind == kind {
			return true
		}
	}
	return false
}
