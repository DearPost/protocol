package devicesync

import (
	"math/rand/v2"
	"testing"
)

func trials(t *testing.T, normal, short int) int {
	if testing.Short() {
		return short
	}
	return normal
}

// The merge is a join-semilattice on canonical states.
func TestJoinIsASemilattice(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range trials(t, 20000, 2000) {
		a, b, c := randState(r), randState(r), randState(r)
		ab, ba := Join(a, b), Join(b, a)
		if !Equal(ab, ba) {
			t.Fatalf("trial %d: not commutative", i)
		}
		if !Equal(Join(ab, c), Join(a, Join(b, c))) {
			t.Fatalf("trial %d: not associative", i)
		}
		if !Equal(Join(a, a), a) {
			t.Fatalf("trial %d: not idempotent", i)
		}
		if !Equal(Join(a, ab), ab) {
			t.Fatalf("trial %d: not absorbing", i)
		}
	}
}

// Every canonical state decodes to itself, item by item and whole.
func TestEncodingRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for i := range trials(t, 5000, 500) {
		s := randState(r)
		data := EncodeState(s)
		back, err := DecodeState(data)
		if err != nil {
			t.Fatalf("trial %d: %v", i, err)
		}
		if !Equal(back, s) {
			t.Fatalf("trial %d: round trip changed the state", i)
		}
		joined := NewState()
		for _, it := range EncodeItems(s) {
			one, err := DecodeItem(it)
			if err != nil {
				t.Fatalf("trial %d: item: %v", i, err)
			}
			joined = Join(joined, one)
		}
		if !Equal(joined, s) {
			t.Fatalf("trial %d: items do not add up to the state", i)
		}
	}
}

// The safety invariants hold for every state, not only reachable ones.
func TestInvariantsOnRandomStates(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	for i := range trials(t, 5000, 500) {
		a, b := randState(r), randState(r)
		for _, s := range []*State{a, b, Join(a, b)} {
			if bad := CheckInvariants(s, nil); len(bad) > 0 {
				t.Fatalf("trial %d: %v", i, bad)
			}
			hidden := pick(r, poolEnv)
			if bad := CheckInvariants(s, func(id EnvelopeID) bool { return id != hidden }); len(bad) > 0 {
				t.Fatalf("trial %d (hidden letter): %v", i, bad)
			}
		}
	}
}

// A device never issues a stamp that other devices would reject, even
// after merging the latest stamp there can be.
func TestStampSaturates(t *testing.T) {
	r := NewReplica()
	r.Rename(MaxStamp, vX, "Last")
	r.Rename(MaxStamp, vX, "After")
	if r.HLC != MaxStamp {
		t.Fatalf("clock %d", r.HLC)
	}
	if _, err := DecodeState(EncodeState(r.State)); err != nil {
		t.Fatal(err)
	}
}

// A letter whose head a device never had waits for that device's delivery
// hour, even when the device already had a mark of it.
func TestSyncHoldsALetterKnownOnlyByAMark(t *testing.T) {
	a, b := NewReplica(), NewReplica()
	id := vEnv("L1")
	a.ReceiveLetter(VectorTime, id, parsedHead(vHead(TypeReturned, vOwn, "", "", "L1")))
	b.MarkMayHaveArrived(VectorTime+1, id)
	b.SyncFrom(a.State)
	if _, ok := b.View().Letter(id); ok {
		t.Fatal("letter shown before the delivery hour")
	}
	b.Deliver(0, afterEveryLetter)
	if l, ok := b.View().Letter(id); !ok || !l.MayHaveArrived || l.Section != SectionReturned {
		t.Fatalf("after the delivery hour: %+v %v", l, ok)
	}
}
