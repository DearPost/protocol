package devicesync

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

func fuzzSeeds(f *testing.F, items bool) {
	r := rand.New(rand.NewPCG(11, 12))
	for range 40 {
		s := randState(r)
		if items {
			for _, it := range EncodeItems(s) {
				f.Add(it)
			}
		} else {
			f.Add(EncodeState(s))
		}
	}
}

// checkDecoded holds for every state that decodes: it has one encoding,
// merges with itself to itself, and its view keeps every invariant.
func checkDecoded(t *testing.T, s *State) {
	if !Equal(Join(s, s), s) {
		t.Fatal("join with itself changed the state")
	}
	if bad := CheckInvariants(s, nil); len(bad) > 0 {
		t.Fatalf("invariants: %v", bad)
	}
	var hide EnvelopeID
	for id := range s.Letters {
		hide = id
		break
	}
	if bad := CheckInvariants(s, func(id EnvelopeID) bool { return id != hide }); len(bad) > 0 {
		t.Fatalf("invariants with a hidden letter: %v", bad)
	}
}

func FuzzDecodeState(f *testing.F) {
	fuzzSeeds(f, false)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := DecodeState(data)
		if err != nil {
			return
		}
		if !bytes.Equal(EncodeState(s), data) {
			t.Fatal("decoded state encodes differently")
		}
		checkDecoded(t, s)
	})
}

func FuzzDecodeItem(f *testing.F) {
	fuzzSeeds(f, true)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := DecodeItem(data)
		if err != nil {
			return
		}
		if its := EncodeItems(s); len(its) != 1 || !bytes.Equal(its[0], data) {
			t.Fatal("decoded item encodes differently")
		}
		checkDecoded(t, s)
	})
}
