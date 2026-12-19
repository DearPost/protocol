package dearpost

import (
	"math"
	"testing"
)

// Epochs stop at 2^63 - 1, so that clients with signed 64-bit integers
// hold every epoch: a head, a seen head or a promise of a later epoch does
// not verify, whoever signed it (section 16.5).
func TestEpochsStopBelow2To63(t *testing.T) {
	key, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		epoch uint64
		ok    bool
	}{{0, true}, {MaxKTEpoch, true}, {MaxKTEpoch + 1, false}, {math.MaxUint64, false}} {
		h := SignedHead{Head: TreeHead{V: Version, Log: "a.test", Epoch: c.epoch, Time: 1, Root: make([]byte, KTHashSize),
			VRFKey: make([]byte, KTVRFKeySize), Prev: make([]byte, KTHashSize)}, Cosigs: []Cosignature{}}
		if err := h.Sign(key); err != nil {
			t.Fatal(err)
		}
		if err := h.Verify(key.Public()); (err == nil) != c.ok {
			t.Errorf("head of epoch %d: %v", c.epoch, err)
		}
		if err := h.Seen().Verify(key.Public()); (err == nil) != c.ok {
			t.Errorf("seen head of epoch %d: %v", c.epoch, err)
		}
		pb := PendingBinding{Log: "a.test", Index: make([]byte, KTHashSize), Version: 1, History: make([]byte, KTHashSize), Epoch: c.epoch}
		if err := pb.Sign(key); err != nil {
			t.Fatal(err)
		}
		if err := pb.Verify(key.Public()); (err == nil) != c.ok {
			t.Errorf("promise of epoch %d: %v", c.epoch, err)
		}
	}
}
