package dearpost

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestVectors checks that the published test vectors still match this
// implementation byte for byte.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]map[string]string
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	v = map[string]map[string]string{}
	for k, m := range top {
		var sec map[string]string
		if json.Unmarshal(m, &sec) == nil {
			v[k] = sec
		}
	}
	h := func(sec, key string) []byte {
		b, err := hex.DecodeString(v[sec][key])
		if err != nil || len(b) == 0 {
			t.Fatalf("%s.%s: %v", sec, key, err)
		}
		return b
	}
	id, _ := SigningKeyFromSeed(h("bob", "identity_seed"))
	if hex.EncodeToString(MustMarshal(id.Public())) != v["bob"]["identity_public_cbor"] {
		t.Fatal("identity public key differs")
	}
	pair, _ := PrekeyPairFromSeed(h("bob", "prekey_seed"))
	if hex.EncodeToString(pair.Public) != v["bob"]["prekey_public"] {
		t.Fatal("prekey public key differs")
	}
	var rec AddressRecord
	if err := Unmarshal(h("bob", "address_record"), &rec); err != nil {
		t.Fatal(err)
	}
	if err := rec.Verify(); err != nil {
		t.Fatal(err)
	}
	signed, _ := SignedBytesOf(TypeAddressRecord, rec)
	if hex.EncodeToString(signed) != v["bob"]["address_record_signed"] {
		t.Fatal("record signed bytes differ")
	}
	var env Envelope
	if err := Unmarshal(h("envelope", "cbor"), &env); err != nil {
		t.Fatal(err)
	}
	seeds := map[uint64][]byte{7: h("bob", "prekey_seed")}
	opened, err := Open(env, v["bob"]["address"], h("bob", "device_id"), func(id uint64) ([]byte, bool) { s, ok := seeds[id]; return s, ok })
	if err != nil {
		t.Fatal(err)
	}
	if opened.Signed.Letter.Body != v["letter"]["body"] {
		t.Fatal("letter body differs")
	}
}
