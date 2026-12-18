package dearpost

import (
	"bytes"
	"crypto/sha256"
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
	checkDeliveryVectors(t, v["delivery"], h("envelope", "cbor"))
}

// checkDeliveryVectors checks the deliveries of the vector envelope
// between post offices: each decodes and encodes again to its bytes, is
// its prefix followed by the envelope, and its prefix parses.
func checkDeliveryVectors(t *testing.T, v map[string]string, env []byte) {
	h := func(key string) []byte {
		b, err := hex.DecodeString(v[key])
		if err != nil || len(b) == 0 {
			t.Fatalf("delivery.%s: %v", key, err)
		}
		return b
	}
	sum := h("envelope_sha256")
	if got := sha256.Sum256(env); !bytes.Equal(got[:], sum) {
		t.Fatal("delivery names another hash than the envelope's")
	}
	for _, c := range []struct {
		name string
		meta []byte
	}{{"plain", nil}, {"with_meta", h("meta")}} {
		data, prefix := h(c.name), h(c.name+"_prefix")
		var d Delivery
		if err := Unmarshal(data, &d); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if d.From != v["from"] || !bytes.Equal(d.Meta, c.meta) || !bytes.Equal(d.SHA256, sum) || !bytes.Equal(MustMarshal(d.Envelope), env) {
			t.Fatalf("%s: fields differ", c.name)
		}
		if !bytes.Equal(MustMarshal(d), data) {
			t.Fatalf("%s: does not encode to the same bytes", c.name)
		}
		if !bytes.Equal(DeliveryPrefix(d.From, d.Meta, d.SHA256), prefix) || !bytes.Equal(append(append([]byte(nil), prefix...), env...), data) {
			t.Fatalf("%s: is not its prefix followed by the envelope", c.name)
		}
		from, meta, gotSum, n, err := ParseDeliveryPrefix(bytes.NewReader(data))
		if err != nil || from != v["from"] || !bytes.Equal(meta, c.meta) || !bytes.Equal(gotSum, sum) || n != len(prefix) {
			t.Fatalf("%s: prefix parses as %q %x %x %d %v", c.name, from, meta, gotSum, n, err)
		}
	}
}
