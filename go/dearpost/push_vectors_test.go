package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestPushVectors checks testvectors/push-v0.1.json against this
// implementation.
func TestPushVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/push-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Gateway   map[string]string `json:"gateway"`
		PushToken map[string]string `json:"push_token"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := func(m map[string]string, key string) []byte {
		b, err := hex.DecodeString(m[key])
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v", key, err)
		}
		return b
	}
	sk, err := SigningKeyFromSeed(h(v.Gateway, "signing_seed"))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := PrekeyPairFromSeed(h(v.Gateway, "kem_seed"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kem.Public, h(v.Gateway, "kem_public")) {
		t.Fatal("KEM public key differs")
	}
	rawDesc := h(v.Gateway, "descriptor")
	var d PushGatewayDescriptor
	if err := Unmarshal(rawDesc, &d); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(d), rawDesc) {
		t.Fatal("descriptor does not re-encode to the same bytes")
	}
	signed, _ := d.SignedBytes()
	if !bytes.Equal(signed, h(v.Gateway, "descriptor_signed")) {
		t.Fatal("descriptor signed bytes differ")
	}
	if err := d.VerifyPinned(sk.Public(), time.Unix(int64(d.ValidUntil)-1, 0)); err != nil {
		t.Fatal(err)
	}
	domain := v.PushToken["office_domain"]
	if !bytes.Equal(PushTokenInfo(domain), h(v.PushToken, "info")) {
		t.Fatal("info string differs")
	}
	var sealed SealedPushToken
	if err := Unmarshal(h(v.PushToken, "sealed"), &sealed); err != nil {
		t.Fatal(err)
	}
	tok, err := OpenPushToken(kem.Seed, domain, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(tok), h(v.PushToken, "cbor")) {
		t.Fatal("opened token differs from the vector")
	}
}
