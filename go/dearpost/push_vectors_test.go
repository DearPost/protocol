package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
		Notice    map[string]string `json:"push_token_notice"`
		Signal    map[string]string `json:"signal"`
		Device    map[string]string `json:"device_item"`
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
	for name, m := range map[string]map[string]string{"without notice": v.PushToken, "with notice": v.Notice} {
		var sealed SealedPushToken
		if err := Unmarshal(h(m, "sealed"), &sealed); err != nil {
			t.Fatal(err)
		}
		tok, err := OpenPushToken(kem.Seed, m["office_domain"], sealed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(MustMarshal(tok), h(m, "cbor")) {
			t.Fatalf("%s: the opened token differs from the vector", name)
		}
		if tok.Notice != (name == "with notice") {
			t.Fatalf("%s: notice is %v", name, tok.Notice)
		}
	}
	for name, notice := range map[string]string{"ordinary": "", "letters": NoticeLetters, "security": NoticeSecurity} {
		raw := h(v.Signal, name)
		var r SignalRequest
		if err := Unmarshal(raw, &r); err != nil || r.Notice != notice || len(r.Handles) != 1 {
			t.Fatalf("signal %s: %+v, %v", name, r, err)
		}
		if !bytes.Equal(MustMarshal(r), raw) {
			t.Fatalf("signal %s does not encode to the same bytes", name)
		}
		// A gateway of an earlier version knows only the handles.
		var old struct {
			Handles [][]byte `cbor:"handles"`
		}
		if err := Unmarshal(raw, &old); err != nil || len(old.Handles) != 1 {
			t.Fatalf("signal %s at an earlier gateway: %+v, %v", name, old, err)
		}
	}

	rawItem := h(v.Device, "cbor")
	var it InboxItem
	if err := Unmarshal(rawItem, &it); err != nil || it.Kind != ItemDevice || it.Device == nil || fmt.Sprint(it.Device.Version) != v.Device["version"] || !bytes.Equal(it.ID(), h(v.Device, "id")) {
		t.Fatalf("device item %+v: %v", it, err)
	}
	if !bytes.Equal(MustMarshal(it), rawItem) || it.SizeHint() < len(rawItem) || it.Listed() {
		t.Fatalf("device item: %x, hint %d", MustMarshal(it), it.SizeHint())
	}
}
