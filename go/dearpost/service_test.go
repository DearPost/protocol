package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

// TestServiceVectors checks testvectors/service-v0.1.json (section 5.4).
func TestServiceVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/service-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now        int64    `json:"now"`
		Names      []string `json:"names"`
		KeySeed    string   `json:"domain_key_seed"`
		Descriptor string   `json:"descriptor"`
		Signed     string   `json:"descriptor_signed"`
		Redirects  []struct {
			ServiceAddress string `json:"service_address"`
			Address, To    string
		}
		Letter, Envelope string
		Labels           []struct {
			WrittenTo string `json:"written_to"`
			Shown     string
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !slices.Equal(v.Names, ServiceNames) {
		t.Errorf("names %v", v.Names)
	}
	key, err := SigningKeyFromSeed(unhex(v.KeySeed))
	if err != nil {
		t.Fatal(err)
	}
	var d OfficeDescriptor
	if err := Unmarshal(unhex(v.Descriptor), &d); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(d), unhex(v.Descriptor)) {
		t.Error("the descriptor does not encode to the same bytes")
	}
	if b, _ := SignedBytesOf(TypeOfficeDescriptor, d); !bytes.Equal(b, unhex(v.Signed)) {
		t.Error("other signed bytes")
	}
	if err := d.Verify(time.Unix(v.Now, 0)); err != nil || !d.DomainKey.Equal(key.Public()) {
		t.Errorf("descriptor: %v", err)
	}
	changed := d
	changed.ServiceAddress = "mallory@b.test"
	if changed.Verify(time.Unix(v.Now, 0)) == nil {
		t.Error("the signature does not cover service_address")
	}
	if len(v.Redirects) < len(ServiceNames)+6 {
		t.Errorf("only %d redirects", len(v.Redirects))
	}
	for _, c := range v.Redirects {
		d.ServiceAddress = c.ServiceAddress
		if to, ok := d.ServiceAddressOf(c.Address); to != c.To || ok != (c.To != "") {
			t.Errorf("%s with %q: %q, want %q", c.Address, c.ServiceAddress, to, c.To)
		}
	}

	var l Letter
	if err := Unmarshal(unhex(v.Letter), &l); err != nil {
		t.Fatal(err)
	}
	get := loadBaseVectors(t)
	var env Envelope
	if err := Unmarshal(unhex(v.Envelope), &env); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(env, "bob@b.test", get("bob", "device_id"), func(id uint64) ([]byte, bool) { return get("bob", "prekey_seed"), id == 7 })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(opened.Signed.Letter), unhex(v.Letter)) || opened.Signed.Letter.ServiceAddress() != "abuse@b.test" {
		t.Errorf("letter %+v", opened.Signed.Letter)
	}
	for _, c := range v.Labels {
		l.WrittenTo = c.WrittenTo
		if got := l.ServiceAddress(); got != c.Shown {
			t.Errorf("written_to %q shows %q, want %q", c.WrittenTo, got, c.Shown)
		}
	}
}
