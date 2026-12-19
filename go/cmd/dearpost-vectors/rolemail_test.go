package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// TestRoleMailVectors reloads testvectors/rolemail-v0.1.json and checks it
// as its README section asks of every implementation.
func TestRoleMailVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testvectors", "rolemail-v0.1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now               int64             `json:"now"`
		DomainKeySeed     string            `json:"domain_key_seed"`
		Descriptor        string            `json:"descriptor"`
		DescriptorSigned  string            `json:"descriptor_signed"`
		BobLastResortSeed string            `json:"bob_last_resort_seed"`
		ClaimRequest      string            `json:"claim_request"`
		IDKey             string            `json:"id_key"`
		Message           string            `json:"message"`
		EnvelopeID        string            `json:"envelope_id"`
		Object            string            `json:"object"`
		ObjectSigned      string            `json:"object_signed"`
		Envelope          string            `json:"envelope"`
		Delivery          string            `json:"delivery"`
		Bad               map[string]string `json:"bad"`
		Description       string            `json:"description"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	un := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	same := func(name string, data []byte, obj any) {
		t.Helper()
		if err := dearpost.Unmarshal(data, obj); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if again := dearpost.MustMarshal(obj); !bytes.Equal(again, data) {
			t.Fatalf("%s does not encode to the same bytes", name)
		}
	}
	key, err := dearpost.SigningKeyFromSeed(un(v.DomainKeySeed))
	if err != nil {
		t.Fatal(err)
	}
	var d dearpost.OfficeDescriptor
	same("descriptor", un(v.Descriptor), &d)
	if err := d.Verify(time.Unix(v.Now, 0)); err != nil || !bytes.Equal(dearpost.MustMarshal(d.DomainKey), dearpost.MustMarshal(key.Public())) {
		t.Fatalf("descriptor: %v", err)
	}
	if !bytes.Equal(signedBytes(dearpost.TypeOfficeDescriptor, d), un(v.DescriptorSigned)) {
		t.Fatal("descriptor signed bytes")
	}
	var claim dearpost.ClaimRequest
	same("claim_request", un(v.ClaimRequest), &claim)
	if !claim.OldEmail || claim.From != "abuse@a.test" {
		t.Fatalf("claim %+v", claim)
	}
	var env dearpost.Envelope
	same("envelope", un(v.Envelope), &env)
	bob := makeParty(recipient, "bob")
	seed := un(v.BobLastResortSeed)
	opened, err := dearpost.OpenOldEmailWith(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { return seed, id == 8 },
		func(m dearpost.OldEmail) ([]dearpost.HybridPublicKey, error) {
			if to, ok := d.ServiceAddressOf(m.WrittenTo); !ok || to != m.To || m.Office != d.Domain {
				t.Fatalf("not the service address of %s: %+v", d.Domain, m)
			}
			return []dearpost.HybridPublicKey{d.DomainKey}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	m := opened.Mail
	if !bytes.Equal(dearpost.MustMarshal(m), un(v.Object)) || !bytes.Equal(signedBytes(dearpost.TypeOldEmail, m), un(v.ObjectSigned)) ||
		!bytes.Equal(m.Message, un(v.Message)) || !bytes.Equal(m.EnvelopeID, un(v.EnvelopeID)) || m.WrittenTo != "abuse@a.test" {
		t.Fatalf("object %+v", m)
	}
	if id := dearpost.ReferenceOldEmailID(un(v.IDKey), recipient, m.MailFrom, m.Message); !bytes.Equal(id, m.EnvelopeID) {
		t.Fatal("envelope id")
	}
	if _, err := dearpost.OpenOldEmail(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { return seed, id == 8 }, d.DomainKey); err == nil {
		t.Fatal("forwarded role mail opened as the own post office's")
	}
	// A post office reads the delivery as a stream, kind included.
	delivery := un(v.Delivery)
	var dl dearpost.Delivery
	same("delivery", delivery, &dl)
	r := bytes.NewReader(delivery)
	from, meta, sum, _, err := dearpost.ParseDeliveryPrefix(r)
	if err != nil || from != "abuse@a.test" || meta != nil || !bytes.Equal(sum, dl.SHA256) {
		t.Fatalf("prefix %q %x %v", from, meta, err)
	}
	info, err := dearpost.ReadEnvelope(r, int64(r.Len()), io.Discard, nil)
	if err != nil || info.Kind != dearpost.EnvelopeKindOldEmail || info.To != recipient || info.CheckShape() != nil {
		t.Fatalf("%+v %v", info, err)
	}
	for why, h := range v.Bad {
		var b dearpost.OldEmail
		if err := dearpost.Unmarshal(un(h), &b); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		if b.CheckShape() == nil {
			t.Errorf("%s: accepted", why)
		}
	}
}
