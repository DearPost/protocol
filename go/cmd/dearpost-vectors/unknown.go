package main

import (
	"crypto/sha256"
	"encoding/json"
	"os"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/fxamacker/cbor/v2"
)

// Signed objects with fields this version does not know (PROTOCOL.md,
// sections 3.2 and 17): testvectors/unknown-fields-v0.1.json. A later
// version adds fields; a reader of this version verifies every signature
// over the bytes as received and keeps them, never an encoding of its own.

type unknownVectors struct {
	Description string            `json:"description"`
	Keys        map[string]string `json:"keys"`
	Notes       map[string]string `json:"notes"`
	Valid       []unknownValid    `json:"valid"`
	Invalid     []unknownInvalid  `json:"invalid"`
}

// unknownValid is an object that a reader MUST accept.
type unknownValid struct {
	Name string `json:"name"`
	// Type is the object type of section 3.2.
	Type string `json:"type"`
	// Key names the key in "keys" whose public part verifies it.
	Key  string `json:"key"`
	CBOR string `json:"cbor"`
	// Signed is what the signature covers, or for a tree head what its
	// chain covers: built from CBOR without its "sig" entry.
	Signed string `json:"signed"`
	// Unknown are the fields that readers of this version do not know,
	// by their path in the object.
	Unknown []string `json:"unknown"`
	// RecordHash is the record hash of section 16.3, for a record.
	RecordHash string `json:"record_hash,omitempty"`
	// Chain is the chain value of section 16.5, for a tree head.
	Chain string `json:"chain,omitempty"`
}

// unknownInvalid is an object that a reader MUST refuse.
type unknownInvalid struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Key  string `json:"key"`
	CBOR string `json:"cbor"`
	// Error is "encoding" for bytes that are not deterministic CBOR
	// (refused before anything is read from them) or "signature".
	Error string `json:"error"`
	Why   string `json:"why"`
}

// fields returns the fields of the encoding of v by name.
func fields(v any) map[string]cbor.RawMessage {
	var m map[string]cbor.RawMessage
	must(dearpost.Unmarshal(dearpost.MustMarshal(v), &m))
	return m
}

// signFields signs m without "sig" as objectType, as a later version
// would, and returns the object with its signature and the signed bytes.
func signFields(k *dearpost.SigningKey, objectType string, m map[string]cbor.RawMessage) (obj, signed []byte) {
	delete(m, "sig")
	signed, err := dearpost.SignedBytes(objectType, m)
	must(err)
	sig, err := k.SignRaw(signed)
	must(err)
	m["sig"] = dearpost.MustMarshal(sig)
	return dearpost.MustMarshal(m), signed
}

func genUnknown() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	office, _ := dearpost.SigningKeyFromSeed(seed("b.test domain", 64))
	later := map[string]any{"limit": 3, "names": []string{"x", "y"}}
	v := unknownVectors{
		Description: "DearPost v0.1: signed objects with fields a reader does not know (PROTOCOL.md, sections 3.2 and 17). Byte strings are hex. A reader verifies every signature over the object as received, without its \"sig\" entry and with the count of its map one less, never over an encoding of what it decoded; it keeps and passes on the object as received. ML-DSA signatures are randomized: check them by verifying.",
		Keys: map[string]string{
			"bob_identity_seed":   hx(bob.identity.Seed()),
			"bob_identity":        hx(dearpost.MustMarshal(bob.identity.Public())),
			"alice_identity_seed": hx(alice.identity.Seed()),
			"alice_identity":      hx(dearpost.MustMarshal(alice.identity.Public())),
			"alice_device_seed":   hx(alice.device.Seed()),
			"alice_device":        hx(dearpost.MustMarshal(alice.device.Public())),
			"office_seed":         hx(office.Seed()),
			"office":              hx(dearpost.MustMarshal(office.Public())),
		},
		Notes: map[string]string{
			"device_certificate": "verify with the identity key inside it, which must equal keys.bob_identity",
			"address_record":     "its device certificate has a field of its own; record_hash = SHA-256(\"DearPost-v0.1:kt-record\" || 0x00 || cbor)",
			"signed_letter":      "the plain text inside an envelope; the sender certificate inside verifies with keys.alice_identity, the letter with its device key",
			"office_descriptor":  "valid_until is in the year 2100",
			"tree_head":          "chain = SHA-256(\"DearPost-v0.1:kt-chain\" || 0x00 || cbor)",
		},
	}

	// A device certificate with a field of a later version.
	cm := fields(bob.cert)
	cm["later_note"] = dearpost.MustMarshal("a field of a later version")
	certBytes, certSigned := signFields(bob.identity, dearpost.TypeDeviceCertificate, cm)
	v.Valid = append(v.Valid, unknownValid{Name: "device_certificate", Type: dearpost.TypeDeviceCertificate, Key: "bob_identity", CBOR: hx(certBytes), Signed: hx(certSigned), Unknown: []string{"later_note"}})

	// An address record with that certificate and a field of its own.
	rm := fields(bob.record)
	rm["devices"] = dearpost.MustMarshal([]cbor.RawMessage{certBytes})
	rm["later"] = dearpost.MustMarshal(later)
	recBytes, recSigned := signFields(bob.identity, dearpost.TypeAddressRecord, rm)
	v.Valid = append(v.Valid, unknownValid{Name: "address_record", Type: dearpost.TypeAddressRecord, Key: "bob_identity", CBOR: hx(recBytes), Signed: hx(recSigned), Unknown: []string{"later", "devices[0].later_note"}, RecordHash: hx(prefixHash("kt-record", recBytes))})

	// A signed letter with fields of a later version in the letter, in
	// the signed letter and in the sender's certificate.
	acm := fields(alice.cert)
	acm["later_note"] = dearpost.MustMarshal("a field of a later version")
	aliceCert, _ := signFields(alice.identity, dearpost.TypeDeviceCertificate, acm)
	lm := fields(dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: "Dear Bob,\nthis letter carries fields of a later version.", Photos: []dearpost.Photo{}})
	lm["later_mood"] = dearpost.MustMarshal("calm")
	sm := map[string]cbor.RawMessage{
		"letter":      dearpost.MustMarshal(lm),
		"sender_cert": aliceCert,
		"envelope_id": dearpost.MustMarshal(seed("unknown fields envelope", dearpost.EnvelopeIDSize)),
		"seen_heads":  dearpost.MustMarshal([]dearpost.SeenHead{}),
		"later":       dearpost.MustMarshal([]uint64{1, 2, 3}),
	}
	letterBytes, letterSigned := signFields(alice.device, dearpost.TypeSignedLetter, sm)
	v.Valid = append(v.Valid, unknownValid{Name: "signed_letter", Type: dearpost.TypeSignedLetter, Key: "alice_device", CBOR: hx(letterBytes), Signed: hx(letterSigned), Unknown: []string{"later", "letter.later_mood", "sender_cert.later_note"}})

	// An office descriptor with a field of a later version.
	dm := fields(dearpost.OfficeDescriptor{V: dearpost.Version, Domain: "b.test", API: "https://b.test", DomainKey: office.Public(), KT: true, KTLog: "b.test", VRFKey: seed("b.test vrf", 32), Registration: dearpost.RegistrationOpen, ValidUntil: 4102444800})
	dm["later"] = dearpost.MustMarshal(later)
	descBytes, descSigned := signFields(office, dearpost.TypeOfficeDescriptor, dm)
	v.Valid = append(v.Valid, unknownValid{Name: "office_descriptor", Type: dearpost.TypeOfficeDescriptor, Key: "office", CBOR: hx(descBytes), Signed: hx(descSigned), Unknown: []string{"later"}})

	// A tree head with a field of a later version: its chain covers it.
	hm := fields(dearpost.TreeHead{V: dearpost.Version, Log: "b.test", Epoch: 1, Time: created, Size: 1, Root: seed("root", 32), VRFKey: seed("b.test vrf", 32), Prev: seed("prev", 32)})
	hm["later"] = dearpost.MustMarshal(later)
	headBytes := dearpost.MustMarshal(hm)
	chainInput := append([]byte("DearPost-v"+dearpost.Version+":kt-chain\x00"), headBytes...)
	v.Valid = append(v.Valid, unknownValid{Name: "tree_head", Type: "kt-chain", CBOR: hx(headBytes), Signed: hx(chainInput), Unknown: []string{"later"}, Chain: hx(prefixHash("kt-chain", headBytes))})

	// What a reader MUST refuse.
	rm2 := copyFields(rm)
	rm2["later"] = dearpost.MustMarshal(map[string]any{"limit": 4, "names": []string{"x", "y"}})
	v.Invalid = append(v.Invalid, unknownInvalid{Name: "record_unknown_field_changed", Type: dearpost.TypeAddressRecord, Key: "bob_identity", CBOR: hx(dearpost.MustMarshal(rm2)), Error: "signature", Why: "a field this version does not know was changed after signing: the signature covers it"})
	rm3 := copyFields(rm)
	delete(rm3, "later")
	v.Invalid = append(v.Invalid, unknownInvalid{Name: "record_encoded_again", Type: dearpost.TypeAddressRecord, Key: "bob_identity", CBOR: hx(dearpost.MustMarshal(rm3)), Error: "signature", Why: "the record as a reader that drops unknown fields would encode it again, with the original signature: verifying a re-encoding fails"})
	v.Invalid = append(v.Invalid, unknownInvalid{Name: "record_keys_out_of_order", Type: dearpost.TypeAddressRecord, Key: "bob_identity", CBOR: hx(swapKey(recBytes, "address", "zddress")), Error: "encoding", Why: "map keys not in the bytewise order of their encodings"})
	sm2 := copyFields(sm)
	lm2 := copyFields(lm)
	lm2["later_mood"] = dearpost.MustMarshal("restless")
	sm2["letter"] = dearpost.MustMarshal(lm2)
	v.Invalid = append(v.Invalid, unknownInvalid{Name: "letter_unknown_field_changed", Type: dearpost.TypeSignedLetter, Key: "alice_device", CBOR: hx(dearpost.MustMarshal(sm2)), Error: "signature", Why: "a field of the letter this version does not know was changed after signing"})
	sm3 := copyFields(sm)
	lm3 := copyFields(lm)
	lm3["later_mood"] = []byte{0xf9, 0x3c, 0x00} // the half-precision float 1.0
	sm3["letter"] = dearpost.MustMarshal(lm3)
	floatBytes, _ := signFields(alice.device, dearpost.TypeSignedLetter, sm3)
	v.Invalid = append(v.Invalid, unknownInvalid{Name: "letter_with_float", Type: dearpost.TypeSignedLetter, Key: "alice_device", CBOR: hx(floatBytes), Error: "encoding", Why: "a floating-point number: objects use only integers, byte and text strings, arrays, maps, false, true and null, also in fields a reader does not know"})
	sm4 := copyFields(sm)
	sm4["later"] = []byte{0x18, 0x07} // 7 in two bytes
	longBytes, _ := signFields(alice.device, dearpost.TypeSignedLetter, sm4)
	v.Invalid = append(v.Invalid, unknownInvalid{Name: "letter_head_not_shortest", Type: dearpost.TypeSignedLetter, Key: "alice_device", CBOR: hx(longBytes), Error: "encoding", Why: "an integer not in its shortest form, in a field this version does not know"})

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}

func prefixHash(label string, b []byte) []byte {
	h := sha256.Sum256(append([]byte("DearPost-v"+dearpost.Version+":"+label+"\x00"), b...))
	return h[:]
}

func copyFields(m map[string]cbor.RawMessage) map[string]cbor.RawMessage {
	out := make(map[string]cbor.RawMessage, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// swapKey renames the first map key old to new in b, keeping its place.
func swapKey(b []byte, old, new string) []byte {
	o, n := dearpost.MustMarshal(old), dearpost.MustMarshal(new)
	for i := range b {
		if string(b[i:min(len(b), i+len(o))]) == string(o) {
			out := append([]byte(nil), b[:i]...)
			out = append(out, n...)
			return append(out, b[i+len(o):]...)
		}
	}
	panic("key not found")
}
