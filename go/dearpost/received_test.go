package dearpost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// fieldMap returns the fields of the encoding of v by name.
func fieldMap(v any) (map[string]cbor.RawMessage, error) {
	b, err := Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]cbor.RawMessage
	err = decMode.Unmarshal(b, &m)
	return m, err
}

// signFields signs the fields m, without "sig", as an object of type
// objectType, adds the signature and returns the encoding: an object as
// a newer version would make it.
func signFields(t *testing.T, k *SigningKey, objectType string, m map[string]cbor.RawMessage) []byte {
	t.Helper()
	delete(m, "sig")
	msg, err := SignedBytes(objectType, m)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.SignRaw(msg)
	if err != nil {
		t.Fatal(err)
	}
	m["sig"] = MustMarshal(sig)
	return MustMarshal(m)
}

func mustFields(t *testing.T, v any) map[string]cbor.RawMessage {
	t.Helper()
	m, err := fieldMap(v)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCheckDeterministic(t *testing.T) {
	good := []string{
		"a0",                 // {}
		"a2616101616202",     // {"a": 1, "b": 2}
		"a26161f5626161f6",   // {"a": true, "aa": null}
		"821818386f",         // [24, -112]
		"6449c3a96e",         // "Ién", UTF-8
		"40",                 // h''
		"a1616183f4f5f6",     // {"a": [false, true, null]}
		"1b0000000100000000", // 2^32
	}
	for _, h := range good {
		b, _ := hex.DecodeString(h)
		if err := CheckDeterministic(b); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	bad := map[string]string{
		"5800":               "byte string with a long length head",
		"1817":               "23 in two bytes",
		"190017":             "23 in three bytes",
		"1a0000ffff":         "65535 in five bytes",
		"1b00000000ffffffff": "2^32-1 in nine bytes",
		"a2616202616101":     "keys out of order",
		"a2616101616102":     "a key twice",
		"a26261610161620a":   "a longer key first",
		"9f01ff":             "indefinite array",
		"c11a00000001":       "tag",
		"f93c00":             "half float",
		"f7":                 "undefined",
		"f820":               "simple value 32",
		"62c328":             "invalid UTF-8",
		"0101":               "two items",
		"a1616182":           "cut short",
		"5a7fffffff":         "a length beyond the data",
		"bb7fffffffffffffff": "a map count beyond the data",
		"1c":                 "reserved additional information",
	}
	for h, why := range bad {
		b, _ := hex.DecodeString(h)
		if err := CheckDeterministic(b); !errors.Is(err, ErrNotDeterministic) {
			t.Errorf("%s (%s): %v", h, why, err)
		}
	}
	deep := bytes.Repeat([]byte{0x81}, maxNesting+1)
	if err := CheckDeterministic(append(deep, 0x00)); !errors.Is(err, ErrNotDeterministic) {
		t.Errorf("nested %d deep: %v", maxNesting+1, err)
	}
}

// A record and a device certificate from a newer version, with fields
// this version does not know, verify over the bytes their signers made,
// and keep those fields when they are encoded again, also inside a lookup
// answer. A change of a known field after decoding is not hidden behind
// the received bytes.
func TestRecordWithUnknownFields(t *testing.T) {
	now := time.Now()
	dev, err := NewDevice("yourname@b.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	cert := mustFields(t, dev.Cert)
	cert["later_note"] = MustMarshal("a field of a later version")
	certBytes := signFields(t, dev.Identity, TypeDeviceCertificate, cert)
	rec := mustFields(t, AddressRecord{Address: "yourname@b.test", Version: 1, IdentityKey: dev.Identity.Public(), Devices: []DeviceCertificate{}, Revoked: [][]byte{}})
	rec["devices"] = MustMarshal([]cbor.RawMessage{certBytes})
	rec["later"] = MustMarshal(map[string]any{"limit": 3, "names": []string{"x", "y"}})
	received := signFields(t, dev.Identity, TypeAddressRecord, rec)

	var r AddressRecord
	if err := Unmarshal(received, &r); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(); err != nil {
		t.Fatalf("a record with fields this version does not know: %v", err)
	}
	if len(r.Devices) != 1 || !bytes.Equal(r.Devices[0].DeviceID, dev.Cert.DeviceID) {
		t.Fatalf("devices: %+v", r.Devices)
	}
	if again := MustMarshal(r); !bytes.Equal(again, received) {
		t.Fatal("the record is not encoded as received")
	}
	type answer struct {
		Record AddressRecord `cbor:"record"`
	}
	var a answer
	if err := Unmarshal(MustMarshal(answer{r}), &a); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(a.Record), received) || a.Record.Verify() != nil {
		t.Fatal("inside an answer the record changed")
	}
	signed, err := SignedBytesOf(TypeAddressRecord, r)
	if err != nil || !bytes.Contains(signed, []byte("later")) {
		t.Fatalf("signed bytes leave out the unknown field: %v", err)
	}

	// A known field changed after decoding: the record is what it says
	// now, encoded as this version encodes it, and its signature fails.
	changed := r
	changed.Version = 2
	if changed.Verify() == nil {
		t.Fatal("a changed record verifies")
	}
	if bytes.Equal(MustMarshal(changed), received) {
		t.Fatal("a changed record is encoded as received")
	}
	changedDevice := r
	changedDevice.Devices = []DeviceCertificate{r.Devices[0]}
	changedDevice.Devices[0].Created++
	if changedDevice.Verify() == nil {
		t.Fatal("a record with a changed device verifies")
	}
	// Signing again makes it an object of this version.
	if err := changed.Sign(dev.Identity); err != nil {
		t.Fatal(err)
	}
	if err := changed.Verify(); err != nil {
		t.Fatalf("a record signed again: %v", err)
	}
	// The device certificate, unchanged, keeps its own field.
	if !bytes.Contains(MustMarshal(changed), []byte("later_note")) {
		t.Fatal("a record signed again drops a field of its device certificate")
	}
	if bytes.Contains(MustMarshal(changed), []byte("names")) {
		t.Fatal("a record signed again keeps a field it did not sign")
	}

	// The unknown field is covered by the signature.
	rec["later"] = MustMarshal(map[string]any{"limit": 4, "names": []string{"x", "y"}})
	var forged AddressRecord
	if err := Unmarshal(MustMarshal(rec), &forged); err != nil {
		t.Fatal(err)
	}
	if forged.Verify() == nil {
		t.Fatal("a changed unknown field verifies")
	}
	// Bytes that are not deterministic are refused before anything else.
	swapped := bytes.Replace(received, MustMarshal("address"), MustMarshal("zddress"), 1)
	if err := Unmarshal(swapped, &forged); !errors.Is(err, ErrNotDeterministic) {
		t.Fatalf("a record with keys out of order: %v", err)
	}
}

// A letter from a newer version, with fields this version does not know
// in the letter, the signed letter and the sender's certificate, opens and
// verifies, and its bytes are kept as the sender signed them.
func TestLetterWithUnknownFields(t *testing.T) {
	p := setup(t)
	cert := mustFields(t, p.alice.Cert)
	cert["later_note"] = MustMarshal("a field of a later version")
	certBytes := signFields(t, p.alice.Identity, TypeDeviceCertificate, cert)
	letter := mustFields(t, Letter{V: Version, Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Written: 1, Body: "Hello, Bob", Photos: []Photo{}})
	letter["later_mood"] = MustMarshal("calm")
	letter["example.org:paper"] = MustMarshal("an extension of somebody else")
	envelopeID := RandomBytes(EnvelopeIDSize)
	signed := map[string]cbor.RawMessage{
		"letter":      MustMarshal(letter),
		"sender_cert": certBytes,
		"envelope_id": MustMarshal(envelopeID),
		"seen_heads":  MustMarshal([]SeenHead{}),
		"later":       MustMarshal([]uint64{1, 2, 3}),
	}
	plaintext := signFields(t, p.alice.Key, TypeSignedLetter, signed)
	// The one-time prekeys open the first envelope; the others are sealed
	// to the last-resort prekeys, which opening does not use up.
	prekeys := p.bobPrekeys
	seal := func(plaintext []byte) Envelope {
		t.Helper()
		env, err := sealContent(EnvelopeKindLetter, plaintext, envelopeID, p.bobRecord, prekeys, time.Now())
		prekeys = p.bobLastResort
		if err != nil {
			t.Fatal(err)
		}
		return env
	}

	got, err := p.bob.Open(seal(plaintext))
	if err != nil {
		t.Fatalf("a letter with fields this version does not know: %v", err)
	}
	if got.Letter.Body != "Hello, Bob" || !got.SenderCert.IdentityKey.Equal(p.alice.Identity.Public()) {
		t.Fatalf("letter: %+v", got.Letter)
	}
	if !bytes.Equal(got.Bytes(), plaintext) || !bytes.Equal(MustMarshal(got), plaintext) {
		t.Fatal("the letter is not kept as the sender signed it")
	}
	if got.Bytes() == nil || (SignedLetter{}).Bytes() != nil {
		t.Fatal("Bytes")
	}
	again, err := SignedBytesOf(TypeSignedLetter, got)
	if err != nil || !bytes.Contains(again, []byte("later_mood")) {
		t.Fatalf("signed bytes: %v", err)
	}

	// An unknown field changed after signing is refused.
	letter["later_mood"] = MustMarshal("restless")
	signed["letter"] = MustMarshal(letter)
	if _, err := p.bobMac.Open(seal(MustMarshal(signed))); err == nil {
		t.Fatal("a letter whose unknown field changed after signing opens")
	}
	// And so is a plaintext that is not deterministic CBOR.
	letter["later_mood"] = MustMarshal("calm")
	signed["letter"] = MustMarshal(letter)
	reordered := bytes.Replace(MustMarshal(signed), MustMarshal("envelope_id"), MustMarshal("znvelope_id"), 1)
	if _, err := p.bobMac.Open(seal(reordered)); !errors.Is(err, ErrNotDeterministic) {
		t.Fatalf("a letter out of deterministic encoding: %v", err)
	}
}

// Other signed objects of a later version verify over their bytes too.
func TestSignedObjectsWithUnknownFields(t *testing.T) {
	now := time.Now()
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	later := MustMarshal("a field of a later version")

	pk, err := PrekeyPairFromSeed(RandomBytes(KEMSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pm := mustFields(t, Prekey{DeviceID: RandomBytes(DeviceIDSize), PrekeyID: 1, Kind: PrekeyOneTime, Public: pk.Public})
	pm["later"] = later
	var prekey Prekey
	if err := Unmarshal(signFields(t, k, TypePrekey, pm), &prekey); err != nil {
		t.Fatal(err)
	}
	if err := prekey.Verify(k.Public()); err != nil {
		t.Fatalf("prekey: %v", err)
	}

	mm := mustFields(t, MovePointer{Address: "yourname@a.test", To: "yourname@b.test", Issued: uint64(now.Unix())})
	mm["later"] = later
	var move MovePointer
	if err := Unmarshal(signFields(t, k, TypeMovePointer, mm), &move); err != nil {
		t.Fatal(err)
	}
	if err := move.Verify(k.Public()); err != nil {
		t.Fatalf("move pointer: %v", err)
	}

	dm := mustFields(t, OfficeDescriptor{V: Version, Domain: "b.test", API: "https://b.test", DomainKey: k.Public(), KT: true, Registration: RegistrationOpen, ValidUntil: uint64(now.Add(time.Hour).Unix())})
	dm["later"] = later
	var desc OfficeDescriptor
	if err := Unmarshal(signFields(t, k, TypeOfficeDescriptor, dm), &desc); err != nil {
		t.Fatal(err)
	}
	if err := desc.Verify(now); err != nil {
		t.Fatalf("descriptor: %v", err)
	}

	hm := mustFields(t, TreeHead{V: Version, Log: "b.test", Root: make([]byte, 32), VRFKey: make([]byte, 32), Prev: make([]byte, 32)})
	hm["later"] = later
	headBytes := MustMarshal(hm)
	var head TreeHead
	if err := Unmarshal(headBytes, &head); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(head.Chain(), chainOf(headBytes)) {
		t.Fatal("the chain of a head with a field this version does not know is not over its bytes")
	}
	head.Size = 1
	if bytes.Equal(head.Chain(), chainOf(headBytes)) {
		t.Fatal("the chain of a changed head is over the bytes it was decoded from")
	}
}

// chainOf is the chain value of a head encoded as head (section 16.5).
func chainOf(head []byte) []byte {
	h := sha256.Sum256(append([]byte("DearPost-v"+Version+":kt-chain\x00"), head...))
	return h[:]
}
