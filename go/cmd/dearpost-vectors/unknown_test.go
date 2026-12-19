package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// TestUnknownFieldVectors reloads testvectors/unknown-fields-v0.1.json:
// every valid object verifies over its bytes as received, encodes again to
// them and has the signed bytes, record hash and chain of the file; every
// invalid one is refused for the stated reason.
func TestUnknownFieldVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testvectors", "unknown-fields-v0.1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v unknownVectors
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
	key := func(name string) dearpost.HybridPublicKey {
		t.Helper()
		var k dearpost.HybridPublicKey
		if err := dearpost.Unmarshal(un(v.Keys[name]), &k); err != nil {
			t.Fatalf("key %s: %v", name, err)
		}
		return k
	}
	// check decodes an object of the vectors and verifies it.
	check := func(typ, keyName string, b []byte) (obj any, err error) {
		switch typ {
		case dearpost.TypeDeviceCertificate:
			var c dearpost.DeviceCertificate
			if err := dearpost.Unmarshal(b, &c); err != nil {
				return nil, err
			}
			if !c.IdentityKey.Equal(key(keyName)) {
				t.Fatal("certificate of another identity")
			}
			return c, c.Verify()
		case dearpost.TypeAddressRecord:
			var r dearpost.AddressRecord
			if err := dearpost.Unmarshal(b, &r); err != nil {
				return nil, err
			}
			if !r.IdentityKey.Equal(key(keyName)) {
				t.Fatal("record of another identity")
			}
			return r, r.Verify()
		case dearpost.TypeSignedLetter:
			var s dearpost.SignedLetter
			if err := dearpost.Unmarshal(b, &s); err != nil {
				return nil, err
			}
			if !s.SenderCert.DeviceKey.Equal(key(keyName)) {
				t.Fatal("letter of another device")
			}
			if err := s.SenderCert.Verify(); err != nil {
				return s, err
			}
			msg, err := dearpost.SignedBytesOf(dearpost.TypeSignedLetter, s)
			if err != nil {
				return s, err
			}
			return s, s.SenderCert.DeviceKey.VerifyRaw(msg, s.Sig)
		case dearpost.TypeOfficeDescriptor:
			var d dearpost.OfficeDescriptor
			if err := dearpost.Unmarshal(b, &d); err != nil {
				return nil, err
			}
			if !d.DomainKey.Equal(key(keyName)) {
				t.Fatal("descriptor of another key")
			}
			return d, d.Verify(time.Unix(created, 0))
		case "kt-chain":
			var h dearpost.TreeHead
			return h, dearpost.Unmarshal(b, &h)
		}
		t.Fatalf("type %s", typ)
		return nil, nil
	}
	if len(v.Valid) != 5 || len(v.Invalid) != 6 {
		t.Fatalf("%d valid and %d invalid vectors", len(v.Valid), len(v.Invalid))
	}
	for _, c := range v.Valid {
		b := un(c.CBOR)
		obj, err := check(c.Type, c.Key, b)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if again := dearpost.MustMarshal(obj); !bytes.Equal(again, b) {
			t.Fatalf("%s: not encoded again as received", c.Name)
		}
		for _, f := range c.Unknown {
			name := f[bytes.LastIndexByte([]byte(f), '.')+1:]
			if !bytes.Contains(b, dearpost.MustMarshal(name)) || !bytes.Contains(un(c.Signed), dearpost.MustMarshal(name)) {
				t.Fatalf("%s: field %s missing", c.Name, f)
			}
		}
		switch o := obj.(type) {
		case dearpost.TreeHead:
			if hx(o.Chain()) != c.Chain || hx(prefixHash("kt-chain", b)) != c.Chain || !bytes.Equal(un(c.Signed), append([]byte("DearPost-v0.1:kt-chain\x00"), b...)) {
				t.Fatalf("%s: chain", c.Name)
			}
		default:
			signed, err := dearpost.SignedBytesOf(c.Type, obj)
			if err != nil || !bytes.Equal(signed, un(c.Signed)) {
				t.Fatalf("%s: signed bytes: %v", c.Name, err)
			}
		}
		if r, ok := obj.(dearpost.AddressRecord); ok {
			if h := kt.RecordHash(r); hx(h[:]) != c.RecordHash {
				t.Fatalf("%s: record hash", c.Name)
			}
		}
	}
	for _, c := range v.Invalid {
		_, err := check(c.Type, c.Key, un(c.CBOR))
		switch c.Error {
		case "encoding":
			if !errors.Is(err, dearpost.ErrNotDeterministic) {
				t.Fatalf("%s: %v", c.Name, err)
			}
		case "signature":
			if err == nil || errors.Is(err, dearpost.ErrNotDeterministic) {
				t.Fatalf("%s: %v", c.Name, err)
			}
		default:
			t.Fatalf("%s: error %q", c.Name, c.Error)
		}
	}
}
