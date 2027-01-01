package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// TestDirectoryVectors reloads testvectors/directory-v0.1.json and checks
// every vector against the reference implementation.
func TestDirectoryVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testvectors", "directory-v0.1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v dirVectors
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
	key := func(k dirKey) dearpost.HybridPublicKey {
		t.Helper()
		sk, err := dearpost.SigningKeyFromSeed(un(k.Seed))
		if err != nil {
			t.Fatal(err)
		}
		if cborHex(sk.Public()) != k.Public || hx(sk.Public().Fingerprint()) != k.Fingerprint {
			t.Fatalf("%s: public key or fingerprint does not derive from its seed", k.Name)
		}
		return sk.Public()
	}
	var shipped []dearpost.HybridPublicKey
	names := map[string]string{} // fingerprint -> name
	for _, k := range v.Keys.Directory {
		p := key(k)
		if k.Line != k.Name+" "+dearpost.B64(dearpost.MustMarshal(p)) {
			t.Fatalf("%s: key line", k.Name)
		}
		shipped = append(shipped, p)
		names[k.Fingerprint] = k.Name
	}
	key(v.Keys.Unlisted)
	for _, k := range append(v.Keys.Offices, v.Keys.Witnesses...) {
		key(k)
	}
	if len(shipped) != 3 {
		t.Fatal("three directory keys")
	}
	now := time.Unix(int64(v.CheckTime), 0)

	t.Run("directory", func(t *testing.T) {
		data := un(v.Directory.CBOR)
		d, err := dearpost.ParseDirectory(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(d.VerifySignatures(shipped), d.CheckTime(now)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(d.SignedBytes(), un(v.Directory.Signed)) || d.Issued != v.Directory.Issued || d.ValidUntil != v.Directory.ValidUntil {
			t.Fatal("signed bytes or times")
		}
		var signers []string
		for _, i := range d.Signers(shipped) {
			signers = append(signers, v.Keys.Directory[i].Name)
		}
		if !slices.Equal(signers, v.Directory.Signers) {
			t.Fatalf("signers %v", signers)
		}
		for _, s := range d.Sigs {
			if _, ok := names[hx(s.Key)]; !ok {
				t.Fatal("a signature of an unknown key")
			}
		}
		if len(d.Offices) != len(v.Directory.Offices) {
			t.Fatal("offices")
		}
		for i, o := range d.Offices {
			want := v.Directory.Offices[i]
			got := dirOfficeVec{Domain: o.Domains[0], Quorum: kt.Majority(len(o.Witnesses))}
			if got != want {
				t.Errorf("office %s: %+v, want %+v", o.Domains[0], got, want)
			}
		}
	})

	t.Run("confirmation", func(t *testing.T) {
		d, err := dearpost.ParseDirectory(un(v.Directory.CBOR))
		if err != nil {
			t.Fatal(err)
		}
		var c dearpost.DirectoryConfirmation
		if err := dearpost.Unmarshal(un(v.Confirmation.CBOR), &c); err != nil {
			t.Fatal(err)
		}
		if hx(d.Digest()) != v.Confirmation.Digest || c.Time != v.Confirmation.Time || len(d.Confirmed(c)) != 1 {
			t.Fatal("the confirmation does not count")
		}
		by, ok := d.Confirmer(c.Key)
		if !ok || by.Domain != "a.test" || by.Key.VerifyRaw(un(v.Confirmation.Signed), c.Sig) != nil {
			t.Fatal("the signed bytes of the confirmation")
		}
	})

	t.Run("cases", func(t *testing.T) {
		if len(v.Cases) == 0 {
			t.Fatal("no cases")
		}
		for _, c := range v.Cases {
			var held *dearpost.ConfirmedDirectory
			if c.Held != "" {
				if held, err = dearpost.ParseConfirmedDirectory(un(c.Held)); err != nil {
					t.Fatal(c.Name, err)
				}
			}
			got, err := dearpost.AcceptDirectory(un(c.CBOR), shipped, now, held)
			if err == nil && got.FreshUntil(now) != c.FreshUntil {
				t.Errorf("%s: fresh until %d, want %d", c.Name, got.FreshUntil(now), c.FreshUntil)
			}
			if e := dirError(err); e != c.Error {
				t.Errorf("%s: %q (%v), want %q", c.Name, e, err, c.Error)
			}
		}
	})
}
