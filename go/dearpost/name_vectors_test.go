package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestNameVectors checks testvectors/name-v0.1.json (section 7.1.1).
func TestNameVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/name-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Description      string
		Now              int64
		Name             string
		Letter, Envelope string
		Writer           []struct {
			Why, Typed, Clean string
			OK                bool
		}
		Reader []struct {
			Why, Name string
			Valid     bool
		}
		Discarded []struct{ Why, Letter string }
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	var l Letter
	if err := Unmarshal(unhex(v.Letter), &l); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(l), unhex(v.Letter)) {
		t.Error("the letter does not encode to the same bytes")
	}
	if l.WriterName() != v.Name || v.Name == "" {
		t.Errorf("letter name %q, want %q", l.WriterName(), v.Name)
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
	if !bytes.Equal(MustMarshal(opened.Signed.Letter), unhex(v.Letter)) || opened.Signed.Letter.WriterName() != v.Name {
		t.Errorf("opened letter %+v", opened.Signed.Letter)
	}

	if len(v.Writer) < 20 || len(v.Reader) < 10 {
		t.Fatalf("only %d writer and %d reader cases", len(v.Writer), len(v.Reader))
	}
	for _, c := range v.Writer {
		clean, ok := CleanWriterName(string(unhex(c.Typed)))
		if ok != c.OK || ok && clean != string(unhex(c.Clean)) {
			t.Errorf("writer %s: %q, %v", c.Why, clean, ok)
		}
	}
	for _, c := range v.Reader {
		name := string(unhex(c.Name))
		if ValidWriterName(name) != c.Valid || (Letter{Type: LetterTypeLetter, Name: name}.WriterName() == name) != c.Valid {
			t.Errorf("reader %s: valid %v", c.Why, !c.Valid)
		}
	}
	for _, x := range v.Discarded {
		var l Letter
		if err := Unmarshal(unhex(x.Letter), &l); err != nil {
			t.Fatal(err)
		}
		if l.checkMove() == nil && l.checkName(false) == nil {
			t.Errorf("letter not discarded: %s", x.Why)
		}
	}
}
