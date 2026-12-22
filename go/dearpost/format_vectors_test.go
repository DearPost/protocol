package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"unicode/utf8"
)

// TestFormatVectors checks testvectors/format-v0.1.json (section 7.1.2).
func TestFormatVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/format-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	type spanJSON [3]any
	var v struct {
		Description string
		Now         int64
		Letter      struct {
			From, To         string
			Written          uint64
			Body             string
			Format           []spanJSON
			CBOR             string `json:"cbor"`
			SignedLetter     string `json:"signed_letter"`
			Signed, Envelope string
		}
		Reader []struct {
			Why, Body, Letter string
			Scalars           int
			Shown             []spanJSON
			Covered           []string
		}
		Writer []struct {
			Why, Letter string
			OK          bool
		}
		Discarded []struct{ Why, Letter string }
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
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
	spans := func(in []spanJSON) []Span {
		t.Helper()
		var out []Span
		for _, s := range in {
			start, err1 := s[0].(json.Number).Int64()
			end, err2 := s[1].(json.Number).Int64()
			style, ok := s[2].(string)
			if err1 != nil || err2 != nil || !ok {
				t.Fatalf("span %v", s)
			}
			out = append(out, Span{Start: uint64(start), End: uint64(end), Style: style})
		}
		return out
	}

	// The letter encodes from its fields to exactly its bytes, and opens.
	lv := v.Letter
	format := spans(lv.Format)
	built := Letter{V: Version, Type: LetterTypeLetter, From: lv.From, To: lv.To, Written: lv.Written, Body: lv.Body, Photos: []Photo{}, Format: format}
	if !bytes.Equal(MustMarshal(built), unhex(lv.CBOR)) {
		t.Fatal("the letter does not encode to its bytes")
	}
	if err := CheckFormat(lv.Body, format); err != nil || len(format) < 6 {
		t.Fatalf("the letter's formatting: %v", err)
	}
	get := loadBaseVectors(t)
	var env Envelope
	if err := Unmarshal(unhex(lv.Envelope), &env); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(env, "bob@b.test", get("bob", "device_id"), func(id uint64) ([]byte, bool) { return get("bob", "prekey_seed"), id == 7 })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened.Signed.Bytes(), unhex(lv.SignedLetter)) || !bytes.Equal(MustMarshal(opened.Signed.Letter), unhex(lv.CBOR)) {
		t.Fatal("the envelope does not hold the signed letter")
	}
	if signed, err := SignedBytesOf(TypeSignedLetter, opened.Signed); err != nil || !bytes.Equal(signed, unhex(lv.Signed)) {
		t.Fatalf("signed bytes: %v", err)
	}
	rebuilt := SignedLetter{Letter: built, SenderCert: opened.Signed.SenderCert, EnvelopeID: opened.Signed.EnvelopeID, SeenHeads: []SeenHead{}}
	if signed, err := SignedBytesOf(TypeSignedLetter, rebuilt); err != nil || !bytes.Equal(signed, unhex(lv.Signed)) {
		t.Fatalf("signed bytes from the fields: %v", err)
	}
	if !slices.Equal(opened.Signed.Letter.ShownFormat(), format) {
		t.Fatalf("shown %v", opened.Signed.Letter.ShownFormat())
	}

	if len(v.Reader) < 50 || len(v.Writer) < 20 || len(v.Discarded) < 4 {
		t.Fatalf("only %d reader, %d writer and %d discarded cases", len(v.Reader), len(v.Writer), len(v.Discarded))
	}
	for _, c := range v.Reader {
		var l Letter
		if err := Unmarshal(unhex(c.Letter), &l); err != nil {
			t.Fatalf("reader %s: %v", c.Why, err)
		}
		if l.Body != c.Body || utf8.RuneCountInString(c.Body) != c.Scalars || l.Format == nil {
			t.Fatalf("reader %s: body %q, format %v", c.Why, l.Body, l.Format)
		}
		shown, want := l.ShownFormat(), spans(c.Shown)
		if !slices.Equal(shown, want) || len(c.Covered) != len(want) {
			t.Errorf("reader %s: shows %v, want %v", c.Why, shown, want)
			continue
		}
		for i, s := range shown {
			if got := string([]rune(c.Body)[s.Start:s.End]); got != c.Covered[i] {
				t.Errorf("reader %s: span %d covers %q, want %q", c.Why, i, got, c.Covered[i])
			}
		}
	}
	for _, c := range v.Writer {
		var l Letter
		if err := Unmarshal(unhex(c.Letter), &l); err != nil {
			t.Fatalf("writer %s: %v", c.Why, err)
		}
		if err := l.checkFormat(true); (err == nil) != c.OK {
			t.Errorf("writer %s: %v", c.Why, err)
		}
	}
	for _, x := range v.Discarded {
		var l Letter
		if err := Unmarshal(unhex(x.Letter), &l); err != nil {
			t.Fatal(err)
		}
		if l.checkMove() == nil && l.checkFormat(false) == nil {
			t.Errorf("letter not discarded: %s", x.Why)
		}
		l.Format = nil
		if l.checkMove() != nil || l.checkFormat(false) != nil {
			t.Errorf("%s: discarded without its formatting too", x.Why)
		}
	}
}
