package dearpost

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func span(start, end uint64, style string) Span { return Span{Start: start, End: end, Style: style} }

// A span is the array [start, end, style], and a letter without spans has
// no "format" field.
func TestFormatEncoding(t *testing.T) {
	if got := hex.EncodeToString(MustMarshal(Format{span(0, 5, StyleBold), span(300, 70000, StyleBullet)})); got != "8283000564626f6c648319012c1a000111706662756c6c6574" {
		t.Fatalf("format encodes as %s", got)
	}
	for _, f := range []Format{nil, {}} {
		if b := MustMarshal(Letter{Type: LetterTypeLetter, Body: "Hello", Photos: []Photo{}, Format: f}); strings.Contains(string(b), "format") {
			t.Fatalf("%#v is encoded", f)
		}
	}
}

// rawLetter is a letter of type letter from Alice to Bob with the given
// value of "format", encoded as a later or broken writer could.
func rawLetter(typ, body string, format any) map[string]any {
	l := map[string]any{"v": Version, "type": typ, "from": "alice@a.test", "to": "bob@b.test", "written": uint64(60), "body": body, "photos": []any{}, "format": format}
	switch typ {
	case LetterTypeMove:
		l["moved_from"] = "alice@old.test"
	case LetterTypeDeviceSetup:
		l["recovery_root"] = make([]byte, 32)
	}
	return l
}

// Decoding never fails on formatting: a span that is not two unsigned
// integers and a text string is the zero Span, a format that is not an
// array an empty one.
func TestFormatDecodesLeniently(t *testing.T) {
	good := []any{uint64(0), uint64(5), "bold"}
	cases := []struct {
		why    string
		format any
		want   Format
	}{
		{"spans", []any{good, []any{uint64(1), uint64(3), "highlight"}}, Format{span(0, 5, StyleBold), span(1, 3, "highlight")}},
		{"four items", []any{good, []any{uint64(0), uint64(5), "bold", "red"}}, Format{span(0, 5, StyleBold), {}}},
		{"two items", []any{[]any{uint64(0), uint64(5)}, good}, Format{{}, span(0, 5, StyleBold)}},
		{"negative start", []any{[]any{int64(-1), uint64(5), "bold"}}, Format{{}}},
		{"style as bytes", []any{[]any{uint64(0), uint64(5), []byte("bold")}}, Format{{}}},
		{"position as text", []any{[]any{"0", uint64(5), "bold"}}, Format{{}}},
		{"nested", []any{[]any{good}}, Format{{}}},
		{"a map", []any{map[string]any{"start": uint64(0)}}, Format{{}}},
		{"null span", []any{nil, good}, Format{{}, span(0, 5, StyleBold)}},
		{"largest position", []any{[]any{uint64(0), ^uint64(0), "bold"}}, Format{span(0, ^uint64(0), StyleBold)}},
		{"empty array", []any{}, Format{}},
		{"text", "bold", Format{}},
		{"map", map[string]any{"bold": []any{uint64(0)}}, Format{}},
		{"null", nil, Format{}},
	}
	for _, c := range cases {
		var l Letter
		if err := Unmarshal(MustMarshal(rawLetter(LetterTypeLetter, "Hello", c.format)), &l); err != nil {
			t.Fatalf("%s: %v", c.why, err)
		}
		if l.Format == nil || !slices.Equal(l.Format, c.want) {
			t.Errorf("%s: %#v, want %#v", c.why, l.Format, c.want)
		}
	}
	var l Letter
	if err := Unmarshal(MustMarshal(Letter{Type: LetterTypeLetter, Body: "Hello", Photos: []Photo{}}), &l); err != nil || l.Format != nil {
		t.Fatalf("a letter without format: %#v, %v", l.Format, err)
	}
}

func TestCheckFormat(t *testing.T) {
	list := "• one\n• two\n\n1. three"
	cases := []struct {
		why    string
		body   string
		format []Span
		ok     bool
	}{
		{"none", "Hello", nil, true},
		{"all styles", list, []Span{span(2, 5, StyleBold), span(2, 5, StyleItalic), span(0, 11, StyleBullet), span(13, 21, StyleNumber), span(16, 21, StyleUnderline), span(0, 21, StyleStrike)}, true},
		{"any order", list, []Span{span(13, 21, StyleNumber), span(0, 11, StyleBullet)}, true},
		{"styles overlap", "Hello world", []Span{span(0, 7, StyleBold), span(3, 11, StyleItalic)}, true},
		{"one style with a gap", "Hello world", []Span{span(0, 5, StyleBold), span(6, 11, StyleBold)}, true},
		{"one style touching", "Hello world", []Span{span(0, 5, StyleBold), span(5, 11, StyleBold)}, false},
		{"one style overlapping", "Hello world", []Span{span(6, 11, StyleBold), span(0, 7, StyleBold)}, false},
		{"one style inside another", "Hello world", []Span{span(0, 11, StyleBold), span(2, 3, StyleBold)}, false},
		{"the same span twice", "Hello", []Span{span(0, 5, StyleItalic), span(0, 5, StyleItalic)}, false},
		{"lists on adjacent lines", list, []Span{span(0, 5, StyleBullet), span(6, 11, StyleBullet)}, true},
		{"lists overlap", list, []Span{span(0, 11, StyleBullet), span(6, 11, StyleNumber)}, false},
		{"lists touch at an empty line", list, []Span{span(0, 12, StyleBullet), span(12, 21, StyleNumber)}, false},
		{"empty", "Hello", []Span{span(2, 2, StyleBold)}, false},
		{"backwards", "Hello", []Span{span(3, 2, StyleBold)}, false},
		{"to the end", "Hello", []Span{span(0, 5, StyleBold)}, true},
		{"past the end", "Hello", []Span{span(0, 6, StyleBold)}, false},
		{"unknown style", "Hello", []Span{span(0, 5, "highlight")}, false},
		{"style in capitals", "Hello", []Span{span(0, 5, "Bold")}, false},
		{"list from the middle of a line", list, []Span{span(2, 5, StyleBullet)}, false},
		{"list to the middle of a line", list, []Span{span(0, 3, StyleBullet)}, false},
		{"list over the line feed", list, []Span{span(0, 6, StyleBullet)}, false},
		{"scalar values, not bytes", "👍🏽 ok", []Span{span(3, 5, StyleBold)}, true},
		{"invalid UTF-8", "Hello\xff", []Span{span(0, 5, StyleBold)}, false},
	}
	for _, c := range cases {
		if err := CheckFormat(c.body, c.format); (err == nil) != c.ok || err != nil && !errors.Is(err, ErrInvalidFormat) {
			t.Errorf("%s: %v", c.why, err)
		}
	}
	many := make([]Span, MaxFormatSpans+1)
	for i := range many {
		many[i] = span(uint64(2*i), uint64(2*i+1), StyleBold)
	}
	body := strings.Repeat("ab", len(many))
	if err := CheckFormat(body, many[:MaxFormatSpans]); err != nil {
		t.Errorf("%d spans: %v", MaxFormatSpans, err)
	}
	if err := CheckFormat(body, many); !errors.Is(err, ErrInvalidFormat) {
		t.Errorf("%d spans: %v", len(many), err)
	}
}

func TestShownSpans(t *testing.T) {
	// Lines: "• a" 0-3, "• b" 4-7, "" 8, "• c" 9-12.
	list := "• a\n• b\n\n• c"
	cases := []struct {
		why          string
		body         string
		format, want []Span
	}{
		{"all valid", "Hello world", []Span{span(6, 11, StyleItalic), span(0, 5, StyleBold)}, []Span{span(6, 11, StyleItalic), span(0, 5, StyleBold)}},
		{"one style overlapping", "Hello world", []Span{span(0, 7, StyleBold), span(5, 11, StyleBold)}, []Span{span(0, 7, StyleBold), span(5, 11, StyleBold)}},
		{"invalid ones dropped", "Hello", []Span{span(0, 0, StyleBold), span(0, 6, StyleBold), span(0, 5, "mark"), {}, span(1, 4, StyleStrike)}, []Span{span(1, 4, StyleStrike)}},
		{"the earlier start wins", list, []Span{span(4, 12, StyleBullet), span(0, 7, StyleNumber)}, []Span{span(0, 7, StyleNumber)}},
		{"the first in format wins", list, []Span{span(0, 3, StyleNumber), span(0, 7, StyleBullet)}, []Span{span(0, 3, StyleNumber)}},
		{"touching lists", list, []Span{span(8, 12, StyleBullet), span(4, 8, StyleBullet), span(0, 3, StyleBullet)}, []Span{span(4, 8, StyleBullet), span(0, 3, StyleBullet)}},
		{"a list ignored hides none", list, []Span{span(0, 7, StyleBullet), span(4, 12, StyleBullet), span(9, 12, StyleBullet)}, []Span{span(0, 7, StyleBullet), span(9, 12, StyleBullet)}},
		{"an invalid list hides none", list, []Span{span(0, 5, StyleBullet), span(4, 7, StyleBullet)}, []Span{span(4, 7, StyleBullet)}},
		{"lists beside text", list, []Span{span(0, 12, StyleBullet), span(2, 11, StyleBold)}, []Span{span(0, 12, StyleBullet), span(2, 11, StyleBold)}},
		{"empty body", "", []Span{span(0, 1, StyleBold)}, nil},
		{"no spans", "Hello", nil, nil},
	}
	for _, c := range cases {
		if got := ShownSpans(c.body, c.format); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.why, got, c.want)
		}
	}
	format := make([]Span, MaxFormatSpans)
	for i := range format {
		format[i] = span(0, 1, "later-style")
	}
	format[0] = span(0, 1, StyleBold)
	if got := ShownSpans("Hello", format); !slices.Equal(got, []Span{span(0, 1, StyleBold)}) {
		t.Errorf("%d spans: %v", len(format), got)
	}
	if got := ShownSpans("Hello", append(format, span(1, 2, StyleBold))); got != nil {
		t.Errorf("%d spans: %v", len(format)+1, got)
	}
	if got := (Letter{Type: "later-type", Body: "Hello", Format: Format{span(0, 1, StyleBold)}}).ShownFormat(); got != nil {
		t.Errorf("a letter of another type: %v", got)
	}
}

// sealRaw seals the signed letter around a letter given as a map, as a
// later or broken client could write it.
func sealRaw(t *testing.T, letter map[string]any, p pair, now time.Time) (Envelope, []byte) {
	t.Helper()
	id := RandomBytes(EnvelopeIDSize)
	signed := map[string]any{"letter": letter, "sender_cert": p.alice.Cert, "envelope_id": id, "seen_heads": []any{}}
	sig, err := signObject(p.alice.Key, TypeSignedLetter, signed)
	if err != nil {
		t.Fatal(err)
	}
	signed["sig"] = sig
	plaintext := MustMarshal(signed)
	env, err := sealContent(EnvelopeKindLetter, plaintext, id, p.bobRecord, p.bobLastResort, now)
	if err != nil {
		t.Fatal(err)
	}
	return env, plaintext
}

func TestSealOpenWithFormat(t *testing.T) {
	p := setup(t)
	now := time.Now()
	body := "Dear Bob,\n• one\n• two"
	format := Format{span(0, 4, StyleBold), span(10, 21, StyleBullet)}
	letter := Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Written: 60, Body: body, Photos: []Photo{}, Format: format}
	env, err := Seal(SealOptions{Letter: letter, SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobPrekeys, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.bob.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Letter.Format, format) || !slices.Equal(got.Letter.ShownFormat(), []Span(format)) || got.Letter.Body != body {
		t.Fatalf("letter %+v", got.Letter)
	}
	if !bytes.Equal(got.FormatBytes(), MustMarshal(format)) {
		t.Fatalf("format bytes %x", got.FormatBytes())
	}
	if bytes.Contains(MustMarshal(env), []byte("bullet")) {
		t.Fatal("the formatting shows outside the ciphertext")
	}

	// The writer seals only valid formatting, and only in a letter.
	for why, l := range map[string]Letter{
		"past the end":         {Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Body: "Hi", Photos: []Photo{}, Format: Format{span(0, 3, StyleBold)}},
		"a list mid-line":      {Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Body: "Hi there", Photos: []Photo{}, Format: Format{span(3, 8, StyleBullet)}},
		"in a move notice":     {Type: LetterTypeMove, From: "alice@a.test", To: "bob@b.test", MovedFrom: "alice@old.test", Photos: []Photo{}, Format: Format{}},
		"in a device setup":    {Type: LetterTypeDeviceSetup, From: "alice@a.test", To: "bob@b.test", RecoveryRoot: make([]byte, 32), Photos: []Photo{}, Format: Format{span(0, 1, StyleBold)}},
		"in a type of its own": {Type: "later-type", From: "alice@a.test", To: "bob@b.test", Body: "Hi", Photos: []Photo{}, Format: Format{span(0, 1, StyleBold)}},
	} {
		if _, err := Seal(SealOptions{Letter: l, SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobLastResort, Now: now}); err == nil {
			t.Errorf("%s: sealed", why)
		}
	}

	// A reader keeps a letter whose formatting breaks the rules, as
	// signed, and shows the spans that break none.
	raw := rawLetter(LetterTypeLetter, "Hello world", []any{
		[]any{uint64(0), uint64(5), "bold"},
		[]any{uint64(0), uint64(5), "bold", "red"},
		[]any{uint64(6), uint64(99), "italic"},
		[]any{uint64(6), uint64(11), "sparkle"},
		[]any{uint64(2), uint64(11), "bullet"},
	})
	env, plaintext := sealRaw(t, raw, p, now)
	opened, err := p.bob.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened.Bytes(), plaintext) || !bytes.Equal(MustMarshal(opened), plaintext) {
		t.Fatal("the letter is not kept as received")
	}
	if got := opened.Letter.ShownFormat(); !slices.Equal(got, []Span{span(0, 5, StyleBold)}) || opened.Letter.Body != "Hello world" {
		t.Fatalf("shown %v", got)
	}
	// What the owner's other devices get is the format as received.
	if !bytes.Equal(opened.FormatBytes(), MustMarshal(raw["format"])) {
		t.Fatalf("format bytes %x", opened.FormatBytes())
	}
	for _, format := range []any{"not an array", nil} {
		env, _ := sealRaw(t, rawLetter(LetterTypeLetter, "Hello", format), p, now)
		opened, err := p.bob.Open(env)
		if err != nil || opened.Letter.ShownFormat() != nil || !bytes.Equal(opened.FormatBytes(), MustMarshal(format)) {
			t.Fatalf("format %#v: %v", format, err)
		}
	}
	without := rawLetter(LetterTypeLetter, "Hello", nil)
	delete(without, "format")
	env, _ = sealRaw(t, without, p, now)
	if opened, err := p.bob.Open(env); err != nil || opened.FormatBytes() != nil {
		t.Fatalf("a letter without format: %x, %v", opened.FormatBytes(), err)
	}
	if (SignedLetter{Letter: Letter{Format: Format{}}}).FormatBytes() != nil {
		t.Fatal("an empty format of a letter built here has bytes")
	}

	// It discards a move notice or a device setup that carries format,
	// whatever its value.
	for _, typ := range []string{LetterTypeMove, LetterTypeDeviceSetup} {
		body := "Hi"
		if typ == LetterTypeMove {
			body = ""
		}
		for _, format := range []any{[]any{[]any{uint64(0), uint64(1), "bold"}}, []any{}, nil} {
			env, _ := sealRaw(t, rawLetter(typ, body, format), p, now)
			if _, err := p.bob.Open(env); err == nil {
				t.Errorf("opened a %s with format %#v", typ, format)
			}
		}
		without := rawLetter(typ, body, nil)
		delete(without, "format")
		if env, _ := sealRaw(t, without, p, now); func() error { _, err := p.bob.Open(env); return err }() != nil {
			t.Errorf("a %s without format is discarded", typ)
		}
	}
}
