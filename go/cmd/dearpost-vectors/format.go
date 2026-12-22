package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DearPost/protocol/go/dearpost"
)

// Formatting vectors (testvectors/format-v0.1.json, PROTOCOL.md, section
// 7.1.2): a signed letter from Alice to Bob with formatting, the spans a
// reader shows of letters whose formatting breaks the rules, what a writer
// may send, and letters a reader discards because they carry formatting.
//
// Positions count Unicode scalar values, so bodies hold emoji, combining
// marks, right-to-left text and CRLF line ends, where UTF-16 code units,
// UTF-8 bytes and grapheme clusters count otherwise. Every case states the
// spans a reader shows by hand, and the text each covers, and genFormat
// panics if the reference implementation disagrees.

// sp is a span as a writer encodes it.
func sp(start, end uint64, style string) []any { return []any{start, end, style} }

// formatLetter encodes a letter of the given type from Alice to Bob that
// carries format as "format", whatever its value.
func formatLetter(typ, body string, format any) []byte {
	l := map[string]any{"v": dearpost.Version, "type": typ, "from": sender, "to": recipient, "written": uint64(created + 60), "body": body, "photos": []any{}, "format": format}
	switch typ {
	case dearpost.LetterTypeMove:
		l["moved_from"] = "alice@old.test"
	case dearpost.LetterTypeDeviceSetup:
		l["from"] = recipient
		l["recovery_root"] = seed("recovery root", 32)
	}
	return dearpost.MustMarshal(l)
}

// scalars returns the text of body from start to end, in Unicode scalar
// values.
func scalars(body string, start, end uint64) string { return string([]rune(body)[start:end]) }

// spanJSON is a span as the vectors show it: [start, end, style].
func spanJSON(spans []dearpost.Span) [][]any {
	out := [][]any{}
	for _, s := range spans {
		out = append(out, []any{s.Start, s.End, s.Style})
	}
	return out
}

func genFormat() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	prekeySeed := seed("bob prekey", dearpost.KEMSeedSize)
	pair, err := dearpost.PrekeyPairFromSeed(prekeySeed)
	must(err)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))

	body := "Dear Bob,\nthe garden is finally green. What grows:\n• tomatoes\n• basil 🌿\nNext:\n1. water every evening\n2. wait\nLove, Аня"
	format := dearpost.Format{
		{Start: 10, End: 37, Style: dearpost.StyleItalic},
		{Start: 24, End: 31, Style: dearpost.StyleBold},
		{Start: 51, End: 71, Style: dearpost.StyleBullet},
		{Start: 78, End: 108, Style: dearpost.StyleNumber},
		{Start: 87, End: 100, Style: dearpost.StyleUnderline},
		{Start: 104, End: 108, Style: dearpost.StyleStrike},
	}
	for i, want := range []string{"the garden is finally green", "finally", "• tomatoes\n• basil 🌿", "1. water every evening\n2. wait", "every evening", "wait"} {
		if got := scalars(body, format[i].Start, format[i].End); got != want {
			panic(fmt.Sprintf("letter span %d covers %q", i, got))
		}
	}
	must(dearpost.CheckFormat(body, format))
	letter := dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: body, Photos: []dearpost.Photo{}, Format: format}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter: letter, SenderCert: alice.cert, SenderKey: alice.device, Recipient: bob.record,
		Prekeys: []dearpost.Prekey{prekey}, Now: time.Unix(created+60, 0), EnvelopeID: seed("format envelope id", dearpost.EnvelopeIDSize),
	})
	must(err)
	opened, err := dearpost.Open(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { return prekeySeed, id == 7 })
	must(err)
	if !slices.Equal(opened.Signed.Letter.ShownFormat(), []dearpost.Span(format)) {
		panic("the letter does not show its formatting")
	}
	signed, err := dearpost.SignedBytesOf(dearpost.TypeSignedLetter, opened.Signed)
	must(err)

	// The body of most cases, and one with lists: "Shopping:" 0-9,
	// "• bread" 10-17, "• milk" 18-24, an empty line at 25, "1. call
	// Anna" 26-38 and "2. write back" 39-52, line feeds at 9, 17, 24, 25
	// and 38.
	const text = "Dear Bob,\nthe garden is green."
	const lists = "Shopping:\n• bread\n• milk\n\n1. call Anna\n2. write back"
	// Line feeds at 8 and 16, each after a carriage return.
	const crlf = "• bread\r\n• milk\r\nthanks"
	const emoji = "Hi 👍🏽 there"
	const accents = "Zoe\u0301 and Rene\u0301e"
	big := ^uint64(0)

	type readerCase struct {
		why    string
		body   string
		format any      // the value of "format"
		shown  []int    // the spans of format a reader shows
		covers []string // the text each of them covers
	}
	cases := []readerCase{
		{"text styles", text, []any{sp(0, 4, "bold"), sp(14, 20, "italic"), sp(24, 29, "underline"), sp(21, 23, "strike")}, []int{0, 1, 2, 3}, []string{"Dear", "garden", "green", "is"}},
		{"styles of their own overlap", text, []any{sp(0, 8, "bold"), sp(5, 20, "italic")}, []int{0, 1}, []string{"Dear Bob", "Bob,\nthe garden"}},
		{"spans of one style that overlap are all shown", text, []any{sp(0, 8, "bold"), sp(5, 20, "bold")}, []int{0, 1}, []string{"Dear Bob", "Bob,\nthe garden"}},
		{"spans of one style that touch are all shown", text, []any{sp(0, 4, "italic"), sp(4, 8, "italic")}, []int{0, 1}, []string{"Dear", " Bob"}},
		{"the same span twice", text, []any{sp(14, 20, "underline"), sp(14, 20, "underline")}, []int{0, 1}, []string{"garden", "garden"}},
		{"spans in any order, shown in the order of format", text, []any{sp(24, 29, "bold"), sp(0, 4, "bold")}, []int{0, 1}, []string{"green", "Dear"}},
		{"start equals end", text, []any{sp(4, 4, "bold"), sp(0, 4, "italic")}, []int{1}, []string{"Dear"}},
		{"start after end", text, []any{sp(8, 4, "bold")}, nil, nil},
		{"end at the end of the body", text, []any{sp(24, 30, "bold")}, []int{0}, []string{"green."}},
		{"end past the body", text, []any{sp(24, 31, "bold")}, nil, nil},
		{"start past the body", text, []any{sp(40, 50, "bold")}, nil, nil},
		{"the largest position", text, []any{sp(0, big, "bold")}, nil, nil},
		{"positions of 2^63 and more", text, []any{sp(1<<63, 1<<63+1, "bold"), sp(0, 4, "bold")}, []int{1}, []string{"Dear"}},
		{"a style this version does not know", text, []any{sp(0, 4, "highlight"), sp(5, 8, "bold")}, []int{1}, []string{"Bob"}},
		{"a style in capitals", text, []any{sp(0, 4, "Bold")}, nil, nil},
		{"an empty style", text, []any{sp(0, 4, "")}, nil, nil},
		{"a span of four items", text, []any{[]any{uint64(0), uint64(4), "bold", "red"}, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a span of two items", text, []any{[]any{uint64(0), uint64(4)}, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a negative start", text, []any{[]any{int64(-1), uint64(4), "bold"}, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a style as a byte string", text, []any{[]any{uint64(0), uint64(4), []byte("bold")}, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a position as text", text, []any{[]any{"0", uint64(4), "bold"}, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a span that is a map", text, []any{map[string]any{"start": uint64(0), "end": uint64(4), "style": "bold"}, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a span that is null", text, []any{nil, sp(5, 8, "italic")}, []int{1}, []string{"Bob"}},
		{"a format that is text", text, "bold", nil, nil},
		{"a format that is a map", text, map[string]any{"bold": []any{uint64(0), uint64(4)}}, nil, nil},
		{"a format that is null", text, nil, nil, nil},
		{"an empty format", text, []any{}, nil, nil},
		{"an empty body", "", []any{sp(0, 1, "bold"), sp(0, 0, "bold")}, nil, nil},

		{"a bullet list over whole lines", lists, []any{sp(10, 24, "bullet")}, []int{0}, []string{"• bread\n• milk"}},
		{"a numbered list to the end of the body", lists, []any{sp(26, 52, "number")}, []int{0}, []string{"1. call Anna\n2. write back"}},
		{"a list of one line", lists, []any{sp(26, 38, "number")}, []int{0}, []string{"1. call Anna"}},
		{"a list over the whole body", "• one\n• two", []any{sp(0, 11, "bullet")}, []int{0}, []string{"• one\n• two"}},
		{"a list that ends on the line feed of an empty line", lists, []any{sp(10, 25, "bullet")}, []int{0}, []string{"• bread\n• milk\n"}},
		{"a list that starts inside a line", lists, []any{sp(12, 24, "bullet")}, nil, nil},
		{"a list that ends inside a line", lists, []any{sp(10, 22, "bullet")}, nil, nil},
		{"a list that takes the line feed after its last line", lists, []any{sp(10, 18, "bullet")}, nil, nil},
		{"lists that overlap: the one that starts first is shown", lists, []any{sp(18, 38, "bullet"), sp(10, 24, "bullet")}, []int{1}, []string{"• bread\n• milk"}},
		{"a numbered and a bullet list overlap", lists, []any{sp(10, 24, "number"), sp(18, 52, "bullet")}, []int{0}, []string{"• bread\n• milk"}},
		{"lists that start together: the first in format is shown", lists, []any{sp(10, 17, "bullet"), sp(10, 24, "number")}, []int{0}, []string{"• bread"}},
		{"lists that touch at an empty line: the one that starts first is shown", lists, []any{sp(25, 52, "number"), sp(10, 25, "bullet")}, []int{1}, []string{"• bread\n• milk\n"}},
		{"lists on adjacent lines", lists, []any{sp(18, 24, "bullet"), sp(10, 17, "bullet")}, []int{0, 1}, []string{"• milk", "• bread"}},
		{"a list left out for an overlap hides no other", lists, []any{sp(10, 24, "bullet"), sp(18, 38, "number"), sp(26, 52, "number")}, []int{0, 2}, []string{"• bread\n• milk", "1. call Anna\n2. write back"}},
		{"a list that breaks a rule hides no other", lists, []any{sp(12, 24, "bullet"), sp(18, 24, "bullet")}, []int{1}, []string{"• milk"}},
		{"text styles inside and across lists", lists, []any{sp(10, 24, "bullet"), sp(12, 17, "bold"), sp(20, 31, "italic")}, []int{0, 1, 2}, []string{"• bread\n• milk", "bread", "milk\n\n1. ca"}},

		{"CRLF: a list ends on the line feed, its carriage return inside", crlf, []any{sp(0, 16, "bullet")}, []int{0}, []string{"• bread\r\n• milk\r"}},
		{"CRLF: a list that ends on the carriage return", crlf, []any{sp(0, 15, "bullet")}, nil, nil},
		{"CRLF: a list that starts on the line feed", crlf, []any{sp(8, 16, "bullet")}, nil, nil},
		{"CRLF: a carriage return and a line feed are two scalar values", crlf, []any{sp(17, 23, "bold")}, []int{0}, []string{"thanks"}},

		{"an emoji with a skin tone is two scalar values", emoji, []any{sp(3, 5, "italic"), sp(6, 11, "bold")}, []int{0, 1}, []string{"👍🏽", "there"}},
		{"an end counted in UTF-16 code units is past the end", emoji, []any{sp(6, 13, "bold")}, nil, nil},
		{"a family emoji is five scalar values", "We 👨\u200d👩\u200d👧 are home", []any{sp(3, 8, "italic"), sp(13, 17, "bold")}, []int{0, 1}, []string{"👨\u200d👩\u200d👧", "home"}},
		{"a flag is two scalar values", "🇸🇰 Bratislava", []any{sp(0, 2, "bold"), sp(3, 13, "underline")}, []int{0, 1}, []string{"🇸🇰", "Bratislava"}},
		{"combining marks count on their own", accents, []any{sp(0, 4, "bold"), sp(9, 15, "italic")}, []int{0, 1}, []string{"Zoe\u0301", "Rene\u0301e"}},
		{"a span may end inside a cluster", accents, []any{sp(0, 3, "bold")}, []int{0}, []string{"Zoe"}},
		{"a character outside the Basic Multilingual Plane is one scalar value", "𠜎 is a rare character", []any{sp(7, 11, "bold")}, []int{0}, []string{"rare"}},
		{"Arabic: positions in the order of the text, not of display", "مرحبا يا صديقي", []any{sp(9, 14, "bold")}, []int{0}, []string{"صديقي"}},
		{"Hebrew in a left-to-right line", "Shalom שלום friend", []any{sp(7, 11, "italic"), sp(12, 18, "bold")}, []int{0, 1}, []string{"שלום", "friend"}},
		{"a right-to-left mark is one scalar value", "\u200fمرحبا Bob", []any{sp(7, 10, "bold")}, []int{0}, []string{"Bob"}},
		{"a list of Arabic lines", "• تفاح\n• خبز", []any{sp(0, 12, "bullet")}, []int{0}, []string{"• تفاح\n• خبز"}},
	}
	// The limit counts every span, those a reader ignores included.
	many := func(n int) []any {
		f := make([]any, n)
		for i := range f {
			f[i] = sp(0, 0, "")
		}
		f[n-1] = sp(0, 4, "bold")
		return f
	}
	cases = append(cases,
		readerCase{"4096 spans: those that break no rule are shown", text, many(dearpost.MaxFormatSpans), []int{dearpost.MaxFormatSpans - 1}, []string{"Dear"}},
		readerCase{"4097 spans: no formatting at all", text, many(dearpost.MaxFormatSpans + 1), nil, nil},
	)

	var reader []map[string]any
	for _, c := range cases {
		raw := formatLetter(dearpost.LetterTypeLetter, c.body, c.format)
		var l dearpost.Letter
		must(dearpost.Unmarshal(raw, &l))
		var want []dearpost.Span
		for _, i := range c.shown {
			p := c.format.([]any)[i].([]any)
			want = append(want, dearpost.Span{Start: p[0].(uint64), End: p[1].(uint64), Style: p[2].(string)})
		}
		got := l.ShownFormat()
		if !slices.Equal(got, want) || len(c.covers) != len(want) {
			panic(fmt.Sprintf("reader %q: shows %v, want %v", c.why, got, want))
		}
		var covered []string
		for i, s := range got {
			covered = append(covered, scalars(c.body, s.Start, s.End))
			if covered[i] != c.covers[i] {
				panic(fmt.Sprintf("reader %q: span %d covers %q, not %q", c.why, i, covered[i], c.covers[i]))
			}
		}
		if covered == nil {
			covered = []string{}
		}
		reader = append(reader, map[string]any{"why": c.why, "body": c.body, "scalars": utf8.RuneCountInString(c.body), "letter": hx(raw), "shown": spanJSON(got), "covered": covered})
	}

	type writerCase struct {
		why    string
		body   string
		format []dearpost.Span
		ok     bool
	}
	s := func(start, end uint64, style string) dearpost.Span {
		return dearpost.Span{Start: start, End: end, Style: style}
	}
	writerCases := []writerCase{
		{"styles of their own overlap", text, []dearpost.Span{s(0, 8, "bold"), s(5, 20, "italic")}, true},
		{"spans of one style with a gap", text, []dearpost.Span{s(0, 4, "bold"), s(5, 8, "bold")}, true},
		{"spans in any order", text, []dearpost.Span{s(24, 29, "bold"), s(0, 4, "bold")}, true},
		{"spans of one style that touch", text, []dearpost.Span{s(0, 4, "bold"), s(4, 8, "bold")}, false},
		{"spans of one style that overlap", text, []dearpost.Span{s(5, 20, "bold"), s(0, 8, "bold")}, false},
		{"a span inside another of its style", text, []dearpost.Span{s(0, 20, "underline"), s(5, 8, "underline")}, false},
		{"the same span twice", text, []dearpost.Span{s(14, 20, "strike"), s(14, 20, "strike")}, false},
		{"an empty span", text, []dearpost.Span{s(4, 4, "bold")}, false},
		{"start after end", text, []dearpost.Span{s(8, 4, "bold")}, false},
		{"end at the end of the body", text, []dearpost.Span{s(24, 30, "bold")}, true},
		{"end past the body", text, []dearpost.Span{s(24, 31, "bold")}, false},
		{"a style this version does not know", text, []dearpost.Span{s(0, 4, "highlight")}, false},
		{"lists on adjacent lines", lists, []dearpost.Span{s(10, 17, "bullet"), s(18, 24, "bullet")}, true},
		{"lists with text styles", lists, []dearpost.Span{s(10, 24, "bullet"), s(26, 52, "number"), s(12, 17, "bold"), s(20, 31, "italic")}, true},
		{"lists that overlap", lists, []dearpost.Span{s(10, 24, "bullet"), s(18, 38, "bullet")}, false},
		{"a numbered and a bullet list overlap", lists, []dearpost.Span{s(10, 24, "number"), s(18, 52, "bullet")}, false},
		{"lists that touch at an empty line", lists, []dearpost.Span{s(10, 25, "bullet"), s(25, 52, "number")}, false},
		{"a list that starts inside a line", lists, []dearpost.Span{s(12, 24, "bullet")}, false},
		{"a list that takes the line feed after its last line", lists, []dearpost.Span{s(10, 18, "bullet")}, false},
		{"CRLF: a list ends on the line feed", crlf, []dearpost.Span{s(0, 16, "bullet")}, true},
		{"CRLF: a list that ends on the carriage return", crlf, []dearpost.Span{s(0, 15, "bullet")}, false},
		{"a span after an emoji", emoji, []dearpost.Span{s(6, 11, "bold")}, true},
		{"an end counted in UTF-16 code units", emoji, []dearpost.Span{s(6, 13, "bold")}, false},
	}
	limit := make([]dearpost.Span, dearpost.MaxFormatSpans+1)
	for i := range limit {
		limit[i] = s(uint64(2*i), uint64(2*i+1), "bold")
	}
	abab := strings.Repeat("ab", len(limit))
	writerCases = append(writerCases,
		writerCase{"4096 spans", abab, limit[:dearpost.MaxFormatSpans], true},
		writerCase{"4097 spans", abab, limit, false},
	)
	var writer []map[string]any
	for _, c := range writerCases {
		if err := dearpost.CheckFormat(c.body, c.format); (err == nil) != c.ok {
			panic(fmt.Sprintf("writer %q: %v", c.why, err))
		}
		l := dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: c.body, Photos: []dearpost.Photo{}, Format: c.format}
		writer = append(writer, map[string]any{"why": c.why, "letter": hx(dearpost.MustMarshal(l)), "ok": c.ok})
	}

	var discarded []map[string]any
	discard := func(why, typ string, format any) {
		raw := formatLetter(typ, "", format)
		var l dearpost.Letter
		must(dearpost.Unmarshal(raw, &l))
		discarded = append(discarded, map[string]any{"why": why, "letter": hx(raw)})
	}
	discard("a move notice with formatting", dearpost.LetterTypeMove, []any{sp(0, 1, "bold")})
	discard("a move notice with an empty format", dearpost.LetterTypeMove, []any{})
	discard("a device setup with formatting", dearpost.LetterTypeDeviceSetup, []any{sp(0, 1, "bold")})
	discard("a device setup with a format that is null", dearpost.LetterTypeDeviceSetup, nil)

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description": "Formatting of a letter (PROTOCOL.md, section 7.1.2). Alice, Bob and Bob's prekey (id 7) are those of v0.1.json. Byte strings are hex; positions count Unicode scalar values of the body; a span is [start, end, style]. Check signatures by verifying.",
		"now":         created + 60,
		"letter": map[string]any{
			"from":          sender,
			"to":            recipient,
			"written":       created + 60,
			"body":          body,
			"format":        spanJSON(format),
			"cbor":          hx(dearpost.MustMarshal(letter)),
			"signed_letter": hx(opened.Signed.Bytes()),
			"signed":        hx(signed),
			"envelope":      hx(dearpost.MustMarshal(env)),
		},
		"reader":    reader,
		"writer":    writer,
		"discarded": discarded,
	}))
}
