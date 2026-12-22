package devicesync

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/fxamacker/cbor/v2"
)

// ContentVectors check cbor(letter-content) byte for byte (SYNC.md 6.1),
// what a device shows of its format, and what it takes and serves of a
// content another device sent. A client checks them in its own tests.
type ContentVectors struct {
	Description string              `json:"description"`
	Contents    []ContentCase       `json:"contents"`
	Decoding    []ContentDecodeCase `json:"decoding"`
}

// ContentCase is the content of one letter, from its fields to its bytes.
type ContentCase struct {
	Name  string `json:"name"`
	Notes string `json:"notes,omitempty"`
	// Letter is the letter (PROTOCOL.md 7.1) the content was made from, if
	// any: Format is the encoding of its item "format".
	Letter           HexBytes       `json:"letter,omitempty"`
	ID               EnvelopeID     `json:"id"`
	Body             string         `json:"body"`
	Subject          *string        `json:"subject,omitempty"`
	Raw              HexBytes       `json:"raw,omitempty"`
	Photos           []ContentPhoto `json:"photos"`
	UnreadablePhotos uint64         `json:"unreadable_photos"`
	Format           HexBytes       `json:"format,omitempty"`

	CBOR   HexBytes `json:"cbor"`
	SHA256 HexBytes `json:"sha256"`
	Size   int      `json:"size"`
	// Shown are the spans a device shows (PROTOCOL.md 7.1.2).
	Shown []SpanJSON `json:"shown"`
}

// ContentPhoto is a photo of a content case.
type ContentPhoto struct {
	MediaType string   `json:"media_type"`
	Data      HexBytes `json:"data"`
}

// ContentDecodeCase is a content as another device could send it.
type ContentDecodeCase struct {
	Name  string   `json:"name"`
	Notes string   `json:"notes,omitempty"`
	CBOR  HexBytes `json:"cbor"`
	Valid bool     `json:"valid"`
	// Rebuilt is the encoding of what this version takes of a valid
	// content. A device that keeps only that serves the content only if
	// it is CBOR.
	Rebuilt HexBytes `json:"rebuilt,omitempty"`
}

// SpanJSON is a span as the vectors write it: [start, end, style].
type SpanJSON struct {
	Start, End uint64
	Style      string
}

func (s SpanJSON) MarshalJSON() ([]byte, error) { return json.Marshal([]any{s.Start, s.End, s.Style}) }

func (s *SpanJSON) UnmarshalJSON(b []byte) error {
	var parts []json.RawMessage
	if err := json.Unmarshal(b, &parts); err != nil {
		return err
	}
	if len(parts) != 3 {
		return errors.New("a span is [start, end, style]")
	}
	if err := json.Unmarshal(parts[0], &s.Start); err != nil {
		return err
	}
	if err := json.Unmarshal(parts[1], &s.End); err != nil {
		return err
	}
	return json.Unmarshal(parts[2], &s.Style)
}

func spansJSON(spans []dearpost.Span) []SpanJSON {
	out := []SpanJSON{}
	for _, s := range spans {
		out = append(out, SpanJSON{s.Start, s.End, s.Style})
	}
	return out
}

func (c ContentCase) content() LetterContent {
	lc := LetterContent{ID: c.ID, Body: c.Body, Subject: c.Subject, Raw: c.Raw, UnreadablePhotos: c.UnreadablePhotos, Format: c.Format}
	for _, p := range c.Photos {
		lc.Photos = append(lc.Photos, Photo{MediaType: p.MediaType, Data: p.Data})
	}
	return lc
}

// formatOfLetter returns the encoding of the item "format" of a letter, or
// nil if it has none.
func formatOfLetter(letter []byte) ([]byte, error) {
	var m map[string]cbor.RawMessage
	if err := dearpost.Unmarshal(letter, &m); err != nil {
		return nil, err
	}
	return m["format"], nil
}

// absent marks a field left out: of a letter's "format", or of a field of
// a decoding case.
var absent = &struct{}{}

// contentLetter is a letter from Alice to Bob, with "format" set to format
// unless it is absent.
func contentLetter(body string, photos []ContentPhoto, format any) []byte {
	ps := []any{}
	for _, p := range photos {
		ps = append(ps, map[string]any{"media_type": p.MediaType, "data": []byte(p.Data)})
	}
	l := map[string]any{"v": dearpost.Version, "type": "letter", "from": "alice@a.test", "to": "bob@b.test", "written": uint64(1767225660), "body": body, "photos": ps}
	if format != absent {
		l["format"] = format
	}
	return dearpost.MustMarshal(l)
}

// set sets the fields kv (name, value, ...) of m, and leaves out those
// whose value is absent.
func set(m map[string]any, kv ...any) map[string]any {
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == absent {
			delete(m, kv[i].(string))
		} else {
			m[kv[i].(string)] = kv[i+1]
		}
	}
	return m
}

func cspan(start, end uint64, style string) []any { return []any{start, end, style} }

// encodedMap is a map of the encoded keys and values given, in their order,
// deterministic or not.
func encodedMap(kv ...[]byte) []byte {
	return append([]byte{0xa0 | byte(len(kv)/2)}, bytes.Join(kv, nil)...)
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// BuildContentVectors makes the content vectors. Every case states by hand
// the spans it shows, and one its bytes; it panics if the code disagrees.
func BuildContentVectors() *ContentVectors {
	v := &ContentVectors{Description: "SYNC.md 6.1 letter-content. contents: encode the fields to exactly cbor, whose sha256 and size the letter's head names, and show the spans of shown (PROTOCOL.md 7.1.2); where letter is given, format is the encoding of its item \"format\", byte for byte. decoding: take exactly the contents marked valid; rebuilt is the encoding of what this version takes of one, and a device that keeps only that serves the content only when rebuilt is cbor."}
	subject, empty := "Hello from the old world", ""
	photos := []ContentPhoto{{MediaType: "image/jpeg", Data: unhex("ffd8ffe000104a464946")}, {MediaType: "image/heic", Data: unhex("0000001866747970686569630000")}}
	var ones EnvelopeID
	for i := range ones {
		ones[i] = 1
	}
	cases := []struct {
		c ContentCase
		// letterFormat is the "format" of the letter the content is made
		// from (absent for none), for a case made from a letter.
		letterFormat any
		fromLetter   bool
		shown        []SpanJSON
		cbor         string // by hand, when given
	}{
		{c: ContentCase{Name: "letter", ID: vEnv("C1"), Body: "Dear Bob,\nthank you for the photos."}, fromLetter: true, letterFormat: absent},
		{c: ContentCase{Name: "letter-with-photos", ID: vEnv("C2"), Body: "Two photos and one that was not an image.", Photos: photos, UnreadablePhotos: 1}},
		{c: ContentCase{Name: "old-email", ID: vEnv("C3"), Body: "Hi Bob", Subject: &subject, Raw: []byte("From: Xenia <xenia@example.org>\r\nSubject: Hello from the old world\r\n\r\nHi Bob")}},
		{c: ContentCase{Name: "old-email-with-an-empty-subject", ID: vEnv("C4"), Body: "Hi Bob", Subject: &empty, Raw: []byte("From: xenia@example.org\r\n\r\nHi Bob")}},
		{c: ContentCase{Name: "letter-with-format", ID: vEnv("C5"), Body: "Dear Bob,\n• bread\n• milk", Notes: "a bold word and a bullet list"},
			fromLetter: true, letterFormat: []any{cspan(0, 4, "bold"), cspan(10, 24, "bullet")}, shown: []SpanJSON{{0, 4, "bold"}, {10, 24, "bullet"}}},
		{c: ContentCase{Name: "letter-with-format-and-photos", ID: vEnv("C6"), Body: "Look at the garden", Photos: photos[:1]},
			fromLetter: true, letterFormat: []any{cspan(12, 18, "italic")}, shown: []SpanJSON{{12, 18, "italic"}}},
		{c: ContentCase{Name: "format-as-received", ID: vEnv("C7"), Body: "Hello world", Notes: "spans a reader ignores stay in the content: one of four items, one past the end, one of a style this version does not know"},
			fromLetter: true, letterFormat: []any{cspan(0, 5, "bold"), []any{uint64(0), uint64(5), "bold", "red"}, cspan(6, 99, "italic"), cspan(6, 11, "sparkle")}, shown: []SpanJSON{{0, 5, "bold"}}},
		{c: ContentCase{Name: "format-not-an-array", ID: vEnv("C8"), Body: "Hello world"}, fromLetter: true, letterFormat: "bold"},
		{c: ContentCase{Name: "format-null", ID: vEnv("C9"), Body: "Hello world"}, fromLetter: true, letterFormat: nil},
		{c: ContentCase{Name: "format-empty", ID: vEnv("C10"), Body: "Hello world"}, fromLetter: true, letterFormat: []any{}},
		{c: ContentCase{Name: "format-bytes-not-an-item", ID: vEnv("C11"), Body: "Hello world", Format: []byte{0xff}, Notes: "a device that cannot read format shows no formatting"}},
		{c: ContentCase{Name: "short-with-format", ID: ones, Body: "Hi", Format: unhex("8183000264626f6c64")}, shown: []SpanJSON{{0, 2, "bold"}},
			cbor: "a4" + "626964" + "50" + "01010101010101010101010101010101" + "64626f6479" + "624869" + "66666f726d6174" + "49" + "8183000264626f6c64" + "6670686f746f73" + "80"},
	}
	for _, h := range cases {
		c := h.c
		if c.Photos == nil {
			c.Photos = []ContentPhoto{}
		}
		if h.fromLetter {
			c.Letter = contentLetter(c.Body, c.Photos, h.letterFormat)
			f, err := formatOfLetter(c.Letter)
			if err != nil {
				panic(err)
			}
			if h.letterFormat != absent && !bytes.Equal(f, dearpost.MustMarshal(h.letterFormat)) {
				panic("content " + c.Name + ": the letter's format")
			}
			c.Format = f
		}
		lc := c.content()
		c.CBOR = lc.Encode()
		sum := ContentHash(c.CBOR)
		c.SHA256, c.Size = sum[:], len(c.CBOR)
		c.Shown = spansJSON(lc.ShownFormat())
		if want := append([]SpanJSON{}, h.shown...); !slices.Equal(c.Shown, want) {
			panic(fmt.Sprintf("content %s: shows %v, want %v", c.Name, c.Shown, want))
		}
		if h.cbor != "" && hex.EncodeToString(c.CBOR) != h.cbor {
			panic(fmt.Sprintf("content %s: %x, want %s", c.Name, c.CBOR, h.cbor))
		}
		v.Contents = append(v.Contents, c)
	}

	id := vEnv("C1")
	body := "Dear Bob,\nthank you for the photos."
	// with is the content of the case "letter" with the fields kv set.
	with := func(kv ...any) []byte {
		return enc(set(map[string]any{"id": id[:], "body": body, "photos": []any{}}, kv...))
	}
	// photo is one photo with the fields kv set.
	photo := func(kv ...any) map[string]any {
		return set(map[string]any{"media_type": "image/jpeg", "data": []byte{0xff, 0xd8}}, kv...)
	}
	decoding := []struct {
		name, notes string
		cbor        []byte
		valid       bool
		rebuilds    bool // by hand: what this version takes encodes to cbor again
	}{
		{name: "letter", cbor: v.Contents[0].CBOR, valid: true, rebuilds: true},
		{name: "letter-with-format", cbor: v.Contents[4].CBOR, valid: true, rebuilds: true},
		{name: "format-as-received", cbor: v.Contents[6].CBOR, valid: true, rebuilds: true},
		{name: "a-field-of-a-later-version", notes: "taken; a device that keeps only the fields it knows does not serve it", cbor: with("later", []any{uint64(1), "x"}), valid: true},
		{name: "a-photo-field-of-a-later-version", cbor: with("photos", []any{photo("caption", "the garden")}), valid: true},
		{name: "unreadable-photos-of-0", notes: "the one form leaves it out", cbor: with("unreadable_photos", uint64(0)), valid: true},
		{name: "format-any-bytes", notes: "the content does not look into format", cbor: with("format", []byte{0xc1, 0x02}), valid: true, rebuilds: true},
		{name: "format-no-bytes", cbor: with("format", []byte{}), valid: true, rebuilds: true},
		{name: "format-not-a-byte-string", notes: "format holds the letter's item in a byte string, not the item itself", cbor: with("format", []any{cspan(0, 4, "bold")}), valid: false},
		{name: "no-id", cbor: with("id", absent), valid: false},
		{name: "id-of-15-bytes", cbor: with("id", id[:15]), valid: false},
		{name: "no-body", cbor: with("body", absent), valid: false},
		{name: "body-not-text", cbor: with("body", []byte(body)), valid: false},
		{name: "no-photos", cbor: with("photos", absent), valid: false},
		{name: "photos-not-an-array", cbor: with("photos", photo()), valid: false},
		{name: "photo-without-data", cbor: with("photos", []any{photo("data", absent)}), valid: false},
		{name: "photo-media-type-not-text", cbor: with("photos", []any{photo("media_type", []byte("image/jpeg"))}), valid: false},
		{name: "subject-not-text", cbor: with("subject", uint64(1)), valid: false},
		{name: "raw-not-bytes", cbor: with("raw", "From: xenia@example.org"), valid: false},
		{name: "unreadable-photos-negative", cbor: with("unreadable_photos", int64(-1)), valid: false},
		{name: "keys-out-of-order", cbor: encodedMap(enc("body"), enc(body), enc("id"), enc(id[:]), enc("photos"), enc([]any{})), valid: false},
		{name: "a-tag", cbor: encodedMap(enc("id"), enc(id[:]), enc("body"), append([]byte{0xc0}, enc(body)...), enc("photos"), enc([]any{})), valid: false},
		{name: "a-float", cbor: encodedMap(enc("id"), enc(id[:]), enc("body"), enc(body), enc("later"), []byte{0xf9, 0x3c, 0x00}, enc("photos"), enc([]any{})), valid: false},
		{name: "not-a-map", cbor: enc([]any{id[:], body}), valid: false},
	}
	for _, d := range decoding {
		c := ContentDecodeCase{Name: d.name, Notes: d.notes, CBOR: d.cbor, Valid: d.valid}
		lc, err := DecodeLetterContent(d.cbor)
		if (err == nil) != d.valid {
			panic(fmt.Sprintf("content decoding %s: %v", d.name, err))
		}
		if err == nil {
			c.Rebuilt = lc.Encode()
			if bytes.Equal(c.Rebuilt, d.cbor) != d.rebuilds {
				panic(fmt.Sprintf("content decoding %s: rebuilds %v", d.name, !d.rebuilds))
			}
		}
		v.Decoding = append(v.Decoding, c)
	}
	return v
}

// CheckContent recomputes every output of the content vectors from its
// inputs and returns the differences.
func CheckContent(v *ContentVectors) []string {
	var bad []string
	for _, c := range v.Contents {
		what := "content " + c.Name
		if c.Letter != nil {
			if f, err := formatOfLetter(c.Letter); err != nil || !bytes.Equal(f, c.Format) {
				bad = append(bad, what+": format is not the letter's")
			}
		}
		b := c.content().Encode()
		sum := ContentHash(b)
		if !bytes.Equal(b, c.CBOR) || !bytes.Equal(sum[:], c.SHA256) || len(b) != c.Size {
			bad = append(bad, what+": encoding differs")
		}
		back, err := DecodeLetterContent(c.CBOR)
		if err != nil || !bytes.Equal(back.Encode(), c.CBOR) {
			bad = append(bad, fmt.Sprintf("%s: does not decode to itself: %v", what, err))
		}
		if got := spansJSON(back.ShownFormat()); !slices.Equal(got, c.Shown) {
			bad = append(bad, fmt.Sprintf("%s: shows %v, want %v", what, got, c.Shown))
		}
	}
	for _, c := range v.Decoding {
		what := "content decoding " + c.Name
		lc, err := DecodeLetterContent(c.CBOR)
		if (err == nil) != c.Valid {
			bad = append(bad, fmt.Sprintf("%s: valid %v", what, err == nil))
			continue
		}
		if err == nil && !bytes.Equal(lc.Encode(), c.Rebuilt) {
			bad = append(bad, what+": rebuilt differs")
		}
	}
	return bad
}
