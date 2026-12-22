package dearpost

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sort"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// MaxFormatSpans is the most spans the formatting of a letter has (section
// 7.1.2). A reader shows a letter with more without formatting.
const MaxFormatSpans = 4096

// The styles of a span (section 7.1.2). Bold, italic, underline and strike
// apply to the text a span covers; bullet and number make its lines a list.
const (
	StyleBold      = "bold"
	StyleItalic    = "italic"
	StyleUnderline = "underline"
	StyleStrike    = "strike"
	StyleBullet    = "bullet"
	StyleNumber    = "number"
)

// Span is a stretch of a letter's body in one style, the CBOR array
// [start, end, style] (section 7.1.2). Start and End count Unicode scalar
// values from the start of the body, End one past the last one the span
// covers.
type Span struct {
	_     struct{} `cbor:",toarray"`
	Start uint64
	End   uint64
	Style string
}

// Format is the formatting of a letter (section 7.1.2), a hint for display
// beside the plain-text body. Write it with CheckFormat and read it with
// Letter.ShownFormat: what a letter carries may break the rules.
//
// Formatting never costs a letter, so decoding never fails on it: a span
// that is not an array of two unsigned integers and a text string decodes
// as the zero Span, which no reader shows, and a format that is not an
// array as an empty one. Either way the letter carries a format, which a
// move notice or a device setup must not: Open discards such a letter.
type Format []Span

// UnmarshalCBOR decodes a format leniently, as Format says.
func (f *Format) UnmarshalCBOR(data []byte) error {
	var items []cbor.RawMessage
	if majorType(data) != majorArray || decMode.Unmarshal(data, &items) != nil {
		*f = Format{}
		return nil
	}
	out := make(Format, len(items))
	for i, item := range items {
		out[i] = decodeSpan(item)
	}
	*f = out
	return nil
}

// majorUint is the CBOR major type of unsigned integers, beside those of
// wire.go.
const majorUint = 0 << 5

// majorType returns the CBOR major type of an encoded item, in the high
// bits as wire.go has them, or -1 for no item.
func majorType(item []byte) int {
	if len(item) == 0 {
		return -1
	}
	return int(item[0] & 0xe0)
}

// decodeSpan decodes one span, or returns the zero Span if it is not an
// array of exactly two unsigned integers and a text string.
func decodeSpan(item []byte) Span {
	var parts []cbor.RawMessage
	if majorType(item) != majorArray || decMode.Unmarshal(item, &parts) != nil || len(parts) != 3 ||
		majorType(parts[0]) != majorUint || majorType(parts[1]) != majorUint || majorType(parts[2]) != majorText {
		return Span{}
	}
	var s Span
	if decMode.Unmarshal(parts[0], &s.Start) != nil || decMode.Unmarshal(parts[1], &s.End) != nil || decMode.Unmarshal(parts[2], &s.Style) != nil {
		return Span{}
	}
	return s
}

// IsListStyle reports whether style makes the lines of a span a list.
func IsListStyle(style string) bool { return style == StyleBullet || style == StyleNumber }

func knownStyle(style string) bool {
	switch style {
	case StyleBold, StyleItalic, StyleUnderline, StyleStrike, StyleBullet, StyleNumber:
		return true
	}
	return false
}

// ErrInvalidFormat says that the formatting of a letter breaks a rule of
// section 7.1.2, which a writer must not send.
var ErrInvalidFormat = errors.New("dearpost: the formatting breaks a rule")

var errFormatNotHere = errors.New("dearpost: only a letter of type letter carries formatting")

// lines knows where the lines of a body begin and end, in Unicode scalar
// values.
type lines struct {
	n   uint64 // Unicode scalar values in the body
	lfs []int  // positions of the line feeds, ascending
}

func linesOf(body string) lines {
	var l lines
	for _, r := range body {
		if r == '\n' {
			l.lfs = append(l.lfs, int(l.n))
		}
		l.n++
	}
	return l
}

func (l lines) lineFeedAt(pos uint64) bool {
	if pos >= l.n {
		return false
	}
	i := sort.SearchInts(l.lfs, int(pos))
	return i < len(l.lfs) && l.lfs[i] == int(pos)
}

// spanOK checks a span on its own: a known style, 0 <= start < end <= n,
// and for a list whole lines: start is 0 or follows a line feed, and end
// is the end of the body or falls on a line feed, which ends the span's
// last line and is not in the span.
func (l lines) spanOK(s Span) bool {
	if !knownStyle(s.Style) || s.Start >= s.End || s.End > l.n {
		return false
	}
	if IsListStyle(s.Style) {
		return (s.Start == 0 || l.lineFeedAt(s.Start-1)) && (s.End == l.n || l.lineFeedAt(s.End))
	}
	return true
}

// CheckFormat checks the formatting a writer puts in a letter with body
// (section 7.1.2). It returns an error wrapping ErrInvalidFormat if the
// format has more than MaxFormatSpans spans, a span names a style this
// version does not know, its positions are out of order or past the end of
// the body, a list does not cover whole lines, two lists overlap or touch,
// or two spans of one text style overlap or touch: a writer joins those
// into one. Spans may come in any order; the letter keeps them in the
// order the writer gives.
func CheckFormat(body string, format []Span) error {
	if len(format) > MaxFormatSpans {
		return fmt.Errorf("%w: %d spans, at most %d", ErrInvalidFormat, len(format), MaxFormatSpans)
	}
	if !utf8.ValidString(body) {
		return fmt.Errorf("%w: the body is not valid UTF-8", ErrInvalidFormat)
	}
	l := linesOf(body)
	for i, s := range format {
		if !l.spanOK(s) {
			return fmt.Errorf("%w: span %d [%d, %d, %q]", ErrInvalidFormat, i, s.Start, s.End, s.Style)
		}
	}
	// Lists may neither overlap nor touch, whatever their styles; text
	// spans of one style neither, those of different styles may.
	sorted := slices.Clone(format)
	slices.SortStableFunc(sorted, func(a, b Span) int { return cmp.Compare(a.Start, b.Start) })
	ends := map[string]uint64{}
	for _, s := range sorted {
		group := s.Style
		if IsListStyle(group) {
			group = "list"
		}
		if end, ok := ends[group]; ok && s.Start <= end {
			return fmt.Errorf("%w: [%d, %d, %q] overlaps or touches another span", ErrInvalidFormat, s.Start, s.End, s.Style)
		}
		ends[group] = s.End
	}
	return nil
}

// ShownSpans returns the spans of format a reader shows for a letter with
// body (section 7.1.2), in the order format has them. None if format has
// more than MaxFormatSpans spans, counting every one, those it ignores
// included. Otherwise it ignores each span that names a style it does not
// know, has its positions out of order or past the end of the body, or is
// a list that does not cover whole lines, and so the zero Span of a span
// that did not decode. Of the lists that overlap or touch, it keeps the one
// that starts first, and of those that start at one position the first in
// format: it takes the lists left in that order and ignores each that
// overlaps or touches one it has kept. Text spans of one style that
// overlap or touch are all shown, as the text they cover in that style.
func ShownSpans(body string, format []Span) []Span {
	if len(format) == 0 || len(format) > MaxFormatSpans || !utf8.ValidString(body) {
		return nil
	}
	l := linesOf(body)
	ok := make([]bool, len(format))
	var lists []int
	for i, s := range format {
		ok[i] = l.spanOK(s)
		if ok[i] && IsListStyle(s.Style) {
			lists = append(lists, i)
		}
	}
	// lists is in the order of format, so a stable sort by start keeps
	// the first in format first among those that start at one position.
	slices.SortStableFunc(lists, func(a, b int) int { return cmp.Compare(format[a].Start, format[b].Start) })
	kept := false
	var end uint64
	for _, i := range lists {
		if kept && format[i].Start <= end {
			ok[i] = false
			continue
		}
		kept, end = true, format[i].End
	}
	var shown []Span
	for i, s := range format {
		if ok[i] {
			shown = append(shown, s)
		}
	}
	return shown
}

// ShownFormat returns the spans a reader shows of a letter of type letter
// (section 7.1.2), as ShownSpans, and none for a letter of another type.
func (l Letter) ShownFormat() []Span {
	if l.Type != LetterTypeLetter {
		return nil
	}
	return ShownSpans(l.Body, l.Format)
}

// checkFormat checks the rules of section 7.1.2 that make a letter
// invalid: only a letter of type letter carries formatting, never a device
// setup (nor a move notice, which checkMove refuses with any field of its
// own). A writer also seals only formatting that breaks no rule, while a
// reader ignores the spans that break one (ShownFormat) and keeps the
// letter.
func (l Letter) checkFormat(sealing bool) error {
	switch {
	case l.Format == nil:
		return nil
	case l.Type == LetterTypeDeviceSetup, sealing && l.Type != LetterTypeLetter:
		return errFormatNotHere
	case sealing:
		return CheckFormat(l.Body, l.Format)
	}
	return nil
}

// FormatBytes returns the encoding of the letter's "format" byte for byte
// as the signed letter carries it, spans a reader ignores included, or nil
// if it carries none: what a device passes to the owner's other devices
// in the letter's content (SYNC.md 6.1). For a letter built here, such as
// the sender's own copy of a returned letter, it is the encoding of
// Letter.Format.
func (s SignedLetter) FormatBytes() []byte {
	if raw := s.asReceived(); raw != nil {
		var f struct {
			Letter map[string]cbor.RawMessage `cbor:"letter"`
		}
		if Unmarshal(raw, &f) == nil {
			if b, ok := f.Letter["format"]; ok {
				return bytes.Clone(b)
			}
			return nil
		}
	}
	if len(s.Letter.Format) == 0 {
		return nil
	}
	return MustMarshal(s.Letter.Format)
}
