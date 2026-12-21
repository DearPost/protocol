package dearpost

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MaxWriterName is the most Unicode scalar values a writer's name has
// (section 7.1.1).
const MaxWriterName = 64

// CleanWriterName prepares the name a person typed for their letters
// (section 7.1.1): it normalises it to NFC and removes white space at both
// ends. It returns false if the result still breaks a rule: it is longer
// than MaxWriterName, or holds a control, line or paragraph separator, or
// bidirectional formatting character. An empty result with true means the
// letters carry no name.
func CleanWriterName(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	s = strings.TrimFunc(norm.NFC.String(s), isWhiteSpace)
	return s, s == "" || ValidWriterName(s)
}

// ValidWriterName tells whether name may stand in a letter as it is
// (section 7.1.1): not empty, in NFC, without white space at either end,
// at most MaxWriterName scalar values, and with no character of general
// category Cc, Zl or Zp and no bidirectional formatting character. Other
// format characters, such as the zero width joiner and non-joiner that
// names in Persian, the Indic scripts and emoji need, are allowed. A
// reader treats any other name as absent.
func ValidWriterName(name string) bool {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxWriterName {
		return false
	}
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	if isWhiteSpace(first) || isWhiteSpace(last) {
		return false
	}
	for _, r := range name {
		if !allowedInName(r) {
			return false
		}
	}
	return norm.NFC.IsNormalString(name)
}

// WriterName returns the name the writer of a letter of type letter gave,
// or "" if it carries none or one that breaks the rules of section 7.1.1.
// It is a hint for display that the writer chose and proves nothing: a
// client shows it next to the address of a stranger, never in place of
// it, and a contact takes it only while the owner has not named them.
func (l Letter) WriterName() string {
	if l.Type != LetterTypeLetter || !ValidWriterName(l.Name) {
		return ""
	}
	return l.Name
}

// checkName checks the rules of section 7.1.1 that make a letter invalid:
// only a letter of type letter carries a name, never a device setup (nor a
// move notice, which checkMove refuses with any field of its own). A writer
// also seals only a valid name, while a reader treats an invalid one in a
// letter as absent (WriterName) and keeps the letter.
func (l Letter) checkName(sealing bool) error {
	switch {
	case l.Name == "":
		return nil
	case l.Type == LetterTypeDeviceSetup, sealing && l.Type != LetterTypeLetter:
		return errNameNotHere
	case sealing && !ValidWriterName(l.Name):
		return ErrInvalidWriterName
	}
	return nil
}

// ErrInvalidWriterName says that a writer's name breaks the rules of
// section 7.1.1: it is longer than MaxWriterName, holds a character no
// name may hold, or, given to Seal, was not prepared with CleanWriterName.
var ErrInvalidWriterName = errors.New("dearpost: the name is too long or holds a character no name may hold")

var errNameNotHere = errors.New("dearpost: only a letter of type letter carries the writer's name")

// isWhiteSpace reports the characters with the Unicode property
// White_Space, which a writer removes at both ends of a name.
func isWhiteSpace(r rune) bool { return unicode.Is(unicode.White_Space, r) }

// allowedInName reports whether a name may hold r: no character of
// general category Cc, Zl or Zp, and none of the bidirectional formatting
// characters, which could reorder what a client shows around the name.
func allowedInName(r rune) bool {
	switch {
	case unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp):
		return false
	case r == 0x061C, r == 0x200E, r == 0x200F, 0x202A <= r && r <= 0x202E, 0x2066 <= r && r <= 0x2069:
		return false
	}
	return true
}
