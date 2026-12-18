package dearpost

import "bytes"

// Where the header section of old email ends (section 12.5) is one rule
// for post offices and clients, the rule Postfix reads it by: at the
// first line that is neither a header field nor the continuation of one.
// A field starts with a name of printable US-ASCII characters other than
// colon, then optional spaces or tabs and a colon. A continuation starts
// with a space or a tab and follows a field or a continuation. Any other
// line, an empty one included, ends the header section; a line that is
// not empty is then the first line of the body. A line with a byte that
// cannot be in a field name, such as a bare CR, before its colon is not a
// field. Lines end with CRLF.

// Kinds of a line in the header section.
const (
	HeaderLineEnd          = iota // ends the header section
	HeaderLineField               // starts a header field
	HeaderLineContinuation        // continues the field before it
)

// IsFieldNameByte tells whether c may appear in a header field name
// (RFC 5322, section 2.2: printable US-ASCII other than colon).
func IsFieldNameByte(c byte) bool { return c > ' ' && c < 0x7f && c != ':' }

// HeaderLine classifies a line of the header section as its bytes, without
// the CRLF, arrive. Reset starts a line.
type HeaderLine struct {
	afterField bool
	state      uint8
}

// States of a HeaderLine; the last three are final.
const (
	lineStart        uint8 = iota // nothing yet
	lineName                      // in the field name
	lineNameSpace                 // spaces or tabs after the field name
	lineField                     // a field: its colon came
	lineContinuation              // a continuation
	lineOther                     // neither
)

// Reset starts a new line. afterField tells whether the line before it was
// a field or a continuation.
func (l *HeaderLine) Reset(afterField bool) { *l = HeaderLine{afterField: afterField} }

// Write adds bytes of the line.
func (l *HeaderLine) Write(p []byte) {
	for _, c := range p {
		if l.state >= lineField {
			return
		}
		space := c == ' ' || c == '\t'
		switch {
		case l.state == lineStart && space && l.afterField:
			l.state = lineContinuation
		case l.state == lineStart && IsFieldNameByte(c):
			l.state = lineName
		case l.state == lineStart:
			l.state = lineOther
		case c == ':':
			l.state = lineField
		case space:
			l.state = lineNameSpace
		case l.state == lineName && IsFieldNameByte(c):
		default:
			l.state = lineOther
		}
	}
}

// Kind tells what the line is: a line whose colon has not come is not a
// field.
func (l *HeaderLine) Kind() int {
	switch l.state {
	case lineField:
		return HeaderLineField
	case lineContinuation:
		return HeaderLineContinuation
	}
	return HeaderLineEnd
}

// HeaderLineKind classifies a whole line of the header section, without
// its CRLF. afterField tells whether the line before it was a field or a
// continuation.
func HeaderLineKind(line []byte, afterField bool) int {
	var l HeaderLine
	l.Reset(afterField)
	l.Write(line)
	return l.Kind()
}

// SplitOldEmail splits an old email message into its header section, with
// the CRLF of its last line, and its body. An empty line that ends the
// header section belongs to neither.
func SplitOldEmail(msg []byte) (header, body []byte) {
	pos, afterField := 0, false
	for pos < len(msg) {
		line, next := msg[pos:], len(msg)
		end := bytes.Index(line, []byte("\r\n"))
		if end >= 0 {
			line, next = line[:end], pos+end+2
		}
		if HeaderLineKind(line, afterField) == HeaderLineEnd {
			if len(line) == 0 && end >= 0 {
				return msg[:pos], msg[next:]
			}
			return msg[:pos], msg[pos:]
		}
		afterField = true
		pos = next
	}
	return msg, nil
}
