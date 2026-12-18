package dearpost

import "testing"

func TestSplitOldEmail(t *testing.T) {
	for _, c := range []struct{ msg, header, body string }{
		{"Subject: hi\r\nFrom: a@b\r\n\r\nbody\r\n", "Subject: hi\r\nFrom: a@b\r\n", "body\r\n"},
		{"Subject: hi\r\n folded\r\n\r\nbody", "Subject: hi\r\n folded\r\n", "body"},
		{"Subject : hi\r\n\r\n", "Subject : hi\r\n", ""},
		// A line that is not a field ends the header section and is the
		// first line of the body, as Postfix reads it.
		{"Subject: hi\r\nnot a field\r\nX: y\r\n", "Subject: hi\r\n", "not a field\r\nX: y\r\n"},
		{"Subject: hi\r\n\rX: y\r\n", "Subject: hi\r\n", "\rX: y\r\n"},
		{"Subj\rect: hi\r\n\r\n", "", "Subj\rect: hi\r\n\r\n"},
		{" starts folded\r\n", "", " starts folded\r\n"},
		{": no name\r\n", "", ": no name\r\n"},
		{"Subject: no end", "Subject: no end", ""},
		{"", "", ""},
	} {
		h, b := SplitOldEmail([]byte(c.msg))
		if string(h) != c.header || string(b) != c.body {
			t.Errorf("%q: %q | %q", c.msg, h, b)
		}
	}
}

// The kind of a line does not depend on how its bytes arrive, and matches
// the field names Postfix accepts (is_header_buf).
func TestHeaderLineKind(t *testing.T) {
	for _, c := range []struct {
		line       string
		afterField bool
		want       int
	}{
		{"Subject: hi", false, HeaderLineField},
		{"Subject \t: hi", false, HeaderLineField},
		{"X-\x7e!#: v", false, HeaderLineField},
		{" folded", true, HeaderLineContinuation},
		{"\tfolded", true, HeaderLineContinuation},
		{" folded", false, HeaderLineEnd},
		{"", true, HeaderLineEnd},
		{"Subject", true, HeaderLineEnd},
		{"Subject ", true, HeaderLineEnd},
		{"Subj ect: hi", true, HeaderLineEnd},
		{": hi", true, HeaderLineEnd},
		{"\rX: y", true, HeaderLineEnd},
		{"Subject\r: hi", true, HeaderLineEnd},
		{"Sub\x7fject: hi", true, HeaderLineEnd},
		{"Sub\xc3\xa9: hi", true, HeaderLineEnd},
		{"Subject: a\rb", true, HeaderLineField},
	} {
		if got := HeaderLineKind([]byte(c.line), c.afterField); got != c.want {
			t.Errorf("%q: %d, want %d", c.line, got, c.want)
		}
		for cut := 0; cut <= len(c.line); cut++ {
			var l HeaderLine
			l.Reset(c.afterField)
			l.Write([]byte(c.line[:cut]))
			l.Write([]byte(c.line[cut:]))
			if l.Kind() != c.want {
				t.Errorf("%q cut at %d: %d", c.line, cut, l.Kind())
			}
		}
	}
}
