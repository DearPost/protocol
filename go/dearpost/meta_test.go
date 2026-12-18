package dearpost

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

// paddedMeta is a delivery meta of exactly n bytes: a report tag and a
// field this version does not know, which a post office ignores.
func paddedMeta(t *testing.T, n int) []byte {
	t.Helper()
	return padded(t, n, map[string]any{"report_tag": []byte("tag")})
}

// paddedPostMeta is a post meta of exactly n bytes: an acceptance and a
// field this version does not know.
func paddedPostMeta(t *testing.T, n int) []byte {
	t.Helper()
	return padded(t, n, map[string]any{"acceptances": []Acceptance{longestAcceptance()}})
}

func padded(t *testing.T, n int, fields map[string]any) []byte {
	t.Helper()
	for k := n; k >= 0; k-- {
		fields["x-later"] = make([]byte, k)
		if b := MustMarshal(fields); len(b) == n {
			return b
		}
	}
	t.Fatalf("no meta of %d bytes", n)
	return nil
}

// longestAcceptance has the longest addresses and office there can be.
func longestAcceptance() Acceptance {
	domain := strings.Repeat("d", 63) + "." + strings.Repeat("e", 63) + "." + strings.Repeat("f", 63) + "." + strings.Repeat("g", 61)
	from := strings.Repeat("a", 32) + "@" + domain
	to := strings.Repeat("b", 32) + "@x" + domain[1:]
	return Acceptance{V: Version, From: from, To: to, Office: domain, Expires: (1 << 62) / 86400 * 86400,
		Tag: bytes.Repeat([]byte{0xff}, MaxAcceptanceTag)}
}

// The envelope is the last field of every delivery, whatever its meta, so
// that a post office reads the sender and the meta before the envelope
// arrives, and the bytes after them are the envelope as the device posted
// it (section 10.2).
func TestDeliveryEndsWithItsEnvelope(t *testing.T) {
	a := longestAcceptance()
	if err := a.CheckShape(); err != nil {
		t.Fatal(err)
	}
	full, err := DeliveryMeta{Acceptance: &a, Acceptances: []Acceptance{a, a}, ReportTag: make([]byte, MaxDeliveryTag)}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	none, err := DeliveryMeta{}.Encode()
	if err != nil || none != nil {
		t.Fatalf("empty meta encoded as %x, %v", none, err)
	}
	envs := []Envelope{
		{V: Version, EnvelopeID: make([]byte, EnvelopeIDSize), To: "bob@b.test", Keys: []SealedKey{{DeviceID: make([]byte, DeviceIDSize)}}, Nonce: make([]byte, 12)},
		{V: Version, Kind: EnvelopeKindOldEmail, EnvelopeID: bytes.Repeat([]byte{1}, EnvelopeIDSize), To: a.To,
			Keys: []SealedKey{{DeviceID: make([]byte, DeviceIDSize), Enc: make([]byte, 1120), SealedKey: make([]byte, 48)}}, Nonce: make([]byte, 12), Ciphertext: make([]byte, 70000)},
	}
	for _, meta := range [][]byte{nil, full, paddedMeta(t, MaxMeta)} {
		for _, env := range envs {
			d := Delivery{Envelope: env, From: a.From, Meta: meta}
			b := MustMarshal(d)
			tail := append([]byte{0x68}, "envelope"...)
			tail = append(tail, MustMarshal(env)...)
			if !bytes.HasSuffix(b, tail) {
				t.Fatalf("meta of %d bytes: the envelope is not last", len(meta))
			}
			var back Delivery
			if err := Unmarshal(b, &back); err != nil || !bytes.Equal(back.Meta, meta) || !bytes.Equal(MustMarshal(back), b) {
				t.Fatalf("meta of %d bytes: %v", len(meta), err)
			}
		}
	}
	if len(full) > MaxMeta {
		t.Fatalf("the largest meta of this version is %d bytes, over %d", len(full), MaxMeta)
	}
	t.Logf("the largest meta of this version: %d bytes", len(full))
}

func TestMetaLimits(t *testing.T) {
	if _, err := (Delivery{Meta: paddedMeta(t, MaxMeta)}).DecodeMeta(); err != nil {
		t.Fatalf("meta at its limit: %v", err)
	}
	if _, err := (Delivery{Meta: paddedMeta(t, MaxMeta+1)}).DecodeMeta(); err == nil {
		t.Fatal("meta over its limit accepted")
	}
	for _, bad := range [][]byte{{0x01}, {0xa1}, append(MustMarshal(DeliveryMeta{ReportTag: []byte{1}}), 0)} {
		if _, err := (Delivery{Meta: bad}).DecodeMeta(); err == nil {
			t.Fatalf("meta %x accepted", bad)
		}
	}
	for name, bad := range notDeterministic(t, map[string]any{"report_tag": []byte("tag")}) {
		if _, err := (Delivery{Meta: bad}).DecodeMeta(); err == nil {
			t.Fatalf("delivery meta %s accepted: %x", name, bad)
		}
	}
	// The largest post meta fits in the header lines of common proxies
	// (8 KiB).
	a := longestAcceptance()
	h, err := PostMeta{Acceptances: []Acceptance{a, a}}.Header()
	if err != nil || len(h) > base64.RawURLEncoding.EncodedLen(MaxMeta) || len(HeaderMeta)+2+len(h) > 8<<10 {
		t.Fatalf("header of %d characters: %v", len(h), err)
	}
	t.Logf("the largest post meta header: %d characters", len(h))
	if m, err := ParsePostMeta(h); err != nil || len(m.Acceptances) != 2 {
		t.Fatalf("header read back: %v", err)
	}
	if h, err := (PostMeta{}).Header(); h != "" || err != nil {
		t.Fatalf("empty post meta as %q, %v", h, err)
	}
	if _, err := (PostMeta{Acceptances: []Acceptance{a, a, a}}).Header(); err == nil {
		t.Fatal("three acceptances posted")
	}
	pad := base64.RawURLEncoding.EncodeToString(paddedPostMeta(t, MaxMeta))
	if _, err := ParsePostMeta(pad); err != nil {
		t.Fatalf("post meta at its limit: %v", err)
	}
	for name, bad := range notDeterministic(t, map[string]any{"acceptances": []Acceptance{a}}) {
		if _, err := ParsePostMeta(base64.RawURLEncoding.EncodeToString(bad)); err == nil {
			t.Fatalf("post meta %s accepted: %x", name, bad)
		}
	}
	for _, bad := range []string{
		base64.RawURLEncoding.EncodeToString(paddedPostMeta(t, MaxMeta+1)),
		base64.URLEncoding.EncodeToString(MustMarshal(PostMeta{Acceptances: []Acceptance{a}})) + "=",
		"not base64!",
		base64.RawURLEncoding.EncodeToString([]byte{0xa1}),
	} {
		if _, err := ParsePostMeta(bad); err == nil {
			t.Fatalf("post meta %.40q accepted", bad)
		}
	}
}

// notDeterministic are encodings of a meta with the given fields that are
// not its one deterministic encoding, or that have no field at all: each
// is another byte string for the same statement, and a post office
// refuses it.
func notDeterministic(t *testing.T, fields map[string]any) map[string][]byte {
	t.Helper()
	good := MustMarshal(fields)
	if good[0] != 0xa1 {
		t.Fatalf("fields %x: want a map of one", good)
	}
	body := good[1:]
	out := map[string][]byte{
		"empty map":        {0xa0},
		"indefinite map":   append(append([]byte{0xbf}, body...), 0xff),
		"trailing byte":    append(append([]byte{}, good...), 0),
		"tag 24 around it": append([]byte{0xd8, 0x18}, good...),
		"long-form length": append([]byte{0xb8, 0x01}, body...),
		// "a" sorts before every key of this version.
		"keys out of order": append(append([]byte{0xa2}, body...), 0x61, 'a', 0x01),
		"long-form integer": append([]byte{0xa2, 0x61, 'a', 0x18, 0x01}, body...),
		"acceptances empty": append(append([]byte{0xa2}, body...), append([]byte{0x6b}, "acceptances"...)...),
	}
	out["acceptances empty"] = append(out["acceptances empty"], 0x80)
	// With a report tag, an empty acceptances field sorts after it; with
	// acceptances, it duplicates them. Either way it is refused.
	return out
}

// Fields a post office does not know are ignored, whatever they hold: a
// meta of a later version may hold nothing this version knows. A key names
// a field only as written, so a key that differs from a known one in case
// is such a field too, and never a second encoding of the known one.
func TestMetaUnknownFields(t *testing.T) {
	a := Acceptance{V: Version, From: "bob@b.test", To: "alice@a.test", Office: "a.test", Expires: 86400 * 20000, Tag: bytes.Repeat([]byte{7}, 16)}
	for name, c := range map[string]struct {
		fields      map[string]any
		acceptance  bool
		acceptances int
		tag         string
	}{
		"later field only":    {fields: map[string]any{"priority": 1}},
		"ACCEPTANCE":          {fields: map[string]any{"ACCEPTANCE": a}},
		"Report_Tag":          {fields: map[string]any{"Report_Tag": []byte("tag")}},
		"Acceptances":         {fields: map[string]any{"Acceptances": []Acceptance{a}}},
		"REPORT_TAG and own":  {fields: map[string]any{"REPORT_TAG": []byte("one"), "report_tag": []byte("two")}, tag: "two"},
		"acceptance and case": {fields: map[string]any{"Acceptance": []byte("x"), "acceptance": a}, acceptance: true},
	} {
		m, err := (Delivery{Meta: MustMarshal(c.fields)}).DecodeMeta()
		if err != nil || (m.Acceptance != nil) != c.acceptance || len(m.Acceptances) != c.acceptances || string(m.ReportTag) != c.tag {
			t.Errorf("delivery meta %s: %+v, %v", name, m, err)
		}
	}
	for name, c := range map[string]struct {
		fields      map[string]any
		acceptances int
	}{
		"later field only":         {fields: map[string]any{"priority": 1}},
		"Acceptances":              {fields: map[string]any{"Acceptances": []Acceptance{a}}},
		"ACCEPTANCES":              {fields: map[string]any{"ACCEPTANCES": []Acceptance{a}}},
		"Acceptances, acceptances": {fields: map[string]any{"Acceptances": []Acceptance{a, a, a}, "acceptances": []Acceptance{a}}, acceptances: 1},
	} {
		m, err := ParsePostMeta(base64.RawURLEncoding.EncodeToString(MustMarshal(c.fields)))
		if err != nil || len(m.Acceptances) != c.acceptances {
			t.Errorf("post meta %s: %d acceptances, %v", name, len(m.Acceptances), err)
		}
	}
	// A map with no field at all is refused, as delivery meta and as post
	// meta.
	if _, err := (Delivery{Meta: []byte{0xa0}}).DecodeMeta(); err == nil {
		t.Error("an empty delivery meta accepted")
	}
	if _, err := ParsePostMeta(base64.RawURLEncoding.EncodeToString([]byte{0xa0})); err == nil {
		t.Error("an empty post meta accepted")
	}
	// The same holds for every object: a key in another case is unknown.
	var d OfficeDescriptor
	if err := Unmarshal(MustMarshal(map[string]any{"Domain": "b.test", "API": "https://b.test"}), &d); err != nil || d.Domain != "" || d.API != "" {
		t.Errorf("descriptor read from keys in another case: %+v, %v", d, err)
	}
}

// project keeps only the keys of b that this version knows.
func project(t testing.TB, b []byte, known []string) []byte {
	t.Helper()
	var fields map[any]any
	if err := Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	out := map[any]any{}
	for _, k := range known {
		if v, ok := fields[k]; ok {
			out[k] = v
		}
	}
	return MustMarshal(out)
}

// What DecodeMeta accepts is its own deterministic encoding, and what it
// reads depends only on the fields this version knows.
func FuzzDecodeMeta(f *testing.F) {
	a := Acceptance{V: Version, From: "bob@b.test", To: "alice@a.test", Office: "a.test", Expires: 86400 * 20000, Tag: bytes.Repeat([]byte{7}, 16)}
	f.Add(MustMarshal(DeliveryMeta{ReportTag: []byte("tag")}))
	f.Add(MustMarshal(DeliveryMeta{Acceptance: &a, Acceptances: []Acceptance{a}, ReportTag: []byte("t")}))
	f.Add(MustMarshal(map[string]any{"report_tag": []byte("t"), "x": []any{1, -1, 1.5, "s", map[any]any{1: 2}, nil, true}}))
	f.Add(MustMarshal(map[string]any{"Report_tag": []byte("t"), "acceptance": a}))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := (Delivery{Meta: b}).DecodeMeta()
		if err != nil || len(b) == 0 {
			return
		}
		var fields any
		if Unmarshal(b, &fields) != nil || !bytes.Equal(MustMarshal(fields), b) {
			t.Fatalf("accepted a meta that is not its deterministic encoding: %x", b)
		}
		var known DeliveryMeta
		Unmarshal(project(t, b, deliveryMetaFields), &known)
		if !reflect.DeepEqual(m, known) {
			t.Fatalf("fields this version does not know change what it reads: %x: %+v, %+v", b, m, known)
		}
	})
}

// The same for the meta a device posts.
func FuzzParsePostMeta(f *testing.F) {
	a := Acceptance{V: Version, From: "bob@b.test", To: "alice@a.test", Office: "a.test", Expires: 86400 * 20000, Tag: bytes.Repeat([]byte{7}, 16)}
	f.Add(MustMarshal(PostMeta{Acceptances: []Acceptance{a}}))
	f.Add(MustMarshal(map[string]any{"acceptances": []Acceptance{a}, "z": 1}))
	f.Add(MustMarshal(map[string]any{"Acceptances": []Acceptance{a}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParsePostMeta(base64.RawURLEncoding.EncodeToString(b))
		if err != nil || len(b) == 0 {
			return
		}
		var fields any
		if Unmarshal(b, &fields) != nil || !bytes.Equal(MustMarshal(fields), b) {
			t.Fatalf("accepted a post meta that is not its deterministic encoding: %x", b)
		}
		var known PostMeta
		Unmarshal(project(t, b, postMetaFields), &known)
		if !reflect.DeepEqual(m, known) {
			t.Fatalf("fields this version does not know change what it reads: %x: %+v, %+v", b, m, known)
		}
	})
}
