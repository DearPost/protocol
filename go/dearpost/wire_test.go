package dearpost

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testEnvelope(keys, ciphertext int) Envelope {
	e := Envelope{V: Version, EnvelopeID: RandomBytes(EnvelopeIDSize), To: "bob@b.test", Nonce: RandomBytes(12), Ciphertext: RandomBytes(ciphertext)}
	for i := range keys {
		e.Keys = append(e.Keys, SealedKey{DeviceID: RandomBytes(DeviceIDSize), PrekeyID: uint64(i) << (8 * i), Enc: RandomBytes(1120), SealedKey: RandomBytes(48)})
	}
	return e
}

// ParseEnvelope reads every envelope the encoder writes, without copying
// its ciphertext.
func TestParseEnvelopeMatchesEncoding(t *testing.T) {
	for _, c := range []struct{ keys, ct int }{{1, 0}, {1, 1}, {2, 23}, {3, 24}, {1, 255}, {1, 256}, {4, 65535}, {1, 65536}, {2, 1 << 20}} {
		e := testEnvelope(c.keys, c.ct)
		data := MustMarshal(e)
		got, err := ParseEnvelope(data)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if !bytes.Equal(MustMarshal(got), data) {
			t.Fatalf("%+v: parsed envelope encodes differently", c)
		}
		if len(got.Ciphertext) > 0 && &got.Ciphertext[0] != &data[len(data)-len(got.Ciphertext)-cborBytes(got.EnvelopeID)-cborText("envelope_id")] {
			t.Fatalf("%+v: ciphertext was copied", c)
		}
		if e.EncodedSize() != len(data) {
			t.Fatalf("%+v: EncodedSize %d, encoding %d", c, e.EncodedSize(), len(data))
		}
	}
}

// ParseEnvelope and ReadEnvelope read old email as a post office seals it,
// with its kind: a post office hands stored old email to devices, and
// takes forwarded role mail from another post office (section 12.10).
// Whether an envelope of that kind is taken is up to the post office.
func TestParseEnvelopeOldEmail(t *testing.T) {
	e := testEnvelope(2, 300)
	e.Kind = EnvelopeKindOldEmail
	data := MustMarshal(e)
	got, err := ParseEnvelope(data)
	if err != nil || got.Kind != EnvelopeKindOldEmail || !bytes.Equal(MustMarshal(got), data) {
		t.Fatalf("%+v %v", got.Kind, err)
	}
	if e.EncodedSize() != len(data) {
		t.Fatalf("EncodedSize %d, encoding %d", e.EncodedSize(), len(data))
	}
	info, err := ReadEnvelope(bytes.NewReader(data), int64(len(data)), io.Discard, nil)
	if err != nil || info.Kind != EnvelopeKindOldEmail || info.CheckShape() != nil || info.Size != int64(len(data)) {
		t.Fatalf("%+v %v", info, err)
	}
	// Any other kind is read as ParseEnvelope reads it, and fails the
	// shape check; an empty kind is not the deterministic encoding.
	e.Kind = "letter"
	data = MustMarshal(e)
	if info, err := ReadEnvelope(bytes.NewReader(data), int64(len(data)), io.Discard, nil); err != nil || info.CheckShape() == nil {
		t.Fatalf("kind letter: %+v %v", info, err)
	}
	if _, err := ParseEnvelope(data); err != nil {
		t.Fatal(err)
	}
	empty := bytes.Replace(data, appendText(appendText(nil, "kind"), "letter"), appendText(appendText(nil, "kind"), ""), 1)
	if _, err := ReadEnvelope(bytes.NewReader(empty), int64(len(empty)), io.Discard, nil); err == nil {
		t.Fatal("an empty kind read")
	}
	if _, err := ParseEnvelope(empty); err == nil {
		t.Fatal("an empty kind parsed")
	}
}

// ReadEnvelope reads the same envelopes from a stream, passing the keys
// and the ciphertext by, and reads no byte past the envelope.
func TestReadEnvelope(t *testing.T) {
	for _, c := range []struct{ keys, ct int }{{1, 0}, {2, 23}, {3, 70000}, {1, 1 << 20}} {
		e := testEnvelope(c.keys, c.ct)
		data := MustMarshal(e)
		var ct bytes.Buffer
		var keys []SealedKey
		r := bytes.NewReader(append(append([]byte(nil), data...), "after"...))
		info, err := ReadEnvelope(r, int64(len(data)), &ct, func(k SealedKey) error { keys = append(keys, k); return nil })
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if info.Size != int64(len(data)) || info.Keys != c.keys || info.CiphertextLen != int64(c.ct) ||
			info.To != e.To || !bytes.Equal(info.EnvelopeID, e.EnvelopeID) || !bytes.Equal(info.Nonce, e.Nonce) {
			t.Fatalf("%+v: info %+v", c, info)
		}
		if !bytes.Equal(ct.Bytes(), e.Ciphertext) || !bytes.Equal(MustMarshal(keys), MustMarshal(e.Keys)) {
			t.Fatalf("%+v: keys or ciphertext differ", c)
		}
		if rest, _ := io.ReadAll(r); string(rest) != "after" {
			t.Fatalf("%+v: read past the envelope", c)
		}
		if err := info.CheckShape(); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadEnvelope(bytes.NewReader(data), int64(len(data))+1, io.Discard, nil); err == nil {
			t.Fatalf("%+v: a wrong size was accepted", c)
		}
	}
}

// Any other encoding of an envelope, or anything else, is refused.
func TestParseEnvelopeRefusesOtherEncodings(t *testing.T) {
	e := testEnvelope(1, 100)
	good := MustMarshal(e)
	ctAt := bytes.Index(good, []byte("ciphertext")) + len("ciphertext")

	longHead := append(append(append([]byte(nil), good[:ctAt]...), majorBytes|25, 0, 100), good[ctAt+2:]...)
	longHead[0] = good[0]

	type extra struct {
		Envelope
		Z string `cbor:"z"`
	}
	withExtra := MustMarshal(extra{Envelope: e, Z: "x"})

	// "v" and "to" swapped: the same fields in another order.
	vAt := bytes.Index(good, appendText(nil, "v"))
	toAt := bytes.Index(good, appendText(nil, "to"))
	keysAt := bytes.Index(good, appendText(nil, "keys"))
	swapped := append([]byte{good[0]}, good[toAt:keysAt]...)
	swapped = append(swapped, good[vAt:toAt]...)
	swapped = append(swapped, good[keysAt:]...)

	indefinite := append(append([]byte(nil), good[:ctAt]...), majorBytes|31, majorBytes|24, 100)
	indefinite = append(indefinite, good[ctAt+2:ctAt+2+100]...)
	indefinite = append(indefinite, 0xff)
	indefinite = append(indefinite, good[ctAt+2+100:]...)

	// A sealed key in another encoding.
	k := MustMarshal(e.Keys[0])
	kAt := bytes.Index(good, k)
	reKey := append(append([]byte(nil), good[:kAt]...), longKey(k)...)
	reKey = append(reKey, good[kAt+len(k):]...)

	for name, data := range map[string][]byte{
		"key form":   reKey,
		"long head":  longHead,
		"extra":      withExtra,
		"order":      swapped,
		"indefinite": indefinite,
		"trailing":   append(append([]byte(nil), good...), 0),
		"truncated":  good[:len(good)-1],
		"empty":      nil,
		"not a map":  MustMarshal([]int{1}),
	} {
		if _, err := ParseEnvelope(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := ReadEnvelope(bytes.NewReader(data), int64(len(data)), io.Discard, nil); err == nil {
			t.Errorf("%s: accepted from a stream", name)
		}
	}
	if _, err := ParseEnvelope(good); err != nil {
		t.Fatal(err)
	}
}

// A delivery is its prefix followed by the envelope, and the prefix can be
// read off a stream without reading into the envelope, with or without
// meta.
func TestDeliveryPrefix(t *testing.T) {
	atLimit := MustMarshal(bytes.Repeat([]byte{7}, MaxMeta-3)) // a byte string of 4093 bytes: 4096 encoded
	if len(atLimit) != MaxMeta {
		t.Fatalf("meta at the limit is %d bytes", len(atLimit))
	}
	metas := map[string][]byte{
		"no meta":           nil,
		"meta":              MustMarshal(map[string]any{"note": "a test"}),
		"meta at the limit": atLimit,
	}
	for _, from := range []string{"abc@a.test", strings.Repeat("a", 30) + "@b.test", "x@" + strings.Repeat("d", 280)} {
		for name, meta := range metas {
			e := testEnvelope(2, 5000)
			env := MustMarshal(e)
			sum := sha256.Sum256(env)
			data := MustMarshal(Delivery{Envelope: e, From: from, Meta: meta, SHA256: sum[:]})
			prefix := DeliveryPrefix(from, meta, sum[:])
			if !bytes.Equal(data, append(append([]byte(nil), prefix...), env...)) {
				t.Fatalf("%d-byte sender, %s: delivery is not prefix + envelope", len(from), name)
			}
			r := bytes.NewReader(data)
			got, gotMeta, gotSum, n, err := ParseDeliveryPrefix(r)
			if err != nil || got != from || !bytes.Equal(gotMeta, meta) || (meta == nil) != (gotMeta == nil) || !bytes.Equal(gotSum, sum[:]) || n != len(prefix) {
				t.Fatalf("%d-byte sender, %s: %q %x %x %d %v", len(from), name, got, gotMeta, gotSum, n, err)
			}
			rest, _ := io.ReadAll(r)
			if !bytes.Equal(rest, env) {
				t.Fatalf("%s: prefix parser read into the envelope", name)
			}
			var d Delivery
			if err := Unmarshal(data, &d); err != nil || !bytes.Equal(d.Meta, meta) {
				t.Fatalf("%s: delivery does not decode: %v", name, err)
			}
		}
	}
	sum := make([]byte, sha256.Size)
	refused := map[string][]byte{}
	bad := DeliveryPrefix("abc@a.test", nil, sum)
	bad[0] = majorMap | 2
	refused["a map of two"] = bad
	bad = DeliveryPrefix("abc@a.test", []byte{0xa0}, sum)
	bad[0] = majorMap | 5
	refused["a map of five"] = bad
	refused["a 31-byte hash"] = DeliveryPrefix("abc@a.test", nil, sum[:31])
	long := append([]byte{majorMap | 3}, appendText(nil, "from")...)
	long = append(long, majorText|24, 5)
	long = append(long, "a@b.c"...)
	long = append(long, appendBytes(appendText(nil, "sha256"), sum)...)
	long = append(long, appendText(nil, "envelope")...)
	refused["a sender with a long head"] = long
	refused["a 400-byte sender"] = DeliveryPrefix(strings.Repeat("x", 400), nil, sum)
	over := MustMarshal(bytes.Repeat([]byte{7}, MaxMeta-2))
	refused["meta over the limit"] = DeliveryPrefix("abc@a.test", over, sum)
	refused["meta far over the limit"] = DeliveryPrefix("abc@a.test", bytes.Repeat([]byte{0x40}, 70000), sum)
	empty := append([]byte{majorMap | 4}, appendText(nil, "from")...)
	empty = append(empty, appendText(nil, "abc@a.test")...)
	empty = append(empty, appendText(nil, "meta")...)
	empty = append(empty, majorBytes)
	empty = append(empty, appendBytes(appendText(nil, "sha256"), sum)...)
	empty = append(empty, appendText(nil, "envelope")...)
	refused["empty meta"] = empty
	refused["meta that is not CBOR"] = DeliveryPrefix("abc@a.test", []byte{0x5f, 0x41}, sum)
	refused["meta of two items"] = DeliveryPrefix("abc@a.test", []byte{0x01, 0x02}, sum)
	text := append([]byte{majorMap | 4}, appendText(nil, "from")...)
	text = append(text, appendText(nil, "abc@a.test")...)
	text = append(text, appendText(nil, "meta")...)
	text = append(text, appendText(nil, "x")...)
	refused["meta as text"] = text
	metaLast := append([]byte{majorMap | 4}, appendText(nil, "from")...)
	metaLast = append(metaLast, appendText(nil, "abc@a.test")...)
	metaLast = append(metaLast, appendBytes(appendText(nil, "sha256"), sum)...)
	metaLast = append(metaLast, appendBytes(appendText(nil, "meta"), []byte{0xa0})...)
	metaLast = append(metaLast, appendText(nil, "envelope")...)
	refused["meta after sha256"] = metaLast
	for name, data := range refused {
		if _, _, _, _, err := ParseDeliveryPrefix(bytes.NewReader(data)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A request signed for a streamed body verifies against the hash of the
// body as it is read.
func TestSignRequestSum(t *testing.T) {
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	body := []byte("streamed body")
	sum := sha256.Sum256(body)
	req, _ := http.NewRequest(http.MethodPut, "https://a.test/v0/uploads/x/0", nil)
	if err := SignRequestSum(req, sum[:], HeaderDevice, "dev", k, now); err != nil {
		t.Fatal(err)
	}
	p, err := ParseRequestHeaders(req, HeaderDevice, now)
	if err != nil || !p.BodyHashed() {
		t.Fatal(err)
	}
	if err := p.VerifyFor("a.test", k.Public()); err != nil {
		t.Fatal(err)
	}
	if err := p.BodySum(sum[:]); err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("another body"))
	if err := p.BodySum(other[:]); err == nil {
		t.Fatal("another body accepted")
	}
	if err := SignRequestSum(req, sum[:31], HeaderDevice, "dev", k, now); err == nil {
		t.Fatal("a short hash signed")
	}
}

// longKey re-encodes the head of the first map value of an encoded sealed
// key in a longer form.
func longKey(k []byte) []byte {
	// a4 | 63 "enc" | 59 hi lo ...: the enc byte string has a two-byte
	// length; write it with four.
	out := append([]byte(nil), k[:5]...)
	out = append(out, majorBytes|26, 0, 0, k[6], k[7])
	return append(out, k[8:]...)
}

// A sealed key that claims more bytes than a key may have is refused
// before anything is allocated for it.
func TestReadEnvelopeBoundsKeys(t *testing.T) {
	e := testEnvelope(1, 10)
	good := MustMarshal(e)
	k := MustMarshal(e.Keys[0])
	at := bytes.Index(good, k)
	huge := append(append([]byte(nil), good[:at]...), majorMap|1, majorText|1, 'x', majorBytes|27, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	if _, err := ReadEnvelope(bytes.NewReader(huge), -1, io.Discard, nil); err == nil {
		t.Fatal("a huge key was accepted")
	}
	deep := append([]byte(nil), good[:at]...)
	for range 10 {
		deep = append(deep, majorArray|1)
	}
	deep = append(deep, 0)
	if _, err := ReadEnvelope(bytes.NewReader(deep), -1, io.Discard, nil); err == nil {
		t.Fatal("a deep key was accepted")
	}
}

// An envelope has at most MaxSealedKeys keys, and each has the sizes of its
// algorithms; it is refused before the first key past them is kept.
func TestSealedKeysHaveAMaximum(t *testing.T) {
	try := func(e Envelope) (stream, parsed error, kept int) {
		data := MustMarshal(e)
		_, stream = ReadEnvelope(bytes.NewReader(data), int64(len(data)), io.Discard, func(SealedKey) error { kept++; return nil })
		return stream, e.CheckShape(), kept
	}
	if stream, parsed, kept := try(testEnvelope(MaxSealedKeys, 10)); stream != nil || parsed != nil || kept != MaxSealedKeys {
		t.Fatalf("%d keys: %v, %v, %d kept", MaxSealedKeys, stream, parsed, kept)
	}
	if stream, parsed, kept := try(testEnvelope(MaxSealedKeys+1, 10)); stream == nil || parsed == nil || kept != 0 {
		t.Fatalf("one key more: %v, %v, %d kept", stream, parsed, kept)
	}
	for what, change := range map[string]func(*SealedKey){
		"no enc":         func(k *SealedKey) { k.Enc = nil },
		"a longer enc":   func(k *SealedKey) { k.Enc = RandomBytes(sealedEncSize + 1) },
		"a short key":    func(k *SealedKey) { k.SealedKey = RandomBytes(sealedKeySize - 1) },
		"a longer id":    func(k *SealedKey) { k.DeviceID = RandomBytes(DeviceIDSize + 1) },
		"a key too long": func(k *SealedKey) { k.SealedKey = RandomBytes(1000) },
	} {
		e := testEnvelope(2, 10)
		change(&e.Keys[1])
		if stream, parsed, kept := try(e); stream == nil || parsed == nil || kept != 1 {
			t.Errorf("%s: %v, %v, %d kept", what, stream, parsed, kept)
		}
	}
}
