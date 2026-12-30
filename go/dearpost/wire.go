package dearpost

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// Envelopes as bytes. A post office stores and passes on an envelope as
// the bytes it received, without decoding and encoding it again, so it
// never needs more than one copy of a large envelope in memory, and it
// streams a delivery into its cache as the bytes arrive (sections 8.3 and
// 10.2). That is safe because the deterministic encoding of an envelope is
// unique: ParseEnvelope accepts exactly that encoding.

// CBOR major types used here.
const (
	majorBytes = 2 << 5
	majorText  = 3 << 5
	majorArray = 4 << 5
	majorMap   = 5 << 5
)

// appendHead appends a CBOR head of the given major type in its shortest
// form, as deterministic encoding requires.
func appendHead(dst []byte, major byte, v uint64) []byte {
	switch {
	case v < 24:
		return append(dst, major|byte(v))
	case v <= 0xff:
		return append(dst, major|24, byte(v))
	case v <= 0xffff:
		return append(dst, major|25, byte(v>>8), byte(v))
	case v <= 0xffffffff:
		return append(dst, major|26, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst, major|27, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func appendText(dst []byte, s string) []byte {
	return append(appendHead(dst, majorText, uint64(len(s))), s...)
}

func appendBytes(dst, b []byte) []byte {
	return append(appendHead(dst, majorBytes, uint64(len(b))), b...)
}

// ciphertextLen decodes the head of the ciphertext byte string and keeps
// only its length, so parsing an envelope never copies the ciphertext.
type ciphertextLen uint64

func (c *ciphertextLen) UnmarshalCBOR(data []byte) error {
	if len(data) == 0 || data[0]&0xe0 != majorBytes {
		return errors.New("dearpost: ciphertext is not a byte string")
	}
	n, head, err := readHeadArg(data)
	if err != nil {
		return err
	}
	if uint64(len(data)-head) != n {
		return errors.New("dearpost: malformed ciphertext")
	}
	*c = ciphertextLen(n)
	return nil
}

// readHeadArg returns the argument of the CBOR head at the start of data
// and the length of the head. Indefinite lengths are refused.
func readHeadArg(data []byte) (arg uint64, n int, err error) {
	info := data[0] & 0x1f
	switch {
	case info < 24:
		return uint64(info), 1, nil
	case info <= 27:
		n = 1 << (info - 24) // 1, 2, 4 or 8 bytes
		if len(data) < 1+n {
			return 0, 0, errors.New("dearpost: truncated CBOR head")
		}
		for _, b := range data[1 : 1+n] {
			arg = arg<<8 | uint64(b)
		}
		return arg, 1 + n, nil
	default:
		return 0, 0, errors.New("dearpost: indefinite or reserved CBOR length")
	}
}

// envelopeFields are the fields of an envelope except its ciphertext,
// whose length alone is decoded.
type envelopeFields struct {
	V          string        `cbor:"v"`
	Kind       string        `cbor:"kind,omitempty"`
	EnvelopeID []byte        `cbor:"envelope_id"`
	To         string        `cbor:"to"`
	Keys       []SealedKey   `cbor:"keys"`
	Nonce      []byte        `cbor:"nonce"`
	Ciphertext ciphertextLen `cbor:"ciphertext"`
}

// envelopeFrame returns the deterministic encoding of an envelope with a
// ciphertext of n bytes, split around the ciphertext: data is head ||
// ciphertext || tail. Map keys sort by their encoded bytes (RFC 8949,
// section 4.2.1), so the order is v, to, keys, kind (old email only),
// nonce, ciphertext, envelope_id.
func envelopeFrame(e *Envelope, n uint64) (head, tail []byte, err error) {
	keys, err := Marshal(e.Keys)
	if err != nil {
		return nil, nil, err
	}
	fields := uint64(6)
	if e.Kind != "" {
		fields++
	}
	head = make([]byte, 0, 64+len(e.V)+len(e.To)+len(keys)+len(e.Kind)+len(e.Nonce))
	head = appendHead(head, majorMap, fields)
	head = appendText(head, "v")
	head = appendText(head, e.V)
	head = appendText(head, "to")
	head = appendText(head, e.To)
	head = appendText(head, "keys")
	head = append(head, keys...)
	if e.Kind != "" {
		head = appendText(head, "kind")
		head = appendText(head, e.Kind)
	}
	head = appendText(head, "nonce")
	head = appendBytes(head, e.Nonce)
	head = appendText(head, "ciphertext")
	head = appendHead(head, majorBytes, n)
	tail = appendText(nil, "envelope_id")
	tail = appendBytes(tail, e.EnvelopeID)
	return head, tail, nil
}

// ParseEnvelope decodes an envelope from its deterministic CBOR encoding
// without copying the ciphertext: the Ciphertext of the result is a slice
// of data. It fails unless data is exactly the deterministic encoding of
// the envelope it describes (no other field, order or form), so a post
// office may store and pass on data itself. It reads letters and the old
// email a post office seals (section 12.5); it does not check the shape,
// see CheckShape.
func ParseEnvelope(data []byte) (Envelope, error) {
	var f envelopeFields
	if err := Unmarshal(data, &f); err != nil {
		return Envelope{}, err
	}
	e := Envelope{V: f.V, Kind: f.Kind, EnvelopeID: f.EnvelopeID, To: f.To, Keys: f.Keys, Nonce: f.Nonce}
	head, tail, err := envelopeFrame(&e, uint64(f.Ciphertext))
	if err != nil {
		return Envelope{}, err
	}
	n := uint64(f.Ciphertext)
	if uint64(len(data)) != uint64(len(head))+n+uint64(len(tail)) ||
		!bytes.Equal(data[:len(head)], head) || !bytes.Equal(data[len(data)-len(tail):], tail) {
		return Envelope{}, errors.New("dearpost: envelope is not in deterministic encoding")
	}
	e.Ciphertext = data[len(head) : len(head)+int(n) : len(head)+int(n)]
	return e, nil
}

// EnvelopeInfo describes an envelope read as a stream: everything but its
// sealed keys and ciphertext, which pass by.
type EnvelopeInfo struct {
	V             string
	Kind          string // EnvelopeKindLetter or EnvelopeKindOldEmail
	To            string
	EnvelopeID    []byte
	Nonce         []byte
	Keys          int   // sealed keys
	CiphertextLen int64 // bytes of ciphertext
	Size          int64 // bytes of the whole encoding
}

// CheckShape is Envelope.CheckShape for an envelope read as a stream.
func (i EnvelopeInfo) CheckShape() error {
	if i.V != Version {
		return fmt.Errorf("dearpost: unsupported envelope version %q", i.V)
	}
	if len(i.EnvelopeID) != EnvelopeIDSize || len(i.Nonce) != 12 || i.Keys == 0 || i.Keys > MaxSealedKeys ||
		i.Kind != EnvelopeKindLetter && i.Kind != EnvelopeKindOldEmail {
		return errors.New("dearpost: malformed envelope")
	}
	if to, err := NormalizeAddress(i.To); err != nil || to != i.To {
		return ErrAddressSyntax
	}
	if i.Size > MaxEnvelopeSize {
		return ErrEnvelopeTooLarge
	}
	return nil
}

// Bounds for reading an envelope as a stream: fields other than the keys
// and the ciphertext are short, and one sealed key takes 1.2 KB.
const (
	maxStreamText = 512
	maxSealedKey  = 2 << 10
)

// ReadEnvelope reads the deterministic encoding of an envelope from r, and
// not a byte more, holding at most one sealed key in memory: each sealed
// key goes to key (if not nil), the ciphertext to ciphertext (io.Discard to
// skip it). It accepts what ParseEnvelope accepts, if its keys have the
// number and the sizes that CheckShape asks for: a key that has not is
// refused as it comes. size, if not negative, is the length the encoding must have, so a short or long body
// fails before its ciphertext is read.
func ReadEnvelope(r io.Reader, size int64, ciphertext io.Writer, key func(SealedKey) error) (EnvelopeInfo, error) {
	sr := &streamReader{r: r}
	var info EnvelopeInfo
	fail := func(err error) (EnvelopeInfo, error) {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return EnvelopeInfo{}, err
	}
	// Six fields, or seven with the kind of an old email envelope.
	fields, err := sr.head(majorMap)
	if err != nil {
		return fail(err)
	}
	if fields != 6 && fields != 7 {
		return fail(errors.New("dearpost: malformed envelope"))
	}
	if err = sr.expect(appendText(nil, "v")); err == nil {
		info.V, err = sr.text()
	}
	if err == nil {
		if err = sr.expect(appendText(nil, "to")); err == nil {
			info.To, err = sr.text()
		}
	}
	if err == nil {
		err = sr.expect(appendText(nil, "keys"))
	}
	var n uint64
	if err == nil {
		n, err = sr.head(majorArray)
	}
	if err != nil {
		return fail(err)
	}
	if n == 0 || n > MaxSealedKeys {
		return fail(errors.New("dearpost: malformed envelope"))
	}
	info.Keys = int(n)
	buf := make([]byte, 0, 2048)
	for range n {
		buf = buf[:0]
		if buf, err = sr.item(buf, maxSealedKey, 4); err != nil {
			return fail(err)
		}
		var k SealedKey
		if err := Unmarshal(buf, &k); err != nil {
			return fail(err)
		}
		if again, err := Marshal(k); err != nil || !bytes.Equal(again, buf) {
			return fail(errors.New("dearpost: envelope is not in deterministic encoding"))
		}
		if err := k.checkShape(); err != nil {
			return fail(err)
		}
		if key != nil {
			if err := key(k); err != nil {
				return fail(err)
			}
		}
	}
	if fields == 7 {
		// A letter has no kind: an empty one is not the shortest form.
		if err = sr.expect(appendText(nil, "kind")); err == nil {
			info.Kind, err = sr.text()
		}
		if err == nil && info.Kind == "" {
			err = errors.New("dearpost: envelope is not in deterministic encoding")
		}
		if err != nil {
			return fail(err)
		}
	}
	if err = sr.expect(appendText(nil, "nonce")); err == nil {
		info.Nonce, err = sr.bytes()
	}
	if err == nil {
		err = sr.expect(appendText(nil, "ciphertext"))
	}
	var ct uint64
	if err == nil {
		ct, err = sr.head(majorBytes)
	}
	if err != nil {
		return fail(err)
	}
	tail := int64(len(appendText(nil, "envelope_id"))) + 1 + EnvelopeIDSize
	if ct > MaxEnvelopeSize || (size >= 0 && sr.n+int64(ct)+tail != size) {
		return fail(errors.New("dearpost: envelope length does not match its body"))
	}
	if ciphertext == nil {
		ciphertext = io.Discard
	}
	m, err := io.CopyN(ciphertext, sr.r, int64(ct))
	sr.n += m
	if err != nil {
		return fail(err)
	}
	info.CiphertextLen = int64(ct)
	if err = sr.expect(appendText(nil, "envelope_id")); err == nil {
		info.EnvelopeID, err = sr.bytes()
	}
	if err != nil {
		return fail(err)
	}
	info.Size = sr.n
	return info, nil
}

// streamReader reads deterministic CBOR from a stream without reading
// ahead.
type streamReader struct {
	r   io.Reader
	n   int64 // bytes read
	one [9]byte
}

func (s *streamReader) read(p []byte) error {
	k, err := io.ReadFull(s.r, p)
	s.n += int64(k)
	return err
}

// expect reads exactly want.
func (s *streamReader) expect(want []byte) error {
	got := make([]byte, len(want))
	if err := s.read(got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("dearpost: envelope is not in deterministic encoding")
	}
	return nil
}

// headAny reads a head in its shortest form and returns its major type
// and argument.
func (s *streamReader) headAny() (byte, uint64, error) {
	if err := s.read(s.one[:1]); err != nil {
		return 0, 0, err
	}
	major, info := s.one[0]&0xe0, s.one[0]&0x1f
	if info < 24 {
		return major, uint64(info), nil
	}
	if info > 27 {
		return 0, 0, errors.New("dearpost: indefinite or reserved CBOR length")
	}
	k := 1 << (info - 24)
	if err := s.read(s.one[1 : 1+k]); err != nil {
		return 0, 0, err
	}
	var v uint64
	for _, b := range s.one[1 : 1+k] {
		v = v<<8 | uint64(b)
	}
	if !bytes.Equal(appendHead(nil, major, v), s.one[:1+k]) {
		return 0, 0, errors.New("dearpost: envelope is not in deterministic encoding")
	}
	return major, v, nil
}

func (s *streamReader) head(major byte) (uint64, error) {
	m, v, err := s.headAny()
	if err == nil && m != major {
		err = errors.New("dearpost: malformed envelope")
	}
	return v, err
}

func (s *streamReader) text() (string, error) {
	n, err := s.head(majorText)
	if err != nil {
		return "", err
	}
	if n > maxStreamText {
		return "", errors.New("dearpost: malformed envelope")
	}
	b := make([]byte, n)
	if err := s.read(b); err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *streamReader) bytes() ([]byte, error) {
	n, err := s.head(majorBytes)
	if err != nil {
		return nil, err
	}
	if n > maxStreamText {
		return nil, errors.New("dearpost: malformed envelope")
	}
	b := make([]byte, n)
	if err := s.read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// item appends one whole CBOR item of definite length to dst, at most
// limit bytes and depth levels deep.
func (s *streamReader) item(dst []byte, limit, depth int) ([]byte, error) {
	if limit <= 0 {
		return dst, errors.New("dearpost: sealed key too large")
	}
	start := s.n
	major, v, err := s.headAny()
	if err != nil {
		return dst, err
	}
	dst = appendHead(dst, major, v)
	switch major {
	case 0, 1 << 5, 7 << 5: // integers, simple values and floats
		return dst, nil
	case majorBytes, majorText:
		if v > uint64(limit) {
			return dst, errors.New("dearpost: sealed key too large")
		}
		at := len(dst)
		dst = append(dst, make([]byte, v)...)
		return dst, s.read(dst[at:])
	case majorArray, majorMap:
		if depth == 0 {
			return dst, errors.New("dearpost: sealed key nested too deep")
		}
		items := v
		if major == majorMap {
			items *= 2
		}
		for range items {
			if dst, err = s.item(dst, limit-int(s.n-start), depth-1); err != nil {
				return dst, err
			}
			if s.n-start > int64(limit) {
				return dst, errors.New("dearpost: sealed key too large")
			}
		}
		return dst, nil
	default: // tags
		return dst, errors.New("dearpost: tag in a sealed key")
	}
}

// A delivery between post offices (section 10.2) is deterministic CBOR,
// so its encoding is the delivery prefix, which names the sender, the
// meta if any and the hash of the envelope, followed by the encoded
// envelope: a receiving post office reads the prefix and streams the
// envelope into its cache as it arrives.

// maxDeliveryFrom bounds the sender address in a delivery prefix; an
// address has at most 32 + 1 + 253 characters.
const maxDeliveryFrom = 320

// DeliveryPrefix returns the encoding of a delivery from the given sender,
// with meta (nil or empty: none), up to its envelope, whose encoding has
// the SHA-256 sum: Marshal(Delivery{Envelope: e, From: from, Meta: meta,
// SHA256: sum}) equals DeliveryPrefix(from, meta, sum) followed by
// Marshal(e).
func DeliveryPrefix(from string, meta, sum []byte) []byte {
	pairs := uint64(3)
	if len(meta) > 0 {
		pairs = 4
	}
	b := appendHead(make([]byte, 0, 64+len(from)+len(meta)), majorMap, pairs)
	b = appendText(b, "from")
	b = appendText(b, from)
	if len(meta) > 0 {
		b = appendText(b, "meta")
		b = appendBytes(b, meta)
	}
	b = appendText(b, "sha256")
	b = appendBytes(b, sum)
	return appendText(b, "envelope")
}

// ParseDeliveryPrefix reads a delivery prefix from r, and no byte more.
// It returns the sender address as written, the meta (nil if none), the
// SHA-256 the delivery names for its envelope, and the length of the
// prefix. Meta must be one well-formed CBOR item of at most
// MaxMeta bytes.
func ParseDeliveryPrefix(r io.Reader) (from string, meta, sum []byte, n int, err error) {
	var b [9]byte
	read := func(k int) ([]byte, error) {
		if _, err := io.ReadFull(r, b[:k]); err != nil {
			return nil, err
		}
		n += k
		return b[:k], nil
	}
	expect := func(want []byte) error {
		got, err := read(len(want))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errNotDelivery
		}
		return nil
	}
	// length reads the head of a text or byte string in deterministic
	// form and returns its length, at most limit.
	length := func(major byte, what string, limit int) (int, error) {
		h, err := read(1)
		if err != nil {
			return 0, err
		}
		var size int
		switch info := h[0] & 0x1f; {
		case h[0]&0xe0 != major:
			return 0, fmt.Errorf("dearpost: delivery %s has the wrong type", what)
		case info < 24:
			size = int(info)
		case info == 24:
			x, err := read(1)
			if err != nil {
				return 0, err
			}
			size = int(x[0])
			if size < 24 {
				return 0, errNotDeterministic
			}
		case info == 25:
			x, err := read(2)
			if err != nil {
				return 0, err
			}
			size = int(x[0])<<8 | int(x[1])
			if size <= 0xff {
				return 0, errNotDeterministic
			}
		default:
			return 0, fmt.Errorf("dearpost: delivery %s longer than %d bytes", what, limit)
		}
		if size > limit {
			return 0, fmt.Errorf("dearpost: delivery %s longer than %d bytes", what, limit)
		}
		return size, nil
	}
	h, err := read(1)
	if err != nil {
		return "", nil, nil, n, err
	}
	if h[0] != majorMap|3 && h[0] != majorMap|4 {
		return "", nil, nil, n, errNotDelivery
	}
	withMeta := h[0] == majorMap|4
	if err := expect(appendText(nil, "from")); err != nil {
		return "", nil, nil, n, err
	}
	size, err := length(majorText, "sender", maxDeliveryFrom)
	if err != nil {
		return "", nil, nil, n, err
	}
	addr := make([]byte, size)
	if _, err := io.ReadFull(r, addr); err != nil {
		return "", nil, nil, n, err
	}
	n += size
	if withMeta {
		if err := expect(appendText(nil, "meta")); err != nil {
			return "", nil, nil, n, err
		}
		size, err := length(majorBytes, "meta", MaxMeta)
		if err != nil {
			return "", nil, nil, n, err
		}
		if size == 0 {
			// An empty meta is no meta, and is encoded without the key.
			return "", nil, nil, n, errNotDeterministic
		}
		meta = make([]byte, size)
		if _, err := io.ReadFull(r, meta); err != nil {
			return "", nil, nil, n, err
		}
		n += size
		if err := decMode.Wellformed(meta); err != nil {
			return "", nil, nil, n, fmt.Errorf("dearpost: delivery meta is not one CBOR item: %w", err)
		}
	}
	if err := expect(appendText(nil, "sha256")); err != nil {
		return "", nil, nil, n, err
	}
	if err := expect(appendHead(nil, majorBytes, sha256.Size)); err != nil {
		return "", nil, nil, n, errors.New("dearpost: delivery hash is not a SHA-256")
	}
	sum = make([]byte, sha256.Size)
	if _, err := io.ReadFull(r, sum); err != nil {
		return "", nil, nil, n, err
	}
	n += sha256.Size
	if err := expect(appendText(nil, "envelope")); err != nil {
		return "", nil, nil, n, err
	}
	return string(addr), meta, sum, n, nil
}

var (
	errNotDelivery      = errors.New("dearpost: not a delivery")
	errNotDeterministic = errors.New("dearpost: delivery prefix not in deterministic encoding")
)
