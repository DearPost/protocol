package dearpost

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"unicode/utf8"
)

// received is what a signed object keeps of the bytes it was decoded from.
type received struct {
	raw []byte
	// sum is SHA-256 of this version's encoding of the fields as
	// decoded, to tell whether they changed since.
	sum [sha256.Size]byte
}

// newReceived keeps raw for fields f, just decoded from it.
func newReceived[F any](raw []byte, f F) (received, error) {
	sum, err := encodingSum(f, len(raw))
	if err != nil {
		return received{}, err
	}
	return received{raw: raw, sum: sum}, nil
}

// encodingSum hashes this version's encoding of f. f may hold plain text,
// such as a letter: the encoding is made in a buffer of its own, sized so
// that it does not grow, and wiped.
func encodingSum[F any](f F, sizeHint int) ([sha256.Size]byte, error) {
	b, err := MarshalAppend(make([]byte, 0, sizeHint+64), f)
	defer clear(b)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// receivedBytes returns the bytes an object was decoded from if its fields
// f are still as decoded, and nil otherwise or if it was built here.
func receivedBytes[F any](r received, f F) []byte {
	if r.raw == nil {
		return nil
	}
	if sum, err := encodingSum(f, len(r.raw)); err != nil || sum != r.sum {
		return nil
	}
	return r.raw
}

// marshalReceived encodes an object as received while its fields f are
// as decoded, and otherwise as this version encodes f.
func marshalReceived[F any](r received, f F) ([]byte, error) {
	if raw := receivedBytes(r, f); raw != nil {
		return raw, nil
	}
	return Marshal(f)
}

// Signed objects as received (PROTOCOL.md, sections 3.2 and 17).
//
// A signature covers the object exactly as its signer encoded it. A later
// version may add fields that this version does not know: a reader that
// decoded the object and encoded it again would drop them and the
// signature would no longer verify. So a signed object keeps the bytes it
// was decoded from, verifies its signature over them, and is encoded again
// as those bytes, never as an encoding of its own. Fields it does not know
// are covered by the signature, passed on with the object and otherwise
// ignored.
//
// The received bytes stand for the object only while its fields are as
// decoded: an object changed after decoding is encoded, and its signature
// checked, as this version encodes its fields, so that a change is never
// hidden behind the bytes it was decoded from. Signing an object drops
// them.

// ErrNotDeterministic says that the bytes of a signed object are not
// deterministic CBOR as section 3.2 defines it.
var ErrNotDeterministic = errors.New("dearpost: not deterministic CBOR")

// maxNesting bounds the depth of arrays and maps in a received object.
const maxNesting = 32

// CheckDeterministic reports whether data is exactly one CBOR data item in
// the deterministic encoding of section 3.2: every head in its shortest
// form, every length definite, text strings in UTF-8, map keys in the
// bytewise order of their encodings and each once, and only the types the
// protocol uses: integers, byte and text strings, arrays, maps, false, true
// and null. Tags, floating-point numbers and other simple values are
// refused. It reads data in place and allocates nothing.
func CheckDeterministic(data []byte) error {
	end, err := skipItem(data, 0, 0)
	if err != nil {
		return err
	}
	if end != len(data) {
		return fmt.Errorf("%w: bytes after the item", ErrNotDeterministic)
	}
	return nil
}

func notDet(what string) error { return fmt.Errorf("%w: %s", ErrNotDeterministic, what) }

// head reads the head of the item at off: its major type, its argument and
// where its content starts. The argument must be in its shortest form.
func head(data []byte, off int) (major byte, arg uint64, next int, err error) {
	if off >= len(data) {
		return 0, 0, 0, notDet("cut short")
	}
	b := data[off]
	major, ai := b>>5, b&0x1f
	off++
	var n int
	switch {
	case ai < 24:
		return major, uint64(ai), off, nil
	case ai == 24:
		n = 1
	case ai == 25:
		n = 2
	case ai == 26:
		n = 4
	case ai == 27:
		n = 8
	case ai == 31:
		return 0, 0, 0, notDet("indefinite length")
	default:
		return 0, 0, 0, notDet("reserved additional information")
	}
	if len(data)-off < n {
		return 0, 0, 0, notDet("cut short")
	}
	for _, c := range data[off : off+n] {
		arg = arg<<8 | uint64(c)
	}
	// The shortest form: 1 byte for values from 24, 2 from 256, 4 from
	// 65536, 8 from 2^32.
	if min := [...]uint64{1: 24, 2: 1 << 8, 4: 1 << 16, 8: 1 << 32}[n]; arg < min {
		return 0, 0, 0, notDet("head not in its shortest form")
	}
	return major, arg, off + n, nil
}

// skipItem checks the item at off and returns where it ends.
func skipItem(data []byte, off, depth int) (int, error) {
	major, arg, next, err := head(data, off)
	if err != nil {
		return 0, err
	}
	rest := uint64(len(data) - next)
	switch major {
	case 0, 1: // unsigned and negative integers
		return next, nil
	case 2, 3: // byte and text strings
		if arg > rest {
			return 0, notDet("cut short")
		}
		end := next + int(arg)
		if major == 3 && !utf8.Valid(data[next:end]) {
			return 0, notDet("text not in UTF-8")
		}
		return end, nil
	case 4, 5: // arrays and maps
		if depth >= maxNesting {
			return 0, notDet("nested too deep")
		}
		items := arg
		if major == 5 {
			if arg > rest/2 {
				return 0, notDet("cut short")
			}
			items = 2 * arg
		}
		if items > rest { // every item takes at least a byte
			return 0, notDet("cut short")
		}
		var prevKey []byte
		for i := uint64(0); i < items; i++ {
			end, err := skipItem(data, next, depth+1)
			if err != nil {
				return 0, err
			}
			if major == 5 && i%2 == 0 {
				key := data[next:end]
				if prevKey != nil && bytes.Compare(prevKey, key) >= 0 {
					return 0, notDet("map keys out of order or repeated")
				}
				prevKey = key
			}
			next = end
		}
		return next, nil
	case 6:
		return 0, notDet("tag")
	default: // 7: simple values and floating point
		if data[off]&0x1f < 20 || data[off]&0x1f > 22 {
			return 0, notDet("simple value other than false, true or null, or a floating-point number")
		}
		return next, nil
	}
}

// atValue returns data from the value of the text key of the encoded CBOR
// map at its start on, or nil if there is no such map or key. It reads
// data in place, up to that value, and allocates nothing.
func atValue(data []byte, key string) []byte {
	major, n, off, err := head(data, 0)
	if err != nil || major != 5 {
		return nil
	}
	for range n {
		kMajor, _, kText, err := head(data, off)
		if err != nil {
			return nil
		}
		kEnd, err := skipItem(data, off, 1)
		if err != nil {
			return nil
		}
		if kMajor == 3 && string(data[kText:kEnd]) == key {
			return data[kEnd:]
		}
		if off, err = skipItem(data, kEnd, 1); err != nil {
			return nil
		}
	}
	return nil
}

// minKeyed is less than any object with a post-quantum public key takes
// encoded: a prekey's key alone has 1216 bytes, a certificate's 1984 each,
// and the signature on either another 3373. It leaves room for a later
// version that signs a whole stock of prekeys at once.
const minKeyed = 1 << 10

// KeyList is a list of objects that each hold a post-quantum public key:
// device certificates or prekeys. Every element becomes a large struct with
// its received bytes, so a list of one byte elements would cost about two
// thousand times its size to decode. A list too short for the keys of its
// elements holds one that cannot verify, and is refused before anything is
// allocated for it. This does not bound how many elements a list has.
type KeyList[T any] []T

// UnmarshalCBOR decodes the list if it is long enough for its elements.
func (l *KeyList[T]) UnmarshalCBOR(data []byte) error {
	return decodeList(data, minKeyed, (*[]T)(l))
}

// decodeList decodes an array into list, unless it has less than least bytes
// for each of its elements.
func decodeList[T any](data []byte, least int, list *[]T) error {
	major, n, off, err := head(data, 0)
	if err != nil {
		return err // also a list of indefinite length, whose elements are not counted
	}
	if major == 4 && n > uint64((len(data)-off)/least) {
		return fmt.Errorf("%w: list too short for its elements", ErrDecodeLimit)
	}
	return decMode.Unmarshal(data, list)
}

// cborEntry is one key and value of an encoded CBOR map, as encoded.
type cborEntry struct{ key, value []byte }

// mapEntries splits an encoded CBOR map, checked by CheckDeterministic,
// into its entries, keeping the bytes of each as they are.
func mapEntries(data []byte) ([]cborEntry, error) {
	major, n, off, err := head(data, 0)
	if err != nil {
		return nil, err
	}
	if major != 5 {
		return nil, errors.New("dearpost: not a CBOR map")
	}
	if n > uint64(len(data)-off)/2 {
		return nil, notDet("cut short")
	}
	entries := make([]cborEntry, 0, n)
	for range n {
		kEnd, err := skipItem(data, off, 1)
		if err != nil {
			return nil, err
		}
		vEnd, err := skipItem(data, kEnd, 1)
		if err != nil {
			return nil, err
		}
		entries = append(entries, cborEntry{data[off:kEnd], data[kEnd:vEnd]})
		off = vEnd
	}
	if off != len(data) {
		return nil, notDet("bytes after the map")
	}
	return entries, nil
}

// appendMap appends a CBOR map of the given entries, in their order.
func appendMap(dst []byte, entries []cborEntry) []byte {
	switch n := len(entries); {
	case n < 24:
		dst = append(dst, 0xa0|byte(n))
	case n <= 0xff:
		dst = append(dst, 0xb8, byte(n))
	default:
		dst = append(dst, 0xb9, byte(n>>8), byte(n))
	}
	for _, e := range entries {
		dst = append(dst, e.key...)
		dst = append(dst, e.value...)
	}
	return dst
}

// receivedSignedBytes returns what a signature of a received object
// covers (section 3.2): "DearPost-v0.1:" || objectType || 0x00 || the
// object as received without its entry named without, the count of its
// map one less. The other entries are taken byte for byte, fields this
// version does not know included. The result may hold plain text, such as
// a letter, which the caller wipes.
func receivedSignedBytes(objectType string, raw []byte, without string) ([]byte, error) {
	entries, err := mapEntries(raw)
	if err != nil {
		return nil, err
	}
	key := MustMarshal(without)
	size := len("DearPost-v"+Version+":") + len(objectType) + 1 + 3
	kept := entries[:0:0]
	for _, e := range entries {
		if !bytes.Equal(e.key, key) {
			kept = append(kept, e)
			size += len(e.key) + len(e.value)
		}
	}
	out := make([]byte, 0, size)
	out = append(out, "DearPost-v"+Version+":"...)
	out = append(out, objectType...)
	out = append(out, 0)
	return appendMap(out, kept), nil
}

// decodeReceived checks that data is deterministic CBOR and decodes it into
// f, the fields of a signed object without its CBOR methods. The object
// keeps a copy of data: the decoder may reuse its buffer.
func decodeReceived[F any](data []byte, f *F) (received, error) {
	if err := CheckDeterministic(data); err != nil {
		return received{}, err
	}
	if err := decMode.Unmarshal(data, f); err != nil {
		return received{}, err
	}
	return newReceived(bytes.Clone(data), *f)
}

// verifySigned checks the signature of an object: over its received bytes
// without the signature entry if it was received, or over the encoding of
// unsigned if it was built here.
func verifySigned(p HybridPublicKey, objectType string, raw []byte, without string, unsigned func() any, sig HybridSignature) error {
	if raw == nil {
		return verifyObject(p, objectType, unsigned(), sig)
	}
	msg, err := receivedSignedBytes(objectType, raw, without)
	if err != nil {
		return err
	}
	defer clear(msg)
	if err := p.VerifyRaw(msg, sig); err != nil {
		return fmt.Errorf("%s: %w", objectType, err)
	}
	return nil
}

// signedBytesFor returns the bytes a signature of an object covers, as
// verifySigned computes them.
func signedBytesFor(objectType string, raw []byte, without string, unsigned func() any) ([]byte, error) {
	if raw == nil {
		return SignedBytes(objectType, unsigned())
	}
	return receivedSignedBytes(objectType, raw, without)
}
