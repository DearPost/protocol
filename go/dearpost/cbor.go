// Package dearpost implements the objects and cryptography of the DearPost
// protocol, version 0.1. See PROTOCOL.md in the repository root.
package dearpost

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Version is the protocol version carried in every object.
const Version = "0.1"

var (
	encMode cbor.UserBufferEncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	opts := cbor.CoreDetEncOptions()
	opts.NilContainers = cbor.NilContainerAsEmpty
	encMode, err = opts.UserBufferEncMode()
	if err != nil {
		panic(err)
	}
	// A map key names a field only as written: "From" is not "from" but
	// a field this version does not know.
	decMode, err = cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		MaxArrayElements:  1 << 16,
		MaxMapPairs:       1 << 12,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		panic(err)
	}
}

// Marshal encodes v as deterministic CBOR (RFC 8949, section 4.2.1).
//
// It does not use the CBOR library's buffer pool: that pool keeps buffers
// of any size, so after encoding a few large envelopes it would hold tens
// of megabytes that no budget accounts for. For a large value whose size
// is known, MarshalAppend avoids the growing copies as well.
func Marshal(v any) ([]byte, error) {
	b, err := MarshalAppend(nil, v)
	if err != nil {
		return nil, err
	}
	if cap(b)-len(b) > len(b)/4+64 {
		b = append([]byte(nil), b...) // do not keep the slack of the last growth
	}
	return b, nil
}

// MarshalAppend appends the deterministic CBOR encoding of v to dst and
// returns the extended slice. With enough spare capacity in dst it does
// not allocate.
func MarshalAppend(dst []byte, v any) ([]byte, error) {
	buf := bytes.NewBuffer(dst)
	if err := encMode.MarshalToBuffer(v, buf); err != nil {
		return dst, err
	}
	return buf.Bytes(), nil
}

// ErrDecodeLimit says that data was refused by a limit that keeps decoding
// cheap, not because it is malformed. No message of this version comes near
// one, so a post office counts these refusals: many of them mean that a
// limit became too small, or that somebody tries to use it up.
var ErrDecodeLimit = errors.New("dearpost: over a limit of the decoder")

// Unmarshal decodes CBOR into v. Duplicate map keys are rejected.
func Unmarshal(data []byte, v any) error {
	if err := decMode.Unmarshal(data, v); err != nil {
		var elements *cbor.MaxArrayElementsError
		var pairs *cbor.MaxMapPairsError
		var levels *cbor.MaxNestedLevelError
		if errors.As(err, &elements) || errors.As(err, &pairs) || errors.As(err, &levels) {
			return fmt.Errorf("%w: %w", ErrDecodeLimit, err)
		}
		return fmt.Errorf("dearpost: decode: %w", err)
	}
	return nil
}

// MustMarshal is Marshal for values that cannot fail to encode.
func MustMarshal(v any) []byte {
	b, err := Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// boundedObject is an object that holds plaintext and knows an upper bound
// of the length of its encoding.
type boundedObject interface {
	encodedBound() int
}

// marshalPrivate appends the encoding of v to prefix in a buffer of its
// own, with room for bound more bytes. Marshal encodes into buffers that
// the encoder keeps in a shared pool for the next caller, so a copy of
// what it encoded stays in memory; here the caller holds the only copy and
// wipes it. The buffer is never grown, which would leave the part written
// so far behind: an encoding longer than bound is wiped and refused.
func marshalPrivate(prefix []byte, v any, bound int) ([]byte, error) {
	backing := make([]byte, 0, len(prefix)+bound)
	buf := bytes.NewBuffer(backing)
	buf.Write(prefix)
	err := encMode.MarshalToBuffer(v, buf)
	out := buf.Bytes()
	if err == nil && (cap(out) != cap(backing) || len(out) == 0 || &out[0] != &backing[:1][0]) {
		clear(out)
		err = errors.New("dearpost: encoding longer than its bound")
	}
	if err != nil {
		clear(backing[:cap(backing)])
		return nil, err
	}
	return out, nil
}
