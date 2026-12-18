// Package dearpost implements the objects and cryptography of the DearPost
// protocol, version 0.1. See PROTOCOL.md in the repository root.
package dearpost

import (
	"bytes"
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
	decMode, err = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		MaxArrayElements: 1 << 16,
		MaxMapPairs:      1 << 12,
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

// Unmarshal decodes CBOR into v. Duplicate map keys are rejected.
func Unmarshal(data []byte, v any) error {
	if err := decMode.Unmarshal(data, v); err != nil {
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
