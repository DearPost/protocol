package dearpost

import (
	"bytes"
	"encoding/base64"
	"errors"
)

// What travels with an envelope besides the envelope itself: the meta of a
// delivery between post offices (section 10.2) and of a device's post
// (section 9.5). The envelope is never changed on its way: the bytes a
// device posts are the bytes the recipient's devices get, so its SHA-256
// names it at every post office. Fields added later go into the meta, so
// that the envelope stays the last field of a delivery and a post office
// can read everything before it without the envelope.

// MaxMeta bounds the encoding of a meta, in bytes.
const MaxMeta = 4 << 10

// HeaderMeta carries the meta of POST /v0/envelopes (section 9.5).
const HeaderMeta = "DearPost-Meta"

// DeliveryMeta is what the sending post office tells about the envelope
// of a delivery (section 10.2).
type DeliveryMeta struct {
	// Acceptance is the sending post office's statement that the sender
	// wrote to the recipient (section 13.2), for the recipient's devices.
	// The receiving post office passes it on without checking it.
	Acceptance *Acceptance `cbor:"acceptance,omitempty"`
	// Acceptances are those the sender holds from the recipient that the
	// sending post office did not issue (section 13.2): with a valid one
	// of the receiving post office the envelope is a reply.
	Acceptances []Acceptance `cbor:"acceptances,omitempty"`
	// ReportTag is set only on first letters (section 13.2): the sending
	// post office's proof that it passed this first letter from the sender
	// to the receiving domain, 1 to MaxDeliveryTag bytes (section 13.3).
	// The receiving post office returns it with a report about the
	// envelope.
	ReportTag []byte `cbor:"report_tag,omitempty"`
}

// PostMeta is what a device tells its post office about an envelope it
// posts (section 9.5).
type PostMeta struct {
	// Acceptances are those the sender holds from the recipient (section
	// 13.2), at most MaxAcceptances.
	Acceptances []Acceptance `cbor:"acceptances,omitempty"`
}

var errMeta = errors.New("dearpost: malformed meta")

// Encode returns the meta of a delivery, or nil if it says nothing: then
// the delivery has no "meta".
func (m DeliveryMeta) Encode() ([]byte, error) {
	if m.Acceptance == nil && len(m.Acceptances) == 0 && len(m.ReportTag) == 0 {
		return nil, nil
	}
	return encodeMeta(m)
}

// DecodeMeta reads the meta of a delivery. Fields it does not know are
// ignored. A meta that is present has at least one field, known or not,
// and no field of this version without a value.
func (d Delivery) DecodeMeta() (DeliveryMeta, error) {
	var m DeliveryMeta
	if len(d.Meta) == 0 {
		return m, nil
	}
	if err := decodeMeta(d.Meta, &m, deliveryMetaFields); err != nil {
		return DeliveryMeta{}, err
	}
	if err := checkAcceptances(m.Acceptances); err != nil {
		return DeliveryMeta{}, err
	}
	return m, nil
}

// Header returns the value of the DearPost-Meta header, or "" if the meta
// says nothing: then the request has no such header.
func (m PostMeta) Header() (string, error) {
	if len(m.Acceptances) == 0 {
		return "", nil
	}
	if err := checkAcceptances(m.Acceptances); err != nil {
		return "", err
	}
	b, err := encodeMeta(m)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParsePostMeta reads the value of a DearPost-Meta header; "" is no header
// at all. Fields it does not know are ignored. A meta that is present has
// at least one field, known or not, and no field of this version without a
// value.
func ParsePostMeta(h string) (PostMeta, error) {
	var m PostMeta
	if h == "" {
		return m, nil
	}
	if len(h) > base64.RawURLEncoding.EncodedLen(MaxMeta) {
		return PostMeta{}, errMeta
	}
	b, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return PostMeta{}, errMeta
	}
	if err := decodeMeta(b, &m, postMetaFields); err != nil {
		return PostMeta{}, err
	}
	if err := checkAcceptances(m.Acceptances); err != nil {
		return PostMeta{}, err
	}
	return m, nil
}

// The fields of each meta in this version.
var (
	postMetaFields     = []string{"acceptances"}
	deliveryMetaFields = []string{"acceptance", "acceptances", "report_tag"}
)

// decodeMeta reads b, a meta, into v, a pointer to a meta of this version
// whose fields are known. b must be a map of at least one field in its
// deterministic encoding (RFC 8949, section 4.2.1), with every field, known
// or not, in its shortest form and in bytewise order of the encoded keys:
// any other encoding is another byte string for the same meta. Keys match
// fields exactly, case included. A known field must have a value: its
// encoder leaves out fields without one.
func decodeMeta(b []byte, v any, known []string) error {
	if len(b) == 0 || len(b) > MaxMeta || b[0]>>5 != 5 { // major type 5: map
		return errMeta
	}
	var fields map[any]any
	if Unmarshal(b, &fields) != nil || len(fields) == 0 {
		return errMeta
	}
	if again, err := Marshal(fields); err != nil || !bytes.Equal(again, b) {
		return errMeta
	}
	if Unmarshal(b, v) != nil {
		return errMeta
	}
	var kept map[any]any
	if Unmarshal(MustMarshal(v), &kept) != nil {
		return errMeta
	}
	for _, k := range known {
		_, in := fields[k]
		_, out := kept[k]
		if in && !out {
			return errMeta
		}
	}
	return nil
}

func encodeMeta(m any) ([]byte, error) {
	b, err := Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxMeta {
		return nil, errors.New("dearpost: meta over its limit")
	}
	return b, nil
}
