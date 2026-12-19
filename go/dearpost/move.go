package dearpost

import (
	"errors"
	"time"
)

// MovePointerWindow is how long after an address is closed its devices may
// still publish a move pointer (sections 5.3 and 6.8).
const MovePointerWindow = 30 * 24 * time.Hour

// MovePointerKept is how long after an address is closed the post office
// keeps its move pointer and answers with it (sections 6.8 and 14). Contacts
// who have not written in that time learn nothing more from the closed
// address.
const MovePointerKept = 90 * 24 * time.Hour

// MovePointer is a signed pointer from an address to the one its owner
// moved to (section 6.8). The identity key of the address signs it, so the
// post office that keeps it cannot change it.
type MovePointer struct {
	Address string          `cbor:"address"`
	To      string          `cbor:"to"`
	Issued  uint64          `cbor:"issued"`
	Sig     HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type movePointerFields MovePointer

// UnmarshalCBOR decodes a move pointer and keeps it as received.
func (m *MovePointer) UnmarshalCBOR(data []byte) error {
	var f movePointerFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*m = MovePointer(f)
	m.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received move pointer as it was received.
func (m MovePointer) MarshalCBOR() ([]byte, error) {
	return marshalReceived(m.rcv, movePointerFields(m))
}

// asReceived returns the bytes m was decoded from, or nil if it was
// built here or changed since.
func (m MovePointer) asReceived() []byte { return receivedBytes(m.rcv, movePointerFields(m)) }

func (m MovePointer) unsigned() any {
	return struct {
		Address string `cbor:"address"`
		To      string `cbor:"to"`
		Issued  uint64 `cbor:"issued"`
	}{m.Address, m.To, m.Issued}
}

// NewMovePointer signs a move pointer from address to to with the identity
// key of address.
func NewMovePointer(identity *SigningKey, address, to string, now time.Time) (MovePointer, error) {
	m := MovePointer{Address: address, To: to, Issued: uint64(now.Unix())}
	if err := m.check(); err != nil {
		return m, err
	}
	sig, err := signObject(identity, TypeMovePointer, m.unsigned())
	m.Sig = sig
	return m, err
}

func (m MovePointer) check() error {
	from, err := NormalizeAddress(m.Address)
	if err != nil || from != m.Address {
		return errors.New("dearpost: move pointer: invalid address")
	}
	to, err := NormalizeAddress(m.To)
	if err != nil || to != m.To || to == from {
		return errors.New("dearpost: move pointer: invalid new address")
	}
	return nil
}

// Verify checks the pointer against the identity key of its address, the
// key the verifier already knows for it.
func (m MovePointer) Verify(identity HybridPublicKey) error {
	if err := m.check(); err != nil {
		return err
	}
	return verifySigned(identity, TypeMovePointer, m.asReceived(), "sig", m.unsigned, m.Sig)
}
