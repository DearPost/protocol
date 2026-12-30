package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// RebindHold is how long a new identity key waits before it becomes active
// on an address it was rebound to (section 6.7).
const RebindHold = 7 * 24 * time.Hour

// Rebind is carried by the address record that moves an address to a new
// identity key after the owner lost every device and every copy of the old
// key (section 6.7). The record is signed by the new identity key and
// embeds the last record of the old identity unchanged. Until ActiveFrom the
// devices of Previous keep receiving letters; from ActiveFrom on, the
// devices of the new record do.
type Rebind struct {
	ActiveFrom uint64        `cbor:"active_from"`
	Previous   AddressRecord `cbor:"previous"`
}

// RebindPending reports whether the record rebinds the address and the hold
// has not ended at time now.
func (r AddressRecord) RebindPending(now time.Time) bool {
	return r.Rebind != nil && uint64(now.Unix()) < r.Rebind.ActiveFrom
}

// MaxRebindDepth bounds how many completed rebinds a record may carry
// inside each other. A client cleans up after a rebind by uploading the
// record again without "rebind" once the hold has ended (section 6.7).
const MaxRebindDepth = 2

var errRebindDepth = fmt.Errorf("%w: too many rebinds without a clean record in between", ErrDecodeLimit)

// checkRebindDepth refuses an encoded record that carries more rebinds
// inside each other than Verify accepts. Every record inside another is
// kept as received and encoded again to compare, along with all those
// inside it, so decoding costs the square of the depth: it is checked
// before.
func checkRebindDepth(record []byte) error {
	for range MaxRebindDepth {
		record = atValue(atValue(record, "rebind"), "previous")
	}
	if b := atValue(record, "rebind"); len(b) > 0 && b[0] != cborNull {
		return errRebindDepth
	}
	return nil
}

func (r AddressRecord) verifyRebind() error {
	b := r.Rebind
	p := b.Previous
	switch {
	case p.Address != r.Address:
		return errors.New("dearpost: rebind of another address")
	case p.Version+1 != r.Version:
		return errors.New("dearpost: rebind must follow the previous version directly")
	case p.IdentityKey.Equal(r.IdentityKey):
		return errors.New("dearpost: rebind to the same identity key")
	case b.ActiveFrom < uint64(RebindHold/time.Second):
		return errors.New("dearpost: rebind without a valid active_from")
	case p.Rebind != nil && p.Rebind.ActiveFrom > b.ActiveFrom-uint64(RebindHold/time.Second):
		// The previous record may itself come from a rebind, but only one
		// whose hold ended before this rebind was requested.
		return errors.New("dearpost: rebind of an address whose previous rebind is still on hold")
	case r.rebindDepth() > MaxRebindDepth:
		return errRebindDepth
	}
	if err := p.Verify(); err != nil {
		return err
	}
	for _, d := range r.Devices {
		if d.ActiveFrom < b.ActiveFrom {
			return errors.New("dearpost: a device of the new identity is active before the rebind hold ends")
		}
	}
	return nil
}

func (r AddressRecord) rebindDepth() int {
	n := 0
	for x := &r; x.Rebind != nil; x = &x.Rebind.Previous {
		n++
		if n > MaxRebindDepth {
			break
		}
	}
	return n
}

// OnHold reports whether a device belongs to the new identity of a rebind
// whose hold has not ended at time now. Such a device may upload prekeys
// and fetch its (empty) inbox, and nothing else, until the hold ends.
func (r AddressRecord) OnHold(id []byte, now time.Time) bool {
	if !r.RebindPending(now) {
		return false
	}
	_, ok := r.Device(id)
	return ok
}

// DeviceAt returns the certificate of a device that may act for the address
// at time now: a non-revoked device of the record, or, while a rebind is on
// hold, a non-revoked device of the previous identity.
func (r AddressRecord) DeviceAt(id []byte, now time.Time) (DeviceCertificate, bool) {
	if c, ok := r.Device(id); ok && !r.IsRevoked(id) {
		return c, true
	}
	if r.RebindPending(now) {
		p := r.Rebind.Previous
		if c, ok := p.Device(id); ok && !p.IsRevoked(id) {
			return c, true
		}
	}
	return DeviceCertificate{}, false
}

// RebindAlert tells the devices of the old identity that someone asked to
// rebind their address (section 6.7). It arrives as an inbox item of kind
// "rebind" at once, not at the delivery hour.
type RebindAlert struct {
	ID                  []byte `cbor:"id"` // 16 random bytes, acknowledged like an envelope id
	Address             string `cbor:"address"`
	IdentityFingerprint []byte `cbor:"identity_fingerprint"` // of the new identity key
	Version             uint64 `cbor:"version"`              // record version that carries the rebind
	Requested           uint64 `cbor:"requested"`
	ActiveFrom          uint64 `cbor:"active_from"`
}

// RebindRequest starts a rebind (POST /v0/rebind). The attestation proves
// control of the account the address was registered with.
type RebindRequest struct {
	Address     string          `cbor:"address"`
	IdentityKey HybridPublicKey `cbor:"identity_key"` // the new identity key
	Challenge   []byte          `cbor:"challenge"`
	Attestation Attestation     `cbor:"attestation"`

	rcv received // as received, while unchanged (received.go)
}

type rebindRequestFields RebindRequest

// UnmarshalCBOR decodes a rebind request and keeps it as received.
func (q *RebindRequest) UnmarshalCBOR(data []byte) error {
	var f rebindRequestFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*q = RebindRequest(f)
	q.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received rebind request as it was received.
func (q RebindRequest) MarshalCBOR() ([]byte, error) {
	return marshalReceived(q.rcv, rebindRequestFields(q))
}

// asReceived returns the bytes q was decoded from, or nil if it was
// built here or changed since.
func (q RebindRequest) asReceived() []byte { return receivedBytes(q.rcv, rebindRequestFields(q)) }

// Binding returns the hash that the attestation and the sign-in token of
// the request are bound to.
func (q RebindRequest) Binding() []byte {
	return bindingHashOf(TypeRebindRequest, q.asReceived(), q.bindingInput)
}

func (q RebindRequest) bindingInput() any {
	return struct {
		Address     string          `cbor:"address"`
		IdentityKey HybridPublicKey `cbor:"identity_key"`
		Challenge   []byte          `cbor:"challenge"`
	}{q.Address, q.IdentityKey, q.Challenge}
}

// RebindTicket answers a verified rebind request. The client builds the
// rebinding record from Record and ActiveFrom and commits it with Ticket.
type RebindTicket struct {
	Record     AddressRecord `cbor:"record"`      // the current record, embedded as rebind.previous
	ActiveFrom uint64        `cbor:"active_from"` // when the new identity becomes active
	Ticket     []byte        `cbor:"ticket"`      // opaque, short-lived
}

// RebindCommit completes a rebind request (POST /v0/rebind/commit).
type RebindCommit struct {
	Ticket  []byte          `cbor:"ticket"`
	Record  AddressRecord   `cbor:"record"`  // version+1, signed by the new identity, with "rebind"
	Prekeys KeyList[Prekey] `cbor:"prekeys"` // of the new device, with one last-resort prekey
}

// NewRebindRecord builds the record that rebinds an address to a new
// identity, from the ticket the post office returned, and signs it with
// that identity. Every device certificate must be active no earlier than
// t.ActiveFrom (Device.SetActiveFrom).
func NewRebindRecord(t RebindTicket, identity *SigningKey, devices []DeviceCertificate) (AddressRecord, error) {
	prev := t.Record
	if prev.RebindPending(time.Unix(int64(t.ActiveFrom)-int64(RebindHold/time.Second), 0)) {
		return AddressRecord{}, errors.New("dearpost: the current record is itself a rebind on hold")
	}
	r := AddressRecord{
		Address: prev.Address,
		Version: prev.Version + 1,
		Devices: devices,
		Rebind:  &Rebind{ActiveFrom: t.ActiveFrom, Previous: prev},
	}
	if err := r.Sign(identity); err != nil {
		return r, err
	}
	return r, r.Verify()
}

// CancelRebindRecord builds the record that cancels a rebind on hold: the
// previous record again, re-signed by the old identity key with the next
// version (section 6.7).
func CancelRebindRecord(current AddressRecord, oldIdentity *SigningKey) (AddressRecord, error) {
	if current.Rebind == nil {
		return AddressRecord{}, errors.New("dearpost: no rebind to cancel")
	}
	prev := current.Rebind.Previous
	if !bytes.Equal(prev.IdentityKey.Fingerprint(), oldIdentity.Public().Fingerprint()) {
		return AddressRecord{}, errors.New("dearpost: not the identity key the address was bound to")
	}
	return NewRecord(oldIdentity, current.Address, current.Version+1, prev.Devices, prev.Revoked)
}

// Certificate returns the device's certificate as a whole, also while
// AdoptCert, SetActiveFrom or ChangeAddress changes it.
func (d *Device) Certificate() DeviceCertificate {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.Cert
}

// AdoptCert makes cert the device's certificate: one the post office holds
// for this device, signed by its identity key, with another active_from
// than the device has now, as after a registration request built again
// whose earlier copy created the address.
func (d *Device) AdoptCert(cert DeviceCertificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := cert.Verify(); err != nil {
		return err
	}
	if cert.Address != d.Address || !bytes.Equal(cert.DeviceID, d.ID) || !cert.DeviceKey.Equal(d.Key.Public()) || !cert.IdentityKey.Equal(d.Identity.Public()) {
		return errors.New("dearpost: the certificate is not this device's")
	}
	d.Cert = cert
	return nil
}

// SetActiveFrom changes when the device's certificate becomes active and
// re-signs it with the device's identity key.
func (d *Device) SetActiveFrom(t uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Cert.ActiveFrom = t
	return d.Cert.Sign(d.Identity)
}
