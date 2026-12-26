package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Changing and deleting an address (PROTOCOL.md, sections 6.8 and 6.9). A
// person is their identity key; the address only says where letters go.

// DeletionDelay is how long an address stays in use after its owner asked
// to delete it: the time in which any device of the owner can cancel
// (section 6.9). Post offices may wait longer, never less.
const DeletionDelay = 7 * 24 * time.Hour

// MaxMoveHops is how many move pointers a client follows from one address
// before it gives up (section 6.8). An owner's client keeps every pointer
// on the current address, so more than one is already rare.
const MaxMoveHops = 4

// Paths of the API of this file (section 9.7).
const (
	PathAddressChange  = "/v0/address/change"
	PathAddressDelete  = "/v0/address/delete"
	PathDeletionCancel = "/v0/address/delete/cancel"
	PathMove           = "/v0/move"
)

// AddressChange is the body of POST /v0/address/change. Without Record the
// person moves to another post office, and Settings and Grant are absent
// too.
type AddressChange struct {
	Move     MovePointer      `cbor:"move"`
	Show     bool             `cbor:"show"`
	Record   *AddressRecord   `cbor:"record,omitempty"`
	Settings *AddressSettings `cbor:"settings,omitempty"`
	Grant    []byte           `cbor:"grant,omitempty"`
}

// MoveRequest is the body of POST /v0/move: a pointer from an address the
// person left, or from one that was closed, and whether to show it.
type MoveRequest struct {
	Move MovePointer `cbor:"move"`
	Show bool        `cbor:"show"`
}

// Away reports whether the person leaves for another post office.
func (c AddressChange) Away() bool { return c.Record == nil }

// Check verifies a change made by the device asking against the current
// record of the address it leaves. version is the version the record of
// the new address must have: 1, or, for an address the person takes back,
// the one after its last.
func (c AddressChange) Check(current AddressRecord, asking []byte, version uint64) error {
	if c.Move.Address != current.Address {
		return errors.New("dearpost: address change: the pointer is for another address")
	}
	if err := c.Move.Verify(current.IdentityKey); err != nil {
		return err
	}
	if c.Away() {
		if c.Settings != nil || c.Grant != nil {
			return errors.New("dearpost: address change: settings or a grant without a record")
		}
		return nil
	}
	r := *c.Record
	switch {
	case r.Address != c.Move.To:
		return errors.New("dearpost: address change: the record is of another address than the pointer names")
	case !r.IdentityKey.Equal(current.IdentityKey):
		return errors.New("dearpost: address change: the record has another identity key")
	case r.Version != version:
		return fmt.Errorf("dearpost: address change: the record must be version %d", version)
	case r.Rebind != nil:
		return errors.New("dearpost: address change: the record must not carry a rebind")
	case !slices.EqualFunc(r.Revoked, current.Revoked, bytes.Equal):
		return errors.New("dearpost: address change: another list of revoked devices")
	}
	kept := 0
	for _, d := range current.Devices {
		if current.IsRevoked(d.DeviceID) {
			continue
		}
		n, ok := r.Device(d.DeviceID)
		if !ok || !n.DeviceKey.Equal(d.DeviceKey) || n.Created != d.Created || n.ActiveFrom != d.ActiveFrom {
			return errors.New("dearpost: address change: the record must list the same devices")
		}
		kept++
	}
	if len(r.Devices) != kept {
		return errors.New("dearpost: address change: the record must list the same devices")
	}
	if err := r.Verify(); err != nil {
		return err
	}
	if c.Settings == nil {
		return nil
	}
	if c.Settings.Version != 1 || !bytes.Equal(c.Settings.DeviceID, asking) {
		return errors.New("dearpost: address change: the settings must be version 1, signed by the asking device")
	}
	return c.Settings.Verify(r)
}

// ChangeRecord builds the record of address to for the person whose current
// record is current: the same identity key, the same devices without the
// revoked ones, the same list of revoked devices. version is as for Check.
func ChangeRecord(identity *SigningKey, current AddressRecord, to string, version uint64) (AddressRecord, error) {
	if !identity.Public().Equal(current.IdentityKey) {
		return AddressRecord{}, errors.New("dearpost: not the identity key of the address")
	}
	devices := make([]DeviceCertificate, 0, len(current.Devices))
	for _, d := range current.Devices {
		if current.IsRevoked(d.DeviceID) {
			continue
		}
		d.Address = to
		if err := d.Sign(identity); err != nil {
			return AddressRecord{}, err
		}
		devices = append(devices, d)
	}
	return NewRecord(identity, to, version, devices, current.Revoked)
}

// ReturnRecord builds the record with which a person takes back an address
// they left for another post office (section 6.8). last is its last record,
// current the person's record at the post office they come from, and cert
// the certificate of the device that registers, for the address taken back:
// one of last keeps the certificate it had there. The other devices of last
// stay if they are still the person's, and are revoked otherwise.
func ReturnRecord(identity *SigningKey, last, current AddressRecord, cert DeviceCertificate) (AddressRecord, error) {
	if !identity.Public().Equal(last.IdentityKey) || !identity.Public().Equal(current.IdentityKey) {
		return AddressRecord{}, errors.New("dearpost: not the identity key of the address")
	}
	if old, ok := last.Device(cert.DeviceID); ok {
		cert = old
	}
	devices, revoked := []DeviceCertificate{cert}, slices.Clone(last.Revoked)
	for _, d := range last.Devices {
		if bytes.Equal(d.DeviceID, cert.DeviceID) || last.IsRevoked(d.DeviceID) {
			continue
		}
		if now, ok := current.Device(d.DeviceID); ok && !current.IsRevoked(d.DeviceID) && now.DeviceKey.Equal(d.DeviceKey) {
			devices = append(devices, d)
		} else {
			revoked = append(revoked, d.DeviceID)
		}
	}
	next, err := NewRecord(identity, last.Address, last.Version+1, devices, revoked)
	if err != nil {
		return next, err
	}
	return next, last.CheckNext(next)
}

// AddressDeletion asks the post office to delete an address (section 6.9),
// the body of POST /v0/address/delete.
type AddressDeletion struct {
	Address string          `cbor:"address"`
	Issued  uint64          `cbor:"issued"`
	Sig     HybridSignature `cbor:"sig"` // by the identity key

	rcv received // as received, while unchanged (received.go)
}

type addressDeletionFields AddressDeletion

// UnmarshalCBOR decodes a deletion request and keeps it as received.
func (d *AddressDeletion) UnmarshalCBOR(data []byte) error {
	var f addressDeletionFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*d = AddressDeletion(f)
	d.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received deletion request as it was received.
func (d AddressDeletion) MarshalCBOR() ([]byte, error) {
	return marshalReceived(d.rcv, addressDeletionFields(d))
}

// asReceived returns the bytes d was decoded from, or nil if it was
// built here or changed since.
func (d AddressDeletion) asReceived() []byte { return receivedBytes(d.rcv, addressDeletionFields(d)) }

func (d AddressDeletion) unsigned() any {
	return struct {
		Address string `cbor:"address"`
		Issued  uint64 `cbor:"issued"`
	}{d.Address, d.Issued}
}

// NewAddressDeletion signs a request to delete an address.
func NewAddressDeletion(identity *SigningKey, address string, now time.Time) (AddressDeletion, error) {
	d := AddressDeletion{Address: address, Issued: uint64(now.Unix())}
	sig, err := signObject(identity, TypeAddressDeletion, d.unsigned())
	d.Sig = sig
	return d, err
}

// Verify checks the request against the identity key of the address, its
// name and the post office's clock.
func (d AddressDeletion) Verify(address string, identity HybridPublicKey, now time.Time) error {
	if d.Address != address {
		return errors.New("dearpost: deletion of another address")
	}
	if age := now.Unix() - int64(d.Issued); d.Issued > 1<<62 || age > int64(MaxClockSkew/time.Second) || -age > int64(MaxClockSkew/time.Second) {
		return errors.New("dearpost: the deletion was signed too long ago or in the future")
	}
	return verifySigned(identity, TypeAddressDeletion, d.asReceived(), "sig", d.unsigned, d.Sig)
}

// DeletionResponse answers POST /v0/address/delete with the time of the
// deletion.
type DeletionResponse struct {
	At uint64 `cbor:"at"`
	// PlaceAt is when the place of the address comes back to the
	// registration account (section 9.1), never before At; 0 if the
	// address holds none.
	PlaceAt uint64 `cbor:"place_at,omitempty"`
}

// AddressNotice tells the owner's devices at once what happened to the
// address (inbox item of kind "address", section 9.6). Exactly one of the
// fields after ID is set.
type AddressNotice struct {
	ID []byte `cbor:"id"`
	// Changed is the record of the person's address after a change, with
	// its proof: CheckChanged verifies it.
	Changed *LookupResponse `cbor:"changed,omitempty"`
	// Away is the pointer to the address at another post office the owner
	// moved to. The device follows it like a contact does.
	Away *MovePointer `cbor:"away,omitempty"`
	// DeletesAt is when the address will be deleted unless a device cancels.
	DeletesAt uint64 `cbor:"deletes_at,omitempty"`
	// Kept says the deletion was cancelled.
	Kept bool `cbor:"kept,omitempty"`
}

// CheckShape checks that the notice says exactly one thing.
func (n AddressNotice) CheckShape() error {
	set := 0
	for _, is := range []bool{n.Changed != nil, n.Away != nil, n.DeletesAt != 0, n.Kept} {
		if is {
			set++
		}
	}
	if len(n.ID) != EnvelopeIDSize || set != 1 {
		return errors.New("dearpost: malformed address notice")
	}
	return nil
}

// SizeHint is an upper bound of the length of the notice's CBOR encoding.
func (n *AddressNotice) SizeHint() int { return 64 + EncodedSize(*n) }

// CheckMoved verifies the body of a 410 address-moved answer about address
// (section 6.8) as far as it can be checked without key transparency: the
// record and the pointer must carry the same identity key, and pinned, if
// not nil, must be that key. The caller has verified the record with its
// proof as in any lookup, then looks the new address up and goes on only if
// SamePerson says it is the same person's.
func (e ErrorResponse) CheckMoved(address string, pinned *HybridPublicKey) (MovePointer, error) {
	if e.Error != ErrCodeAddressMoved || e.Record == nil || e.Move == nil {
		return MovePointer{}, errors.New("dearpost: not a complete address-moved answer")
	}
	if e.Record.Address != address || e.Move.Address != address {
		return MovePointer{}, errors.New("dearpost: address-moved for another address")
	}
	if err := e.Record.Verify(); err != nil {
		return MovePointer{}, err
	}
	if pinned != nil && !e.Record.IdentityKey.Equal(*pinned) {
		return MovePointer{}, ErrMovedKeyChanged
	}
	return *e.Move, e.Move.Verify(e.Record.IdentityKey)
}

// ErrMovedKeyChanged says that the address left, or the new address, has
// another identity key than the one the client knows for the person. The
// client changes nothing about the contact and warns as for any changed
// key (section 6.8).
var ErrMovedKeyChanged = errors.New("dearpost: the identity key changed with the address")

// SamePerson checks that the verified record of a new address is the one a
// pointer or a letter names and carries the person's identity key.
func SamePerson(to string, identity HybridPublicKey, rec AddressRecord) error {
	if rec.Address != to {
		return errors.New("dearpost: the record is of another address")
	}
	if !rec.IdentityKey.Equal(identity) {
		return ErrMovedKeyChanged
	}
	return nil
}

// NewMoveNotice is the letter that tells a contact the person now writes
// from another address (section 6.8): from the new address, with the one
// left in moved_from, and nothing else in it.
func NewMoveNotice(from, movedFrom, to string, now time.Time) Letter {
	return Letter{Type: LetterTypeMove, From: from, To: to, Written: uint64(now.Unix()) / 60 * 60, Photos: []Photo{}, MovedFrom: movedFrom}
}

// checkMove checks the rules of section 7.1 for moved_from: only a letter
// of type "move" has it, and such a letter carries nothing else.
func (l Letter) checkMove() error {
	if l.Type != LetterTypeMove {
		if l.MovedFrom != "" {
			return errors.New("dearpost: moved_from in a letter that is no move notice")
		}
		return nil
	}
	old, err := NormalizeAddress(l.MovedFrom)
	if err != nil || old != l.MovedFrom || old == l.From {
		return errors.New("dearpost: move notice without the address left")
	}
	if l.Body != "" || len(l.Photos) != 0 || len(l.InviteToken) != 0 || l.WrittenTo != "" || len(l.RecoveryRoot) != 0 || l.Name != "" || l.Format != nil || l.Earlier != nil {
		return errors.New("dearpost: a move notice carries nothing else")
	}
	return nil
}

// KeepAcceptancesOf is KeepAcceptances for two people who may have changed
// their addresses (section 6.8). signers are the addresses the client knows
// for the sender, with the one that signed the letter first, and mine the
// client's own addresses, its current one first: an acceptance issued
// before a change names the address of that time and stays valid at the
// post office where the change was made. Those that name the addresses of
// today come first, so they win the places when there are too many.
func KeepAcceptancesOf(held, received []Acceptance, signers, mine []string, now time.Time) ([]Acceptance, error) {
	if len(signers) == 0 || len(mine) == 0 {
		return held, errors.New("dearpost: no addresses to keep acceptances for")
	}
	for _, a := range received {
		if a.From != signers[0] || !slices.Contains(mine, a.To) {
			return held, ErrForgedSender
		}
	}
	var all []Acceptance
	for _, a := range slices.Concat(held, received) {
		if slices.Contains(signers, a.From) && slices.Contains(mine, a.To) && a.CheckShape() == nil && a.Current(now) {
			all = append(all, a)
		}
	}
	old := func(a Acceptance) int {
		n := 0
		if a.From != signers[0] {
			n++
		}
		if a.To != mine[0] {
			n++
		}
		return n
	}
	slices.SortStableFunc(all, func(a, b Acceptance) int { return old(a) - old(b) })
	var out []Acceptance
	for _, a := range all {
		i := slices.IndexFunc(out, func(o Acceptance) bool { return o.Office == a.Office })
		switch {
		case i >= 0 && a.Expires > out[i].Expires:
			out[i] = a
		case i < 0 && len(out) < MaxAcceptances:
			out = append(out, a)
		}
	}
	return out, nil
}

// ChangeAddress makes the address of rec the device's address, after the
// post office accepted a change or another device of the person made one,
// and keeps the one before among the addresses the person left. rec must be
// the verified record of the new address: it carries the device's identity
// key and lists this device.
func (d *Device) ChangeAddress(rec AddressRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if rec.Address == d.Address {
		return nil
	}
	if err := rec.Verify(); err != nil {
		return err
	}
	cert, ok := rec.Device(d.ID)
	if !ok || !cert.DeviceKey.Equal(d.Key.Public()) {
		return ErrNoDevice
	}
	if !rec.IdentityKey.Equal(d.Cert.IdentityKey) {
		return ErrMovedKeyChanged
	}
	left := []string{d.Address}
	for _, a := range d.Left {
		if a != rec.Address && a != d.Address {
			left = append(left, a)
		}
	}
	d.Address, d.Cert, d.Left = rec.Address, cert, left
	return nil
}

// At returns the same device for an address at another post office, which
// the person is about to register there (section 6.8): the same identity
// key, device key and device id, a certificate of its own and no prekeys
// yet. d stays the device at the post office it leaves.
func (d *Device) At(address string, now time.Time) (*Device, error) {
	n, err := NewDevice(address, d.Identity, now)
	if err != nil {
		return nil, err
	}
	n.Key, n.ID = d.Key, d.ID
	n.Cert.DeviceID, n.Cert.DeviceKey = d.ID, d.Key.Public()
	return n, n.Cert.Sign(d.Identity)
}

// Addresses returns the device's address, then those the person left,
// newest first.
func (d *Device) Addresses() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string{d.Address}, d.Left...)
}

// ownAddress returns the address an envelope for this device may be opened
// as: to, if the person has it or left it (section 7.3), otherwise the
// device's address, with which the envelope does not open.
func (d *Device) ownAddress(to string) string {
	if slices.Contains(d.Left, to) {
		return to
	}
	return d.Address
}
