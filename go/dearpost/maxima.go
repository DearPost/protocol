package dearpost

import (
	"bytes"
	"errors"
	"fmt"
)

// What an address record may hold (PROTOCOL.md, section 6.4). Everybody who
// writes to an address fetches its record, and its post office keeps every
// version for 30 days, so a record has a maximum, far above what a person
// with many devices reaches.
//
// Each part has a maximum of its own, and the device ids count listed and
// revoked ones together. So a revocation, which moves an id from one list
// to the other, never takes a record over a maximum: whatever a record
// holds, its owner can revoke every device in it.
const (
	// MaxRecordDevices is the most devices that are not revoked.
	MaxRecordDevices = 32
	// MaxRecordCertificates is the most certificates, those of revoked
	// devices included: an app may leave them in the record.
	MaxRecordCertificates = 64
	// MaxRecordDeviceIDs is the most device ids, listed or revoked.
	MaxRecordDeviceIDs = 1000
	// MaxCertificateSize is the most bytes of an encoded certificate. One
	// of this version takes 7.5 KB with the longest address; the rest is
	// for fields of later versions.
	MaxCertificateSize = 10 << 10
	// MaxRecordRest is the most bytes a record takes without its
	// certificates, its revoked ids and the record a rebind replaced.
	MaxRecordRest = 16 << 10
)

// ErrRecordTooLarge says that an address record holds more than a record
// may.
var ErrRecordTooLarge = errors.New("dearpost: the address record holds more than a record may")

// recordSize is what a record holds of each part that has a maximum.
type recordSize struct{ devices, certificates, ids, certificate, rest int }

var maxRecordSize = recordSize{MaxRecordDevices, MaxRecordCertificates, MaxRecordDeviceIDs, MaxCertificateSize, MaxRecordRest}

// revokedIDSize is the encoding of a revoked id: a head of one byte and
// the id.
const revokedIDSize = 1 + DeviceIDSize

func (r AddressRecord) size() (recordSize, error) {
	var s recordSize
	total, err := encodedSize(r.rcv, r)
	if err != nil {
		return s, err
	}
	s.rest = total
	if r.Rebind != nil {
		n, err := encodedSize(r.Rebind.Previous.rcv, r.Rebind.Previous)
		if err != nil {
			return s, err
		}
		s.rest -= n
	}
	revoked := make(map[string]bool, len(r.Revoked))
	for _, id := range r.Revoked {
		if len(id) != DeviceIDSize {
			return s, errors.New("dearpost: bad revoked device_id")
		}
		// An id that stands there twice is one id, and its bytes count
		// with the rest.
		if !revoked[string(id)] {
			revoked[string(id)] = true
			s.rest -= revokedIDSize
		}
	}
	s.ids = len(revoked)
	s.certificates = len(r.Devices)
	for _, d := range r.Devices {
		n, err := encodedSize(d.rcv, d)
		if err != nil {
			return s, err
		}
		s.rest -= n
		s.certificate = max(s.certificate, n)
		if !revoked[string(d.DeviceID)] {
			s.devices++
			s.ids++
		}
	}
	return s, nil
}

// encodedSize returns the size of a signed object v. Signing drops what v
// keeps as received, so for a signed object those bytes are its encoding.
func encodedSize(r received, v any) (int, error) {
	if r.raw != nil {
		return len(r.raw), nil
	}
	b, err := Marshal(v)
	return len(b), err
}

// checkSize checks that r is within the maxima. Where before, the version
// r follows, is above one already, r may hold as much as it did: the owner
// of a record from before the maxima, or from a post office without them,
// can go on revoking and confirming devices and only adds none.
func (r AddressRecord) checkSize(before *AddressRecord) error {
	s, err := r.size()
	if err != nil {
		return err
	}
	var b recordSize
	if before != nil {
		if b, err = before.size(); err != nil {
			return err
		}
	}
	for _, c := range []struct {
		what         string
		n, most, had int
	}{
		{"devices that are not revoked", s.devices, maxRecordSize.devices, b.devices},
		{"device certificates", s.certificates, maxRecordSize.certificates, b.certificates},
		{"device ids, revoked ones included", s.ids, maxRecordSize.ids, b.ids},
		{"bytes in a certificate", s.certificate, maxRecordSize.certificate, b.certificate},
		{"bytes besides its devices", s.rest, maxRecordSize.rest, b.rest},
	} {
		if c.n > max(c.most, c.had) {
			return fmt.Errorf("%w: %d %s, at most %d", ErrRecordTooLarge, c.n, c.what, c.most)
		}
	}
	return nil
}

// VerifySignature checks that the identity key of the record signed it, and
// nothing about its devices: all it costs is one signature, whatever the
// record holds. A record is verified only once VerifyDevices, or Verify
// instead of both, passed too.
func (r AddressRecord) VerifySignature() error {
	addr, err := NormalizeAddress(r.Address)
	if err != nil || addr != r.Address {
		return ErrAddressSyntax
	}
	if r.Version == 0 {
		return errors.New("dearpost: address record version must start at 1")
	}
	return verifySigned(r.IdentityKey, TypeAddressRecord, r.asReceived(), "sig", r.unsigned, r.Sig)
}

// VerifyDevices checks what VerifySignature leaves out: the maxima, every
// device certificate and the rebind. before, if not nil, is the version r
// follows, verified when it was stored: a certificate that is in it byte
// for byte is not checked again, and it widens the maxima (checkSize).
func (r AddressRecord) VerifyDevices(before *AddressRecord) error {
	if err := r.checkSize(before); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, d := range r.Devices {
		if d.Address != r.Address || !d.IdentityKey.Equal(r.IdentityKey) {
			return errors.New("dearpost: device certificate does not match the record")
		}
		if seen[string(d.DeviceID)] {
			return errors.New("dearpost: duplicate device_id")
		}
		seen[string(d.DeviceID)] = true
		if before != nil {
			if c, ok := before.Device(d.DeviceID); ok && bytes.Equal(MustMarshal(c), MustMarshal(d)) {
				continue
			}
		}
		if err := d.Verify(); err != nil {
			return err
		}
	}
	if r.Rebind != nil {
		return r.verifyRebind()
	}
	return nil
}
