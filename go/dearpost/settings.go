package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
)

// DefaultLanguage is the refusal language of an address without settings.
const DefaultLanguage = "en"

// AddressSettings are the owner's choices that the post office applies to
// old email (section 12.2): whether old email is accepted and the language
// of the refusal sent to people who write by old email when it is not.
//
// Settings are a separate object, not part of the address record: they
// concern only the owner's own post office, are never shown to other
// people, and change without touching key transparency. They are signed by
// a device of the address, so the post office cannot invent them, and every
// device of the owner can check what the post office applies.
type AddressSettings struct {
	V        string          `cbor:"v"`
	Address  string          `cbor:"address"`
	Version  uint64          `cbor:"version"`   // 1 for the first settings, +1 on every change
	OldEmail bool            `cbor:"old_email"` // accept old email
	Language string          `cbor:"language"`  // BCP 47 language tag of the refusal page (section 12.3)
	DeviceID []byte          `cbor:"device_id"` // the signing device
	Sig      HybridSignature `cbor:"sig"`       // by the device key of DeviceID

	rcv received // as received, while unchanged (received.go)
}

type addressSettingsFields AddressSettings

// UnmarshalCBOR decodes address settings and keeps it as received.
func (s *AddressSettings) UnmarshalCBOR(data []byte) error {
	var f addressSettingsFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*s = AddressSettings(f)
	s.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received settings as it was received.
func (s AddressSettings) MarshalCBOR() ([]byte, error) {
	return marshalReceived(s.rcv, addressSettingsFields(s))
}

// asReceived returns the bytes s was decoded from, or nil if it was
// built here or changed since.
func (s AddressSettings) asReceived() []byte { return receivedBytes(s.rcv, addressSettingsFields(s)) }

func (s AddressSettings) unsigned() any {
	return struct {
		V        string `cbor:"v"`
		Address  string `cbor:"address"`
		Version  uint64 `cbor:"version"`
		OldEmail bool   `cbor:"old_email"`
		Language string `cbor:"language"`
		DeviceID []byte `cbor:"device_id"`
	}{s.V, s.Address, s.Version, s.OldEmail, s.Language, s.DeviceID}
}

// DefaultSettings are the settings of an address that never stored any:
// old email accepted, refusals in English.
func DefaultSettings(address string) AddressSettings {
	return AddressSettings{V: Version, Address: address, OldEmail: true, Language: DefaultLanguage}
}

// Sign signs the settings with the key of the device d.
func (s *AddressSettings) Sign(deviceID []byte, deviceKey *SigningKey) error {
	s.rcv = received{}
	s.V = Version
	s.DeviceID = append([]byte(nil), deviceID...)
	sig, err := signObject(deviceKey, TypeAddressSettings, s.unsigned())
	s.Sig = sig
	return err
}

// Verify checks the settings against the address record of their address:
// the signing device must be listed in the record. A device revoked after
// it signed the settings still verifies while its certificate is listed, so
// that settings stay in force until the owner changes them.
func (s AddressSettings) Verify(rec AddressRecord) error {
	if err := s.check(rec); err != nil {
		return err
	}
	for _, d := range rec.Devices {
		if bytes.Equal(d.DeviceID, s.DeviceID) {
			return verifySigned(d.DeviceKey, TypeAddressSettings, s.asReceived(), "sig", s.unsigned, s.Sig)
		}
	}
	return errors.New("dearpost: settings signed by an unknown device")
}

// VerifyServed checks the settings the owner's post office serves, for a
// device that reads them. Unlike Verify it accepts settings of a device the
// record does not list any more: a record may drop the certificate of a
// revoked device (section 6.6), and a new identity lists none of the devices
// before it (section 6.7). Nobody can check that signature then, and
// refusing the settings would keep the owner from ever replacing them.
func (s AddressSettings) VerifyServed(rec AddressRecord) error {
	if slices.ContainsFunc(rec.Devices, func(d DeviceCertificate) bool { return bytes.Equal(d.DeviceID, s.DeviceID) }) {
		return s.Verify(rec)
	}
	return s.check(rec)
}

// check covers what the settings say, not who signed them.
func (s AddressSettings) check(rec AddressRecord) error {
	if s.V != Version {
		return fmt.Errorf("dearpost: unsupported settings version %q", s.V)
	}
	if s.Address != rec.Address {
		return errors.New("dearpost: settings for another address")
	}
	if s.Version == 0 {
		return errors.New("dearpost: settings version must start at 1")
	}
	if !ValidLanguageTag(s.Language) {
		return errors.New("dearpost: bad language tag")
	}
	return nil
}

// ValidLanguageTag accepts lowercase BCP 47 tags of the form
// language[-subtag]..., at most 35 characters (RFC 5646, section 4.4.1).
func ValidLanguageTag(tag string) bool {
	if len(tag) < 2 || len(tag) > 35 {
		return false
	}
	start := 0
	for i := 0; i <= len(tag); i++ {
		if i < len(tag) && tag[i] != '-' {
			c := tag[i]
			if !(c >= 'a' && c <= 'z') && !(start > 0 && c >= '0' && c <= '9') {
				return false
			}
			continue
		}
		n := i - start
		if start == 0 && (n < 2 || n > 3) {
			return false
		}
		if start > 0 && (n < 1 || n > 8) {
			return false
		}
		start = i + 1
	}
	return true
}

// LeftAddress is an address the person left, and whether the post office
// tells whoever asks for it where the person went (section 6.8).
type LeftAddress struct {
	Address string `cbor:"address"`
	Show    bool   `cbor:"show"`
}

// SettingsResponse answers GET /v0/settings (section 9.9).
type SettingsResponse struct {
	// Settings in force, absent while the owner has stored none (then
	// DefaultSettings apply).
	Settings *AddressSettings `cbor:"settings,omitempty"`
	// OldEmailHere is true when this post office receives old email for
	// the address. It is false on a mixed domain, whose old email goes to
	// another provider, and for an address whose ordinary mailbox stays on
	// the mail server in front; the settings then have no effect.
	OldEmailHere bool `cbor:"old_email_here"`
	// ChangesLeft is how often the address may be changed to a new name
	// now (section 6.8); nil at a post office without a limit. Taking back
	// an address the person left is not counted.
	ChangesLeft *uint64 `cbor:"changes_left,omitempty"`
	// ChangesNext is, while ChangesLeft is 0, when the next changes come.
	ChangesNext uint64 `cbor:"changes_next,omitempty"`
	// OwnDomainChangesLeft is how often the address may still be changed
	// to a new name on a domain the person hosts at this post office
	// (sections 5.3 and 6.8), which ChangesLeft does not count; nil without
	// a limit. A post office that sends ChangesLeft without it counts those
	// changes with the others.
	OwnDomainChangesLeft *uint64 `cbor:"own_domain_changes_left,omitempty"`
	// OwnDomainChangesNext is ChangesNext for OwnDomainChangesLeft.
	OwnDomainChangesNext uint64 `cbor:"own_domain_changes_next,omitempty"`
	// AddressesLeft is how many more addresses the person's registration
	// account may register now (section 9.1); nil at a post office that
	// does not count them, and for a person registered without an account.
	AddressesLeft *uint64 `cbor:"addresses_left,omitempty"`
	// AddressesNext is when the next place held by a deleted address, or
	// by one that waits for its deletion, comes back; 0 if none is held.
	AddressesNext uint64 `cbor:"addresses_next,omitempty"`
	// OwnDomainAddressesLeft and OwnDomainAddressesNext are the same for
	// addresses on domains hosted here for a person of the same account
	// (section 5.3), which AddressesLeft does not count.
	OwnDomainAddressesLeft *uint64 `cbor:"own_domain_addresses_left,omitempty"`
	OwnDomainAddressesNext uint64  `cbor:"own_domain_addresses_next,omitempty"`
	// Left are the addresses the person left, newest first; absent if
	// there are none.
	Left []LeftAddress `cbor:"left,omitempty"`
	// DeletesAt is when the address will be deleted (section 6.9), absent
	// if the owner did not ask for it.
	DeletesAt uint64 `cbor:"deletes_at,omitempty"`
}
