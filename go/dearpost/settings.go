package dearpost

import (
	"bytes"
	"errors"
	"fmt"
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
	Language string          `cbor:"language"`  // BCP 47 language tag of the refusal text
	DeviceID []byte          `cbor:"device_id"` // the signing device
	Sig      HybridSignature `cbor:"sig"`       // by the device key of DeviceID
}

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
	s.V = Version
	s.DeviceID = append([]byte(nil), deviceID...)
	sig, err := signObject(deviceKey, TypeAddressSettings, s.unsigned())
	s.Sig = sig
	return err
}

// Verify checks the settings against the address record of their address:
// the signing device must be listed in the record. A device revoked after
// it signed the settings still verifies, so that settings stay in force
// until the owner changes them.
func (s AddressSettings) Verify(rec AddressRecord) error {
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
	for _, d := range rec.Devices {
		if bytes.Equal(d.DeviceID, s.DeviceID) {
			return verifyObject(d.DeviceKey, TypeAddressSettings, s.unsigned(), s.Sig)
		}
	}
	return errors.New("dearpost: settings signed by an unknown device")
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
	// Languages the post office can write refusals in.
	Languages []string `cbor:"languages"`
}
