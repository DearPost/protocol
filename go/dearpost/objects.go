package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Object type names used for domain separation of signatures.
const (
	TypeDeviceCertificate = "device-certificate"
	TypeAddressRecord     = "address-record"
	TypePrekey            = "prekey"
	TypeSignedLetter      = "signed-letter"
	TypeOfficeDescriptor  = "office-descriptor"
	TypeRequest           = "request"
	TypeRegisterRequest   = "register-request"
	TypeRebindRequest     = "rebind-request"
	TypeMovePointer       = "move-pointer"
	TypeAddressDeletion   = "address-deletion"
	TypeOldEmail          = "old-email"
	TypeAddressSettings   = "address-settings"
)

// Prekey kinds.
const (
	PrekeyOneTime    = "one-time"
	PrekeyLastResort = "last-resort"
)

// Letter types.
const (
	LetterTypeLetter = "letter"
	// LetterTypeMove tells a contact that the person writes from another
	// address now (section 6.8). It has no body and is never shown as a letter.
	LetterTypeMove = "move"
	// LetterTypeDeviceSetup brings a new device the recovery root (section 6.5).
	LetterTypeDeviceSetup = "device-setup"
)

// Envelope kinds (section 7.2). A letter envelope has no "kind"; an old
// email envelope is made only by the recipient's own post office (section
// 12.4) and never travels between post offices.
const (
	EnvelopeKindLetter   = ""
	EnvelopeKindOldEmail = "old-email"
)

// Sizes.
const (
	DeviceIDSize    = 16
	EnvelopeIDSize  = 16
	MaxEnvelopeSize = 32 << 20
	EnvelopeTTL     = 7 * 24 * time.Hour
)

// Returns (section 8.4).
const (
	// ReturnTTL is how long the recipient's post office goes on trying to
	// deliver a return, from the expiry of its envelope, and
	// ReturnLeastTTL from when it made the return, if that is later: a
	// post office that was down when the envelope expired still has time.
	ReturnTTL      = 7 * 24 * time.Hour
	ReturnLeastTTL = 2 * 24 * time.Hour
	// SentCopyKeep is how long the sender's device keeps its hidden copy
	// of a letter at least, from when the post office accepted it: no
	// return arrives later, unless the recipient's post office was down
	// for more than a week after the envelope expired. The device deletes
	// the copy only once a fetch of its inbox that began after that has
	// gone on to the last page and taken every return notice there;
	// envelopes it leaves for later or to other devices do not hold it.
	SentCopyKeep = EnvelopeTTL + ReturnTTL + ReturnLeastTTL
	// ReturnNoticeTTL is how long a return waits for the sender's devices
	// at their post office.
	ReturnNoticeTTL = 30 * 24 * time.Hour
)

// DeviceCertificate binds a device key to an identity (section 6.2).
type DeviceCertificate struct {
	V           string          `cbor:"v"`
	Address     string          `cbor:"address"`
	DeviceID    []byte          `cbor:"device_id"`
	DeviceKey   HybridPublicKey `cbor:"device_key"`
	Created     uint64          `cbor:"created"`
	ActiveFrom  uint64          `cbor:"active_from"`
	IdentityKey HybridPublicKey `cbor:"identity_key"`
	Sig         HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type deviceCertificateFields DeviceCertificate

// UnmarshalCBOR decodes a certificate and keeps it as received.
func (c *DeviceCertificate) UnmarshalCBOR(data []byte) error {
	var f deviceCertificateFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*c = DeviceCertificate(f)
	c.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received certificate as it was received.
func (c DeviceCertificate) MarshalCBOR() ([]byte, error) {
	return marshalReceived(c.rcv, deviceCertificateFields(c))
}

// asReceived returns the bytes c was decoded from, or nil if it was
// built here or changed since.
func (c DeviceCertificate) asReceived() []byte {
	return receivedBytes(c.rcv, deviceCertificateFields(c))
}

func (c DeviceCertificate) unsigned() any {
	return struct {
		V           string          `cbor:"v"`
		Address     string          `cbor:"address"`
		DeviceID    []byte          `cbor:"device_id"`
		DeviceKey   HybridPublicKey `cbor:"device_key"`
		Created     uint64          `cbor:"created"`
		ActiveFrom  uint64          `cbor:"active_from"`
		IdentityKey HybridPublicKey `cbor:"identity_key"`
	}{c.V, c.Address, c.DeviceID, c.DeviceKey, c.Created, c.ActiveFrom, c.IdentityKey}
}

// Sign signs the certificate with the identity key.
func (c *DeviceCertificate) Sign(identity *SigningKey) error {
	c.rcv = received{}
	c.IdentityKey = identity.Public()
	sig, err := signObject(identity, TypeDeviceCertificate, c.unsigned())
	c.Sig = sig
	return err
}

// Verify checks the certificate signature against its identity key.
func (c DeviceCertificate) Verify() error {
	if c.V != Version {
		return fmt.Errorf("dearpost: unsupported device certificate version %q", c.V)
	}
	if len(c.DeviceID) != DeviceIDSize {
		return errors.New("dearpost: bad device_id")
	}
	return verifySigned(c.IdentityKey, TypeDeviceCertificate, c.asReceived(), "sig", c.unsigned, c.Sig)
}

// AddressRecord lists the identity key and devices of an address (section 6.4).
type AddressRecord struct {
	Address     string                     `cbor:"address"`
	Version     uint64                     `cbor:"version"`
	IdentityKey HybridPublicKey            `cbor:"identity_key"`
	Devices     KeyList[DeviceCertificate] `cbor:"devices"`
	Revoked     [][]byte                   `cbor:"revoked"`
	Rebind      *Rebind                    `cbor:"rebind,omitempty"` // section 6.7, only on the record that rebinds the address
	Sig         HybridSignature            `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type addressRecordFields AddressRecord

// UnmarshalCBOR decodes a record and keeps it as received: its signature
// and its hash in the key transparency log (section 16.3) cover it as its
// owner's device encoded it.
func (r *AddressRecord) UnmarshalCBOR(data []byte) error {
	if err := checkRebindDepth(data); err != nil {
		return err
	}
	var f addressRecordFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*r = AddressRecord(f)
	r.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received record as it was received.
func (r AddressRecord) MarshalCBOR() ([]byte, error) {
	return marshalReceived(r.rcv, addressRecordFields(r))
}

// asReceived returns the bytes r was decoded from, or nil if it was
// built here or changed since.
func (r AddressRecord) asReceived() []byte { return receivedBytes(r.rcv, addressRecordFields(r)) }

func (r AddressRecord) unsigned() any {
	return struct {
		Address     string              `cbor:"address"`
		Version     uint64              `cbor:"version"`
		IdentityKey HybridPublicKey     `cbor:"identity_key"`
		Devices     []DeviceCertificate `cbor:"devices"`
		Revoked     [][]byte            `cbor:"revoked"`
		Rebind      *Rebind             `cbor:"rebind,omitempty"`
	}{r.Address, r.Version, r.IdentityKey, r.Devices, r.Revoked, r.Rebind}
}

// SameUnsigned reports whether two records say the same thing, whatever
// their signatures and those of their device certificates. Signing the
// same record twice gives other signatures, since ML-DSA signatures are
// randomized.
func (r AddressRecord) SameUnsigned(o AddressRecord) bool {
	form := func(r AddressRecord) []byte {
		devices := make([]any, len(r.Devices))
		for i, d := range r.Devices {
			devices[i] = d.unsigned()
		}
		b, err := Marshal(struct {
			Address     string          `cbor:"address"`
			Version     uint64          `cbor:"version"`
			IdentityKey HybridPublicKey `cbor:"identity_key"`
			Devices     []any           `cbor:"devices"`
			Revoked     [][]byte        `cbor:"revoked"`
			Rebind      *Rebind         `cbor:"rebind,omitempty"`
		}{r.Address, r.Version, r.IdentityKey, devices, r.Revoked, r.Rebind})
		if err != nil {
			return nil
		}
		return b
	}
	a, b := form(r), form(o)
	return a != nil && bytes.Equal(a, b)
}

// Sign signs the record with the identity key.
func (r *AddressRecord) Sign(identity *SigningKey) error {
	r.rcv = received{}
	r.IdentityKey = identity.Public()
	sig, err := signObject(identity, TypeAddressRecord, r.unsigned())
	r.Sig = sig
	return err
}

// Verify checks the record signature and every device certificate.
func (r AddressRecord) Verify() error {
	addr, err := NormalizeAddress(r.Address)
	if err != nil || addr != r.Address {
		return ErrAddressSyntax
	}
	if r.Version == 0 {
		return errors.New("dearpost: address record version must start at 1")
	}
	if err := verifySigned(r.IdentityKey, TypeAddressRecord, r.asReceived(), "sig", r.unsigned, r.Sig); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, d := range r.Devices {
		if err := d.Verify(); err != nil {
			return err
		}
		if d.Address != r.Address || !d.IdentityKey.Equal(r.IdentityKey) {
			return errors.New("dearpost: device certificate does not match the record")
		}
		if seen[string(d.DeviceID)] {
			return errors.New("dearpost: duplicate device_id")
		}
		seen[string(d.DeviceID)] = true
	}
	if r.Rebind != nil {
		return r.verifyRebind()
	}
	return nil
}

// Device returns the certificate for a device id, if present.
func (r AddressRecord) Device(id []byte) (DeviceCertificate, bool) {
	for _, d := range r.Devices {
		if bytes.Equal(d.DeviceID, id) {
			return d, true
		}
	}
	return DeviceCertificate{}, false
}

// IsRevoked reports whether a device id is revoked.
func (r AddressRecord) IsRevoked(id []byte) bool {
	for _, x := range r.Revoked {
		if bytes.Equal(x, id) {
			return true
		}
	}
	return false
}

// ActiveDevices returns the devices that receive letters at time now: those
// that are not revoked and whose active_from has passed. While a rebind is
// on hold (section 6.7), these are the devices of the previous record, so
// that letters are sealed to the old keys only.
func (r AddressRecord) ActiveDevices(now time.Time) []DeviceCertificate {
	if r.RebindPending(now) {
		return r.Rebind.Previous.ActiveDevices(now)
	}
	var out []DeviceCertificate
	for _, d := range r.Devices {
		if !r.IsRevoked(d.DeviceID) && d.ActiveFrom <= uint64(now.Unix()) {
			out = append(out, d)
		}
	}
	return out
}

// Prekey is a published KEM public key of a device (section 6.3).
type Prekey struct {
	DeviceID []byte          `cbor:"device_id"`
	PrekeyID uint64          `cbor:"prekey_id"`
	Kind     string          `cbor:"kind"`
	Public   []byte          `cbor:"public"`
	Expires  uint64          `cbor:"expires,omitempty"`
	Sig      HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type prekeyFields Prekey

// UnmarshalCBOR decodes a prekey and keeps it as received.
func (p *Prekey) UnmarshalCBOR(data []byte) error {
	var f prekeyFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*p = Prekey(f)
	p.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received prekey as it was received.
func (p Prekey) MarshalCBOR() ([]byte, error) {
	return marshalReceived(p.rcv, prekeyFields(p))
}

// asReceived returns the bytes p was decoded from, or nil if it was
// built here or changed since.
func (p Prekey) asReceived() []byte { return receivedBytes(p.rcv, prekeyFields(p)) }

func (p Prekey) unsigned() any {
	return struct {
		DeviceID []byte `cbor:"device_id"`
		PrekeyID uint64 `cbor:"prekey_id"`
		Kind     string `cbor:"kind"`
		Public   []byte `cbor:"public"`
		Expires  uint64 `cbor:"expires,omitempty"`
	}{p.DeviceID, p.PrekeyID, p.Kind, p.Public, p.Expires}
}

// Sign signs the prekey with the device key.
func (p *Prekey) Sign(device *SigningKey) error {
	p.rcv = received{}
	sig, err := signObject(device, TypePrekey, p.unsigned())
	p.Sig = sig
	return err
}

// Verify checks the fields of section 6.3 and the signature by the device
// key.
func (p Prekey) Verify(deviceKey HybridPublicKey) error {
	if p.Kind != PrekeyOneTime && p.Kind != PrekeyLastResort {
		return errors.New("dearpost: unknown prekey kind")
	}
	if len(p.Public) != KEMPublicKeySize {
		return errors.New("dearpost: bad prekey size")
	}
	if len(p.DeviceID) != DeviceIDSize || p.PrekeyID > MaxPrekeyID {
		return errors.New("dearpost: bad prekey id")
	}
	if (p.Kind == PrekeyLastResort) != (p.Expires != 0) {
		return errors.New("dearpost: only a last-resort prekey expires")
	}
	return verifySigned(deviceKey, TypePrekey, p.asReceived(), "sig", p.unsigned, p.Sig)
}

// Photo is an image inside a letter.
type Photo struct {
	MediaType string `cbor:"media_type"`
	Data      []byte `cbor:"data"`
}

// Letter is the plaintext a person writes (section 7.1).
type Letter struct {
	V    string `cbor:"v"`
	Type string `cbor:"type"`
	From string `cbor:"from"`
	// Name is the writer's name, in a letter of type letter only (section
	// 7.1.1): a hint for display, never verified. Write it with
	// CleanWriterName and read it with WriterName.
	Name    string  `cbor:"name,omitempty"`
	To      string  `cbor:"to"`
	Written uint64  `cbor:"written"`
	Body    string  `cbor:"body"`
	Photos  []Photo `cbor:"photos"`
	// Format is the formatting of the body, in a letter of type letter
	// only (section 7.1.2): a hint for display. Write it with CheckFormat
	// and read it with ShownFormat.
	Format      Format `cbor:"format,omitempty"`
	InviteToken []byte `cbor:"invite_token,omitempty"`
	// MovedFrom is the address the person left, in a letter of type move
	// only (section 6.8).
	MovedFrom string `cbor:"moved_from,omitempty"`
	// WrittenTo is the service address the writer chose (section 5.4); To
	// is the address that answers for it. Show it with ServiceAddress.
	WrittenTo string `cbor:"written_to,omitempty"`
	// Earlier names earlier envelopes of this same letter that may have
	// arrived, in a letter of type letter only (section 7.1.3). A reader
	// goes by it with SeenEnvelopes.
	Earlier EarlierEnvelopes `cbor:"earlier,omitempty"`
	// RecoveryRoot is set in a letter of type device-setup only.
	RecoveryRoot []byte `cbor:"recovery_root,omitempty"`
}

// ServiceAddress returns the service address the letter was written to, or
// "" if it names none. It is a label the writer chose and proves nothing.
func (l Letter) ServiceAddress() string {
	a, err := NormalizeAddress(l.WrittenTo)
	if err != nil || a != l.WrittenTo || !IsServiceName(a) {
		return ""
	}
	return a
}

// SignedLetter is the letter with the sender's certificate and signature.
// It is what gets encrypted inside an envelope.
type SignedLetter struct {
	Letter     Letter            `cbor:"letter"`
	SenderCert DeviceCertificate `cbor:"sender_cert"`
	EnvelopeID []byte            `cbor:"envelope_id"`
	SeenHeads  []SeenHead        `cbor:"seen_heads"`
	Sig        HybridSignature   `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type signedLetterFields SignedLetter

// UnmarshalCBOR decodes a signed letter and keeps it as received: a letter
// from a newer version may carry fields this version does not know, which
// its signature covers (section 7.1).
func (s *SignedLetter) UnmarshalCBOR(data []byte) error {
	var f signedLetterFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*s = SignedLetter(f)
	s.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received letter as it was received.
func (s SignedLetter) MarshalCBOR() ([]byte, error) {
	return marshalReceived(s.rcv, signedLetterFields(s))
}

// asReceived returns the bytes s was decoded from, or nil if it was
// built here or changed since.
func (s SignedLetter) asReceived() []byte { return receivedBytes(s.rcv, signedLetterFields(s)) }

// Bytes returns the signed letter exactly as it was received, fields this
// version does not know included, or nil for a letter built here. A client
// that keeps a letter, or passes it to its other devices, keeps these
// bytes: they are what the sender signed.
func (s SignedLetter) Bytes() []byte { return bytes.Clone(s.asReceived()) }

func (s SignedLetter) unsigned() any {
	return struct {
		Letter     Letter            `cbor:"letter"`
		SenderCert DeviceCertificate `cbor:"sender_cert"`
		EnvelopeID []byte            `cbor:"envelope_id"`
		SeenHeads  []SeenHead        `cbor:"seen_heads"`
	}{s.Letter, s.SenderCert, s.EnvelopeID, s.SeenHeads}
}

// SealedKey is the content key sealed to one recipient device.
type SealedKey struct {
	DeviceID  []byte `cbor:"device_id"`
	PrekeyID  uint64 `cbor:"prekey_id"`
	Enc       []byte `cbor:"enc"`
	SealedKey []byte `cbor:"sealed_key"`
}

// MaxSealedKeys is the most sealed keys of an envelope (section 7.2): one
// for each device of the recipient, and twice as many as a person may have.
const MaxSealedKeys = 64

// Sizes of a content key sealed with X-Wing and AES-256-GCM.
const (
	sealedEncSize = 1120
	sealedKeySize = 32 + 16
)

func (k SealedKey) checkShape() error {
	if len(k.DeviceID) != DeviceIDSize || len(k.Enc) != sealedEncSize || len(k.SealedKey) != sealedKeySize {
		return errors.New("dearpost: malformed envelope key")
	}
	return nil
}

// Envelope is a sealed letter with routing data (section 7.2).
type Envelope struct {
	V          string      `cbor:"v"`
	Kind       string      `cbor:"kind,omitempty"` // EnvelopeKindLetter or EnvelopeKindOldEmail
	EnvelopeID []byte      `cbor:"envelope_id"`
	To         string      `cbor:"to"`
	Keys       []SealedKey `cbor:"keys"`
	Nonce      []byte      `cbor:"nonce"`
	Ciphertext []byte      `cbor:"ciphertext"`
}

// SizeHint is an upper bound of the length of the envelope's CBOR
// encoding, for sizing buffers.
func (e *Envelope) SizeHint() int {
	const field = 24 // key, type and length bytes of one field
	n := 8 + 7*field + len(e.V) + len(e.Kind) + len(e.EnvelopeID) + len(e.To) + len(e.Nonce) + len(e.Ciphertext)
	for _, k := range e.Keys {
		n += 8 + 4*field + len(k.DeviceID) + len(k.Enc) + len(k.SealedKey)
	}
	return n
}

// EncodedSize is the exact length of the envelope's deterministic CBOR
// encoding, computed without encoding it: the size that the limit of
// section 7.4 applies to.
func (e *Envelope) EncodedSize() int {
	fields := uint64(6)
	if e.Kind != "" {
		fields++
	}
	n := cborHead(fields) + cborText("v") + cborText("envelope_id") + cborText("to") +
		cborText("keys") + cborText("nonce") + cborText("ciphertext") +
		cborText(e.V) + cborBytes(e.EnvelopeID) + cborText(e.To) +
		cborBytes(e.Nonce) + cborBytes(e.Ciphertext) + cborHead(uint64(len(e.Keys)))
	if e.Kind != "" {
		n += cborText("kind") + cborText(e.Kind)
	}
	for _, k := range e.Keys {
		n += cborHead(4) + cborText("device_id") + cborText("prekey_id") + cborText("enc") + cborText("sealed_key") +
			cborBytes(k.DeviceID) + cborHead(k.PrekeyID) + cborBytes(k.Enc) + cborBytes(k.SealedKey)
	}
	return n
}

// cborHead is the length of a CBOR item head carrying the argument v.
func cborHead(v uint64) int {
	switch {
	case v < 24:
		return 1
	case v <= 0xff:
		return 2
	case v <= 0xffff:
		return 3
	case v <= 0xffffffff:
		return 5
	default:
		return 9
	}
}

func cborText(s string) int  { return cborHead(uint64(len(s))) + len(s) }
func cborBytes(b []byte) int { return cborHead(uint64(len(b))) + len(b) }

// CheckShape validates the envelope structure without decrypting it.
func (e Envelope) CheckShape() error {
	if e.V != Version {
		return fmt.Errorf("dearpost: unsupported envelope version %q", e.V)
	}
	if e.Kind != EnvelopeKindLetter && e.Kind != EnvelopeKindOldEmail {
		return fmt.Errorf("dearpost: unknown envelope kind %q", e.Kind)
	}
	if len(e.EnvelopeID) != EnvelopeIDSize || len(e.Nonce) != 12 || len(e.Keys) == 0 || len(e.Keys) > MaxSealedKeys {
		return errors.New("dearpost: malformed envelope")
	}
	for _, k := range e.Keys {
		if err := k.checkShape(); err != nil {
			return err
		}
	}
	if to, err := NormalizeAddress(e.To); err != nil || to != e.To {
		return ErrAddressSyntax
	}
	if e.EncodedSize() > MaxEnvelopeSize {
		return ErrEnvelopeTooLarge
	}
	return nil
}

// ErrEnvelopeTooLarge says an envelope is over MaxEnvelopeSize (section
// 7.4).
var ErrEnvelopeTooLarge = fmt.Errorf("dearpost: envelope over the limit of %d bytes", MaxEnvelopeSize)

// OfficeDescriptor describes a post office for one domain (section 5.1).
type OfficeDescriptor struct {
	V           string          `cbor:"v"`
	Domain      string          `cbor:"domain"`
	API         string          `cbor:"api"`
	DomainKey   HybridPublicKey `cbor:"domain_key"`
	PushGateway string          `cbor:"push_gateway,omitempty"`
	VRFKey      []byte          `cbor:"vrf_key,omitempty"`
	// KT is true at every post office: one without key transparency is not
	// supported (section 5.1).
	KT    bool   `cbor:"kt"`
	KTLog string `cbor:"kt_log,omitempty"` // section 16.2
	// KTGeneration and KTStart name the log's current generation and the
	// Unix time it started (section 16.12).
	KTGeneration uint64 `cbor:"kt_generation,omitempty"`
	KTStart      uint64 `cbor:"kt_start,omitempty"`
	Registration string `cbor:"registration,omitempty"` // section 9.1; empty from a post office that predates the field
	// ServiceAddress answers for the service addresses of the domain
	// (section 5.4). Read it with ServiceAddressOf.
	ServiceAddress string `cbor:"service_address,omitempty"`
	// KeyChange is set by a post office that replaced its domain key: the
	// old key's signature over the new one.
	KeyChange  *KeyChange      `cbor:"key_change,omitempty"`
	ValidUntil uint64          `cbor:"valid_until"`
	Sig        HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

// descriptorFields is OfficeDescriptor without its CBOR methods.
type descriptorFields OfficeDescriptor

// UnmarshalCBOR decodes a descriptor and keeps it as received, so that a
// descriptor from a newer post office verifies: its signature covers every
// field as received (section 5.1).
func (d *OfficeDescriptor) UnmarshalCBOR(data []byte) error {
	var f descriptorFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*d = OfficeDescriptor(f)
	d.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received descriptor as it was received.
func (d OfficeDescriptor) MarshalCBOR() ([]byte, error) {
	return marshalReceived(d.rcv, descriptorFields(d))
}

// asReceived returns the bytes d was decoded from, or nil if it was
// built here or changed since.
func (d OfficeDescriptor) asReceived() []byte { return receivedBytes(d.rcv, descriptorFields(d)) }

// Registration modes of a post office (section 9.1), as its descriptor
// states them.
const (
	// RegistrationAttested registers only the post office's own app on
	// a real device, signed in with Apple or Google.
	RegistrationAttested = "attested"
	// RegistrationOpen registers anyone, without a sign-in.
	RegistrationOpen = "open"
	// RegistrationClosed registers a new address only with the operator's
	// grant of it (section 9.1).
	RegistrationClosed = "closed"
)

func (d OfficeDescriptor) unsigned() any {
	return struct {
		V           string          `cbor:"v"`
		Domain      string          `cbor:"domain"`
		API         string          `cbor:"api"`
		DomainKey   HybridPublicKey `cbor:"domain_key"`
		PushGateway string          `cbor:"push_gateway,omitempty"`
		VRFKey      []byte          `cbor:"vrf_key,omitempty"`
		KT          bool            `cbor:"kt"`
		KTLog       string          `cbor:"kt_log,omitempty"`
		KTGen       uint64          `cbor:"kt_generation,omitempty"`
		KTStart     uint64          `cbor:"kt_start,omitempty"`
		Reg         string          `cbor:"registration,omitempty"`
		Service     string          `cbor:"service_address,omitempty"`
		KeyChange   *KeyChange      `cbor:"key_change,omitempty"`
		ValidUntil  uint64          `cbor:"valid_until"`
	}{d.V, d.Domain, d.API, d.DomainKey, d.PushGateway, d.VRFKey, d.KT, d.KTLog, d.KTGeneration, d.KTStart, d.Registration, d.ServiceAddress, d.KeyChange, d.ValidUntil}
}

// ServiceAddressOf returns the address that answers for a service address
// of the descriptor's domain (section 5.4), and false if the address is not
// one or the descriptor names none. The caller has verified the descriptor
// and knows that the address itself does not exist.
func (d OfficeDescriptor) ServiceAddressOf(address string) (string, bool) {
	if _, domain := SplitAddress(address); domain != d.Domain || !IsServiceName(address) {
		return "", false
	}
	to, err := NormalizeAddress(d.ServiceAddress)
	if err != nil || to != d.ServiceAddress || IsServiceName(to) {
		return "", false
	}
	return to, true
}

// Sign signs the descriptor with the domain key.
func (d *OfficeDescriptor) Sign(domainKey *SigningKey) error {
	d.rcv = received{}
	d.DomainKey = domainKey.Public()
	sig, err := signObject(domainKey, TypeOfficeDescriptor, d.unsigned())
	d.Sig = sig
	return err
}

// Verify checks the descriptor signature, over every field as received,
// its validity period, and that its API is an origin.
func (d OfficeDescriptor) Verify(now time.Time) error {
	if d.V != Version {
		return fmt.Errorf("dearpost: unsupported office descriptor version %q", d.V)
	}
	if d.ValidUntil < uint64(now.Unix()) {
		return errors.New("dearpost: office descriptor expired")
	}
	if _, err := d.apiOrigin(); err != nil {
		return err
	}
	return d.VerifySignature()
}

// VerifySignature checks only that the domain key signed the descriptor,
// for evidence and for tools that say what is wrong with one.
func (d OfficeDescriptor) VerifySignature() error {
	return verifySigned(d.DomainKey, TypeOfficeDescriptor, d.asReceived(), "sig", d.unsigned, d.Sig)
}

// apiOrigin parses the API, which is an origin (section 5.1): scheme, host
// and port, and nothing else. Anything more would let a descriptor choose
// what a caller asks of a host.
func (d OfficeDescriptor) apiOrigin() (*url.URL, error) {
	u, err := url.Parse(d.API)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || !strings.EqualFold(d.API, u.Scheme+"://"+u.Host) {
		return nil, errors.New("dearpost: the api of an office descriptor is not an origin, https://host[:port]")
	}
	return u, nil
}

// PlainAPI reports whether the API is plain HTTP on another host. Nobody
// calls such an API unless their operator named that post office (a test
// network): letters travel over HTTPS. On the caller's own computer plain
// HTTP is for tests.
func (d OfficeDescriptor) PlainAPI() bool {
	u, err := d.apiOrigin()
	return err == nil && u.Scheme == "http" && !loopback(u.Hostname())
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// ReturnNotice tells a sender that an envelope was not picked up (section 8.4).
type ReturnNotice struct {
	EnvelopeID []byte `cbor:"envelope_id"`
	Reason     string `cbor:"reason"`
}

// Return reasons.
const (
	ReturnExpired  = "expired"  // no device picked the envelope up within 7 days
	ReturnRejected = "rejected" // the recipient's post office refused it
	ReturnLost     = "lost"     // the recipient's post office could not keep it; send again
	ReturnClosed   = "closed"   // the address was closed (section 5.3)
)

// Delivery is an envelope passed between post offices (section 10.2), as
// its sender's device posted it. SHA256 is the hash of the envelope's
// encoding: it names the envelope before its bytes arrive, so a retry is
// answered without them (section 8.2), and the receiving post office
// checks it against them. Everything else the sending post office tells
// about it is in Meta, the encoding of a DeliveryMeta of at most MaxMeta
// bytes, outside the envelope, so the envelope arrives as the device
// sealed it and is the last field of the encoding.
type Delivery struct {
	Envelope Envelope `cbor:"envelope"`
	From     string   `cbor:"from"`
	Meta     []byte   `cbor:"meta,omitempty"`
	SHA256   []byte   `cbor:"sha256"`
}

// FederatedReturn carries a return notice to the sender's post office.
type FederatedReturn struct {
	Return ReturnNotice `cbor:"return"`
	To     string       `cbor:"to"`
}

// Invitation is the content of an invitation link (section 7.5). Token is
// absent in links that a post office puts into refusals of old email
// (section 12.3): such a link lets anyone write, and the letter goes to
// Requests like any first letter.
//
// QR marks the link that an app shows as a QR code on its owner's screen:
// whoever opens such a link, with any camera or from a picture, compares
// the key by the code. A link shared as text never carries it, and only
// invites.
type Invitation struct {
	Address             string `cbor:"address"`
	IdentityFingerprint []byte `cbor:"identity_fingerprint"`
	Token               []byte `cbor:"token,omitempty"`
	QR                  bool   `cbor:"qr,omitempty"`
}

// invitationFields reads an invitation as it came, to tell an absent "qr"
// from one with a value other than true, null included.
type invitationFields struct {
	Address             string          `cbor:"address"`
	IdentityFingerprint []byte          `cbor:"identity_fingerprint"`
	Token               []byte          `cbor:"token"`
	QR                  cbor.RawMessage `cbor:"qr"`
}

// The encodings of true and null.
const (
	cborTrue = 0xf5
	cborNull = 0xf6
)

// InviteLinkBase is the default prefix of invitation links.
const InviteLinkBase = "https://dearpost.app/invite"

// Link returns the invitation link: base, "#", base64url(cbor(invitation)).
// The part after "#" is never sent to a web server.
func (i Invitation) Link(base string) string {
	if base == "" {
		base = InviteLinkBase
	}
	return base + "#" + B64(MustMarshal(i))
}

// RefusalLink returns the link of a refusal of old email (section 12.3):
// the invitation link with the language of the address's settings as the
// query parameter "lang", so that the page it opens shows the invitation
// in that language. Clients ignore the query. language must be a valid tag
// (ValidLanguageTag), which needs no escaping.
func (i Invitation) RefusalLink(base, language string) string {
	return LanguageLink(base, language) + "#" + B64(MustMarshal(i))
}

// LanguageLink returns base with the query parameter "lang" set to
// language: the refusal link of section 12.3 without the invitation, for
// an address whose record cannot be read.
func LanguageLink(base, language string) string {
	if base == "" {
		base = InviteLinkBase
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "lang=" + language
}

// ParseInvitationLink decodes the invitation from a link made by Link.
func ParseInvitationLink(link string) (Invitation, error) {
	_, frag, ok := strings.Cut(link, "#")
	if !ok {
		return Invitation{}, errors.New("dearpost: not an invitation link")
	}
	raw, err := FromB64(frag)
	if err != nil {
		return Invitation{}, err
	}
	if err := CheckDeterministic(raw); err != nil {
		return Invitation{}, err
	}
	var f invitationFields
	if err := Unmarshal(raw, &f); err != nil {
		return Invitation{}, err
	}
	if a, err := NormalizeAddress(f.Address); err != nil || a != f.Address {
		return Invitation{}, ErrAddressSyntax
	}
	if len(f.IdentityFingerprint) != 32 || (f.Token != nil && len(f.Token) != 16) || (f.QR != nil && !bytes.Equal(f.QR, []byte{cborTrue})) {
		return Invitation{}, errors.New("dearpost: malformed invitation")
	}
	return Invitation{Address: f.Address, IdentityFingerprint: f.IdentityFingerprint, Token: f.Token, QR: f.QR != nil}, nil
}

// PrekeyBundle is the answer to a prekey claim: one prekey per active device.
type PrekeyBundle struct {
	Record  AddressRecord   `cbor:"record"`
	Prekeys KeyList[Prekey] `cbor:"prekeys"`
	KTProof *KTProof        `cbor:"kt_proof,omitempty"` // section 16.7
}

// SignedBytesOf returns the exact bytes a signature of obj covers, for test
// vectors and other implementations to compare against.
func SignedBytesOf(objectType string, obj any) ([]byte, error) {
	switch o := obj.(type) {
	case DeviceCertificate:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case AddressRecord:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case Prekey:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case OfficeDescriptor:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case SignedLetter:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case RequestToSign:
		return SignedBytes(objectType, o)
	case RegisterRequest:
		if raw := o.asReceived(); raw != nil {
			return receivedSignedBytes(objectType, raw, "attestation")
		}
		return SignedBytes(objectType, o.bindingInput())
	case RebindRequest:
		if raw := o.asReceived(); raw != nil {
			return receivedSignedBytes(objectType, raw, "attestation")
		}
		return SignedBytes(objectType, o.bindingInput())
	case MovePointer:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case AddressDeletion:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case OldEmail:
		return SignedBytes(objectType, o.unsigned())
	case AddressSettings:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	default:
		return nil, errors.New("dearpost: unknown object type")
	}
}
