package dearpost

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem/xwing"
)

// KEM sizes (X-Wing).
const (
	KEMSeedSize      = xwing.SeedSize
	KEMPublicKeySize = xwing.PublicKeySize
)

// contentKeySize is the size of the key of a letter: AES-256 (section 7.2).
const contentKeySize = 32

var suite = hpke.NewSuite(hpke.KEM_XWING, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)

// PrekeyPair is the private side of a prekey, kept on the device as a seed.
type PrekeyPair struct {
	Seed   []byte
	Public []byte
}

// NewPrekeyPair creates a random X-Wing key pair.
func NewPrekeyPair() (PrekeyPair, error) {
	seed := make([]byte, KEMSeedSize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return PrekeyPair{}, err
	}
	return PrekeyPairFromSeed(seed)
}

// PrekeyPairFromSeed derives an X-Wing key pair from its 32-byte seed.
func PrekeyPairFromSeed(seed []byte) (PrekeyPair, error) {
	if len(seed) != KEMSeedSize {
		return PrekeyPair{}, fmt.Errorf("dearpost: KEM seed must be %d bytes", KEMSeedSize)
	}
	_, pub := xwing.DeriveKeyPairPacked(seed)
	return PrekeyPair{Seed: append([]byte(nil), seed...), Public: pub}, nil
}

// RandomBytes returns n random bytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(err)
	}
	return b
}

func sealInfo(envelopeID []byte, recipient string, deviceID []byte) []byte {
	info := []byte("DearPost-v" + Version + ":seal")
	info = append(info, envelopeID...)
	info = append(info, recipient...)
	info = append(info, deviceID...)
	return info
}

// SealOptions carries everything needed to seal a letter.
type SealOptions struct {
	Letter     Letter
	SenderCert DeviceCertificate
	SenderKey  *SigningKey   // device key of the sender
	Recipient  AddressRecord // verified address record of the recipient
	Prekeys    []Prekey      // one claimed prekey per active recipient device
	SeenHeads  []SeenHead
	Now        time.Time
	// EnvelopeID is nil for a random id, which clients MUST use (section
	// 7.2). A chosen id is for test vectors, and for tests of what a post
	// office does when a client picks its own, as any modified client can.
	EnvelopeID []byte
}

// Seal encrypts and signs a letter for every active device of the recipient
// (section 7.2). It verifies the recipient record and every prekey first.
func Seal(o SealOptions) (Envelope, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Letter.To != o.Recipient.Address {
		return Envelope{}, errors.New("dearpost: letter recipient does not match the record")
	}
	if o.Letter.From != o.SenderCert.Address {
		// Nobody would open it (section 7.3).
		return Envelope{}, errors.New("dearpost: letter sender does not match the certificate")
	}
	if len(o.SeenHeads) > MaxSeenHeads {
		return Envelope{}, errors.New("dearpost: too many seen heads")
	}
	envelopeID := o.EnvelopeID
	if envelopeID == nil {
		envelopeID = RandomBytes(EnvelopeIDSize)
	} else if len(envelopeID) != EnvelopeIDSize {
		return Envelope{}, errors.New("dearpost: envelope id must be 16 bytes")
	}
	if err := o.Letter.checkType(true); err != nil {
		return Envelope{}, err
	}
	if err := o.Letter.checkMove(); err != nil {
		return Envelope{}, err
	}
	if err := o.Letter.checkName(true); err != nil {
		return Envelope{}, err
	}
	if err := o.Letter.checkFormat(true); err != nil {
		return Envelope{}, err
	}
	if err := o.Letter.checkEarlier(true); err != nil {
		return Envelope{}, err
	}
	o.Letter.V = Version
	signed := SignedLetter{
		Letter:     o.Letter,
		SenderCert: o.SenderCert,
		EnvelopeID: envelopeID,
		SeenHeads:  o.SeenHeads,
	}
	sig, err := signObject(o.SenderKey, TypeSignedLetter, signed.unsigned())
	if err != nil {
		return Envelope{}, err
	}
	signed.Sig = sig
	// Encoded as fields, not through SignedLetter.MarshalCBOR, whose
	// buffer would be a copy of the plain text that nothing wipes.
	plaintext, err := Marshal(signedLetterFields(signed))
	if err != nil {
		return Envelope{}, err
	}
	defer clear(plaintext)
	return sealContent(EnvelopeKindLetter, plaintext, envelopeID, o.Recipient, o.Prekeys, o.Now)
}

// checkType checks the rules of sections 6.5 and 7.1 for the type of a
// letter: a device setup goes from and to the person's own address and
// carries the recovery root and nothing else. A writer also seals no type
// this version does not know, no recovery root in another type and only
// photos of the two media types; a reader keeps such a letter without what
// it does not understand.
func (l Letter) checkType(sealing bool) error {
	if l.Type == LetterTypeDeviceSetup {
		if l.From != l.To || len(l.RecoveryRoot) != RecoveryRootSize || l.Body != "" || len(l.Photos) != 0 || len(l.InviteToken) != 0 || l.WrittenTo != "" {
			return errors.New("dearpost: a device setup carries the recovery root to the own address, and nothing else")
		}
		return nil
	}
	if !sealing {
		return nil
	}
	if l.Type != LetterTypeLetter && l.Type != LetterTypeMove {
		return fmt.Errorf("dearpost: unknown letter type %q", l.Type)
	}
	if len(l.RecoveryRoot) != 0 {
		return errors.New("dearpost: only a device setup carries the recovery root")
	}
	for _, p := range l.Photos {
		if p.MediaType != "image/jpeg" && p.MediaType != "image/heic" {
			return fmt.Errorf("dearpost: a photo of type %q", p.MediaType)
		}
	}
	return nil
}

// sealContent encrypts plaintext once with a fresh content key and seals
// that key to one claimed prekey of every active recipient device.
func sealContent(kind string, plaintext, envelopeID []byte, recipient AddressRecord, prekeys []Prekey, now time.Time) (Envelope, error) {
	if err := recipient.Verify(); err != nil {
		return Envelope{}, err
	}
	active := recipient.ActiveDevices(now)
	if len(active) == 0 {
		return Envelope{}, errors.New("dearpost: recipient has no active devices")
	}
	byDevice := map[string]Prekey{}
	for _, p := range prekeys {
		byDevice[string(p.DeviceID)] = p
	}

	contentKey := RandomBytes(contentKeySize)
	defer clear(contentKey)
	nonce := RandomBytes(12)
	block, _ := aes.NewCipher(contentKey)
	gcm, _ := cipher.NewGCM(block)
	ciphertext := gcm.Seal(nil, nonce, plaintext, envelopeID)

	env := Envelope{V: Version, Kind: kind, EnvelopeID: envelopeID, To: recipient.Address, Nonce: nonce, Ciphertext: ciphertext}
	for _, dev := range active {
		pk, ok := byDevice[string(dev.DeviceID)]
		if !ok {
			// The office had no prekey for this device. It will get the
			// letter from another device of the recipient (section 8.5).
			continue
		}
		if err := pk.Verify(dev.DeviceKey); err != nil {
			return Envelope{}, err
		}
		if pk.Kind == PrekeyLastResort && pk.Expires < uint64(now.Unix()) {
			return Envelope{}, errors.New("dearpost: last-resort prekey expired")
		}
		pub, err := xwing.Scheme().UnmarshalBinaryPublicKey(pk.Public)
		if err != nil {
			return Envelope{}, err
		}
		sender, err := suite.NewSender(pub, sealInfo(envelopeID, env.To, dev.DeviceID))
		if err != nil {
			return Envelope{}, err
		}
		enc, sealer, err := sender.Setup(rand.Reader)
		if err != nil {
			return Envelope{}, err
		}
		sealed, err := sealer.Seal(contentKey, envelopeID)
		if err != nil {
			return Envelope{}, err
		}
		env.Keys = append(env.Keys, SealedKey{DeviceID: dev.DeviceID, PrekeyID: pk.PrekeyID, Enc: enc, SealedKey: sealed})
	}
	if len(env.Keys) == 0 {
		return Envelope{}, errors.New("dearpost: no prekey for any recipient device")
	}
	if size := EncodedSize(env); size > MaxEnvelopeSize {
		return Envelope{}, fmt.Errorf("%w: it has %d", ErrEnvelopeTooLarge, size)
	}
	return env, nil
}

// EncodedSize returns the length of the CBOR encoding of v.
func EncodedSize(v any) int {
	b, err := Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

// PrekeyLookup returns the private seed of a prekey, or false if it is gone.
type PrekeyLookup func(prekeyID uint64) (seed []byte, ok bool)

// Opened is a decrypted and verified envelope. If PrekeyID is a one-time
// prekey, the caller MUST delete its private part now. That of a
// last-resort prekey stays, as other letters may be sealed to it: it goes
// 16 days after the prekey was replaced or expired (section 6.3).
type Opened struct {
	Signed   SignedLetter
	PrekeyID uint64
}

// ContentError says that an envelope's key was opened with a prekey, but
// that what it held is damaged, forged or against a rule. The caller MUST
// delete that prekey now if it is a one-time prekey: it opened what it was
// made for (section 7.3).
type ContentError struct {
	PrekeyID uint64
	Err      error
}

func (e *ContentError) Error() string { return e.Err.Error() }
func (e *ContentError) Unwrap() error { return e.Err }

// Open decrypts a letter envelope addressed to this device and verifies the
// sender's signature (section 7.3). It does not apply trust on first use;
// the caller compares Signed.SenderCert.IdentityKey with the remembered key.
// Old email envelopes are opened with OpenOldEmail.
//
// The caller discards a letter whose Type it does not know, and takes the
// recovery root of a device setup only when SenderCert is an active, not
// revoked device of its own record (section 6.5). A *ContentError means
// that the prekey is used up although there is no letter.
func Open(env Envelope, myAddress string, myDeviceID []byte, lookup PrekeyLookup) (Opened, error) {
	if env.Kind != EnvelopeKindLetter {
		return Opened{}, errors.New("dearpost: not a letter envelope")
	}
	plaintext, prekeyID, err := openContent(env, myAddress, myDeviceID, lookup)
	if err != nil {
		return Opened{}, err
	}
	signed, err := openLetter(plaintext, env.EnvelopeID, myAddress)
	if err != nil {
		return Opened{}, &ContentError{prekeyID, err}
	}
	return Opened{Signed: signed, PrekeyID: prekeyID}, nil
}

// openLetter decodes and verifies the content of a letter envelope.
func openLetter(plaintext, envelopeID []byte, myAddress string) (SignedLetter, error) {
	// The letter keeps the plain text as received, without a copy: its
	// signature covers the bytes the sender encoded, fields this version
	// does not know included (section 7.3).
	if err := CheckDeterministic(plaintext); err != nil {
		return SignedLetter{}, err
	}
	var f signedLetterFields
	if err := Unmarshal(plaintext, &f); err != nil {
		return SignedLetter{}, err
	}
	signed := SignedLetter(f)
	var err error
	if signed.rcv, err = newReceived(plaintext, f); err != nil {
		return SignedLetter{}, err
	}
	if !bytes.Equal(signed.EnvelopeID, envelopeID) {
		return SignedLetter{}, errors.New("dearpost: envelope id mismatch")
	}
	if len(signed.SeenHeads) > MaxSeenHeads {
		return SignedLetter{}, errors.New("dearpost: too many seen heads")
	}
	if err := signed.SenderCert.Verify(); err != nil {
		return SignedLetter{}, err
	}
	if signed.SenderCert.Address != signed.Letter.From {
		return SignedLetter{}, errors.New("dearpost: sender certificate does not match the letter")
	}
	if signed.Letter.To != myAddress {
		return SignedLetter{}, errors.New("dearpost: letter is not for this address")
	}
	if signed.Letter.V != Version {
		return SignedLetter{}, fmt.Errorf("dearpost: unsupported letter version %q", signed.Letter.V)
	}
	if err := signed.Letter.checkType(false); err != nil {
		return SignedLetter{}, err
	}
	if err := signed.Letter.checkMove(); err != nil {
		return SignedLetter{}, err
	}
	if err := signed.Letter.checkName(false); err != nil {
		return SignedLetter{}, err
	}
	if err := signed.Letter.checkFormat(false); err != nil {
		return SignedLetter{}, err
	}
	if err := signed.Letter.checkEarlier(false); err != nil {
		return SignedLetter{}, err
	}
	if err := verifySigned(signed.SenderCert.DeviceKey, TypeSignedLetter, signed.rcv.raw, "sig", signed.unsigned, signed.Sig); err != nil {
		return SignedLetter{}, err
	}
	return signed, nil
}

// openContent finds this device's sealed key, opens the content key with
// the named prekey and decrypts the content.
func openContent(env Envelope, myAddress string, myDeviceID []byte, lookup PrekeyLookup) ([]byte, uint64, error) {
	if err := env.CheckShape(); err != nil {
		return nil, 0, err
	}
	if env.To != myAddress {
		return nil, 0, errors.New("dearpost: envelope is not for this address")
	}
	var mine *SealedKey
	for i := range env.Keys {
		if bytes.Equal(env.Keys[i].DeviceID, myDeviceID) {
			mine = &env.Keys[i]
			break
		}
	}
	if mine == nil {
		return nil, 0, errors.New("dearpost: envelope has no key for this device")
	}
	seed, ok := lookup(mine.PrekeyID)
	if !ok {
		return nil, 0, errors.New("dearpost: prekey not available (already used or unknown)")
	}
	priv, _ := xwing.DeriveKeyPair(seed)
	receiver, err := suite.NewReceiver(priv, sealInfo(env.EnvelopeID, env.To, myDeviceID))
	if err != nil {
		return nil, 0, err
	}
	opener, err := receiver.Setup(mine.Enc)
	if err != nil {
		return nil, 0, err
	}
	contentKey, err := opener.Open(mine.SealedKey, env.EnvelopeID)
	if err != nil {
		return nil, 0, fmt.Errorf("dearpost: cannot open content key: %w", err)
	}
	defer clear(contentKey)
	if len(contentKey) != contentKeySize {
		return nil, 0, &ContentError{mine.PrekeyID, errors.New("dearpost: content key of a wrong size")}
	}
	block, _ := aes.NewCipher(contentKey)
	gcm, _ := cipher.NewGCM(block)
	plaintext, err := gcm.Open(nil, env.Nonce, env.Ciphertext, env.EnvelopeID)
	if err != nil {
		return nil, 0, &ContentError{mine.PrekeyID, fmt.Errorf("dearpost: cannot decrypt letter: %w", err)}
	}
	return plaintext, mine.PrekeyID, nil
}
