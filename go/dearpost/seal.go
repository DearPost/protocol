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
}

// Seal encrypts and signs a letter for every active device of the recipient
// (section 7.2). It verifies the recipient record and every prekey first.
func Seal(o SealOptions) (Envelope, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if err := o.Recipient.Verify(); err != nil {
		return Envelope{}, err
	}
	if o.Letter.To != o.Recipient.Address {
		return Envelope{}, errors.New("dearpost: letter recipient does not match the record")
	}
	if len(o.SeenHeads) > MaxSeenHeads {
		return Envelope{}, errors.New("dearpost: too many seen heads")
	}
	active := o.Recipient.ActiveDevices(o.Now)
	if len(active) == 0 {
		return Envelope{}, errors.New("dearpost: recipient has no active devices")
	}
	byDevice := map[string]Prekey{}
	for _, p := range o.Prekeys {
		byDevice[string(p.DeviceID)] = p
	}

	envelopeID := RandomBytes(EnvelopeIDSize)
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
	plaintext, err := Marshal(signed)
	if err != nil {
		return Envelope{}, err
	}

	contentKey := RandomBytes(32)
	nonce := RandomBytes(12)
	block, _ := aes.NewCipher(contentKey)
	gcm, _ := cipher.NewGCM(block)
	ciphertext := gcm.Seal(nil, nonce, plaintext, envelopeID)

	env := Envelope{V: Version, EnvelopeID: envelopeID, To: o.Recipient.Address, Nonce: nonce, Ciphertext: ciphertext}
	for _, dev := range active {
		pk, ok := byDevice[string(dev.DeviceID)]
		if !ok {
			// The office had no prekey for this device. It will get the
			// letter from another device of the recipient over the LAN.
			continue
		}
		if err := pk.Verify(dev.DeviceKey); err != nil {
			return Envelope{}, err
		}
		if pk.Kind == PrekeyLastResort && pk.Expires < uint64(o.Now.Unix()) {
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
	if size := len(MustMarshal(env)); size > MaxEnvelopeSize {
		return Envelope{}, fmt.Errorf("dearpost: envelope is %d bytes, over the %d limit", size, MaxEnvelopeSize)
	}
	return env, nil
}

// PrekeyLookup returns the private seed of a prekey, or false if it is gone.
type PrekeyLookup func(prekeyID uint64) (seed []byte, ok bool)

// Opened is a decrypted and verified envelope.
type Opened struct {
	Signed   SignedLetter
	PrekeyID uint64 // the caller MUST delete this one-time prekey now
}

// Open decrypts an envelope addressed to this device and verifies the
// sender's signature (section 7.3). It does not apply trust on first use;
// the caller compares Signed.SenderCert.IdentityKey with the remembered key.
func Open(env Envelope, myAddress string, myDeviceID []byte, lookup PrekeyLookup) (Opened, error) {
	if err := env.CheckShape(); err != nil {
		return Opened{}, err
	}
	if env.To != myAddress {
		return Opened{}, errors.New("dearpost: envelope is not for this address")
	}
	var mine *SealedKey
	for i := range env.Keys {
		if bytes.Equal(env.Keys[i].DeviceID, myDeviceID) {
			mine = &env.Keys[i]
			break
		}
	}
	if mine == nil {
		return Opened{}, errors.New("dearpost: envelope has no key for this device")
	}
	seed, ok := lookup(mine.PrekeyID)
	if !ok {
		return Opened{}, errors.New("dearpost: prekey not available (already used or unknown)")
	}
	priv, _ := xwing.DeriveKeyPair(seed)
	receiver, err := suite.NewReceiver(priv, sealInfo(env.EnvelopeID, env.To, myDeviceID))
	if err != nil {
		return Opened{}, err
	}
	opener, err := receiver.Setup(mine.Enc)
	if err != nil {
		return Opened{}, err
	}
	contentKey, err := opener.Open(mine.SealedKey, env.EnvelopeID)
	if err != nil {
		return Opened{}, fmt.Errorf("dearpost: cannot open content key: %w", err)
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return Opened{}, err
	}
	gcm, _ := cipher.NewGCM(block)
	plaintext, err := gcm.Open(nil, env.Nonce, env.Ciphertext, env.EnvelopeID)
	if err != nil {
		return Opened{}, fmt.Errorf("dearpost: cannot decrypt letter: %w", err)
	}
	var signed SignedLetter
	if err := Unmarshal(plaintext, &signed); err != nil {
		return Opened{}, err
	}
	if !bytes.Equal(signed.EnvelopeID, env.EnvelopeID) {
		return Opened{}, errors.New("dearpost: envelope id mismatch")
	}
	if len(signed.SeenHeads) > MaxSeenHeads {
		return Opened{}, errors.New("dearpost: too many seen heads")
	}
	if err := signed.SenderCert.Verify(); err != nil {
		return Opened{}, err
	}
	if signed.SenderCert.Address != signed.Letter.From {
		return Opened{}, errors.New("dearpost: sender certificate does not match the letter")
	}
	if signed.Letter.To != myAddress {
		return Opened{}, errors.New("dearpost: letter is not for this address")
	}
	if err := verifyObject(signed.SenderCert.DeviceKey, TypeSignedLetter, signed.unsigned(), signed.Sig); err != nil {
		return Opened{}, err
	}
	return Opened{Signed: signed, PrekeyID: mine.PrekeyID}, nil
}
