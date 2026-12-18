package dearpost

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// SigningSeedSize is the size of a hybrid signing key seed:
// 32 bytes for Ed25519 followed by 32 bytes for ML-DSA-65.
const SigningSeedSize = ed25519.SeedSize + mldsa65.SeedSize

// HybridPublicKey is an Ed25519 and ML-DSA-65 public key pair.
type HybridPublicKey struct {
	Ed25519 []byte `cbor:"ed25519"`
	MLDSA65 []byte `cbor:"mldsa65"`
}

// HybridSignature is an Ed25519 and ML-DSA-65 signature over the same message.
// It is valid only if both parts are valid.
type HybridSignature struct {
	Ed25519 []byte `cbor:"ed25519"`
	MLDSA65 []byte `cbor:"mldsa65"`
}

// SigningKey is a hybrid private signing key, kept as a 64-byte seed.
type SigningKey struct {
	seed   [SigningSeedSize]byte
	ed     ed25519.PrivateKey
	mldsa  *mldsa65.PrivateKey
	public HybridPublicKey
}

// NewSigningKey creates a random hybrid signing key.
func NewSigningKey() (*SigningKey, error) {
	return newSigningKeyFrom(rand.Reader)
}

func newSigningKeyFrom(r io.Reader) (*SigningKey, error) {
	var seed [SigningSeedSize]byte
	if _, err := io.ReadFull(r, seed[:]); err != nil {
		return nil, err
	}
	return SigningKeyFromSeed(seed[:])
}

// SigningKeyFromSeed rebuilds a hybrid signing key from its 64-byte seed.
func SigningKeyFromSeed(seed []byte) (*SigningKey, error) {
	if len(seed) != SigningSeedSize {
		return nil, fmt.Errorf("dearpost: signing seed must be %d bytes", SigningSeedSize)
	}
	k := &SigningKey{}
	copy(k.seed[:], seed)
	k.ed = ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	var mseed [mldsa65.SeedSize]byte
	copy(mseed[:], seed[ed25519.SeedSize:])
	mpub, mpriv := mldsa65.NewKeyFromSeed(&mseed)
	k.mldsa = mpriv
	k.public = HybridPublicKey{
		Ed25519: append([]byte(nil), k.ed.Public().(ed25519.PublicKey)...),
		MLDSA65: mpub.Bytes(),
	}
	return k, nil
}

// Seed returns the 64-byte seed. Keep it secret.
func (k *SigningKey) Seed() []byte { return append([]byte(nil), k.seed[:]...) }

// Public returns the hybrid public key.
func (k *SigningKey) Public() HybridPublicKey { return k.public }

// SignRaw signs an already domain-separated message.
func (k *SigningKey) SignRaw(msg []byte) (HybridSignature, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.mldsa, msg, nil, true, sig); err != nil {
		return HybridSignature{}, err
	}
	return HybridSignature{
		Ed25519: ed25519.Sign(k.ed, msg),
		MLDSA65: sig,
	}, nil
}

// VerifyRaw checks a hybrid signature over an already domain-separated message.
func (p HybridPublicKey) VerifyRaw(msg []byte, sig HybridSignature) error {
	if len(p.Ed25519) != ed25519.PublicKeySize || len(p.MLDSA65) != mldsa65.PublicKeySize {
		return errors.New("dearpost: malformed hybrid public key")
	}
	if !ed25519.Verify(ed25519.PublicKey(p.Ed25519), msg, sig.Ed25519) {
		return errors.New("dearpost: invalid Ed25519 signature")
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(p.MLDSA65); err != nil {
		return fmt.Errorf("dearpost: ML-DSA-65 key: %w", err)
	}
	if !mldsa65.Verify(&pk, msg, nil, sig.MLDSA65) {
		return errors.New("dearpost: invalid ML-DSA-65 signature")
	}
	return nil
}

// Fingerprint is SHA-256 of the deterministic CBOR encoding of the key.
func (p HybridPublicKey) Fingerprint() []byte {
	h := sha256.Sum256(MustMarshal(p))
	return h[:]
}

// Equal reports whether two public keys are identical.
func (p HybridPublicKey) Equal(o HybridPublicKey) bool {
	return string(p.Ed25519) == string(o.Ed25519) && string(p.MLDSA65) == string(o.MLDSA65)
}

// SignedBytes builds the domain-separated bytes that a signature covers:
// "DearPost-v0.1:" || objectType || 0x00 || cbor(object without "sig").
// The caller passes the object with its signature field cleared. For an
// object that holds plaintext (old email) the result is the only copy,
// which the caller wipes.
func SignedBytes(objectType string, unsigned any) ([]byte, error) {
	if b, ok := unsigned.(boundedObject); ok {
		prefix := append(append([]byte("DearPost-v"+Version+":"), objectType...), 0)
		return marshalPrivate(prefix, unsigned, b.encodedBound())
	}
	body, err := Marshal(unsigned)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len("DearPost-v")+len(Version)+1+len(objectType)+1+len(body))
	out = append(out, "DearPost-v"+Version+":"...)
	out = append(out, objectType...)
	out = append(out, 0)
	out = append(out, body...)
	clear(body)
	return out, nil
}

// signObject signs an object of the given type. unsigned must have its
// signature field cleared.
func signObject(k *SigningKey, objectType string, unsigned any) (HybridSignature, error) {
	msg, err := SignedBytes(objectType, unsigned)
	if err != nil {
		return HybridSignature{}, err
	}
	defer clear(msg) // it may hold plain text, such as old email
	return k.SignRaw(msg)
}

func verifyObject(p HybridPublicKey, objectType string, unsigned any, sig HybridSignature) error {
	msg, err := SignedBytes(objectType, unsigned)
	if err != nil {
		return err
	}
	defer clear(msg)
	if err := p.VerifyRaw(msg, sig); err != nil {
		return fmt.Errorf("%s: %w", objectType, err)
	}
	return nil
}
