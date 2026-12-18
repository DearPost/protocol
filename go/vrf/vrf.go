// Package vrf implements ECVRF-EDWARDS25519-SHA512-TAI, the verifiable
// random function of RFC 9381 (section 5, ciphersuite 0x03).
//
// DearPost uses it to place addresses in the key transparency tree
// (PROTOCOL.md, section 16.2): only the post office holding the secret key
// can compute where an address sits, and it proves the result to anyone who
// knows the address. The tree therefore does not reveal which addresses
// exist.
//
// The try-and-increment encoding runs in time that depends on the input.
// The input is the address being looked up, which the requester already
// knows, so the timing reveals nothing secret. All operations on the secret
// scalar are constant time.
package vrf

import (
	"crypto/sha512"
	"crypto/subtle"
	"errors"

	"filippo.io/edwards25519"
)

// Sizes of ECVRF-EDWARDS25519-SHA512-TAI.
const (
	SecretKeySize = 32 // RFC 8032 secret key (seed)
	PublicKeySize = 32 // encoded point
	ProofSize     = 80 // Gamma (32) || c (16) || s (32)
	OutputSize    = 64 // beta, SHA-512
	suiteString   = 0x03
	cLen          = 16
)

// Errors.
var (
	ErrInvalidProof     = errors.New("vrf: invalid proof")
	ErrInvalidPublicKey = errors.New("vrf: invalid public key")
	ErrSecretKeySize    = errors.New("vrf: secret key must be 32 bytes")
)

// PrivateKey is an ECVRF secret key with its derived scalar and public key.
type PrivateKey struct {
	sk     [SecretKeySize]byte
	prefix [32]byte // second half of SHA-512(sk), used for nonces
	x      *edwards25519.Scalar
	pk     [PublicKeySize]byte
}

// NewPrivateKey derives the VRF key pair from a 32-byte secret key as in
// RFC 8032, section 5.1.5.
func NewPrivateKey(sk []byte) (*PrivateKey, error) {
	if len(sk) != SecretKeySize {
		return nil, ErrSecretKeySize
	}
	h := sha512.Sum512(sk)
	x, err := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	if err != nil {
		return nil, err
	}
	k := &PrivateKey{x: x}
	copy(k.sk[:], sk)
	copy(k.prefix[:], h[32:])
	copy(k.pk[:], new(edwards25519.Point).ScalarBaseMult(x).Bytes())
	return k, nil
}

// Public returns the encoded public key.
func (k *PrivateKey) Public() []byte { return append([]byte(nil), k.pk[:]...) }

// Seed returns the 32-byte secret key. Keep it secret.
func (k *PrivateKey) Seed() []byte { return append([]byte(nil), k.sk[:]...) }

// Prove computes the proof pi for alpha (RFC 9381, section 5.1).
func (k *PrivateKey) Prove(alpha []byte) []byte {
	h := encodeToCurve(k.pk[:], alpha)
	if h == nil {
		// Unreachable in practice: probability about 2^-256.
		panic("vrf: encode_to_curve failed")
	}
	hString := h.Bytes()
	gamma := new(edwards25519.Point).ScalarMult(k.x, h)
	nonce := k.nonce(hString)
	kB := new(edwards25519.Point).ScalarBaseMult(nonce)
	kH := new(edwards25519.Point).ScalarMult(nonce, h)
	cBytes := challenge(k.pk[:], hString, gamma.Bytes(), kB.Bytes(), kH.Bytes())
	c := scalarFromC(cBytes)
	s := edwards25519.NewScalar().MultiplyAdd(c, k.x, nonce) // c*x + k
	pi := make([]byte, 0, ProofSize)
	pi = append(pi, gamma.Bytes()...)
	pi = append(pi, cBytes...)
	pi = append(pi, s.Bytes()...)
	return pi
}

// Hash returns beta for alpha: the VRF output (RFC 9381, section 5.2).
func (k *PrivateKey) Hash(alpha []byte) []byte {
	beta, err := ProofToHash(k.Prove(alpha))
	if err != nil {
		panic(err) // a proof made here always decodes
	}
	return beta
}

// nonce is ECVRF_nonce_generation_RFC8032 (section 5.4.2.2).
func (k *PrivateKey) nonce(hString []byte) *edwards25519.Scalar {
	d := sha512.New()
	d.Write(k.prefix[:])
	d.Write(hString)
	s, err := edwards25519.NewScalar().SetUniformBytes(d.Sum(nil))
	if err != nil {
		panic(err)
	}
	return s
}

// Verify checks pi for alpha under the public key and returns beta
// (RFC 9381, section 5.3, with validate_key = TRUE).
func Verify(pk, alpha, pi []byte) ([]byte, error) {
	y, err := decodePoint(pk)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	if isSmallOrder(y) {
		return nil, ErrInvalidPublicKey
	}
	gamma, cBytes, s, err := decodeProof(pi)
	if err != nil {
		return nil, err
	}
	h := encodeToCurve(pk, alpha)
	if h == nil {
		return nil, ErrInvalidProof
	}
	c := scalarFromC(cBytes)
	negC := edwards25519.NewScalar().Negate(c)
	// U = s*B - c*Y
	u := new(edwards25519.Point).VarTimeDoubleScalarBaseMult(negC, y, s)
	// V = s*H - c*Gamma
	v := new(edwards25519.Point).VarTimeMultiScalarMult([]*edwards25519.Scalar{s, negC}, []*edwards25519.Point{h, gamma})
	c2 := challenge(pk, h.Bytes(), gamma.Bytes(), u.Bytes(), v.Bytes())
	if subtle.ConstantTimeCompare(cBytes, c2) != 1 {
		return nil, ErrInvalidProof
	}
	return gammaToHash(gamma), nil
}

// ProofToHash returns beta for a proof (section 5.2). Run it only on proofs
// that were verified or made by Prove.
func ProofToHash(pi []byte) ([]byte, error) {
	gamma, _, _, err := decodeProof(pi)
	if err != nil {
		return nil, err
	}
	return gammaToHash(gamma), nil
}

func gammaToHash(gamma *edwards25519.Point) []byte {
	g8 := new(edwards25519.Point).MultByCofactor(gamma)
	d := sha512.New()
	d.Write([]byte{suiteString, 0x03})
	d.Write(g8.Bytes())
	d.Write([]byte{0x00})
	return d.Sum(nil)
}

// encodeToCurve is ECVRF_encode_to_curve_try_and_increment (5.4.1.1) with
// encode_to_curve_salt = PK_string.
func encodeToCurve(salt, alpha []byte) *edwards25519.Point {
	identity := edwards25519.NewIdentityPoint()
	for ctr := 0; ctr < 256; ctr++ {
		d := sha512.New()
		d.Write([]byte{suiteString, 0x01})
		d.Write(salt)
		d.Write(alpha)
		d.Write([]byte{byte(ctr), 0x00})
		sum := d.Sum(nil)
		p, err := decodePoint(sum[:32])
		if err != nil {
			continue
		}
		p.MultByCofactor(p)
		if p.Equal(identity) == 1 {
			continue
		}
		return p
	}
	return nil
}

// challenge is ECVRF_challenge_generation (5.4.3); it returns the cLen-byte
// truncated challenge string.
func challenge(points ...[]byte) []byte {
	d := sha512.New()
	d.Write([]byte{suiteString, 0x02})
	for _, p := range points {
		d.Write(p)
	}
	d.Write([]byte{0x00})
	return d.Sum(nil)[:cLen]
}

func scalarFromC(c []byte) *edwards25519.Scalar {
	var buf [32]byte
	copy(buf[:], c) // little-endian, c < 2^128 < q
	s, err := edwards25519.NewScalar().SetCanonicalBytes(buf[:])
	if err != nil {
		panic(err)
	}
	return s
}

// decodeProof is ECVRF_decode_proof (5.4.4).
func decodeProof(pi []byte) (*edwards25519.Point, []byte, *edwards25519.Scalar, error) {
	if len(pi) != ProofSize {
		return nil, nil, nil, ErrInvalidProof
	}
	gamma, err := decodePoint(pi[:32])
	if err != nil {
		return nil, nil, nil, ErrInvalidProof
	}
	s, err := edwards25519.NewScalar().SetCanonicalBytes(pi[48:80])
	if err != nil {
		return nil, nil, nil, ErrInvalidProof // s >= q
	}
	return gamma, append([]byte(nil), pi[32:48]...), s, nil
}

// decodePoint is string_to_point: RFC 8032, section 5.1.3, which rejects
// non-canonical encodings (y >= p, or x = 0 with the sign bit set). The
// edwards25519 package accepts those, so the encoding is checked by
// round trip.
func decodePoint(b []byte) (*edwards25519.Point, error) {
	if len(b) != 32 {
		return nil, ErrInvalidProof
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(p.Bytes(), b) != 1 {
		return nil, errors.New("vrf: non-canonical point encoding")
	}
	return p, nil
}

func isSmallOrder(p *edwards25519.Point) bool {
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1
}
