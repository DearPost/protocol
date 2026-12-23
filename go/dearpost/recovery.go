package dearpost

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
)

// RecoveryRootSize is the size of a recovery root (section 6.1).
const RecoveryRootSize = 32

// IdentityFromRoot derives the identity key from the recovery root
// (section 6.1).
func IdentityFromRoot(root []byte) (*SigningKey, error) {
	if len(root) != RecoveryRootSize {
		return nil, errors.New("dearpost: a recovery root is 32 bytes")
	}
	seed, err := hkdf.Key(sha256.New, root, []byte("DearPost-v0.1:recovery-root"), "identity", SigningSeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return SigningKeyFromSeed(seed)
}
