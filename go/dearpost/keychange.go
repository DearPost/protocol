package dearpost

import (
	"bytes"
	"time"
)

// A post office replaces its domain key (PROTOCOL.md, section 5.1).
// Whoever remembers the key of a domain takes the new one at once if the
// old key signed it (KeyChange) or the directory lists it, and otherwise
// once the domain has published it for KeyChangeWait (WaitingKey).

// TypeDomainKeyChange is the object type of a KeyChange.
const TypeDomainKeyChange = "domain-key-change"

const (
	// KeyChangeWait is how long a domain must publish a new domain key
	// that nothing vouches for before others take it.
	KeyChangeWait = 72 * time.Hour
	// KeyChangeGap is the longest time between two looks at the domain's
	// descriptor for which KeyChangeWait goes on: after a longer one
	// nobody knows what the domain published meanwhile, and it starts
	// again.
	KeyChangeGap = 48 * time.Hour
)

// KeyChange is the statement of a post office that it replaced its domain
// key: the previous key and its signature over the new one. It names no
// domain, so one statement serves every domain of the post office, also one
// it serves later, and the previous key is not needed again.
type KeyChange struct {
	Previous HybridPublicKey `cbor:"previous"`
	Sig      HybridSignature `cbor:"sig"`
}

// keyChangeSigned is what the previous key signs.
type keyChangeSigned struct {
	DomainKey HybridPublicKey `cbor:"domain_key"`
}

// NewKeyChange signs the change from the key previous to next.
func NewKeyChange(previous *SigningKey, next HybridPublicKey) (KeyChange, error) {
	sig, err := signObject(previous, TypeDomainKeyChange, keyChangeSigned{next})
	return KeyChange{Previous: previous.Public(), Sig: sig}, err
}

// Verify checks that the previous key signed the change to next.
func (c KeyChange) Verify(next HybridPublicKey) error {
	return verifyObject(c.Previous, TypeDomainKeyChange, keyChangeSigned{next}, c.Sig)
}

// Follows reports whether the key with the given fingerprint signed the
// change to the descriptor's domain key. The caller has verified the
// descriptor.
func (d OfficeDescriptor) Follows(fingerprint []byte) bool {
	return d.KeyChange != nil && bytes.Equal(d.KeyChange.Previous.Fingerprint(), fingerprint) && d.KeyChange.Verify(d.DomainKey) == nil
}

// WaitingKey is a domain key that differs from the remembered one, and that
// nothing but the domain's own descriptor vouches for yet.
type WaitingKey struct {
	Fingerprint []byte `cbor:"fingerprint"`
	// Since is the Unix time from which every look at the descriptor
	// found this key, and Seen that of the last look.
	Since uint64 `cbor:"since"`
	Seen  uint64 `cbor:"seen"`
}

// Look records that the domain's descriptor carried the key with the given
// fingerprint at now, and reports whether the key has waited long enough to
// be taken. Another key than before, a clock that went back, or a gap
// longer than KeyChangeGap starts the wait again.
func (w *WaitingKey) Look(fingerprint []byte, now time.Time) bool {
	t := uint64(now.Unix())
	if !bytes.Equal(w.Fingerprint, fingerprint) || t < w.Seen || t-w.Seen > uint64(KeyChangeGap/time.Second) {
		*w = WaitingKey{Fingerprint: bytes.Clone(fingerprint), Since: t}
	}
	w.Seen = t
	return t-w.Since >= uint64(KeyChangeWait/time.Second)
}
