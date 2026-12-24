package dearpost

import (
	"errors"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	// MaxEarlier is the most earlier envelopes a letter names (section
	// 7.1.3). A writer that left more behind names the newest.
	MaxEarlier = 8
	// ResealAfter is how old an envelope may get, counted from the claim
	// of its prekeys, before a client whose post office has not accepted
	// it leaves it behind and seals the letter anew (section 8.4): a day
	// before SendWindow ends, so that no try of it comes too late.
	ResealAfter = SendWindow - 24*time.Hour
)

// EarlierEnvelopes are the ids of earlier envelopes of the same letter that
// may have arrived (section 7.1.3): an upload of each got no answer that
// settles it, and the client left it behind and sealed the letter anew.
//
// Decoding never fails, so the field never costs a letter: a value that is
// not an array of 1 to MaxEarlier ids decodes as an empty list, which names
// nothing. Either way the letter carries the field, which a move notice or
// a device setup must not: Open discards such a letter.
type EarlierEnvelopes [][]byte

// UnmarshalCBOR decodes the ids leniently, as EarlierEnvelopes says.
func (e *EarlierEnvelopes) UnmarshalCBOR(data []byte) error {
	*e = EarlierEnvelopes{}
	var items []cbor.RawMessage
	if majorType(data) != majorArray || decMode.Unmarshal(data, &items) != nil || len(items) == 0 || len(items) > MaxEarlier {
		return nil
	}
	out := make(EarlierEnvelopes, len(items))
	for i, item := range items {
		if majorType(item) != majorBytes || decMode.Unmarshal(item, &out[i]) != nil || len(out[i]) != EnvelopeIDSize {
			return nil
		}
	}
	*e = out
	return nil
}

// ErrInvalidEarlier says that a letter names earlier envelopes in a way a
// writer must not send: none, more than MaxEarlier, or an id that is not
// EnvelopeIDSize bytes.
var ErrInvalidEarlier = errors.New("dearpost: the ids of earlier envelopes break a rule")

var errEarlierNotHere = errors.New("dearpost: only a letter of type letter names earlier envelopes")

// checkEarlier checks the rules of section 7.1.3 that make a letter
// invalid: only a letter of type letter names earlier envelopes, never a
// device setup (nor a move notice, which checkMove refuses with any field
// of its own). A writer also seals only ids that break no rule, while a
// reader takes a list that breaks one as absent and keeps the letter.
func (l Letter) checkEarlier(sealing bool) error {
	switch {
	case l.Earlier == nil:
		return nil
	case l.Type == LetterTypeDeviceSetup, sealing && l.Type != LetterTypeLetter:
		return errEarlierNotHere
	case !sealing:
		return nil
	case len(l.Earlier) == 0 || len(l.Earlier) > MaxEarlier:
		return ErrInvalidEarlier
	}
	for _, id := range l.Earlier {
		if len(id) != EnvelopeIDSize {
			return ErrInvalidEarlier
		}
	}
	return nil
}

// SeenEnvelopes is what a device remembers of the letters it has, to discard
// one that comes twice: in the same envelope, or in another one that the
// sender sealed because it never learned what became of the first (section
// 7.3). The zero value is empty and ready to use. It is not safe for
// concurrent use.
//
// The ids a letter names count only for the identity key that signed it.
// So nobody can name an envelope of somebody else, seen or still to come,
// and make a reader drop that person's letter.
//
// Only letters from the post office are checked against it. A letter that
// comes from another own device is taken as SYNC.md says, and told to Have.
type SeenEnvelopes struct {
	took  map[string]bool // ids of envelopes taken from the post office
	has   map[string]bool // identity fingerprint and envelope id: letters the device has, or had and deleted
	named map[string]bool // the same of envelopes named by a letter it took
}

// Taken is what Take says about a letter.
type Taken int

const (
	// TakenNew: the reader keeps the letter and shows it.
	TakenNew Taken = iota
	// TakenRepeat: the reader has the letter, or a later copy of it, and
	// discards this one silently.
	TakenRepeat
	// TakenCopy is TakenRepeat for a letter that names an envelope whose
	// letter the device has, or had and deleted. The device also writes
	// this copy's item as deleted for the owner's other devices, one of
	// which may show it, so that they all end with the first (SYNC.md
	// 6.1). It never does so for the first because of a copy: of two
	// devices that did, each would delete what the other one kept.
	TakenCopy
)

// Take records a letter that this device opened from its post office and
// says what the reader does with it. It acknowledges the letter in any
// case.
//
// Call it only for a letter that passed every other check of section 7.3,
// in the same step that stores the letter: a letter discarded for another
// reason was not seen, and must not make the reader drop the good one that
// follows.
func (s *SeenEnvelopes) Take(l SignedLetter) Taken {
	if s.took == nil {
		s.took = map[string]bool{}
	}
	key := string(l.SenderCert.IdentityKey.Fingerprint())
	id := string(l.EnvelopeID)
	out := TakenNew
	if s.took[id] || s.named[key+id] && !s.has[key+id] {
		out = TakenRepeat
	} else {
		for _, e := range l.Letter.Earlier {
			if s.has[key+string(e)] {
				out = TakenCopy
				break
			}
			if s.named[key+string(e)] {
				out = TakenRepeat
			}
		}
	}
	s.took[id] = true
	if out != TakenRepeat {
		// A copy counts as had and deleted: the next one may name only it.
		s.Have(l.SenderCert.IdentityKey, l.EnvelopeID)
	}
	if s.named == nil {
		s.named = map[string]bool{}
	}
	s.named[key+id] = true
	for _, e := range l.Letter.Earlier {
		s.named[key+string(e)] = true
	}
	return out
}

// Have records a letter the device has from another own device, signed by
// identity: a copy of it that comes from the post office is discarded. The
// device's own copy of the same envelope is still taken, for the content.
func (s *SeenEnvelopes) Have(identity HybridPublicKey, envelopeID []byte) {
	if s.has == nil {
		s.has = map[string]bool{}
	}
	s.has[string(identity.Fingerprint())+string(envelopeID)] = true
}
