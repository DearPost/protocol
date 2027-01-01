package dearpost

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Confirmations of the directory (PROTOCOL.md, section 15.6). The directory
// keys are kept offline and sign only when the list changes, so they cannot
// say every week that a list is still the newest. The post offices the
// directory names in "confirmed_by" do, with their domain keys: a
// confirmation adds nothing to the list and changes nothing in it.

// TypeDirectoryConfirmation is the object type of a confirmation's signature.
const TypeDirectoryConfirmation = "directory-confirmation"

const (
	// DirectoryFreshFor is how long a directory counts as the newest after
	// it was issued, or after a majority of its confirmers confirmed it.
	DirectoryFreshFor = 30 * 24 * time.Hour
	// DirectoryConfirmEvery is how often a post office signs a new
	// confirmation: once in each such period since the Unix epoch, so that
	// all confirmers sign at about the same time and apps that ask in
	// between are answered "not modified". See DueConfirmation.
	DirectoryConfirmEvery = 7 * 24 * time.Hour
	// MaxConfirmedDirectorySize bounds what a client reads from
	// DirectoryURL: a directory and its confirmations.
	MaxConfirmedDirectorySize = MaxDirectorySize + 128<<10
	// MaxDirectoryConfirmations is how many confirmations may come with a
	// directory.
	MaxDirectoryConfirmations = 16
)

// ErrDirectoryConfirmer means a key that is none of the directory's
// confirmers was to confirm it.
var ErrDirectoryConfirmer = errors.New("dearpost: not a confirmer of this directory")

// DirectoryConfirmation is the word of one post office that it knows of no
// newer directory.
type DirectoryConfirmation struct {
	V         string          `cbor:"v"`
	Directory []byte          `cbor:"directory"` // Directory.Digest
	Time      uint64          `cbor:"time"`
	Key       []byte          `cbor:"key"` // fingerprint of the domain key that signed
	Sig       HybridSignature `cbor:"sig"`

	rcv received
}

type directoryConfirmationFields DirectoryConfirmation

// UnmarshalCBOR decodes a confirmation and keeps the bytes it came in,
// which its signature covers.
func (c *DirectoryConfirmation) UnmarshalCBOR(data []byte) error {
	var f directoryConfirmationFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*c = DirectoryConfirmation(f)
	c.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received confirmation as it was received.
func (c DirectoryConfirmation) MarshalCBOR() ([]byte, error) {
	return marshalReceived(c.rcv, directoryConfirmationFields(c))
}

func (c DirectoryConfirmation) asReceived() []byte {
	return receivedBytes(c.rcv, directoryConfirmationFields(c))
}

type unsignedConfirmation struct {
	V         string `cbor:"v"`
	Directory []byte `cbor:"directory"`
	Time      uint64 `cbor:"time"`
	Key       []byte `cbor:"key"`
}

func (c DirectoryConfirmation) unsigned() unsignedConfirmation {
	return unsignedConfirmation{c.V, c.Directory, c.Time, c.Key}
}

// ConfirmDirectory signs, with a domain key, that the directory is the
// newest the post office knows. The key must be that of one of the
// directory's confirmers, and the directory's validity must not have ended.
// Whether the directory keys signed it, the caller checked before.
func ConfirmDirectory(d *Directory, key *SigningKey, now time.Time) (DirectoryConfirmation, error) {
	fp := key.Public().Fingerprint()
	if _, ok := d.Confirmer(fp); !ok {
		return DirectoryConfirmation{}, ErrDirectoryConfirmer
	}
	if err := d.CheckTime(now); err != nil {
		return DirectoryConfirmation{}, err
	}
	c := DirectoryConfirmation{V: Version, Directory: d.Digest(), Time: uint64(now.Unix()), Key: fp}
	sig, err := signObject(key, TypeDirectoryConfirmation, c.unsigned())
	c.Sig = sig
	return c, err
}

// DueConfirmation reports whether a post office that confirmed the newest
// directory it holds at last, in Unix time, signs a new confirmation now.
// One from the future, signed while its clock was wrong, counts as none.
func DueConfirmation(last uint64, now time.Time) bool {
	every := uint64(DirectoryConfirmEvery / time.Second)
	return last > latestTime(now) || uint64(max(now.Unix(), 0))/every > last/every
}

// latestTime is the latest time a confirmation counts with: clocks may
// differ by MaxClockSkew.
func latestTime(now time.Time) uint64 {
	return uint64(max(now.Unix(), 0)) + uint64(MaxClockSkew/time.Second)
}

// Digest identifies the directory in its confirmations: the SHA-256 of the
// bytes its signatures cover, so that one more signature changes nothing.
func (d *Directory) Digest() []byte {
	h := sha256.Sum256(d.SignedBytes())
	return h[:]
}

// Confirmer returns the confirmer of the directory whose domain key has
// this fingerprint.
func (d *Directory) Confirmer(fingerprint []byte) (DirectoryWitness, bool) {
	for _, name := range d.ConfirmedBy {
		if w, ok := d.Witness(name); ok && bytes.Equal(w.Key.Fingerprint(), fingerprint) {
			return w, true
		}
	}
	return DirectoryWitness{}, false
}

// confirms reports whether c is a confirmation of d that verifies.
func (d *Directory) confirms(c DirectoryConfirmation, digest []byte) bool {
	w, ok := d.Confirmer(c.Key)
	return ok && c.V == Version && bytes.Equal(c.Directory, digest) &&
		verifySigned(w.Key, TypeDirectoryConfirmation, c.asReceived(), "sig", func() any { return c.unsigned() }, c.Sig) == nil
}

// ConfirmedDirectory is a directory with the confirmations that came with
// it, as DirectoryURL answers. Get one from ParseConfirmedDirectory.
type ConfirmedDirectory struct {
	*Directory
	// Confirmations are those that verify, in the order of their keys, the
	// newest of each first.
	Confirmations []DirectoryConfirmation

	answer []byte
}

type directoryAnswer struct {
	Directory     []byte            `cbor:"directory"`
	Confirmations []cbor.RawMessage `cbor:"confirmations"`
}

// ParseConfirmedDirectory decodes what DirectoryURL answers: the directory,
// checked as ParseDirectory does, and its confirmations. A confirmation
// that is not one, is of another directory, is not by one of its
// confirmers or does not verify is left out, as if it were missing. It
// checks neither the signatures of the directory keys nor time: see
// AcceptDirectory.
func ParseConfirmedDirectory(data []byte) (*ConfirmedDirectory, error) {
	if len(data) > MaxConfirmedDirectorySize {
		return nil, invalidDirectory("over %d bytes", MaxConfirmedDirectorySize)
	}
	if err := CheckDeterministic(data); err != nil {
		return nil, invalidDirectory("%v", err)
	}
	var a directoryAnswer
	if err := decMode.Unmarshal(data, &a); err != nil {
		return nil, invalidDirectory("%v", err)
	}
	if a.Confirmations == nil || len(a.Confirmations) > MaxDirectoryConfirmations {
		return nil, invalidDirectory("%d confirmations", len(a.Confirmations))
	}
	d, err := ParseDirectory(a.Directory)
	if err != nil {
		return nil, err
	}
	var cs []DirectoryConfirmation
	for _, raw := range a.Confirmations {
		var c DirectoryConfirmation
		if decMode.Unmarshal(raw, &c) == nil {
			cs = append(cs, c)
		}
	}
	return &ConfirmedDirectory{Directory: d, Confirmations: d.Confirmed(cs...), answer: bytes.Clone(data)}, nil
}

// Confirmed returns, of the confirmations given, those that verify for
// this directory, each once, in the order of their keys, the newest of each
// first.
func (d *Directory) Confirmed(cs ...DirectoryConfirmation) []DirectoryConfirmation {
	digest := d.Digest()
	var out []DirectoryConfirmation
	for _, c := range cs {
		same := func(o DirectoryConfirmation) bool { return bytes.Equal(o.Key, c.Key) && o.Time == c.Time }
		if !slices.ContainsFunc(out, same) && d.confirms(c, digest) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b DirectoryConfirmation) int {
		return cmp.Or(bytes.Compare(a.Key, b.Key), cmp.Compare(b.Time, a.Time))
	})
	return out
}

// NewestConfirmations returns, of confirmations in the order of Confirmed, the newest of
// each confirmer that counts now: one from the future, beyond the clock
// skew, does not.
func NewestConfirmations(cs []DirectoryConfirmation, now time.Time) []DirectoryConfirmation {
	var out []DirectoryConfirmation
	for _, c := range cs {
		if c.Time <= latestTime(now) && (len(out) == 0 || !bytes.Equal(out[len(out)-1].Key, c.Key)) {
			out = append(out, c)
		}
	}
	return out
}

// WithConfirmations returns the directory with the confirmations among cs
// that verify, encoded as DirectoryURL answers it.
func (d *Directory) WithConfirmations(cs ...DirectoryConfirmation) (*ConfirmedDirectory, error) {
	c := &ConfirmedDirectory{Directory: d, Confirmations: d.Confirmed(cs...)}
	raw := make([]cbor.RawMessage, 0, len(c.Confirmations))
	for _, x := range c.Confirmations {
		b, err := Marshal(x)
		if err != nil {
			return nil, err
		}
		raw = append(raw, b)
	}
	var err error
	c.answer, err = Marshal(directoryAnswer{Directory: d.raw, Confirmations: raw})
	return c, err
}

// Answer returns the directory with its confirmations as received or as
// WithConfirmations encoded it.
func (c *ConfirmedDirectory) Answer() []byte { return bytes.Clone(c.answer) }

// FreshUntil returns the Unix time until which the directory counts as the
// newest: 30 days after it was issued or, if later, after the time by
// which a strict majority of its confirmers had confirmed it, and never
// past valid_until. See NewestConfirmations for which confirmations count.
func (c *ConfirmedDirectory) FreshUntil(now time.Time) uint64 {
	var times []uint64
	for _, x := range NewestConfirmations(c.Confirmations, now) {
		times = append(times, x.Time)
	}
	slices.Sort(times)
	from := c.Issued
	if need := len(c.ConfirmedBy)/2 + 1; len(times) >= need {
		from = max(from, times[len(times)-need])
	}
	return min(from+uint64(DirectoryFreshFor/time.Second), c.ValidUntil)
}

// Expired reports whether the directory no longer counts as the newest.
// Its list is then not offered at registration; what key transparency
// requires still applies until a newer directory replaces it.
func (c *ConfirmedDirectory) Expired(now time.Time) bool {
	return now.Unix() < 0 || c.FreshUntil(now) <= uint64(now.Unix())
}

// newerThan reports whether a client that holds held takes c in its place:
// a directory issued later, or the same one confirmed later.
func (c *ConfirmedDirectory) newerThan(held *ConfirmedDirectory, now time.Time) bool {
	if held == nil || c.Issued != held.Issued {
		return held == nil || c.Issued > held.Issued
	}
	return bytes.Equal(c.Digest(), held.Digest()) && c.FreshUntil(now) > held.FreshUntil(now)
}

// NewerDirectory returns which of two directories a client keeps, either of
// which may be nil: the one issued later or, of the same one, the one
// confirmed later.
func NewerDirectory(a, b *ConfirmedDirectory, now time.Time) *ConfirmedDirectory {
	if b != nil && b.newerThan(a, now) {
		return b
	}
	return a
}

// AcceptDirectory parses what DirectoryURL answered and accepts it only if
// at least two different keys of keys signed the directory, it was not
// issued in the future, its validity has not ended, and it is newer than
// held, the newest directory the client verified before (nil if none): a
// client never goes back to an older one (section 15.3). Whether its list
// may be offered at registration is another question: see Expired.
func AcceptDirectory(data []byte, keys []HybridPublicKey, now time.Time, held *ConfirmedDirectory) (*ConfirmedDirectory, error) {
	c, err := ParseConfirmedDirectory(data)
	if err != nil {
		return nil, err
	}
	if err := c.VerifySignatures(keys); err != nil {
		return nil, err
	}
	if err := c.CheckTime(now); err != nil {
		return nil, err
	}
	if !c.newerThan(held, now) {
		return nil, ErrDirectoryNotNewer
	}
	return c, nil
}
