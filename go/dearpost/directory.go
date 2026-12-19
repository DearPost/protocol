package dearpost

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/fxamacker/cbor/v2"
)

// The post office directory (PROTOCOL.md, section 15).

// TypeDirectory is the object type of a directory signature.
const TypeDirectory = "directory"

// DirectoryURL is where the maintainers publish the signed directory. Its
// signatures are what makes it authentic, so a mirror serves as well.
const DirectoryURL = "https://dearpost.org/directory/v0.1.cbor"

// Limits of a directory (section 15.1), so that a client never parses an
// unbounded document.
const (
	MaxDirectorySize      = 1 << 20
	MaxDirectoryValidity  = 30 * 24 * time.Hour
	MaxDirectoryOffices   = 512
	MaxDirectoryWitnesses = 256
	MaxDirectorySigs      = 8
	MaxOfficeDomains      = 32
	MaxOfficeContacts     = 64
	MaxOfficeWitnesses    = 32
	MaxDirectoryText      = 128 // operator names
	MaxDirectoryURL       = 512
	// DirectorySigners is how many different directory keys must sign a
	// directory.
	DirectorySigners = 2
)

// Why a directory is refused. Every error a directory function returns
// wraps one of them.
var (
	ErrDirectoryInvalid    = errors.New("dearpost: invalid directory")
	ErrDirectoryVersion    = errors.New("dearpost: directory of an unknown version")
	ErrDirectorySignatures = errors.New("dearpost: directory without valid signatures of two directory keys")
	ErrDirectoryFuture     = errors.New("dearpost: directory issued in the future")
	ErrDirectoryExpired    = errors.New("dearpost: directory expired")
	ErrDirectoryNotNewer   = errors.New("dearpost: directory not newer than the one held")
	ErrDirectorySignedBy   = errors.New("dearpost: directory already signed by this key")
)

// Directory is a directory document as received. Get one from
// ParseDirectory and treat its fields as read-only: its signatures cover
// the bytes it was parsed from, unknown fields included, never an encoding
// of these fields.
type Directory struct {
	V          string               `cbor:"v"`
	Issued     uint64               `cbor:"issued"`
	ValidUntil uint64               `cbor:"valid_until"`
	Offices    []DirectoryOffice    `cbor:"offices"`
	Witnesses  []DirectoryWitness   `cbor:"witnesses"`
	Sigs       []DirectorySignature `cbor:"sigs"`

	raw []byte
}

// DirectoryOffice is one listed post office.
type DirectoryOffice struct {
	// Domains are the domains apps offer at registration, in the order
	// they show them.
	Domains              []string `cbor:"domains"`
	DomainKeyFingerprint []byte   `cbor:"domain_key_fingerprint"`
	Country              string   `cbor:"country"`  // ISO 3166-1 alpha-2
	Operator             string   `cbor:"operator"` // an organisation or a role
	PrivacyPolicy        string   `cbor:"privacy_policy"`
	Limits               string   `cbor:"limits"` // the published limits on registration and sending
	AbuseContacts        []string `cbor:"abuse_contacts"`
	// Witnesses are the domains of the witnesses whose cosignatures
	// clients require on the office's heads, a strict majority of them.
	Witnesses []string `cbor:"witnesses"`
	// IndependentWitnesses is the maintainers' word that the witnesses
	// are independent of the office's operator. Show it with
	// Directory.Independent, which also checks the operators.
	IndependentWitnesses bool `cbor:"independent_witnesses"`
}

// DirectoryWitness is an approved key transparency witness (section 16.9).
type DirectoryWitness struct {
	Domain   string          `cbor:"domain"` // the name it cosigns under
	Operator string          `cbor:"operator"`
	Key      HybridPublicKey `cbor:"key"`
}

// DirectorySignature is one maintainer's signature of a directory.
type DirectorySignature struct {
	Key []byte          `cbor:"key"` // fingerprint of the directory key
	Sig HybridSignature `cbor:"sig"`
}

// directoryFields is Directory as it is encoded.
type directoryFields Directory

// sigsKey is the encoded key of the "sigs" entry: a text string of 4 bytes.
var sigsKey = []byte{0x64, 's', 'i', 'g', 's'}

func invalidDirectory(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrDirectoryInvalid, fmt.Sprintf(format, args...))
}

// ParseDirectory decodes a directory and checks it as a document: its size,
// deterministic encoding, version and the rules of section 15.1. It does
// not check signatures or time: see AcceptDirectory.
func ParseDirectory(data []byte) (*Directory, error) {
	if len(data) > MaxDirectorySize {
		return nil, invalidDirectory("over %d bytes", MaxDirectorySize)
	}
	if err := CheckDeterministic(data); err != nil {
		return nil, invalidDirectory("%v", err)
	}
	var v struct {
		V string `cbor:"v"`
	}
	if err := decMode.Unmarshal(data, &v); err != nil {
		return nil, invalidDirectory("%v", err)
	}
	if v.V != Version {
		return nil, fmt.Errorf("%w: %q", ErrDirectoryVersion, v.V)
	}
	var f directoryFields
	if err := decMode.Unmarshal(data, &f); err != nil {
		return nil, invalidDirectory("%v", err)
	}
	d := Directory(f)
	if err := d.check(); err != nil {
		return nil, err
	}
	d.raw = bytes.Clone(data)
	return &d, nil
}

// BuildDirectory encodes a directory without signatures, ready for the
// maintainers to sign, and checks it as ParseDirectory does.
func BuildDirectory(d Directory) ([]byte, error) {
	d.Sigs = nil
	data, err := Marshal(directoryFields(d))
	if err != nil {
		return nil, err
	}
	if _, err := ParseDirectory(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Bytes returns the directory as it was received.
func (d *Directory) Bytes() []byte { return bytes.Clone(d.raw) }

// SignedBytes returns what each signature of the directory covers:
// "DearPost-v0.1:directory" || 0x00 || the directory as received, without
// its "sigs" entry (section 15.2).
func (d *Directory) SignedBytes() []byte {
	entries, err := mapEntries(d.raw)
	if err != nil {
		panic(err) // ParseDirectory checked the encoding
	}
	entries = slices.DeleteFunc(entries, func(e cborEntry) bool { return bytes.Equal(e.key, sigsKey) })
	out := append([]byte("DearPost-v"+Version+":"+TypeDirectory), 0)
	return appendMap(out, entries)
}

// Signers returns the positions in keys of the keys that signed the
// directory with a signature that verifies, each once.
func (d *Directory) Signers(keys []HybridPublicKey) []int {
	msg := d.SignedBytes()
	var out []int
	for i, k := range keys {
		fp := k.Fingerprint()
		if slices.ContainsFunc(keys[:i], func(o HybridPublicKey) bool { return o.Equal(k) }) {
			continue
		}
		for _, s := range d.Sigs {
			if bytes.Equal(s.Key, fp) && k.VerifyRaw(msg, s.Sig) == nil {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// VerifySignatures checks that at least two different keys of keys, the
// directory keys an app ships, signed the directory. Signatures of other
// keys, a second signature of a key, and signatures that do not verify
// are ignored.
func (d *Directory) VerifySignatures(keys []HybridPublicKey) error {
	if n := len(d.Signers(keys)); n < DirectorySigners {
		return fmt.Errorf("%w: %d of %d", ErrDirectorySignatures, n, DirectorySigners)
	}
	return nil
}

// CheckTime checks that the directory was not issued in the future and has
// not expired (section 15.3).
func (d *Directory) CheckTime(now time.Time) error {
	t := now.Unix()
	if t < 0 {
		t = 0
	}
	if d.Issued > uint64(t)+uint64(MaxClockSkew/time.Second) {
		return ErrDirectoryFuture
	}
	if d.ValidUntil <= uint64(t) {
		return ErrDirectoryExpired
	}
	return nil
}

// Expired reports whether the directory's validity ended. The key
// transparency requirements of an expired directory still apply until a
// newer one replaces it; only its list for registration does not.
func (d *Directory) Expired(now time.Time) bool {
	return now.Unix() < 0 || d.ValidUntil <= uint64(now.Unix())
}

// AcceptDirectory parses a fetched directory and accepts it only if at
// least two different keys of keys signed it, it was not issued in the
// future, it has not expired, and it was issued after held, the newest
// directory the client verified before (nil if none): a client never goes
// back to an older directory (section 15.3).
func AcceptDirectory(data []byte, keys []HybridPublicKey, now time.Time, held *Directory) (*Directory, error) {
	d, err := ParseDirectory(data)
	if err != nil {
		return nil, err
	}
	if err := d.VerifySignatures(keys); err != nil {
		return nil, err
	}
	if err := d.CheckTime(now); err != nil {
		return nil, err
	}
	if held != nil && d.Issued <= held.Issued {
		return nil, ErrDirectoryNotNewer
	}
	return d, nil
}

// SignDirectory adds the signature of one directory key to a directory and
// returns the signed directory. It refuses a key that signed it already.
// The other entries keep their bytes.
func SignDirectory(data []byte, key *SigningKey) ([]byte, error) {
	d, err := ParseDirectory(data)
	if err != nil {
		return nil, err
	}
	fp := key.Public().Fingerprint()
	if slices.ContainsFunc(d.Sigs, func(s DirectorySignature) bool { return bytes.Equal(s.Key, fp) }) {
		return nil, ErrDirectorySignedBy
	}
	if len(d.Sigs) >= MaxDirectorySigs {
		return nil, invalidDirectory("already %d signatures", len(d.Sigs))
	}
	sig, err := key.SignRaw(d.SignedBytes())
	if err != nil {
		return nil, err
	}
	entries, err := mapEntries(d.raw)
	if err != nil {
		return nil, err
	}
	var sigs []cbor.RawMessage
	i := slices.IndexFunc(entries, func(e cborEntry) bool { return bytes.Equal(e.key, sigsKey) })
	if i >= 0 {
		if err := decMode.Unmarshal(entries[i].value, &sigs); err != nil {
			return nil, invalidDirectory("sigs: %v", err)
		}
		entries = slices.Delete(entries, i, i+1)
	}
	sigs = append(sigs, MustMarshal(DirectorySignature{Key: fp, Sig: sig}))
	entries = append(entries, cborEntry{key: sigsKey, value: MustMarshal(sigs)})
	slices.SortFunc(entries, func(a, b cborEntry) int { return bytes.Compare(a.key, b.key) })
	out := appendMap(nil, entries)
	if _, err := ParseDirectory(out); err != nil {
		return nil, err
	}
	return out, nil
}

// Office returns the listed post office that serves a domain.
func (d *Directory) Office(domain string) (DirectoryOffice, bool) {
	domain = strings.ToLower(domain)
	for _, o := range d.Offices {
		if slices.Contains(o.Domains, domain) {
			return o, true
		}
	}
	return DirectoryOffice{}, false
}

// Witness returns the listed witness of a domain.
func (d *Directory) Witness(domain string) (DirectoryWitness, bool) {
	domain = strings.ToLower(domain)
	for _, w := range d.Witnesses {
		if w.Domain == domain {
			return w, true
		}
	}
	return DirectoryWitness{}, false
}

// WitnessesIndependent computes from the operators whether an office's
// witnesses are independent of its operator (section 15.4): at least 3 of
// them are run by operators other than its own, by at least 2 different
// ones, and no more of them by its own operator than by others, so that
// its operator alone never has a quorum. Operators compare byte for byte.
func (d *Directory) WitnessesIndependent(o DirectoryOffice) bool {
	own, others := 0, map[string]int{}
	for _, name := range o.Witnesses {
		w, ok := d.Witness(name)
		switch {
		case !ok:
			return false
		case w.Operator == o.Operator:
			own++
		default:
			others[w.Operator]++
		}
	}
	n := 0
	for _, c := range others {
		n += c
	}
	return n >= 3 && len(others) >= 2 && own <= n
}

// Independent reports whether an app shows an office's witnesses as
// independent: only if the maintainers say so and the operators agree.
func (d *Directory) Independent(o DirectoryOffice) bool {
	return o.IndependentWitnesses && d.WitnessesIndependent(o)
}

// check checks the rules of section 15.1 that do not depend on time or
// keys.
func (d *Directory) check() error {
	switch {
	case d.Issued == 0 || d.ValidUntil <= d.Issued:
		return invalidDirectory("valid_until is not after issued")
	case d.ValidUntil-d.Issued > uint64(MaxDirectoryValidity/time.Second):
		return invalidDirectory("valid for more than %v", MaxDirectoryValidity)
	case len(d.Offices) == 0 || len(d.Offices) > MaxDirectoryOffices:
		return invalidDirectory("%d offices", len(d.Offices))
	case len(d.Witnesses) > MaxDirectoryWitnesses:
		return invalidDirectory("%d witnesses", len(d.Witnesses))
	case len(d.Sigs) > MaxDirectorySigs:
		return invalidDirectory("%d signatures", len(d.Sigs))
	}
	witnessKeys := map[string]bool{}
	for i, w := range d.Witnesses {
		switch {
		case checkDomain(w.Domain) != nil:
			return invalidDirectory("witness domain %q", w.Domain)
		case slices.ContainsFunc(d.Witnesses[:i], func(o DirectoryWitness) bool { return o.Domain == w.Domain }):
			return invalidDirectory("witness %s listed twice", w.Domain)
		case checkText(w.Operator) != nil:
			return invalidDirectory("operator of witness %s: %v", w.Domain, checkText(w.Operator))
		case len(w.Key.Ed25519) != ed25519.PublicKeySize || len(w.Key.MLDSA65) != mldsa65.PublicKeySize:
			return invalidDirectory("key of witness %s", w.Domain)
		case witnessKeys[string(w.Key.Fingerprint())]:
			return invalidDirectory("witness %s has the key of another witness", w.Domain)
		}
		witnessKeys[string(w.Key.Fingerprint())] = true
	}
	domains, keys := map[string]bool{}, map[string]bool{}
	for _, o := range d.Offices {
		if err := d.checkOffice(o, domains, keys); err != nil {
			return err
		}
	}
	// A witness that is a listed post office, by domain or by key, is
	// listed under one of its domains, with its domain key and operator.
	for _, w := range d.Witnesses {
		fp := w.Key.Fingerprint()
		for _, o := range d.Offices {
			byDomain, byKey := slices.Contains(o.Domains, w.Domain), bytes.Equal(fp, o.DomainKeyFingerprint)
			if (byDomain || byKey) && !(byDomain && byKey && w.Operator == o.Operator) {
				return invalidDirectory("witness %s does not match the post office %s", w.Domain, o.Domains[0])
			}
		}
	}
	return nil
}

func (d *Directory) checkOffice(o DirectoryOffice, domains, keys map[string]bool) error {
	if len(o.Domains) == 0 || len(o.Domains) > MaxOfficeDomains {
		return invalidDirectory("an office with %d domains", len(o.Domains))
	}
	name := o.Domains[0]
	for _, dom := range o.Domains {
		if checkDomain(dom) != nil {
			return invalidDirectory("domain %q", dom)
		}
		if domains[dom] {
			return invalidDirectory("domain %s listed twice", dom)
		}
		domains[dom] = true
	}
	switch {
	case len(o.DomainKeyFingerprint) != 32:
		return invalidDirectory("%s: domain key fingerprint", name)
	case keys[string(o.DomainKeyFingerprint)]:
		return invalidDirectory("%s: the domain key of another office", name)
	case len(o.Country) != 2 || !isUpper(o.Country[0]) || !isUpper(o.Country[1]):
		return invalidDirectory("%s: country %q", name, o.Country)
	case checkText(o.Operator) != nil:
		return invalidDirectory("%s: operator: %v", name, checkText(o.Operator))
	case checkHTTPS(o.PrivacyPolicy) != nil:
		return invalidDirectory("%s: privacy policy: %v", name, checkHTTPS(o.PrivacyPolicy))
	case checkHTTPS(o.Limits) != nil:
		return invalidDirectory("%s: limits: %v", name, checkHTTPS(o.Limits))
	case len(o.AbuseContacts) == 0 || len(o.AbuseContacts) > MaxOfficeContacts:
		return invalidDirectory("%s: %d abuse contacts", name, len(o.AbuseContacts))
	case len(o.Witnesses) == 0 || len(o.Witnesses) > MaxOfficeWitnesses:
		return invalidDirectory("%s: %d witnesses", name, len(o.Witnesses))
	}
	keys[string(o.DomainKeyFingerprint)] = true
	for i, a := range o.AbuseContacts {
		if n, err := NormalizeAddress(a); err != nil || n != a || slices.Contains(o.AbuseContacts[:i], a) {
			return invalidDirectory("%s: abuse contact %q", name, a)
		}
	}
	for _, dom := range o.Domains {
		if !slices.Contains(o.AbuseContacts, "abuse@"+dom) {
			return invalidDirectory("%s: no abuse contact abuse@%s", name, dom)
		}
	}
	for i, wd := range o.Witnesses {
		w, ok := d.Witness(wd)
		switch {
		case !ok || w.Domain != wd:
			return invalidDirectory("%s: witness %q is not listed", name, wd)
		case slices.Contains(o.Witnesses[:i], wd):
			return invalidDirectory("%s: witness %s twice", name, wd)
		case slices.Contains(o.Domains, wd) || bytes.Equal(w.Key.Fingerprint(), o.DomainKeyFingerprint):
			return invalidDirectory("%s: witness %s is the office itself", name, wd)
		}
	}
	return nil
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// checkText checks a name shown to people: not empty, at most
// MaxDirectoryText bytes, without control characters or space around it.
func checkText(s string) error {
	switch {
	case s == "" || len(s) > MaxDirectoryText:
		return fmt.Errorf("empty or over %d bytes", MaxDirectoryText)
	case strings.TrimSpace(s) != s:
		return errors.New("space around it")
	case strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }):
		return errors.New("control characters")
	}
	return nil
}

// checkHTTPS checks an https URL with a host and no user information.
func checkHTTPS(s string) error {
	if len(s) > MaxDirectoryURL {
		return fmt.Errorf("over %d bytes", MaxDirectoryURL)
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || strings.ContainsAny(s, " \t\r\n") {
		return errors.New("not an https URL")
	}
	return nil
}
