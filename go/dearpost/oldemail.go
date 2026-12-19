package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"
)

// Limits of an old email object (section 12.5).
const (
	// MaxOldEmailMessage is the largest raw message a post office seals.
	// It leaves room inside MaxEnvelopeSize for the object, the encryption
	// overhead and sealed keys for many devices.
	MaxOldEmailMessage = 30 << 20
	// MaxOldEmailHeaderField bounds the "from" and "mail_from" fields.
	MaxOldEmailHeaderField = 2048
)

// OldEmail is an ordinary email received over SMTP or LMTP, as the
// recipient's post office sealed it (section 12.5). It is not a letter: it
// has no DearPost sender and no sender signature, because ordinary email
// has neither. The post office that received it signs it with its domain
// key, so a client can tell real old email from a letter that only claims
// to be one, and shows it in Old Email, never among letters.
type OldEmail struct {
	V          string `cbor:"v"`
	To         string `cbor:"to"`          // the DearPost address it was delivered to
	EnvelopeID []byte `cbor:"envelope_id"` // equal to the outer envelope id
	Received   uint64 `cbor:"received"`    // Unix time of receipt, rounded down to the minute
	MailFrom   string `cbor:"mail_from"`   // SMTP reverse-path without brackets; "" for the null path
	From       string `cbor:"from"`        // the From header field body, unfolded; display only, not verified
	Message    []byte `cbor:"message"`     // the RFC 5322 message with the trace fields the office added
	Office     string `cbor:"office"`      // domain of To, whose post office signed this object
	// Undelivered marks a notice instead of a message: an old email,
	// received at Received, could not be delivered (section 12.7). Message
	// and From are empty then, and MailFrom is the domain of the
	// reverse-path if SPF authenticated it, or empty for an unknown
	// sender; never an address.
	Undelivered bool `cbor:"undelivered,omitempty"`
	// WrittenTo marks role mail that the post office of another domain
	// received and forwarded to To, the service address of that domain
	// (section 12.10): it is the role address the message was sent to, a
	// service name at Office.
	WrittenTo string          `cbor:"written_to,omitempty"`
	Sig       HybridSignature `cbor:"sig"` // by the domain key of that post office
}

// oldEmailUnsigned is an old email without its signature.
type oldEmailUnsigned struct {
	V           string `cbor:"v"`
	To          string `cbor:"to"`
	EnvelopeID  []byte `cbor:"envelope_id"`
	Received    uint64 `cbor:"received"`
	MailFrom    string `cbor:"mail_from"`
	From        string `cbor:"from"`
	Message     []byte `cbor:"message"`
	Office      string `cbor:"office"`
	Undelivered bool   `cbor:"undelivered,omitempty"`
	WrittenTo   string `cbor:"written_to,omitempty"`
}

func (m OldEmail) unsigned() any {
	return oldEmailUnsigned{m.V, m.To, m.EnvelopeID, m.Received, m.MailFrom, m.From, m.Message, m.Office, m.Undelivered, m.WrittenTo}
}

// encodedBound bounds the encoding of an old email without its signature:
// the encoding without the plaintext fields, plus those fields and the
// longest heads of their lengths.
func (m oldEmailUnsigned) encodedBound() int {
	skeleton := m
	skeleton.MailFrom, skeleton.From, skeleton.Message = "", "", nil
	return EncodedSize(skeleton) + len(m.MailFrom) + len(m.From) + len(m.Message) + 3*8
}

// encodedBound bounds the encoding of an old email with its signature.
func (m OldEmail) encodedBound() int {
	return m.unsigned().(oldEmailUnsigned).encodedBound() + EncodedSize(struct {
		Sig HybridSignature `cbor:"sig"`
	}{m.Sig})
}

// CheckShape validates the fields of an old email without its signature.
func (m OldEmail) CheckShape() error {
	if m.V != Version {
		return fmt.Errorf("dearpost: unsupported old email version %q", m.V)
	}
	to, err := NormalizeAddress(m.To)
	if err != nil || to != m.To {
		return ErrAddressSyntax
	}
	if _, domain := SplitAddress(to); m.WrittenTo == "" && m.Office != domain {
		return errors.New("dearpost: old email signed for another domain")
	}
	if m.WrittenTo != "" {
		// Role mail forwarded by the post office of the role address.
		w, err := NormalizeAddress(m.WrittenTo)
		if _, domain := SplitAddress(w); err != nil || w != m.WrittenTo || !IsServiceName(w) || m.Office != domain || m.Undelivered {
			return errors.New("dearpost: bad forwarded role mail")
		}
	}
	if len(m.EnvelopeID) != EnvelopeIDSize {
		return errors.New("dearpost: bad envelope id")
	}
	if m.Undelivered != (len(m.Message) == 0) || len(m.Message) > MaxOldEmailMessage {
		return errors.New("dearpost: bad old email size")
	}
	if m.Undelivered && (m.From != "" || strings.Contains(m.MailFrom, "@")) {
		return errors.New("dearpost: a notice names no From and no sender address")
	}
	for _, f := range []string{m.MailFrom, m.From} {
		if len(f) > MaxOldEmailHeaderField || !utf8.ValidString(f) {
			return errors.New("dearpost: bad old email header field")
		}
	}
	return nil
}

// SenderDomain is the domain of MailFrom: what follows its last "@", or
// all of it when it has none, as in a notice; empty for a notice of an
// unknown sender.
func (m OldEmail) SenderDomain() string {
	return m.MailFrom[strings.LastIndexByte(m.MailFrom, '@')+1:]
}

// SanitizeHeaderText makes arbitrary header bytes fit an old email text
// field: invalid UTF-8 becomes U+FFFD; C0 and C1 control characters other
// than tab are dropped, and so are the bidirectional embeddings, overrides
// and isolates (U+202A to U+202E, U+2066 to U+2069), which could make a
// sender name display as something else; the result is cut to
// MaxOldEmailHeaderField bytes on a character boundary. The text may be
// part of a message: the result is a new slice, the only copy, which the
// caller wipes.
func SanitizeHeaderText(b []byte) []byte {
	// Room for the longest result, so that it never moves and leaves no
	// copy behind.
	out := make([]byte, 0, min(utf8.UTFMax*len(b), MaxOldEmailHeaderField))
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		if r == utf8.RuneError && n <= 1 {
			r = utf8.RuneError
		}
		if r < 0x20 && r != '\t' || r >= 0x7f && r <= 0x9f || isBidiControl(r) {
			continue
		}
		if len(out)+utf8.RuneLen(r) > MaxOldEmailHeaderField {
			break
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

// isBidiControl reports the explicit bidirectional formatting characters
// of Unicode Standard Annex #9.
func isBidiControl(r rune) bool {
	return r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

// SealOldEmailOptions carries what a post office needs to seal old email.
type SealOldEmailOptions struct {
	Mail OldEmail // To, Received, MailFrom, From and Message set; the rest is filled in
	// FromText, if set, is the From text instead of Mail.From, in bytes
	// the caller wipes after sealing, as it does Mail.Message: sealing
	// leaves no other copy of either.
	FromText   []byte
	EnvelopeID []byte        // chosen by the post office (section 12.5)
	OfficeKey  *SigningKey   // domain key of the receiving post office
	Recipient  AddressRecord // verified address record of Mail.To
	Prekeys    []Prekey      // the last-resort prekey of each active recipient device
	Now        time.Time
}

// SealOldEmail signs old email with the post office's domain key and seals
// it to the last-resort prekeys of the recipient's devices (sections 7.2,
// 12.5). Old email never takes one-time prekeys: anyone can send it, and
// the post office saw its plain text anyway. The encoded plaintext is
// cleared before it returns.
func SealOldEmail(o SealOldEmailOptions) (Envelope, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	for _, p := range o.Prekeys {
		if p.Kind != PrekeyLastResort {
			return Envelope{}, errors.New("dearpost: old email is sealed to last-resort prekeys only")
		}
	}
	m := o.Mail
	if o.FromText != nil {
		// A string that shares the caller's bytes, used only within this
		// call: the encodings below copy it into buffers that are wiped.
		m.From = unsafe.String(unsafe.SliceData(o.FromText), len(o.FromText))
	}
	m.V = Version
	m.EnvelopeID = append([]byte(nil), o.EnvelopeID...)
	_, m.Office = SplitAddress(m.To)
	if m.WrittenTo != "" {
		_, m.Office = SplitAddress(m.WrittenTo)
	}
	if m.To != o.Recipient.Address {
		return Envelope{}, errors.New("dearpost: old email recipient does not match the record")
	}
	if err := m.CheckShape(); err != nil {
		return Envelope{}, err
	}
	sig, err := signObject(o.OfficeKey, TypeOldEmail, m.unsigned())
	if err != nil {
		return Envelope{}, err
	}
	m.Sig = sig
	plaintext, err := marshalPrivate(nil, m, m.encodedBound())
	if err != nil {
		return Envelope{}, err
	}
	defer clear(plaintext)
	return sealContent(EnvelopeKindOldEmail, plaintext, m.EnvelopeID, o.Recipient, o.Prekeys, o.Now)
}

// OpenedOldEmail is a decrypted and verified old email.
type OpenedOldEmail struct {
	Mail     OldEmail
	PrekeyID uint64 // the last-resort prekey it was sealed to; kept, not deleted
}

// OpenOldEmail decrypts an old email envelope addressed to this device and
// verifies that the post office of myAddress signed it. officeKey is the
// domain key from the verified office descriptor of that domain. Role mail
// that another post office forwarded (section 12.10) is opened with
// OpenOldEmailWith.
func OpenOldEmail(env Envelope, myAddress string, myDeviceID []byte, lookup PrekeyLookup, officeKey HybridPublicKey) (OpenedOldEmail, error) {
	return OpenOldEmailWith(env, myAddress, myDeviceID, lookup, func(m OldEmail) ([]HybridPublicKey, error) {
		if m.WrittenTo != "" {
			return nil, errors.New("dearpost: forwarded role mail")
		}
		return []HybridPublicKey{officeKey}, nil
	})
}

// OldEmailKeys returns the domain keys that may have signed an old email:
// those of the verified descriptor of m.Office. It gets the decrypted
// object after its shape and envelope were checked, before its signature
// is: for old email of the device's own post office (m.WrittenTo empty)
// the keys of that post office; for forwarded role mail the keys of the
// post office of m.WrittenTo, whose descriptor must name m.To as its
// service address (section 12.10).
type OldEmailKeys func(m OldEmail) ([]HybridPublicKey, error)

// OpenOldEmailWith decrypts an old email envelope addressed to this device
// and verifies its signature with one of the keys that keys returns.
func OpenOldEmailWith(env Envelope, myAddress string, myDeviceID []byte, lookup PrekeyLookup, keys OldEmailKeys) (OpenedOldEmail, error) {
	if env.Kind != EnvelopeKindOldEmail {
		return OpenedOldEmail{}, errors.New("dearpost: not an old email envelope")
	}
	plaintext, prekeyID, err := openContent(env, myAddress, myDeviceID, lookup)
	if err != nil {
		return OpenedOldEmail{}, err
	}
	defer clear(plaintext)
	// The signature covers the old email as the post office encoded it,
	// fields this version does not know included: it is verified over
	// plaintext, never over an encoding of what was decoded.
	if err := CheckDeterministic(plaintext); err != nil {
		return OpenedOldEmail{}, err
	}
	var m OldEmail
	if err := Unmarshal(plaintext, &m); err != nil {
		return OpenedOldEmail{}, err
	}
	if err := m.CheckShape(); err != nil {
		return OpenedOldEmail{}, err
	}
	if m.To != myAddress || !bytes.Equal(m.EnvelopeID, env.EnvelopeID) {
		return OpenedOldEmail{}, errors.New("dearpost: old email does not match its envelope")
	}
	ks, err := keys(m)
	if err != nil {
		return OpenedOldEmail{}, err
	}
	err = errors.New("dearpost: no key to verify the old email")
	for _, k := range ks {
		if err = verifySigned(k, TypeOldEmail, plaintext, "sig", nil, m.Sig); err == nil {
			return OpenedOldEmail{Mail: m, PrekeyID: prekeyID}, nil
		}
	}
	return OpenedOldEmail{}, err
}
