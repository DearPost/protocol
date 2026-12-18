package dearpost

import (
	"errors"
	"fmt"
	"time"
)

// AcceptanceTTL is how long an acceptance counts at least (section 13.2).
// Every letter brings fresh ones, so they run out only between people who
// stopped writing to each other.
const AcceptanceTTL = 400 * 24 * time.Hour

// AcceptanceEpoch is the time between key changes of the reference
// acceptance tags (section 13.2). An acceptance expires AcceptanceTTL
// after the end of the epoch it was issued in, so its expiry tells only
// the epoch, and the key of an epoch can be deleted once the last
// acceptance made with it has expired.
const AcceptanceEpoch = 90 * 24 * time.Hour

// Bounds of acceptances (section 13.2): an envelope, an inbox item or a
// request carries at most one from each of the two post offices of a pair
// of people, and the tag of one is opaque and short.
const (
	MaxAcceptances   = 2
	MaxAcceptanceTag = 32
)

// Acceptance is a post office's statement that the person at From wrote a
// letter to To, so that letters from To to From are replies and not first
// letters (section 13.2). Both post offices of a letter issue one: the
// writer's post office when it accepts the letter, the recipient's post
// office when it delivers it. Neither depends on the writer's client. The
// recipient's client keeps them and attaches them to the envelopes and
// requests it sends to From; each post office checks only the ones it
// issued itself, with a key only it knows, and needs no record of letters.
type Acceptance struct {
	V       string `cbor:"v"`
	From    string `cbor:"from"`    // the writer of the letter
	To      string `cbor:"to"`      // its recipient, who may answer
	Office  string `cbor:"office"`  // the issuing post office: the domain of From or of To
	Expires uint64 `cbor:"expires"` // Unix time, a multiple of a day
	Tag     []byte `cbor:"tag"`     // opaque, checked by the issuing post office only
}

// CheckShape validates the fields of an acceptance, not its tag.
func (a Acceptance) CheckShape() error {
	if a.V != Version {
		return fmt.Errorf("dearpost: unsupported acceptance version %q", a.V)
	}
	if len(a.Tag) == 0 || len(a.Tag) > MaxAcceptanceTag || a.Expires%86400 != 0 || a.Expires > 1<<62 {
		return errors.New("dearpost: malformed acceptance")
	}
	from, err := NormalizeAddress(a.From)
	if err != nil || from != a.From {
		return ErrAddressSyntax
	}
	to, err := NormalizeAddress(a.To)
	if err != nil || to != a.To || to == from {
		return ErrAddressSyntax
	}
	_, fd := SplitAddress(from)
	_, td := SplitAddress(to)
	if a.Office != fd && a.Office != td {
		return errors.New("dearpost: acceptance issued by an unrelated post office")
	}
	return nil
}

// Current reports whether the acceptance is in force at now: not expired,
// and not running longer than one issued now would.
func (a Acceptance) Current(now time.Time) bool {
	t := now.Unix()
	return t >= 0 && uint64(t) < a.Expires && a.Expires <= AcceptanceExpiry(now)
}

// AcceptanceKeyEpoch is the number of the epoch of AcceptanceEpoch that
// contains t.
func AcceptanceKeyEpoch(t time.Time) uint32 {
	if t.Unix() < 0 {
		return 0
	}
	return uint32(t.Unix() / int64(AcceptanceEpoch/time.Second))
}

// AcceptanceExpiry is the expiry of an acceptance issued at now:
// AcceptanceTTL after the end of the current epoch. The epoch is all it
// tells about when the letter was written.
func AcceptanceExpiry(now time.Time) uint64 {
	return AcceptanceEpochExpiry(AcceptanceKeyEpoch(now))
}

// AcceptanceEpochExpiry is the expiry of the acceptances issued in an
// epoch, after which its key is no longer needed.
func AcceptanceEpochExpiry(epoch uint32) uint64 {
	e := uint64(AcceptanceEpoch / time.Second)
	return (uint64(epoch)+1)*e + uint64(AcceptanceTTL/time.Second)
}

// ErrForgedSender is the answer of KeepAcceptances for a letter whose post
// offices name another sender, or another recipient, than the signed
// letter: a post office vouched for someone who did not write it (section
// 13.2).
var ErrForgedSender = errors.New("dearpost: the post offices name another sender than the signed letter")

// KeepAcceptances merges the acceptances a client receives with a letter
// (InboxItem.Acceptances) into those it holds for the same correspondent:
// for each issuing post office it keeps the one that runs longest, and it
// drops those that are not current. signer is the sender who signed the
// letter (Letter.From of the opened SignedLetter), me the client's own
// address. The client attaches the result to what it sends to signer
// (section 13.2).
//
// Every acceptance of a letter must name signer as the writer and me as
// the recipient. If one does not, a post office was told a different
// sender than the one who signed the letter: KeepAcceptances returns held
// unchanged and ErrForgedSender, and the client MUST show the letter as
// forged and never answer it with those acceptances.
func KeepAcceptances(held, received []Acceptance, signer, me string, now time.Time) ([]Acceptance, error) {
	for _, a := range received {
		if a.From != signer || a.To != me {
			return held, ErrForgedSender
		}
	}
	var out []Acceptance
	for _, a := range append(append([]Acceptance(nil), held...), received...) {
		if a.From != signer || a.To != me || a.CheckShape() != nil || !a.Current(now) {
			continue
		}
		replaced := false
		for i := range out {
			if out[i].Office == a.Office {
				if a.Expires > out[i].Expires {
					out[i] = a
				}
				replaced = true
			}
		}
		if !replaced && len(out) < MaxAcceptances {
			out = append(out, a)
		}
	}
	return out, nil
}

// checkAcceptances validates a list of acceptances carried by an object.
func checkAcceptances(list []Acceptance) error {
	if len(list) > MaxAcceptances {
		return errors.New("dearpost: too many acceptances")
	}
	for _, a := range list {
		if err := a.CheckShape(); err != nil {
			return err
		}
	}
	return nil
}

// Report reasons (section 13.3).
const (
	ReportUnwanted = "unwanted" // spam, advertising, letters nobody asked for
	ReportAbuse    = "abuse"    // insults, threats, harassment
)

// Bounds of the opaque report tags (section 13.3). A post office builds the
// tag of an inbox item from its own part and, for a letter from another
// domain, the delivery tag of the sending post office, so a delivery tag
// leaves 20 bytes of room.
const (
	MaxReportTag   = 64
	MaxDeliveryTag = 44
)

// Report is the body of POST /v0/reports (section 9.8): a device says that
// a first letter in Requests was unwanted. It names the envelope and the sender
// and never contains the letter. The request itself is signed by the
// reporting device (section 9.2). ReportTag is the tag the post office put
// on the inbox item of that envelope; it proves to the post office that it
// delivered this envelope from this sender to the reporter, without the
// post office keeping any record of deliveries.
type Report struct {
	Sender     string `cbor:"sender"`
	EnvelopeID []byte `cbor:"envelope_id"`
	Reason     string `cbor:"reason"`
	ReportTag  []byte `cbor:"report_tag"`
}

// CheckShape validates the report fields.
func (r Report) CheckShape() error {
	if len(r.EnvelopeID) != EnvelopeIDSize || len(r.ReportTag) == 0 || len(r.ReportTag) > MaxReportTag {
		return errors.New("dearpost: malformed report")
	}
	if r.Reason != ReportUnwanted && r.Reason != ReportAbuse {
		return errors.New("dearpost: unknown report reason")
	}
	if n, err := NormalizeAddress(r.Sender); err != nil || n != r.Sender {
		return ErrAddressSyntax
	}
	return nil
}

// FederatedReport carries a report to the sender's post office (section
// 10.5). The reporting post office vouches for it with its request
// signature; the reporter's address is not passed on. ReportTag is the tag
// the sender's post office put on the delivery of a first letter
// (Delivery.ReportTag), so a post office can report only first letters it
// really received.
type FederatedReport struct {
	Sender     string `cbor:"sender"`
	EnvelopeID []byte `cbor:"envelope_id"`
	Reason     string `cbor:"reason"`
	ReportTag  []byte `cbor:"report_tag"`
}

// CheckShape validates the federated report fields.
func (r FederatedReport) CheckShape() error {
	if len(r.EnvelopeID) != EnvelopeIDSize || len(r.ReportTag) == 0 || len(r.ReportTag) > MaxDeliveryTag {
		return errors.New("dearpost: malformed report")
	}
	if r.Reason != ReportUnwanted && r.Reason != ReportAbuse {
		return errors.New("dearpost: unknown report reason")
	}
	if n, err := NormalizeAddress(r.Sender); err != nil || n != r.Sender {
		return ErrAddressSyntax
	}
	return nil
}

// ClaimRequest is the body of POST /v0/federation/address/{address}/prekeys
// (section 10.3) and, without From, of a client's claim (section 9.4). From
// is the address that will write the letter, vouched for by the requesting
// post office; the recipient's post office limits claims per writer and
// recipient (section 13.5). Acceptances are those the writer holds from the
// recipient: a claim with a valid one comes from someone the recipient
// wrote to, and is served from prekeys kept for such claims.
type ClaimRequest struct {
	From        string       `cbor:"from,omitempty"`
	Acceptances []Acceptance `cbor:"acceptances,omitempty"`
}

// CheckShape validates the acceptances of a claim; From is checked by the
// post office that receives it.
func (r ClaimRequest) CheckShape() error { return checkAcceptances(r.Acceptances) }

// LookupRequest is the body of POST /v0/federation/address/{address} (section
// 10.3) and, without From, of a client's POST /v0/address/{address} (section
// 9.3). From is the address on whose behalf the requesting post office looks
// up the record; the recipient's post office limits lookups of addresses
// that do not exist per writer (section 13.5), except for lookups with a
// valid acceptance from the address looked up.
type LookupRequest struct {
	From        string       `cbor:"from,omitempty"`
	Acceptances []Acceptance `cbor:"acceptances,omitempty"`
}

// CheckShape validates the acceptances of a lookup.
func (r LookupRequest) CheckShape() error { return checkAcceptances(r.Acceptances) }
