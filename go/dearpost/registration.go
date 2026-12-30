package dearpost

import (
	"crypto/sha256"
	"errors"
	"strings"
	"time"
)

// Attestation kinds (section 9.1).
const (
	AttestNone               = "none"                 // open post offices only
	AttestAppAttest          = "app-attest"           // App Attest attestation object, first use of a key
	AttestAppAttestAssertion = "app-attest-assertion" // App Attest assertion with an attested key
	AttestPlayIntegrity      = "play-integrity"       // Play Integrity token
)

// Sign-in providers (section 9.1).
const (
	SignInApple  = "apple"
	SignInGoogle = "google"
)

// Attestation proves that a request comes from a genuine app on a real
// device and carries the sign-in token that identifies the account.
// Both are bound to the hash of the request (Binding).
type Attestation struct {
	Kind        string `cbor:"kind"`
	KeyID       []byte `cbor:"key_id,omitempty"`       // App Attest key identifier
	Token       []byte `cbor:"token,omitempty"`        // attestation object, assertion, or Play Integrity token
	DeviceToken []byte `cbor:"device_token,omitempty"` // optional DeviceCheck token (iOS)
	SignIn      string `cbor:"sign_in,omitempty"`      // "apple" or "google"
	IDToken     []byte `cbor:"id_token,omitempty"`     // OpenID Connect ID token
}

// RegisterChallenge answers POST /v0/register/challenge. The challenge is
// opaque, valid until Expires, and goes into the next register or rebind
// request.
type RegisterChallenge struct {
	Challenge []byte `cbor:"challenge"`
	Expires   uint64 `cbor:"expires"`
}

// MaxFirstPrekeys is how many one-time prekeys a registration or a rebind
// commit may carry, besides one last-resort prekey (sections 6.7 and 9.1).
// The rest go up with POST /v0/prekeys once the device is active, so the
// first request stays small.
const MaxFirstPrekeys = 10

// ChallengeLifetime is how long a registration challenge is valid after
// the post office issued it (section 9.1). An app takes the post office's
// time as the challenge's expiry minus ChallengeLifetime.
const ChallengeLifetime = 10 * time.Minute

// MaxRegisterAge is how old the active_from of the device in a register
// request may be (section 9.1): the life of a challenge plus the clock
// skew allowed. A request held up for longer is refused with
// request-expired, so it never creates an address whose keys the app has
// dropped. The app takes active_from from the post office's clock, so its
// own clock does not matter.
const MaxRegisterAge = ChallengeLifetime + MaxClockSkew

// RegisterRequest creates an address (POST /v0/register).
type RegisterRequest struct {
	Record      AddressRecord   `cbor:"record"`
	Prekeys     KeyList[Prekey] `cbor:"prekeys"`
	Challenge   []byte          `cbor:"challenge,omitempty"`
	Grant       []byte          `cbor:"grant,omitempty"` // for a domain hosted for its owner (section 5.3)
	Attestation Attestation     `cbor:"attestation"`

	rcv received // as received, while unchanged (received.go)
}

type registerRequestFields RegisterRequest

// UnmarshalCBOR decodes a registration request and keeps it as received.
func (q *RegisterRequest) UnmarshalCBOR(data []byte) error {
	var f registerRequestFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*q = RegisterRequest(f)
	q.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received registration request as it was received.
func (q RegisterRequest) MarshalCBOR() ([]byte, error) {
	return marshalReceived(q.rcv, registerRequestFields(q))
}

// asReceived returns the bytes q was decoded from, or nil if it was
// built here or changed since.
func (q RegisterRequest) asReceived() []byte { return receivedBytes(q.rcv, registerRequestFields(q)) }

// Binding returns the hash that the attestation and the sign-in token of
// the request are bound to: SHA-256 of the signed-bytes form (section 3.2)
// of the request without its attestation.
func (q RegisterRequest) Binding() []byte {
	return bindingHashOf(TypeRegisterRequest, q.asReceived(), q.bindingInput)
}

func (q RegisterRequest) bindingInput() any {
	return struct {
		Record    AddressRecord `cbor:"record"`
		Prekeys   []Prekey      `cbor:"prekeys"`
		Challenge []byte        `cbor:"challenge,omitempty"`
		Grant     []byte        `cbor:"grant,omitempty"`
	}{q.Record, q.Prekeys, q.Challenge, q.Grant}
}

// bindingHashOf is the binding of a request: over the request as received
// without its attestation, fields this version does not know included,
// or over input for a request built here (section 3.2).
func bindingHashOf(objectType string, raw []byte, input func() any) []byte {
	if raw == nil {
		return bindingHash(objectType, input())
	}
	b, err := receivedSignedBytes(objectType, raw, "attestation")
	if err != nil {
		panic(err) // decoding checked the encoding
	}
	h := sha256.Sum256(b)
	return h[:]
}

func bindingHash(objectType string, v any) []byte {
	b, err := SignedBytes(objectType, v)
	if err != nil {
		panic(err) // only plain structs of protocol types are passed
	}
	h := sha256.Sum256(b)
	return h[:]
}

// AppAttestClientData returns the clientDataHash of the App Attest
// attestation or assertion of a request: SHA-256(binding ||
// SHA-256(deviceToken)), where deviceToken is the DeviceCheck token the
// attestation carries, empty if none. The attested app thereby vouches
// for the token too, so a token from another device cannot be swapped in.
func AppAttestClientData(binding, deviceToken []byte) []byte {
	t := sha256.Sum256(deviceToken)
	h := sha256.New()
	h.Write(binding)
	h.Write(t[:])
	return h.Sum(nil)
}

// BindingNonce is the text form of a binding hash, used where a platform
// takes a string: the "nonce" of a sign-in request and the "requestHash"
// of a Play Integrity request. It is unpadded base64url.
func BindingNonce(binding []byte) string { return B64(binding) }

// Hosted domain states (section 5.3).
const (
	DomainPending   = "pending"   // waiting for the DNS records
	DomainActive    = "active"    // served
	DomainSuspended = "suspended" // the DNS records are gone; not served
)

// DomainRequest is the body of POST /v0/domains.
type DomainRequest struct {
	Domain string `cbor:"domain"`
}

// DomainStatus describes a domain hosted for its owner and the DNS records
// the owner publishes.
type DomainStatus struct {
	Domain       string `cbor:"domain"`
	State        string `cbor:"state"`
	TXTName      string `cbor:"txt_name"`
	TXTValue     string `cbor:"txt_value"`
	SRVName      string `cbor:"srv_name"`
	SRVTarget    string `cbor:"srv_target"`
	SRVPort      uint64 `cbor:"srv_port"`
	LastVerified uint64 `cbor:"last_verified,omitempty"`
	Problem      string `cbor:"problem,omitempty"` // why the last check failed
	// OtherClaims lists, for the owner of an active or suspended domain,
	// the TXT records of other claims found at TXTName: someone else's
	// claim of the domain, to be removed unless the owner published it.
	OtherClaims []string `cbor:"other_claims,omitempty"`
	// TakeoverSince is, for the owner of a suspended domain, when another
	// owner's records started to check out; the domain passes to them no
	// earlier than 72 hours later unless the owner's records come back.
	TakeoverSince uint64 `cbor:"takeover_since,omitempty"`
	// Others is true for the owner of an active or suspended domain while
	// somebody else has an address in use on it: before the owner deletes
	// theirs, the app offers to hand the domain over.
	Others bool `cbor:"others,omitempty"`
	// Ownerless is true for a pending claim of a person with an address on
	// the domain while its owner is gone: the domain passes to them without
	// closing anybody's address.
	Ownerless bool `cbor:"ownerless,omitempty"`
}

// Domain alert events (section 5.3).
const (
	DomainEventSuspended = "suspended" // the owner's records are gone; the domain is not served
	DomainEventTakeover  = "takeover"  // another owner's records check out for the suspended domain
	DomainEventPassed    = "passed"    // the domain passed to another owner; its addresses are closed
	// DomainEventHandedOver: the owner handed the domain over to another
	// person with an address on it (HandOverRequest); nothing else changed.
	DomainEventHandedOver = "handed-over"
)

// DomainAlert tells the owner of a hosted domain at once, not at the
// delivery hour, that the domain was suspended, may pass to another owner
// or has passed, and both owners that it was handed over (section 5.3). It
// arrives as an inbox item of kind "domain".
type DomainAlert struct {
	ID     []byte `cbor:"id"` // 16 random bytes, acknowledged like an envelope id
	Domain string `cbor:"domain"`
	Event  string `cbor:"event"`
	At     uint64 `cbor:"at"`
	To     string `cbor:"to,omitempty"` // with handed-over: the address of the new owner
}

// HandOverRequest is the body of POST /v0/domains/{domain}/hand-over: the
// owner of a hosted domain gives it to the person of To, an address in use
// on that domain (section 5.3).
type HandOverRequest struct {
	To string `cbor:"to"`
}

// DomainList answers GET /v0/domains: the domains the device's owner hosts
// at this post office.
type DomainList struct {
	Domains []DomainStatus `cbor:"domains"`
}

// GrantRequest is the body of POST /v0/domains/{domain}/grants.
type GrantRequest struct {
	Address string `cbor:"address"`
}

// GrantResponse carries a one-time grant to register an address on a hosted
// domain. The owner passes it to the person who registers.
type GrantResponse struct {
	Address string `cbor:"address"`
	Grant   []byte `cbor:"grant"`
	Expires uint64 `cbor:"expires"`
}

// DomainOwnerName is the DNS name of the TXT record that delegates a domain
// to the post office hosting it (section 5.3).
func DomainOwnerName(domain string) string { return "_dearpost-owner." + domain }

// DomainOwnerTXT is the content of that TXT record: the fingerprint of the
// hosting post office's domain key and the ownership token it issued.
func DomainOwnerTXT(officeFingerprint, token []byte) string {
	return "v=dearpost1; office=" + B64(officeFingerprint) + "; token=" + B64(token)
}

// ParseDomainOwnerTXT reads a TXT record written by DomainOwnerTXT.
func ParseDomainOwnerTXT(s string) (officeFingerprint, token []byte, err error) {
	var version, office, tok string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok || seen[k] {
			return nil, nil, errors.New("dearpost: malformed owner record")
		}
		seen[k] = true
		switch k {
		case "v":
			version = v
		case "office":
			office = v
		case "token":
			tok = v
		}
	}
	if version != "dearpost1" || office == "" || tok == "" {
		return nil, nil, errors.New("dearpost: not a DearPost owner record")
	}
	if officeFingerprint, err = FromB64(office); err != nil || len(officeFingerprint) != sha256.Size {
		return nil, nil, errors.New("dearpost: bad office fingerprint")
	}
	if token, err = FromB64(tok); err != nil || len(token) == 0 || len(token) > 64 {
		return nil, nil, errors.New("dearpost: bad owner token")
	}
	return officeFingerprint, token, nil
}

// NormalizeDomain lowercases a domain and checks its syntax.
func NormalizeDomain(domain string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if err := checkDomain(d); err != nil {
		return "", err
	}
	return d, nil
}
