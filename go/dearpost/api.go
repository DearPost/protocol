package dearpost

// Wire types of the client and federation APIs (PROTOCOL.md, sections 9
// and 10). All bodies are deterministic CBOR.

// LookupResponse answers GET /v0/address/{address}.
type LookupResponse struct {
	Record  AddressRecord `cbor:"record"`
	KTProof []byte        `cbor:"kt_proof,omitempty"` // section 16.5, absent while "kt" is false
}

// ErrorResponse is the body of every 4xx and 5xx answer.
type ErrorResponse struct {
	Error   string       `cbor:"error"`
	Message string       `cbor:"message,omitempty"`
	Move    *MovePointer `cbor:"move,omitempty"` // with address-closed, if the owner left one (section 6.8)
	Time    uint64       `cbor:"time,omitempty"` // with request-expired: the post office's time (section 9.1)
}

// Error codes.
const (
	ErrCodeNoSuchAddress = "no-such-address" // post office found, address does not exist: ordinary email
	ErrCodeNoPostOffice  = "no-post-office"  // no post office for the domain: ordinary email
	ErrCodeOfficeDown    = "office-down"     // post office exists but does not answer: wait, never fall back
	ErrCodeCacheFull     = "cache-full"
	ErrCodeRateLimited   = "rate-limited"
	ErrCodeBadRequest    = "bad-request"
	ErrCodeUnauthorized  = "unauthorized"
	ErrCodeNameTaken     = "name-taken"
	ErrCodeNameReserved  = "name-reserved"
	ErrCodeConflict      = "conflict"
	ErrCodeForbidden     = "forbidden"
	ErrCodeNoPrekeys     = "no-prekeys"
	ErrCodeStaleRecord   = "stale-record"   // 409: the envelope is sealed only to devices that are no longer active; fetch the record and seal again
	ErrCodeAddressClosed = "address-closed" // 410: the address is closed (section 5.3), until its domain passes back; never ordinary email

	// Registration and rebind (sections 6.7 and 9.1).
	ErrCodeAttestationFailed = "attestation-failed" // 403: the sign-in token or the platform attestation did not verify
	ErrCodeChallengeExpired  = "challenge-expired"  // 403: fetch a new challenge and attest again
	ErrCodeRequestExpired    = "request-expired"    // 403: the register request is older than MaxRegisterAge; nothing was created, and no copy of it will be
	ErrCodeAccountLimit      = "account-limit"      // 403: the account has used up its addresses
	ErrCodeDeviceLimit       = "device-limit"       // 403: the device has used up its registrations
	ErrCodeUnavailable       = "unavailable"        // 503 + Retry-After: a service the post office relies on does not answer

	// Hosted domains (section 5.3).
	ErrCodeNoSuchDomain = "no-such-domain" // 404: the caller hosts no such domain at this post office

	// ErrCodePushUnavailable: the post office cannot reach a push gateway
	// right now (section 9.7). 503 with Retry-After.
	ErrCodePushUnavailable = "push-unavailable"
	// ErrCodeBusy: a push gateway is at capacity (section 11.5). 503 with
	// Retry-After.
	ErrCodeBusy = "busy"
)

// PrekeysUpload is the body of POST /v0/prekeys.
type PrekeysUpload struct {
	Prekeys []Prekey `cbor:"prekeys"`
}

// PrekeysStatus answers POST /v0/prekeys.
type PrekeysStatus struct {
	OneTimeLeft int `cbor:"one_time_left"`
}

// Item kinds delivered to devices.
const (
	ItemEnvelope = "envelope"
	ItemReturn   = "return"
	ItemRebind   = "rebind" // section 6.7: someone asked to rebind the address
	ItemDomain   = "domain" // section 5.3: a hosted domain may pass to another owner
)

// InboxItem is an envelope, a return notice or an alert waiting for a
// device.
type InboxItem struct {
	Kind     string        `cbor:"kind"`
	Envelope *Envelope     `cbor:"envelope,omitempty"`
	Return   *ReturnNotice `cbor:"return,omitempty"`
	Rebind   *RebindAlert  `cbor:"rebind,omitempty"`
	Domain   *DomainAlert  `cbor:"domain,omitempty"`
}

// ID returns the id the item is acknowledged with: the envelope id, or the
// id of an alert.
func (i InboxItem) ID() []byte {
	if i.Envelope != nil {
		return i.Envelope.EnvelopeID
	}
	if i.Return != nil {
		return i.Return.EnvelopeID
	}
	if i.Rebind != nil {
		return i.Rebind.ID
	}
	if i.Domain != nil {
		return i.Domain.ID
	}
	return nil
}

// InboxResponse answers GET /v0/inbox.
type InboxResponse struct {
	Items []InboxItem `cbor:"items"`
}

// Ack acknowledges that a device stored an item.
type Ack struct {
	Kind string `cbor:"kind"`
	ID   []byte `cbor:"id"`
}

// AckRequest is the body of POST /v0/inbox/ack.
type AckRequest struct {
	Acks []Ack `cbor:"acks"`
}

// Stream message types on GET /v0/stream (WebSocket, binary CBOR frames).
const (
	StreamItem       = "item"        // office -> device
	StreamPrekeysLow = "prekeys-low" // office -> device: upload more prekeys
	StreamAck        = "ack"         // device -> office
)

// StreamMessage is one WebSocket frame.
type StreamMessage struct {
	T     string     `cbor:"t"`
	Item  *InboxItem `cbor:"item,omitempty"`
	Ack   *Ack       `cbor:"ack,omitempty"`
	Count int        `cbor:"count,omitempty"`
}

// BlockRequest is the body of POST /v0/blocks and POST /v0/blocks/remove.
type BlockRequest struct {
	Address string `cbor:"address"`
}
