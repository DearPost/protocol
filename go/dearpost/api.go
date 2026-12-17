package dearpost

// Wire types of the client and federation APIs (PROTOCOL.md, sections 9
// and 10). All bodies are deterministic CBOR.

// Attestation proves a registration comes from a genuine app on a real
// device and carries the sign-in token used to count addresses per account.
type Attestation struct {
	Kind    string `cbor:"kind"`              // "app-attest", "play-integrity", or "none" on open offices
	Token   []byte `cbor:"token,omitempty"`   // platform attestation
	SignIn  string `cbor:"sign_in,omitempty"` // "apple" or "google"
	IDToken []byte `cbor:"id_token,omitempty"`
}

// RegisterRequest creates an address (POST /v0/register).
type RegisterRequest struct {
	Record      AddressRecord `cbor:"record"`
	Prekeys     []Prekey      `cbor:"prekeys"`
	Attestation Attestation   `cbor:"attestation"`
}

// LookupResponse answers GET /v0/address/{address}.
type LookupResponse struct {
	Record  AddressRecord `cbor:"record"`
	KTProof []byte        `cbor:"kt_proof,omitempty"` // section 16.5, absent while "kt" is false
}

// ErrorResponse is the body of every 4xx and 5xx answer.
type ErrorResponse struct {
	Error   string `cbor:"error"`
	Message string `cbor:"message,omitempty"`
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
)

// InboxItem is an envelope or a return notice waiting for a device.
type InboxItem struct {
	Kind     string        `cbor:"kind"`
	Envelope *Envelope     `cbor:"envelope,omitempty"`
	Return   *ReturnNotice `cbor:"return,omitempty"`
}

// ID returns the envelope id the item is about.
func (i InboxItem) ID() []byte {
	if i.Envelope != nil {
		return i.Envelope.EnvelopeID
	}
	if i.Return != nil {
		return i.Return.EnvelopeID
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

// PushRegistration is the body of POST /v0/push: an opaque handle issued by
// the push gateway (section 11).
type PushRegistration struct {
	Handle []byte `cbor:"handle"`
}
