package dearpost

// Wire types of the client and federation APIs (PROTOCOL.md, sections 9
// and 10). All bodies are deterministic CBOR.

// LookupResponse answers GET /v0/address/{address}.
type LookupResponse struct {
	Record  AddressRecord `cbor:"record"`
	KTProof *KTProof      `cbor:"kt_proof,omitempty"` // section 16.7: required, a client refuses the answer without it
}

// ErrorResponse is the body of every 4xx and 5xx answer.
type ErrorResponse struct {
	Error   string         `cbor:"error"`
	Message string         `cbor:"message,omitempty"`
	Move    *MovePointer   `cbor:"move,omitempty"`     // with address-moved, and with address-closed if the owner left one (section 6.8)
	Record  *AddressRecord `cbor:"record,omitempty"`   // with address-moved: the last record of the address left
	Time    uint64         `cbor:"time,omitempty"`     // with request-expired: the post office's time (section 9.1)
	KTProof *KTProof       `cbor:"kt_proof,omitempty"` // with no-such-address: the index is empty; with address-moved: of the record (section 16.7)

	// ActiveFrom comes with device-waiting: when the device becomes
	// active by the post office's record, unless another device of the
	// person confirms it sooner (section 6.5).
	ActiveFrom uint64 `cbor:"active_from,omitempty"`

	// Until comes with account-limit, device-limit and change-limit when
	// the post office knows it: when the same request passes again
	// (sections 6.8 and 9.1). account-limit without it means that all the
	// places of the account are held by addresses in use.
	Until uint64 `cbor:"until,omitempty"`
}

// Error codes.
const (
	ErrCodeNoSuchAddress = "no-such-address" // post office found, address does not exist: ordinary email
	ErrCodeNoPostOffice  = "no-post-office"  // no post office for the domain: ordinary email
	ErrCodeOfficeDown    = "office-down"     // post office exists but does not answer: wait, never fall back
	ErrCodeCacheFull     = "cache-full"
	ErrCodeTooLarge      = "too-large" // 413: the envelope can never be taken; do not retry
	ErrCodeRateLimited   = "rate-limited"
	ErrCodeBadRequest    = "bad-request" // 400: the request is malformed; do not send it again as it is
	ErrCodeSlowUpload    = "slow-upload" // 408: the body came too slowly; send the same bytes again, like after a lost answer
	ErrCodeUnauthorized  = "unauthorized"
	ErrCodeNameTaken     = "name-taken"
	ErrCodeNameReserved  = "name-reserved"
	ErrCodeConflict      = "conflict"
	ErrCodeForbidden     = "forbidden"
	ErrCodeNoPrekeys     = "no-prekeys"
	ErrCodeStaleRecord   = "stale-record"   // 409: the envelope is sealed only to devices that are no longer active; fetch the record and seal again
	ErrCodeAddressClosed = "address-closed" // 410: the address is closed (section 5.3), until its domain passes back; never ordinary email
	ErrCodeAddressMoved  = "address-moved"  // 410: the person has another address, named by the pointer (section 6.8)
	ErrCodeChangeLimit   = "change-limit"   // 403, with until: the account has no change of address to a new name left now (section 6.8)
	// ErrCodeDeviceWaiting (403, with active_from): the device is not
	// active yet, so the post office takes nothing from it that acts in
	// the person's name (section 6.5).
	ErrCodeDeviceWaiting = "device-waiting"

	// Registration and rebind (sections 6.7 and 9.1).
	ErrCodeAttestationFailed = "attestation-failed" // 403: the sign-in token or the platform attestation did not verify
	ErrCodeChallengeExpired  = "challenge-expired"  // 403: fetch a new challenge and attest again
	ErrCodeRequestExpired    = "request-expired"    // 403: the register request is older than MaxRegisterAge; nothing was created, and no copy of it will be
	ErrCodeAccountLimit      = "account-limit"      // 403, with until if known: the account has no place for another address now
	ErrCodeDeviceLimit       = "device-limit"       // 403, with until: the device has no registration left now
	ErrCodeUnavailable       = "unavailable"        // 503 + Retry-After: a service the post office relies on does not answer

	// Hosted domains (section 5.3).
	ErrCodeNoSuchDomain = "no-such-domain" // 404: the caller hosts no such domain at this post office

	// ErrCodePushUnavailable: the post office cannot reach a push gateway
	// right now (section 9.7). 503 with Retry-After.
	ErrCodePushUnavailable = "push-unavailable"
	// ErrCodeBusy: a push gateway is at capacity (section 11.5). 503 with
	// Retry-After.
	ErrCodeBusy = "busy"

	ErrCodeNotFound = "not-found" // an upload or item that does not exist (any more)

	// Key transparency (section 16.12).
	ErrCodeKTUnavailable = "kt-unavailable" // 404: log, epoch or update not known or no longer kept
	ErrCodeKTBehind      = "kt-behind"      // 503 + Retry-After: a witness is still auditing earlier epochs
	ErrCodeKTFork        = "kt-fork"        // 409: a witness accepted a different head of this epoch
	ErrCodeKTRejected    = "kt-rejected"    // 422: a witness refuses a head or update that breaks the rules

	// ErrCodeFirstLetterLimit: the sender wrote to many new people today
	// (section 13.2). The letter stays in transit and is sent again after
	// Retry-After.
	ErrCodeFirstLetterLimit = "first-letter-limit"
)

// PrekeysUpload is the body of POST /v0/prekeys.
type PrekeysUpload struct {
	Prekeys KeyList[Prekey] `cbor:"prekeys"`
}

// PrekeysStatus answers POST /v0/prekeys and POST /v0/prekeys/replace
// (section 6.3). Both values are read in the same transaction as the change.
type PrekeysStatus struct {
	OneTimeLeft  int    `cbor:"one_time_left"`
	NextPrekeyID uint64 `cbor:"next_prekey_id"` // one more than the highest prekey id accepted from the device
}

// Item kinds delivered to devices.
const (
	ItemEnvelope = "envelope"
	ItemReturn   = "return"
	ItemRebind   = "rebind"  // section 6.7: someone asked to rebind the address
	ItemDomain   = "domain"  // section 5.3: a hosted domain may pass to another owner
	ItemAddress  = "address" // sections 6.8 and 6.9: the owner changed or deletes the address
	ItemDevice   = "device"  // section 6.5: a device was added and no other device confirmed it
)

// MaxInlineItem is the largest envelope a post office sends within an
// inbox page or a stream message. A larger one is listed by its id and
// size only, and the device fetches it with GET /v0/items, which can
// resume where a broken transfer stopped (section 9.6).
const MaxInlineItem = 64 << 10

// InboxItem is an envelope, a return notice or an alert waiting for a
// device.
//
// An envelope item always carries the envelope id and its encoded size;
// it carries the envelope itself only up to MaxInlineItem bytes.
type InboxItem struct {
	Kind     string         `cbor:"kind"`
	Envelope *Envelope      `cbor:"envelope,omitempty"`
	Return   *ReturnNotice  `cbor:"return,omitempty"`
	Rebind   *RebindAlert   `cbor:"rebind,omitempty"`
	Domain   *DomainAlert   `cbor:"domain,omitempty"`
	Address  *AddressNotice `cbor:"address,omitempty"`
	Device   *DeviceAlert   `cbor:"device,omitempty"`
	EnvID    []byte         `cbor:"id,omitempty"`
	Size     uint64         `cbor:"size,omitempty"`
	// ReportTag is set only on first letters (section 13.2), the only
	// letters that can be reported. The device keeps it with the letter
	// and sends it back in a report (section 9.8).
	ReportTag []byte `cbor:"report_tag,omitempty"`
	// Acceptances come with a letter: the statements of the sender's and
	// the recipient's post offices that the sender wrote to the recipient
	// (section 13.2). The client keeps them for its answers to the sender.
	Acceptances []Acceptance `cbor:"acceptances,omitempty"`
	// Accepted comes with a letter: when the recipient's post office took
	// it, by its clock. The recipient discards a letter whose sender
	// device was not active by then (CheckSentWhileActive, section 7.3).
	Accepted uint64 `cbor:"accepted,omitempty"`
}

// SizeHint is an upper bound of the length of the item's CBOR encoding.
func (i *InboxItem) SizeHint() int {
	n := 96 + len(i.Kind) + len(i.EnvID)
	if i.Envelope != nil {
		n += i.Envelope.SizeHint()
	}
	if i.Return != nil {
		n += 128 + len(i.Return.EnvelopeID) + len(i.Return.Reason)
	}
	if i.Rebind != nil {
		n += 160 + len(i.Rebind.ID) + len(i.Rebind.Address) + len(i.Rebind.IdentityFingerprint)
	}
	if i.Domain != nil {
		n += 96 + len(i.Domain.ID) + len(i.Domain.Domain) + len(i.Domain.Event) + len(i.Domain.To)
	}
	if i.Address != nil {
		n += i.Address.SizeHint()
	}
	if i.Device != nil {
		n += 64 + len(i.Device.ID)
	}
	n += 24 + len(i.ReportTag) + 20 // the report tag and accepted
	for _, a := range i.Acceptances {
		n += 96 + len(a.V) + len(a.From) + len(a.To) + len(a.Office) + len(a.Tag)
	}
	return n
}

// ID returns the id the item is acknowledged with: the envelope id, or the
// id of an alert.
func (i InboxItem) ID() []byte {
	switch {
	case i.EnvID != nil:
		return i.EnvID
	case i.Envelope != nil:
		return i.Envelope.EnvelopeID
	case i.Return != nil:
		return i.Return.EnvelopeID
	case i.Rebind != nil:
		return i.Rebind.ID
	case i.Domain != nil:
		return i.Domain.ID
	case i.Address != nil:
		return i.Address.ID
	case i.Device != nil:
		return i.Device.ID
	}
	return nil
}

// DeviceAlert tells the devices of an address that were active before that a
// device was added to its record and waits its 24 hours (section 6.5). The
// device looks its own address up, as on a StreamRecord message, and warns
// the owner if the added device is still there and still waits. The post
// office drops the item once a device confirms or revokes the added one.
type DeviceAlert struct {
	ID      []byte `cbor:"id"`      // the id of the added device; the item is acknowledged with it
	Version uint64 `cbor:"version"` // of the record that added it
}

// Listed reports whether the item is an envelope listed without its body,
// to be fetched with GET /v0/items.
func (i InboxItem) Listed() bool { return i.Kind == ItemEnvelope && i.Envelope == nil }

// InboxResponse answers GET /v0/inbox with one page of items. More says
// that further items wait: the device acknowledges this page and asks again.
type InboxResponse struct {
	Items []InboxItem `cbor:"items"`
	More  bool        `cbor:"more,omitempty"`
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
	StreamInboxSent  = "inbox-sent"  // office -> device: all items stored until now were sent
	StreamRecord     = "record"      // office -> device: the version of the address record, on a new stream and when it changes
	StreamAck        = "ack"         // device -> office
)

// StreamFragments is the WebSocket subprotocol a device offers on GET
// /v0/stream to take messages in fragments (section 9.6): it reassembles
// a message from its frames, as RFC 6455 requires, and takes the type of
// the message from the first. A post office that agrees writes each
// message in fragments, so control frames pass between them on a slow
// link. To a device that does not offer it, each message is one frame.
const StreamFragments = "dearpost.1"

// StreamMessage is one WebSocket message.
type StreamMessage struct {
	T       string     `cbor:"t"`
	Item    *InboxItem `cbor:"item,omitempty"`
	Ack     *Ack       `cbor:"ack,omitempty"`
	Count   int        `cbor:"count,omitempty"`
	Version uint64     `cbor:"version,omitempty"` // StreamRecord: the version of the address record now
}

// UploadRequest opens a resumable upload of an envelope (POST
// /v0/uploads, section 9.5). The post office reserves room for it at
// once, so the upload cannot fail for space later.
type UploadRequest struct {
	Size       uint64 `cbor:"size"`        // length of the encoded envelope
	SHA256     []byte `cbor:"sha256"`      // of the encoded envelope
	EnvelopeID []byte `cbor:"envelope_id"` // the envelope's id
	To         string `cbor:"to"`          // the envelope's recipient
}

// UploadStatus describes a resumable upload.
type UploadStatus struct {
	UploadID []byte `cbor:"upload_id"`
	Offset   uint64 `cbor:"offset"`  // bytes the post office holds; send from here (0 once done)
	Expires  uint64 `cbor:"expires"` // Unix time; an unfinished upload is dropped then, a done one forgotten
	// Done says the post office accepted this envelope: there is nothing
	// to send (a retry after a lost answer).
	Done bool `cbor:"done,omitempty"`
}

// UploadChunk is the unit in which a post office keeps the bytes of an
// upload: after an interruption it holds a multiple of UploadChunk bytes
// (or the whole envelope), so clients send a multiple of it per request.
const UploadChunk = 64 << 10

// BlockRequest is the body of POST /v0/blocks and POST /v0/blocks/remove.
type BlockRequest struct {
	Address string `cbor:"address"`
}
