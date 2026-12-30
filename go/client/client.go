// Package client is a minimal DearPost client: it talks to the device's own
// post office and seals and opens letters. Apps use their own clients; this
// one serves tests, tools and conformance checks.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// APIError is a non-2xx answer from the post office.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
	// Move is where the person of an address went. With address-moved,
	// Lookup and Claim have verified it with the identity key of Record.
	// With address-closed it is the pointer the owner of a closed address
	// left, unverified: check it with the identity key pinned for the
	// contact before using it. Follow does both.
	Move *dearpost.MovePointer
	// Record is the last record of an address its person left, with
	// address-moved, or of the device's own address, with address-closed.
	// Lookup and LookupOwn have verified it; whatever else a closed address
	// asks for gets it unverified.
	Record *dearpost.AddressRecord
	// Time is the post office's time with request-expired (section 9.1).
	Time    time.Time
	KTProof *dearpost.KTProof // with no-such-address and address-moved (section 16.7)
	// ActiveFrom comes with device-waiting: when the device becomes active
	// by the post office's record (section 6.5).
	ActiveFrom time.Time
	// Until comes with account-limit, device-limit and change-limit: when
	// the same request passes again, the zero time if the post office does
	// not say (sections 6.8 and 9.1).
	Until time.Time
}

func (e *APIError) Error() string {
	return fmt.Sprintf("dearpost: HTTP %d %s %s", e.Status, e.Code, e.Message)
}

// IsCode reports whether err is an APIError with the given code.
func IsCode(err error, code string) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == code
}

// Client is one device talking to its post office.
type Client struct {
	Base   string // API base URL of the device's own post office
	Device *dearpost.Device
	// HTTP sends the requests. New sets one with timeouts for connecting,
	// the TLS handshake and the headers of every answer (DefaultHTTP).
	HTTP *http.Client
	Now  func() time.Time
	// Timeout bounds each request of a check of the device's own address,
	// the answer's headers and body: the history, the heads it needs, and
	// each witness asked with the descriptor that finds it (PROTOCOL.md,
	// section 16.8). When the check's context has a deadline, the history
	// and its heads get at most half of the time left, so that the
	// witnesses have the rest. 0 means kt.RequestTimeout.
	Timeout time.Duration
	// Resolver finds the SRV records of post offices (section 5); nil
	// means net.DefaultResolver.
	Resolver *net.Resolver
	// KT verifies key transparency proofs and keeps what was verified
	// (PROTOCOL.md, section 16). It is created on first use if nil. Its
	// state (pinned domain keys, latest heads, verified versions and open
	// promises) is what protects later lookups, so it must survive
	// restarts: call LoadKT once at start to keep it in a file, or store
	// KT.Export() yourself after every change and KT.Import() it at start.
	KT *kt.Verifier
	// Directory, if set, is the post office directory: listed offices need
	// the listed domain key and cosignatures of a strict majority of their
	// listed witnesses (sections 15 and 16.9). A DirectoryKeeper keeps it
	// up to date; kt.DirectoryOf makes one of a verified directory. It is
	// used when KT.Policy is nil.
	Directory kt.Directory
	// Discover, if set, returns the API base URL of the post office of a
	// domain; it is used to ask witnesses directly (section 16.8). By
	// default the client asks https://<domain>/.well-known/dearpost, or
	// the host of its _dearpost._tcp SRV record, and checks the signed
	// descriptor.
	Discover func(ctx context.Context, domain string) (string, error)

	ktMu   sync.Mutex
	ktPath string

	// The time of the post office's last answer (DearPost-Time, or the Date
	// header without it) and the device's time when it came: to sign
	// requests with the office's time (section 9.2), and to tell a wrong
	// device clock from a post office that hides (section 16.8). In memory
	// only.
	dateMu      sync.Mutex
	officeDate  time.Time
	officeLocal time.Time

	// PendingRegistration holds the exact bytes of a register request
	// sent without an answer yet. RegisterWith sends them again, as they
	// are, until the post office answers (section 9.1). A caller that keeps
	// the device across restarts keeps these bytes with it.
	PendingRegistration []byte

	// PendingChange holds the exact bytes of a change of address sent
	// without an answer yet, in the same way (section 6.8): ChangeAddress
	// sends them again, as they are.
	PendingChange []byte

	// PendingRebind holds the exact bytes of the commit of a rebind sent
	// without an answer yet, in the same way (section 6.7): Rebind sends
	// them again, as they are.
	PendingRebind []byte

	// Waiting holds the letters written on this device before it became
	// active (section 6.5), oldest first, and WaitingUntil the device's
	// active_from as the post office last told it. SendWaiting sends them
	// once the device is active (waiting.go). A caller that keeps the
	// device across restarts keeps them with it.
	Waiting      []WaitingLetter
	WaitingUntil time.Time
	waitMu       sync.Mutex // guards Waiting and WaitingUntil
	waitSend     sync.Mutex // one SendWaiting at a time
}

// New creates a client for a device.
func New(base string, d *dearpost.Device) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Device: d, HTTP: DefaultHTTP(), Now: time.Now}
}

// DefaultHTTP returns an HTTP client that gives up on a post office that
// does not accept a connection within 10 seconds, does not finish the TLS
// handshake within 10 seconds, or sends no answer headers within
// kt.RequestTimeout of the request. Bodies, of envelopes and of streams,
// take as long as their context allows: the client sets no overall
// timeout, which streams cannot have.
func DefaultHTTP() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	t.TLSHandshakeTimeout = 10 * time.Second
	t.ResponseHeaderTimeout = kt.RequestTimeout
	t.ExpectContinueTimeout = time.Second
	t.IdleConnTimeout = 90 * time.Second
	return &http.Client{Transport: t}
}

// timeout returns the bound of one request of a check.
func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return kt.RequestTimeout
}

func (c *Client) do(ctx context.Context, method, path string, in any, out any, signed bool) error {
	return c.doWith(ctx, method, path, in, out, signed, nil)
}

// doWith is do with more request headers.
func (c *Client) doWith(ctx context.Context, method, path string, in any, out any, signed bool, h http.Header) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = dearpost.Marshal(in); err != nil {
			return err
		}
	}
	return c.sendWith(ctx, method, path, body, out, signed, h)
}

// send is do with the body already encoded.
func (c *Client) send(ctx context.Context, method, path string, body []byte, out any, signed bool) error {
	return c.sendWith(ctx, method, path, body, out, signed, nil)
}

// sendWith is send with more request headers.
func (c *Client) sendWith(ctx context.Context, method, path string, body []byte, out any, signed bool, h http.Header) error {
	_, data, err := c.request(ctx, method, path, body, h, signed)
	if raw, ok := out.(*rawAnswer); ok {
		raw.data = data
		out = raw.out
	}
	if err != nil || out == nil {
		return err
	}
	if err := dearpost.Unmarshal(data, out); err != nil {
		// Not what the post office says to this request, such as an empty
		// page of something in front of it: no answer.
		return &noAnswerError{err}
	}
	return nil
}

// maxAnswer bounds an answer read into memory.
const maxAnswer = dearpost.MaxEnvelopeSize + 1<<20

// request sends a request, signed by the device key if signed is true, and
// reads the answer. A non-2xx answer is an *APIError.
func (c *Client) request(ctx context.Context, method, path string, body []byte, header http.Header, signed bool) (*http.Response, []byte, error) {
	var sign func(*http.Request) error
	if signed {
		sign = func(req *http.Request) error {
			return dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.officeNow())
		}
	}
	return c.requestAs(ctx, method, path, body, header, sign)
}

// requestAs is request with the request signed by sign, if not nil. One
// refused only because the device clock was set since the last answer goes
// once more, signed with the time this answer told.
func (c *Client) requestAs(ctx context.Context, method, path string, body []byte, header http.Header, sign func(*http.Request) error) (*http.Response, []byte, error) {
	before, _ := c.clockSkew()
	resp, data, err := c.requestOnce(ctx, method, path, body, header, sign)
	if after, _ := c.clockSkew(); sign != nil && IsCode(err, dearpost.ErrCodeUnauthorized) && (after-before).Abs() > dearpost.MaxClockSkew {
		return c.requestOnce(ctx, method, path, body, header, sign)
	}
	return resp, data, err
}

func (c *Client) requestOnce(ctx context.Context, method, path string, body []byte, header http.Header, sign func(*http.Request) error) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if sign != nil {
		if err := sign(req); err != nil {
			return nil, nil, err
		}
	}
	resp, err := c.HTTP.Do(traceReach(req))
	if err != nil {
		return nil, nil, &noAnswerError{err}
	}
	defer resp.Body.Close()
	noteAnswer(ctx)
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return resp, nil, &noAnswerError{err}
	}
	d, err := http.ParseTime(resp.Header.Get("Date"))
	if s, terr := strconv.ParseInt(resp.Header.Get(dearpost.HeaderTime), 10, 64); terr == nil {
		d, err = time.Unix(s, 0), nil // Date may be that of a proxy
	}
	if err == nil {
		c.dateMu.Lock()
		c.officeDate, c.officeLocal = d, c.Now()
		c.dateMu.Unlock()
	}
	if resp.StatusCode/100 != 2 {
		return resp, data, apiError(resp, data)
	}
	return resp, data, nil
}

func apiError(resp *http.Response, data []byte) *APIError {
	e := &APIError{Status: resp.StatusCode}
	var er dearpost.ErrorResponse
	if dearpost.Unmarshal(data, &er) == nil {
		e.Code, e.Message, e.Move, e.Record, e.KTProof = er.Error, er.Message, er.Move, er.Record, er.KTProof
		if er.Time != 0 {
			e.Time = time.Unix(int64(er.Time), 0)
		}
		if er.ActiveFrom != 0 {
			e.ActiveFrom = time.Unix(int64(er.ActiveFrom), 0)
		}
		if er.Until != 0 {
			e.Until = time.Unix(int64(er.Until), 0)
		}
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
		e.RetryAfter = time.Duration(s) * time.Second
	}
	return e
}

// ErrClockSkew means the device clock differs from the post office's by
// more than dearpost.MaxClockSkew: proofs cannot be checked until the device
// clock is set right.
var ErrClockSkew = errors.New("dearpost: the device clock differs from the post office's: check the device clock")

// clockSkew returns how far the device clock is ahead of the post office's
// by the time of its last answer, and whether there was one.
func (c *Client) clockSkew() (time.Duration, bool) {
	c.dateMu.Lock()
	defer c.dateMu.Unlock()
	if c.officeDate.IsZero() {
		return 0, false
	}
	return c.officeLocal.Sub(c.officeDate), true
}

// clockWrong reports whether the last answer of the post office shows the
// device clock off by more than dearpost.MaxClockSkew. The Date header has a
// resolution of one second, less than the margin.
func (c *Client) clockWrong() bool {
	d, ok := c.clockSkew()
	return ok && (d > dearpost.MaxClockSkew || d < -dearpost.MaxClockSkew)
}

// Register creates the device's address with a first batch of prekeys on a
// post office with open registration. Attested registration uses
// RegisterWith.
func (c *Client) Register(ctx context.Context, prekeys int) (dearpost.AddressRecord, error) {
	return c.RegisterWith(ctx, RegisterOptions{Prekeys: prekeys})
}

// Lookup returns the verified record of an address. The record is
// checked against the key transparency log of its domain (section 16.7).
// Acceptances the client holds from that address (section 13.2) go with
// the request, so a lookup of a correspondent is answered while lookups of
// strangers wait.
//
// If the person left the address and shows where they went, the error is
// an *APIError with the code address-moved, whose Record and Move are
// verified: Follow goes on from there.
func (c *Client) Lookup(ctx context.Context, address string, acceptances ...dearpost.Acceptance) (dearpost.AddressRecord, error) {
	return askAgainIfOutdated(c, address, func() (dearpost.AddressRecord, error) { return c.lookup(ctx, address, acceptances) })
}

func (c *Client) lookup(ctx context.Context, address string, acceptances []dearpost.Acceptance) (dearpost.AddressRecord, error) {
	var out dearpost.LookupResponse
	raw := &rawAnswer{out: &out}
	path := "/v0/address/" + url.PathEscape(address) + c.ktSince(address)
	var err error
	if len(acceptances) == 0 {
		err = c.do(ctx, http.MethodGet, path, nil, raw, true)
	} else {
		err = c.do(ctx, http.MethodPost, path, dearpost.LookupRequest{Acceptances: acceptances}, raw, true)
	}
	if err != nil {
		return out.Record, c.checkGone(address, raw.data, err)
	}
	if err := c.checkRecord(address, raw.data, &out.Record, out.KTProof); err != nil {
		return out.Record, err
	}
	return out.Record, nil
}

// LookupOwn fetches the record of the device's own address with a lookup
// signed by the identity key instead of a device key (PROTOCOL.md,
// section 9.3): the way back for a person who lost every device and kept
// only the identity key, as in the recovery code. The device need not be
// in the record: it joins it afterwards with UpdateRecord, and becomes
// active 24 hours later unless a device of the record confirms it
// (section 6.5). The record is checked as Lookup checks it, and its
// identity key must be the device's, or, while a rebind to another
// identity is on hold, the identity key the rebind replaces: the record
// then carries the rebind, which CancelRebindOwn cancels (section 6.7).
//
// The post office answers 401 unauthorized when the identity key is not
// the one of the address, and also when the address does not exist
// there, so that the answer tells nobody else whether it does.
func (c *Client) LookupOwn(ctx context.Context) (dearpost.AddressRecord, error) {
	return askAgainIfOutdated(c, c.Device.Address, func() (dearpost.AddressRecord, error) { return c.lookupOwn(ctx) })
}

func (c *Client) lookupOwn(ctx context.Context) (dearpost.AddressRecord, error) {
	var out dearpost.LookupResponse
	identity := c.Device.Identity
	if identity == nil {
		return out.Record, errors.New("dearpost: the device has no identity key")
	}
	address := c.Device.Address
	path := "/v0/address/" + url.PathEscape(address) + c.ktSince(address)
	_, data, err := c.requestAs(ctx, http.MethodGet, path, nil, nil, c.signAsIdentity(nil))
	if err != nil {
		return out.Record, c.checkMoved(address, data, err)
	}
	if err := dearpost.Unmarshal(data, &out); err != nil {
		return out.Record, err
	}
	if err := c.checkRecord(address, data, &out.Record, out.KTProof); err != nil {
		return out.Record, err
	}
	if !out.Record.IdentityKey.Equal(identity.Public()) &&
		(out.Record.Rebind == nil || !out.Record.Rebind.Previous.IdentityKey.Equal(identity.Public())) {
		return out.Record, errors.New("dearpost: the post office answered with the record of another identity")
	}
	return out.Record, nil
}

// signAsIdentity returns a signer of requests by the identity key of the
// device's address (PROTOCOL.md, section 9.2).
func (c *Client) signAsIdentity(body []byte) func(*http.Request) error {
	return func(req *http.Request) error {
		return dearpost.SignRequest(req, body, dearpost.HeaderIdentity, c.Device.Address, c.Device.Identity, c.officeNow())
	}
}

// Claim takes one prekey per active device of an address, with the
// record checked like Lookup does. Acceptances the client holds from that
// address go with the claim (section 13.5).
func (c *Client) Claim(ctx context.Context, address string, acceptances ...dearpost.Acceptance) (dearpost.PrekeyBundle, error) {
	return askAgainIfOutdated(c, address, func() (dearpost.PrekeyBundle, error) { return c.claim(ctx, address, acceptances) })
}

func (c *Client) claim(ctx context.Context, address string, acceptances []dearpost.Acceptance) (dearpost.PrekeyBundle, error) {
	var out dearpost.PrekeyBundle
	raw := &rawAnswer{out: &out}
	var body any
	if len(acceptances) > 0 {
		body = dearpost.ClaimRequest{Acceptances: acceptances}
	}
	if err := c.do(ctx, http.MethodPost, "/v0/address/"+url.PathEscape(address)+"/prekeys"+c.ktSince(address), body, raw, true); err != nil {
		return out, c.checkGone(address, raw.data, err)
	}
	return out, c.checkRecord(address, raw.data, &out.Record, out.KTProof)
}

// SendOptions are optional parts of a letter.
type SendOptions struct {
	Photos      []dearpost.Photo
	InviteToken []byte
	// Name is the writer's own name for this address, as the person typed
	// it (section 7.1.1). Send prepares it with dearpost.CleanWriterName;
	// empty: the letter carries no name.
	Name string
	// Format is the formatting of the body (section 7.1.2). Send checks it
	// with dearpost.CheckFormat before it looks anything up.
	Format dearpost.Format
	// ExpectedIdentity, if set, must match the recipient's identity key
	// (from a remembered contact, an invitation or a QR code).
	ExpectedIdentity *dearpost.HybridPublicKey
	// Acceptances are those this sender holds from the recipient, kept
	// from the recipient's letters with OpenLetter or
	// dearpost.KeepAcceptances (section 13.2). With a valid one the letter
	// is a reply, not a first letter.
	Acceptances []dearpost.Acceptance
}

// OpenLetter opens a letter from the inbox and merges its acceptances into
// held, those the client keeps for the letter's signer (section 13.2). A
// letter that reached the recipient's post office before its sender device
// was active gives dearpost.ErrSentBeforeActive: the app discards it
// silently (section 7.3).
// known are other addresses the client knows for the signer, as after a
// change (section 6.8): what is held from them is kept too. If
// the post offices name another sender or recipient than the signed
// letter, it returns the letter with held unchanged and
// dearpost.ErrForgedSender: unless MovedSender finds that the person
// changed the address meanwhile, the client shows the letter as forged and
// never answers it with those acceptances.
func (c *Client) OpenLetter(item dearpost.InboxItem, held []dearpost.Acceptance, known ...string) (dearpost.SignedLetter, []dearpost.Acceptance, error) {
	if item.Envelope == nil {
		return dearpost.SignedLetter{}, held, errors.New("client: not a letter")
	}
	sl, err := c.Device.Open(*item.Envelope)
	if err != nil {
		return dearpost.SignedLetter{}, held, err
	}
	// A letter that left a device of its sender before the device was
	// active is discarded like any letter that fails a check (section 7.3).
	if err := dearpost.CheckSentWhileActive(sl.SenderCert, item.Accepted, c.Now()); err != nil {
		return dearpost.SignedLetter{}, held, err
	}
	signers := []string{sl.Letter.From}
	for _, a := range known {
		if a != sl.Letter.From {
			signers = append(signers, a)
		}
	}
	kept, err := dearpost.KeepAcceptancesOf(held, item.Acceptances, signers, c.Device.Addresses(), c.officeNow())
	return sl, kept, err
}

// KeyChangedError means the recipient's address is bound to another
// identity key than the one the letter is meant for, as after a rebind
// (PROTOCOL.md, section 6.7). Send does not seal the letter to the new key:
// the app shows the change and asks the user; if the user agrees, it sends
// again with ExpectedIdentity set to the new key, otherwise the letter
// goes to Returned.
type KeyChangedError struct {
	Record dearpost.AddressRecord // the record now served for the address
}

func (e *KeyChangedError) Error() string {
	return "dearpost: the identity key of " + e.Record.Address + " changed"
}

// staleRetry is how long Send asks the app to wait after the recipient's
// post office refused a letter sealed again for its current devices.
const staleRetry = 15 * time.Minute

// ServiceAddress returns the address that answers for a service address
// (section 5.4), such as abuse@ at a post office's own domain, and false if
// there is none: the address is ordinary email. lookupErr is the
// no-such-address error with which Lookup or Claim of the address answered,
// after they checked its proof; with any other error there is nothing to
// follow. The descriptor read is the one in that proof.
func (c *Client) ServiceAddress(ctx context.Context, address string, lookupErr error) (string, bool, error) {
	var ae *APIError
	if !dearpost.IsServiceName(address) || !errors.As(lookupErr, &ae) || ae.Code != dearpost.ErrCodeNoSuchAddress {
		return "", false, nil
	}
	if ae.KTProof == nil {
		return "", false, errors.Join(ErrKTDown, kt.ErrNoProof)
	}
	to, ok := ae.KTProof.Descriptor.ServiceAddressOf(address)
	return to, ok, nil
}

// Send seals a letter for an address and hands it to the post office. A
// letter to a service address goes to the address that answers for it
// (section 5.4).
// It returns the envelope so the caller can keep its hidden "in transit" copy.
//
// If the recipient's post office answers stale-record (the letter is
// sealed only for devices that are no longer active), Send claims prekeys
// again and seals the letter again at once, but only for the same
// identity key: a changed identity key gives a *KeyChangedError. If the
// letter sealed again is refused the same way, Send returns that
// stale-record error with RetryAfter set: the app treats it like 503,
// keeps the letter in transit and sends it again later. Deliver does that
// for a letter the app keeps, and says when it goes to Returned instead.
//
// If the recipient left the address and shows where they went, Send
// follows (Follow), to the same identity key only, and seals the letter
// for the new address: the envelope's To tells the caller that the
// contact has another address now (section 6.8).
//
// 410 address-closed means the address is closed: the app moves the
// letter to Returned with reason closed and never offers to send it as
// ordinary email without the downgrade warning (section 5.3). The closure
// is not final: the domain may pass back, so the next letter to the
// address looks it up again.
func (c *Client) Send(ctx context.Context, to, body string, opt SendOptions) (dearpost.Envelope, error) {
	to, err := dearpost.NormalizeAddress(to)
	if err != nil {
		return dearpost.Envelope{}, err
	}
	name, ok := dearpost.CleanWriterName(opt.Name)
	if !ok {
		return dearpost.Envelope{}, dearpost.ErrInvalidWriterName
	}
	if err := dearpost.CheckFormat(body, opt.Format); err != nil {
		return dearpost.Envelope{}, err
	}
	letter := dearpost.Letter{
		Type:        dearpost.LetterTypeLetter,
		From:        c.Device.Address,
		Name:        name,
		To:          to,
		Written:     uint64(c.Now().Unix()) / 60 * 60,
		Body:        body,
		Photos:      opt.Photos,
		Format:      opt.Format,
		InviteToken: opt.InviteToken,
	}
	return c.sendOrWait(ctx, letter, opt)
}

// sendLetter is Send for a letter written already. It keeps nothing: an app
// keeps a Transit and hands it to Deliver.
func (c *Client) sendLetter(ctx context.Context, letter dearpost.Letter, opt SendOptions) (dearpost.Envelope, error) {
	t := Transit{Letter: letter, Identity: opt.ExpectedIdentity, Acceptances: opt.Acceptances}
	err := c.try(ctx, &t, func() error { return nil })
	if t.Envelope == nil {
		return dearpost.Envelope{}, err
	}
	return *t.Envelope, err
}

// seal claims the recipient's prekeys, with the acceptances the sender
// holds from the recipient, and seals the letter for them. If identity is
// set, the recipient's identity key must be that one. It returns the
// identity key the letter is sealed for.
func (c *Client) seal(ctx context.Context, letter dearpost.Letter, identity *dearpost.HybridPublicKey, acceptances []dearpost.Acceptance) (dearpost.Envelope, dearpost.HybridPublicKey, error) {
	b, err := c.Claim(ctx, letter.To, acceptances...)
	if err != nil {
		return dearpost.Envelope{}, dearpost.HybridPublicKey{}, err
	}
	if b.Record.Address != letter.To {
		return dearpost.Envelope{}, dearpost.HybridPublicKey{}, errors.New("dearpost: bundle for another address")
	}
	if identity != nil && !b.Record.IdentityKey.Equal(*identity) {
		return dearpost.Envelope{}, dearpost.HybridPublicKey{}, &KeyChangedError{Record: b.Record}
	}
	// A letter written before a change of address comes from the address the
	// person has now, the one its certificate vouches for (section 6.8).
	cert := c.Device.Certificate()
	letter.From = cert.Address
	_, toDomain := dearpost.SplitAddress(letter.To)
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     letter,
		SenderCert: cert,
		SenderKey:  c.Device.Key,
		Recipient:  b.Record,
		Prekeys:    b.Prekeys,
		SeenHeads:  c.seenHeads(toDomain),
		Now:        c.Now(),
	})
	return env, b.Record.IdentityKey, err
}

// Post hands a sealed envelope to the post office in one request, with
// the acceptances the sender holds from the recipient (section 9.5). A
// retry after a lost answer posts the same envelope again: the post office
// knows it by its sender and body hash and accepts it at once (PROTOCOL.md,
// section 8.2). Large envelopes, and any envelope on a poor link, go
// better with Upload.
func (c *Client) Post(ctx context.Context, env dearpost.Envelope, acceptances ...dearpost.Acceptance) error {
	meta, err := dearpost.PostMeta{Acceptances: acceptances}.Header()
	if err != nil {
		return err
	}
	var h http.Header
	if meta != "" {
		h = http.Header{dearpost.HeaderMeta: {meta}}
	}
	body, err := dearpost.Marshal(env)
	if err != nil {
		return err
	}
	resp, _, err := c.request(ctx, http.MethodPost, "/v0/envelopes", body, h, true)
	if err == nil && resp.StatusCode != http.StatusAccepted {
		err = apiError(resp, nil) // only 202 says that the letter was accepted
	}
	return c.checkNoOffice(env.To, err)
}

// Inbox returns the first page of items waiting for this device.
func (c *Client) Inbox(ctx context.Context) ([]dearpost.InboxItem, error) {
	items, _, err := c.InboxPage(ctx)
	return items, err
}

// InboxPage returns one page of items waiting for this device and whether
// more wait after it. The next page comes after this one is acknowledged.
// Envelopes listed without their body are fetched (FetchEnvelope), and the
// page fails if one of them does not come: ReadInbox leaves it and goes on.
func (c *Client) InboxPage(ctx context.Context) ([]dearpost.InboxItem, bool, error) {
	out, err := c.inboxPage(ctx)
	if err != nil {
		return nil, false, err
	}
	for i := range out.Items {
		if err := c.fill(ctx, &out.Items[i]); err != nil {
			return nil, false, err
		}
	}
	return out.Items, out.More, nil
}

// inboxPage is InboxPage without fetching what is listed.
func (c *Client) inboxPage(ctx context.Context) (dearpost.InboxResponse, error) {
	var out dearpost.InboxResponse
	return out, c.do(ctx, http.MethodGet, "/v0/inbox", nil, &out, true)
}

// ErrInboxStuck means a whole page of the inbox holds nothing the device
// takes, so what waits behind it cannot be read now.
var ErrInboxStuck = errors.New("client: the inbox holds a page of items this device leaves")

// ReadInbox reads the inbox to the end: up to the last page, the one
// without more. take stores an item, in the order the post office took
// them, and says whether to acknowledge it; an item it leaves, such as an
// envelope for the owner's other devices, comes again next time. Items of
// a kind this version does not know are left without asking take, and so
// are envelopes that cannot be downloaded now; neither they nor those take
// leaves keep the items behind them, or the end, from being reached
// (section 9.6). A listed envelope is fetched just before take gets it.
//
// A return without an error is the full read that section 8.4 asks for
// before a letter that may have arrived is sealed anew, and before the
// hidden copy of an accepted one goes, if take acted on every return.
func (c *Client) ReadInbox(ctx context.Context, take func(dearpost.InboxItem) (bool, error)) error {
	left := map[string]bool{}
	for {
		page, err := c.inboxPage(ctx)
		if err != nil {
			return err
		}
		var done []dearpost.Ack
		for _, it := range page.Items {
			id := it.Kind + string(it.ID())
			switch it.Kind {
			case dearpost.ItemEnvelope, dearpost.ItemReturn, dearpost.ItemRebind, dearpost.ItemDomain, dearpost.ItemAddress, dearpost.ItemDevice:
			default:
				continue
			}
			if left[id] {
				continue // asked before in this read
			}
			ok := false
			err := c.fill(ctx, &it)
			var none *noAnswerError
			switch {
			case err == nil:
				ok, err = take(it)
			case ctx.Err() == nil && !errors.As(err, &none):
				err = nil // only this envelope does not come
			}
			if err != nil {
				return errors.Join(err, c.ack(ctx, done))
			}
			if ok {
				done = append(done, dearpost.Ack{Kind: it.Kind, ID: it.ID()})
			} else {
				left[id] = true
			}
		}
		if err := c.ack(ctx, done); err != nil {
			return err
		}
		if !page.More {
			return nil
		}
		if len(done) == 0 {
			return ErrInboxStuck
		}
	}
}

func (c *Client) ack(ctx context.Context, acks []dearpost.Ack) error {
	if len(acks) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPost, "/v0/inbox/ack", dearpost.AckRequest{Acks: acks}, nil, true)
}

// fill fetches the body of an envelope listed without it.
func (c *Client) fill(ctx context.Context, it *dearpost.InboxItem) error {
	if !it.Listed() {
		return nil
	}
	env, err := c.FetchEnvelope(ctx, it.ID(), it.Size)
	if err != nil {
		return err
	}
	it.Envelope = &env
	return nil
}

// FetchAttempts bounds how often FetchEnvelope and an Upload pick up a
// broken transfer in a row before giving up.
const FetchAttempts = 8

// retryBase is about how long a transfer waits after its first failure.
var retryBase = 250 * time.Millisecond

// FetchEnvelope downloads an envelope that an inbox page or the stream
// listed by id and size (GET /v0/items, section 9.6). A broken transfer
// resumes where it stopped.
func (c *Client) FetchEnvelope(ctx context.Context, id []byte, size uint64) (dearpost.Envelope, error) {
	if size == 0 || size > dearpost.MaxEnvelopeSize {
		return dearpost.Envelope{}, fmt.Errorf("dearpost: listed envelope of %d bytes", size)
	}
	buf := make([]byte, 0, size)
	path := "/v0/items/" + dearpost.ItemEnvelope + "/" + dearpost.B64(id)
	for failures := 0; uint64(len(buf)) < size; {
		had := len(buf)
		var err error
		buf, err = c.fetchFrom(ctx, path, buf)
		var api *APIError
		switch {
		case err == nil || len(buf) > had:
			failures = 0 // progress
		case errors.As(err, &api), ctx.Err() != nil:
			return dearpost.Envelope{}, err
		default:
			if failures++; failures >= FetchAttempts {
				return dearpost.Envelope{}, err
			}
			if err := pause(ctx, failures, 0); err != nil {
				return dearpost.Envelope{}, err
			}
		}
	}
	env, err := dearpost.ParseEnvelope(buf)
	if err != nil {
		return env, err
	}
	if !bytes.Equal(env.EnvelopeID, id) {
		return env, errors.New("dearpost: fetched another envelope")
	}
	return env, nil
}

// fetchFrom asks for the bytes of an item after those in buf and appends
// what arrives, up to the capacity of buf.
func (c *Client) fetchFrom(ctx context.Context, path string, buf []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return buf, err
	}
	if len(buf) > 0 {
		req.Header.Set("Range", "bytes="+strconv.Itoa(len(buf))+"-")
	}
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.officeNow()); err != nil {
		return buf, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return buf, &noAnswerError{err}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK && len(buf) == 0:
	case resp.StatusCode == http.StatusPartialContent:
		var from, to, total int
		if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-%d/%d", &from, &to, &total); err != nil || from != len(buf) || total != cap(buf) {
			return buf, fmt.Errorf("dearpost: unexpected Content-Range %q", resp.Header.Get("Content-Range"))
		}
	case resp.StatusCode/100 != 2:
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return buf, apiError(resp, data)
	default:
		return buf, fmt.Errorf("dearpost: unexpected status %d for a range", resp.StatusCode)
	}
	for len(buf) < cap(buf) {
		n, err := resp.Body.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return buf, &noAnswerError{err}
		}
	}
	if len(buf) < cap(buf) {
		return buf, &noAnswerError{io.ErrUnexpectedEOF}
	}
	return buf, nil
}

// UploadOptions tune Upload.
type UploadOptions struct {
	// Chunk is the most bytes one request carries, rounded down to a
	// multiple of dearpost.UploadChunk; default 1 MiB. Smaller chunks
	// lose less to a broken connection.
	Chunk int
	// Acceptances are those the sender holds from the recipient, as for
	// Post (section 9.5): they go with POST /v0/uploads.
	Acceptances []dearpost.Acceptance
}

// Upload is a resumable upload of one envelope (POST /v0/uploads, section
// 9.5). Run sends what the post office does not have yet; after an error
// it may be called again and continues the same upload.
type Upload struct {
	c      *Client
	to     string
	data   []byte
	chunk  int
	status dearpost.UploadStatus
}

// StartUpload reserves room for an envelope at the post office.
func (c *Client) StartUpload(ctx context.Context, env dearpost.Envelope, opt UploadOptions) (*Upload, error) {
	data, err := dearpost.Marshal(env)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	chunk := opt.Chunk / dearpost.UploadChunk * dearpost.UploadChunk
	if chunk <= 0 {
		chunk = 1 << 20
	}
	meta, err := dearpost.PostMeta{Acceptances: opt.Acceptances}.Header()
	if err != nil {
		return nil, err
	}
	var h http.Header
	if meta != "" {
		h = http.Header{dearpost.HeaderMeta: {meta}}
	}
	u := &Upload{c: c, to: env.To, data: data, chunk: chunk}
	err = c.doWith(ctx, http.MethodPost, "/v0/uploads", dearpost.UploadRequest{
		Size: uint64(len(data)), SHA256: sum[:], EnvelopeID: env.EnvelopeID, To: env.To,
	}, &u.status, true, h)
	if err != nil {
		return nil, c.checkNoOffice(env.To, err)
	}
	return u, nil
}

// Status is what the post office last said about the upload.
func (u *Upload) Status() dearpost.UploadStatus { return u.status }

// Run sends the rest of the envelope and returns nil once the post office
// accepted it, as Post does. A broken connection is picked up where the
// post office stopped, up to FetchAttempts times in a row without getting
// further, each after a longer wait, and so is a part the post office found
// too slow (408 slow-upload) or did not take (409 conflict); any other
// answer of the post office ends Run with an *APIError.
func (u *Upload) Run(ctx context.Context) error {
	return u.c.checkNoOffice(u.to, u.run(ctx))
}

func (u *Upload) run(ctx context.Context) error {
	if u.status.Done {
		return nil
	}
	path := "/v0/uploads/" + dearpost.B64(u.status.UploadID)
	failures := 0
	// again waits for the next try after one that got nothing further, or
	// returns why there is none.
	again := func(err error, least time.Duration) error {
		if failures++; failures >= FetchAttempts {
			return err
		}
		return pause(ctx, failures, least)
	}
	for {
		off := u.status.Offset
		if off > uint64(len(u.data)) {
			return errors.New("dearpost: the post office holds more than the envelope")
		}
		end := min(off+uint64(u.chunk), uint64(len(u.data)))
		resp, data, err := u.c.request(ctx, http.MethodPut, path+"/"+strconv.FormatUint(off, 10), u.data[off:end], nil, true)
		var api *APIError
		var least time.Duration
		switch {
		case err == nil && resp.StatusCode == http.StatusAccepted:
			u.status.Done = true
			return nil
		case err == nil:
			if err := dearpost.Unmarshal(data, &u.status); err != nil {
				return &noAnswerError{err}
			}
			if u.status.Done {
				return nil // accepted before; only an answer was lost
			}
			if u.status.Offset > off {
				failures = 0
				continue
			}
			err = errors.New("dearpost: the post office takes no more of the envelope")
		case errors.As(err, &api) && api.Status == http.StatusConflict && api.Code == dearpost.ErrCodeConflict:
			// Another offset than ours, or a broken request still holds
			// the upload: wait as asked, then ask where it stands.
			least = min(api.RetryAfter, time.Minute)
		case errors.As(err, &api) && api.Status == http.StatusRequestTimeout && api.Code == dearpost.ErrCodeSlowUpload,
			!errors.As(err, &api) && ctx.Err() == nil:
			// The part came too slowly, or the connection broke: ask
			// where the upload stands and go on from there.
		default:
			return err
		}
		if err := again(err, least); err != nil {
			return err
		}
		var st dearpost.UploadStatus
		if err := u.c.do(ctx, http.MethodGet, path, nil, &st, true); err != nil {
			if errors.As(err, &api) || ctx.Err() != nil {
				return err
			}
			if err := again(err, 0); err != nil {
				return err
			}
			continue
		}
		if st.Offset > u.status.Offset {
			failures = 0 // the broken request still got bytes through
		}
		u.status = st
		if st.Done {
			return nil // the answer to the last part was lost
		}
	}
}

// pause waits before the try after n failures in a row, at least for
// least: longer each time and with jitter, so that the devices a broken
// post office left do not all come back at once (section 9.2).
func pause(ctx context.Context, n int, least time.Duration) error {
	d := min(retryBase<<(n-1), time.Minute)
	t := time.NewTimer(max(least, d/2+rand.N(d)))
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Cancel drops the upload and the room it holds.
func (u *Upload) Cancel(ctx context.Context) error {
	return u.c.do(ctx, http.MethodDelete, "/v0/uploads/"+dearpost.B64(u.status.UploadID), nil, nil, true)
}

// SendUpload is Upload for one call: it starts the upload and runs it.
func (c *Client) SendUpload(ctx context.Context, env dearpost.Envelope, opt UploadOptions) error {
	u, err := c.StartUpload(ctx, env, opt)
	if err != nil {
		return err
	}
	return u.Run(ctx)
}

// Ack acknowledges stored items.
func (c *Client) Ack(ctx context.Context, items ...dearpost.InboxItem) error {
	acks := make([]dearpost.Ack, len(items))
	for i, it := range items {
		acks[i] = dearpost.Ack{Kind: it.Kind, ID: it.ID()}
	}
	return c.ack(ctx, acks)
}

// UploadPrekeys adds one-time prekeys and, optionally, a new last-resort one.
func (c *Client) UploadPrekeys(ctx context.Context, n int, lastResort bool) (int, error) {
	keys, err := c.Device.MakePrekeys(n, lastResort, c.officeNow())
	if err != nil {
		return 0, err
	}
	var out dearpost.PrekeysStatus
	err = c.do(ctx, http.MethodPost, dearpost.PathPrekeys, dearpost.PrekeysUpload{Prekeys: keys}, &out, true)
	c.settleUpload(keys, out, err)
	return out.OneTimeLeft, err
}

// UpdateRecord uploads a new signed address record and checks the pending
// binding the post office answers with.
func (c *Client) UpdateRecord(ctx context.Context, rec dearpost.AddressRecord) error {
	var out dearpost.LookupResponse
	raw := &rawAnswer{out: &out}
	if err := c.do(ctx, http.MethodPut, "/v0/address-record"+c.ktSince(rec.Address), rec, raw, true); err != nil {
		return err
	}
	if err := sameRecord(raw.data, rec); err != nil {
		return err
	}
	if _, err := c.verifyLookup(rec.Address, &out.Record, out.KTProof); err != nil {
		return err
	}
	// The device's own change: its history check verifies it without
	// reporting it back (section 16.8).
	c.verifier().RecordUpload(rec.Address, rec)
	return c.saveKT()
}

// OfficeKeys fetches and verifies the descriptor of the device's own domain
// and returns the keys that may have signed its old email (section 12.5):
// its domain key and, after a change that the key before it signed, that
// key.
func (c *Client) OfficeKeys(ctx context.Context) ([]dearpost.HybridPublicKey, error) {
	_, domain := dearpost.SplitAddress(c.Device.Address)
	var d dearpost.OfficeDescriptor
	if err := c.do(ctx, http.MethodGet, "/.well-known/dearpost?domain="+url.QueryEscape(domain), nil, &d, false); err != nil {
		return nil, err
	}
	if d.Domain != domain {
		return nil, errors.New("dearpost: descriptor for another domain")
	}
	if err := d.Verify(c.Now()); err != nil {
		return nil, err
	}
	keys := []dearpost.HybridPublicKey{d.DomainKey}
	if kc := d.KeyChange; kc != nil && kc.Verify(d.DomainKey) == nil {
		keys = append(keys, kc.Previous)
	}
	return keys, nil
}

// Settings returns the address settings in force and whether this post
// office receives old email for the address (section 9.9). When the owner
// never stored settings, the defaults are returned with Version 0.
func (c *Client) Settings(ctx context.Context) (dearpost.AddressSettings, dearpost.SettingsResponse, error) {
	var out dearpost.SettingsResponse
	if err := c.do(ctx, http.MethodGet, "/v0/settings", nil, &out, true); err != nil {
		return dearpost.AddressSettings{}, out, err
	}
	if out.Settings == nil {
		return dearpost.DefaultSettings(c.Device.Address), out, nil
	}
	rec, err := c.Lookup(ctx, c.Device.Address)
	if err != nil {
		return dearpost.AddressSettings{}, out, err
	}
	if err := out.Settings.VerifyServed(rec); err != nil {
		return dearpost.AddressSettings{}, out, err
	}
	return *out.Settings, out, nil
}

// PutSettings signs and stores new settings. version is the current
// version plus one (1 for the first settings).
func (c *Client) PutSettings(ctx context.Context, oldEmail bool, language string, version uint64) (dearpost.AddressSettings, error) {
	s := dearpost.AddressSettings{Address: c.Device.Address, Version: version, OldEmail: oldEmail, Language: language}
	if err := s.Sign(c.Device.ID, c.Device.Key); err != nil {
		return s, err
	}
	return s, c.do(ctx, http.MethodPut, "/v0/settings", s, nil, true)
}

// Report reports a letter from Requests as unwanted (section 9.8).
// reportTag is the tag of the inbox item that carried the envelope.
func (c *Client) Report(ctx context.Context, sender string, envelopeID, reportTag []byte, reason string) error {
	r := dearpost.Report{Sender: sender, EnvelopeID: envelopeID, Reason: reason, ReportTag: reportTag}
	if err := r.CheckShape(); err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/v0/reports", r, nil, true)
}

// Block stops letters from a sender.
func (c *Client) Block(ctx context.Context, sender string) error {
	return c.do(ctx, http.MethodPost, "/v0/blocks", dearpost.BlockRequest{Address: sender}, nil, true)
}

// PublishMove leaves a pointer from the device's closed address to the
// address its owner moved to, so senders who look the closed address up
// find the new one (sections 5.3 and 6.8). The post office takes it only
// for an address that is closed, and only for MovePointerWindow after the
// closure. The device must hold the identity key.
func (c *Client) PublishMove(ctx context.Context, to string) error {
	if c.Device.Identity == nil {
		return errors.New("dearpost: the device does not hold the identity key")
	}
	to, err := dearpost.NormalizeAddress(to)
	if err != nil {
		return err
	}
	m, err := dearpost.NewMovePointer(c.Device.Identity, c.Device.Address, to, c.officeNow())
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, dearpost.PathMove, dearpost.MoveRequest{Move: m, Show: true}, nil, true)
}

// Stream is an open WebSocket to the post office.
type Stream struct {
	conn *websocket.Conn
	c    *Client
}

// OpenStream opens GET /v0/stream.
func (c *Client) OpenStream(ctx context.Context) (*Stream, error) {
	req, _ := http.NewRequest(http.MethodGet, c.Base+"/v0/stream", nil)
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.officeNow()); err != nil {
		return nil, err
	}
	u := c.Base + "/v0/stream"
	conn, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: c.HTTP, HTTPHeader: req.Header,
		Subprotocols: []string{dearpost.StreamFragments}})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(max(dearpost.MaxInlineItem, 1<<20) + 64<<10) // section 9.6
	return &Stream{conn: conn, c: c}, nil
}

// Next waits for the next message from the post office. An envelope
// listed without its body is fetched (FetchEnvelope). The caller skips
// messages of a type it does not know (section 9.6).
func (s *Stream) Next(ctx context.Context) (dearpost.StreamMessage, error) {
	var m dearpost.StreamMessage
	_, data, err := s.conn.Read(ctx)
	if err != nil {
		return m, err
	}
	if err := dearpost.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if m.Item != nil {
		err = s.c.fill(ctx, m.Item)
	}
	return m, err
}

// Ack acknowledges an item received on the stream.
func (s *Stream) Ack(ctx context.Context, it dearpost.InboxItem) error {
	m := dearpost.StreamMessage{T: dearpost.StreamAck, Ack: &dearpost.Ack{Kind: it.Kind, ID: it.ID()}}
	return s.conn.Write(ctx, websocket.MessageBinary, dearpost.MustMarshal(m))
}

// Close closes the stream.
func (s *Stream) Close() error { return s.conn.Close(websocket.StatusNormalClosure, "") }
