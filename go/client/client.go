// Package client is a minimal DearPost client: it talks to the device's own
// post office and seals and opens letters. Apps use their own clients; this
// one serves tests, tools and conformance checks.
package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/protocol/go/dearpost"
)

// APIError is a non-2xx answer from the post office.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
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
	HTTP   *http.Client
	Now    func() time.Time
}

// New creates a client for a device.
func New(base string, d *dearpost.Device) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Device: d, HTTP: http.DefaultClient, Now: time.Now}
}

func (c *Client) do(ctx context.Context, method, path string, in any, out any, signed bool) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = dearpost.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if signed {
		if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
			return err
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, dearpost.MaxEnvelopeSize+1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &APIError{Status: resp.StatusCode}
		var er dearpost.ErrorResponse
		if dearpost.Unmarshal(data, &er) == nil {
			e.Code, e.Message = er.Error, er.Message
		}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		return e
	}
	if out != nil && len(data) > 0 {
		return dearpost.Unmarshal(data, out)
	}
	return nil
}

// Register creates the device's address with a first batch of prekeys.
func (c *Client) Register(ctx context.Context, prekeys int) (dearpost.AddressRecord, error) {
	rec, err := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
	if err != nil {
		return rec, err
	}
	keys, err := c.Device.MakePrekeys(prekeys, true, c.Now())
	if err != nil {
		return rec, err
	}
	var out dearpost.LookupResponse
	err = c.do(ctx, http.MethodPost, "/v0/register", dearpost.RegisterRequest{Record: rec, Prekeys: keys, Attestation: dearpost.Attestation{Kind: "none"}}, &out, false)
	return out.Record, err
}

// Lookup returns the verified record of an address.
func (c *Client) Lookup(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	var out dearpost.LookupResponse
	if err := c.do(ctx, http.MethodGet, "/v0/address/"+url.PathEscape(address), nil, &out, true); err != nil {
		return out.Record, err
	}
	if err := out.Record.Verify(); err != nil {
		return out.Record, err
	}
	if out.Record.Address != address {
		return out.Record, errors.New("dearpost: record for another address")
	}
	return out.Record, nil
}

// Claim takes one prekey per active device of an address.
func (c *Client) Claim(ctx context.Context, address string) (dearpost.PrekeyBundle, error) {
	var out dearpost.PrekeyBundle
	err := c.do(ctx, http.MethodPost, "/v0/address/"+url.PathEscape(address)+"/prekeys", nil, &out, true)
	return out, err
}

// SendOptions are optional parts of a letter.
type SendOptions struct {
	Photos      []dearpost.Photo
	InviteToken []byte
	// ExpectedIdentity, if set, must match the recipient's identity key
	// (from a remembered contact, an invitation or a QR code).
	ExpectedIdentity *dearpost.HybridPublicKey
}

// Send seals a letter for an address and hands it to the post office.
// It returns the envelope so the caller can keep its hidden "in transit" copy.
func (c *Client) Send(ctx context.Context, to, body string, opt SendOptions) (dearpost.Envelope, error) {
	to, err := dearpost.NormalizeAddress(to)
	if err != nil {
		return dearpost.Envelope{}, err
	}
	b, err := c.Claim(ctx, to)
	if err != nil {
		return dearpost.Envelope{}, err
	}
	if b.Record.Address != to {
		return dearpost.Envelope{}, errors.New("dearpost: bundle for another address")
	}
	if opt.ExpectedIdentity != nil && !b.Record.IdentityKey.Equal(*opt.ExpectedIdentity) {
		return dearpost.Envelope{}, errors.New("dearpost: recipient identity key changed")
	}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter: dearpost.Letter{
			Type:        dearpost.LetterTypeLetter,
			From:        c.Device.Address,
			To:          to,
			Written:     uint64(c.Now().Unix()),
			Body:        body,
			Photos:      opt.Photos,
			InviteToken: opt.InviteToken,
		},
		SenderCert: c.Device.Cert,
		SenderKey:  c.Device.Key,
		Recipient:  b.Record,
		Prekeys:    b.Prekeys,
		Now:        c.Now(),
	})
	if err != nil {
		return env, err
	}
	return env, c.Post(ctx, env)
}

// Post hands a sealed envelope to the post office (also used for retries).
func (c *Client) Post(ctx context.Context, env dearpost.Envelope) error {
	return c.do(ctx, http.MethodPost, "/v0/envelopes", env, nil, true)
}

// Inbox returns items waiting for this device.
func (c *Client) Inbox(ctx context.Context) ([]dearpost.InboxItem, error) {
	var out dearpost.InboxResponse
	err := c.do(ctx, http.MethodGet, "/v0/inbox", nil, &out, true)
	return out.Items, err
}

// Ack acknowledges stored items.
func (c *Client) Ack(ctx context.Context, items ...dearpost.InboxItem) error {
	req := dearpost.AckRequest{}
	for _, it := range items {
		req.Acks = append(req.Acks, dearpost.Ack{Kind: it.Kind, ID: it.ID()})
	}
	return c.do(ctx, http.MethodPost, "/v0/inbox/ack", req, nil, true)
}

// UploadPrekeys adds one-time prekeys and, optionally, a new last-resort one.
func (c *Client) UploadPrekeys(ctx context.Context, n int, lastResort bool) (int, error) {
	keys, err := c.Device.MakePrekeys(n, lastResort, c.Now())
	if err != nil {
		return 0, err
	}
	var out dearpost.PrekeysStatus
	err = c.do(ctx, http.MethodPost, "/v0/prekeys", dearpost.PrekeysUpload{Prekeys: keys}, &out, true)
	return out.OneTimeLeft, err
}

// UpdateRecord uploads a new signed address record.
func (c *Client) UpdateRecord(ctx context.Context, rec dearpost.AddressRecord) error {
	return c.do(ctx, http.MethodPut, "/v0/address-record", rec, nil, true)
}

// Block stops letters from a sender.
func (c *Client) Block(ctx context.Context, sender string) error {
	return c.do(ctx, http.MethodPost, "/v0/blocks", dearpost.BlockRequest{Address: sender}, nil, true)
}

// Stream is an open WebSocket to the post office.
type Stream struct {
	conn *websocket.Conn
}

// OpenStream opens GET /v0/stream.
func (c *Client) OpenStream(ctx context.Context) (*Stream, error) {
	req, _ := http.NewRequest(http.MethodGet, c.Base+"/v0/stream", nil)
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		return nil, err
	}
	u := c.Base + "/v0/stream"
	conn, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: c.HTTP, HTTPHeader: req.Header})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(dearpost.MaxEnvelopeSize + 1<<20)
	return &Stream{conn: conn}, nil
}

// Next waits for the next message from the post office.
func (s *Stream) Next(ctx context.Context) (dearpost.StreamMessage, error) {
	var m dearpost.StreamMessage
	_, data, err := s.conn.Read(ctx)
	if err != nil {
		return m, err
	}
	err = dearpost.Unmarshal(data, &m)
	return m, err
}

// Ack acknowledges an item received on the stream.
func (s *Stream) Ack(ctx context.Context, it dearpost.InboxItem) error {
	m := dearpost.StreamMessage{T: dearpost.StreamAck, Ack: &dearpost.Ack{Kind: it.Kind, ID: it.ID()}}
	return s.conn.Write(ctx, websocket.MessageBinary, dearpost.MustMarshal(m))
}

// Close closes the stream.
func (s *Stream) Close() error { return s.conn.Close(websocket.StatusNormalClosure, "") }
