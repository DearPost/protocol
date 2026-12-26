package dearpost

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/cloudflare/circl/kem/xwing"
)

// Push gateway objects (PROTOCOL.md, section 11).

// TypePushGatewayDescriptor is the object type of a push gateway descriptor.
const TypePushGatewayDescriptor = "push-gateway-descriptor"

// HeaderTicket carries a push gateway ticket (PROTOCOL.md, section 11.5):
// the gateway sets it on an answer to an authenticated request, and the
// post office sends the latest one back with its next requests to that
// gateway. It is opaque to the post office.
const HeaderTicket = "DearPost-Ticket"

// MaxTicketSize bounds a ticket a post office keeps and sends back.
const MaxTicketSize = 256

// Push platforms.
const (
	PushPlatformAPNs = "apns" // Apple Push Notification service
	PushPlatformFCM  = "fcm"  // Firebase Cloud Messaging
)

// Limits of push objects.
const (
	MaxAPNsTokenSize  = 100  // APNs device token bytes
	MaxPushTokenSize  = 256  // any platform token, in bytes
	MaxPushAppSize    = 128  // bundle id or package name
	MaxPushHandleSize = 1024 // any handle a gateway issues
	MaxSignalHandles  = 100  // handles in one signal request
	// PushTokenMaxAge is how far the time in a sealed push token may be
	// from the gateway's clock. It stops a post office from renewing a
	// handle long after the device gave it the sealed token.
	PushTokenMaxAge = 10 * time.Minute
	// MaxPushHandleTTL is the longest a gateway may keep a handle valid.
	MaxPushHandleTTL = 30 * 24 * time.Hour
	// maxSealedPushToken bounds the ciphertext of a sealed push token: the
	// largest valid token plus the AEAD tag, with room to spare.
	maxSealedPushToken = 1024
)

// PushGatewayDescriptor describes a push gateway (section 11.3). It is
// signed by the gateway's own key, which the app that uses the gateway pins.
type PushGatewayDescriptor struct {
	V          string          `cbor:"v"`
	URL        string          `cbor:"url"`
	SignKey    HybridPublicKey `cbor:"sign_key"`
	KEMKey     []byte          `cbor:"kem_key"`
	KEMKeyID   uint64          `cbor:"kem_key_id"`
	ValidUntil uint64          `cbor:"valid_until"`
	Sig        HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type pushGatewayDescriptorFields PushGatewayDescriptor

// UnmarshalCBOR decodes a push gateway descriptor and keeps it as received.
func (d *PushGatewayDescriptor) UnmarshalCBOR(data []byte) error {
	var f pushGatewayDescriptorFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*d = PushGatewayDescriptor(f)
	d.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received push gateway descriptor as it was received.
func (d PushGatewayDescriptor) MarshalCBOR() ([]byte, error) {
	return marshalReceived(d.rcv, pushGatewayDescriptorFields(d))
}

// asReceived returns the bytes d was decoded from, or nil if it was
// built here or changed since.
func (d PushGatewayDescriptor) asReceived() []byte {
	return receivedBytes(d.rcv, pushGatewayDescriptorFields(d))
}

func (d PushGatewayDescriptor) unsigned() any {
	return struct {
		V          string          `cbor:"v"`
		URL        string          `cbor:"url"`
		SignKey    HybridPublicKey `cbor:"sign_key"`
		KEMKey     []byte          `cbor:"kem_key"`
		KEMKeyID   uint64          `cbor:"kem_key_id"`
		ValidUntil uint64          `cbor:"valid_until"`
	}{d.V, d.URL, d.SignKey, d.KEMKey, d.KEMKeyID, d.ValidUntil}
}

// SignedBytes returns the bytes the descriptor signature covers.
func (d PushGatewayDescriptor) SignedBytes() ([]byte, error) {
	return signedBytesFor(TypePushGatewayDescriptor, d.asReceived(), "sig", d.unsigned)
}

// Sign signs the descriptor with the gateway key.
func (d *PushGatewayDescriptor) Sign(key *SigningKey) error {
	d.rcv = received{}
	d.SignKey = key.Public()
	sig, err := signObject(key, TypePushGatewayDescriptor, d.unsigned())
	d.Sig = sig
	return err
}

// Verify checks the shape, validity period and self-signature of the
// descriptor. It does not say whose gateway it is: a client also compares
// SignKey with the key it pins (VerifyPinned).
func (d PushGatewayDescriptor) Verify(now time.Time) error {
	if d.V != Version {
		return fmt.Errorf("dearpost: unsupported push gateway descriptor version %q", d.V)
	}
	if len(d.KEMKey) != KEMPublicKeySize {
		return errors.New("dearpost: bad push gateway KEM key")
	}
	if _, err := NormalizeGatewayURL(d.URL); err != nil {
		return err
	}
	if d.ValidUntil < uint64(now.Unix()) {
		return errors.New("dearpost: push gateway descriptor expired")
	}
	return verifySigned(d.SignKey, TypePushGatewayDescriptor, d.asReceived(), "sig", d.unsigned, d.Sig)
}

// VerifyPinned checks the descriptor and that it is signed by the pinned
// gateway key shipped with the app.
func (d PushGatewayDescriptor) VerifyPinned(pinned HybridPublicKey, now time.Time) error {
	if !d.SignKey.Equal(pinned) {
		return errors.New("dearpost: push gateway descriptor is not signed by the pinned key")
	}
	return d.Verify(now)
}

// NormalizeGatewayURL checks a push gateway URL and returns it in canonical
// form. A gateway URL is an origin: https://host[:port], lowercase, with no
// path, query, fragment or user info, because requests are signed over
// their path (section 9.2) and a path prefix would not survive a proxy.
// Plain http is accepted only for loopback hosts, for tests.
func NormalizeGatewayURL(s string) (string, error) {
	bad := fmt.Errorf("dearpost: bad push gateway URL %q", s)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", bad
	}
	if u.Path != "" && u.Path != "/" {
		return "", bad
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	switch scheme {
	case "https":
	case "http":
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", bad
		}
	default:
		return "", bad
	}
	out := scheme + "://" + strings.ToLower(u.Host)
	return out, nil
}

// PushToken is what a device gives the gateway, sealed (section 11.4).
type PushToken struct {
	Platform string `cbor:"platform"` // PushPlatformAPNs or PushPlatformFCM
	Token    []byte `cbor:"token"`    // APNs device token, or the FCM registration token in UTF-8
	App      string `cbor:"app"`      // APNs topic (bundle id) or Android package name
	Sandbox  bool   `cbor:"sandbox"`  // APNs development environment; always false for FCM
	Time     uint64 `cbor:"time"`     // when the device sealed it, Unix time
	// Notice says that this version of the app carries the texts of the
	// notices of section 11.7, so the gateway may show them. Absent or
	// false: every push to the device is empty.
	Notice bool `cbor:"notice,omitempty"`
}

// Check validates the shape of a push token.
func (t PushToken) Check() error {
	switch t.Platform {
	case PushPlatformAPNs:
		if len(t.Token) == 0 || len(t.Token) > MaxAPNsTokenSize {
			return errors.New("dearpost: bad APNs token")
		}
	case PushPlatformFCM:
		if len(t.Token) == 0 || len(t.Token) > MaxPushTokenSize || t.Sandbox {
			return errors.New("dearpost: bad FCM token")
		}
		for _, c := range t.Token {
			// FCM tokens are base64url text with ':' separators. Anything
			// else is refused so a token cannot change the meaning of the
			// JSON request it is placed in.
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':' || c == '.') {
				return errors.New("dearpost: bad FCM token")
			}
		}
	default:
		return fmt.Errorf("dearpost: unknown push platform %q", t.Platform)
	}
	if len(t.App) == 0 || len(t.App) > MaxPushAppSize {
		return errors.New("dearpost: bad push app id")
	}
	for i := 0; i < len(t.App); i++ {
		c := t.App[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return errors.New("dearpost: bad push app id")
		}
	}
	return nil
}

// SealedPushToken is a push token sealed to the gateway with HPKE.
type SealedPushToken struct {
	KEMKeyID   uint64 `cbor:"kem_key_id"`
	Enc        []byte `cbor:"enc"`
	Ciphertext []byte `cbor:"ciphertext"`
}

// PushTokenInfo is the HPKE info string that binds a sealed push token to
// the post office domain that will register it:
// "DearPost-v0.1:push-token" || 0x00 || lowercase(domain). Domains are case
// insensitive, so a device and a gateway that write one differently still
// agree.
func PushTokenInfo(officeDomain string) []byte {
	info := []byte("DearPost-v" + Version + ":push-token")
	info = append(info, 0)
	info = append(info, strings.ToLower(officeDomain)...)
	return info
}

// SealPushToken seals a push token to the gateway for registration through
// the post office of officeDomain (the domain of the device's address). The
// caller has verified the descriptor against its pinned key.
func SealPushToken(d PushGatewayDescriptor, officeDomain string, t PushToken) (SealedPushToken, error) {
	if err := t.Check(); err != nil {
		return SealedPushToken{}, err
	}
	pub, err := xwing.Scheme().UnmarshalBinaryPublicKey(d.KEMKey)
	if err != nil {
		return SealedPushToken{}, err
	}
	sender, err := suite.NewSender(pub, PushTokenInfo(officeDomain))
	if err != nil {
		return SealedPushToken{}, err
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return SealedPushToken{}, err
	}
	ct, err := sealer.Seal(MustMarshal(t), nil)
	if err != nil {
		return SealedPushToken{}, err
	}
	return SealedPushToken{KEMKeyID: d.KEMKeyID, Enc: enc, Ciphertext: ct}, nil
}

// OpenPushToken opens a sealed push token with the gateway's KEM seed for
// s.KEMKeyID. officeDomain is the authenticated domain of the post office
// that forwards it; a token sealed for another domain does not open.
func OpenPushToken(kemSeed []byte, officeDomain string, s SealedPushToken) (PushToken, error) {
	if len(kemSeed) != KEMSeedSize {
		return PushToken{}, errors.New("dearpost: bad KEM seed")
	}
	if len(s.Enc) != xwing.CiphertextSize || len(s.Ciphertext) > maxSealedPushToken {
		return PushToken{}, errors.New("dearpost: malformed sealed push token")
	}
	priv, _ := xwing.DeriveKeyPair(kemSeed)
	receiver, err := suite.NewReceiver(priv, PushTokenInfo(officeDomain))
	if err != nil {
		return PushToken{}, err
	}
	opener, err := receiver.Setup(s.Enc)
	if err != nil {
		return PushToken{}, errors.New("dearpost: malformed sealed push token")
	}
	pt, err := opener.Open(s.Ciphertext, nil)
	if err != nil {
		return PushToken{}, errors.New("dearpost: sealed push token does not open")
	}
	var t PushToken
	if err := Unmarshal(pt, &t); err != nil {
		return PushToken{}, err
	}
	if err := t.Check(); err != nil {
		return PushToken{}, err
	}
	return t, nil
}

// ----- Client API (section 9.7) -----

// PushGateways answers GET /v0/push/gateways: the descriptors of the push
// gateways the post office signals through.
type PushGateways struct {
	Gateways []PushGatewayDescriptor `cbor:"gateways"`
}

// PushRegistration is the body of POST /v0/push.
type PushRegistration struct {
	Gateway string          `cbor:"gateway"` // URL of the chosen gateway, as in its descriptor
	Sealed  SealedPushToken `cbor:"sealed"`
}

// PushRegistered answers POST /v0/push.
type PushRegistered struct {
	Expires uint64 `cbor:"expires"` // Unix time; the device registers again well before
}

// ----- Gateway API (section 11.5) -----

// GatewayRegisterRequest is the body of POST /v0/register at a gateway.
type GatewayRegisterRequest struct {
	Sealed SealedPushToken `cbor:"sealed"`
}

// GatewayRegisterResponse answers POST /v0/register at a gateway.
type GatewayRegisterResponse struct {
	Handle  []byte `cbor:"handle"`
	Expires uint64 `cbor:"expires"`
}

// Notices a signal may ask for (section 11.7). They are the only pushes a
// person sees: a fixed text the app carries, without who, how many or where.
const (
	// NoticeLetters: a letter has waited a day at the post office and no
	// device of the address fetched it.
	NoticeLetters = "letters"
	// NoticeSecurity: this device has not fetched a warning about the
	// person's address.
	NoticeSecurity = "security"
)

// SignalRequest is the body of POST /v0/signal at a gateway.
type SignalRequest struct {
	Handles [][]byte `cbor:"handles"`
	// Notice asks for a visible notice for every handle of the request:
	// NoticeLetters or NoticeSecurity. A gateway takes any other value,
	// and a gateway of an earlier version every value, as an ordinary
	// signal.
	Notice string `cbor:"notice,omitempty"`
}

// Signal statuses, one per handle in a SignalResponse.
const (
	// SignalSent: the push service accepted the signal for the device.
	SignalSent = "sent"
	// SignalGone: the handle is dead (expired, not valid for this post
	// office, or the platform token was unregistered). Forget it.
	SignalGone = "gone"
	// SignalLater: nothing was sent. Ask again after RetryAfter seconds.
	SignalLater = "later"
)

// SignalResult is the outcome for one handle.
type SignalResult struct {
	Status     string `cbor:"status"`
	RetryAfter uint64 `cbor:"retry_after,omitempty"` // seconds; status "later" only
}

// SignalResponse answers POST /v0/signal: one result per handle, in the
// order of the request.
type SignalResponse struct {
	Results []SignalResult `cbor:"results"`
}
