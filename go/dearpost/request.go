package dearpost

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HTTP headers used to authenticate requests (sections 9.2 and 10.1).
const (
	HeaderDevice = "DearPost-Device"
	HeaderOffice = "DearPost-Office"
	// HeaderIdentity names the address whose identity key signed a
	// lookup of that address, made by a person who has no device left
	// (section 9.3).
	HeaderIdentity  = "DearPost-Identity"
	HeaderSignature = "DearPost-Signature"
	HeaderNonce     = "DearPost-Nonce"
	HeaderTime      = "DearPost-Time"
	// HeaderBodySHA256 carries the SHA-256 of the body, the hash the
	// signature covers, so a server can verify the signature before it
	// reads the body.
	HeaderBodySHA256 = "DearPost-Body-SHA256"
	ContentType      = "application/cbor"
	MaxClockSkew     = 5 * time.Minute
)

// RequestToSign is the object covered by a request signature.
type RequestToSign struct {
	// Host is the post office a request of a device or an identity key is
	// made for (RequestHost), so that no other one can use it. Requests
	// between post offices have none (section 10.1), nor have those of apps
	// from before the field.
	Host       string `cbor:"host,omitempty"`
	Method     string `cbor:"method"`
	Path       string `cbor:"path"`
	Time       uint64 `cbor:"time"`
	Nonce      []byte `cbor:"nonce"`
	BodySHA256 []byte `cbor:"body_sha256"`
	Signer     string `cbor:"signer"` // base64url device id, office domain, or the address of an identity
}

var b64 = base64.RawURLEncoding

// B64 encodes bytes as unpadded base64url.
func B64(b []byte) string { return b64.EncodeToString(b) }

// FromB64 decodes unpadded base64url.
func FromB64(s string) ([]byte, error) { return b64.DecodeString(s) }

// RequestHost returns the host that a request to u is signed for: the host
// of the URL in lower case, without a trailing dot, and its port unless
// that is 443. A post office gets the same from the base URL of its API.
func RequestHost(u *url.URL) (string, error) {
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" {
		return "", errors.New("dearpost: the URL names no host")
	}
	for i := 0; i < len(host); i++ {
		if host[i] <= ' ' || host[i] > '~' {
			return "", fmt.Errorf("dearpost: the host %q is not ASCII: write it as in the DNS (xn--...)", host)
		}
	}
	host = strings.ToLower(host)
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return "", fmt.Errorf("dearpost: bad port %q", p)
		}
		port = int(n)
	}
	if port != 443 {
		host += ":" + strconv.Itoa(port)
	}
	return host, nil
}

// SignRequest adds authentication headers to an HTTP request.
// signerHeader is HeaderDevice, HeaderOffice or HeaderIdentity; signer is
// its value. A request of a device or an identity key is signed for the
// host of its URL.
func SignRequest(req *http.Request, body []byte, signerHeader, signer string, key *SigningKey, now time.Time) error {
	sum := sha256.Sum256(body)
	return SignRequestSum(req, sum[:], signerHeader, signer, key, now)
}

// SignRequestSum is SignRequest for a body that is not in memory: sum is
// the SHA-256 of the body the request will carry.
func SignRequestSum(req *http.Request, sum []byte, signerHeader, signer string, key *SigningKey, now time.Time) error {
	if len(sum) != sha256.Size {
		return errors.New("dearpost: body hash must be a SHA-256")
	}
	var host string
	if signerHeader != HeaderOffice {
		var err error
		if host, err = RequestHost(req.URL); err != nil {
			return err
		}
	}
	nonce := RandomBytes(16)
	obj := RequestToSign{
		Host:       host,
		Method:     req.Method,
		Path:       req.URL.EscapedPath(),
		Time:       uint64(now.Unix()),
		Nonce:      nonce,
		BodySHA256: sum,
		Signer:     signer,
	}
	sig, err := signObject(key, TypeRequest, obj)
	if err != nil {
		return err
	}
	req.Header.Set(signerHeader, signer)
	req.Header.Set(HeaderTime, strconv.FormatUint(obj.Time, 10))
	req.Header.Set(HeaderNonce, B64(nonce))
	req.Header.Set(HeaderSignature, B64(MustMarshal(sig)))
	req.Header.Set(HeaderBodySHA256, B64(sum))
	return nil
}

// ParsedRequestAuth is what a server extracts before it knows the key.
type ParsedRequestAuth struct {
	Signer string
	Nonce  []byte
	Time   time.Time
	sig    HybridSignature
	obj    RequestToSign
	hashed bool // the body hash came from DearPost-Body-SHA256
}

// maxSignatureHeader bounds the DearPost-Signature header; a hybrid
// signature takes about 4.5 KB in base64.
const maxSignatureHeader = 8 << 10

// ParseRequestAuth reads authentication headers. The caller looks up the
// public key for Signer and calls Verify.
func ParseRequestAuth(req *http.Request, body []byte, signerHeader string, now time.Time) (*ParsedRequestAuth, error) {
	p, err := ParseRequestHeaders(req, signerHeader, now)
	if err != nil {
		return nil, err
	}
	if err := p.Body(body); err != nil {
		return nil, err
	}
	return p, nil
}

// ParseRequestHeaders reads the authentication headers of a request whose
// body has not been read yet. If the request carries DearPost-Body-SHA256
// (BodyHashed), the server can Verify the signature at once and check the
// body against it later with Body; otherwise it calls Body before Verify.
func ParseRequestHeaders(req *http.Request, signerHeader string, now time.Time) (*ParsedRequestAuth, error) {
	var sum []byte
	if raw := req.Header.Get(HeaderBodySHA256); raw != "" {
		s, err := FromB64(raw)
		if err != nil || len(s) != sha256.Size {
			return nil, errors.New("dearpost: bad " + HeaderBodySHA256)
		}
		sum = s
	}
	return parseRequestAuth(req, sum, signerHeader, now)
}

// BodyHashed reports whether the request named the hash of its body, so
// that Verify works before the body is read.
func (p *ParsedRequestAuth) BodyHashed() bool { return p.hashed }

// BodySHA256 returns the SHA-256 of the body the signature covers: the
// DearPost-Body-SHA256 header of a BodyHashed request, otherwise the hash
// that Body or BodySum computed (nil before). A post office can name the
// body by it before reading it, as it names a repeated envelope
// (PROTOCOL.md, section 8.2).
func (p *ParsedRequestAuth) BodySHA256() []byte {
	return append([]byte(nil), p.obj.BodySHA256...)
}

// Body gives the request body: for a request with DearPost-Body-SHA256 it
// checks that the body matches the hash, otherwise it hashes the body for
// Verify.
func (p *ParsedRequestAuth) Body(body []byte) error {
	sum := sha256.Sum256(body)
	return p.BodySum(sum[:])
}

// BodySum is Body for a body that was read as a stream: sum is the
// SHA-256 of all of it.
func (p *ParsedRequestAuth) BodySum(sum []byte) error {
	if len(sum) != sha256.Size {
		return errors.New("dearpost: body hash must be a SHA-256")
	}
	if !p.hashed {
		p.obj.BodySHA256 = append([]byte(nil), sum...)
		return nil
	}
	if subtle.ConstantTimeCompare(sum, p.obj.BodySHA256) != 1 {
		return errors.New("dearpost: body does not match " + HeaderBodySHA256)
	}
	return nil
}

func parseRequestAuth(req *http.Request, bodySum []byte, signerHeader string, now time.Time) (*ParsedRequestAuth, error) {
	signer := req.Header.Get(signerHeader)
	if signer == "" {
		return nil, errors.New("dearpost: missing " + signerHeader)
	}
	ts, err := strconv.ParseUint(req.Header.Get(HeaderTime), 10, 64)
	if err != nil {
		return nil, errors.New("dearpost: bad " + HeaderTime)
	}
	t := time.Unix(int64(ts), 0)
	if d := now.Sub(t); d > MaxClockSkew || d < -MaxClockSkew {
		return nil, errors.New("dearpost: request time outside the allowed window")
	}
	nonce, err := FromB64(req.Header.Get(HeaderNonce))
	if err != nil || len(nonce) != 16 {
		return nil, errors.New("dearpost: bad nonce")
	}
	h := req.Header.Get(HeaderSignature)
	if len(h) > maxSignatureHeader {
		return nil, errors.New("dearpost: signature header too long")
	}
	rawSig, err := FromB64(h)
	if err != nil {
		return nil, errors.New("dearpost: bad signature encoding")
	}
	var sig HybridSignature
	if err := Unmarshal(rawSig, &sig); err != nil {
		return nil, err
	}
	return &ParsedRequestAuth{
		Signer: signer,
		Nonce:  nonce,
		Time:   t,
		sig:    sig,
		hashed: bodySum != nil,
		obj: RequestToSign{
			Method:     req.Method,
			Path:       req.URL.EscapedPath(),
			Time:       ts,
			Nonce:      nonce,
			BodySHA256: bodySum,
			Signer:     signer,
		},
	}, nil
}

// Verify checks the signature of a request that names no host against the
// signer's public key: one of a post office, or of an app from before
// requests named it. VerifyFor checks the others.
func (p *ParsedRequestAuth) Verify(key HybridPublicKey) error {
	return p.verify(key, "")
}

// VerifyFor checks that a request was signed for host, in the form
// RequestHost gives it. The caller takes host from its own configuration,
// never from the request: whoever repeats a request made for another post
// office also writes its Host header.
func (p *ParsedRequestAuth) VerifyFor(host string, key HybridPublicKey) error {
	if host == "" {
		return errors.New("dearpost: no host to verify the request for")
	}
	return p.verify(key, host)
}

func (p *ParsedRequestAuth) verify(key HybridPublicKey, host string) error {
	if p.obj.BodySHA256 == nil {
		return errors.New("dearpost: the body is needed to verify this request")
	}
	obj := p.obj
	obj.Host = host
	return verifyObject(key, TypeRequest, obj, p.sig)
}
