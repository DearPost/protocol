package dearpost

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"
)

func signedRequest(t *testing.T, body []byte, now time.Time) (*http.Request, *SigningKey) {
	t.Helper()
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://a.test/v0/envelopes", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := SignRequest(req, body, HeaderDevice, "dev", k, now); err != nil {
		t.Fatal(err)
	}
	return req, k
}

// A server can check the signature from the headers alone, then the body
// against the signed hash.
func TestRequestHeadersBeforeBody(t *testing.T) {
	now := time.Now()
	body := []byte("an envelope")
	req, k := signedRequest(t, body, now)
	p, err := ParseRequestHeaders(req, HeaderDevice, now)
	if err != nil {
		t.Fatal(err)
	}
	if !p.BodyHashed() {
		t.Fatal("the body hash header was not seen")
	}
	sum := sha256.Sum256(body)
	if got := p.BodySHA256(); !bytes.Equal(got, sum[:]) {
		t.Fatal("the signed body hash is not known from the headers")
	}
	if err := p.Verify(k.Public()); err != nil {
		t.Fatalf("headers alone: %v", err)
	}
	if err := p.Body(body); err != nil {
		t.Fatal(err)
	}
	if err := p.Body([]byte("another envelope")); err == nil {
		t.Fatal("a swapped body passed")
	}
	if _, err := ParseRequestAuth(req, []byte("another envelope"), HeaderDevice, now); err == nil {
		t.Fatal("a body that does not match the hash header was accepted")
	}

	// A forged hash header fails the signature.
	forged := req.Clone(req.Context())
	forged.Header.Set(HeaderBodySHA256, B64(make([]byte, 32)))
	p, err = ParseRequestHeaders(forged, HeaderDevice, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(k.Public()); err == nil {
		t.Fatal("a forged body hash verified")
	}

	// Without the header the body is needed first.
	old := req.Clone(req.Context())
	old.Header.Del(HeaderBodySHA256)
	p, err = ParseRequestHeaders(old, HeaderDevice, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.BodyHashed() || p.BodySHA256() != nil {
		t.Fatal("hashed without the header")
	}
	if err := p.Verify(k.Public()); err == nil {
		t.Fatal("verified without the body")
	}
	if err := p.Body(body); err != nil {
		t.Fatal(err)
	}
	if got := p.BodySHA256(); !bytes.Equal(got, sum[:]) {
		t.Fatal("the body hash is not known after the body")
	}
	if err := p.Verify(k.Public()); err != nil {
		t.Fatal(err)
	}
	p, _ = ParseRequestHeaders(old, HeaderDevice, now)
	p.Body([]byte("another envelope"))
	if err := p.Verify(k.Public()); err == nil {
		t.Fatal("a swapped body verified")
	}

	for _, bad := range []string{"!!", B64(make([]byte, 31))} {
		r := req.Clone(req.Context())
		r.Header.Set(HeaderBodySHA256, bad)
		if _, err := ParseRequestHeaders(r, HeaderDevice, now); err == nil {
			t.Fatalf("hash header %q accepted", bad)
		}
	}
	long := req.Clone(req.Context())
	long.Header.Set(HeaderSignature, string(bytes.Repeat([]byte("A"), maxSignatureHeader+4)))
	if _, err := ParseRequestHeaders(long, HeaderDevice, now); err == nil {
		t.Fatal("an oversized signature header was parsed")
	}
}
