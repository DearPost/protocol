package dearpost

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/url"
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
	if err := p.VerifyFor("a.test", k.Public()); err != nil {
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
	if err := p.VerifyFor("a.test", k.Public()); err == nil {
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
	if err := p.VerifyFor("a.test", k.Public()); err == nil {
		t.Fatal("verified without the body")
	}
	if err := p.Body(body); err != nil {
		t.Fatal(err)
	}
	if got := p.BodySHA256(); !bytes.Equal(got, sum[:]) {
		t.Fatal("the body hash is not known after the body")
	}
	if err := p.VerifyFor("a.test", k.Public()); err != nil {
		t.Fatal(err)
	}
	p, _ = ParseRequestHeaders(old, HeaderDevice, now)
	p.Body([]byte("another envelope"))
	if err := p.VerifyFor("a.test", k.Public()); err == nil {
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

// Every client and post office writes the host of a request alike, however
// the URL is written.
func TestRequestHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.test":             "a.test",
		"https://a.test/v0/inbox":    "a.test",
		"https://Post.A.Test":        "post.a.test",
		"https://a.test.":            "a.test",
		"https://a.test.:8443":       "a.test:8443",
		"https://a.test:443":         "a.test",
		"https://a.test:":            "a.test",
		"https://a.test:0443":        "a.test",
		"https://a.test:8443":        "a.test:8443",
		"http://a.test":              "a.test:80",
		"http://a.test:443":          "a.test",
		"http://127.0.0.1:8080":      "127.0.0.1:8080",
		"https://[2001:DB8::1]":      "[2001:db8::1]",
		"http://[::1]:8080":          "[::1]:8080",
		"https://xn--bcher-kva.test": "xn--bcher-kva.test",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := RequestHost(u); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"/v0/inbox", "https://", "https://.", "https://bücher.test", "https://a.test:70000"} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := RequestHost(u); err == nil {
			t.Errorf("%s: %q", in, got)
		}
	}
}

// A request of a device or an identity key is good at the host of its URL
// alone; one of a post office names no host.
func TestRequestNamesItsPostOffice(t *testing.T) {
	now := time.Now()
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{HeaderDevice, HeaderIdentity} {
		req, _ := http.NewRequest(http.MethodGet, "https://X.test:443/v0/inbox?wait=1", nil)
		if err := SignRequest(req, nil, header, "signer", k, now); err != nil {
			t.Fatal(err)
		}
		// Whoever repeats it elsewhere can write what they like here.
		req.Host = "y.test"
		p, err := ParseRequestAuth(req, nil, header, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.VerifyFor("x.test", k.Public()); err != nil {
			t.Fatalf("%s: at its own post office: %v", header, err)
		}
		for _, host := range []string{"y.test", "x.test:8443", "X.test", "x.test.", ""} {
			if p.VerifyFor(host, k.Public()) == nil {
				t.Fatalf("%s: verified for %q", header, host)
			}
		}
		if p.Verify(k.Public()) == nil {
			t.Fatalf("%s: passed for a request without a host", header)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, "https://x.test/v0/federation/x", nil)
	if err := SignRequest(req, nil, HeaderOffice, "a.test", k, now); err != nil {
		t.Fatal(err)
	}
	p, err := ParseRequestAuth(req, nil, HeaderOffice, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(k.Public()); err != nil {
		t.Fatalf("a request between post offices: %v", err)
	}
	if p.VerifyFor("x.test", k.Public()) == nil {
		t.Fatal("a request without a host verified for one")
	}

	// A path alone does not say whom the request is for.
	req, _ = http.NewRequest(http.MethodGet, "/v0/inbox", nil)
	if err := SignRequest(req, nil, HeaderDevice, "dev", k, now); err == nil {
		t.Fatal("signed for no host")
	}
}
