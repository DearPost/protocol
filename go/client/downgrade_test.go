package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// The answer no-post-office for a domain that the client knows to have key
// transparency means try again later (section 5.2): nothing proves that the
// domain has no post office any more, and an address taken for ordinary
// email, or for gone, would be a downgrade. For any other domain the
// answer stands.
func TestNoPostOfficeForKnownDomain(t *testing.T) {
	now := time.Now()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dearpost.ContentType)
		w.WriteHeader(http.StatusNotFound)
		w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNoPostOffice}))
	}))
	defer srv.Close()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, sender)
	c.KT = kt.NewVerifier()
	// The directory lists known.test.
	c.KT.Policy = func(domain string) kt.Policy {
		if domain != "known.test" {
			return kt.Policy{}
		}
		return kt.Policy{DomainKeyFingerprint: make([]byte, 32)}
	}
	ctx := context.Background()
	for _, to := range []string{"boris@known.test", "boris@other.test"} {
		known := strings.HasSuffix(to, "@known.test")
		env := dearpost.Envelope{V: dearpost.Version, EnvelopeID: dearpost.RandomBytes(16), To: to}
		for name, ask := range map[string]func() error{
			"lookup": func() error { _, err := c.Lookup(ctx, to); return err },
			"claim":  func() error { _, err := c.Claim(ctx, to); return err },
			"send":   func() error { _, err := c.Send(ctx, to, "hello", SendOptions{}); return err },
			"post":   func() error { return c.Post(ctx, env) },
			"upload": func() error { return c.SendUpload(ctx, env, UploadOptions{}) },
		} {
			err := ask()
			if down := errors.Is(err, ErrKTDown); down != known || IsCode(err, dearpost.ErrCodeNoPostOffice) == known {
				t.Errorf("%s of %s: %v", name, to, err)
			}
		}
	}
}

// Every post office keeps a log, so a record, the record of a prekey claim
// and no-such-address are refused without a proof from the first contact
// with a domain on (section 16.7): the letter waits and is never sent, and
// the address is not taken for ordinary email. Otherwise the sender's own
// post office could make up a record for anybody on a domain the client has
// not met yet, by leaving the proof out.
func TestNoProofAtFirstContact(t *testing.T) {
	now := time.Now()
	boris, err := dearpost.NewDevice("boris@new.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRecord(boris.Identity, boris.Address, 1, []dearpost.DeviceCertificate{boris.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var posted atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dearpost.ContentType)
		switch {
		case r.URL.Path == "/v0/envelopes":
			posted.Add(1)
			w.WriteHeader(http.StatusAccepted)
		case strings.HasPrefix(r.URL.Path, "/v0/address/boris@new.test/prekeys"):
			w.Write(dearpost.MustMarshal(dearpost.PrekeyBundle{Record: rec}))
		case strings.HasPrefix(r.URL.Path, "/v0/address/boris@new.test"):
			w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: rec}))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress}))
		}
	}))
	defer srv.Close()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, sender)
	ctx := context.Background()
	for _, to := range []string{"boris@new.test", "nobody@new.test", "abuse@new.test"} {
		for name, ask := range map[string]func() error{
			"lookup": func() error { _, err := c.Lookup(ctx, to); return err },
			"claim":  func() error { _, err := c.Claim(ctx, to); return err },
			"send":   func() error { _, err := c.Send(ctx, to, "hello", SendOptions{}); return err },
		} {
			err := ask()
			if !errors.Is(err, ErrKTDown) || !errors.Is(err, kt.ErrNoProof) || IsCode(err, dearpost.ErrCodeNoSuchAddress) {
				t.Errorf("%s of %s without proof: %v", name, to, err)
			}
		}
	}
	if n := posted.Load(); n != 0 {
		t.Fatalf("%d letters sent on records without proof", n)
	}
	if _, ok := c.KT.Anchor("boris@new.test"); ok || c.KT.KnowsDomain("new.test") {
		t.Fatal("state kept from answers without proof")
	}
}

// The same holds for a domain the client knows because it verified an
// answer from it: no-post-office then means try again later, and the
// address is not taken for ordinary email (sections 5.2 and 16.7).
func TestNoPostOfficeForPinnedDomain(t *testing.T) {
	now := time.Now()
	carl, err := dearpost.NewDevice("carl@pinned.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRecord(carl.Identity, carl.Address, 1, []dearpost.DeviceCertificate{carl.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := newTestLog(t, "pinned.test", now)
	var gone atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dearpost.ContentType)
		if gone.Load() {
			w.WriteHeader(http.StatusNotFound)
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNoPostOffice}))
			return
		}
		w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: rec, KTProof: log.proof(t, carl.Address, []dearpost.AddressRecord{rec})}))
	}))
	defer srv.Close()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, sender)
	ctx := context.Background()
	if _, err := c.Lookup(ctx, carl.Address); err != nil {
		t.Fatal(err)
	}
	gone.Store(true)
	for _, to := range []string{carl.Address, "dora@pinned.test"} {
		if _, err := c.Lookup(ctx, to); !errors.Is(err, ErrKTDown) || IsCode(err, dearpost.ErrCodeNoPostOffice) {
			t.Errorf("no-post-office for %s: %v", to, err)
		}
		if _, err := c.Send(ctx, to, "hello", SendOptions{}); !errors.Is(err, ErrKTDown) {
			t.Errorf("send to %s: %v", to, err)
		}
	}
}
