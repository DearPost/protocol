package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// recipientOffice serves the prekey bundle of bundles[i] to the i-th claim
// (the last one repeats) and refuses envelopes that have no key for
// accept, as a post office answers stale-record when the devices changed
// between the claim and the delivery.
type recipientOffice struct {
	t       *testing.T
	now     time.Time
	bundles []*dearpost.Device
	accept  *dearpost.Device // nil: refuse every envelope
	mu      sync.Mutex
	log     *testLog
	recs    []dearpost.AddressRecord // the versions served so far
	posted  [][]byte                 // device id each posted envelope is sealed for
}

func (o *recipientOffice) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	w.Header().Set("Content-Type", dearpost.ContentType)
	switch r.URL.Path {
	case "/v0/address/boris@b.test/prekeys":
		d := o.bundles[min(len(o.recs), len(o.bundles)-1)]
		// A device of the same identity before this one was revoked.
		var revoked [][]byte
		for _, b := range o.bundles[:min(len(o.recs), len(o.bundles))] {
			if b != d && b.Identity == d.Identity && !slices.ContainsFunc(revoked, func(id []byte) bool { return bytes.Equal(id, b.ID) }) {
				revoked = append(revoked, b.ID)
			}
		}
		rec, err := dearpost.NewRecord(d.Identity, d.Address, uint64(len(o.recs)+1), []dearpost.DeviceCertificate{d.Cert}, revoked)
		if err != nil {
			o.t.Error(err)
		}
		o.recs = append(o.recs, rec)
		keys, _ := d.MakePrekeys(1, false, o.now)
		w.Write(dearpost.MustMarshal(dearpost.PrekeyBundle{Record: rec, Prekeys: keys, KTProof: o.log.proof(o.t, d.Address, o.recs)}))
	case "/v0/envelopes":
		body, _ := io.ReadAll(r.Body)
		var env dearpost.Envelope
		if err := dearpost.Unmarshal(body, &env); err != nil {
			o.t.Error(err)
		}
		o.posted = append(o.posted, env.Keys[0].DeviceID)
		if o.accept == nil || !bytes.Equal(env.Keys[0].DeviceID, o.accept.ID) {
			w.WriteHeader(http.StatusConflict)
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeStaleRecord}))
			return
		}
		w.WriteHeader(http.StatusAccepted)
	default:
		http.NotFound(w, r)
	}
}

// TestSendAfterStaleRecord: after stale-record, Send seals the letter
// again at once only for new devices of the same identity key; a changed
// identity key is left to the user, and a second stale-record is retried
// later like 503.
func TestSendAfterStaleRecord(t *testing.T) {
	now := time.Now()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := dearpost.NewDevice("boris@b.test", nil, now)
	sibling, _ := dearpost.NewDevice("boris@b.test", old.Identity, now) // same identity, new device
	stranger, _ := dearpost.NewDevice("boris@b.test", nil, now)         // another identity (a rebind)

	run := func(o *recipientOffice, opt SendOptions) error {
		o.t, o.now, o.log = t, now, newTestLog(t, "b.test", now)
		srv := httptest.NewServer(o)
		defer srv.Close()
		_, err := New(srv.URL, sender).Send(context.Background(), "boris@b.test", "hello", opt)
		return err
	}

	// A new device of the same identity: sealed again at once.
	o := &recipientOffice{bundles: []*dearpost.Device{old, sibling}, accept: sibling}
	if err := run(o, SendOptions{}); err != nil {
		t.Fatalf("same identity: %v", err)
	}
	if len(o.recs) != 2 || len(o.posted) != 2 || !bytes.Equal(o.posted[0], old.ID) || !bytes.Equal(o.posted[1], sibling.ID) {
		t.Fatalf("same identity: %d claims, posted %x", len(o.recs), o.posted)
	}

	// Another identity key: nothing is sealed to it without the user.
	o = &recipientOffice{bundles: []*dearpost.Device{old, stranger}, accept: stranger}
	err = run(o, SendOptions{})
	var kc *KeyChangedError
	if !errors.As(err, &kc) || !kc.Record.IdentityKey.Equal(stranger.Identity.Public()) {
		t.Fatalf("changed identity: %v", err)
	}
	if len(o.posted) != 1 || !bytes.Equal(o.posted[0], old.ID) {
		t.Fatalf("a letter for the old identity was posted to the new one: %x", o.posted)
	}

	// Refused again: retried later, like 503.
	o = &recipientOffice{bundles: []*dearpost.Device{old}}
	err = run(o, SendOptions{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeStaleRecord || ae.RetryAfter != staleRetry || len(o.posted) != 2 {
		t.Fatalf("second stale-record: %v, posted %d", err, len(o.posted))
	}

	// The identity the user expects is checked before the first seal too.
	want := old.Identity.Public()
	o = &recipientOffice{bundles: []*dearpost.Device{stranger}, accept: stranger}
	if err := run(o, SendOptions{ExpectedIdentity: &want}); !errors.As(err, &kc) || len(o.posted) != 0 {
		t.Fatalf("expected identity: %v, posted %d", err, len(o.posted))
	}
}

// TestSendWithFormat: Send seals the formatting inside the letter;
// formatting that breaks the rules is never sent.
func TestSendWithFormat(t *testing.T) {
	now := time.Now()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	boris, _ := dearpost.NewDevice("boris@b.test", nil, now)
	o := &recipientOffice{t: t, now: now, log: newTestLog(t, "b.test", now), bundles: []*dearpost.Device{boris}, accept: boris}
	srv := httptest.NewServer(o)
	defer srv.Close()
	c := New(srv.URL, sender)

	format := dearpost.Format{{Start: 0, End: 5, Style: dearpost.StyleBold}, {Start: 7, End: 14, Style: dearpost.StyleBullet}}
	env, err := c.Send(context.Background(), "boris@b.test", "hello,\n• bread", SendOptions{Format: format})
	if err != nil {
		t.Fatal(err)
	}
	got, err := boris.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Letter.ShownFormat(), []dearpost.Span(format)) {
		t.Fatalf("format %v", got.Letter.Format)
	}

	bad := dearpost.Format{{Start: 2, End: 14, Style: dearpost.StyleBullet}}
	if _, err := c.Send(context.Background(), "boris@b.test", "hello,\n• bread", SendOptions{Format: bad}); !errors.Is(err, dearpost.ErrInvalidFormat) {
		t.Fatalf("formatting that breaks the rules: %v", err)
	}
	if len(o.posted) != 1 {
		t.Fatalf("posted %d envelopes", len(o.posted))
	}
}

// TestSendWithName: Send prepares the writer's name and seals it inside the
// letter; a name that breaks the rules is never sent.
func TestSendWithName(t *testing.T) {
	now := time.Now()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	boris, _ := dearpost.NewDevice("boris@b.test", nil, now)
	o := &recipientOffice{t: t, now: now, log: newTestLog(t, "b.test", now), bundles: []*dearpost.Device{boris}, accept: boris}
	srv := httptest.NewServer(o)
	defer srv.Close()
	c := New(srv.URL, sender)

	env, err := c.Send(context.Background(), "boris@b.test", "hello", SendOptions{Name: " Аня Петрова\n"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := boris.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if got.Letter.Name != "Аня Петрова" || got.Letter.WriterName() != "Аня Петрова" {
		t.Fatalf("name %q", got.Letter.Name)
	}

	if _, err := c.Send(context.Background(), "boris@b.test", "hello", SendOptions{Name: "Anna\u202e"}); !errors.Is(err, dearpost.ErrInvalidWriterName) {
		t.Fatalf("a name that breaks the rules: %v", err)
	}
	if len(o.posted) != 1 {
		t.Fatalf("posted %d envelopes", len(o.posted))
	}
}
