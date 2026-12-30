package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A record with a device that took the place of another is not used before
// the person confirms the address (sections 6.4 and 16.7), however often
// the client asks, whoever in the client asked first, with the next
// version of the record, and after a restart. Otherwise the second try of
// a letter would seal it for the thief's device.
func TestNothingIsSealedBeforeTheAddressIsConfirmed(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	boris, err := dearpost.NewDevice("boris@b.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	thief, _ := dearpost.NewDevice(boris.Address, boris.Identity, now)
	thief.ID, thief.Cert.DeviceID = boris.ID, boris.ID // hides behind the id
	if err := thief.Cert.Sign(boris.Identity); err != nil {
		t.Fatal(err)
	}
	log := newTestLog(t, "b.test", now)
	var recs []dearpost.AddressRecord
	serve := func(d *dearpost.Device) {
		t.Helper()
		rec, err := dearpost.NewRecord(boris.Identity, boris.Address, uint64(len(recs)+1), []dearpost.DeviceCertificate{d.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	posted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dearpost.ContentType)
		rec, p := recs[len(recs)-1], log.proof(t, boris.Address, recs)
		switch r.URL.Path {
		case "/v0/address/boris@b.test":
			w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: rec, KTProof: p}))
		case "/v0/address/boris@b.test/prekeys":
			d := boris
			if len(recs) > 1 {
				d = thief
			}
			keys, _ := d.MakePrekeys(1, false, now)
			w.Write(dearpost.MustMarshal(dearpost.PrekeyBundle{Record: rec, Prekeys: keys, KTProof: p}))
		case "/v0/envelopes":
			posted++
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	sender, _ := dearpost.NewDevice("anna@a.test", nil, now)
	state := filepath.Join(t.TempDir(), "kt")
	open := func() *Client {
		t.Helper()
		c := New(srv.URL, sender)
		if err := c.LoadKT(state); err != nil {
			t.Fatal(err)
		}
		return c
	}
	refused := func(c *Client, when string) {
		t.Helper()
		if _, err := c.Send(ctx, boris.Address, "Dear Boris", SendOptions{}); !errors.Is(err, ErrDevicesChanged) {
			t.Errorf("a letter %s: %v", when, err)
		}
		if _, err := c.Lookup(ctx, boris.Address); !errors.Is(err, ErrDevicesChanged) {
			t.Errorf("a lookup %s: %v", when, err)
		}
	}

	c := open()
	serve(boris)
	if _, err := c.Lookup(ctx, boris.Address); err != nil {
		t.Fatal(err)
	}
	serve(thief)
	// A check in the background meets the change first.
	if _, err := c.Lookup(ctx, boris.Address); !errors.Is(err, ErrDevicesChanged) {
		t.Fatal(err)
	}
	refused(c, "after the change")
	refused(open(), "after a restart")
	serve(thief)
	refused(open(), "after another version")
	if posted != 0 {
		t.Fatalf("%d letters left", posted)
	}

	c = open()
	if err := c.ConfirmAddress(boris.Address); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Client{c, open()} {
		if _, err := c.Send(ctx, boris.Address, "Dear Boris", SendOptions{}); err != nil {
			t.Fatalf("confirmed: %v", err)
		}
	}
	if posted != 2 {
		t.Fatalf("%d letters left", posted)
	}
}
