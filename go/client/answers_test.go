package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// An answer without the body it should have is no answer: an empty page of
// the inbox would else be its end, on which a letter that may have arrived
// is sealed anew.
func TestEmptyAnswerIsNoAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	d, err := dearpost.NewDevice("anna@a.test", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, ctx := New(srv.URL, d), context.Background()
	if err := c.ReadInbox(ctx, func(dearpost.InboxItem) (bool, error) { return true, nil }); err == nil {
		t.Error("read an inbox to the end that nobody showed")
	}
	if s, _, err := c.Settings(ctx); err == nil {
		t.Errorf("settings %+v that nobody showed", s)
	}
	if err := c.Ack(ctx, dearpost.InboxItem{Kind: dearpost.ItemReturn, Return: &dearpost.ReturnNotice{EnvelopeID: dearpost.RandomBytes(16)}}); err != nil {
		t.Errorf("an answer that has no body: %v", err)
	}
}

// A full disk or another failure of the app's own storage is no day on
// which the recipient could not be reached (section 8.4).
func TestKeyLogStateNotKeptCountsNoDay(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	w.log = newTestLog(t, "b.test", w.now)
	c := New(w.srv.URL, w.sender)
	c.Now = func() time.Time { return w.now }
	c.ktPath = t.TempDir() + "/gone/state"
	tr := w.load()
	if f, err := c.Deliver(context.Background(), tr, true, func() error { return nil }); f != Waits || err == nil || tr.Days != 0 {
		t.Fatalf("%v, %v, %d days counted", f, err, tr.Days)
	}
}

// A device whose clock is wrong signs its requests with the post office's
// time once an answer told it (section 9.2).
func TestRequestsCarryTheOfficesTime(t *testing.T) {
	office := time.Unix(1_800_000_000, 0)
	for _, header := range []string{"Date", dearpost.HeaderTime} {
		var last string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			last = r.Header.Get(dearpost.HeaderTime)
			w.Header().Set("Date", office.Add(-time.Hour).UTC().Format(http.TimeFormat)) // of a proxy, unless it is the only one
			if header == "Date" {
				w.Header().Set("Date", office.UTC().Format(http.TimeFormat))
			} else {
				w.Header().Set(header, strconv.FormatInt(office.Unix(), 10))
			}
			w.Write(dearpost.MustMarshal(dearpost.InboxResponse{}))
		}))
		d, err := dearpost.NewDevice("anna@a.test", nil, office)
		if err != nil {
			t.Fatal(err)
		}
		c := New(srv.URL, d)
		c.Now = func() time.Time { return office.Add(3 * time.Hour) }
		for i, want := range []time.Time{c.Now(), office} {
			if _, err := c.Inbox(context.Background()); err != nil {
				t.Fatal(err)
			}
			if last != strconv.FormatInt(want.Unix(), 10) {
				t.Errorf("%s: request %d of time %s, want %d", header, i+1, last, want.Unix())
			}
		}
		if !c.clockWrong() {
			t.Error("the device's clock counts as right")
		}
		srv.Close()
	}
}

// Only the post office refuses a request: a 408 is a lost answer (section
// 9.2), and a page without a code of the protocol comes from something in
// front of it. After either the same bytes go again: the request may have
// been carried out.
func TestOnlyThePostOfficeRefuses(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	for _, c := range []struct {
		name    string
		status  int
		code    string
		refused bool
	}{
		{"a web server's 404", 404, "", false},
		{"a web server's 403", 403, "", false},
		{"408", 408, dearpost.ErrCodeSlowUpload, false},
		{"429", 429, dearpost.ErrCodeRateLimited, false},
		{"bad-request", 400, dearpost.ErrCodeBadRequest, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var bodies [][]byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method == http.MethodPost {
					bodies = append(bodies, body)
				}
				w.WriteHeader(c.status)
				if c.code == "" {
					io.WriteString(w, "<html>No</html>")
					return
				}
				w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: c.code}))
			}))
			defer srv.Close()
			d, err := dearpost.NewDevice("anna@a.test", nil, now)
			if err != nil {
				t.Fatal(err)
			}
			cl := New(srv.URL, d)
			twice := func(what string, ask func() error) {
				t.Helper()
				bodies = nil
				for range 2 {
					if ask() == nil {
						t.Fatalf("%s: no error", what)
					}
				}
				if again := len(bodies) == 2 && bytes.Equal(bodies[0], bodies[1]); again == c.refused {
					t.Errorf("%s: the same bytes again: %v", what, again)
				}
			}
			twice("registration", func() error { _, err := cl.Register(ctx, 1); return err })
			twice("replace", func() error { _, err := cl.ReplacePrekeys(ctx, 1); return err })

			// An upload is never sent again as it is: unless it was refused,
			// the device lost track of its stock.
			d, _ = dearpost.NewDevice("anna@a.test", nil, now)
			d.RegisteredPrekeys(nil, now)
			cl = New(srv.URL, d)
			if _, err := cl.UploadPrekeys(ctx, 1, false); err == nil {
				t.Fatal("no error")
			}
			lost := !c.refused && c.status != 429 // which the office answers before it stores anything
			if d.NeedsReplace(now) != lost {
				t.Errorf("upload: lost track %v", !lost)
			}
		})
	}
}

// The prekeys of a refused registration were never stored, so they do not
// make the device lose track of its stock at the next status.
func TestPrekeysOfARefusedRegistration(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	d, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	log, asked := newTestLog(t, "a.test", now), 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/register":
			if asked++; asked == 1 {
				w.WriteHeader(http.StatusForbidden)
				w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeRequestExpired}))
				return
			}
			body, _ := io.ReadAll(r.Body)
			var req dearpost.RegisterRequest
			if err := dearpost.Unmarshal(body, &req); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusCreated)
			w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: req.Record, KTProof: log.proof(t, d.Address, []dearpost.AddressRecord{req.Record})}))
		case dearpost.PathPrekeys:
			// The second request's: one-time prekey 3 and last-resort 4.
			w.Write(dearpost.MustMarshal(dearpost.PrekeysStatus{OneTimeLeft: 1, NextPrekeyID: 5}))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, d)
	if _, err := c.Register(ctx, 1); !IsCode(err, dearpost.ErrCodeRequestExpired) {
		t.Fatal(err)
	}
	if _, err := c.Register(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PrekeyStatus(ctx); err != nil {
		t.Fatalf("status after a refused registration: %v", err)
	}
}

// A device clock that is set, forward or back, neither stops the device nor
// makes it delete private parts early: requests, prekeys and their upkeep
// go by the post office's time (section 9.2).
func TestDeviceClockIsSet(t *testing.T) {
	ctx, office := context.Background(), time.Unix(1_800_000_000, 0)
	expires, next := uint64(0), uint64(5) // of the last-resort prekey; next_prekey_id
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(dearpost.HeaderTime, strconv.FormatInt(office.Unix(), 10))
		signed, _ := strconv.ParseInt(r.Header.Get(dearpost.HeaderTime), 10, 64)
		if d := office.Sub(time.Unix(signed, 0)).Abs(); d > dearpost.MaxClockSkew {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeUnauthorized}))
			return
		}
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == dearpost.PathPrekeysReplace {
			var up dearpost.PrekeyReplace
			if err := dearpost.Unmarshal(body, &up); err != nil {
				t.Error(err)
			}
			var st dearpost.PrekeysStatus
			for _, k := range up.Prekeys {
				st.NextPrekeyID = max(st.NextPrekeyID, k.PrekeyID+1)
				if k.Kind == dearpost.PrekeyLastResort {
					expires = k.Expires
				} else {
					st.OneTimeLeft++
				}
			}
			next = st.NextPrekeyID
			w.Write(dearpost.MustMarshal(st))
			return
		}
		w.Write(dearpost.MustMarshal(dearpost.PrekeysStatus{NextPrekeyID: next}))
	}))
	defer srv.Close()
	d, err := dearpost.NewDevice("anna@a.test", nil, office)
	if err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, d)
	clock := office
	c.Now = func() time.Time { return clock }
	keys, err := d.MakePrekeys(3, true, office)
	if err != nil {
		t.Fatal(err)
	}
	d.RegisteredPrekeys(keys, office)
	if _, err := c.PrekeyStatus(ctx); err != nil && !errors.Is(err, ErrStockMismatch) { // all claimed: 14 days to go
		t.Fatal(err)
	}
	for _, off := range []time.Duration{30 * 24 * time.Hour, 0, -30 * 24 * time.Hour, 0} {
		clock = office.Add(off)
		if err := c.MaintainPrekeys(ctx, 3, 1); err != nil {
			t.Fatalf("clock off by %v: %v", off, err)
		}
		for _, k := range keys {
			if !d.HasPrekey(k.PrekeyID) {
				t.Errorf("clock off by %v: private part %d is gone", off, k.PrekeyID)
			}
		}
	}
	if want := uint64(office.Add(dearpost.LastResortLifetime).Unix()); expires != want {
		t.Errorf("a last-resort prekey until %d, want %d", expires, want)
	}
}
