package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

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
