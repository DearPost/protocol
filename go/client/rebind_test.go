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

type noAttester struct{}

func (noAttester) Attest(context.Context, []byte) (dearpost.Attestation, error) {
	return dearpost.Attestation{Kind: dearpost.AttestNone}, nil
}

// A rebind whose answer was lost is committed again with the same bytes
// (section 6.7): a new one would be refused, since one is on hold, and the
// person who lost everything would not know that it worked.
func TestRebindAfterALostAnswer(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	old, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := dearpost.NewRecord(old.Identity, old.Address, 1, []dearpost.DeviceCertificate{old.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := newTestLog(t, "a.test", now)
	var commits [][]byte
	refuse := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/register/challenge":
			w.Write(dearpost.MustMarshal(dearpost.RegisterChallenge{Challenge: dearpost.RandomBytes(32), Expires: uint64(now.Add(time.Minute).Unix())}))
		case "/v0/rebind":
			if len(commits) > 0 && !refuse {
				w.WriteHeader(http.StatusConflict)
				w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeConflict}))
				return
			}
			w.Write(dearpost.MustMarshal(dearpost.RebindTicket{Record: prev, ActiveFrom: uint64(now.Add(dearpost.RebindHold + time.Minute).Unix()), Ticket: []byte{1}}))
		case "/v0/rebind/commit":
			body, _ := io.ReadAll(r.Body)
			commits = append(commits, body)
			if len(commits) == 1 {
				panic(http.ErrAbortHandler)
			}
			if refuse {
				w.WriteHeader(http.StatusForbidden)
				w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeChallengeExpired}))
				return
			}
			var c dearpost.RebindCommit
			if err := dearpost.Unmarshal(body, &c); err != nil {
				t.Error(err)
			}
			w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: c.Record, KTProof: log.proof(t, old.Address, []dearpost.AddressRecord{prev, c.Record})}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for _, refuse = range []bool{false, true} {
		commits = nil
		d, err := dearpost.NewDevice(old.Address, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		c := New(srv.URL, d)
		if _, err := c.Rebind(ctx, noAttester{}, 1); err == nil {
			t.Fatal("no error for a lost answer")
		}
		_, err = c.Rebind(ctx, noAttester{}, 1)
		if len(commits) != 2 || !bytes.Equal(commits[0], commits[1]) {
			t.Fatalf("%d commits, or another one: %v", len(commits), err)
		}
		if (err == nil) == refuse || c.PendingRebind != nil {
			t.Fatalf("refused %v: %v, pending %v", refuse, err, c.PendingRebind != nil)
		}
		// Refused, it starts anew the next time.
		if refuse {
			if c.Rebind(ctx, noAttester{}, 1); len(commits) != 3 || bytes.Equal(commits[0], commits[2]) {
				t.Fatalf("%d commits, or the refused one again", len(commits))
			}
		}
	}
}
