package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// An answer that is older only than a version another request of the same
// client verified while it was on its way is out of date, not a post
// office going back: the client takes nothing from it and asks once more,
// and the new answer must reach the newer version (section 16.7, step 8).
// An answer older than what the client knew when it asked stays invalid.
func TestOutdatedAnswerIsAskedAgain(t *testing.T) {
	now := time.Now()
	boris, err := dearpost.NewDevice("boris@b.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	var recs []dearpost.AddressRecord
	certs := []dearpost.DeviceCertificate{boris.Cert}
	for v := uint64(1); v <= 3; v++ {
		if v > 1 { // a device more in every version
			d, err := dearpost.NewDevice("boris@b.test", boris.Identity, now)
			if err != nil {
				t.Fatal(err)
			}
			certs = append(certs, d.Cert)
		}
		r, err := dearpost.NewRecord(boris.Identity, "boris@b.test", v, certs, nil)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	log := newTestLog(t, "b.test", now)
	anna, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}

	// answers lists the version each lookup is answered with, in order;
	// meanwhile, if set, runs inside the answer with that index before it
	// is written.
	run := func(answers []int, meanwhile map[int]func(*Client)) (*Client, int, error) {
		var mu sync.Mutex
		n := 0
		var c *Client
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			i := n
			n++
			mu.Unlock()
			if f := meanwhile[i]; f != nil {
				f(c)
			}
			v := answers[min(i, len(answers)-1)]
			w.Header().Set("Content-Type", dearpost.ContentType)
			w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: recs[v-1], KTProof: log.proof(t, "boris@b.test", recs[:v])}))
		}))
		defer srv.Close()
		c = New(srv.URL, anna)
		c.Now = func() time.Time { return now }
		if _, err := c.Lookup(context.Background(), "boris@b.test"); err != nil {
			t.Fatalf("first lookup: %v", err)
		}
		rec, err := c.Lookup(context.Background(), "boris@b.test")
		if err == nil && rec.Version != 3 {
			t.Fatalf("version %d", rec.Version)
		}
		mu.Lock()
		defer mu.Unlock()
		return c, n, err
	}

	// Version 3 is verified (the third request) while the second lookup
	// is on its way, which is answered with version 2: asked again, it
	// gets version 3.
	learn := func(c *Client) {
		if rec, err := c.Lookup(context.Background(), "boris@b.test"); err != nil || rec.Version != 3 {
			t.Errorf("the lookup in between: %d %v", rec.Version, err)
		}
	}
	if _, n, err := run([]int{2, 2, 3, 3}, map[int]func(*Client){1: learn}); err != nil || n != 4 {
		t.Fatalf("an outdated answer: %d requests, %v", n, err)
	}
	// Asked again, it goes back once more: invalid.
	if _, n, err := run([]int{2, 2, 3, 2}, map[int]func(*Client){1: learn}); !errors.Is(err, kt.ErrWentBack) || n != 4 {
		t.Fatalf("an outdated answer twice: %d requests, %v", n, err)
	}
	// Nothing learned meanwhile: an answer older than what the client knew
	// is invalid at once.
	if _, n, err := run([]int{3, 2}, nil); !errors.Is(err, kt.ErrWentBack) || n != 2 {
		t.Fatalf("going back: %d requests, %v", n, err)
	}
}
