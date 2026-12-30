package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A replace without an answer goes again before any other prekey request
// (section 9.10). A status asked first says nothing about it, and if that
// request failed, the replace would wait for another upkeep.
func TestPendingReplaceGoesFirst(t *testing.T) {
	ctx, office := context.Background(), time.Unix(1_800_000_000, 0)
	const day = 24 * time.Hour
	var (
		asked      []string // the prekey requests of one upkeep
		bodies     [][]byte // of the replaces
		statusDown bool
		lose       bool   // the replace is carried out, its answer lost
		left       int    // one-time prekeys
		next       uint64 // next_prekey_id
	)
	take := func(keys []dearpost.Prekey) {
		for _, k := range keys {
			next = max(next, k.PrekeyID+1)
			if k.Kind == dearpost.PrekeyOneTime {
				left++
			}
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(dearpost.HeaderTime, strconv.FormatInt(office.Unix(), 10))
		body, _ := io.ReadAll(r.Body)
		down := false
		switch r.URL.Path {
		case dearpost.PathPrekeysReplace:
			asked = append(asked, "replace")
			if len(bodies) == 0 || !bytes.Equal(bodies[len(bodies)-1], body) {
				var up dearpost.PrekeyReplace
				if err := dearpost.Unmarshal(body, &up); err != nil {
					t.Error(err)
				}
				left = 0
				take(up.Prekeys)
			}
			bodies = append(bodies, body)
			down = lose
		case dearpost.PathPrekeys:
			var up dearpost.PrekeysUpload
			if err := dearpost.Unmarshal(body, &up); err != nil {
				t.Error(err)
			}
			if asked = append(asked, "status"); len(up.Prekeys) > 0 {
				asked[len(asked)-1] = "upload"
			}
			if down = statusDown; !down {
				take(up.Prekeys)
			}
		}
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeOfficeDown}))
			return
		}
		w.Write(dearpost.MustMarshal(dearpost.PrekeysStatus{OneTimeLeft: left, NextPrekeyID: next}))
	}))
	defer srv.Close()
	d, err := dearpost.NewDevice("anna@a.test", nil, office)
	if err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, d)
	c.Now = func() time.Time { return office }
	first, err := d.MakePrekeys(3, true, office)
	if err != nil {
		t.Fatal(err)
	}
	d.RegisteredPrekeys(first, office)
	take(first)
	kept := func() (n int) {
		for _, k := range first {
			if d.HasPrekey(k.PrekeyID) {
				n++
			}
		}
		return n
	}
	upkeep := func(what string, fails bool, want ...string) {
		t.Helper()
		asked = nil
		if err := c.MaintainPrekeys(ctx, 3, 2); (err != nil) != fails {
			t.Fatalf("%s: %v", what, err)
		}
		if !slices.Equal(asked, want) {
			t.Fatalf("%s: asked %v, want %v", what, asked, want)
		}
	}

	office = office.Add(7 * day)
	lose = true
	upkeep("rotation, answer lost", true, "status", "replace")
	statusDown = true
	office = office.Add(17 * day) // past the 16 days private parts are kept
	upkeep("no answer again", true, "replace")
	if kept() != len(first) {
		t.Errorf("without an answer %d of %d private parts are left", kept(), len(first))
	}
	// The answer comes after so long that the new stock is old itself, with a
	// last-resort prekey that expired: it is replaced in the same upkeep.
	lose, statusDown = false, false
	upkeep("answered", false, "replace", "replace")
	if len(bodies) != 4 || bytes.Equal(bodies[2], bodies[3]) || !bytes.Equal(bodies[0], bodies[1]) || !bytes.Equal(bodies[0], bodies[2]) {
		t.Error("the replace went again with other bytes")
	}
	if d.PendingReplace() != nil || left != 3 || len(d.Stock().Held) != 3 {
		t.Errorf("after the answer: %d at the post office, %+v", left, d.Stock())
	}
	// The 16 days of the one-time prekeys start with the answer. The
	// last-resort prekey expired 16 days ago.
	if kept() != len(first)-1 || d.HasPrekey(first[3].PrekeyID) {
		t.Errorf("%d private parts are left, want those of the one-time prekeys", kept())
	}
	office = office.Add(6 * day)
	lose = true
	upkeep("next rotation, answer lost", true, "status", "replace")
	// Two of the new ones were claimed meanwhile: the answer says so, and
	// the stock is filled up in the same upkeep.
	office = office.Add(time.Hour)
	lose, left = false, 1
	upkeep("answered soon", false, "replace", "upload")
	office = office.Add(day)
	upkeep("nothing due", false, "status")
}
