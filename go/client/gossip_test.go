package client

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// A stranger who runs a log of its own sends a letter whose seen heads lie
// far from the head its post office shows, and its post office answers
// every range of heads with none. The client checks each seen head with a
// bounded number of requests and stops, whatever the epochs (section
// 16.10): a range wider than kt.MaxGossipEpochs is not fetched, an answer
// that does not hold its whole range ends the check, the epochs never
// wrap around, and a seen head above the last epoch is ignored (section
// 16.5).
func TestSeenHeadsFarApart(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name         string
		mine, seen   uint64
		headsAnswers bool // the range is narrow enough to be fetched
	}{
		{"far ahead", 0, 1 << 40, false},
		{"near the top", 0, dearpost.MaxKTEpoch - 1, false},
		{"at the top", dearpost.MaxKTEpoch - 100, dearpost.MaxKTEpoch, true},
		{"above the top", dearpost.MaxKTEpoch - 100, dearpost.MaxKTEpoch + 1, false},
		{"far above the top", 0, math.MaxUint64, false},
		{"empty answer", 0, 3, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newTestLog(t, "evil.test", now)
			sign := func(epoch uint64) dearpost.SignedHead {
				h := dearpost.SignedHead{Head: dearpost.TreeHead{V: dearpost.Version, Log: "evil.test", Epoch: epoch, Time: uint64(now.Unix()),
					Root: make([]byte, 32), VRFKey: l.vrf.Public(), Prev: make([]byte, 32)}, Cosigs: []dearpost.Cosignature{}}
				if epoch == 0 {
					h = l.head
				}
				if err := h.Sign(l.key); err != nil {
					t.Fatal(err)
				}
				return h
			}
			latest := sign(c.mine)
			var requests, headRequests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", dearpost.ContentType)
				switch {
				case strings.HasSuffix(r.URL.Path, "/heads"):
					headRequests.Add(1)
					w.Write(dearpost.MustMarshal(dearpost.KTHeadsResponse{Descriptor: l.desc, Heads: []dearpost.TreeHead{}}))
				case r.URL.Path == "/v0/kt/log/evil.test":
					w.Write(dearpost.MustMarshal(dearpost.KTLogResponse{Descriptor: l.desc, Head: latest}))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			d, err := dearpost.NewDevice("anna@a.test", nil, now)
			if err != nil {
				t.Fatal(err)
			}
			cl := New(srv.URL, d)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- cl.CheckSeenHeads(ctx, []dearpost.SeenHead{sign(c.seen).Seen()}) }()
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				cancel()
				t.Fatalf("still asking after 10 seconds: %d requests", requests.Load())
			}
			if n := requests.Load(); n > 2 {
				t.Fatalf("%d requests for one seen head", n)
			}
			if got := headRequests.Load() > 0; got != c.headsAnswers {
				t.Fatalf("heads asked for: %v", got)
			}
			if c.headsAnswers && !errors.Is(err, kt.ErrInvalid) {
				t.Fatalf("an answer without the heads asked for: %v", err)
			}
			if !c.headsAnswers && err != nil {
				t.Fatalf("a seen head too far away: %v", err)
			}
		})
	}
}
