package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// TestAnswersOfALaterVersion: a post office may add optional fields to any
// answer (section 3.2). The client reads what it knows and goes on, whatever
// else is there and however deep, and takes a field that is absent as not
// said.
func TestAnswersOfALaterVersion(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	until := now.Add(7 * 24 * time.Hour)
	later := map[string]any{"a": []any{uint64(1), "x", map[string]any{"deep": []byte{1}}}}
	var status int
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dearpost.ContentType)
		w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
		w.WriteHeader(status)
		w.Write(dearpost.MustMarshal(body))
	}))
	defer srv.Close()
	dev, err := dearpost.NewDevice("vera@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, dev)
	c.Now = func() time.Time { return now }
	ctx := context.Background()

	for _, said := range []bool{true, false} {
		status, body = http.StatusForbidden, map[string]any{"error": dearpost.ErrCodeChangeLimit, "later": later}
		if said {
			body["until"] = uint64(until.Unix())
		}
		_, err := c.DeleteAddress(ctx)
		var e *APIError
		if !errors.As(err, &e) || e.Code != dearpost.ErrCodeChangeLimit || e.Until.IsZero() == said || said && !e.Until.Equal(until) {
			t.Fatalf("a refusal: %+v", err)
		}

		status, body = http.StatusAccepted, map[string]any{"at": uint64(until.Unix()), "later": later}
		if said {
			body["place_at"] = uint64(until.Unix() + 60)
		}
		d, err := c.DeleteAddress(ctx)
		if err != nil || !d.At.Equal(until) || d.PlaceAt.IsZero() == said || said && !d.PlaceAt.Equal(until.Add(time.Minute)) {
			t.Fatalf("a deletion: %+v %v", d, err)
		}

		status, body = http.StatusOK, map[string]any{"old_email_here": true, "changes_left": uint64(0), "later": later}
		if said {
			body["changes_next"], body["addresses_left"] = uint64(until.Unix()), uint64(2)
		}
		_, s, err := c.Settings(ctx)
		if err != nil || *s.ChangesLeft != 0 || (s.AddressesLeft != nil) != said || (s.ChangesNext != 0) != said {
			t.Fatalf("settings: %+v %v", s, err)
		}

		status, body = http.StatusOK, map[string]any{"later": later, "domains": []any{map[string]any{"domain": "example.org", "state": "active", "later": later}}}
		if list, err := c.Domains(ctx); err != nil || len(list) != 1 || list[0].State != dearpost.DomainActive {
			t.Fatalf("domains: %+v %v", list, err)
		}
	}
}
