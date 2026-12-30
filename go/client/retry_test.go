package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// An upload or a download that gets nowhere ends after FetchAttempts tries
// in a row, each after a longer wait than the one before (section 9.2):
// also when the post office answers every part and takes none.
func TestTransfersThatGetNowhereEnd(t *testing.T) {
	defer func(d time.Duration) { retryBase = d }(retryBase)
	retryBase = time.Millisecond
	const least = 32 * time.Millisecond // half of 1+2+4+...+64
	status := func(w http.ResponseWriter) {
		w.Write(dearpost.MustMarshal(dearpost.UploadStatus{UploadID: dearpost.RandomBytes(16), Expires: 1 << 40}))
	}
	for name, part := range map[string]func(http.ResponseWriter){
		"takes nothing": status,
		"another request holds it": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusConflict)
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeConflict}))
		},
		"breaks": func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
	} {
		t.Run(name, func(t *testing.T) {
			var parts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPut:
					parts.Add(1)
					part(w)
					return
				case http.MethodPost:
					w.WriteHeader(http.StatusCreated)
				}
				status(w)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			env := dearpost.Envelope{V: dearpost.Version, EnvelopeID: dearpost.RandomBytes(16), To: "boris@b.test", Ciphertext: dearpost.RandomBytes(3 * dearpost.UploadChunk)}
			start := time.Now()
			err := newTestClient(t, srv.URL).SendUpload(ctx, env, UploadOptions{})
			if err == nil || ctx.Err() != nil {
				t.Fatalf("after %d parts: %v", parts.Load(), err)
			}
			if took := time.Since(start); parts.Load() != FetchAttempts || took < least {
				t.Errorf("%d parts in %v", parts.Load(), took)
			}
		})
	}
	t.Run("download", func(t *testing.T) {
		var tries atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			tries.Add(1)
			panic(http.ErrAbortHandler)
		}))
		defer srv.Close()
		start := time.Now()
		if _, err := newTestClient(t, srv.URL).FetchEnvelope(context.Background(), dearpost.RandomBytes(16), 1000); err == nil {
			t.Fatal("no error")
		}
		if took := time.Since(start); tries.Load() < FetchAttempts || took < least {
			t.Errorf("%d tries in %v", tries.Load(), took)
		}
	})
}

func newTestClient(t *testing.T, url string) *Client {
	t.Helper()
	d, err := dearpost.NewDevice("anna@a.test", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return New(url, d)
}
