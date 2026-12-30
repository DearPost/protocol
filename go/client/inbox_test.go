package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// inboxOffice serves an inbox as a post office does: pages of page items
// from the oldest that waits, of which an acknowledged one waits no longer.
type inboxOffice struct {
	t     *testing.T
	page  int
	items []map[string]any // as a later version may write them
	pages int

	bodies  map[string][]byte // of envelopes listed without them, by id
	fetched []string
}

func (o *inboxOffice) id(it map[string]any) []byte {
	if id, ok := it["id"].([]byte); ok {
		return id
	}
	for _, k := range []string{"return", "device", "later"} {
		if m, ok := it[k].(map[string]any); ok {
			for _, f := range []string{"id", "envelope_id"} {
				if id, ok := m[f].([]byte); ok {
					return id
				}
			}
		}
	}
	return nil
}

func (o *inboxOffice) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v0/inbox":
		o.pages++
		n := min(o.page, len(o.items))
		out := map[string]any{"items": o.items[:n]}
		if n < len(o.items) {
			out["more"] = true
		}
		w.Write(dearpost.MustMarshal(out))
	case "/v0/inbox/ack":
		body, _ := io.ReadAll(r.Body)
		var req dearpost.AckRequest
		if err := dearpost.Unmarshal(body, &req); err != nil {
			o.t.Error(err)
		}
		for _, a := range req.Acks {
			o.items = slices.DeleteFunc(o.items, func(it map[string]any) bool {
				return it["kind"] == a.Kind && bytes.Equal(o.id(it), a.ID)
			})
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		id := strings.TrimPrefix(r.URL.Path, "/v0/items/envelope/")
		o.fetched = append(o.fetched, id)
		if b, ok := o.bodies[id]; ok {
			w.Write(b)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNotFound}))
	}
}

// An envelope that cannot be downloaded, such as one whose 7 days ended
// meanwhile, keeps nothing behind it from being read: the letters there
// arrive and the returns are acted on (section 9.6). It is not
// acknowledged. Envelopes listed without their body are fetched one by
// one, each once the one before was taken, so that a page of large letters
// is never in memory as a whole.
func TestReadInboxPastAnEnvelopeThatDoesNotCome(t *testing.T) {
	listed := func(id, body []byte) map[string]any {
		return map[string]any{"kind": "envelope", "id": id, "size": uint64(len(body))}
	}
	var ids [][]byte
	bodies := map[string][]byte{}
	for range 3 {
		id := dearpost.RandomBytes(16)
		ids = append(ids, id)
		bodies[dearpost.B64(id)] = dearpost.MustMarshal(dearpost.Envelope{V: dearpost.Version, EnvelopeID: id, To: "anna@a.test", Keys: []dearpost.SealedKey{{DeviceID: dearpost.RandomBytes(16)}},
			Nonce: dearpost.RandomBytes(12), Ciphertext: dearpost.RandomBytes(100)})
	}
	delete(bodies, dearpost.B64(ids[0]))
	back := dearpost.RandomBytes(16)
	o := &inboxOffice{t: t, page: 100, bodies: bodies, items: []map[string]any{listed(ids[0], make([]byte, 500)), listed(ids[1], bodies[dearpost.B64(ids[1])]),
		{"kind": "return", "return": map[string]any{"envelope_id": back, "reason": "expired"}}, listed(ids[2], bodies[dearpost.B64(ids[2])])}}
	srv := httptest.NewServer(o)
	defer srv.Close()
	var got [][]byte
	err := newTestClient(t, srv.URL).ReadInbox(context.Background(), func(it dearpost.InboxItem) (bool, error) {
		if it.Kind == dearpost.ItemEnvelope && it.Envelope == nil {
			t.Error("asked about an envelope that did not come")
		}
		got = append(got, it.ID())
		if n := len(o.fetched); n > len(got)+1 {
			t.Errorf("%d fetched before letter %d was taken", n, len(got))
		}
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(got, [][]byte{ids[1], back, ids[2]}, bytes.Equal) || len(o.items) != 1 {
		t.Fatalf("took %x, %d wait", got, len(o.items))
	}
}

// An item of a kind the device does not know, such as "device" for the apps
// that came before it, is skipped without an acknowledgement and stays. It
// stops neither the items behind it nor the end of the inbox, on which the
// hidden copies of sent letters depend.
func TestReadInboxPastUnknownKinds(t *testing.T) {
	d, err := dearpost.NewDevice("anna@a.test", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	later := func() map[string]any {
		return map[string]any{"kind": "later", "later": map[string]any{"id": dearpost.RandomBytes(16), "version": uint64(4)}}
	}
	ret := func(id []byte) map[string]any {
		return map[string]any{"kind": "return", "return": map[string]any{"envelope_id": id, "reason": "expired"}}
	}
	var ids [][]byte
	for range 5 {
		ids = append(ids, dearpost.RandomBytes(16))
	}
	o := &inboxOffice{t: t, page: 3, items: []map[string]any{later(), ret(ids[0]), ret(ids[1]), later(), ret(ids[2]), ret(ids[3]), ret(ids[4])}}
	srv := httptest.NewServer(o)
	defer srv.Close()
	c := New(srv.URL, d)
	var got [][]byte
	leave := ids[2]
	read := func() error {
		got = nil
		return c.ReadInbox(context.Background(), func(it dearpost.InboxItem) (bool, error) {
			got = append(got, it.ID())
			return !bytes.Equal(it.ID(), leave), nil
		})
	}
	// Two unknown items and the one left fill a page of three: what waits
	// behind them could not be read, and the client says so instead of
	// taking it for the end.
	if err := read(); !errors.Is(err, ErrInboxStuck) {
		t.Fatalf("want ErrInboxStuck, got %v", err)
	}
	if len(got) != 3 || len(o.items) != 5 {
		t.Fatalf("took %d, %d wait", len(got), len(o.items))
	}
	// A real page is a hundred items, and an address has few of these.
	o.page = 100
	if err := read(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !bytes.Equal(got[2], ids[4]) || len(o.items) != 3 {
		t.Fatalf("took %x, %d wait", got, len(o.items))
	}
	leave = nil
	pages := o.pages
	if err := read(); err != nil || len(got) != 1 || len(o.items) != 2 || o.pages != pages+1 {
		t.Fatalf("%v, took %d, %d wait, %d pages", err, len(got), len(o.items), o.pages-pages)
	}
	if err := read(); err != nil || len(got) != 0 {
		t.Fatalf("only unknown items: %v, took %d", err, len(got))
	}
}
