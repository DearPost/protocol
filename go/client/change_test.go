package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// movesOffice answers lookups from a table: an address in use with its
// record, one left with address-moved, one closed with an optional pointer.
// Its log proves every record it serves and every address it does not know,
// as clients accept no record without a proof (section 16.7).
type movesOffice struct {
	t      *testing.T
	log    *testLog
	inUse  map[string]dearpost.AddressRecord
	left   map[string]dearpost.ErrorResponse
	closed map[string]*dearpost.MovePointer
}

func (o *movesOffice) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", dearpost.ContentType)
	address, ok := strings.CutPrefix(r.URL.Path, "/v0/address/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rec, ok := o.inUse[address]; ok {
		w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: rec, KTProof: o.log.proof(o.t, address, []dearpost.AddressRecord{rec})}))
		return
	}
	if e, ok := o.left[address]; ok {
		if e.Record != nil {
			e.KTProof = o.log.proof(o.t, address, []dearpost.AddressRecord{*e.Record})
		}
		w.WriteHeader(http.StatusGone)
		w.Write(dearpost.MustMarshal(e))
		return
	}
	if m, ok := o.closed[address]; ok {
		w.WriteHeader(http.StatusGone)
		w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Move: m}))
		return
	}
	w.WriteHeader(http.StatusNotFound)
	w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress, KTProof: o.log.proof(o.t, address, nil)}))
}

func TestFollow(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	anna, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	key := anna.Identity.Public()
	other, _ := dearpost.NewSigningKey()
	otherKey := other.Public()
	record := func(id *dearpost.SigningKey, address string) dearpost.AddressRecord {
		d, err := dearpost.NewDevice(address, id, now)
		if err != nil {
			t.Fatal(err)
		}
		r, err := dearpost.NewRecord(id, address, 1, []dearpost.DeviceCertificate{d.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	pointer := func(id *dearpost.SigningKey, from, to string) *dearpost.MovePointer {
		m, err := dearpost.NewMovePointer(id, from, to, now)
		if err != nil {
			t.Fatal(err)
		}
		return &m
	}
	moved := func(id *dearpost.SigningKey, from, to string) dearpost.ErrorResponse {
		r := record(id, from)
		return dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Record: &r, Move: pointer(id, from, to)}
	}
	follow := func(o *movesOffice, address string, pinned *dearpost.HybridPublicKey) (dearpost.AddressRecord, error) {
		o.t, o.log = t, newTestLog(t, "a.test", now)
		srv := httptest.NewServer(o)
		defer srv.Close()
		c := New(srv.URL, anna)
		c.Now = func() time.Time { return now }
		return c.Follow(ctx, address, pinned)
	}
	id := anna.Identity

	// One change, and a chain of them that was never renewed.
	o := &movesOffice{inUse: map[string]dearpost.AddressRecord{"ccc@a.test": record(id, "ccc@a.test")},
		left: map[string]dearpost.ErrorResponse{"aaa@a.test": moved(id, "aaa@a.test", "bbb@a.test"), "bbb@a.test": moved(id, "bbb@a.test", "ccc@a.test")}}
	for _, from := range []string{"aaa@a.test", "bbb@a.test", "ccc@a.test"} {
		for _, pinned := range []*dearpost.HybridPublicKey{nil, &key} {
			if rec, err := follow(o, from, pinned); err != nil || rec.Address != "ccc@a.test" {
				t.Errorf("from %s: %s %v", from, rec.Address, err)
			}
		}
	}
	// The contact's key is checked at the first address already.
	var kc *KeyChangedError
	if _, err := follow(o, "aaa@a.test", &otherKey); !errors.As(err, &kc) {
		t.Errorf("another key pinned: %v", err)
	}

	// At most MaxMoveHops pointers, and never in a circle.
	o = &movesOffice{left: map[string]dearpost.ErrorResponse{}, inUse: map[string]dearpost.AddressRecord{}}
	names := []string{"hop0@a.test", "hop1@a.test", "hop2@a.test", "hop3@a.test", "hop4@a.test", "hop5@a.test"}
	for i := 0; i+1 < len(names); i++ {
		o.left[names[i]] = moved(id, names[i], names[i+1])
	}
	o.inUse[names[len(names)-1]] = record(id, names[len(names)-1])
	if _, err := follow(o, names[0], nil); !errors.Is(err, ErrMoveLoop) {
		t.Errorf("%d pointers: %v", len(names)-1, err)
	}
	if rec, err := follow(o, names[1], nil); err != nil || rec.Address != names[len(names)-1] {
		t.Errorf("%d pointers: %v", dearpost.MaxMoveHops, err)
	}
	o = &movesOffice{left: map[string]dearpost.ErrorResponse{"aaa@a.test": moved(id, "aaa@a.test", "bbb@a.test"), "bbb@a.test": moved(id, "bbb@a.test", "aaa@a.test")}}
	if _, err := follow(o, "aaa@a.test", nil); !errors.Is(err, ErrMoveLoop) {
		t.Errorf("a circle: %v", err)
	}

	// A pointer to somebody else's address leads nowhere, whoever signed it.
	o = &movesOffice{inUse: map[string]dearpost.AddressRecord{"mallory@a.test": record(other, "mallory@a.test")},
		left: map[string]dearpost.ErrorResponse{"aaa@a.test": moved(id, "aaa@a.test", "mallory@a.test")}}
	for _, pinned := range []*dearpost.HybridPublicKey{nil, &key} {
		if _, err := follow(o, "aaa@a.test", pinned); !errors.Is(err, dearpost.ErrMovedKeyChanged) {
			t.Errorf("to another person, pinned %v: %v", pinned != nil, err)
		}
	}

	// Answers that do not verify name no address.
	bad := map[string]func(*dearpost.ErrorResponse){
		"a pointer signed by another key": func(e *dearpost.ErrorResponse) { e.Move = pointer(other, "aaa@a.test", "bbb@a.test") },
		"a pointer from another address":  func(e *dearpost.ErrorResponse) { e.Move = pointer(id, "xxx@a.test", "bbb@a.test") },
		"the record of another address": func(e *dearpost.ErrorResponse) {
			r := record(id, "xxx@a.test")
			e.Record = &r
		},
		"no record": func(e *dearpost.ErrorResponse) { e.Record = nil },
		"a record that does not verify": func(e *dearpost.ErrorResponse) {
			r := *e.Record
			r.Version++
			e.Record = &r
		},
	}
	for name, edit := range bad {
		e := moved(id, "aaa@a.test", "bbb@a.test")
		edit(&e)
		o = &movesOffice{inUse: map[string]dearpost.AddressRecord{"bbb@a.test": record(id, "bbb@a.test")}, left: map[string]dearpost.ErrorResponse{"aaa@a.test": e}}
		if rec, err := follow(o, "aaa@a.test", nil); err == nil || IsCode(err, dearpost.ErrCodeAddressMoved) && rec.Address != "" {
			t.Errorf("%s: %s %v", name, rec.Address, err)
		}
	}

	// A closed address with a pointer: followed only under the key pinned
	// for the contact, since no record comes with it.
	o = &movesOffice{inUse: map[string]dearpost.AddressRecord{"bbb@a.test": record(id, "bbb@a.test")},
		closed: map[string]*dearpost.MovePointer{"aaa@a.test": pointer(id, "aaa@a.test", "bbb@a.test"), "zzz@a.test": nil}}
	if rec, err := follow(o, "aaa@a.test", &key); err != nil || rec.Address != "bbb@a.test" {
		t.Errorf("closed, pinned: %s %v", rec.Address, err)
	}
	for _, pinned := range []*dearpost.HybridPublicKey{nil, &otherKey} {
		if _, err := follow(o, "aaa@a.test", pinned); !IsCode(err, dearpost.ErrCodeAddressClosed) {
			t.Errorf("closed, pinned %v: %v", pinned != nil, err)
		}
	}
	if _, err := follow(o, "zzz@a.test", &key); !IsCode(err, dearpost.ErrCodeAddressClosed) {
		t.Errorf("closed without a pointer: %v", err)
	}
}

// A contact follows its person by a lookup, by a letter and by a notice,
// keeps the addresses it had and never takes the address of another key.
func TestContactMoves(t *testing.T) {
	k := &Contact{Address: "aaa@a.test"}
	k.move("bbb@a.test")
	k.move("ccc@a.test")
	k.move("aaa@a.test")
	if k.Address != "aaa@a.test" || strings.Join(k.Former, ",") != "ccc@a.test,bbb@a.test" {
		t.Fatalf("%s, former %v", k.Address, k.Former)
	}
}

// A change of address whose answer was lost, or could not be checked, is
// asked for again with the same bytes until the device has the new address
// (section 6.8): the post office may have changed it already, and nothing
// else tells the device.
func TestChangeAddressUntilTheDeviceHasIt(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	const from, to = "anna@a.test", "anna2@a.test"
	refuse := func(status int, code string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(status)
			if code == "" {
				w.Write([]byte("<html>Request Timeout</html>"))
				return
			}
			w.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: code}))
		}
	}
	for _, c := range []struct {
		name  string
		first func(http.ResponseWriter) // the answer to the first request; nil: one whose proof does not hold
		keeps bool
	}{
		{"an answer that does not verify", nil, true},
		{"an empty answer", func(w http.ResponseWriter) { w.WriteHeader(http.StatusCreated) }, true},
		{"408", refuse(408, dearpost.ErrCodeSlowUpload), true},
		{"429", refuse(429, dearpost.ErrCodeRateLimited), true},
		{"unauthorized, as for a wrong clock", refuse(401, dearpost.ErrCodeUnauthorized), true},
		{"a web server's 404", refuse(404, ""), true},
		{"the office fails", refuse(500, "internal"), true},
		{"the name is taken", refuse(409, dearpost.ErrCodeConflict), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			anna, err := dearpost.NewDevice(from, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := dearpost.NewRecord(anna.Identity, from, 1, []dearpost.DeviceCertificate{anna.Cert}, nil)
			if err != nil {
				t.Fatal(err)
			}
			log := newTestLog(t, "a.test", now)
			var bodies [][]byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", dearpost.ContentType)
				switch r.URL.Path {
				case "/v0/address/" + from:
					w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: rec, KTProof: log.proof(t, from, []dearpost.AddressRecord{rec})}))
				case "/v0/settings":
					w.Write(dearpost.MustMarshal(dearpost.SettingsResponse{}))
				case dearpost.PathAddressChange:
					body, _ := io.ReadAll(r.Body)
					bodies = append(bodies, body)
					if len(bodies) == 1 && c.first != nil {
						c.first(w)
						return
					}
					var ch dearpost.AddressChange
					if err := dearpost.Unmarshal(body, &ch); err != nil {
						t.Error(err)
					}
					p := log.proof(t, to, []dearpost.AddressRecord{*ch.Record})
					if len(bodies) == 1 {
						p.VRFProof[0] ^= 1
					}
					w.WriteHeader(http.StatusCreated)
					w.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: *ch.Record, KTProof: p}))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			cl := New(srv.URL, anna)
			if _, err := cl.ChangeAddress(ctx, to, ChangeOptions{}); err == nil {
				t.Fatal("changed at once")
			}
			if anna.Address != from {
				t.Fatalf("the device has %s", anna.Address)
			}
			if !c.keeps {
				if cl.PendingChange != nil {
					t.Fatal("a refused change stays")
				}
				return
			}
			if _, err := cl.ChangeAddress(ctx, to, ChangeOptions{}); err != nil {
				t.Fatalf("again: %v", err)
			}
			if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
				t.Fatal("another change was asked for")
			}
			if anna.Address != to || cl.PendingChange != nil {
				t.Fatalf("the device has %s, pending %v", anna.Address, cl.PendingChange != nil)
			}
		})
	}
}
