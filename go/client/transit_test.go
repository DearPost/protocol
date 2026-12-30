package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// refusal is an answer of the fake post office; the zero value accepts.
type refusal struct {
	status int
	code   string // "": an answer that is not of the protocol
	taken  bool   // an envelope is accepted before this answer
	hangUp bool   // the connection breaks instead of an answer
	empty  bool   // an answer without a body
}

var noAnswer = refusal{hangUp: true}

// transitWorld is a sender whose app is opened now and then, their post
// office, and one device of the recipient that fetches at the end.
type transitWorld struct {
	t       *testing.T
	now     time.Time
	sender  *dearpost.Device
	boris   *dearpost.Device
	claim   refusal // of claims
	post    refusal // of envelopes
	log     *testLog
	claims  int
	posts   int
	lookup  string              // what a lookup finds: "" the record, "gone" or "unproven"
	arrived []dearpost.Envelope // accepted, each once
	saved   []byte              // the letter as the app stored it last
	srv     *httptest.Server
	serving sync.Mutex // held while a request is answered
}

func newTransitWorld(t *testing.T) *transitWorld {
	now := time.Now()
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	boris, _ := dearpost.NewDevice("boris@b.test", nil, now)
	w := &transitWorld{t: t, now: now, sender: sender, boris: boris}
	w.srv = httptest.NewServer(w)
	t.Cleanup(w.srv.Close)
	return w
}

func (w *transitWorld) refuse(rw http.ResponseWriter, r refusal) {
	if r.hangUp {
		panic(http.ErrAbortHandler)
	}
	rw.WriteHeader(r.status)
	if r.empty {
		return
	}
	if r.code == "" {
		io.WriteString(rw, "<html>Bad Gateway</html>")
		return
	}
	rw.Write(dearpost.MustMarshal(dearpost.ErrorResponse{Error: r.code}))
}

func (w *transitWorld) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.serving.Lock()
	defer w.serving.Unlock()
	rw.Header().Set("Content-Type", dearpost.ContentType)
	rw.Header().Set("Date", w.now.UTC().Format(http.TimeFormat))
	switch r.URL.Path {
	case "/v0/address/boris@b.test/prekeys":
		w.claims++
		if w.claim != (refusal{}) {
			w.refuse(rw, w.claim)
			return
		}
		rec := w.record()
		keys, _ := w.boris.MakePrekeys(1, false, w.now)
		rw.Write(dearpost.MustMarshal(dearpost.PrekeyBundle{Record: rec, Prekeys: keys, KTProof: w.log.proof(w.t, w.boris.Address, []dearpost.AddressRecord{rec})}))
	case "/v0/address/boris@b.test":
		if w.lookup == "" {
			rec := w.record()
			rw.Write(dearpost.MustMarshal(dearpost.LookupResponse{Record: rec, KTProof: w.log.proof(w.t, w.boris.Address, []dearpost.AddressRecord{rec})}))
			return
		}
		no := dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress}
		if w.lookup == "gone" {
			no.KTProof = w.log.proof(w.t, w.boris.Address, nil)
		}
		rw.WriteHeader(http.StatusNotFound)
		rw.Write(dearpost.MustMarshal(no))
	case "/v0/envelopes":
		w.posts++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.t.Error(err)
		}
		if w.post == (refusal{}) || w.post.taken {
			var env dearpost.Envelope
			if err := dearpost.Unmarshal(body, &env); err != nil {
				w.t.Error(err)
			}
			known := false
			for _, e := range w.arrived {
				known = known || bytes.Equal(e.EnvelopeID, env.EnvelopeID)
			}
			if !known {
				w.arrived = append(w.arrived, env)
			}
		}
		if w.post != (refusal{}) {
			w.refuse(rw, w.post)
			return
		}
		rw.WriteHeader(http.StatusAccepted)
	default:
		http.NotFound(rw, r)
	}
}

func (w *transitWorld) record() dearpost.AddressRecord {
	rec, err := dearpost.NewRecord(w.boris.Identity, w.boris.Address, 1, []dearpost.DeviceCertificate{w.boris.Cert}, nil)
	if err != nil {
		w.t.Error(err)
	}
	return rec
}

// write stores a letter written now, as Send in an app does before
// anything else.
func (w *transitWorld) write() {
	w.saved = dearpost.MustMarshal(Transit{Letter: dearpost.Letter{Type: dearpost.LetterTypeLetter, From: w.sender.Address, To: w.boris.Address,
		Written: uint64(w.now.Unix()) / 60 * 60, Body: "Dear Boris", Photos: []dearpost.Photo{}}})
}

func (w *transitWorld) load() *Transit {
	w.t.Helper()
	var tr Transit
	if err := dearpost.Unmarshal(w.saved, &tr); err != nil {
		w.t.Fatal(err)
	}
	return &tr
}

// open is the app opened anew: a new client reads the letter from its
// storage and tries it once.
func (w *transitWorld) open(inboxRead bool) (Fate, error) {
	w.t.Helper()
	w.log = newTestLog(w.t, "b.test", w.now)
	c := New(w.srv.URL, w.sender)
	c.Now = func() time.Time { return w.now }
	tr := w.load()
	f, err := c.Deliver(context.Background(), tr, inboxRead, func() error { w.saved = dearpost.MustMarshal(tr); return nil })
	// A request that got no answer may still be on its way out.
	w.serving.Lock()
	defer w.serving.Unlock()
	return f, err
}

// shown opens what arrived, in the order given, on a device that fetches it
// all from its post office, and returns how many letters it shows.
func (w *transitWorld) shown(order ...int) int {
	w.t.Helper()
	var seen dearpost.SeenEnvelopes
	n := 0
	for _, i := range order {
		sl, err := w.boris.Open(w.arrived[i])
		if err != nil {
			w.t.Fatalf("envelope %d: %v", i, err)
		}
		if err := dearpost.CheckSentWhileActive(sl.SenderCert, uint64(w.now.Unix()), w.now); err != nil {
			w.t.Fatal(err)
		}
		if seen.Take(sl) == dearpost.TakenNew {
			n++
		}
	}
	return n
}

const day = 24 * time.Hour

// Written without a connection, the app closed, opened a month later: the
// letter leaves, whatever number of days passed.
func TestTransitLeavesAfterAMonth(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	written := w.load().Letter.Written
	w.claim = noAnswer
	if f, err := w.open(true); f != Waits || err == nil {
		t.Fatalf("without a connection: %v, %v", f, err)
	}
	w.now = w.now.Add(30 * day)
	w.claim = refusal{}
	if f, err := w.open(true); f != Accepted || err != nil {
		t.Fatalf("a month later: %v, %v", f, err)
	}
	if len(w.arrived) != 1 || w.shown(0) != 1 {
		t.Fatalf("%d envelopes arrived", len(w.arrived))
	}
	tr := w.load()
	if tr.Letter.Written != written || tr.Days != 0 || tr.FirstAccepted != uint64(w.now.Unix()) || len(tr.Behind) != 0 {
		t.Fatalf("kept %+v", tr)
	}
}

// The post office took the envelope and its answer was lost. Within 6 days
// the same envelope goes again; after that the letter is sealed anew, only
// once the inbox was read, and the recipient sees it once in either order.
// An answer 408 is a lost one too (section 9.2).
func TestTransitAnswerLost(t *testing.T) {
	for name, answer := range map[string]refusal{
		"no answer": {hangUp: true, taken: true},
		"408":       {status: 408, code: dearpost.ErrCodeSlowUpload, taken: true},
	} {
		t.Run(name, func(t *testing.T) { transitAnswerLost(t, answer) })
	}
}

func transitAnswerLost(t *testing.T, answer refusal) {
	w := newTransitWorld(t)
	w.write()
	w.post = answer
	if f, err := w.open(false); f != Waits || err == nil {
		t.Fatalf("%v, %v", f, err)
	}
	first := w.arrived[0]

	w.now = w.now.Add(6*day - time.Minute)
	if f, _ := w.open(false); f != Waits || w.claims != 1 || w.posts != 2 || len(w.arrived) != 1 {
		t.Fatalf("after nearly 6 days: %v, %d claims, %d posts, %d arrived", f, w.claims, w.posts, len(w.arrived))
	}

	w.now = w.now.Add(4 * day)
	w.post = refusal{}
	if f, err := w.open(false); f != Waits || !errors.Is(err, ErrReadInboxFirst) || w.claims != 1 {
		t.Fatalf("sealed anew before the inbox was read: %v, %v", f, err)
	}
	// A return of the first envelope settles the letter.
	if f, ours := w.load().Return(dearpost.ReturnNotice{EnvelopeID: first.EnvelopeID, Reason: dearpost.ReturnExpired}, w.now); f != Returned || !ours {
		t.Fatalf("return of the envelope that arrived: %v, %v", f, ours)
	}
	if f, err := w.open(true); f != Accepted || err != nil || len(w.arrived) != 2 {
		t.Fatalf("sealed anew: %v, %v", f, err)
	}
	tr := w.load()
	if len(tr.Behind) != 1 || !bytes.Equal(tr.Behind[0], first.EnvelopeID) || bytes.Equal(tr.Envelope.EnvelopeID, first.EnvelopeID) {
		t.Fatalf("kept %+v", tr)
	}
	// Now the new envelope is on its way, and a late return of the first
	// says nothing.
	if _, ours := tr.Return(dearpost.ReturnNotice{EnvelopeID: first.EnvelopeID, Reason: dearpost.ReturnExpired}, w.now); ours {
		t.Fatal("a return of the envelope left behind decided about the one on its way")
	}
	if f, ours := tr.Return(dearpost.ReturnNotice{EnvelopeID: tr.Envelope.EnvelopeID, Reason: dearpost.ReturnExpired}, w.now); f != Returned || !ours {
		t.Fatal("a return of the envelope on its way was not taken")
	}
	// Each prekey opens once, so the order is tried on letters opened once.
	var letters []dearpost.SignedLetter
	for _, e := range w.arrived {
		sl, err := w.boris.Open(e)
		if err != nil {
			t.Fatal(err)
		}
		letters = append(letters, sl)
	}
	for _, order := range [][]int{{0, 1}, {1, 0}, {1}, {0, 1, 0, 1}} {
		var seen dearpost.SeenEnvelopes
		n := 0
		for _, i := range order {
			if seen.Take(letters[i]) == dearpost.TakenNew {
				n++
			}
		}
		if n != 1 {
			t.Errorf("order %v: shown %d times", order, n)
		}
	}
}

// Every envelope that may have arrived is named, the newest 8 of them, and
// one that was refused is not.
func TestTransitNamesWhatMayHaveArrived(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	may := []refusal{
		{hangUp: true}, {status: 502, code: dearpost.ErrCodeOfficeDown}, {status: 503, code: dearpost.ErrCodeOfficeDown},
		{status: 502}, {status: 500, code: "internal"}, {status: 404}, {status: 408, code: dearpost.ErrCodeSlowUpload},
	}
	var ids []string
	step := func(r refusal, named bool) {
		t.Helper()
		w.post = r
		w.open(true)
		if named {
			ids = append(ids, string(w.load().Envelope.EnvelopeID))
		}
		w.now = w.now.Add(7 * day)
	}
	step(refusal{status: 503, code: dearpost.ErrCodeCacheFull}, false)
	step(refusal{status: 429, code: dearpost.ErrCodeRateLimited}, false)
	for _, r := range may {
		step(r, true)
	}
	for range 4 {
		step(noAnswer, true)
	}
	w.post = refusal{}
	if f, err := w.open(true); f != Accepted {
		t.Fatalf("%v, %v", f, err)
	}
	sl, err := w.boris.Open(w.arrived[0])
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, id := range sl.Letter.Earlier {
		got = append(got, string(id))
	}
	if want := ids[len(ids)-dearpost.MaxEarlier:]; len(got) != len(want) || got[0] != want[0] || got[7] != want[7] {
		t.Fatalf("names %x, want %x", got, want)
	}
}

// What counts as a day, and what never does (section 8.4).
func TestTransitCountsDays(t *testing.T) {
	type c struct {
		name        string
		claim, post refusal
		counts      bool
	}
	r := func(status int, code string) refusal { return refusal{status: status, code: code} }
	cases := []c{
		{"the other office is down, on the claim", r(502, dearpost.ErrCodeOfficeDown), refusal{}, true},
		{"the other office is down, on the envelope", refusal{}, r(502, dearpost.ErrCodeOfficeDown), true},
		{"no prekeys", r(503, dearpost.ErrCodeNoPrekeys), refusal{}, true},
		{"stale-record twice", refusal{}, r(409, dearpost.ErrCodeStaleRecord), true},
		{"the envelope is refused as malformed", refusal{}, r(400, dearpost.ErrCodeBadRequest), true},
		{"forbidden", refusal{}, r(403, dearpost.ErrCodeForbidden), true},
		{"a code of a later version", refusal{}, r(418, "teapot"), true},

		{"no connection", noAnswer, refusal{}, false},
		{"the answer is lost", refusal{}, noAnswer, false},
		{"the own office is down", r(503, dearpost.ErrCodeOfficeDown), refusal{}, false},
		{"a web server before a dead own office", r(502, ""), refusal{}, false},
		{"a web server's 404", refusal{}, r(404, ""), false},
		{"a web server's page in place of the claim", r(200, ""), refusal{}, false},
		{"an empty answer to the claim", refusal{status: 200, empty: true}, refusal{}, false},
		{"the own office fails", r(500, "internal"), refusal{}, false},
		{"the cache is full", refusal{}, r(503, dearpost.ErrCodeCacheFull), false},
		{"too many requests", refusal{}, r(429, dearpost.ErrCodeRateLimited), false},
		{"too many new people", refusal{}, r(429, dearpost.ErrCodeFirstLetterLimit), false},
		{"busy", r(503, dearpost.ErrCodeBusy), refusal{}, false},
		{"unauthorized", r(401, dearpost.ErrCodeUnauthorized), refusal{}, false},
		{"the device waits", refusal{}, r(403, dearpost.ErrCodeDeviceWaiting), false},
		{"a slow connection", refusal{}, r(408, dearpost.ErrCodeSlowUpload), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newTransitWorld(t)
			w.write()
			w.claim, w.post = c.claim, c.post
			tries := 0
			for d := range 40 {
				// Twice a day: the second try of a day never counts.
				f, err := w.open(true)
				tries++
				if f == Returned {
					if !c.counts || d != 6 || tries != 13 {
						t.Fatalf("returned on day %d after %d tries: %v", d, tries, err)
					}
					return
				}
				w.now = w.now.Add(12 * time.Hour)
				if f, err = w.open(true); f != Waits || err == nil {
					t.Fatalf("day %d, second try: %v, %v", d, f, err)
				}
				tries++
				w.now = w.now.Add(12 * time.Hour)
			}
			if c.counts {
				t.Fatal("never came back")
			}
			if n := w.load().Days; n != 0 {
				t.Fatalf("%d days counted", n)
			}
		})
	}
}

// Days with the app closed are not counted: six counted days, a month
// away, and the next failure is only the seventh.
func TestTransitClosedAppCountsNothing(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	w.claim = refusal{status: 502, code: dearpost.ErrCodeOfficeDown}
	if f, _ := w.open(true); f != Waits {
		t.Fatal(f)
	}
	w.now = w.now.Add(60 * day)
	if f, _ := w.open(true); f != Waits || w.load().Days != 2 {
		t.Fatalf("%v after %d days", f, w.load().Days)
	}
	// The clock set back by 20 days does not stop the count for 20 days.
	w.now = w.now.Add(-20 * day)
	if f, _ := w.open(true); f != Waits || w.load().Days != 3 {
		t.Fatalf("%v after %d days", f, w.load().Days)
	}
}

// Answers that settle a letter bring it back at once.
func TestTransitSettledAtOnce(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	w.post = refusal{status: 413, code: dearpost.ErrCodeTooLarge}
	if f, err := w.open(true); f != Returned || !IsCode(err, dearpost.ErrCodeTooLarge) {
		t.Fatalf("%v, %v", f, err)
	}
	w = newTransitWorld(t)
	w.write()
	w.claim = refusal{status: 404, code: dearpost.ErrCodeNoPostOffice}
	if f, err := w.open(true); f != Returned || !IsCode(err, dearpost.ErrCodeNoPostOffice) {
		t.Fatalf("%v, %v", f, err)
	}
}

// Only 202 accepts a letter (section 9.5). A page that something in front
// of the post office answers with 200 leaves open whether it arrived, and
// so does 408 (section 9.2).
func TestTransitAcceptedOnlyBy202(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	for i := range 10 {
		w.post = refusal{status: 200}
		if i%2 == 1 {
			w.post = refusal{status: 408, code: dearpost.ErrCodeSlowUpload}
		}
		if f, err := w.open(true); f != Waits || err == nil {
			t.Fatalf("%v, %v", f, err)
		}
		if tr := w.load(); tr.Accepted != 0 || !tr.Unsettled || tr.Days != 0 {
			t.Fatalf("accepted %d, unsettled %v, %d days", tr.Accepted, tr.Unsettled, tr.Days)
		}
		w.now = w.now.Add(day)
		w.write()
	}
	w.post = refusal{}
	if f, err := w.open(true); f != Accepted {
		t.Fatalf("%v, %v", f, err)
	}
}

// An answer to an envelope that the address does not exist proves nothing:
// the post office may be wrong, or lie, and the person would write in the
// open. Only a lookup with its proof brings the letter back at once.
func TestTransitNoSuchAddressNeedsAProof(t *testing.T) {
	for lookup, fate := range map[string]Fate{"gone": Returned, "unproven": Waits, "": Waits} {
		w := newTransitWorld(t)
		w.write()
		w.post = noAnswer // sealed today, sent again by an app that does not know the address's log
		w.open(true)
		w.lookup, w.post = lookup, refusal{status: 404, code: dearpost.ErrCodeNoSuchAddress}
		f, err := w.open(true)
		if f != fate || err == nil || IsCode(err, dearpost.ErrCodeNoSuchAddress) != (fate == Returned) {
			t.Errorf("lookup %q: %v, %v", lookup, f, err)
		}
		if f == Waits && w.load().Days != 1 {
			t.Errorf("lookup %q: %d days counted", lookup, w.load().Days)
		}
	}
}

// A lost envelope: the letter goes again by itself for 7 days from the
// first acceptance, not from when it was written, and names the first.
func TestTransitLost(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	w.now = w.now.Add(30 * day) // written long before
	if f, err := w.open(true); f != Accepted {
		t.Fatal(f, err)
	}
	accepted := w.now
	lost := func() (Fate, bool) {
		tr := w.load()
		f, ours := tr.Return(dearpost.ReturnNotice{EnvelopeID: tr.Envelope.EnvelopeID, Reason: dearpost.ReturnLost}, w.now)
		w.saved = dearpost.MustMarshal(tr)
		return f, ours
	}
	w.now = accepted.Add(2 * day)
	if f, ours := lost(); f != Waits || !ours {
		t.Fatalf("lost: %v, %v", f, ours)
	}
	// Not even the own office's trouble makes it wait longer than 7 days.
	w.claim = refusal{status: 503, code: dearpost.ErrCodeOfficeDown}
	w.now = accepted.Add(7*day - time.Minute)
	if f, _ := w.open(true); f != Waits {
		t.Fatalf("before 7 days: %v", f)
	}
	saved := w.saved
	w.now = accepted.Add(7 * day)
	if f, _ := w.open(true); f != Returned {
		t.Fatalf("after 7 days: %v", f)
	}
	w.saved, w.claim = saved, refusal{}
	w.now = accepted.Add(3 * day)
	if f, err := w.open(true); f != Accepted || len(w.arrived) != 2 {
		t.Fatalf("sent again: %v, %v", f, err)
	}
	if n := w.shown(0, 1); n != 1 {
		t.Fatalf("shown %d times", n)
	}
	w.now = accepted.Add(8 * day)
	if f, ours := lost(); f != Returned || !ours {
		t.Fatalf("lost again after 7 days: %v, %v", f, ours)
	}
}

// The app is killed while an envelope leaves: what it stored before says
// that the envelope may have arrived. If it cannot store that, nothing
// leaves.
func TestTransitSavesBeforeItSends(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	w.log = newTestLog(t, "b.test", w.now)
	c := New(w.srv.URL, w.sender)
	full := errors.New("disk full")
	tr := w.load()
	if f, err := c.Deliver(context.Background(), tr, true, func() error { return full }); f != Waits || !errors.Is(err, full) || w.posts != 0 || tr.Days != 0 {
		t.Fatalf("%v, %v, %d posts", f, err, w.posts)
	}
	tr = w.load()
	w.log = newTestLog(t, "b.test", w.now)
	c = New(w.srv.URL, w.sender)
	saves := 0
	c.Deliver(context.Background(), tr, true, func() error {
		if saves++; saves == 1 {
			w.saved = dearpost.MustMarshal(tr) // killed after this
		}
		return nil
	})
	kept := w.load()
	if len(w.arrived) != 1 || kept.Envelope == nil || !kept.Unsettled || kept.Claimed == 0 || !bytes.Equal(kept.Envelope.EnvelopeID, w.arrived[0].EnvelopeID) {
		t.Fatalf("kept %+v", kept)
	}
	if f, err := w.open(false); f != Accepted || err != nil || len(w.arrived) != 1 {
		t.Fatalf("the same envelope again: %v, %v", f, err)
	}
}

// The person's decision for another key starts the count again and leaves
// the envelope for the old one behind.
func TestTransitToAnotherKey(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	w.post = noAnswer
	w.open(true)
	old := w.load().Envelope.EnvelopeID
	stranger, _ := dearpost.NewDevice(w.boris.Address, nil, w.now)
	w.boris = stranger
	w.post = refusal{}
	w.now = w.now.Add(7 * day)
	var kc *KeyChangedError
	if f, err := w.open(true); f != Waits || !errors.As(err, &kc) || w.load().Days != 1 {
		t.Fatalf("%v, %v", f, err)
	}
	tr := w.load()
	tr.ToKey(kc.Record.IdentityKey)
	w.saved = dearpost.MustMarshal(tr)
	if tr.Days != 0 || tr.Envelope != nil || !bytes.Equal(tr.Behind[0], old) {
		t.Fatalf("%+v", tr)
	}
	if f, err := w.open(true); f != Accepted {
		t.Fatal(f, err)
	}
}

// A letter written before the person changed their address, and sealed
// after it, comes from the address they have now: every recipient compares
// it with the certificate (sections 6.8 and 7.3).
func TestTransitAfterAChangeOfAddress(t *testing.T) {
	w := newTransitWorld(t)
	w.write()
	written := w.load().Letter.Written
	rec, err := dearpost.NewRecord(w.sender.Identity, w.sender.Address, 1, []dearpost.DeviceCertificate{w.sender.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := dearpost.ChangeRecord(w.sender.Identity, rec, "anna@new.test", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.sender.ChangeAddress(moved); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Hour)
	if f, err := w.open(true); f != Accepted || err != nil {
		t.Fatalf("%v, %v", f, err)
	}
	sl, err := w.boris.Open(w.arrived[0])
	if err != nil {
		t.Fatal(err)
	}
	if sl.Letter.From != "anna@new.test" || sl.Letter.Written != written {
		t.Fatalf("from %s, written %d", sl.Letter.From, sl.Letter.Written)
	}
}
