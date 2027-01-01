package client

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// dirServer serves one directory with an ETag and answers a conditional
// GET for it with 304.
type dirServer struct {
	mu       sync.Mutex
	doc      []byte
	status   int
	requests int
	cond     int // requests that carried If-None-Match
}

func (s *dirServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	tag := fmt.Sprintf("\"%x\"", sha256.Sum256(s.doc))
	if r.Header.Get("If-None-Match") != "" {
		s.cond++
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Header().Set("ETag", tag)
	w.Write(s.doc)
}

func (s *dirServer) serve(doc []byte, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.doc, s.status = doc, status
}

func (s *dirServer) count() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests, s.cond
}

// testDirectory signs directories that list the given primary domains,
// each witnessed by w.test, which also confirms the directory.
type testDirectory struct {
	t       *testing.T
	keys    []*dearpost.SigningKey
	shipped []dearpost.HybridPublicKey
	witness *dearpost.SigningKey
}

func newTestDirectory(t *testing.T) *testDirectory {
	d := &testDirectory{t: t}
	for range 3 {
		k, _ := dearpost.NewSigningKey()
		d.keys, d.shipped = append(d.keys, k), append(d.shipped, k.Public())
	}
	d.witness, _ = dearpost.NewSigningKey()
	return d
}

func (d *testDirectory) sign(issued time.Time, valid time.Duration, signers []int, domains ...string) []byte {
	d.t.Helper()
	dir := dearpost.Directory{V: dearpost.Version, Issued: uint64(issued.Unix()), ValidUntil: uint64(issued.Add(valid).Unix()),
		Witnesses:   []dearpost.DirectoryWitness{{Domain: "w.test", Operator: "Witness", Key: d.witness.Public()}},
		ConfirmedBy: []string{"w.test"}}
	for _, domain := range domains {
		k, _ := dearpost.NewSigningKey()
		dir.Offices = append(dir.Offices, dearpost.DirectoryOffice{Domains: []string{domain}, DomainKeyFingerprint: k.Public().Fingerprint(),
			Country: "SK", Operator: "Example", PrivacyPolicy: "https://" + domain + "/privacy/", Limits: "https://" + domain + "/limits/",
			AbuseContacts: []string{"abuse@" + domain}, Witnesses: []string{"w.test"}})
	}
	data, err := dearpost.BuildDirectory(dir)
	if err != nil {
		d.t.Fatal(err)
	}
	for _, i := range signers {
		if data, err = dearpost.SignDirectory(data, d.keys[i]); err != nil {
			d.t.Fatal(err)
		}
	}
	return d.confirm(data)
}

// confirm returns a signed directory as dearpost.DirectoryURL answers it,
// confirmed by w.test at the times given.
func (d *testDirectory) confirm(doc []byte, at ...time.Time) []byte {
	d.t.Helper()
	dir, err := dearpost.ParseDirectory(doc)
	if err != nil {
		d.t.Fatal(err)
	}
	var cs []dearpost.DirectoryConfirmation
	for _, t := range at {
		c, err := dearpost.ConfirmDirectory(dir, d.witness, t)
		if err != nil {
			d.t.Fatal(err)
		}
		cs = append(cs, c)
	}
	c, err := dir.WithConfirmations(cs...)
	if err != nil {
		d.t.Fatal(err)
	}
	return c.Answer()
}

// A directory that nobody signs again stays the newest as long as its
// confirmers say so, and a confirmed copy replaces the same one confirmed
// earlier.
func TestDirectoryKeeperConfirmations(t *testing.T) {
	ctx := context.Background()
	const day = 24 * time.Hour
	now := time.Unix(1_900_000_000, 0)
	td := newTestDirectory(t)
	srv := &dirServer{}
	hs := httptest.NewServer(srv)
	defer hs.Close()
	k := &DirectoryKeeper{Keys: td.shipped, URL: hs.URL, HTTP: hs.Client(), Now: func() time.Time { return now }}
	first, err := dearpost.ParseConfirmedDirectory(td.sign(now, 365*day, []int{0, 1}, "a.test"))
	if err != nil {
		t.Fatal(err)
	}
	doc := first.Bytes()
	offered := func() bool { _, err := k.Registration(); return err == nil }
	srv.serve(first.Answer(), 0)
	if err := k.Refresh(ctx); err != nil || !offered() {
		t.Fatalf("a directory just signed: %v", err)
	}
	now = now.Add(31 * day)
	if err := k.Refresh(ctx); err != nil || offered() {
		t.Fatalf("31 days old and not confirmed, still offered: %v", err)
	}
	if _, ok := k.Office("a.test"); !ok {
		t.Fatal("its requirements ended with its freshness")
	}
	// Three hundred days of weekly confirmations.
	for now.Before(time.Unix(1_900_000_000, 0).Add(330 * day)) {
		now = now.Add(7 * day)
		srv.serve(td.confirm(doc, now.Add(-time.Hour)), 0)
		if err := k.Refresh(ctx); err != nil || !offered() {
			t.Fatalf("confirmed an hour ago: %v", err)
		}
	}
	// A mirror with earlier confirmations takes nothing back.
	until := k.Current().FreshUntil(now)
	srv.serve(td.confirm(doc, now.Add(-20*day)), 0)
	now = now.Add(2 * day)
	if err := k.Refresh(ctx); err != nil || k.Current().FreshUntil(now) != until {
		t.Fatalf("earlier confirmations: %v", err)
	}
	// What is kept across a restart has its confirmations.
	k2 := &DirectoryKeeper{Keys: td.shipped, Now: k.Now}
	if err := k2.Load(k.State(), first.Answer()); err != nil || k2.Current().FreshUntil(now) != until {
		t.Fatalf("restart: %v", err)
	}
	// A copy signed by keys the app no longer ships counts as none kept: the
	// next fetch is due at once, though the last check was a moment ago.
	st := k.State()
	st.Copy = newTestDirectory(t).sign(now, 365*day, []int{0, 1}, "a.test")
	k3 := &DirectoryKeeper{Keys: td.shipped, URL: hs.URL, HTTP: hs.Client(), Now: k.Now}
	if err := k3.Load(st, first.Answer()); err != nil || k3.State().Checked != 0 || k3.State().ETag != "" {
		t.Fatalf("kept by an app with other keys: %v, %+v", err, k3.State().Checked)
	}
	if err := k3.Refresh(ctx); err != nil || k3.State().Checked != uint64(now.Unix()) {
		t.Fatalf("not fetched at once: %v", err)
	}
	// Nothing counts past valid_until.
	srv.serve(td.confirm(doc, now), 0)
	now = time.Unix(int64(first.ValidUntil), 0)
	k.Refresh(ctx)
	if offered() {
		t.Fatal("offered after its validity ended")
	}
}

// The file of keys in this repository reads as programs need it, and two of
// its keys signed the directory next to it.
func TestReadDirectoryKeys(t *testing.T) {
	keys, err := ReadDirectoryKeys("../../directory/keys.txt")
	if err != nil || len(keys) != 3 {
		t.Fatalf("%d keys: %v", len(keys), err)
	}
	data, err := os.ReadFile("../../directory/directory.cbor")
	if err != nil {
		t.Fatal(err)
	}
	d, err := dearpost.ParseDirectory(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifySignatures(keys); err != nil {
		t.Fatal(err)
	}
	line := func(k dearpost.HybridPublicKey) string { return "k " + dearpost.B64(dearpost.MustMarshal(k)) + "\n" }
	for what, c := range map[string]struct {
		text string
		ok   bool
	}{
		"two keys":      {"# comment\n\n" + line(keys[0]) + line(keys[1]), true},
		"one key twice": {line(keys[0]) + line(keys[0]), false},
		"not a key":     {line(keys[0]) + line(keys[1]) + "k AAAA\n", false},
		"empty":         {"", false},
	} {
		p := filepath.Join(t.TempDir(), "keys.txt")
		if err := os.WriteFile(p, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDirectoryKeys(p); (err == nil) != c.ok {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestDirectoryKeeper(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_900_000_000, 0)
	td := newTestDirectory(t)
	srv := &dirServer{}
	hs := httptest.NewServer(srv)
	defer hs.Close()
	k := &DirectoryKeeper{Keys: td.shipped, URL: hs.URL, HTTP: hs.Client(), Now: func() time.Time { return now }}

	// The app ships a copy that has expired by the time it starts: the
	// copy sets what key transparency requires, but no list is offered.
	shipped := td.sign(now.Add(-40*24*time.Hour), 30*24*time.Hour, []int{0, 1}, "a.test", "b.test")
	if err := k.Load(DirectoryState{}, shipped); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Registration(); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("list from an expired copy: %v", err)
	}
	if o, ok := k.Office("A.test"); !ok || len(o.Witnesses) != 1 {
		t.Fatal("an expired copy no longer applies to key transparency")
	}
	if p := kt.DirectoryPolicy(k)("b.test"); p.Witnesses.Quorum != 1 || p.DomainKeyFingerprint == nil {
		t.Fatalf("policy %+v", p)
	}

	// The server has a newer copy, which drops b.test.
	srv.serve(td.sign(now, 30*24*time.Hour, []int{1, 2}, "a.test"), 0)
	if err := k.RefreshForRegistration(ctx); err != nil {
		t.Fatal(err)
	}
	d, err := k.Registration()
	if err != nil || len(d.Offices) != 1 {
		t.Fatalf("list: %v", err)
	}
	if _, ok := k.Office("b.test"); ok {
		t.Fatal("an office the newer copy dropped is still listed")
	}
	st := k.State()
	if st.ETag == "" || st.Checked != uint64(now.Unix()) || string(st.Copy) != string(d.Answer()) {
		t.Fatalf("state %+v", st)
	}

	// At most once a day, then with a conditional GET.
	now = now.Add(23 * time.Hour)
	k.Refresh(ctx)
	k.RefreshForRegistration(ctx)
	if n, _ := srv.count(); n != 1 {
		t.Fatalf("%d requests within a day", n)
	}
	now = now.Add(time.Hour)
	if err := k.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if n, cond := srv.count(); n != 2 || cond != 1 || k.State().Checked != uint64(now.Unix()) {
		t.Fatalf("conditional GET: %d %d", n, cond)
	}

	// An older copy, as from a mirror that lags, changes nothing.
	srv.serve(td.sign(time.Unix(int64(d.Issued), 0).Add(-time.Hour), 30*24*time.Hour, []int{0, 1}, "a.test", "b.test"), 0)
	now = now.Add(25 * time.Hour)
	if err := k.Refresh(ctx); err != nil || k.Current().Issued != d.Issued {
		t.Fatalf("rollback: %v", err)
	}

	// A copy that fails its checks is refused; the background tries again
	// an hour later, the registration list a minute later.
	srv.serve(td.sign(now, 30*24*time.Hour, []int{2}, "a.test", "c.test"), 0)
	now = now.Add(25 * time.Hour)
	if err := k.Refresh(ctx); !errors.Is(err, dearpost.ErrDirectorySignatures) {
		t.Fatalf("one signature: %v", err)
	}
	n, _ := srv.count()
	now = now.Add(30 * time.Second)
	k.Refresh(ctx)
	k.RefreshForRegistration(ctx)
	if m, _ := srv.count(); m != n {
		t.Fatal("asked again at once after a failure")
	}
	now = now.Add(time.Minute)
	k.Refresh(ctx)
	if m, _ := srv.count(); m != n {
		t.Fatal("background asked again within the hour")
	}
	k.RefreshForRegistration(ctx)
	if m, _ := srv.count(); m != n+1 {
		t.Fatal("registration did not ask again after a minute")
	}

	// The server is down until the copy expires: no list, but the copy's
	// requirements stay.
	srv.serve(nil, http.StatusServiceUnavailable)
	now = time.Unix(int64(d.ValidUntil), 0)
	if err := k.RefreshForRegistration(ctx); err == nil {
		t.Fatal("fetch from a server that is down")
	}
	if _, err := k.Registration(); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("list from an expired copy: %v", err)
	}
	// Somebody waits for the list: every try asks, the background does not.
	n, _ = srv.count()
	k.RefreshForRegistration(ctx)
	k.Refresh(ctx)
	if m, _ := srv.count(); m != n+1 {
		t.Fatalf("%d requests while there is no list to offer", m-n)
	}
	if _, ok := k.Office("a.test"); !ok {
		t.Fatal("requirements relaxed because the copy expired")
	}

	// The state survives a restart, and a newer copy in an app update
	// wins over the one kept.
	st = k.State()
	k2 := &DirectoryKeeper{Keys: td.shipped, Now: k.Now}
	if err := k2.Load(st, shipped); err != nil || k2.Current().Issued != d.Issued || k2.State().ETag != st.ETag {
		t.Fatalf("restart: %v", err)
	}
	update := td.sign(now, 30*24*time.Hour, []int{0, 2}, "a.test", "d.test")
	if err := k2.Load(st, update); err != nil || len(k2.Current().Offices) != 2 || k2.State().ETag != "" {
		t.Fatalf("app update: %v", err)
	}
	// A push gateway asks more often than an app.
	n, _ = srv.count()
	now = now.Add(time.Hour)
	srv.serve(update, 0)
	k4 := &DirectoryKeeper{Keys: td.shipped, URL: hs.URL, HTTP: hs.Client(), Now: func() time.Time { return now }, Every: time.Hour}
	for i, wait := range []time.Duration{0, time.Hour - time.Second, time.Second} {
		now = now.Add(wait)
		if err := k4.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if m, _ := srv.count(); m != n+[]int{1, 1, 2}[i] {
			t.Fatalf("every hour: %d requests at look %d", m-n, i)
		}
	}
	// Copies that do not verify are not kept.
	k3 := &DirectoryKeeper{Keys: td.shipped[:1]}
	if err := k3.Load(st, nil); !errors.Is(err, dearpost.ErrDirectorySignatures) || k3.Current() != nil {
		t.Fatalf("copy signed by keys the app does not ship: %v", err)
	}
}
