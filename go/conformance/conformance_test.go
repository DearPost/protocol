package conformance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// testCert is a certificate for a.test, b.test and push.test, made once.
var testCert = sync.OnceValues(func() (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "conformance test"},
		DNSNames:              []string{"a.test", "b.test", "push.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
})

// keys are made once: hybrid keys take a while.
var testKeys = sync.OnceValue(func() []*dearpost.SigningKey {
	var ks []*dearpost.SigningKey
	for range 3 {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			panic(err)
		}
		ks = append(ks, k)
	}
	return ks
})

// office is a fake post office for a.test that answers as the protocol
// says, with hooks to break each answer.
type office struct {
	t   *testing.T
	key *dearpost.SigningKey
	gw  *dearpost.SigningKey
	srv *httptest.Server

	edit     func(*dearpost.OfficeDescriptor) // before signing
	tamper   func([]byte) []byte              // after encoding
	descType string
	skew     time.Duration
	// handle, if set, answers a request first; it returns false to leave
	// it to the office.
	handle func(w http.ResponseWriter, r *http.Request) bool
	tls    func(*tls.Config)

	mu   sync.Mutex
	reqs []string // method and path of every request
}

func newOffice(t *testing.T, opts ...func(*office)) *office {
	t.Helper()
	ks := testKeys()
	o := &office{t: t, key: ks[0], gw: ks[1], descType: dearpost.ContentType}
	for _, f := range opts {
		f(o)
	}
	cert, _ := testCert()
	o.srv = httptest.NewUnstartedServer(http.HandlerFunc(o.serve))
	o.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	o.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if o.tls != nil {
		o.tls(o.srv.TLS)
	}
	o.srv.StartTLS()
	t.Cleanup(o.srv.Close)
	return o
}

func (o *office) descriptor(domain string) []byte {
	d := dearpost.OfficeDescriptor{
		V:            dearpost.Version,
		Domain:       domain,
		API:          "https://a.test",
		DomainKey:    o.key.Public(),
		PushGateway:  "https://push.test",
		VRFKey:       make([]byte, dearpost.KTVRFKeySize),
		KT:           true,
		KTLog:        "a.test",
		Registration: dearpost.RegistrationOpen,
		ValidUntil:   uint64(time.Now().Add(30 * 24 * time.Hour).Unix()),
	}
	if o.edit != nil {
		o.edit(&d)
	}
	if err := d.Sign(o.key); err != nil {
		o.t.Fatal(err)
	}
	b := dearpost.MustMarshal(d)
	if o.tamper != nil {
		b = o.tamper(b)
	}
	return b
}

func (o *office) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.reqs = append(o.reqs, r.Method+" "+r.URL.Path)
	o.mu.Unlock()
	now := time.Now().Add(o.skew)
	w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
	w.Header().Set(dearpost.HeaderTime, strconv.FormatInt(now.Unix(), 10))
	if o.handle != nil && o.handle(w, r) {
		return
	}
	host, _, _ := strings.Cut(r.Host, ":")
	switch {
	case host == "push.test" && r.URL.Path == "/v0/descriptor":
		d := dearpost.PushGatewayDescriptor{
			V:          dearpost.Version,
			URL:        "https://push.test",
			KEMKey:     make([]byte, dearpost.KEMPublicKeySize),
			KEMKeyID:   1,
			ValidUntil: uint64(time.Now().Add(7 * 24 * time.Hour).Unix()),
		}
		if err := d.Sign(o.gw); err != nil {
			o.t.Fatal(err)
		}
		cborAnswer(w, http.StatusOK, d)
	case r.URL.Path == "/.well-known/dearpost":
		domain := r.URL.Query().Get("domain")
		if domain != "a.test" {
			errAnswer(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice)
			return
		}
		w.Header().Set("Content-Type", o.descType)
		w.Write(o.descriptor(domain))
	case strings.HasPrefix(r.URL.Path, "/v0/kt/witness/"):
		errAnswer(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable)
	case strings.HasPrefix(r.URL.Path, "/v0/"):
		errAnswer(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized)
	default:
		errAnswer(w, http.StatusNotFound, dearpost.ErrCodeNotFound)
	}
}

func cborAnswer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", dearpost.ContentType)
	w.WriteHeader(status)
	w.Write(dearpost.MustMarshal(v))
}

func errAnswer(w http.ResponseWriter, status int, code string) {
	cborAnswer(w, status, dearpost.ErrorResponse{Error: code})
}

// client sends the requests to every host under .test to the office and
// trusts the test certificate.
func (o *office) client() *http.Client {
	_, pool := testCert()
	addr := o.srv.Listener.Addr().String()
	c := DefaultHTTP(5 * time.Second)
	t := c.Transport.(*http.Transport)
	t.DialContext = func(ctx context.Context, network, to string) (net.Conn, error) {
		if host, _, _ := net.SplitHostPort(to); strings.HasSuffix(host, ".test") {
			to = addr
		}
		return (&net.Dialer{}).DialContext(ctx, network, to)
	}
	t.TLSClientConfig = &tls.Config{RootCAs: pool}
	return c
}

func (o *office) requests() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.reqs...)
}

// resolver answers SRV lookups from a map; other names do not exist.
type resolver map[string]srvAnswer

type srvAnswer struct {
	srvs []*net.SRV
	err  error
}

func (r resolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	a, ok := r["_"+service+"._"+proto+"."+name]
	if !ok {
		return "", nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return "", a.srvs, a.err
}

func check(t *testing.T, o *office, opts ...func(*Options)) Report {
	t.Helper()
	opt := Options{Domain: "a.test", HTTP: o.client(), Resolver: resolver{}, Timeout: 5 * time.Second}
	for _, f := range opts {
		f(&opt)
	}
	rep, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func result(t *testing.T, rep Report, id string) Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no result %s", id)
	return Result{}
}

// want checks the status of a result and that its detail says what it
// should.
func want(t *testing.T, rep Report, id string, st Status, detail string) {
	t.Helper()
	r := result(t, rep, id)
	if r.Status != st || !strings.Contains(r.Detail, detail) {
		t.Errorf("%s: %s %q, want %s with %q", id, r.Status, r.Detail, st, detail)
	}
}

func TestGoodOfficePasses(t *testing.T) {
	o := newOffice(t)
	rep := check(t, o)
	ids := map[string]bool{}
	for _, r := range rep.Results {
		if ids[r.ID] {
			t.Errorf("%s reported twice", r.ID)
		}
		ids[r.ID] = true
		switch {
		case r.Status == Fail || r.Status == Warn:
			t.Errorf("%s: %s %s", r.ID, r.Status, r.Detail)
		case r.Status == Skip && r.Detail == "":
			t.Errorf("%s skipped without a reason", r.ID)
		}
	}
	for _, id := range []string{"discovery.srv", "discovery.descriptor", "discovery.api", "descriptor.signature", "descriptor.push-gateway",
		"tls.certificate", "tls.hybrid", "tls.version", "kt.witness-report", "kt.witness-unknown", "unsigned.lookup",
		"unsigned.federation.kt-witnessed", "push.gateway", "headers.time", "headers.clock", "errors.format"} {
		if r := result(t, rep, id); r.Status != Pass {
			t.Errorf("%s: %s %s", id, r.Status, r.Detail)
		}
	}
	if rep.Failed() || rep.DomainKeyFingerprint != fingerprint(o.key.Public()) || rep.API != "https://a.test" {
		t.Errorf("report: failed %v, fingerprint %s, API %s", rep.Failed(), rep.DomainKeyFingerprint, rep.API)
	}
	// A run that only reads sends GET requests only.
	for _, req := range o.requests() {
		if !strings.HasPrefix(req, "GET ") {
			t.Errorf("read-only run sent %s", req)
		}
	}
	for _, id := range []string{"unsigned.envelopes", "register.a", "letter.send", "delete.a"} {
		want(t, rep, id, Skip, "-write")
	}
	var text strings.Builder
	if err := rep.WriteText(&text); err != nil || !strings.Contains(text.String(), "0 failed") {
		t.Errorf("text report: %v\n%s", err, text.String())
	}
}

func TestDiscovery(t *testing.T) {
	o := newOffice(t)
	srv := func(target string) func(*Options) {
		return func(opt *Options) {
			opt.Resolver = resolver{"_dearpost._tcp.a.test.": {srvs: []*net.SRV{{Target: target, Port: 443}}}}
		}
	}
	want(t, check(t, o, srv("b.test.")), "discovery.srv", Pass, "-> b.test:443")
	want(t, check(t, o, srv(".")), "discovery.srv", Fail, "no post office")
	servfail := resolver{"_dearpost._tcp.a.test.": {err: &net.DNSError{Err: "server misbehaving", Name: "a.test", IsTemporary: true}}}
	rep := check(t, o, func(opt *Options) { opt.Resolver = servfail })
	want(t, rep, "discovery.srv", Fail, "nobody can find")
	want(t, rep, "discovery.api", Skip, "no API URL")
	// With the API given, it is checked all the same.
	rep = check(t, o, func(opt *Options) { opt.Resolver, opt.API = servfail, "https://a.test/" })
	want(t, rep, "discovery.api", Pass, "serves the descriptor")
	want(t, rep, "descriptor.signature", Pass, "verifies")

	// Two SRV targets that serve different domain keys.
	other := testKeys()[2]
	o2 := newOffice(t, func(o2 *office) {
		o2.handle = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.Host, "b.test") || r.URL.Path != "/.well-known/dearpost" {
				return false
			}
			d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: "a.test", API: "https://a.test", KT: true, KTLog: "a.test",
				VRFKey: make([]byte, 32), Registration: dearpost.RegistrationOpen, ValidUntil: uint64(time.Now().Add(time.Hour).Unix())}
			d.Sign(other)
			cborAnswer(w, http.StatusOK, d)
			return true
		}
	})
	rep = check(t, o2, func(opt *Options) {
		opt.Resolver = resolver{"_dearpost._tcp.a.test.": {srvs: []*net.SRV{{Target: "a.test.", Port: 443}, {Target: "b.test.", Port: 443}}}}
	})
	want(t, rep, "discovery.descriptor", Fail, "another domain key")
}

func TestDescriptorAnswer(t *testing.T) {
	rep := check(t, newOffice(t, func(o *office) { o.descType = "application/octet-stream" }))
	want(t, rep, "discovery.descriptor", Fail, "Content-Type")
	want(t, rep, "discovery.api", Skip, "no API URL")

	rep = check(t, newOffice(t, func(o *office) {
		o.tamper = func([]byte) []byte { return make([]byte, maxDescriptor+1) }
	}))
	want(t, rep, "discovery.descriptor", Fail, "over 65536 bytes")

	rep = check(t, newOffice(t, func(o *office) {
		o.handle = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/.well-known/dearpost" {
				return false
			}
			http.Redirect(w, r, "https://b.test/.well-known/dearpost?domain=a.test", http.StatusFound)
			return true
		}
	}))
	want(t, rep, "discovery.descriptor", Fail, "302 redirect")
	want(t, rep, "descriptor.signature", Skip, "no descriptor")
	want(t, rep, "register.a", Skip, "")
}

func TestDescriptorFields(t *testing.T) {
	prev := testKeys()[2]
	for _, c := range []struct {
		name   string
		edit   func(*dearpost.OfficeDescriptor)
		tamper func([]byte) []byte
		id     string
		st     Status
		detail string
	}{
		{"bad signature", nil, func(b []byte) []byte { b[len(b)-10] ^= 1; return b }, "descriptor.signature", Fail, "does not verify"},
		{"other domain", func(d *dearpost.OfficeDescriptor) { d.Domain = "b.test" }, nil, "descriptor.domain", Fail, `names "b.test"`},
		{"http api", func(d *dearpost.OfficeDescriptor) { d.API = "http://a.test" }, nil, "descriptor.api", Fail, "not an https URL"},
		{"api with a path", func(d *dearpost.OfficeDescriptor) { d.API = "https://a.test/office" }, nil, "descriptor.api", Fail, "not an origin"},
		{"api with a path, signature", func(d *dearpost.OfficeDescriptor) { d.API = "https://a.test/office" }, nil, "descriptor.signature", Pass, "verifies"},
		{"api host not in ASCII", func(d *dearpost.OfficeDescriptor) { d.API = "https://b\u00fccher.test" }, nil, "descriptor.api", Fail, "not ASCII"},
		{"loopback api", func(d *dearpost.OfficeDescriptor) { d.API = "http://127.0.0.1:1" }, nil, "descriptor.api", Pass, "loopback"},
		{"expired", func(d *dearpost.OfficeDescriptor) { d.ValidUntil = uint64(time.Now().Add(-time.Minute).Unix()) }, nil, "descriptor.valid-until", Fail, "expired"},
		{"milliseconds", func(d *dearpost.OfficeDescriptor) { d.ValidUntil = uint64(time.Now().UnixMilli()) }, nil, "descriptor.valid-until", Fail, "more than a year"},
		{"no kt", func(d *dearpost.OfficeDescriptor) { d.KT = false }, nil, "descriptor.kt", Fail, "not true"},
		{"no log", func(d *dearpost.OfficeDescriptor) { d.KTLog = "" }, nil, "descriptor.kt", Fail, "kt_log"},
		{"short vrf key", func(d *dearpost.OfficeDescriptor) { d.VRFKey = d.VRFKey[:31] }, nil, "descriptor.kt", Fail, "vrf_key is 31 bytes"},
		{"generation without start", func(d *dearpost.OfficeDescriptor) { d.KTGeneration = 2 }, nil, "descriptor.generation", Fail, "without kt_start"},
		{"start ahead", func(d *dearpost.OfficeDescriptor) {
			d.KTGeneration, d.KTStart = 1, uint64(time.Now().Add(time.Hour).Unix())
		}, nil, "descriptor.generation", Fail, "in the future"},
		{"generation", func(d *dearpost.OfficeDescriptor) {
			d.KTGeneration, d.KTStart = 1, uint64(time.Now().Add(-time.Hour).Unix())
		}, nil, "descriptor.generation", Pass, "generation 1, started"},
		{"no registration", func(d *dearpost.OfficeDescriptor) { d.Registration = "" }, nil, "descriptor.registration", Fail, "no \"registration\""},
		{"unknown registration", func(d *dearpost.OfficeDescriptor) { d.Registration = "invite" }, nil, "descriptor.registration", Fail, "unknown registration mode"},
		{"key change", func(d *dearpost.OfficeDescriptor) {
			kc, err := dearpost.NewKeyChange(prev, testKeys()[0].Public())
			if err != nil {
				t.Fatal(err)
			}
			d.KeyChange = &kc
		}, nil, "descriptor.key-change", Pass, "vouches"},
		{"bad key change", func(d *dearpost.OfficeDescriptor) {
			kc, err := dearpost.NewKeyChange(prev, testKeys()[1].Public())
			if err != nil {
				t.Fatal(err)
			}
			d.KeyChange = &kc
		}, nil, "descriptor.key-change", Fail, "does not verify"},
		{"service address", func(d *dearpost.OfficeDescriptor) { d.ServiceAddress = "postoffice@a.test" }, nil, "descriptor.service-address", Pass, "postoffice@a.test"},
		{"service name as service address", func(d *dearpost.OfficeDescriptor) { d.ServiceAddress = "abuse@a.test" }, nil, "descriptor.service-address", Fail, "service name"},
		{"gateway with path", func(d *dearpost.OfficeDescriptor) { d.PushGateway = "https://push.test/v0" }, nil, "descriptor.push-gateway", Fail, "not an origin"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep := check(t, newOffice(t, func(o *office) { o.edit, o.tamper = c.edit, c.tamper }))
			want(t, rep, c.id, c.st, c.detail)
		})
	}

	// Fields a client needs, missing: the descriptor below is signed
	// without "kt_log" and "vrf_key".
	rep := check(t, newOffice(t, func(o *office) {
		o.edit = func(d *dearpost.OfficeDescriptor) { d.KTLog, d.VRFKey = "", nil }
	}))
	want(t, rep, "descriptor.format", Fail, "fields missing: kt_log, vrf_key")
}

func TestTLS(t *testing.T) {
	rep := check(t, newOffice(t, func(o *office) { o.tls = func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 } }))
	want(t, rep, "tls.version", Fail, "negotiated TLS 1.2")
	want(t, rep, "tls.hybrid", Warn, "not offered")

	rep = check(t, newOffice(t, func(o *office) { o.tls = func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} } }))
	want(t, rep, "tls.hybrid", Warn, "not offered")
	want(t, rep, "tls.version", Pass, "TLS 1.3")

	// The API on a host the certificate does not name.
	o := newOffice(t, func(o *office) { o.edit = func(d *dearpost.OfficeDescriptor) { d.API = "https://api.c.test" } })
	rep = check(t, o)
	want(t, rep, "tls.certificate", Fail, "not valid for api.c.test")
	want(t, rep, "discovery.api", Fail, "does not answer")
	want(t, rep, "unsigned.lookup", Skip, "does not answer")
}

func TestUnsignedRequests(t *testing.T) {
	rep := check(t, newOffice(t, func(o *office) {
		o.handle = func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/v0/inbox":
				cborAnswer(w, http.StatusOK, dearpost.InboxResponse{})
			case "/v0/settings":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":"unauthorized"}`))
			case "/v0/stream":
				errAnswer(w, http.StatusForbidden, dearpost.ErrCodeForbidden)
			case "/v0/domains":
				w.Header().Del(dearpost.HeaderTime)
				errAnswer(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized)
			default:
				return false
			}
			return true
		}
	}))
	want(t, rep, "unsigned.inbox", Fail, "200")
	want(t, rep, "unsigned.settings", Fail, "Content-Type")
	want(t, rep, "unsigned.stream", Fail, "403 forbidden, want 401 unauthorized")
	want(t, rep, "unsigned.lookup", Pass, "401 unauthorized")
	want(t, rep, "errors.format", Fail, "GET /v0/settings 401")
	want(t, rep, "headers.time", Fail, "GET /v0/domains 401: no DearPost-Time")
}

func TestBusyAnswers(t *testing.T) {
	rep := check(t, newOffice(t, func(o *office) {
		o.handle = func(w http.ResponseWriter, r *http.Request) bool {
			switch {
			case r.URL.Path == "/v0/inbox":
				w.Header().Set("Retry-After", "30")
				errAnswer(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited)
			case r.URL.Path == "/v0/settings":
				errAnswer(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown)
			default:
				return false
			}
			return true
		}
	}))
	want(t, rep, "unsigned.inbox", Skip, "429 rate-limited")
	want(t, rep, "unsigned.settings", Skip, "503 office-down")
	want(t, rep, "headers.retry-after", Fail, "GET /v0/settings 503")

	rep = check(t, newOffice(t, func(o *office) {
		o.handle = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v0/inbox" {
				return false
			}
			w.Header().Set("Retry-After", time.Now().Add(time.Minute).UTC().Format(http.TimeFormat))
			errAnswer(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown)
			return true
		}
	}))
	want(t, rep, "headers.retry-after", Pass, "GET /v0/inbox 503")
}

func TestClock(t *testing.T) {
	want(t, check(t, newOffice(t, func(o *office) { o.skew = 10 * time.Minute })), "headers.clock", Fail, "off")
	want(t, check(t, newOffice(t, func(o *office) { o.skew = -2 * time.Minute })), "headers.clock", Warn, "-2m0s off")
}

func TestWitnessReports(t *testing.T) {
	witness := testKeys()[0] // the office's own domain key
	report := func(key *dearpost.SigningKey, log string) func(*office) {
		return func(o *office) {
			o.handle = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/v0/kt/witness/a.test" {
					return false
				}
				rep := dearpost.KTWitnessReport{Witness: "a.test", Log: log, Time: uint64(time.Now().Unix()), Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
				if err := rep.Sign(key); err != nil {
					t.Fatal(err)
				}
				cborAnswer(w, http.StatusOK, rep)
				return true
			}
		}
	}
	want(t, check(t, newOffice(t, report(witness, "a.test"))), "kt.witness-report", Pass, "a signed report by a.test, no head accepted yet")
	want(t, check(t, newOffice(t, report(testKeys()[2], "a.test"))), "kt.witness-report", Fail, "does not verify")
	want(t, check(t, newOffice(t, report(witness, "b.test"))), "kt.witness-report", Fail, `names the log "b.test"`)

	rep := check(t, newOffice(t, func(o *office) {
		o.handle = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/v0/kt/witness/") {
				return false
			}
			errAnswer(w, http.StatusNotFound, dearpost.ErrCodeNotFound)
			return true
		}
	}))
	want(t, rep, "kt.witness-report", Fail, "404 not-found, want 404 kt-unavailable")
	want(t, rep, "kt.witness-unknown", Fail, "want 404 kt-unavailable")
}

func TestPushGateway(t *testing.T) {
	rep := check(t, newOffice(t, func(o *office) {
		o.handle = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.Host, "push.test") {
				return false
			}
			d := dearpost.PushGatewayDescriptor{V: dearpost.Version, URL: "https://push.test", KEMKey: make([]byte, dearpost.KEMPublicKeySize),
				ValidUntil: uint64(time.Now().Add(-time.Hour).Unix())}
			d.Sign(testKeys()[1])
			cborAnswer(w, http.StatusOK, d)
			return true
		}
	}))
	want(t, rep, "push.gateway", Fail, "expired")

	rep = check(t, newOffice(t, func(o *office) { o.edit = func(d *dearpost.OfficeDescriptor) { d.PushGateway = "" } }))
	want(t, rep, "push.gateway", Warn, "no push gateway")
}

func TestAPIDown(t *testing.T) {
	// A port nothing listens on: the run ends within its timeouts.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	o := newOffice(t, func(o *office) { o.edit = func(d *dearpost.OfficeDescriptor) { d.API = "http://" + addr } })
	rep := check(t, o)
	want(t, rep, "discovery.api", Fail, "does not answer")
	want(t, rep, "unsigned.lookup", Skip, "does not answer")
	want(t, rep, "tls.certificate", Skip, "loopback")
	want(t, rep, "headers.time", Skip, "no answer from the API")
}

func TestWriteMode(t *testing.T) {
	// An attested office: the write checks are skipped with the reason,
	// and the requests that take a body are sent without a signature.
	o := newOffice(t, func(o *office) {
		o.edit = func(d *dearpost.OfficeDescriptor) { d.Registration = dearpost.RegistrationAttested }
	})
	rep := check(t, o, func(opt *Options) { opt.Write = true })
	want(t, rep, "register.a", Skip, "attested")
	want(t, rep, "delete.reference", Skip, "attested")
	want(t, rep, "unsigned.envelopes", Pass, "401 unauthorized")
	want(t, rep, "unsigned.federation.cosign", Pass, "401 unauthorized")
	posts := 0
	for _, req := range o.requests() {
		if !strings.HasPrefix(req, "GET ") {
			posts++
		}
	}
	if posts != len(postProbes) {
		t.Errorf("%d requests with a body, want %d", posts, len(postProbes))
	}

	// A closed office without grants.
	o = newOffice(t, func(o *office) {
		o.edit = func(d *dearpost.OfficeDescriptor) { d.Registration = dearpost.RegistrationClosed }
	})
	want(t, check(t, o, func(opt *Options) { opt.Write = true }), "register.a", Skip, "closed")
}

func TestOptions(t *testing.T) {
	g := &Grant{Address: "test-a@a.test", Code: []byte{1}}
	for _, opt := range []Options{
		{Domain: "not a domain"},
		{Domain: "a.test", GrantA: g},
		{Domain: "a.test", Write: true, GrantA: g},
		{Domain: "a.test", Write: true, GrantA: g, GrantB: g},
		{Domain: "a.test", Write: true, ReferenceAPI: "https://b.test"},
		{Domain: "a.test", Write: true, Reference: "A.test"},
		{Domain: "a.test", API: "ftp://a.test"},
	} {
		if _, err := Run(context.Background(), opt); err == nil {
			t.Errorf("%+v: no error", opt)
		}
	}
}

func TestParseGrant(t *testing.T) {
	code := dearpost.B64([]byte("a grant code"))
	for _, s := range []string{
		"Test-A@a.test=" + code,
		"https://dearpost.app/register#name=test-a%40a.test&grant=" + code,
	} {
		g, err := ParseGrant(s)
		if err != nil || g.Address != "test-a@a.test" || string(g.Code) != "a grant code" {
			t.Errorf("%s: %+v %v", s, g, err)
		}
	}
	for _, s := range []string{"", "test-a@a.test", "test-a@a.test=", "a.test=" + code, "test-a@a.test=not base64!"} {
		if _, err := ParseGrant(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

func TestRetryAfterValues(t *testing.T) {
	for v, ok := range map[string]bool{"0": true, "120": true, "Wed, 21 Oct 2026 07:28:00 GMT": true, "": false, "-1": false, "soon": false, "1.5": false} {
		if validRetryAfter(v) != ok {
			t.Errorf("%q: %v", v, !ok)
		}
	}
}

func TestDeterministic(t *testing.T) {
	good := dearpost.MustMarshal(map[string]int{"a": 1, "bb": 2})
	// The same map with the longer key first.
	bad := []byte{0xa2, 0x62, 'b', 'b', 0x02, 0x61, 'a', 0x01}
	if !deterministic(good) || deterministic(bad) {
		t.Error("deterministic")
	}
}
