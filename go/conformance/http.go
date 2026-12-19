package conformance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// runner holds one run: its options, what it found and what it observed.
type runner struct {
	opt    Options
	http   *http.Client // sends through rec
	rec    *recorder
	report Report

	// Found by discovery.
	desc    *dearpost.OfficeDescriptor // verified or not; nil if none was found
	rawDesc []byte
	api     string // base URL of the API; "" if unknown
	apiDown string // why the API cannot be reached, if it cannot
	// offices are the origins that answer for the post office: the
	// hosts that served its descriptor and its API.
	offices map[string]bool
}

func newRunner(opt Options) *runner {
	rec := &recorder{next: opt.HTTP.Transport, now: opt.Now}
	if rec.next == nil {
		rec.next = http.DefaultTransport
	}
	c := *opt.HTTP
	c.Transport = rec
	return &runner{
		opt:     opt,
		http:    &c,
		rec:     rec,
		report:  Report{Domain: opt.Domain, Time: opt.Now().UTC(), Write: opt.Write},
		offices: map[string]bool{},
	}
}

// add records a result.
func (r *runner) add(id, section string, st Status, format string, args ...any) {
	res := Result{ID: id, Section: section, Status: st, Detail: fmt.Sprintf(format, args...)}
	r.report.Results = append(r.report.Results, res)
	if r.opt.Progress != nil {
		r.opt.Progress(res)
	}
}

// observed is one answer the run got, as the transport saw it.
type observed struct {
	method string
	url    *url.URL
	status int
	header http.Header
	tls    uint16    // TLS version; 0 for plain HTTP
	at     time.Time // local time the answer's headers came
	// badError says why an error answer (4xx, 5xx) is not the CBOR
	// error-response of section 9.2; "" if it is one.
	badError string
}

func (o observed) origin() string { return o.url.Scheme + "://" + o.url.Host }

func (o observed) String() string { return o.method + " " + o.url.Path + " " + strconv.Itoa(o.status) }

// recorder keeps the status, headers and TLS version of every answer, so
// that the rules for all answers (section 9.2) are checked on each.
type recorder struct {
	next http.RoundTripper
	now  func() time.Time
	mu   sync.Mutex
	seen []observed
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	o := observed{method: req.Method, url: req.URL, status: resp.StatusCode, header: resp.Header.Clone(), at: r.now()}
	if resp.TLS != nil {
		o.tls = resp.TLS.Version
	}
	if resp.StatusCode >= 400 {
		// Error bodies are small. The body is read here and handed on
		// whole, so that whoever sent the request reads it as sent.
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(data), resp.Body), resp.Body}
		if rerr == nil {
			if _, err := errorBody(&answer{status: resp.StatusCode, header: resp.Header, body: data}); err != nil {
				o.badError = err.Error()
			}
		}
	}
	r.mu.Lock()
	r.seen = append(r.seen, o)
	r.mu.Unlock()
	return resp, nil
}

// CloseIdleConnections passes the call on, as the client of the protocol
// module asks of a transport that wraps another.
func (r *recorder) CloseIdleConnections() {
	if c, ok := r.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

type readCloser struct {
	io.Reader
	io.Closer
}

func (r *recorder) all() []observed {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]observed(nil), r.seen...)
}

// answer is an answer read whole.
type answer struct {
	status int
	header http.Header
	body   []byte
	// over is set when the body was longer than the limit and cut.
	over bool
}

// mediaType returns the media type of the answer, without parameters.
func (a *answer) mediaType() string {
	mt, _, err := mime.ParseMediaType(a.header.Get("Content-Type"))
	if err != nil {
		return a.header.Get("Content-Type")
	}
	return mt
}

// Limits of what a run reads. Other post offices read at most 64 KiB of
// a descriptor (section 10.1); a witness report holds up to 16 pieces of
// evidence, each with signed heads, and an error body is small.
const (
	maxDescriptor = 64 << 10
	maxSmall      = 64 << 10
	maxReport     = 8 << 20
	maxErrorBody  = 1 << 20
)

// fetch sends a request without a signature within the request timeout
// and reads the answer, up to limit bytes of its body.
func (r *runner) fetch(ctx context.Context, method, u string, body []byte, limit int64) (*answer, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opt.Timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", dearpost.ContentType)
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading the answer: %w", err)
	}
	a := &answer{status: resp.StatusCode, header: resp.Header, body: data}
	if int64(len(data)) > limit {
		a.body, a.over = data[:limit], true
	}
	return a, nil
}

// errorBody checks that an error answer is what section 9.2 says: a CBOR
// error-response with an error code. It returns the code.
func errorBody(a *answer) (string, error) {
	if mt := a.mediaType(); mt != dearpost.ContentType {
		return "", fmt.Errorf("Content-Type %q, not %s", a.header.Get("Content-Type"), dearpost.ContentType)
	}
	var er dearpost.ErrorResponse
	if err := dearpost.Unmarshal(a.body, &er); err != nil {
		return "", errors.New("the body is not a CBOR error-response")
	}
	if er.Error == "" {
		return "", errors.New("the error-response has no error code")
	}
	return er.Error, nil
}

// expectError checks that an answer is the error status with the code,
// in the body format of section 9.2.
func expectError(a *answer, status int, code string) error {
	got, err := errorBody(a)
	if a.status != status || got != code {
		if err != nil {
			return fmt.Errorf("%d (%v), want %d %s", a.status, err, status, code)
		}
		return fmt.Errorf("%d %s, want %d %s", a.status, got, status, code)
	}
	return err
}

// busy reports whether an answer says to come back later (429 or 503),
// and says how.
func busy(a *answer) (string, bool) {
	if a.status != http.StatusTooManyRequests && a.status != http.StatusServiceUnavailable {
		return "", false
	}
	code, _ := errorBody(a)
	return fmt.Sprintf("%d %s, Retry-After %q", a.status, code, a.header.Get("Retry-After")), true
}

// validRetryAfter reports whether a Retry-After value is delay-seconds or
// an HTTP date (RFC 9110, section 10.2.3).
func validRetryAfter(v string) bool {
	if v == "" {
		return false
	}
	if n, err := strconv.ParseUint(v, 10, 64); err == nil {
		return n < 1<<31
	}
	_, err := http.ParseTime(v)
	return err == nil
}

// isLoopback reports whether a URL host is a loopback host, where plain
// HTTP is allowed for tests (section 11.3).
func isLoopback(u *url.URL) bool {
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
