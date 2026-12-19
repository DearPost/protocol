// Package conformance checks a DearPost post office against the protocol
// (PROTOCOL.md, section 17). The directory maintainers run it on every post
// office that applies to be listed (section 15), and operators run it on
// their own.
//
// By default it only reads: DNS, the office descriptor, TLS, the answers to
// requests without a signature and the public reports of key transparency.
// It sends GET requests only and creates nothing at the post office. With
// Options.Write it also registers two test addresses, with grants from the
// operator or on a post office with open registration, looks them up,
// claims prekeys, exchanges letters, with a reference post office too if
// one is named, and asks for the deletion of every address it created.
package conformance

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Status is the outcome of one check.
type Status string

const (
	Pass Status = "pass"
	Fail Status = "fail" // the post office breaks a MUST of the protocol
	Warn Status = "warn" // the post office does not do what the protocol says it SHOULD
	Skip Status = "skip" // the check did not run; the detail says why
)

// Result is the outcome of one check.
type Result struct {
	ID      string `json:"id"`
	Section string `json:"section"` // of PROTOCOL.md
	Status  Status `json:"status"`
	Detail  string `json:"detail"`
}

// Report is what a run found.
type Report struct {
	Domain string `json:"domain"`
	// API is the base URL of the post office API that was checked.
	API string `json:"api,omitempty"`
	// DomainKeyFingerprint is SHA-256(cbor(domain_key)) in hex, as the
	// directory lists it (section 15).
	DomainKeyFingerprint string    `json:"domain_key_fingerprint,omitempty"`
	Time                 time.Time `json:"time"`
	Write                bool      `json:"write"`
	Results              []Result  `json:"results"`
}

// Failed reports whether any check failed.
func (r Report) Failed() bool { return r.Count(Fail) > 0 }

// Count returns how many checks ended with the status.
func (r Report) Count(s Status) int {
	n := 0
	for _, res := range r.Results {
		if res.Status == s {
			n++
		}
	}
	return n
}

// String formats a result as one line of the text report.
func (r Result) String() string {
	return fmt.Sprintf("%-5s %-33s %-6s %s", strings.ToUpper(string(r.Status)), r.ID, r.Section, r.Detail)
}

// WriteText writes the report for people to read.
func (r Report) WriteText(w io.Writer) error {
	fmt.Fprintf(w, "DearPost conformance of %s\n\n", r.Domain)
	for _, res := range r.Results {
		fmt.Fprintln(w, res)
	}
	return r.WriteSummary(w)
}

// WriteSummary writes what follows the results in the text report: the
// API, the domain key fingerprint and the counts.
func (r Report) WriteSummary(w io.Writer) error {
	fmt.Fprintln(w)
	if r.API != "" {
		fmt.Fprintf(w, "API: %s\n", r.API)
	}
	if r.DomainKeyFingerprint != "" {
		fmt.Fprintf(w, "Domain key fingerprint: %s\n", r.DomainKeyFingerprint)
	}
	_, err := fmt.Fprintf(w, "%d passed, %d failed, %d warnings, %d skipped\n", r.Count(Pass), r.Count(Fail), r.Count(Warn), r.Count(Skip))
	return err
}

// Grant is an operator's grant of a name (section 9.1), or the owner's
// grant of an address on a hosted domain (section 5.3): the address it is
// for and its one-time code.
type Grant struct {
	Address string
	Code    []byte
}

// ParseGrant reads a grant as ADDRESS=CODE, the code in unpadded
// base64url, or as the registration link the operator hands out
// (https://dearpost.app/register#name=ADDRESS&grant=CODE).
func ParseGrant(s string) (Grant, error) {
	s = strings.TrimSpace(s)
	var name, code string
	if before, frag, ok := strings.Cut(s, "#"); ok && strings.Contains(before, "://") {
		q, err := url.ParseQuery(frag)
		if err != nil {
			return Grant{}, fmt.Errorf("grant link: %w", err)
		}
		name, code = q.Get("name"), q.Get("grant")
	} else {
		name, code, _ = strings.Cut(s, "=")
	}
	addr, err := dearpost.NormalizeAddress(name)
	if err != nil {
		return Grant{}, fmt.Errorf("grant: %q is not an address", name)
	}
	c, err := dearpost.FromB64(code)
	if err != nil || len(c) == 0 || len(c) > 256 {
		return Grant{}, errors.New("grant: the code is not unpadded base64url")
	}
	return Grant{Address: addr, Code: c}, nil
}

// Resolver finds SRV records; *net.Resolver is one.
type Resolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// Options say what to check and how.
type Options struct {
	// Domain is a domain the post office serves.
	Domain string
	// API is the base URL of the post office API to check, in place of
	// the one its descriptor names: for a post office whose DNS is not
	// set up yet. Discovery is checked all the same.
	API string

	// Write lets the run create test addresses and send letters. Without
	// it, the run sends GET requests only.
	Write bool
	// GrantA and GrantB are the operator's grants of the two test
	// addresses. Without them the run makes up names, which only a post
	// office with open registration takes.
	GrantA, GrantB *Grant
	// Reference is the domain of another post office to exchange letters
	// with across post offices (section 10); ReferenceAPI and
	// ReferenceGrant as for the office under test.
	Reference      string
	ReferenceAPI   string
	ReferenceGrant *Grant

	// Timeout bounds each request; default 15 seconds.
	Timeout time.Duration
	// Wait bounds how long a letter may take to arrive; default 60
	// seconds.
	Wait time.Duration

	// HTTP sends the requests. Its transport, if an *http.Transport,
	// also makes the TLS handshakes of the TLS checks. Default: one with
	// timeouts, without a proxy, that follows no redirect.
	HTTP *http.Client
	// Resolver finds SRV records; default net.DefaultResolver.
	Resolver Resolver
	// Now is the local clock; default time.Now.
	Now func() time.Time
	// Progress, if set, is called with each result as it is made.
	Progress func(Result)
}

// Defaults.
const (
	DefaultTimeout = 15 * time.Second
	DefaultWait    = 60 * time.Second
)

func (o Options) withDefaults() (Options, error) {
	d, err := dearpost.NormalizeDomain(o.Domain)
	if err != nil {
		return o, fmt.Errorf("conformance: %q is not a domain", o.Domain)
	}
	o.Domain = d
	if o.API != "" {
		if o.API, err = baseURL(o.API); err != nil {
			return o, fmt.Errorf("conformance: API: %w", err)
		}
	}
	if !o.Write && (o.GrantA != nil || o.GrantB != nil || o.Reference != "" || o.ReferenceAPI != "" || o.ReferenceGrant != nil) {
		return o, errors.New("conformance: grants and a reference office are used only with Write")
	}
	if (o.GrantA == nil) != (o.GrantB == nil) {
		return o, errors.New("conformance: give grants for both test addresses or for none")
	}
	if o.GrantA != nil && o.GrantA.Address == o.GrantB.Address {
		return o, errors.New("conformance: the two grants are for the same address")
	}
	if o.Reference != "" {
		if o.Reference, err = dearpost.NormalizeDomain(o.Reference); err != nil {
			return o, errors.New("conformance: the reference is not a domain")
		}
		if o.Reference == o.Domain {
			return o, errors.New("conformance: the reference is the post office under test")
		}
		if o.ReferenceAPI != "" {
			if o.ReferenceAPI, err = baseURL(o.ReferenceAPI); err != nil {
				return o, fmt.Errorf("conformance: reference API: %w", err)
			}
		}
	} else if o.ReferenceAPI != "" || o.ReferenceGrant != nil {
		return o, errors.New("conformance: a reference API or grant without a reference domain")
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Wait <= 0 {
		o.Wait = DefaultWait
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.HTTP == nil {
		o.HTTP = DefaultHTTP(o.Timeout)
	}
	return o, nil
}

// DefaultHTTP returns the HTTP client a run uses by default: connections
// and TLS handshakes within 10 seconds, answer headers within timeout, no
// proxy, so that the TLS checks see the post office itself, and no
// redirect, which the protocol does not provide for.
func DefaultHTTP(timeout time.Duration) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	t.TLSHandshakeTimeout = 10 * time.Second
	t.ResponseHeaderTimeout = timeout
	return &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// baseURL checks an API base URL and returns it without a trailing slash.
func baseURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimRight(s, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not an http(s) base URL", s)
	}
	return u.String(), nil
}

// Run checks the post office of opt.Domain. An error means the options
// are wrong; everything the post office does wrong is in the report.
func Run(ctx context.Context, opt Options) (Report, error) {
	opt, err := opt.withDefaults()
	if err != nil {
		return Report{}, err
	}
	r := newRunner(opt)
	r.run(ctx)
	return r.report, nil
}

// fingerprint is SHA-256(cbor(key)) in hex (section 5.1).
func fingerprint(k dearpost.HybridPublicKey) string {
	return hex.EncodeToString(k.Fingerprint())
}
