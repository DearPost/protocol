package conformance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// certWarning is how close to its expiry a certificate draws a warning.
const certWarning = 14 * 24 * time.Hour

// checkTLS checks the TLS of the API host with handshakes of its own
// (section 3.1): a certificate valid for the host, and the hybrid key
// exchange X25519MLKEM768, which a post office SHOULD offer. The version
// of every answer is checked in checkTLSVersions.
func (r *runner) checkTLS(ctx context.Context) {
	// Tried also when the API did not answer: a failed handshake says
	// why.
	if r.api == "" {
		r.add("tls.certificate", "3.1", Skip, "no API URL")
		r.add("tls.hybrid", "3.1", Skip, "no API URL")
		return
	}
	u, _ := url.Parse(r.api)
	if u.Scheme != "https" {
		reason := "the API is not served over HTTPS"
		if isLoopback(u) {
			reason = "the API is plain HTTP on a loopback host (tests)"
		}
		r.add("tls.certificate", "3.1", Skip, "%s", reason)
		r.add("tls.hybrid", "3.1", Skip, "%s", reason)
		return
	}
	t, ok := r.opt.HTTP.Transport.(*http.Transport)
	if r.opt.HTTP.Transport == nil {
		t, ok = http.DefaultTransport.(*http.Transport), true
	}
	if !ok {
		r.add("tls.certificate", "3.1", Skip, "the HTTP client's transport is not an *http.Transport")
		r.add("tls.hybrid", "3.1", Skip, "the HTTP client's transport is not an *http.Transport")
		return
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	host := u.Hostname()

	st, err := r.handshake(ctx, t, addr, host, nil)
	var verr *tls.CertificateVerificationError
	var herr x509.HostnameError
	switch {
	case errors.As(err, &herr):
		r.add("tls.certificate", "3.1", Fail, "the certificate is not valid for %s: %v", host, err)
	case errors.As(err, &verr):
		r.add("tls.certificate", "3.1", Fail, "the certificate does not verify: %v", err)
	case err != nil:
		r.add("tls.certificate", "3.1", Fail, "no TLS handshake with %s: %v", addr, err)
	default:
		leaf := st.PeerCertificates[0]
		left := leaf.NotAfter.Sub(r.opt.Now())
		if left < certWarning {
			r.add("tls.certificate", "3.1", Warn, "valid for %s, but it expires at %s", host, leaf.NotAfter.UTC().Format(time.RFC3339))
		} else {
			r.add("tls.certificate", "3.1", Pass, "valid for %s until %s, %s with %s", host, leaf.NotAfter.UTC().Format(time.RFC3339), tls.VersionName(st.Version), st.CurveID)
		}
	}
	if err != nil {
		r.add("tls.hybrid", "3.1", Skip, "no TLS handshake")
		return
	}

	chosen := st.CurveID
	if chosen == tls.X25519MLKEM768 {
		r.add("tls.hybrid", "3.1", Pass, "X25519MLKEM768 is offered")
		return
	}
	// The server chose another group of those offered. A client that
	// offers only the hybrid group tells whether it has the hybrid at
	// all. The certificate was checked above; this handshake checks only
	// the group, so that a verifier's hiccup does not count against it.
	st, err = r.handshake(ctx, t, addr, host, []tls.CurveID{tls.X25519MLKEM768})
	switch {
	case err != nil:
		r.add("tls.hybrid", "3.1", Warn, "X25519MLKEM768 is not offered (%v): the key exchange is not protected against a future quantum computer", err)
	case st.CurveID != tls.X25519MLKEM768:
		r.add("tls.hybrid", "3.1", Warn, "the handshake used %s, not X25519MLKEM768", st.CurveID)
	default:
		r.add("tls.hybrid", "3.1", Warn, "X25519MLKEM768 is offered, but the server prefers %s to it", chosen)
	}
}

// handshake makes a TLS 1.2+ handshake with addr as the HTTP transport
// would, with only the given key exchange groups if not nil.
func (r *runner) handshake(ctx context.Context, t *http.Transport, addr, host string, groups []tls.CurveID) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opt.Timeout)
	defer cancel()
	dial := t.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	var cfg *tls.Config
	if t.TLSClientConfig != nil {
		cfg = t.TLSClientConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.ServerName = host
	cfg.NextProtos = nil
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if groups != nil {
		cfg.CurvePreferences = groups
		cfg.MinVersion = tls.VersionTLS13
		cfg.InsecureSkipVerify = true
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tc.ConnectionState(), nil
}

// checkTLSVersions checks that every answer the run got from the post
// office over HTTPS came over TLS 1.3 (section 3.1), and that its API is
// not plain HTTP.
func (r *runner) checkTLSVersions() {
	if r.api != "" {
		if u, _ := url.Parse(r.api); u.Scheme == "http" {
			if isLoopback(u) {
				r.add("tls.version", "3.1", Skip, "the API is plain HTTP on a loopback host (tests)")
			} else {
				r.add("tls.version", "3.1", Fail, "the API is plain HTTP")
			}
			return
		}
	}
	older := map[string]string{}
	hosts := map[string]bool{}
	for _, o := range r.rec.all() {
		if !r.offices[o.origin()] || o.url.Scheme != "https" {
			continue
		}
		host := strings.TrimSuffix(o.url.Host, ":443")
		hosts[host] = true
		if o.tls != tls.VersionTLS13 {
			older[host] = tls.VersionName(o.tls)
		}
	}
	switch {
	case len(older) > 0:
		var s []string
		for h, v := range older {
			s = append(s, h+" negotiated "+v)
		}
		sort.Strings(s)
		r.add("tls.version", "3.1", Fail, "%s: TLS 1.3 is required", strings.Join(s, ", "))
	case len(hosts) == 0:
		r.add("tls.version", "3.1", Skip, "no answer over HTTPS")
	default:
		r.add("tls.version", "3.1", Pass, "TLS 1.3 on %s", strings.Join(sortedKeys(hosts), ", "))
	}
}

func sortedKeys(m map[string]bool) []string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}
