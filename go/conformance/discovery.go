package conformance

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// maxSRVTargets bounds the SRV records whose targets a run asks.
const maxSRVTargets = 4

// srvHosts looks up the SRV record of a domain as section 5.1 says: the
// rooted name, so that no search domain is tried. It returns the hosts
// (host:port) that serve the post office, or nil if the DNS says the
// domain has no SRV record, in which case the domain's own host does.
// none is set when the record says there is no post office.
func (r *runner) srvHosts(ctx context.Context, domain string) (hosts []string, none bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, r.opt.Timeout)
	defer cancel()
	_, srvs, err := r.opt.Resolver.LookupSRV(ctx, "dearpost", "tcp", domain+".")
	var dnsErr *net.DNSError
	switch {
	case len(srvs) > 0:
		// Go may return the records it could read with an error about
		// others; the protocol takes the records.
	case err == nil, errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return nil, false, nil
	default:
		return nil, false, err
	}
	for _, s := range srvs {
		if s.Target == "." {
			// "The service is decidedly not available at this domain"
			// (RFC 2782).
			return nil, true, nil
		}
		if len(hosts) < maxSRVTargets {
			hosts = append(hosts, net.JoinHostPort(strings.TrimSuffix(s.Target, "."), strconv.Itoa(int(s.Port))))
		}
	}
	return hosts, false, nil
}

// descriptorURL is where a host serves the descriptor of a domain.
func descriptorURL(base, domain string) string {
	return strings.TrimRight(base, "/") + "/.well-known/dearpost?domain=" + url.QueryEscape(domain)
}

// getDescriptor fetches a descriptor and checks what section 5.1 asks of
// the answer: 200, application/cbor, a body other post offices read whole
// (section 10.1), and an office descriptor in it. It does not verify it.
func (r *runner) getDescriptor(ctx context.Context, u string) (*answer, dearpost.OfficeDescriptor, error) {
	var d dearpost.OfficeDescriptor
	a, err := r.fetch(ctx, http.MethodGet, u, nil, maxDescriptor)
	if err != nil {
		return nil, d, err
	}
	switch {
	case a.status >= 300 && a.status < 400:
		return a, d, fmt.Errorf("%d redirect to %q: the descriptor is served at the URL itself", a.status, a.header.Get("Location"))
	case a.status != http.StatusOK:
		return a, d, fmt.Errorf("status %d", a.status)
	case a.mediaType() != dearpost.ContentType:
		return a, d, fmt.Errorf("Content-Type %q, not %s", a.header.Get("Content-Type"), dearpost.ContentType)
	case a.over:
		return a, d, fmt.Errorf("the descriptor is over %d bytes, more than other post offices read (section 10.1)", maxDescriptor)
	}
	if err := dearpost.Unmarshal(a.body, &d); err != nil {
		return a, d, fmt.Errorf("not an office descriptor: %v", err)
	}
	return a, d, nil
}

// discover finds the post office of the domain under test and checks how
// (section 5.1), then the descriptor its API serves (section 9.1).
func (r *runner) discover(ctx context.Context) {
	domain := r.opt.Domain
	hosts, none, err := r.srvHosts(ctx, domain)
	name := "_dearpost._tcp." + domain + "."
	switch {
	case err != nil:
		r.add("discovery.srv", "5.1", Fail, "the SRV lookup of %s failed (%v): nobody can find the post office now", name, err)
	case none:
		r.add("discovery.srv", "5.1", Fail, "the SRV record %s has the target \".\": the domain says it has no post office", name)
	case hosts == nil:
		r.add("discovery.srv", "5.1", Pass, "no SRV record %s: the post office is found at https://%s", name, domain)
		hosts = []string{domain}
	default:
		r.add("discovery.srv", "5.1", Pass, "SRV %s -> %s", name, strings.Join(hosts, ", "))
	}

	var found []string
	var problems []string
	for _, h := range hosts {
		u := descriptorURL("https://"+h, domain)
		a, d, err := r.getDescriptor(ctx, u)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", u, err))
			continue
		}
		r.offices["https://"+h] = true
		switch {
		case r.desc == nil:
			r.desc, r.rawDesc = &d, a.body
		case !r.desc.DomainKey.Equal(d.DomainKey):
			problems = append(problems, fmt.Sprintf("%s serves another domain key than %s", u, found[0]))
			continue
		}
		found = append(found, fmt.Sprintf("%s (%d bytes)", u, len(a.body)))
	}
	switch {
	case len(hosts) == 0:
		r.add("discovery.descriptor", "5.1", Skip, "no host to ask")
	case len(problems) > 0:
		r.add("discovery.descriptor", "5.1", Fail, "%s", strings.Join(problems, "; "))
	default:
		r.add("discovery.descriptor", "5.1", Pass, "application/cbor from %s", strings.Join(found, ", "))
	}

	r.api = r.opt.API
	if r.api == "" && r.desc != nil {
		if b, err := baseURL(r.desc.API); err == nil {
			r.api = b
		}
	}
	if r.api == "" {
		r.apiDown = "no API URL: no descriptor names one and none was given"
		r.add("discovery.api", "9.1", Skip, "%s", r.apiDown)
		return
	}
	r.report.API = r.api
	r.offices[origin(r.api)] = true
	// An app on an office with open registration takes the time of a new
	// device from the Date of this answer (section 9.1), and every client
	// may ask the API for the descriptor.
	u := descriptorURL(r.api, domain)
	a, d, err := r.getDescriptor(ctx, u)
	switch {
	case err != nil && a == nil:
		// No answer at all: the checks of the API would only wait for
		// their timeouts.
		r.apiDown = fmt.Sprintf("the API at %s does not answer: %v", r.api, err)
		r.add("discovery.api", "9.1", Fail, "%s", r.apiDown)
		return
	case err != nil:
		r.add("discovery.api", "9.1", Fail, "%s: %v", u, err)
		return
	case r.desc != nil && !r.desc.DomainKey.Equal(d.DomainKey):
		r.add("discovery.api", "9.1", Fail, "%s serves a descriptor with another domain key than discovery found", u)
		return
	case a.header.Get("Date") == "":
		r.add("discovery.api", "9.1", Fail, "%s answers without a Date header, which an app takes the time of a new device from", u)
	default:
		r.add("discovery.api", "9.1", Pass, "%s serves the descriptor", u)
	}
	if r.desc == nil {
		r.desc, r.rawDesc = &d, a.body
	}
}

// origin returns scheme://host of a URL.
func origin(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	return p.Scheme + "://" + p.Host
}

// findOffice finds the API of another post office for the write checks:
// the given API, or discovery as section 5.1 says, with a descriptor that
// verifies.
func (r *runner) findOffice(ctx context.Context, domain, api string) (dearpost.OfficeDescriptor, string, error) {
	var d dearpost.OfficeDescriptor
	if api == "" {
		hosts, none, err := r.srvHosts(ctx, domain)
		switch {
		case err != nil:
			return d, "", fmt.Errorf("SRV lookup of %s: %w", domain, err)
		case none:
			return d, "", fmt.Errorf("%s says it has no post office", domain)
		case hosts == nil:
			hosts = []string{domain}
		}
		var err2 error
		if _, d, err2 = r.getDescriptor(ctx, descriptorURL("https://"+hosts[0], domain)); err2 != nil {
			return d, "", fmt.Errorf("descriptor of %s: %w", domain, err2)
		}
		if api, err2 = baseURL(d.API); err2 != nil {
			return d, "", fmt.Errorf("descriptor of %s: %w", domain, err2)
		}
	} else {
		var err error
		if _, d, err = r.getDescriptor(ctx, descriptorURL(api, domain)); err != nil {
			return d, "", fmt.Errorf("descriptor of %s: %w", domain, err)
		}
	}
	if d.Domain != domain {
		return d, "", fmt.Errorf("the descriptor of %s names %q", domain, d.Domain)
	}
	if err := d.Verify(r.opt.Now()); err != nil {
		return d, "", fmt.Errorf("descriptor of %s: %w", domain, err)
	}
	return d, api, nil
}

// unixTime formats a Unix time for a detail.
func unixTime(t uint64) string {
	return time.Unix(int64(t), 0).UTC().Format(time.RFC3339)
}
