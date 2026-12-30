package conformance

import (
	"bytes"
	"net/url"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/DearPost/protocol/go/dearpost"
)

// maxValidity is the furthest ahead a plausible valid_until lies: a later
// one is most likely not a Unix time in seconds. The reference post office
// signs descriptors for 30 days.
const maxValidity = 366 * 24 * time.Hour

// checkDescriptor checks the descriptor discovery found (sections 5.1,
// 5.4, 9.1, 11.3, 16.2 and 16.12).
func (r *runner) checkDescriptor() {
	ids := []string{"descriptor.format", "descriptor.signature", "descriptor.domain", "descriptor.api", "descriptor.valid-until",
		"descriptor.kt", "descriptor.generation", "descriptor.registration", "descriptor.key-change", "descriptor.service-address", "descriptor.push-gateway"}
	sections := []string{"5.1", "5.1", "5.1", "9", "5.1", "16.2", "16.12", "9.1", "5.1", "5.4", "11.3"}
	if r.desc == nil {
		for i, id := range ids {
			r.add(id, sections[i], Skip, "no descriptor was found")
		}
		return
	}
	d := *r.desc
	now := r.opt.Now()

	var fields map[string]cbor.RawMessage
	_ = dearpost.Unmarshal(r.rawDesc, &fields)
	var missing []string
	for _, f := range []string{"v", "domain", "api", "domain_key", "kt", "kt_log", "vrf_key", "registration", "valid_until", "sig"} {
		if _, ok := fields[f]; !ok {
			missing = append(missing, f)
		}
	}
	switch {
	case d.V != dearpost.Version:
		r.add("descriptor.format", "5.1", Fail, "\"v\" is %q, not %q", d.V, dearpost.Version)
	case len(missing) > 0:
		r.add("descriptor.format", "5.1", Fail, "fields missing: %s", strings.Join(missing, ", "))
	case !deterministic(r.rawDesc):
		r.add("descriptor.format", "5.1", Fail, "the descriptor is not deterministic CBOR (section 3.2)")
	default:
		r.add("descriptor.format", "5.1", Pass, "deterministic CBOR, version %s, every required field", d.V)
	}

	fp := fingerprint(d.DomainKey)
	if err := d.VerifySignature(); err != nil { // the validity and the API are checked below
		r.add("descriptor.signature", "5.1", Fail, "the signature does not verify under its domain_key: %v", err)
	} else {
		r.report.DomainKeyFingerprint = fp
		r.add("descriptor.signature", "5.1", Pass, "verifies under the domain key with fingerprint %s", fp)
	}

	if d.Domain != r.opt.Domain {
		r.add("descriptor.domain", "5.1", Fail, "the descriptor names %q, not %q", d.Domain, r.opt.Domain)
	} else {
		r.add("descriptor.domain", "5.1", Pass, "names %s", d.Domain)
	}

	r.checkAPIField(d.API)

	until := time.Unix(int64(d.ValidUntil), 0)
	switch {
	case until.Before(now):
		r.add("descriptor.valid-until", "5.1", Fail, "expired at %s", unixTime(d.ValidUntil))
	case until.After(now.Add(maxValidity)):
		r.add("descriptor.valid-until", "5.1", Fail, "valid until %s, more than a year ahead: valid_until is a Unix time in seconds", unixTime(d.ValidUntil))
	default:
		r.add("descriptor.valid-until", "5.1", Pass, "valid until %s", unixTime(d.ValidUntil))
	}

	switch log, err := dearpost.NormalizeDomain(d.KTLog); {
	case !d.KT:
		r.add("descriptor.kt", "16.2", Fail, "\"kt\" is not true: clients do not support a post office without key transparency")
	case d.KTLog == "" || err != nil || log != d.KTLog:
		r.add("descriptor.kt", "16.2", Fail, "kt_log %q is not a log named after a domain in lowercase", d.KTLog)
	case len(d.VRFKey) != dearpost.KTVRFKeySize:
		r.add("descriptor.kt", "16.2", Fail, "vrf_key is %d bytes, not %d", len(d.VRFKey), dearpost.KTVRFKeySize)
	default:
		r.add("descriptor.kt", "16.2", Pass, "log %s", d.KTLog)
	}

	r.checkGeneration(d, fields, now)

	switch d.Registration {
	case dearpost.RegistrationAttested, dearpost.RegistrationOpen, dearpost.RegistrationClosed:
		r.add("descriptor.registration", "9.1", Pass, "%s", d.Registration)
	case "":
		r.add("descriptor.registration", "9.1", Fail, "no \"registration\": a post office states how it registers; apps take it for attested")
	default:
		r.add("descriptor.registration", "9.1", Fail, "unknown registration mode %q; apps take it for attested", d.Registration)
	}

	switch kc := d.KeyChange; {
	case kc == nil:
		r.add("descriptor.key-change", "5.1", Skip, "no key_change: the domain key was not replaced")
	case kc.Previous.Equal(d.DomainKey):
		r.add("descriptor.key-change", "5.1", Fail, "key_change names the current domain key as the previous one")
	case kc.Verify(d.DomainKey) != nil:
		r.add("descriptor.key-change", "5.1", Fail, "the previous key's signature over the domain key does not verify: %v", kc.Verify(d.DomainKey))
	default:
		r.add("descriptor.key-change", "5.1", Pass, "the previous key %s vouches for the domain key", fingerprint(kc.Previous))
	}

	switch s := d.ServiceAddress; {
	case s == "":
		r.add("descriptor.service-address", "5.4", Skip, "no service_address: service addresses of %s are ordinary email", d.Domain)
	default:
		norm, err := dearpost.NormalizeAddress(s)
		switch {
		case err != nil || norm != s:
			r.add("descriptor.service-address", "5.4", Fail, "service_address %q is not an address in lowercase", s)
		case dearpost.IsServiceName(s):
			r.add("descriptor.service-address", "5.4", Fail, "service_address %s has a service name as its local part", s)
		default:
			r.add("descriptor.service-address", "5.4", Pass, "%s answers for the service addresses", s)
		}
	}

	switch g := d.PushGateway; {
	case g == "":
		r.add("descriptor.push-gateway", "11.3", Skip, "no push_gateway named")
	default:
		norm, err := dearpost.NormalizeGatewayURL(g)
		if err != nil || norm != g {
			r.add("descriptor.push-gateway", "11.3", Fail, "push_gateway %q is not an origin https://host[:port] in lowercase", g)
		} else {
			r.add("descriptor.push-gateway", "11.3", Pass, "%s", g)
		}
	}
}

// checkAPIField checks the API base URL a descriptor names: an origin
// over HTTPS (section 9), plain HTTP only on a loopback host, for tests.
func (r *runner) checkAPIField(api string) {
	u, err := url.Parse(api)
	var hostErr error
	if err == nil {
		_, hostErr = dearpost.RequestHost(u)
	}
	switch {
	case err != nil || u.Host == "" || !strings.EqualFold(api, u.Scheme+"://"+u.Host):
		r.add("descriptor.api", "5.1", Fail, "api %q is not an origin, https://host[:port]: requests are signed over their path", api)
	case hostErr != nil:
		r.add("descriptor.api", "9.2", Fail, "api %q: clients cannot sign requests for its host: %v", api, hostErr)
	case u.Scheme == "http" && isLoopback(u):
		r.add("descriptor.api", "9", Pass, "%s: plain HTTP on a loopback host, for tests only", api)
	case u.Scheme != "https":
		r.add("descriptor.api", "9", Fail, "api %q is not an https URL: all client requests go over HTTPS", api)
	case strings.ToLower(u.Host) != u.Host:
		r.add("descriptor.api", "9", Warn, "api %q has upper case in its host", api)
	default:
		r.add("descriptor.api", "9", Pass, "%s", api)
	}
}

// checkGeneration checks kt_generation and kt_start (section 16.12): the
// start of the generation is required above generation 0, and no client
// takes a start more than 5 minutes ahead of its clock.
func (r *runner) checkGeneration(d dearpost.OfficeDescriptor, fields map[string]cbor.RawMessage, now time.Time) {
	start := time.Unix(int64(d.KTStart), 0)
	_, genSent := fields["kt_generation"]
	switch {
	case d.KTGeneration > 0 && d.KTStart == 0:
		r.add("descriptor.generation", "16.12", Fail, "generation %d without kt_start", d.KTGeneration)
	case d.KTStart > 0 && start.After(now.Add(dearpost.MaxClockSkew)):
		r.add("descriptor.generation", "16.12", Fail, "kt_start %s is in the future", unixTime(d.KTStart))
	case d.KTGeneration == 0 && genSent:
		r.add("descriptor.generation", "16.12", Fail, "kt_generation 0 is sent: the descriptor leaves it out for generation 0, and clients that encode the descriptor again to verify it get other bytes")
	case d.KTStart > 0:
		r.add("descriptor.generation", "16.12", Pass, "generation %d, started %s", d.KTGeneration, unixTime(d.KTStart))
	default:
		r.add("descriptor.generation", "16.12", Pass, "generation %d", d.KTGeneration)
	}
}

// deterministic reports whether data is the deterministic encoding of
// what it holds (section 3.2): encoded again, it gives the same bytes.
func deterministic(data []byte) bool {
	var v any
	if err := dearpost.Unmarshal(data, &v); err != nil {
		return false
	}
	again, err := dearpost.Marshal(v)
	return err == nil && bytes.Equal(again, data)
}
