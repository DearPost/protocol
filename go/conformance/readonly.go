package conformance

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// probe is a request without a signature to an endpoint that needs one.
type probe struct {
	id      string
	section string
	method  string
	path    string // with the placeholders below
}

// Placeholders in probe paths.
const (
	phAddress = "{address}" // a made-up address on the domain under test
	phLog     = "{log}"     // the log of the post office
	phID      = "{id}"      // 16 random bytes in base64url
	phDomain  = "{domain}"  // the domain under test
)

// getProbes are the GET endpoints that answer only signed requests: of a
// device (section 9.2) or of a post office (section 10.1). Without a
// signature each answers 401 unauthorized.
var getProbes = []probe{
	{"unsigned.lookup", "9.3", http.MethodGet, "/v0/address/" + phAddress},
	{"unsigned.inbox", "9.6", http.MethodGet, "/v0/inbox"},
	{"unsigned.item", "9.6", http.MethodGet, "/v0/items/envelope/" + phID},
	{"unsigned.stream", "9.6", http.MethodGet, "/v0/stream"},
	{"unsigned.upload", "9.5", http.MethodGet, "/v0/uploads/" + phID},
	{"unsigned.settings", "9.9", http.MethodGet, "/v0/settings"},
	{"unsigned.push-gateways", "9.7", http.MethodGet, "/v0/push/gateways"},
	{"unsigned.domains", "5.3", http.MethodGet, "/v0/domains"},
	{"unsigned.kt-history", "16.8", http.MethodGet, "/v0/kt/history/" + phAddress},
	{"unsigned.kt-log", "16.12", http.MethodGet, "/v0/kt/log/" + phLog},
	{"unsigned.kt-heads", "16.12", http.MethodGet, "/v0/kt/log/" + phLog + "/heads?from=0&to=0"},
	{"unsigned.federation.kt-log", "16.12", http.MethodGet, "/v0/federation/kt/log/" + phLog},
	{"unsigned.federation.kt-heads", "16.12", http.MethodGet, "/v0/federation/kt/log/" + phLog + "/heads?from=0&to=0"},
	{"unsigned.federation.kt-update", "16.9", http.MethodGet, "/v0/federation/kt/update/1"},
	{"unsigned.federation.kt-witnessed", "16.12", http.MethodGet, "/v0/federation/kt/witnessed/" + phLog},
}

// postProbes are the endpoints that take a body. They are sent, with an
// empty body, only in a run that may write: a post office that does not
// check the signature first might act on them.
var postProbes = []probe{
	{"unsigned.envelopes", "9.5", http.MethodPost, "/v0/envelopes"},
	{"unsigned.claim", "9.4", http.MethodPost, "/v0/address/" + phAddress + "/prekeys"},
	{"unsigned.ack", "9.6", http.MethodPost, "/v0/inbox/ack"},
	{"unsigned.prekeys", "9.7", http.MethodPost, "/v0/prekeys"},
	{"unsigned.address-record", "9.7", http.MethodPut, "/v0/address-record"},
	{"unsigned.delete", "6.9", http.MethodPost, "/v0/address/delete"},
	{"unsigned.federation.envelopes", "10.2", http.MethodPost, "/v0/federation/envelopes"},
	{"unsigned.federation.lookup", "10.3", http.MethodPost, "/v0/federation/address/" + phAddress},
	{"unsigned.federation.claim", "10.3", http.MethodPost, "/v0/federation/address/" + phAddress + "/prekeys"},
	{"unsigned.federation.returns", "10.4", http.MethodPost, "/v0/federation/returns"},
	{"unsigned.federation.reports", "10.5", http.MethodPost, "/v0/federation/reports"},
	{"unsigned.federation.cosign", "16.9", http.MethodPost, "/v0/federation/kt/cosign/" + phDomain},
}

// fill replaces the placeholders of a probe path.
func (r *runner) fill(path string) string {
	log := r.opt.Domain
	if r.desc != nil && r.desc.KTLog != "" {
		log = r.desc.KTLog
	}
	return strings.NewReplacer(
		phAddress, url.PathEscape(madeUpAddress("conformance-probe", r.opt.Domain)),
		phLog, url.PathEscape(log),
		phID, dearpost.B64(dearpost.RandomBytes(16)),
		phDomain, url.PathEscape(r.opt.Domain),
	).Replace(path)
}

// madeUpAddress returns an address on the domain that nobody holds.
func madeUpAddress(prefix, domain string) string {
	return fmt.Sprintf("%s-%x@%s", prefix, dearpost.RandomBytes(4), domain)
}

// checkUnsigned sends each probe without a signature and expects 401
// unauthorized in the error format of section 9.2.
func (r *runner) checkUnsigned(ctx context.Context, probes []probe) {
	for _, p := range probes {
		if r.apiDown != "" {
			r.add(p.id, p.section, Skip, "%s", r.apiDown)
			continue
		}
		var body []byte
		if p.method != http.MethodGet {
			body = []byte{}
		}
		path := r.fill(p.path)
		a, err := r.fetch(ctx, p.method, r.api+path, body, maxSmall)
		if err != nil {
			r.add(p.id, p.section, Fail, "%s %s: %v", p.method, path, err)
			continue
		}
		if why, ok := busy(a); ok {
			r.add(p.id, p.section, Skip, "%s %s: %s; try again later", p.method, path, why)
			continue
		}
		if err := expectError(a, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized); err != nil {
			r.add(p.id, p.section, Fail, "%s %s without a signature: %v", p.method, path, err)
			continue
		}
		r.add(p.id, p.section, Pass, "%s %s without a signature: 401 unauthorized", p.method, p.path)
	}
}

// skipPosts records the probes a run that only reads does not send.
func (r *runner) skipPosts() {
	for _, p := range postProbes {
		r.add(p.id, p.section, Skip, "%s %s is sent only with -write: a run that only reads sends GET requests only", p.method, p.path)
	}
}

// checkWitnessReports asks for the public reports of key transparency
// (section 16.9), the only read endpoint of the log that needs no
// signature: on the post office's own log, which it may or may not
// witness, and on a log nobody runs, which no witness knows.
func (r *runner) checkWitnessReports(ctx context.Context, log string) {
	if r.desc == nil || r.apiDown != "" {
		reason := r.apiDown
		if reason == "" {
			reason = "no descriptor was found"
		}
		r.add("kt.witness-report", "16.9", Skip, "%s", reason)
		r.add("kt.witness-unknown", "16.9", Skip, "%s", reason)
		return
	}
	res, status := r.witnessReport(ctx, log)
	r.add("kt.witness-report", "16.9", status, "%s", res)

	unknown := fmt.Sprintf("conformance-%x.invalid", dearpost.RandomBytes(4))
	path := "/v0/kt/witness/" + unknown
	a, err := r.fetch(ctx, http.MethodGet, r.api+path, nil, maxSmall)
	if err != nil {
		r.add("kt.witness-unknown", "16.9", Fail, "GET %s: %v", path, err)
		return
	}
	if why, ok := busy(a); ok {
		r.add("kt.witness-unknown", "16.9", Skip, "GET %s: %s; try again later", path, why)
		return
	}
	if err := expectError(a, http.StatusNotFound, dearpost.ErrCodeKTUnavailable); err != nil {
		r.add("kt.witness-unknown", "16.9", Fail, "GET %s for a log nobody runs: %v", path, err)
		return
	}
	r.add("kt.witness-unknown", "16.9", Pass, "a log it does not witness: 404 kt-unavailable")
}

// witnessReport asks for the report on one log and checks it. A post
// office that witnesses nothing answers 404 kt-unavailable; one that
// witnesses the log answers a report signed with its domain key.
func (r *runner) witnessReport(ctx context.Context, log string) (string, Status) {
	path := "/v0/kt/witness/" + url.PathEscape(log)
	a, err := r.fetch(ctx, http.MethodGet, r.api+path, nil, maxReport)
	if err != nil {
		return fmt.Sprintf("GET %s: %v", path, err), Fail
	}
	if why, ok := busy(a); ok {
		return fmt.Sprintf("GET %s: %s; try again later", path, why), Skip
	}
	if a.status == http.StatusNotFound {
		if err := expectError(a, http.StatusNotFound, dearpost.ErrCodeKTUnavailable); err != nil {
			return fmt.Sprintf("GET %s: %v", path, err), Fail
		}
		return fmt.Sprintf("log %s: 404 kt-unavailable, not witnessed here", log), Pass
	}
	if a.status != http.StatusOK {
		return fmt.Sprintf("GET %s: status %d, want 200 or 404 kt-unavailable", path, a.status), Fail
	}
	if a.mediaType() != dearpost.ContentType {
		return fmt.Sprintf("GET %s: Content-Type %q", path, a.header.Get("Content-Type")), Fail
	}
	var rep dearpost.KTWitnessReport
	if err := dearpost.Unmarshal(a.body, &rep); err != nil {
		return fmt.Sprintf("GET %s: not a kt-witness-report: %v", path, err), Fail
	}
	now := r.opt.Now()
	switch {
	case rep.Log != log:
		return fmt.Sprintf("the report on %s names the log %q", log, rep.Log), Fail
	case rep.Verify(r.desc.DomainKey) != nil:
		return fmt.Sprintf("the report on %s by %q does not verify under the domain key", log, rep.Witness), Fail
	case time.Unix(int64(rep.Time), 0).After(now.Add(dearpost.MaxClockSkew)):
		return fmt.Sprintf("the report on %s is made at %s, in the future", log, unixTime(rep.Time)), Fail
	}
	head := "no head accepted yet"
	if rep.Head != nil {
		head = "head of epoch " + strconv.FormatUint(rep.Head.Head.Epoch, 10)
	}
	return fmt.Sprintf("log %s: a signed report by %s, %s", log, rep.Witness, head), Pass
}

// checkPushGateway fetches the descriptor of the push gateway the office
// names (section 11.3), as the office itself does.
func (r *runner) checkPushGateway(ctx context.Context) {
	if r.desc == nil {
		r.add("push.gateway", "11.3", Skip, "no descriptor")
		return
	}
	if r.desc.PushGateway == "" {
		r.add("push.gateway", "11.3", Warn, "the descriptor names no push gateway: people here learn of a letter only when they open the app; the directory does not take such a post office")
		return
	}
	gw, err := dearpost.NormalizeGatewayURL(r.desc.PushGateway)
	if err != nil {
		r.add("push.gateway", "11.3", Skip, "push_gateway is not a gateway URL")
		return
	}
	r.offices[gw] = true
	u := gw + "/v0/descriptor"
	a, err := r.fetch(ctx, http.MethodGet, u, nil, maxSmall)
	var d dearpost.PushGatewayDescriptor
	switch {
	case err != nil:
		r.add("push.gateway", "11.3", Fail, "GET %s: %v", u, err)
	case a.status != http.StatusOK:
		r.add("push.gateway", "11.3", Fail, "GET %s: status %d", u, a.status)
	case a.mediaType() != dearpost.ContentType:
		r.add("push.gateway", "11.3", Fail, "GET %s: Content-Type %q, not %s", u, a.header.Get("Content-Type"), dearpost.ContentType)
	case dearpost.Unmarshal(a.body, &d) != nil:
		r.add("push.gateway", "11.3", Fail, "GET %s: not a push gateway descriptor", u)
	case d.URL != gw:
		r.add("push.gateway", "11.3", Fail, "the gateway descriptor names %q, not %s", d.URL, gw)
	default:
		if err := d.Verify(r.opt.Now()); err != nil {
			r.add("push.gateway", "11.3", Fail, "the gateway descriptor: %v", err)
		} else {
			r.add("push.gateway", "11.3", Pass, "%s, signed by the gateway key %s, valid until %s", gw, fingerprint(d.SignKey), unixTime(d.ValidUntil))
		}
	}
}

// checkAnswers checks what every answer of the post office's API must
// carry (section 9.2): the office's time in Date and DearPost-Time, an
// error body in CBOR, and Retry-After with 429 and 503. It sees only the
// answers the run got; it never tries to provoke one.
func (r *runner) checkAnswers() {
	var api []observed
	for _, o := range r.rec.all() {
		if r.api != "" && o.origin() == origin(r.api) {
			api = append(api, o)
		}
	}
	if len(api) == 0 {
		for _, id := range []string{"headers.time", "headers.clock", "headers.retry-after"} {
			r.add(id, "9.2", Skip, "no answer from the API")
		}
		return
	}

	var bad []string
	var skew time.Duration
	for _, o := range api {
		date, derr := http.ParseTime(o.header.Get("Date"))
		ts, terr := strconv.ParseInt(o.header.Get(dearpost.HeaderTime), 10, 64)
		switch {
		case derr != nil:
			bad = append(bad, o.String()+": no Date")
		case terr != nil:
			bad = append(bad, o.String()+": no "+dearpost.HeaderTime)
		case abs(date.Unix()-ts) > 1:
			bad = append(bad, fmt.Sprintf("%s: Date and %s differ by %d s", o, dearpost.HeaderTime, date.Unix()-ts))
		default:
			skew = time.Unix(ts, 0).Sub(o.at)
		}
	}
	if len(bad) > 0 {
		r.add("headers.time", "9.2", Fail, "%d of %d answers: %s", len(bad), len(api), firstFew(bad))
	} else {
		r.add("headers.time", "9.2", Pass, "Date and %s on all %d answers", dearpost.HeaderTime, len(api))
	}

	// Clients refuse heads more than 5 minutes ahead of their clock
	// (section 16.7) and requests more than 5 minutes off (section 9.2).
	switch s := skew.Truncate(time.Second); {
	case len(bad) == len(api):
		r.add("headers.clock", "9.2", Skip, "no answer carries the post office's time")
	case abs(int64(s)) > int64(dearpost.MaxClockSkew):
		r.add("headers.clock", "9.2", Fail, "the post office's clock is %v off this machine's", s)
	case abs(int64(s)) > int64(time.Minute):
		r.add("headers.clock", "9.2", Warn, "the post office's clock is %v off this machine's", s)
	default:
		r.add("headers.clock", "9.2", Pass, "the post office's clock is within %v of this machine's", max(s, -s)+time.Second)
	}

	var waits, noWait []string
	for _, o := range api {
		if o.status != http.StatusTooManyRequests && o.status != http.StatusServiceUnavailable {
			continue
		}
		if validRetryAfter(o.header.Get("Retry-After")) {
			waits = append(waits, o.String())
		} else {
			noWait = append(noWait, o.String())
		}
	}
	switch {
	case len(noWait) > 0:
		r.add("headers.retry-after", "9.2", Fail, "without a valid Retry-After: %s", firstFew(noWait))
	case len(waits) == 0:
		r.add("headers.retry-after", "9.2", Skip, "no 429 or 503 answer was seen")
	default:
		r.add("headers.retry-after", "9.2", Pass, "Retry-After on every 429 and 503: %s", firstFew(waits))
	}
}

// checkErrorFormat checks the body of every error answer of the API the
// run got (section 9.2): a CBOR error-response with an error code.
func (r *runner) checkErrorFormat() {
	var n int
	var bad []string
	for _, o := range r.rec.all() {
		if r.api == "" || o.origin() != origin(r.api) || o.status < 400 {
			continue
		}
		n++
		if o.badError != "" {
			bad = append(bad, o.String()+": "+o.badError)
		}
	}
	switch {
	case n == 0:
		r.add("errors.format", "9.2", Skip, "no error answer from the API")
	case len(bad) > 0:
		r.add("errors.format", "9.2", Fail, "%d of %d error answers are not a CBOR error-response: %s", len(bad), n, firstFew(bad))
	default:
		r.add("errors.format", "9.2", Pass, "all %d error answers are CBOR error-responses", n)
	}
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// firstFew lists the first three items and how many more there are.
func firstFew(s []string) string {
	if len(s) <= 3 {
		return strings.Join(s, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(s[:3], "; "), len(s)-3)
}
