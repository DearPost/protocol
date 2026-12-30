package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
	"github.com/fxamacker/cbor/v2"
)

// Key transparency for the client (PROTOCOL.md, section 16).

// verifier returns the client's key transparency verifier, creating it on
// first use.
func (c *Client) verifier() *kt.Verifier {
	c.ktMu.Lock()
	defer c.ktMu.Unlock()
	return c.verifierLocked()
}

func (c *Client) verifierLocked() *kt.Verifier {
	if c.KT == nil {
		c.KT = kt.NewVerifier()
	}
	if c.KT.Now == nil {
		c.KT.Now = c.Now
	}
	if c.KT.Policy == nil && c.Directory != nil {
		c.KT.Policy = kt.DirectoryPolicy(c.Directory)
	}
	return c.KT
}

// rawAnswer asks do to keep the exact bytes of an answer besides decoding
// it into out.
type rawAnswer struct {
	out  any
	data []byte
}

// recordBytes returns the exact bytes of the "record" of an answer.
func recordBytes(answer []byte) ([]byte, error) {
	var r struct {
		Record cbor.RawMessage `cbor:"record"`
	}
	if err := dearpost.Unmarshal(answer, &r); err != nil {
		return nil, err
	}
	return r.Record, nil
}

// ErrNotCanonical means a record does not encode back to the bytes it came
// in. A decoded record keeps its bytes, fields this client does not know
// included, and decoding refuses bytes that are not deterministic CBOR, so
// this is a last guard: hashes and signatures cover the exact bytes, and a
// record is refused rather than silently changed (section 16.3).
var ErrNotCanonical = errors.New("dearpost: record is not in the exact form it was signed and hashed in")

// sameRecord checks that the record of an answer is byte for byte rec.
func sameRecord(answer []byte, rec dearpost.AddressRecord) error {
	got, err := recordBytes(answer)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, dearpost.MustMarshal(rec)) {
		return errors.New("dearpost: the post office stored another record")
	}
	return nil
}

// LoadKT loads the key transparency state from a file, if it exists, and
// keeps it there from now on: after every answer that changes it, the state
// is written to a temporary file that then replaces the old one.
func (c *Client) LoadKT(path string) error {
	c.ktMu.Lock()
	defer c.ktMu.Unlock()
	v := c.verifierLocked()
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := v.Import(data); err != nil {
			return fmt.Errorf("dearpost: key transparency state in %s: %w", path, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	c.ktPath = path
	return nil
}

// saveKT writes the state to the file given to LoadKT, if any. A failure is
// a *saveError: the device's own trouble, never the recipient's.
func (c *Client) saveKT() error {
	if err := c.writeKT(); err != nil {
		return &saveError{err}
	}
	return nil
}

func (c *Client) writeKT() error {
	c.ktMu.Lock()
	defer c.ktMu.Unlock()
	if c.ktPath == "" {
		return nil
	}
	data, err := c.verifierLocked().Export()
	if err != nil {
		return err
	}
	tmp := c.ktPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, c.ktPath)
}

// askAgainIfOutdated makes a request about an address once more if its
// answer was refused only as older than a version that another request of
// the client verified while this one was on its way: the answer then
// reached what the client knew when it asked, and is out of date rather
// than a post office going back (PROTOCOL.md, section 16.7, step 8).
// Nothing of the refused answer is kept, and the second answer must reach
// the newer version.
func askAgainIfOutdated[T any](c *Client, address string, ask func() (T, error)) (T, error) {
	since := c.verifier().Since(address)
	out, err := ask()
	if errors.Is(err, kt.ErrWentBack) && c.verifier().Since(address) > since {
		return ask()
	}
	return out, err
}

// ktSince returns the kt_since query for an address the client has
// verified before.
func (c *Client) ktSince(address string) string {
	if v := c.verifier().Since(address); v > 0 {
		return "?kt_since=" + strconv.FormatUint(v, 10)
	}
	return ""
}

// ErrKTDown means an answer about an address came without a valid proof,
// or was that a domain the client knows to have a post office has none.
// The client treats it like office-down: it waits and tries again later,
// and never takes the address for ordinary email or for gone (sections 5.2
// and 16.7).
var ErrKTDown = errors.New("dearpost: answer without a valid key transparency proof")

// ErrRelinked means the post office started a new generation of its log
// and the record no longer continues the version the client verified
// before, or the generation started less than kt.NewContactGap after the
// client first looked the address up (section 16.12). The client has
// accepted the new record; the app treats this like a key change and asks
// before it uses the record. Until ConfirmAddress every answer about the
// address gives this error again; about the device's own address, which
// its person cannot be asked to confirm, it comes once.
var ErrRelinked = errors.New("dearpost: the post office restarted its key transparency log: confirm this address before writing")

// ErrDevicesChanged means a device id of the address stands for another
// device than in the record the client verified before, or left the record
// without being revoked, though the identity key is the same (section
// 6.4): whoever made the record holds the identity key and hides a device
// of theirs behind one the owner knows. The client has accepted the new
// record; the app treats this like a key change and asks before it uses
// the record. It comes again as ErrRelinked does.
var ErrDevicesChanged = errors.New("dearpost: a device of this address was replaced by another: confirm this address before writing")

// ConfirmAddress keeps that the person confirmed an address after
// ErrRelinked or ErrDevicesChanged: its record may be used again.
func (c *Client) ConfirmAddress(address string) error {
	c.verifier().Confirm(address)
	return c.saveKT()
}

// checkRecord checks a record and its proof before the record is used.
// answer is the exact answer the record came in.
func (c *Client) checkRecord(address string, answer []byte, rec *dearpost.AddressRecord, p *dearpost.KTProof) error {
	if err := rec.Verify(); err != nil {
		return err
	}
	if rec.Address != address {
		return errors.New("dearpost: record for another address")
	}
	got, err := recordBytes(answer)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, dearpost.MustMarshal(*rec)) {
		return ErrNotCanonical
	}
	res, err := c.verifyLookup(address, rec, p)
	if err != nil {
		return err
	}
	if err := c.saveKT(); err != nil {
		return err
	}
	relinked, replaced := res.Relinked, len(res.ChangedDevices) > 0
	if !slices.Contains(c.Device.Addresses(), address) {
		relinked, replaced = c.verifier().Unconfirmed(address)
	}
	switch {
	case replaced:
		return ErrDevicesChanged
	case relinked:
		return ErrRelinked
	}
	return nil
}

// verifyLookup is kt.Verifier.VerifyLookup. An answer without a proof, and
// a new domain key that counts later, or only once the directory lists it
// (section 5.1), is ErrKTDown: the app tries again as with a post office
// that is down, and the state keeps since when the key waits.
func (c *Client) verifyLookup(address string, rec *dearpost.AddressRecord, p *dearpost.KTProof) (*kt.Verified, error) {
	res, err := c.verifier().VerifyLookup(address, rec, p)
	switch {
	case errors.Is(err, kt.ErrKeyWaits):
		return nil, errors.Join(ErrKTDown, err, c.saveKT())
	case errors.Is(err, kt.ErrPinMismatch), errors.Is(err, kt.ErrNoProof):
		return nil, errors.Join(ErrKTDown, err)
	}
	return res, err
}

// CheckPromises looks up the addresses whose promised epoch has passed, so
// that a broken promise is caught whether or not the client writes to them
// again (section 16.6). Apps call it from time to time, for example
// together with Monitor. It checks at most limit addresses per call and
// returns the alarms and errors it met; addresses that could not be
// checked stay due.
func (c *Client) CheckPromises(ctx context.Context, limit int) error {
	var errs []error
	for i, address := range c.verifier().DuePromises() {
		if i >= limit {
			break
		}
		if _, err := c.Lookup(ctx, address); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", address, err))
		}
	}
	return errors.Join(errs...)
}

// checkNoOffice returns ErrKTDown for the answer no-post-office about a
// domain the client knows to have a post office (kt.Verifier.KnowsDomain):
// nothing in such an answer proves that it has none any more.
// The answer's code is not passed on, so that nobody takes the address for
// ordinary email by it (section 5.2).
func (c *Client) checkNoOffice(address string, err error) error {
	_, domain := dearpost.SplitAddress(address)
	if !IsCode(err, dearpost.ErrCodeNoPostOffice) || !c.verifier().KnowsDomain(domain) {
		return err
	}
	return fmt.Errorf("%w: no post office found for %s, which has one", ErrKTDown, domain)
}

// checkAbsent checks the proof that comes with no-such-address. Without a
// valid one, from the first contact with the domain on, the answer is not
// trusted, and neither is no-post-office about a known domain
// (checkNoOffice).
func (c *Client) checkAbsent(address string, err error) error {
	err = c.checkNoOffice(address, err)
	var e *APIError
	if !errors.As(err, &e) || e.Code != dearpost.ErrCodeNoSuchAddress {
		return err
	}
	if _, verr := c.verifyLookup(address, nil, e.KTProof); verr != nil {
		var alarm *kt.AlarmError
		if errors.As(verr, &alarm) {
			return verr
		}
		return errors.Join(ErrKTDown, verr)
	}
	if serr := c.saveKT(); serr != nil {
		return serr
	}
	return err
}

// seenHeads returns the heads to carry in a letter: the latest verified
// heads of the sender's own log and of the recipient's (section 16.10).
func (c *Client) seenHeads(recipientDomain string) []dearpost.SeenHead {
	v := c.verifier()
	_, own := dearpost.SplitAddress(c.Device.Address)
	var logs []string
	for _, d := range []string{own, recipientDomain} {
		if l, ok := v.LogOf(d); ok {
			logs = append(logs, l)
		}
	}
	return v.SeenHeads(logs...)
}

// Monitor checks every version of the device's own address since the last
// check (section 16.8). Devices call it at least once a day, at least
// every 6 hours while it fails, and after each change they upload.
// owner.Address and owner.Identity default to the device's own.
//
// Give ctx a deadline: the end of the time the system gives the app to
// run, less a few seconds to save the state. A check gives its history
// requests at most half of the time left, so that the witnesses have the
// rest, and a check the system would stop without warning ends first.
// Cancellation alone does not do: a system that suspends the app cancels
// nothing. A ctx without a deadline gets one of twice the request
// timeout (Timeout, kt.RequestTimeout by default), which counts as the
// check's own timeout, not as the caller stopping it.
//
// A failed check counts toward the overdue alarm only if it reached a
// host, the post office or a witness, and only if it ran until it failed:
// a check whose context ended before its requests timed out does not
// count, and the witnesses are not asked after it. Every failed check
// that reached a host, stopped or not, counts toward the unverified
// alarm: the returned error holds a *kt.UnverifiedError once the checks
// have failed for kt.OwnUnverified while the device reached hosts. The
// app tells the owner that the address's keys could not be verified for
// 3 weeks; it is not a *kt.AlarmError, which shows misbehaviour.
//
// A check starts by closing the idle connections of c.HTTP, so that every
// host it reaches completes a connection in the check: a connection kept
// from before shows nothing of the network now. c.HTTP's transport must
// therefore close its idle connections when asked (http.Transport does;
// a RoundTripper that wraps another must pass CloseIdleConnections on).
// Monitor returns ErrKeepsConnections without checking when it cannot.
func (c *Client) Monitor(ctx context.Context, owner kt.Owner) ([]kt.Event, error) {
	if !closesIdle(c.HTTP) {
		return nil, ErrKeepsConnections
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, c.checkTime(), errTimedOut)
		defer cancel()
	}
	if owner.Address == "" {
		owner.Address = c.Device.Address
	}
	if owner.Identity.Ed25519 == nil {
		owner.Identity = c.Device.Identity.Public()
	}
	if owner.Self == nil && owner.Address == c.Device.Address {
		owner.Self = c.Device.ID
	}
	v := c.verifier()
	v.WatchOwn(owner.Address)
	c.HTTP.CloseIdleConnections()
	ctx, r := withReach(ctx)
	evs, err := c.checkHistory(ctx, v, owner)
	if err == nil {
		return evs, c.saveKT()
	}
	if stopped(ctx) {
		if r.reached() {
			v.CheckStopped(owner.Address)
		}
		return evs, errors.Join(err, v.OwnUnverified(owner.Address), c.saveKT())
	}
	counted := r.reached()
	if counted {
		v.CheckFailed(owner.Address)
	}
	var api *APIError
	if errors.As(err, &api) && (api.Status == http.StatusUnauthorized || api.Status == http.StatusForbidden) && !c.clockWrong() {
		// The post office refuses this device the history of its own
		// address: that counts as an answer (section 16.8). Refusals of a
		// device whose clock is wrong do not.
		_, domain := dearpost.SplitAddress(owner.Address)
		v.NoteAnswer(domain)
	}
	var alarm *kt.AlarmError
	if !errors.As(err, &alarm) {
		// Failed checks while the log keeps publishing become an alarm
		// once their run reaches kt.OwnCheckOverdue; when nothing has
		// shown yet that the log kept publishing, the witnesses can. A
		// check that reached no host asks them whether the device has a
		// network at all.
		c.askWitnesses(ctx, v, owner.Address, counted)
		if overdue := v.OwnOverdue(owner.Address); overdue != nil {
			err = errors.Join(overdue, err)
		}
	}
	if unverified := v.OwnUnverified(owner.Address); unverified != nil {
		err = errors.Join(unverified, err)
	}
	if c.clockWrong() {
		err = errors.Join(ErrClockSkew, err)
	}
	return evs, errors.Join(err, c.saveKT())
}

// Unchecked returns how long ago a check of the device's own address
// last passed, once that is kt.UncheckedNotice or more, and 0 before. The
// app shows it as a quiet notice, not an alarm and not a push: "Your post
// office hasn't been checked for N days", with the mail at the delivery
// hour and on the address screen (section 16.8). An address the device
// has not watched yet is watched from now, so that a device whose checks
// never run is told too, and a watch time a clock that ran ahead left in
// the future is brought back (kt.Verifier.WatchOwn); that is saved.
func (c *Client) Unchecked() (time.Duration, error) {
	v := c.verifier()
	v.WatchOwn(c.Device.Address)
	d := v.Unchecked(c.Device.Address)
	return d, c.saveKT()
}

// checkTime is the deadline Monitor gives a check whose context has none:
// half for the history requests and half for the witnesses, a request
// timeout each.
func (c *Client) checkTime() time.Duration { return 2 * c.timeout() }

// ErrKeepsConnections is returned by Monitor when c.HTTP's transport
// cannot close its idle connections.
var ErrKeepsConnections = errors.New("dearpost: the HTTP transport cannot close idle connections, so a check cannot tell what it reached")

// closesIdle reports whether an HTTP client's transport closes its idle
// connections when asked.
func closesIdle(c *http.Client) bool {
	if c.Transport == nil {
		return true // the standard transport does
	}
	_, ok := c.Transport.(interface{ CloseIdleConnections() })
	return ok
}

// checkHistory asks for the history of an own address and verifies it.
// When ctx has a deadline, it takes at most half of the time left: a post
// office that never answers leaves the rest for the witnesses.
func (c *Client) checkHistory(ctx context.Context, v *kt.Verifier, owner kt.Owner) ([]kt.Event, error) {
	if dl, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, time.Until(dl)/2, errTimedOut)
		defer cancel()
	}
	evs, err := c.history(ctx, v, owner)
	if errors.Is(err, kt.ErrHistoryRestart) {
		// The log started a new generation: ask from its start. The first
		// answer's events are those of the current record, which the full
		// answer reports again.
		var again []kt.Event
		if again, err = c.history(ctx, v, owner); err == nil || len(again) > 0 {
			evs = again
		}
	}
	return evs, err
}

// history asks for the versions of an own address since the last check and
// verifies them. Each request has its own timeout: a post office that
// never answers fails the check like one that refuses.
func (c *Client) history(ctx context.Context, v *kt.Verifier, owner kt.Owner) ([]kt.Event, error) {
	since := v.MonitorSince(owner.Address)
	var resp dearpost.KTHistoryResponse
	q := ""
	if since > 0 {
		q = "?since=" + strconv.FormatUint(since, 10)
	}
	hctx, cancel := context.WithTimeoutCause(ctx, c.timeout(), errTimedOut)
	err := c.do(hctx, http.MethodGet, "/v0/kt/history/"+url.PathEscape(owner.Address)+q, nil, &resp, true)
	cancel()
	if err != nil {
		return nil, err
	}
	evs, err := v.VerifyHistory(owner, since, resp)
	var need *kt.HeadsNeeded
	if !errors.As(err, &need) {
		return evs, err
	}
	// The answer starts after the last check: the heads of the log show
	// whether the versions it leaves out are as old as it may drop. Heads
	// that cannot be had leave the answer unproven, which fails it, unless
	// the caller stopped the check.
	heads, herr := c.historyHeads(ctx, need)
	if herr != nil && stopped(ctx) {
		return evs, herr
	}
	if herr != nil {
		heads = []dearpost.TreeHead{}
	}
	evs, err = v.VerifyHistoryHeads(owner, since, resp, heads)
	if herr != nil && err != nil {
		err = errors.Join(err, herr)
	}
	return evs, err
}

// historyHeads fetches the heads a history check needs: from need.To back
// in ranges until one at need.Epoch or later is older than need.Before,
// at most kt.MaxHistoryHeads of them, in order.
func (c *Client) historyHeads(ctx context.Context, need *kt.HeadsNeeded) ([]dearpost.TreeHead, error) {
	if need.Epoch > need.To {
		return nil, errors.New("dearpost: no heads to fetch")
	}
	var heads []dearpost.TreeHead
	to := need.To
	for {
		from := need.Epoch
		if to-from+1 > dearpost.MaxKTHeads {
			from = to - dearpost.MaxKTHeads + 1
		}
		rctx, cancel := context.WithTimeoutCause(ctx, c.timeout(), errTimedOut)
		hr, err := c.KTHeads(rctx, need.Log, from, to)
		cancel()
		if err != nil {
			return nil, err
		}
		part := hr.Heads
		if len(heads) > 0 && len(part) > 0 {
			part = part[:len(part)-1] // the last head repeats the first of the later range
		}
		heads = append(append([]dearpost.TreeHead(nil), part...), heads...)
		if len(heads) == 0 || from == need.Epoch || heads[0].Time < need.Before || len(heads) >= kt.MaxHistoryHeads {
			return heads, nil
		}
		to = from
	}
}

// askWitnesses asks the witnesses of the log of an own address for their
// report when the verifier needs one (kt.Verifier.WitnessesToAsk), one by
// one, each under its own timeout within ctx. It stops when the alarm is
// due or the caller stops the check, and, once the check counts, when no
// witness is needed any more: a witness the post office stopped updating
// has an old head, and the next one is asked. counted tells whether the
// check reached a host already; if not, a witness it reaches shows that
// the device has a network, and the check counts from then, unless the
// caller stopped it. A witness that answered without a report, such as
// 404, is asked again a day later at the earliest; one reached that gave
// no answer, in time or at all (429, 5xx), 5 hours later at the earliest.
// The request is not signed: a witness learns only that some network
// address checks the log.
func (c *Client) askWitnesses(ctx context.Context, v *kt.Verifier, address string, counted bool) {
	log, ws := v.WitnessesToAsk(address, counted)
	for _, w := range ws {
		key, ok := v.WitnessKey(address, w)
		if !ok {
			continue
		}
		wctx, cancel := context.WithTimeoutCause(ctx, c.timeout(), errTimedOut)
		wctx, r := withReach(wctx)
		rep, answered, err := c.witnessReport(wctx, w, key, log)
		cancel()
		halt := stopped(ctx)
		switch {
		case r.reached() && !counted && !halt:
			v.CheckFailed(address)
			counted = true
		case r.reached() && !counted:
			v.CheckStopped(address)
		}
		switch {
		case err == nil:
			_ = v.CheckWitnessReport(address, w, rep)
		case answered:
			v.WitnessNoReport(address, w)
		case r.reached():
			v.WitnessNoAnswer(address, w)
		}
		if halt || v.OwnOverdue(address) != nil || counted && !v.AwaitsWitness(address) {
			return
		}
	}
}

// witnessReport fetches a witness's report on a log from the witness's
// post office, found by its descriptor, which must carry the domain key
// the policy lists for the witness.
//
// answered tells whether the witness answered: with a report, an error
// status other than 429 and 5xx, or a descriptor that does not describe
// it. A witness that was busy (429, 5xx) or gave no answer in time did
// not.
func (c *Client) witnessReport(ctx context.Context, witness string, key dearpost.HybridPublicKey, log string) (rep dearpost.KTWitnessReport, answered bool, err error) {
	var base string
	if c.Discover != nil {
		base, err = c.Discover(ctx, witness)
	} else {
		base, err = c.discover(ctx, witness, &key)
	}
	if err == nil {
		var data []byte
		if data, err = c.get(ctx, strings.TrimRight(base, "/")+"/v0/kt/witness/"+url.PathEscape(log)); err == nil {
			return rep, true, dearpost.Unmarshal(data, &rep)
		}
	}
	return rep, isAnswer(err), err
}

// answerError is an answer a host gave that is not what was asked for.
type answerError struct{ err error }

func (e *answerError) Error() string { return e.err.Error() }
func (e *answerError) Unwrap() error { return e.err }

// isAnswer reports whether err is an answer of the host itself: an error
// status other than 429 and 5xx, or a body that is not what was asked for.
func isAnswer(err error) bool {
	var api *APIError
	if errors.As(err, &api) {
		return api.Status != http.StatusTooManyRequests && api.Status < 500
	}
	var ans *answerError
	return errors.As(err, &ans)
}

// maxWitnessAnswer bounds what the client reads from a witness or a
// descriptor.
const maxWitnessAnswer = 8 << 20

// get fetches a URL without signing the request.
func (c *Client) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(traceReach(req))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	noteAnswer(ctx)
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWitnessAnswer))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &APIError{Status: resp.StatusCode}
	}
	if t := resp.Header.Get("Content-Type"); !strings.HasPrefix(t, dearpost.ContentType) {
		return nil, &answerError{fmt.Errorf("dearpost: a page of type %q, not %s", t, dearpost.ContentType)}
	}
	return data, nil
}

// discover finds the API base of a domain's post office as in section
// 5.1: the SRV record if there is one, the domain itself if the DNS says
// there is none, and the signed descriptor there, which must carry key if
// it is given. Any other failure of the SRV lookup (SERVFAIL, a refusal, a
// timeout) is not an answer of the domain: the post office cannot be
// found now, and the domain's own host, which may be a web site, is not
// asked in its place.
func (c *Client) discover(ctx context.Context, domain string, key *dearpost.HybridPublicKey) (string, error) {
	d, err := c.descriptor(ctx, domain, key)
	return d.API, err
}

// Descriptor finds and verifies the office descriptor of a domain as a
// client does (section 5.1): at the target of its SRV record, or at the
// domain itself when the DNS says it has none.
func (c *Client) Descriptor(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
	return c.descriptor(ctx, domain, nil)
}

// descriptor finds and verifies the descriptor of a domain as discover does.
func (c *Client) descriptor(ctx context.Context, domain string, key *dearpost.HybridPublicKey) (d dearpost.OfficeDescriptor, err error) {
	host := domain
	resolver := c.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	// The name is rooted, so that no search domain of the device is
	// tried: an answer for another name would hide the domain's own.
	var srvs []*net.SRV
	_, srvs, err = resolver.LookupSRV(ctx, "dearpost", "tcp", domain+".")
	var dnsErr *net.DNSError
	switch {
	case len(srvs) > 0 && srvs[0].Target == ".":
		// "The service is decidedly not available at this domain" (RFC 2782).
		return d, &answerError{fmt.Errorf("dearpost: %s has no post office", domain)}
	case len(srvs) > 0:
		host = net.JoinHostPort(strings.TrimSuffix(srvs[0].Target, "."), strconv.Itoa(int(srvs[0].Port)))
	case err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound):
		return d, fmt.Errorf("dearpost: the post office of %s cannot be found now: %w", domain, err)
	}
	data, err := c.get(ctx, "https://"+host+"/.well-known/dearpost?domain="+url.QueryEscape(domain))
	if err != nil {
		return d, err
	}
	if err := dearpost.Unmarshal(data, &d); err != nil {
		return dearpost.OfficeDescriptor{}, &answerError{err}
	}
	if d.Domain != domain || d.Verify(c.Now()) != nil || d.PlainAPI() || key != nil && !d.DomainKey.Equal(*key) {
		return dearpost.OfficeDescriptor{}, &answerError{fmt.Errorf("dearpost: no valid descriptor for %s", domain)}
	}
	return d, nil
}

// RestoreRecord uploads the device's newest verified record again after a
// new generation of its post office's log restored the address to an older
// version (kt.EventRestored, section 16.12): the same devices and revoked
// devices, signed by the device's identity key, with the next version
// number. The upload is verified like any other, and the next Monitor
// checks it without reporting it back. The app calls it when the owner
// confirms the event.
func (c *Client) RestoreRecord(ctx context.Context) error {
	v := c.verifier()
	address := c.Device.Address
	r, ok := v.Restored(address)
	if !ok {
		return ErrNotRestored
	}
	if c.Device.Identity == nil || !r.Record.IdentityKey.Equal(c.Device.Identity.Public()) {
		return errors.New("dearpost: this device cannot sign the record it verified last")
	}
	cur, err := c.Lookup(ctx, address)
	if err != nil && !errors.Is(err, ErrRelinked) && !errors.Is(err, ErrDevicesChanged) {
		return err
	}
	if cur.Version != r.Version {
		// A device of the owner changed the record since the restore:
		// what this device kept is out of date. The next Monitor checks
		// the change and clears it.
		return ErrRestoreStale
	}
	rec, err := dearpost.NewRecord(c.Device.Identity, address, cur.Version+1, r.Record.Devices, r.Record.Revoked)
	if err != nil {
		return err
	}
	return c.UpdateRecord(ctx, rec)
}

// ErrNotRestored means there is no restore for RestoreRecord to undo.
var ErrNotRestored = errors.New("dearpost: the address was not restored to an older version")

// ErrRestoreStale means the address changed after the restore that
// RestoreRecord would undo: run Monitor first.
var ErrRestoreStale = errors.New("dearpost: the address changed since it was restored; check its history first")

// KTLog fetches the latest head of a log.
func (c *Client) KTLog(ctx context.Context, log string) (dearpost.KTLogResponse, error) {
	var out dearpost.KTLogResponse
	err := c.do(ctx, http.MethodGet, "/v0/kt/log/"+url.PathEscape(log), nil, &out, true)
	return out, err
}

// KTHeads fetches the heads of a log from one epoch to another, at most
// dearpost.MaxKTHeads of them.
func (c *Client) KTHeads(ctx context.Context, log string, from, to uint64) (dearpost.KTHeadsResponse, error) {
	var out dearpost.KTHeadsResponse
	q := url.Values{"from": {strconv.FormatUint(from, 10)}, "to": {strconv.FormatUint(to, 10)}}
	err := c.do(ctx, http.MethodGet, "/v0/kt/log/"+url.PathEscape(log)+"/heads?"+q.Encode(), nil, &out, true)
	return out, err
}

// CheckSeenHeads compares the heads carried in a received letter with the
// client's own view of those logs (section 16.10). It returns an
// *kt.AlarmError with evidence if a log showed two histories. Seen heads
// with invalid signatures, and those too far from the client's own head
// of their log, are ignored. Each seen head takes at most two requests,
// and the whole check ends by the deadline of ctx, or, without one, after
// twice the request timeout.
func (c *Client) CheckSeenHeads(ctx context.Context, heads []dearpost.SeenHead) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, c.checkTime(), errTimedOut)
		defer cancel()
	}
	v := c.verifier()
	if len(heads) > dearpost.MaxSeenHeads {
		heads = heads[:dearpost.MaxSeenHeads]
	}
	var errs []error
	for _, s := range heads {
		if err := c.checkSeen(ctx, v, s); err != nil && !errors.Is(err, kt.ErrIgnored) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, c.saveKT()) // a newly learned log is kept even if another head failed
	return errors.Join(errs...)
}

func (c *Client) checkSeen(ctx context.Context, v *kt.Verifier, s dearpost.SeenHead) error {
	need, err := v.CheckSeen(s)
	if err != nil || need == nil {
		return err
	}
	if need.UnknownLog {
		lr, err := c.KTLog(ctx, need.Log)
		if err != nil {
			return err
		}
		if err := v.LearnLog(need.Log, lr); err != nil {
			return err
		}
		if need, err = v.CheckSeen(s); err != nil || need == nil {
			return err
		}
		if need.UnknownLog {
			// The post office still shows an older generation than the
			// letter. The verifier keeps the newer head and checks every
			// head of the log it verifies from now on against it.
			return nil
		}
	}
	// Fetch the heads between the two epochs in ranges that overlap by one.
	// They are at most kt.MaxGossipEpochs apart, which one range holds; an
	// answer without every head of its range ends the check.
	if need.From > need.To || need.To-need.From > kt.MaxGossipEpochs {
		return fmt.Errorf("%w: heads of epochs %d to %d asked for", kt.ErrInvalid, need.From, need.To)
	}
	var heads []dearpost.TreeHead
	var last *dearpost.SignedHead
	for from := need.From; ; {
		to := need.To
		if to-from > dearpost.MaxKTHeads-1 {
			to = from + dearpost.MaxKTHeads - 1
		}
		rctx, cancel := context.WithTimeout(ctx, c.timeout())
		hr, err := c.KTHeads(rctx, need.Log, from, to)
		cancel()
		if err != nil {
			return err
		}
		if uint64(len(hr.Heads)) != to-from+1 || hr.Heads[0].Epoch != from {
			return fmt.Errorf("%w: the answer does not hold the heads of epochs %d to %d", kt.ErrInvalid, from, to)
		}
		part := hr.Heads
		if len(heads) > 0 {
			part = part[1:] // the first head repeats the last of the previous range
		}
		heads = append(heads, part...)
		last = hr.Last
		if to == need.To {
			break
		}
		from = to
	}
	return v.CheckLink(s, heads, last)
}
