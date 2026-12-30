package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Attester produces the platform attestation and the sign-in token for a
// request. Both must be bound to binding: the sign-in nonce and the Play
// Integrity request hash are dearpost.BindingNonce(binding), and the App
// Attest client data hash is dearpost.AppAttestClientData(binding, the
// DeviceCheck token the attestation carries). Apps implement it with App
// Attest or Play Integrity and Sign in with Apple or Google; tests use
// fakes.
type Attester interface {
	Attest(ctx context.Context, binding []byte) (dearpost.Attestation, error)
}

var errTooManyFirstPrekeys = fmt.Errorf("dearpost: at most %d one-time prekeys go with the first request; upload the rest with UploadPrekeys", dearpost.MaxFirstPrekeys)

// RegisterOptions are the optional parts of a registration.
type RegisterOptions struct {
	Prekeys  int      // one-time prekeys uploaded with the address, at most dearpost.MaxFirstPrekeys
	Attester Attester // nil on post offices with open registration, and with a grant at a closed one
	// Grant is the owner's grant of an address on a hosted domain, or on
	// the post office's own domains the code of its operator's grant of
	// the name (the "grant" of a registration link, section 9.1): of a
	// name it keeps, or at a post office whose registration is closed of
	// any name.
	Grant []byte

	// For an address the person left at that post office and takes back
	// (RegisterElsewhere): its last record, and the person's record now.
	last, current *dearpost.AddressRecord
}

// record is the record of a register request.
func (opt RegisterOptions) record(d *dearpost.Device) (dearpost.AddressRecord, error) {
	if opt.last != nil {
		return dearpost.ReturnRecord(d.Identity, *opt.last, *opt.current, d.Cert)
	}
	return dearpost.NewRecord(d.Identity, d.Address, 1, []dearpost.DeviceCertificate{d.Cert}, nil)
}

// certProbeAge is how old the device's certificate may be for an attested
// request built with it as it is. The post office stores an address only
// with a minute left before the request is too old (section 9.1), and
// the app needs time to attest and sign in. An older certificate is sent
// once more without an attestation first, which tells whether a request
// with it created the address, and then replaced.
const certProbeAge = 5 * time.Minute

// Challenge fetches a fresh registration challenge.
func (c *Client) Challenge(ctx context.Context) (dearpost.RegisterChallenge, error) {
	var out dearpost.RegisterChallenge
	err := c.do(ctx, http.MethodPost, "/v0/register/challenge", nil, &out, false)
	return out, err
}

// RegisterWith creates the device's address (section 9.1). With an
// Attester it fetches a challenge and attests the request.
//
// A request sent without an answer (PendingRegistration) goes again as it
// is, so a lost answer never leads to name-taken for the app's own
// address. Only once the post office answers is a new request built.
//
// The device becomes active from the post office's time, never the
// device's own: the challenge's expiry minus dearpost.ChallengeLifetime,
// or without an Attester (open registration, or a grant at a closed
// office) the Date of its answer. A
// certificate at most certProbeAge old is kept, so a request built again
// after its bytes were lost says the same as the first, and the office
// answers it "already yours" if the first created the address. An older
// one is sent once more as it is, without an attestation, for the same
// answer, and then replaced.
//
// If the office answers name-taken, account-limit, device-limit or
// forbidden, the device looks its address up: an earlier request with
// another active_from, whose answer the app never read, may have created
// it, and then used up the name, the account's or the device's last place,
// or a hosted domain's grant. The address is the app's if the office holds it under the
// device's identity key with this device; the device then takes the
// certificate the office holds.
func (c *Client) RegisterWith(ctx context.Context, opt RegisterOptions) (dearpost.AddressRecord, error) {
	if opt.Prekeys > dearpost.MaxFirstPrekeys {
		return dearpost.AddressRecord{}, errTooManyFirstPrekeys
	}
	if c.PendingRegistration != nil {
		rec, err := c.sendRegistration(ctx, c.PendingRegistration)
		switch {
		case !registrationRefused(err):
			return rec, err
		case mayBeOwn(err):
			return c.adoptOwn(ctx, err)
		case !buildAgain(err):
			return rec, err
		}
	}
	// The post office's time: when it issued the challenge, or on an office
	// with open registration the Date of an answer.
	var ch *dearpost.RegisterChallenge
	var at time.Time
	if opt.Attester != nil {
		x, err := c.Challenge(ctx)
		if err != nil {
			return dearpost.AddressRecord{}, err
		}
		ch, at = &x, time.Unix(int64(x.Expires), 0).Add(-dearpost.ChallengeLifetime)
	} else {
		var err error
		if at, err = c.officeTime(ctx); err != nil {
			return dearpost.AddressRecord{}, err
		}
	}
	had := false // the device was one of an address taken back, and keeps the certificate it had
	if opt.last != nil {
		var cert dearpost.DeviceCertificate
		if cert, had = opt.last.Device(c.Device.ID); had {
			if err := c.Device.AdoptCert(cert); err != nil {
				return dearpost.AddressRecord{}, err
			}
		}
	}
	switch af := int64(c.Device.Certificate().ActiveFrom); {
	case had:
	case af < at.Add(-certProbeAge).Unix():
		rec, err := c.registerOnce(ctx, opt, at, nil)
		switch {
		case err == nil || !registrationRefused(err):
			return rec, err
		case mayBeOwn(err):
			return c.adoptOwn(ctx, err)
		case !buildAgain(err):
			return rec, err
		}
		fallthrough
	case af > at.Add(dearpost.MaxClockSkew-time.Minute).Unix():
		if err := c.Device.SetActiveFrom(uint64(at.Unix())); err != nil {
			return dearpost.AddressRecord{}, err
		}
	}
	rec, err := c.registerOnce(ctx, opt, at, ch)
	if mayBeOwn(err) {
		return c.adoptOwn(ctx, err)
	}
	return rec, err
}

// mayBeOwn reports whether a refusal of a request may come from an address
// that an earlier request of the device created: its name is taken, its
// account or device has no place left, or, on a domain hosted for its
// owner, the grant was used up by that request.
func mayBeOwn(err error) bool {
	return IsCode(err, dearpost.ErrCodeNameTaken) || IsCode(err, dearpost.ErrCodeAccountLimit) ||
		IsCode(err, dearpost.ErrCodeDeviceLimit) || IsCode(err, dearpost.ErrCodeForbidden)
}

// buildAgain reports whether a refusal of a request leaves the app to
// build a new one: the request is too old for the post office or its
// challenge is used or missing, so neither it nor any copy of it creates
// the address; or its App Attest key was attested by it, and the app goes
// on with assertions.
func buildAgain(err error) bool {
	return IsCode(err, dearpost.ErrCodeRequestExpired) || IsCode(err, dearpost.ErrCodeChallengeExpired) || IsCode(err, dearpost.ErrCodeAttestationFailed)
}

// adoptOwn answers a refusal that may come from the device's own address
// (mayBeOwn, RegisterWith):
// it looks the address up, signed by the device, which the post office
// knows only if the device is in the address's record. The record is the
// app's if it is under the device's identity key; the device takes the
// certificate it holds for it. Otherwise the name is someone else's, and
// taken is returned.
func (c *Client) adoptOwn(ctx context.Context, taken error) (dearpost.AddressRecord, error) {
	rec, err := c.Lookup(ctx, c.Device.Address)
	if err != nil && !registrationRefused(err) {
		return dearpost.AddressRecord{}, err
	}
	if err != nil || !rec.IdentityKey.Equal(c.Device.Identity.Public()) {
		return dearpost.AddressRecord{}, taken
	}
	cert, ok := rec.Device(c.Device.ID)
	if !ok || c.Device.AdoptCert(cert) != nil {
		return dearpost.AddressRecord{}, taken
	}
	return rec, nil
}

// officeTime is the post office's time now: the Date of its answer to
// GET /.well-known/dearpost, whatever the answer.
func (c *Client) officeTime(ctx context.Context) (time.Time, error) {
	_, domain := dearpost.SplitAddress(c.Device.Address)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/.well-known/dearpost?domain="+url.QueryEscape(domain), nil)
	if err != nil {
		return time.Time{}, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	resp.Body.Close()
	t, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return time.Time{}, errors.New("dearpost: the post office's answer has no Date")
	}
	return t, nil
}

// registerOnce builds a register request from the device's certificate as
// it is, with prekeys made at the office's time at, attests it if ch is
// not nil, and sends it, keeping its bytes until the office answers.
func (c *Client) registerOnce(ctx context.Context, opt RegisterOptions, at time.Time, ch *dearpost.RegisterChallenge) (dearpost.AddressRecord, error) {
	rec, err := opt.record(c.Device)
	if err != nil {
		return rec, err
	}
	keys, err := c.Device.MakePrekeys(opt.Prekeys, true, at)
	if err != nil {
		return rec, err
	}
	req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Grant: opt.Grant, Attestation: dearpost.Attestation{Kind: dearpost.AttestNone}}
	if ch != nil {
		req.Challenge = ch.Challenge
		if req.Attestation, err = opt.Attester.Attest(ctx, req.Binding()); err != nil {
			return rec, err
		}
	}
	body, err := dearpost.Marshal(req)
	if err != nil {
		return rec, err
	}
	c.PendingRegistration = body
	return c.sendRegistration(ctx, body)
}

// sendRegistration sends the bytes of a register request. Once the post
// office answers, with the address or a refusal, they are no longer kept.
func (c *Client) sendRegistration(ctx context.Context, body []byte) (dearpost.AddressRecord, error) {
	var out dearpost.LookupResponse
	raw := &rawAnswer{out: &out}
	err := c.send(ctx, http.MethodPost, "/v0/register", body, raw, false)
	// The request is read back from the bytes sent, which may be kept from
	// before a restart.
	var req dearpost.RegisterRequest
	if err := dearpost.Unmarshal(body, &req); err != nil {
		return dearpost.AddressRecord{}, err
	}
	if registrationRefused(err) {
		c.PendingRegistration = nil
		c.Device.PrekeysRefused(req.Prekeys, false, c.officeNow())
	}
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	// The post office answered: the bytes are done with, unless the proof
	// of the answer does not verify (below).
	keep := false
	defer func() {
		if !keep {
			c.PendingRegistration = nil
		}
	}()
	if err := out.Record.Verify(); err != nil {
		return out.Record, err
	}
	if out.Record.Address != c.Device.Address || !out.Record.IdentityKey.Equal(c.Device.Identity.Public()) {
		return out.Record, errors.New("dearpost: the post office answered with another record")
	}
	// The device checks its own pending binding like any sender would
	// (section 16.7). A copy of the request built before, with other
	// signatures of the same record by the same identity key, may be the
	// one stored ("already yours").
	rec, same := req.Record, true
	if err := sameRecord(raw.data, rec); err != nil {
		if !out.Record.SameUnsigned(rec) {
			return out.Record, err
		}
		rec, same = out.Record, false
	}
	if _, err := c.verifyLookup(rec.Address, &out.Record, out.KTProof); err != nil {
		// The bytes stay pending: sent again, they are answered with the
		// stored record however late (section 9.1), so the device checks
		// the proof again once, for example, its clock is set right.
		if c.clockWrong() {
			err = errors.Join(ErrClockSkew, err)
		}
		keep = true
		return out.Record, err
	}
	c.verifier().WatchOwn(rec.Address)
	c.verifier().RecordUpload(rec.Address, rec)
	if same {
		// The prekeys of the accepted request are the device's first stock.
		c.Device.RegisteredPrekeys(req.Prekeys, c.officeNow())
	} else {
		// "Already yours" stores none: which ones are there, only the
		// request that created the address knows.
		c.Device.PrekeysUnanswered(req.Prekeys)
	}
	return out.Record, c.saveKT()
}

// registrationRefused reports whether err is the post office's final answer
// to a registration request: not a lost connection, nor an answer to try
// again later, nor one without a code of the protocol, which comes from
// something in front of the post office.
func registrationRefused(err error) bool {
	var e *APIError
	if !errors.As(err, &e) {
		return false
	}
	return e.Code != "" && e.Status/100 == 4 && e.Status != http.StatusRequestTimeout && e.Status != http.StatusTooManyRequests
}

// Rebind moves the client's address to the client's identity key after the
// owner lost every device of the old identity (PROTOCOL.md, section 6.7).
// c.Device must be a new device of a new identity. The new device becomes
// active when the 7-day hold ends; until then letters keep going to the
// old devices. The returned record carries the rebind.
//
// If the answer to the commit is lost, the next call sends the same bytes
// again (PendingRebind): the post office may have carried it out, and would
// refuse another one.
func (c *Client) Rebind(ctx context.Context, attester Attester, prekeys int) (dearpost.AddressRecord, error) {
	if c.PendingRebind == nil {
		commit, err := c.buildRebind(ctx, attester, prekeys)
		if err != nil {
			return dearpost.AddressRecord{}, err
		}
		if c.PendingRebind, err = dearpost.Marshal(commit); err != nil {
			return dearpost.AddressRecord{}, err
		}
	}
	var sent dearpost.RebindCommit
	if err := dearpost.Unmarshal(c.PendingRebind, &sent); err != nil {
		return dearpost.AddressRecord{}, err
	}
	rec := sent.Record
	var out dearpost.LookupResponse
	raw := &rawAnswer{out: &out}
	err := c.send(ctx, http.MethodPost, "/v0/rebind/commit"+c.ktSince(rec.Address), c.PendingRebind, raw, false)
	if err != nil {
		if registrationRefused(err) {
			c.PendingRebind = nil
			c.Device.PrekeysRefused(sent.Prekeys, false, c.officeNow())
		}
		return out.Record, err
	}
	// The device checks the pending binding of its record like any sender
	// would, and from now on watches the address as its own (section 16).
	if err := sameRecord(raw.data, rec); err != nil {
		return out.Record, err
	}
	if _, err := c.verifyLookup(rec.Address, &out.Record, out.KTProof); err != nil {
		return out.Record, err
	}
	c.PendingRebind = nil // not before: an answer that does not verify is asked for again
	c.Device.RegisteredPrekeys(sent.Prekeys, c.officeNow())
	c.verifier().WatchOwn(rec.Address)
	c.verifier().RecordUpload(rec.Address, rec)
	return out.Record, c.saveKT()
}

// buildRebind asks for a ticket and signs the record of the new identity.
func (c *Client) buildRebind(ctx context.Context, attester Attester, prekeys int) (dearpost.RebindCommit, error) {
	none := dearpost.RebindCommit{}
	if prekeys > dearpost.MaxFirstPrekeys {
		return none, errTooManyFirstPrekeys
	}
	ch, err := c.Challenge(ctx)
	if err != nil {
		return none, err
	}
	req := dearpost.RebindRequest{Address: c.Device.Address, IdentityKey: c.Device.Identity.Public(), Challenge: ch.Challenge}
	if req.Attestation, err = attester.Attest(ctx, req.Binding()); err != nil {
		return none, err
	}
	var t dearpost.RebindTicket
	if err := c.do(ctx, http.MethodPost, "/v0/rebind", req, &t, false); err != nil {
		return none, err
	}
	if err := t.Record.Verify(); err != nil {
		return none, err
	}
	if t.Record.Address != c.Device.Address {
		return none, errors.New("dearpost: ticket for another address")
	}
	if err := c.Device.SetActiveFrom(t.ActiveFrom); err != nil {
		return none, err
	}
	rec, err := dearpost.NewRebindRecord(t, c.Device.Identity, []dearpost.DeviceCertificate{c.Device.Certificate()})
	if err != nil {
		return none, err
	}
	keys, err := c.Device.MakePrekeys(prekeys, true, c.officeNow())
	return dearpost.RebindCommit{Ticket: t.Ticket, Record: rec, Prekeys: keys}, err
}

// CancelRebind cancels a rebind of the client's address that is on hold.
// It is signed by a device of the old identity, which re-signs the previous
// record as the next version. A device that is not active yet may not
// cancel (section 6.5): it cancels with the identity key instead
// (CancelRebindOwn), which it holds as every device of the person does.
//
// Both cancel also the rebind of an address whose hosted domain is
// suspended or passed to another owner (section 5.3).
func (c *Client) CancelRebind(ctx context.Context) (dearpost.AddressRecord, error) {
	cur, err := c.Lookup(ctx, c.Device.Address)
	if last, closed := closedRecord(err); closed {
		cur = last
	} else if err != nil {
		return cur, err
	}
	rec, err := dearpost.CancelRebindRecord(cur, c.Device.Identity)
	if err != nil {
		return rec, err
	}
	var out dearpost.LookupResponse
	raw := &rawAnswer{out: &out}
	if err := c.do(ctx, http.MethodPost, "/v0/rebind/cancel"+c.ktSince(rec.Address), rec, raw, true); err != nil {
		if IsCode(err, dearpost.ErrCodeDeviceWaiting) {
			return c.CancelRebindOwn(ctx)
		}
		return out.Record, err
	}
	if err := sameRecord(raw.data, rec); err != nil {
		return out.Record, err
	}
	if _, err := c.verifyLookup(rec.Address, &out.Record, out.KTProof); err != nil {
		return out.Record, err
	}
	// The device's own change: its history check verifies it without
	// reporting it back (section 16.8).
	c.verifier().RecordUpload(rec.Address, rec)
	return out.Record, c.saveKT()
}

// CancelRebindOwn cancels a rebind of the device's address on hold with
// the identity key the rebind replaces, signing the request with that
// key instead of a device key (PROTOCOL.md, sections 6.7 and 9.2): the
// way for a person who lost every device but kept the identity key, as
// in the recovery code, to keep the address. It returns the record that
// restores the old identity, with the old devices; the client's device
// joins it afterwards like any new device (section 6.5).
func (c *Client) CancelRebindOwn(ctx context.Context) (dearpost.AddressRecord, error) {
	cur, err := c.LookupOwn(ctx)
	if last, closed := closedRecord(err); closed {
		cur = last
	} else if err != nil {
		return cur, err
	}
	rec, err := dearpost.CancelRebindRecord(cur, c.Device.Identity)
	if err != nil {
		return rec, err
	}
	body, err := dearpost.Marshal(rec)
	if err != nil {
		return rec, err
	}
	_, data, err := c.requestAs(ctx, http.MethodPost, "/v0/rebind/cancel"+c.ktSince(rec.Address), body, nil, c.signAsIdentity(body))
	if err != nil {
		return rec, err
	}
	var out dearpost.LookupResponse
	if err := dearpost.Unmarshal(data, &out); err != nil {
		return out.Record, err
	}
	if err := sameRecord(data, rec); err != nil {
		return out.Record, err
	}
	if _, err := c.verifyLookup(rec.Address, &out.Record, out.KTProof); err != nil {
		return out.Record, err
	}
	c.verifier().RecordUpload(rec.Address, rec)
	return out.Record, c.saveKT()
}

// CompleteRebind uploads the record of the client's address again without
// the "rebind" field once the hold of a rebind to this device's identity
// has ended (PROTOCOL.md, section 6.7). It does nothing if there is no
// completed rebind in the current record.
func (c *Client) CompleteRebind(ctx context.Context) (dearpost.AddressRecord, error) {
	cur, err := c.Lookup(ctx, c.Device.Address)
	if err != nil {
		return cur, err
	}
	if cur.Rebind == nil {
		return cur, nil
	}
	if cur.RebindPending(c.Now()) {
		return cur, errors.New("dearpost: the rebind is still on hold")
	}
	if !cur.IdentityKey.Equal(c.Device.Identity.Public()) {
		return cur, errors.New("dearpost: the address is bound to another identity")
	}
	rec, err := dearpost.NewRecord(c.Device.Identity, cur.Address, cur.Version+1, cur.Devices, cur.Revoked)
	if err != nil {
		return rec, err
	}
	if err := c.UpdateRecord(ctx, rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// AddDomain asks the post office to host a domain for the client's owner
// and returns the DNS records to publish (PROTOCOL.md, section 5.3).
func (c *Client) AddDomain(ctx context.Context, domain string) (dearpost.DomainStatus, error) {
	var out dearpost.DomainStatus
	err := c.do(ctx, http.MethodPost, "/v0/domains", dearpost.DomainRequest{Domain: domain}, &out, true)
	return out, err
}

// Domains lists the domains the client's owner hosts at the post office.
func (c *Client) Domains(ctx context.Context) ([]dearpost.DomainStatus, error) {
	var out dearpost.DomainList
	err := c.do(ctx, http.MethodGet, "/v0/domains", nil, &out, true)
	return out.Domains, err
}

// DomainStatus returns the state of a hosted domain of the client's owner.
func (c *Client) DomainStatus(ctx context.Context, domain string) (dearpost.DomainStatus, error) {
	var out dearpost.DomainStatus
	err := c.do(ctx, http.MethodGet, "/v0/domains/"+url.PathEscape(domain), nil, &out, true)
	return out, err
}

// VerifyDomain asks the post office to check the DNS records now.
func (c *Client) VerifyDomain(ctx context.Context, domain string) (dearpost.DomainStatus, error) {
	var out dearpost.DomainStatus
	err := c.do(ctx, http.MethodPost, "/v0/domains/"+url.PathEscape(domain)+"/verify", nil, &out, true)
	return out, err
}

// GrantAddress lets one person register address on a hosted domain.
func (c *Client) GrantAddress(ctx context.Context, address string) (dearpost.GrantResponse, error) {
	address, err := dearpost.NormalizeAddress(address)
	if err != nil {
		return dearpost.GrantResponse{}, err
	}
	_, domain := dearpost.SplitAddress(address)
	var out dearpost.GrantResponse
	err = c.do(ctx, http.MethodPost, "/v0/domains/"+url.PathEscape(domain)+"/grants", dearpost.GrantRequest{Address: address}, &out, true)
	return out, err
}

// HandOverDomain gives a hosted domain to the person who has the address to
// on it (section 5.3). The DNS records stay as they are, and every device
// of both hears about it, this one too (DomainEventHandedOver). Asked again
// after a lost answer it gives no-such-domain: the domain is no longer this
// person's.
func (c *Client) HandOverDomain(ctx context.Context, domain, to string) error {
	to, err := dearpost.NormalizeAddress(to)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/v0/domains/"+url.PathEscape(domain)+"/hand-over", dearpost.HandOverRequest{To: to}, nil, true)
}

// RemoveDomain stops hosting a domain that has no addresses.
func (c *Client) RemoveDomain(ctx context.Context, domain string) error {
	return c.do(ctx, http.MethodPost, "/v0/domains/"+url.PathEscape(domain)+"/remove", nil, nil, true)
}
