package client

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Changing and deleting an address (PROTOCOL.md, sections 6.8 and 6.9),
// and following the people who did.

// ----- following an address that was left -----

// hasMoved reports whether err names another address of the person: an
// address they left, or a closed one whose owner left a pointer.
func hasMoved(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Move != nil &&
		(e.Code == dearpost.ErrCodeAddressMoved || e.Code == dearpost.ErrCodeAddressClosed)
}

// checkGone checks what comes with an error about an address: the proof
// that it does not exist, or the record, proof and pointer of one its
// person left.
func (c *Client) checkGone(address string, answer []byte, err error) error {
	return c.checkMoved(address, answer, c.checkAbsent(address, err))
}

// closedRecord returns the last record of the device's own address from the
// address-closed answer to a lookup, which checked it (checkMoved): a change
// to another address and the cancel of a rebind start from it (section 5.3).
func closedRecord(err error) (dearpost.AddressRecord, bool) {
	var e *APIError
	if !errors.As(err, &e) || e.Code != dearpost.ErrCodeAddressClosed || e.Record == nil {
		return dearpost.AddressRecord{}, false
	}
	return *e.Record, true
}

// checkMoved checks an address-moved answer: the record with its proof
// like that of any lookup, then the pointer with the identity key of that
// record. An answer that does not verify names no other address: it is
// refused like a bad record.
func (c *Client) checkMoved(address string, answer []byte, err error) error {
	var e *APIError
	if errors.As(err, &e) && e.Code == dearpost.ErrCodeAddressClosed && e.Record != nil {
		// Only the person learns the last record of a closed address.
		if address != c.Device.Address {
			e.Record, e.KTProof = nil, nil
		} else if cerr := c.checkRecord(address, answer, e.Record, e.KTProof); cerr != nil {
			return cerr
		}
		return err
	}
	if !errors.As(err, &e) || e.Code != dearpost.ErrCodeAddressMoved {
		return err
	}
	if e.Record == nil || e.Move == nil {
		return errors.New("dearpost: address-moved without the record or the pointer")
	}
	if own := c.Device.Addresses()[0]; e.Record.Address == own && own != address {
		return ErrAddressLeft
	}
	if cerr := c.checkRecord(address, answer, e.Record, e.KTProof); cerr != nil {
		return cerr
	}
	er := dearpost.ErrorResponse{Error: e.Code, Record: e.Record, Move: e.Move}
	if _, cerr := er.CheckMoved(address, nil); cerr != nil {
		return cerr
	}
	return err
}

// ErrAddressLeft means the person moved to another post office and this
// device has not heard of it: the old one answers whatever else it is asked
// with the record of the address they left. The inbox has the notice that
// says where to go (TakeNotice).
var ErrAddressLeft = errors.New("dearpost: the person left this address for another post office; see the inbox")

// Follow looks an address up and, if its person left it, goes on to the
// address they have now: at most dearpost.MaxMoveHops pointers, none to an
// address it came from, and always to the same identity key. pinned is the
// identity key the client knows for the person, nil for somebody new. The
// contact keeps everything but the address if the record is of another one
// than asked for.
//
// A record of address, or the last one of an address left, under another
// identity key than pinned gives a *KeyChangedError. A pointer to an
// address of another identity gives dearpost.ErrMovedKeyChanged: it leads
// to somebody else, whoever signed it.
func (c *Client) Follow(ctx context.Context, address string, pinned *dearpost.HybridPublicKey, acceptances ...dearpost.Acceptance) (dearpost.AddressRecord, error) {
	address, err := dearpost.NormalizeAddress(address)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	seen := []string{address}
	for {
		rec, err := c.Lookup(ctx, address, acceptances...)
		moved := hasMoved(err)
		if err != nil && !moved {
			return rec, err
		}
		if moved {
			var e *APIError
			errors.As(err, &e)
			if e.Code == dearpost.ErrCodeAddressClosed {
				// No record comes with a closed address: only the key
				// pinned for the contact can vouch for the pointer.
				if pinned == nil || e.Move.Address != address || e.Move.Verify(*pinned) != nil {
					return dearpost.AddressRecord{}, err
				}
				rec = dearpost.AddressRecord{Address: address, IdentityKey: *pinned}
			} else {
				rec = *e.Record
			}
		}
		if pinned != nil && !rec.IdentityKey.Equal(*pinned) {
			if len(seen) > 1 {
				return dearpost.AddressRecord{}, dearpost.ErrMovedKeyChanged
			}
			return dearpost.AddressRecord{}, &KeyChangedError{Record: rec}
		}
		if !moved {
			return rec, nil
		}
		var e *APIError
		errors.As(err, &e)
		to, nerr := dearpost.NormalizeAddress(e.Move.To)
		if nerr != nil || to != e.Move.To || slices.Contains(seen, to) || len(seen) > dearpost.MaxMoveHops {
			return dearpost.AddressRecord{}, ErrMoveLoop
		}
		key := rec.IdentityKey
		pinned, address = &key, to
		seen = append(seen, to)
	}
}

// ErrMoveLoop means the pointers from an address lead nowhere: in a
// circle, or over more than dearpost.MaxMoveHops addresses. The letter
// waits, and the contact stays as it is.
var ErrMoveLoop = errors.New("dearpost: the addresses this person left lead nowhere")

// sealMoved seals a letter whose recipient left the address it names, for
// the one they have now, which it puts into the letter.
func (c *Client) sealMoved(ctx context.Context, letter *dearpost.Letter, identity *dearpost.HybridPublicKey, acceptances []dearpost.Acceptance, err error) (dearpost.Envelope, dearpost.HybridPublicKey, error) {
	if IsCode(err, dearpost.ErrCodeAddressClosed) && identity == nil {
		return dearpost.Envelope{}, dearpost.HybridPublicKey{}, err
	}
	rec, err := c.Follow(ctx, letter.To, identity, acceptances...)
	if err != nil {
		return dearpost.Envelope{}, dearpost.HybridPublicKey{}, err
	}
	letter.To = rec.Address
	return c.seal(ctx, *letter, &rec.IdentityKey, acceptances)
}

// ----- contacts -----

// Contact is what a client keeps about a person it writes to, as far as
// this package needs it: the identity key says who they are, the address
// only where letters go.
type Contact struct {
	Address  string
	Identity dearpost.HybridPublicKey
	Former   []string // addresses they had before, newest first
	// Acceptances are those the client holds from the person, under any of
	// their addresses.
	Acceptances []dearpost.Acceptance
}

// move gives the contact a new address.
func (k *Contact) move(to string) {
	former := []string{k.Address}
	for _, a := range k.Former {
		if a != to && a != k.Address {
			former = append(former, a)
		}
	}
	k.Address, k.Former = to, former
}

// FollowContact looks a contact's address up, and gives the contact the
// address the person has now if they left it. It reports whether the
// address changed.
func (c *Client) FollowContact(ctx context.Context, k *Contact) (bool, error) {
	rec, err := c.Follow(ctx, k.Address, &k.Identity, k.Acceptances...)
	if err != nil || rec.Address == k.Address {
		return false, err
	}
	k.move(rec.Address)
	return true, nil
}

// FromContact reports whether an opened letter, or a move notice, is from a
// contact: whether it is signed under the identity key pinned for them,
// whatever address it comes from. If it comes from an address the contact
// is not known to have, the client looks that address up and gives it to
// the contact when its record carries the pinned key too (section 6.8). An
// older letter from an address the person left changes nothing, because
// that address has no record any more.
//
// An error says that the address could not be checked now. The letter is
// the contact's all the same, and the address stays as it is until the
// next letter or lookup.
//
// The moved_from of a notice only helps an app to find the contact: the
// identity key decides, here. An app drops a notice that is from no
// contact, and shows nothing for one that is.
func (c *Client) FromContact(ctx context.Context, k *Contact, sl dearpost.SignedLetter) (bool, error) {
	if !sl.SenderCert.IdentityKey.Equal(k.Identity) {
		return false, nil
	}
	from := sl.Letter.From
	if from == k.Address {
		return true, nil
	}
	rec, err := c.Lookup(ctx, from, k.Acceptances...)
	switch {
	case IsCode(err, dearpost.ErrCodeAddressMoved), IsCode(err, dearpost.ErrCodeAddressClosed):
		return true, nil // left since
	case err != nil:
		return true, err
	case dearpost.SamePerson(from, k.Identity, rec) == nil:
		k.move(from)
	}
	return true, nil
}

// MovedSender settles a letter for which OpenLetter gives
// dearpost.ErrForgedSender: the post offices name another sender than the
// one who signed it. That is also what a letter looks like that a device
// sealed before it heard of a change of address and sent after it (section
// 13.2). If the address they name has a record under the key that signed
// the letter, it is the address the person has now: MovedSender returns
// it, and the letter is theirs. Otherwise the error stays
// dearpost.ErrForgedSender. Any other error means that it could not be
// checked now, and the app asks again before it shows the letter.
//
// The acceptances of the item are then kept with the address returned as
// the signer (dearpost.KeepAcceptancesOf), and a report names it.
func (c *Client) MovedSender(ctx context.Context, sl dearpost.SignedLetter, item dearpost.InboxItem) (string, error) {
	if len(item.Acceptances) == 0 {
		return "", dearpost.ErrForgedSender
	}
	from, mine := item.Acceptances[0].From, c.Device.Addresses()
	for _, a := range item.Acceptances {
		if a.From != from || !slices.Contains(mine, a.To) {
			return "", dearpost.ErrForgedSender
		}
	}
	rec, err := c.Lookup(ctx, from)
	var e *APIError
	switch {
	case IsCode(err, dearpost.ErrCodeAddressMoved) && errors.As(err, &e):
		rec = *e.Record // changed again since
	case IsCode(err, dearpost.ErrCodeNoSuchAddress), IsCode(err, dearpost.ErrCodeAddressClosed):
		return "", dearpost.ErrForgedSender
	case err != nil:
		return "", err
	}
	if dearpost.SamePerson(from, sl.SenderCert.IdentityKey, rec) != nil {
		return "", dearpost.ErrForgedSender
	}
	return from, nil
}

// SendMoveNotice tells a contact that the person now writes from the
// device's address, and no longer from the one they left last. Apps send
// one to every contact after a change, but those the person leaves out.
func (c *Client) SendMoveNotice(ctx context.Context, k *Contact) (dearpost.Envelope, error) {
	own := c.Device.Addresses()
	if len(own) < 2 {
		return dearpost.Envelope{}, errors.New("dearpost: the address was not changed")
	}
	return c.sendLetter(ctx, dearpost.NewMoveNotice(own[0], own[1], k.Address, c.Now()),
		SendOptions{ExpectedIdentity: &k.Identity, Acceptances: k.Acceptances})
}

// ----- the own address -----

// ChangeOptions are the optional parts of a change of address.
type ChangeOptions struct {
	// Hide tells the post office to answer for the address left as for a
	// closed one, instead of saying where the person went.
	Hide bool
	// Grant is as in a registration (RegisterOptions.Grant).
	Grant []byte
}

// ErrChangePending means a change to another address was sent and its
// answer is not known yet: ChangeAddress to that address finds out.
var ErrChangePending = errors.New("dearpost: another change of the address waits for its answer")

// ChangeAddress gives the person another address at the same post office
// (section 6.8). The devices, letters and contacts stay; the settings are
// signed again for the new address. The caller first posts again, as they
// are, the envelopes whose answer it never got: that tells whether they
// were accepted, and afterwards the post office takes letters only from
// the new address.
//
// After a lost answer, or one that does not verify, a call with the same
// address sends the same bytes again (PendingChange). An address closed because its domain passed to
// another owner is changed the same way; the settings then start anew, as
// the post office gives none for it (section 5.3). Once the change is made, the pointers of earlier
// addresses that are shown are renewed (RenewMoves). An error together
// with a record means that the change was made and only that is left to do.
func (c *Client) ChangeAddress(ctx context.Context, to string, opt ChangeOptions) (dearpost.AddressRecord, error) {
	to, err := dearpost.NormalizeAddress(to)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	body := c.PendingChange
	if body == nil {
		ch, err := c.buildChange(ctx, to, opt)
		if err != nil {
			return dearpost.AddressRecord{}, err
		}
		if body, err = dearpost.Marshal(ch); err != nil {
			return dearpost.AddressRecord{}, err
		}
	}
	var sent dearpost.AddressChange
	if err := dearpost.Unmarshal(body, &sent); err != nil {
		return dearpost.AddressRecord{}, err
	}
	if sent.Move.To != to || sent.Record == nil {
		return dearpost.AddressRecord{}, ErrChangePending
	}
	c.PendingChange = body
	var out dearpost.LookupResponse
	raw := &rawAnswer{out: &out}
	if err := c.send(ctx, http.MethodPost, dearpost.PathAddressChange, body, raw, true); err != nil {
		if refused(err) {
			c.PendingChange = nil
		}
		return dearpost.AddressRecord{}, err
	}
	if err := sameRecord(raw.data, *sent.Record); err != nil {
		return dearpost.AddressRecord{}, err
	}
	if _, err := c.verifyLookup(to, &out.Record, out.KTProof); err != nil {
		return dearpost.AddressRecord{}, err
	}
	if err := c.Device.ChangeAddress(out.Record); err != nil {
		return dearpost.AddressRecord{}, err
	}
	c.PendingChange = nil // not before: an answer that does not verify is asked for again
	c.verifier().RecordUpload(to, out.Record)
	return out.Record, errors.Join(c.saveKT(), c.RenewMoves(ctx))
}

// buildChange signs a change from the device's current address to to.
func (c *Client) buildChange(ctx context.Context, to string, opt ChangeOptions) (dearpost.AddressChange, error) {
	none := dearpost.AddressChange{}
	if c.Device.Identity == nil {
		return none, errors.New("dearpost: the device does not hold the identity key")
	}
	cur, err := c.Lookup(ctx, c.Device.Address)
	last, closed := closedRecord(err)
	if closed {
		cur = last
	} else if err != nil {
		return none, err
	}
	version := uint64(1)
	if slices.Contains(c.Device.Addresses(), to) {
		// The person takes an address back: its versions go on.
		_, err := c.Lookup(ctx, to)
		var e *APIError
		if !IsCode(err, dearpost.ErrCodeAddressMoved) || !errors.As(err, &e) {
			return none, errors.Join(errors.New("dearpost: this address cannot be taken back"), err)
		}
		version = e.Record.Version + 1
	}
	rec, err := dearpost.ChangeRecord(c.Device.Identity, cur, to, version)
	if err != nil {
		return none, err
	}
	m, err := dearpost.NewMovePointer(c.Device.Identity, cur.Address, to, c.officeNow())
	if err != nil {
		return none, err
	}
	ch := dearpost.AddressChange{Move: m, Show: !opt.Hide, Record: &rec, Grant: opt.Grant}
	if closed {
		return ch, nil
	}
	s, resp, err := c.Settings(ctx)
	if err != nil {
		return none, err
	}
	if resp.Settings != nil {
		ns := dearpost.AddressSettings{Address: to, Version: 1, OldEmail: s.OldEmail, Language: s.Language}
		if err := ns.Sign(c.Device.ID, c.Device.Key); err != nil {
			return none, err
		}
		ch.Settings = &ns
	}
	return ch, nil
}

// RegisterElsewhere registers an address at another post office for the
// same person: under the same identity key, with this device and then the
// owner's other devices that are not revoked in its record. It is the
// first step of a move there (section 6.8); LeaveFor is the second. The
// client it returns is for the new address; this one still takes what
// waits here. If the person left that address at that post office, they take
// it back with it. An error together with a client means that the address is
// registered and only the other devices are missing in its record.
func (c *Client) RegisterElsewhere(ctx context.Context, to string, opt RegisterOptions) (*Client, error) {
	if c.Device.Identity == nil {
		return nil, errors.New("dearpost: the device does not hold the identity key")
	}
	cur, err := c.Lookup(ctx, c.Device.Address)
	if last, closed := closedRecord(err); closed {
		cur = last
	} else if err != nil {
		return nil, err
	}
	dev, err := c.Device.At(to, c.officeNow())
	if err != nil {
		return nil, err
	}
	next, err := c.elsewhere(ctx, dev.Address, dev)
	if err != nil {
		return nil, err
	}
	if opt.last, err = next.leftThere(ctx); err != nil {
		return nil, err
	}
	opt.current = &cur
	rec, err := next.RegisterWith(ctx, opt)
	if err != nil {
		return nil, err
	}
	// The other devices come with their keys and times, and go into the
	// record next to this one's new certificate.
	all, err := dearpost.ChangeRecord(c.Device.Identity, cur, rec.Address, rec.Version+1)
	if err != nil {
		return next, err
	}
	devices := slices.Clone(rec.Devices)
	for _, d := range all.Devices {
		if _, has := rec.Device(d.DeviceID); !has && !rec.IsRevoked(d.DeviceID) {
			devices = append(devices, d)
		}
	}
	if len(devices) == len(rec.Devices) {
		return next, nil
	}
	full, err := dearpost.NewRecord(c.Device.Identity, rec.Address, rec.Version+1, devices, rec.Revoked)
	if err != nil {
		return next, err
	}
	return next, next.UpdateRecord(ctx, full)
}

// leftThere returns the last record of the client's address if its person
// left it at the client's post office, and nil if they never had it. Only
// the identity key is told.
func (c *Client) leftThere(ctx context.Context) (*dearpost.AddressRecord, error) {
	_, err := c.LookupOwn(ctx)
	var e *APIError
	switch {
	case IsCode(err, dearpost.ErrCodeAddressMoved) && errors.As(err, &e):
		if !e.Record.IdentityKey.Equal(c.Device.Identity.Public()) {
			return nil, nil // left before a rebind
		}
		return e.Record, nil
	case err == nil || registrationRefused(err):
		return nil, nil // the registration says what is wrong
	}
	return nil, err
}

// elsewhere returns a client for the post office of address with the same
// key transparency state and settings as this one.
func (c *Client) elsewhere(ctx context.Context, address string, dev *dearpost.Device) (*Client, error) {
	_, domain := dearpost.SplitAddress(address)
	var base string
	var err error
	if c.Discover != nil {
		base, err = c.Discover(ctx, domain)
	} else {
		base, err = c.discover(ctx, domain, nil)
	}
	if err != nil {
		return nil, err
	}
	next := New(base, dev)
	next.HTTP, next.Now, next.Timeout, next.Resolver = c.HTTP, c.Now, c.Timeout, c.Resolver
	next.KT, next.Directory, next.Discover = c.verifier(), c.Directory, c.Discover
	return next, nil
}

// LeaveFor tells the post office that the person moved to an address at
// another one, where RegisterElsewhere registered it (section 6.8). The
// devices can still take what waits here for dearpost.EnvelopeTTL.
func (c *Client) LeaveFor(ctx context.Context, to string, opt ChangeOptions) error {
	m, err := c.pointer(c.Device.Address, to)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, dearpost.PathAddressChange, dearpost.AddressChange{Move: m, Show: !opt.Hide}, nil, true)
}

func (c *Client) pointer(from, to string) (dearpost.MovePointer, error) {
	if c.Device.Identity == nil {
		return dearpost.MovePointer{}, errors.New("dearpost: the device does not hold the identity key")
	}
	return dearpost.NewMovePointer(c.Device.Identity, from, to, c.officeNow())
}

// SetMove turns on or off whether an address the person left says that
// they have the device's address now (section 6.8).
func (c *Client) SetMove(ctx context.Context, left string, show bool) error {
	m, err := c.pointer(left, c.Device.Address)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, dearpost.PathMove, dearpost.MoveRequest{Move: m, Show: show}, nil, true)
}

// RenewMoves signs a new pointer for every address the person left and
// still shows, so that each leads to the device's address directly and not
// over the ones in between. ChangeAddress does it; the app calls it again
// if that failed.
func (c *Client) RenewMoves(ctx context.Context) error {
	_, resp, err := c.Settings(ctx)
	if err != nil {
		return err
	}
	for _, l := range resp.Left {
		if !l.Show {
			continue
		}
		_, err := c.Lookup(ctx, l.Address)
		var e *APIError
		if IsCode(err, dearpost.ErrCodeAddressMoved) && errors.As(err, &e) &&
			(e.Move.To == c.Device.Address || !e.Record.IdentityKey.Equal(c.Device.Certificate().IdentityKey)) {
			// It leads here already, or it was left before a rebind: only
			// the identity key of then could sign a pointer from it.
			continue
		}
		if err := c.SetMove(ctx, l.Address, true); err != nil {
			return err
		}
	}
	return nil
}

// Deletion is what the post office answers to DeleteAddress.
type Deletion struct {
	At time.Time // when the address is deleted
	// PlaceAt is when the registration account may register another address
	// in its place, the zero time if the post office does not say.
	PlaceAt time.Time
}

// DeleteAddress asks the post office to delete the address (section 6.9)
// and returns when it will. Until then any of the owner's devices can
// cancel.
func (c *Client) DeleteAddress(ctx context.Context) (Deletion, error) {
	if c.Device.Identity == nil {
		return Deletion{}, errors.New("dearpost: the device does not hold the identity key")
	}
	d, err := dearpost.NewAddressDeletion(c.Device.Identity, c.Device.Address, c.officeNow())
	if err != nil {
		return Deletion{}, err
	}
	var out dearpost.DeletionResponse
	if err := c.do(ctx, http.MethodPost, dearpost.PathAddressDelete, d, &out, true); err != nil {
		return Deletion{}, err
	}
	del := Deletion{At: time.Unix(int64(out.At), 0)}
	if out.PlaceAt != 0 {
		del.PlaceAt = time.Unix(int64(out.PlaceAt), 0)
	}
	return del, nil
}

// CancelDeletion keeps the address after all.
func (c *Client) CancelDeletion(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, dearpost.PathDeletionCancel, nil, nil, true)
}

// TakeNotice applies an inbox item of kind "address" (section 9.6), which
// tells the owner's other devices at once what one of them did:
//
//   - a change: the device takes the new address once the record, its proof
//     and its identity key verify and the record lists the device;
//   - a move to another post office: it returns the client to use from now
//     on, with the same device and key transparency state (LoadKT names
//     its file), after the same checks there. This client still takes what
//     waits at the old post office;
//   - a deletion that was asked for or cancelled: nothing to do here, the
//     app shows it.
//
// The app says each of them prominently, and acknowledges the item once it
// was applied.
func (c *Client) TakeNotice(ctx context.Context, n dearpost.AddressNotice) (*Client, error) {
	if err := n.CheckShape(); err != nil {
		return nil, err
	}
	switch {
	case n.Changed != nil:
		rec := n.Changed.Record
		if err := rec.Verify(); err != nil {
			return nil, err
		}
		if _, err := c.verifyLookup(rec.Address, &rec, n.Changed.KTProof); err != nil {
			return nil, err
		}
		if err := c.saveKT(); err != nil {
			return nil, err
		}
		return nil, c.Device.ChangeAddress(rec)
	case n.Away != nil:
		return c.followAway(ctx, *n.Away)
	}
	return nil, nil
}

// followAway goes with the person to another post office.
func (c *Client) followAway(ctx context.Context, m dearpost.MovePointer) (*Client, error) {
	if err := m.Verify(c.Device.Certificate().IdentityKey); err != nil {
		return nil, err
	}
	if m.Address != c.Device.Address || m.To == m.Address {
		return nil, errors.New("dearpost: a pointer from another address")
	}
	next, err := c.elsewhere(ctx, m.To, c.Device)
	if err != nil {
		return nil, err
	}
	rec, err := next.Lookup(ctx, m.To)
	if err != nil {
		return nil, err
	}
	if err := dearpost.SamePerson(m.To, c.Device.Certificate().IdentityKey, rec); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(rec.Devices, func(d dearpost.DeviceCertificate) bool { return bytes.Equal(d.DeviceID, c.Device.ID) }) {
		return nil, dearpost.ErrNoDevice
	}
	return next, c.Device.ChangeAddress(rec)
}
