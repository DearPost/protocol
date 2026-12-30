package kt

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Monitoring by the owner (PROTOCOL.md, section 16.8).

// EventKind names what a device learns about its own address.
type EventKind string

// Events and alarms of monitoring.
const (
	EventDeviceAdded       EventKind = "device-added"
	EventDeviceRevoked     EventKind = "device-revoked"
	EventUncheckedBefore   EventKind = "unchecked-before"   // versions up to Version could not be checked
	EventRestored          EventKind = "restored"           // a new generation holds an older version: upload the record again
	EventGenerationGap     EventKind = "generation-gap"     // the log started a new generation: versions from Since to Until could not be checked
	AlarmIdentityChanged   EventKind = "identity-changed"   // a version signed by another identity key
	AlarmUnknownDevice     EventKind = "unknown-device"     // a device none of the owner's devices learnt within DeviceGrace, or a device_id that became another device
	EventDeviceUnconfirmed EventKind = "device-unconfirmed" // an added device the owner's devices do not know yet
)

// Event is one finding of a history check.
type Event struct {
	Kind     EventKind
	Version  uint64
	Epoch    uint64
	DeviceID []byte
	// Evidence of what the post office published, for alarms.
	Evidence *dearpost.KTEvidence
	// Since and Until bound, in Unix time, the versions an
	// EventGenerationGap could not check: from the last check in the old
	// generation to the start of the new one.
	Since, Until uint64
}

// Alarm reports whether the event needs the owner's attention at once.
func (e Event) Alarm() bool { return e.Kind == AlarmIdentityChanged || e.Kind == AlarmUnknownDevice }

// Owner is what a device knows about its own address.
type Owner struct {
	Address  string
	Identity dearpost.HybridPublicKey // the identity key the owner holds
	// Rebind is the identity key of a rebind this device asked for, if any.
	Rebind *dearpost.HybridPublicKey
	// KnownDevice reports whether a device is one of the owner's devices:
	// the devices in the copy the owner's devices synchronise.
	KnownDevice func(id []byte) bool
	// Self is this device's id. A device's first check starts at the
	// version that added it: earlier versions are its siblings' to check.
	Self []byte
}

// checkpointKept is how long after a device's last check the post office
// still keeps the version it ended at: HistoryWindow, less a day for clocks
// and pruning (section 16.8).
const checkpointKept = HistoryWindow - 24*time.Hour

// Errors of history checks.
var (
	// ErrHistoryRestart means the log started a new generation since the
	// device's last check: ask again with since 0 (MonitorSince does).
	ErrHistoryRestart = errors.New("kt: the log started a new generation: ask for the history again from its start")
	// ErrHistorySkipped means the answer leaves out versions the post
	// office must still keep. The check fails; the current record was
	// checked all the same, and its events come with the error.
	ErrHistorySkipped = errors.New("kt: the history leaves out versions the post office keeps")
)

// HeadsNeeded is returned by VerifyHistory when an answer to a check whose
// checkpoint is older than the post office must keep it starts after the
// checkpoint: the answer is right only if the version after From entered
// the tree at least 29 days ago, which the heads of the log show. Fetch
// heads of the log, in generation Gen, ending at epoch To and going back
// until one at epoch Epoch or later is older than Before (at most
// MaxHistoryHeads), and call VerifyHistoryHeads with them in order.
type HeadsNeeded struct {
	Log    string
	Gen    uint64
	Epoch  uint64 // the epoch the version after From entered the tree
	To     uint64 // the epoch of the head of the answer
	Before uint64 // Unix time
}

func (e *HeadsNeeded) Error() string {
	return fmt.Sprintf("kt: the history needs heads of %s from epoch %d to %d", e.Log, e.Epoch, e.To)
}

// MaxHistoryHeads bounds the heads a device fetches to check a history
// answer: 29 days of hourly heads fit four times.
const MaxHistoryHeads = 4 * dearpost.MaxKTHeads

// MonitorSince returns the since value for the next history check of an
// own address: the version the last check ended at, or 0 for the first
// check and for the first check in a newer generation of the log.
func (v *Verifier) MonitorSince(address string) uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.monitorSince(address)
}

func (v *Verifier) monitorSince(address string) uint64 {
	c := v.st.Own[address].Check
	if c == nil {
		return 0
	}
	_, domain := dearpost.SplitAddress(address)
	if pin, ok := v.st.Pins[domain]; ok && (pin.id() != logID(c.Log, c.Key) || pin.Gen > c.Gen) {
		return 0
	}
	return c.Version
}

// RecordUpload remembers a version this device uploaded and verified, so
// that the history check verifies it without reporting it back (section
// 16.8). Call it only after the answer to the upload verified.
func (v *Verifier) RecordUpload(address string, rec dearpost.AddressRecord) {
	v.mu.Lock()
	defer v.mu.Unlock()
	o := v.st.Own[address]
	if o.Watched == 0 {
		o.Watched = v.watchedAt(address)
	}
	up := OwnUpload{Version: rec.Version, RecordHash: recordHashOf(&rec)}
	o.Uploads = append(o.Uploads, up)
	if n := len(o.Uploads); n > maxOwnUploads {
		o.Uploads = append([]OwnUpload(nil), o.Uploads[n-maxOwnUploads:]...)
	}
	if o.Restored != nil && rec.Version > o.Restored.Version {
		o.Restored = nil
	}
	v.st.Own[address] = o
}

// Restored returns what a device keeps after a new generation of its log
// restored the address to an older version: the restored version and the
// newest record the device had verified, to upload again with the next
// version number. It is cleared by RecordUpload of a later version.
func (v *Verifier) Restored(address string) (*Restored, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r := v.st.Own[address].Restored
	if r == nil {
		return nil, false
	}
	c := *r
	return &c, true
}

func (o OwnState) uploaded(version uint64, rh []byte) bool {
	for _, u := range o.Uploads {
		if u.Version == version && bytes.Equal(u.RecordHash, rh) {
			return true
		}
	}
	return false
}

// VerifyHistory checks the answer to GET /v0/kt/history?since= for the
// owner's address (section 16.8), where since is MonitorSince(o.Address):
// the lookup as in section 16.7, and then every version since the last
// check. It returns what changed, with alarms. A device added by a version
// that the owner's devices do not know is reported as
// EventDeviceUnconfirmed and kept; it becomes AlarmUnknownDevice if they
// still do not know it DeviceGrace after this device first saw it. A
// version that gives a device id of the address to another device, or
// loses one without revoking it, raises AlarmUnknownDevice at once, for an
// id the owner's devices know too.
//
// An answer that leaves out versions the post office must keep fails with
// ErrHistorySkipped, and one that starts in a new generation of the log
// after its start fails with ErrHistoryRestart; both still return the
// events of the current record, alarms included. Every error but
// HeadsNeeded counts as a failed check (CheckFailed).
func (v *Verifier) VerifyHistory(o Owner, since uint64, resp dearpost.KTHistoryResponse) ([]Event, error) {
	return v.VerifyHistoryHeads(o, since, resp, nil)
}

// VerifyHistoryHeads is VerifyHistory with the heads a HeadsNeeded asked
// for.
func (v *Verifier) VerifyHistoryHeads(o Owner, since uint64, resp dearpost.KTHistoryResponse, heads []dearpost.TreeHead) (_ []Event, rerr error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	defer func() {
		var need *HeadsNeeded
		if rerr != nil && !errors.As(rerr, &need) {
			v.failed(o.Address, v.now())
		}
	}()
	p := resp.Lookup.KTProof
	if p == nil {
		return nil, ErrNoProof
	}
	if want := v.monitorSince(o.Address); since != want {
		return nil, invalid("history asked since %d, the last check calls for %d", since, want)
	}
	rec := resp.Lookup.Record
	res, commit, err := v.checkLookup(o.Address, &rec, p, since, &resp)
	if err != nil {
		return nil, err
	}
	now := v.now()
	// Read after the lookup, which moves them to a new domain key that the
	// old one signed (rekey).
	own := v.st.Own[o.Address]
	c := own.Check

	// What the device knew: the record its last check ended at.
	var known *dearpost.AddressRecord
	if c != nil {
		r := c.Record
		known = &r
	}
	var newUnknown []UnknownDevice
	gen := res.Head.Head.Gen
	// check reports what record r, at version and epoch, shows that prev
	// does not: another identity key, and devices added and revoked. A
	// device id that stands for another device than before, or that came
	// back, is reported as a device the owner does not know, at once:
	// whether the owner's devices know the id says nothing about it, and no
	// device of the owner makes such a record (section 6.4).
	check := func(r dearpost.AddressRecord, prev *dearpost.AddressRecord, epoch uint64, evidence func() *dearpost.KTEvidence, devices bool) []Event {
		var events []Event
		ev := func(kind EventKind, dev []byte) Event {
			return Event{Kind: kind, Version: r.Version, Epoch: epoch, DeviceID: dev}
		}
		if !r.IdentityKey.Equal(o.Identity) && (o.Rebind == nil || !r.IdentityKey.Equal(*o.Rebind)) {
			e := ev(AlarmIdentityChanged, nil)
			e.Evidence = evidence()
			events = append(events, e)
		}
		if !devices {
			return events
		}
		// The record the devices of r are compared with: the one before it
		// or, if r cancels a rebind, the one it restores.
		var broken [][]byte
		base := prev
		if base != nil && base.Rebind != nil && !base.IdentityKey.Equal(r.IdentityKey) {
			base = &base.Rebind.Previous
		}
		if base != nil && base.IdentityKey.Equal(r.IdentityKey) {
			refs := base.DeviceRefs()
			broken = r.ChangedDevices(refs)
			// A new generation of the log may hold an older record than the
			// last check ended at, which lacks what came after it.
			if prev != known || c.Gen == gen {
				for _, id := range r.LostDevices(refs) {
					if !containsID(broken, id) {
						broken = append(broken, id)
					}
				}
			}
		}
		for _, id := range broken {
			if _, listed := r.Device(id); listed {
				events = append(events, ev(EventDeviceAdded, clone(id)))
			}
			e := ev(AlarmUnknownDevice, clone(id))
			e.Evidence = evidence()
			events = append(events, e)
		}
		for _, d := range r.Devices {
			if prev != nil {
				if _, had := prev.Device(d.DeviceID); had {
					continue
				}
			}
			if containsID(broken, d.DeviceID) {
				continue
			}
			isKnown := o.KnownDevice != nil && o.KnownDevice(d.DeviceID)
			if prev == nil && isKnown {
				continue // nothing to compare with; a known device is no news
			}
			events = append(events, ev(EventDeviceAdded, clone(d.DeviceID)))
			if !isKnown {
				events = append(events, ev(EventDeviceUnconfirmed, clone(d.DeviceID)))
				newUnknown = append(newUnknown, UnknownDevice{DeviceID: clone(d.DeviceID), Version: r.Version, Epoch: epoch,
					Seen: uint64(now.Unix()), Evidence: evidence()})
			}
		}
		for _, id := range r.Revoked {
			if prev == nil || !prev.IsRevoked(id) {
				events = append(events, ev(EventDeviceRevoked, clone(id)))
			}
		}
		return events
	}
	// The current record, checked against what the device knew, whatever
	// the rest of the answer holds.
	current := func() []Event {
		if known != nil && known.Version == rec.Version && bytes.Equal(recordHashOf(known), recordHashOf(&rec)) {
			return nil
		}
		if own.uploaded(rec.Version, recordHashOf(&rec)) {
			return check(rec, known, res.Epoch(), func() *dearpost.KTEvidence { return recordEvidence(o.Address, p, res, &rec) }, false)
		}
		return check(rec, known, res.Epoch(), func() *dearpost.KTEvidence { return recordEvidence(o.Address, p, res, &rec) }, true)
	}
	// settle carries devices the owner's devices do not know yet to the
	// next check, and raises the alarm for those still unknown after
	// DeviceGrace.
	settle := func(events []Event) []Event {
		pending := own.Unknown
		for _, u := range newUnknown {
			dup := false
			for _, q := range pending {
				dup = dup || bytes.Equal(q.DeviceID, u.DeviceID)
			}
			if !dup {
				pending = append(pending, u)
			}
		}
		own.Unknown = nil
		for _, u := range pending {
			switch {
			case o.KnownDevice != nil && o.KnownDevice(u.DeviceID):
			case now.Sub(time.Unix(int64(u.Seen), 0)) >= DeviceGrace || len(own.Unknown) >= maxUnknownDevices:
				events = append(events, Event{Kind: AlarmUnknownDevice, Version: u.Version, Epoch: u.Epoch, DeviceID: u.DeviceID, Evidence: u.Evidence})
			default:
				own.Unknown = append(own.Unknown, u)
			}
		}
		return events
	}
	// fail rejects the history but keeps the lookup, which verified: the
	// current record is checked all the same, the post office answered,
	// and a new generation is learnt. The checkpoint stays. Devices found
	// in versions folded before the rejection are dropped: nothing ties
	// those versions to what the log signed, and an alarm carries only
	// evidence that verifies.
	fail := func(err error) ([]Event, error) {
		newUnknown = nil
		events := settle(current())
		commit()
		// commit ends the run of failed checks if a new domain key begins
		// to count with this answer (section 5.1).
		kept := v.st.Own[o.Address]
		kept.Unknown = own.Unknown
		v.st.Own[o.Address] = kept
		return events, err
	}

	// A log under another domain key, which the client took though the old
	// one did not sign it, follows every generation of the old log,
	// whatever its number.
	key := p.Descriptor.DomainKey.Fingerprint()
	sameLog := c != nil && logID(c.Log, c.Key) == logID(res.Head.Head.Log, key)
	if sameLog && c.Gen > gen {
		return fail(invalid("history of an older generation than the last check"))
	}
	sameGen := sameLog && c.Gen == gen
	newGen := c != nil && !sameGen
	fresh := c != nil && now.Sub(time.Unix(int64(c.Seen), 0)) < checkpointKept
	base, err := HashFrom(resp.Base)
	if err != nil {
		return fail(invalid("%v", err))
	}
	from := resp.From
	if from > rec.Version || uint64(len(resp.Versions)) != rec.Version-from {
		return fail(invalid("history does not reach the current version"))
	}
	if from == 0 && base != zero {
		return fail(invalid("history base of version 0 is not empty"))
	}
	// Does the answer cover every version since the last check?
	gap := false
	// late is set when the answer starts after what the post office must
	// keep for a checkpoint older than it keeps one: right only if the
	// version after from entered the tree long enough ago.
	late := false
	switch {
	case c == nil:
		// The post office keeps every version of the last 30 days, so a
		// first answer starts later only after versions it may drop, or
		// at the address's first version in a new generation (base zero,
		// which only that version's history in the tree can match).
		gap = from > since
		late = gap && base != zero
	case sameGen:
		switch {
		case from < since:
			return fail(invalid("history starts before the version asked for"))
		case from == since:
			if !bytes.Equal(base[:], c.History) {
				return fail(invalid("history base differs from the last check"))
			}
		case fresh:
			return fail(ErrHistorySkipped)
		default:
			gap, late = true, true
		}
	case newGen:
		// From the address's first version in the generation: base zero.
		switch {
		case base == zero:
			// Versions between the last check and the start of the
			// generation are gone with the old one.
			gap = from > c.Version
		case since != 0:
			// The device asked since a version of the older generation,
			// which says nothing in this one: the answer may hold no
			// version at all, as when the address did not change.
			return fail(ErrHistoryRestart)
		case fresh:
			return fail(ErrHistorySkipped)
		default:
			gap, late = true, true
		}
	}
	// The post office keeps the current version always: an answer for a
	// device behind it holds at least that, and so does one that starts
	// after what the device asked for.
	if len(resp.Versions) == 0 && (since < rec.Version || late) {
		return fail(ErrHistorySkipped)
	}
	// A device's first check starts at the version that added it: earlier
	// versions are its siblings' to check. That is the version the device
	// first appears in after one without it, or the address's first
	// version; an answer that starts with the device already in it does
	// not show which version added it. Versions the answer leaves out
	// before the one that added the device are no concern of this check,
	// however old.
	start, self := 0, false
	if c == nil && o.Self != nil {
		for i, kv := range resp.Versions {
			if _, ok := kv.Record.Device(o.Self); ok {
				if i > 0 || from == 0 {
					start, self = i, true
				}
				break
			}
		}
	}
	if self {
		late = false
	}
	if late {
		// The post office drops a version 30 days after the next one
		// replaced it: the version after from must have entered the
		// tree at least 29 days ago, by the time of its epoch's head.
		need := &HeadsNeeded{Log: res.Head.Head.Log, Gen: gen, Epoch: resp.Versions[0].Epoch, To: res.Head.Head.Epoch,
			Before: uint64(now.Add(-checkpointKept).Unix())}
		if need.Epoch > need.To {
			return fail(ErrHistorySkipped) // not even in the tree yet
		}
		if heads == nil {
			return nil, need
		}
		if !enteredBefore(heads, res.Head.Head, need) {
			return fail(ErrHistorySkipped)
		}
	}
	var leafVer uint64
	if res.Leaf != nil {
		leafVer = res.Leaf.Version
		if from == leafVer && base != res.Leaf.History() {
			return fail(invalid("history base differs from the tree"))
		}
		// From above the leaf, the base is tied to the leaf only by the
		// last check, in the same generation.
		if from > leafVer && (!sameGen || from != since) {
			return fail(invalid("history starts after the version in the tree"))
		}
	} else if from > 0 && (!sameGen || from != since) {
		return fail(invalid("history starts after the version in the tree"))
	}
	var events []Event
	if gap && !self {
		events = append(events, Event{Kind: EventUncheckedBefore, Version: from})
	}
	// A new generation drops the versions the old one published after the
	// last check: the owner is told, whatever the new one holds.
	if newGen {
		until := res.Head.Head.Time
		if p.Descriptor.KTGeneration == gen {
			until = p.Descriptor.KTStart
		}
		events = append(events, Event{Kind: EventGenerationGap, Version: c.Version, Since: c.Seen, Until: until})
	}
	// In a new generation, versions up to the one the last check ended at
	// were checked then, if the generation holds that same record; if not,
	// the log restored the address to an older version.
	restored := false
	silentTo := uint64(0)
	if newGen {
		var at *dearpost.AddressRecord
		switch {
		case c.Version == rec.Version:
			at = &rec
		case c.Version > from && c.Version < rec.Version:
			at = &resp.Versions[c.Version-from-1].Record
		}
		switch {
		case at != nil && bytes.Equal(recordHashOf(at), recordHashOf(&c.Record)):
			silentTo = c.Version
		case sameKeys(&rec, &c.Record):
			// A sibling device uploaded the record again already.
		case rec.Version < c.Version || at != nil:
			restored = true
		}
		if restored {
			events = append(events, Event{Kind: EventRestored, Version: rec.Version, Epoch: res.Epoch()})
		}
	}
	prev := known
	if c == nil {
		prev = nil
	}
	h := base
	// ownerSigned is the highest version the owner's identity key signed.
	var ownerSigned uint64
	for i, kv := range resp.Versions {
		r := kv.Record
		want := from + 1 + uint64(i)
		if r.Version != want || r.Address != o.Address {
			return fail(invalid("history version %d out of order", want))
		}
		if err := r.Verify(); err != nil {
			return fail(invalid("history version %d: %v", want, err))
		}
		rh := RecordHash(r)
		h = HistoryHash(want, kv.Epoch, rh, h)
		if want == leafVer && h != res.Leaf.History() {
			return fail(invalid("history does not pass through the tree at version %d", want))
		}
		if r.IdentityKey.Equal(o.Identity) {
			ownerSigned = want
		}
		rr := r
		if i < start {
			prev = &rr
			continue
		}
		idx := i
		evidence := func() *dearpost.KTEvidence { return publishedEvidence(o.Address, p, res, resp, idx) }
		// Own uploads and versions checked in an earlier generation are
		// checked for the identity key only.
		quiet := want <= silentTo || own.uploaded(want, rh[:])
		events = append(events, check(r, prev, kv.Epoch, evidence, !quiet)...)
		prev = &rr
	}
	if len(resp.Versions) > 0 {
		if h != res.History {
			return fail(invalid("history does not end at the current version"))
		}
		if !bytes.Equal(dearpost.MustMarshal(resp.Versions[len(resp.Versions)-1].Record), dearpost.MustMarshal(rec)) {
			return fail(invalid("history ends at another record"))
		}
	} else {
		if base != res.History {
			return fail(invalid("history base is not the current version"))
		}
		if from != since || c == nil || !sameGen {
			// The current record is new to this device.
			if !own.uploaded(rec.Version, recordHashOf(&rec)) {
				events = append(events, current()...)
			}
		}
	}
	events = settle(events)
	commit()
	own = v.passed(o.Address, own, logID(res.Head.Head.Log, key), res.Head.Head.Time, now)
	next := &OwnCheckpoint{Log: res.Head.Head.Log, Key: key, Gen: gen, Version: res.Version, History: clone(res.History[:]), Record: rec, Seen: uint64(now.Unix())}
	own.Check = next
	var ups []OwnUpload
	for _, u := range own.Uploads {
		if u.Version > next.Version {
			ups = append(ups, u)
		}
	}
	own.Uploads = ups
	switch {
	case restored && c != nil:
		own.Restored = &Restored{Version: rec.Version, Record: c.Record}
	case own.Restored != nil && ownerSigned > own.Restored.Version:
		// A device of the owner uploaded the record again, or changed
		// it since: what this device kept is out of date.
		own.Restored = nil
	}
	v.st.Own[o.Address] = own
	return events, nil
}

func containsID(ids [][]byte, id []byte) bool {
	return slices.ContainsFunc(ids, func(x []byte) bool { return bytes.Equal(x, id) })
}

// passed records a passed check of an own address at now, whose answer
// came with a head of log id signed at headTime, and returns own with the
// runs of failed checks ended. The head shows the clock is not behind it
// (sawHead); times kept never go below it. The caller holds v.mu.
func (v *Verifier) passed(address string, own OwnState, id string, headTime uint64, now time.Time) OwnState {
	v.st.Own[address] = own
	v.sawHead(id, headTime, true)
	own.OK = max(uint64(now.Unix()), v.st.HeadTimes[id])
	own.Tried, own.FailSince, own.Run, own.Due, own.WitnessNext = own.OK, 0, 0, 0, nil
	own.Reached, own.Unverified = 0, 0
	return own
}

// enteredBefore reports whether heads, consecutive heads of the log that
// end at the head of the answer, show that the head of epoch need.Epoch,
// or the first one after it that they hold, is older than need.Before:
// head times never go back, so the version entered the tree before then.
func enteredBefore(heads []dearpost.TreeHead, top dearpost.TreeHead, need *HeadsNeeded) bool {
	if len(heads) == 0 || len(heads) > MaxHistoryHeads || CheckChain(heads) != nil {
		return false
	}
	last := heads[len(heads)-1]
	if last.Log != need.Log || last.Gen != need.Gen || !bytes.Equal(dearpost.MustMarshal(last), dearpost.MustMarshal(top)) {
		return false
	}
	i := 0
	if need.Epoch > heads[0].Epoch {
		i = int(need.Epoch - heads[0].Epoch)
		if i >= len(heads) {
			return false
		}
	}
	return heads[i].Time < need.Before
}

// sameKeys reports whether two records of an address bind the same
// identity key, devices and revoked devices, whatever their versions.
func sameKeys(a, b *dearpost.AddressRecord) bool {
	return a.IdentityKey.Equal(b.IdentityKey) &&
		bytes.Equal(dearpost.MustMarshal(a.Devices), dearpost.MustMarshal(b.Devices)) &&
		bytes.Equal(dearpost.MustMarshal(a.Revoked), dearpost.MustMarshal(b.Revoked))
}

// Epoch returns the epoch of the verified version: in the tree, or
// promised.
func (r *Verified) Epoch() uint64 {
	if r.Pending != nil {
		return r.Pending.Epoch
	}
	if r.Leaf != nil {
		return r.Leaf.Epoch
	}
	return 0
}

// recordEvidence proves that the post office published, or promised, the
// current record rec of an address (section 16.11).
func recordEvidence(address string, p *dearpost.KTProof, res *Verified, rec *dearpost.AddressRecord) *dearpost.KTEvidence {
	st := &dearpost.KTStatement{Head: bare(res.Head), Path: &dearpost.KTPath{Bitmap: p.Path.Bitmap, Siblings: p.Path.Siblings}}
	ev := &dearpost.KTEvidence{
		Kind:       dearpost.EvidencePublishedVersion,
		Descriptor: p.Descriptor,
		Index:      clone(res.Index[:]),
		Address:    address,
		VRFProof:   clone(p.VRFProof),
		First:      st,
	}
	var lh Hash
	var l uint64
	if res.Leaf != nil {
		st.Leaf = res.Leaf.Wire()
		l, lh = res.Leaf.Version, res.Leaf.History()
	}
	if res.Pending == nil {
		ev.Base = clone(res.Leaf.Prev[:])
		ev.Versions = []dearpost.KTVersion{{Epoch: res.Leaf.Epoch, Record: *rec}}
		return ev
	}
	// The record waits for the tree: fold the versions ahead up to the one
	// before it, and let the promise bind it.
	ahead, _ := StepsFromWire(p.Ahead)
	first := l + 1
	if res.Leaf == nil {
		first = 1
	}
	base := FoldSteps(lh, first, ahead)
	ev.Base = clone(base[:])
	ev.Versions = []dearpost.KTVersion{{Epoch: res.Pending.Epoch, Record: *rec}}
	st.Ahead = append(append([]dearpost.KTStep(nil), p.Ahead...), dearpost.KTStep{Epoch: res.Pending.Epoch, RecordHash: recordHashOf(rec)})
	st.Promise = res.Pending
	return ev
}

// publishedEvidence proves that the post office published the versions up
// to and including resp.Versions[upto] (section 16.11).
func publishedEvidence(address string, p *dearpost.KTProof, res *Verified, resp dearpost.KTHistoryResponse, upto int) *dearpost.KTEvidence {
	st := &dearpost.KTStatement{Head: bare(res.Head), Path: &dearpost.KTPath{Bitmap: p.Path.Bitmap, Siblings: p.Path.Siblings}}
	ev := &dearpost.KTEvidence{
		Kind:       dearpost.EvidencePublishedVersion,
		Descriptor: p.Descriptor,
		Index:      clone(res.Index[:]),
		Address:    address,
		VRFProof:   clone(p.VRFProof),
		Base:       clone(resp.Base),
		First:      st,
	}
	var l uint64
	if res.Leaf != nil {
		st.Leaf = res.Leaf.Wire()
		l = res.Leaf.Version
	}
	last := resp.Versions[upto].Record.Version
	if res.Leaf != nil && last <= l && l > resp.From {
		// Fold up to the leaf, which the path proves.
		ev.Versions = resp.Versions[:l-resp.From]
		return ev
	}
	// The version waits for the tree: the promise covers the current one,
	// and the versions after the leaf bind the others. They come from the
	// proof: the device may have checked some of them before, while they
	// waited, and then resp.Versions lacks them.
	ev.Versions = resp.Versions
	st.Promise = res.Pending
	st.Ahead = append(append([]dearpost.KTStep(nil), p.Ahead...), dearpost.KTStep{Epoch: res.Pending.Epoch, RecordHash: recordHashOf(&resp.Lookup.Record)})
	return ev
}

// WatchOwn marks an address as one of this device's own, so that heads of
// its log count as answers of its post office (OwnOverdue), and starts
// the time Unchecked counts from if no check has passed. Monitor calls it
// before every check, and the app before it asks for the unchecked
// notice. For an address watched already, it brings back the times a
// device clock that ran ahead left in the future (ownAt), as a failed
// check does, so that the notice is not held off for as long as the clock
// was ahead when no check runs any more; only while a head the witnesses
// vouch for shows the clock is not behind (clockBehind). Without one, the
// device cannot tell a clock behind, and the times stay: bringing them
// back to a clock a year behind would tell the owner, once it is right,
// that the address was not checked for a year.
func (v *Verifier) WatchOwn(address string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	o := v.st.Own[address]
	if o.Watched == 0 {
		o.Watched = v.watchedAt(address)
		v.st.Own[address] = o
		return
	}
	_, domain := dearpost.SplitAddress(address)
	if v.headTime(domain) == 0 {
		return
	}
	if o, ok := v.ownNow(address, uint64(v.now().Unix())); ok {
		v.st.Own[address] = o
	}
}

// watchedAt returns the time a device begins to watch an own address:
// now, but not before the newest head of its log the device verified,
// since real time is past it. The caller holds v.mu.
func (v *Verifier) watchedAt(address string) uint64 {
	_, domain := dearpost.SplitAddress(address)
	return max(uint64(v.now().Unix()), v.headTime(domain))
}

// sawHead records the time of a head a log signed that the device
// verified, for the logs of own addresses (State.HeadTimes), so the map
// stays as small as the device's own addresses. A head more than
// MaxHeadFuture ahead of the device clock is not counted. Only a head
// whose time the witnesses vouch for is: one with the cosignatures the
// policy requires (vouched), or one a witness reported, as a witness
// refuses heads from the future; a head without them counts only for a
// log the policy sets no witnesses for. Otherwise a log that signed a
// head far ahead, while the device clock ran ahead, would make the device
// take its right clock for one behind, and hold off the alarm for as long.
// The caller holds v.mu.
func (v *Verifier) sawHead(id string, t uint64, vouched bool) {
	if t > uint64(v.now().Add(MaxHeadFuture).Unix()) || v.st.HeadTimes[id] >= t {
		return
	}
	for address := range v.st.Own {
		_, domain := dearpost.SplitAddress(address)
		if pin, ok := v.st.Pins[domain]; ok && pin.id() == id {
			if vouched || v.policy(domain).Witnesses.Quorum <= 0 {
				v.st.HeadTimes[id] = t
			}
			return
		}
	}
}

// headTime returns the time of the newest head the device verified of the
// log of a domain, 0 if none. The caller holds v.mu.
func (v *Verifier) headTime(domain string) uint64 {
	if pin, ok := v.st.Pins[domain]; ok {
		return v.st.HeadTimes[pin.id()]
	}
	return 0
}

// clockBehind reports whether the device clock t is behind real time for
// a domain: the device verified a head of its log signed more than
// MaxHeadFuture after t (section 16.8). The caller holds v.mu.
func (v *Verifier) clockBehind(domain string, t uint64) bool {
	return v.headTime(domain) > t+uint64(MaxHeadFuture/time.Second)
}

// ownNow returns the state of an own address as of the device clock t,
// and false if the clock is behind (clockBehind): a clock behind records
// nothing, counts no check and raises no alarm, since it would leave
// times in the past that make a later run look longer than it was. Times
// a clock that ran ahead left in the future are brought back to t, but
// never below the newest head of the log (ownAt). Due brought back to
// that head goes a second past it: the head shows the log published at
// its time, not after the point the run reached OwnCheckOverdue, so a
// clock behind real time by less than the head shows raises no alarm in
// an outage whose log stopped at that head. The caller holds v.mu.
func (v *Verifier) ownNow(address string, t uint64) (OwnState, bool) {
	o := v.st.Own[address]
	_, domain := dearpost.SplitAddress(address)
	if v.clockBehind(domain, t) {
		return o, false
	}
	h := v.headTime(domain)
	at, due := max(t, h), o.Due
	o = ownAt(o, at)
	if due > at && at == h && h != 0 {
		o.Due = h + 1
	}
	return o, true
}

// ownAt returns the state of an own address as of at (section 16.8). A
// device clock that ran ahead leaves times in the future once it is put
// right; each is brought back, so that it cannot hold off the alarm or
// the witnesses past the pruning of a swapped version: the last checks,
// the start of the run and the point it reached OwnCheckOverdue become
// at, and a witness scheduled further ahead than any schedule sets is
// due. A clock that ran ahead may have counted up to RunBreak for a
// shorter gap, so the alarm may come that much sooner; it still needs a
// head the log signed at at or later. What it counted toward the
// unverified alarm is taken back, up to UnverifiedBreak, since that alarm
// needs no head: a clock that runs ahead now and then cannot raise it.
func ownAt(o OwnState, t uint64) OwnState {
	o.OK = min(o.OK, t)
	o.Watched = min(o.Watched, t)
	o.Tried = min(o.Tried, t)
	o.FailSince = min(o.FailSince, t)
	o.Due = min(o.Due, t)
	if o.Reached > t {
		// The clock ran ahead at the last check that reached a host, or is
		// behind now: what it counted toward Unverified had not passed.
		// Take it back as reached adds it, at most UnverifiedBreak, so
		// that the time counted follows real time once the clock is right.
		o.Unverified -= min(o.Reached-t, uint64(UnverifiedBreak/time.Second), o.Unverified)
		o.Reached = t
	}
	limit := t + uint64((witnessEvery+witnessJitter)/time.Second)
	var next map[string]uint64 // a copy: the stored map is not changed
	for w, at := range o.WitnessNext {
		if at > limit {
			if next == nil {
				next = maps.Clone(o.WitnessNext)
			}
			next[w] = t
		}
	}
	if next != nil {
		o.WitnessNext = next
	}
	return o
}

// answered returns the time of the last answer of the post office of a
// domain, or of the newest head its log signed that the device verified.
// A time further ahead of t than a head may be was recorded while the
// device clock ran ahead; when the answer came is not known, so it shows
// nothing. The caller holds v.mu.
func (v *Verifier) answered(domain string, t uint64) uint64 {
	if a := v.st.Answered[domain]; a <= t+uint64(MaxHeadFuture/time.Second) {
		return a
	}
	return 0
}

// CheckFailed records a failed check of an own address that reached a
// host but whose answer did not reach VerifyHistory: no answer within its
// timeout, an error status, or heads that could not be had (section
// 16.8). VerifyHistory records the failures it finds itself. A check that
// reached no host, the office or a witness, or that the device stopped
// before its timeout, is not counted: do not call it then.
func (v *Verifier) CheckFailed(address string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.failed(address, v.now())
}

// failed records a failed check at now. The first failed check after a
// passed one starts a run; each later one adds the time since the
// previous counted check, at most RunBreak, so that a device that was
// switched off adds a day at most, and no gap ends the run. A check at or
// before the previous one by the device clock adds nothing, and brings
// the times the clock left ahead back to now (ownAt). A check while the
// clock is behind records nothing (ownNow). Due is set when the run
// reaches OwnCheckOverdue: the previous check plus what the run still
// lacked there. The caller holds v.mu.
func (v *Verifier) failed(address string, now time.Time) {
	t := uint64(now.Unix())
	o, ok := v.ownNow(address, t)
	if !ok {
		return
	}
	_, domain := dearpost.SplitAddress(address)
	t = max(t, v.headTime(domain)) // a clock up to MaxHeadFuture behind
	switch {
	case o.FailSince == 0:
		o.FailSince, o.Run, o.Due = t, 0, 0
	case t > o.Tried:
		gap := min(t-o.Tried, uint64(RunBreak/time.Second))
		need := uint64(OwnCheckOverdue / time.Second)
		if o.Due == 0 && o.Run+gap >= need {
			o.Due = o.Tried + (need - o.Run)
		}
		o.Run += gap
	}
	o.Tried = t
	v.st.Own[address] = reached(o, t)
}

// CheckStopped records a failed check of an own address that reached a
// host, the post office or a witness, but that the device stopped before
// its requests timed out: the app was closed, or the deadline came while
// it waited (section 16.8). It does not count toward the overdue alarm
// (CheckFailed), but it shows the device kept trying: it counts toward
// the unverified alarm (OwnUnverified). Nothing is recorded while the
// clock is behind.
func (v *Verifier) CheckStopped(address string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := uint64(v.now().Unix())
	o, ok := v.ownNow(address, t)
	if !ok {
		return
	}
	_, domain := dearpost.SplitAddress(address)
	v.st.Own[address] = reached(o, max(t, v.headTime(domain)))
}

// reached adds a failed check at t that reached a host to the time the
// checks have failed while reaching hosts (OwnState.Unverified): the time
// since the previous such check, at most UnverifiedBreak, so that a device
// that was switched off adds a week at most. o is as of t (ownAt).
func reached(o OwnState, t uint64) OwnState {
	if o.Reached != 0 && t > o.Reached {
		o.Unverified += min(t-o.Reached, uint64(UnverifiedBreak/time.Second))
	}
	o.Reached = max(o.Reached, t)
	return o
}

// NoteAnswer records that the post office of an own address's domain
// answered the history request itself with 401 or 403 (section 16.8). Call
// it only when the answer's time agrees with the device clock: a device
// whose clock is wrong is refused for that reason, and nothing is
// recorded while the clock is behind (ownNow). Verified heads of the log
// are counted without it.
func (v *Verifier) NoteAnswer(domain string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if t := uint64(v.now().Unix()); !v.clockBehind(domain, t) {
		v.st.Answered[domain] = max(t, v.headTime(domain))
	}
}

// heardFrom records a head of log with time t that the log signed as
// proof that the log was publishing at t, for every own address it
// serves. Heads from more than MaxHeadFuture ahead are not counted. The
// caller holds v.mu.
func (v *Verifier) heardFrom(id string, t uint64) {
	now := uint64(v.now().Unix())
	if t > now+uint64(MaxHeadFuture/time.Second) {
		return
	}
	for address := range v.st.Own {
		_, domain := dearpost.SplitAddress(address)
		if pin, ok := v.st.Pins[domain]; ok && pin.id() == id && v.answered(domain, now) < t {
			v.st.Answered[domain] = t
		}
	}
}

// witnessEvery is how often at most a device asks a witness of its log
// that answered, and witnessJitter the most it adds at random, so that the
// devices of one post office do not ask at once. witnessRetry is how soon
// at the earliest it asks again a witness it reached that gave no answer:
// an hour less than the 6 hours between failed checks, so that a device
// the system wakes a little early still asks at each one.
const (
	witnessEvery  = 24 * time.Hour
	witnessJitter = time.Hour
	witnessRetry  = 5 * time.Hour
)

// WitnessesToAsk returns the witnesses to ask for their report on the log
// of an own address (GET /v0/kt/witness/{log}, section 16.8), when the
// device needs it, in random order:
//
//   - the run of failed checks has reached OwnCheckOverdue (Due) and
//     nothing shows yet that the log kept publishing past Due. Then the
//     post office may be holding back answers from this device alone,
//     and only the witnesses can tell. Ask them one by one until
//     OwnOverdue raises the alarm.
//   - counted is false: the check failed without reaching a host, so the
//     device cannot tell whether it has no network or its post office
//     does not answer it. A witness it reaches tells, and the check then
//     counts (CheckFailed). Ask until one is reached.
//
// Only witnesses due again are returned: CheckWitnessReport,
// WitnessNoReport and WitnessNoAnswer set when each is asked next. A
// witness that answered, with a report or an error such as 404, is asked
// at most once a day, and once more when the run reached OwnCheckOverdue
// just after its head; one the device reached that gave no answer is
// asked again at the next failed check 5 hours or more later; one it did
// not reach is tried at the next failed check. Nothing is asked while the
// clock is behind (ownNow). Each is asked under its own timeout, within
// what is left of the check. Asking reveals to a witness that this
// network address checks this log.
func (v *Verifier) WitnessesToAsk(address string, counted bool) (log string, witnesses []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := uint64(v.now().Unix())
	if _, ok := v.st.Own[address]; !ok {
		return "", nil
	}
	o, ok := v.ownNow(address, t)
	if !ok {
		return "", nil
	}
	_, domain := dearpost.SplitAddress(address)
	pin, ok := v.st.Pins[domain]
	if !ok {
		return "", nil
	}
	if o.Due != 0 && v.answered(domain, t) >= o.Due {
		return "", nil // the alarm is due already
	}
	if counted && o.Due == 0 {
		return "", nil
	}
	for w := range v.policy(domain).Witnesses.Keys {
		if o.WitnessNext[w] <= t {
			witnesses = append(witnesses, w)
		}
	}
	if len(witnesses) == 0 {
		return "", nil
	}
	slices.Sort(witnesses)
	rand.Shuffle(len(witnesses), func(i, j int) { witnesses[i], witnesses[j] = witnesses[j], witnesses[i] })
	return pin.Log, witnesses
}

// AwaitsWitness reports whether the run of failed checks of an own
// address has reached OwnCheckOverdue while nothing shows yet that its
// log kept publishing past that point: the witnesses can show it.
func (v *Verifier) AwaitsWitness(address string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := uint64(v.now().Unix())
	o, ok := v.ownNow(address, t)
	_, domain := dearpost.SplitAddress(address)
	return ok && o.Due != 0 && v.answered(domain, t) < o.Due
}

// WitnessKey returns the domain key the policy lists for a witness of the
// log of an own address, so that the device checks the witness's office
// descriptor before it asks.
func (v *Verifier) WitnessKey(address, witness string) (dearpost.HybridPublicKey, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, domain := dearpost.SplitAddress(address)
	k, ok := v.policy(domain).Witnesses.Keys[witness]
	return k, ok
}

// CheckWitnessReport verifies the report of a witness the device asked
// about the log of an own address: signed by that witness, which the
// policy lists for the domain, about the log, with a head the log signed.
// That head's time, and the time of the head ahead of a stall, which the
// log signed too, count as proof that the log was publishing (section
// 16.8).
//
// It also sets when the witness is asked next. A report whose newest head
// is fresh (MaxHeadAge) but from before Due shows a log that publishes:
// by MaxHeadAge after Due its witnesses hold a head past it, so the
// witness is asked again then. Otherwise, and for a report that does not
// verify, the next ask is a day later, with jitter.
func (v *Verifier) CheckWitnessReport(address, witness string, rep dearpost.KTWitnessReport) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	t := uint64(now.Unix())
	next := uint64(now.Add(witnessEvery + rand.N(witnessJitter)).Unix())
	newest, err := v.checkWitnessReport(address, witness, rep)
	if _, ok := v.st.Own[address]; ok && err == nil {
		if o, ok := v.ownNow(address, t); ok && o.Due != 0 && newest < o.Due && newest+uint64(MaxHeadAge/time.Second) >= t {
			next = min(o.Due, t) + uint64(MaxHeadAge/time.Second)
		}
	}
	v.askNext(address, witness, next)
	return err
}

// checkWitnessReport verifies a report and records the heads it proves,
// returning the time of the newest. The caller holds v.mu.
func (v *Verifier) checkWitnessReport(address, witness string, rep dearpost.KTWitnessReport) (uint64, error) {
	_, domain := dearpost.SplitAddress(address)
	pin, ok := v.st.Pins[domain]
	if !ok {
		return 0, invalid("no log known for %s", domain)
	}
	key, ok := v.policy(domain).Witnesses.Keys[witness]
	if !ok {
		return 0, invalid("%s is not a witness of %s", witness, domain)
	}
	if rep.Witness != witness || rep.Verify(key) != nil {
		return 0, invalid("witness report signature")
	}
	if rep.Log != pin.Log || rep.Head == nil || rep.Head.Head.Log != pin.Log || rep.Head.Verify(pin.DomainKey) != nil {
		return 0, invalid("witness report without a head of the log")
	}
	newest := rep.Head.Head.Time
	v.heardFrom(pin.id(), newest)
	v.sawHead(pin.id(), newest, true)
	if s := rep.Stalled; s != nil && s.Ahead != nil && s.Ahead.Head.Log == pin.Log && s.Ahead.Verify(pin.DomainKey) == nil {
		v.heardFrom(pin.id(), s.Ahead.Head.Time)
		newest = max(newest, s.Ahead.Head.Time)
	}
	return newest, nil
}

// WitnessNoReport records that a witness the device asked answered
// without a report: an error such as 404 for a log the witness does not
// know (section 16.8). It is asked again a day later at the earliest,
// with jitter: asking sooner would only tell it more often that this
// network address checks the log.
func (v *Verifier) WitnessNoReport(address, witness string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.askNext(address, witness, uint64(v.now().Add(witnessEvery+rand.N(witnessJitter)).Unix()))
}

// WitnessNoAnswer records that the device reached a witness it asked but
// got no answer: none in time, the check's deadline came while it waited,
// or the witness was too busy (429, 5xx) (section 16.8). The witness may
// have seen the request, so it is asked again at a failed check no sooner
// than 5 hours later (witnessRetry); not a day later, so that a witness
// that is slow or busy at times, or an attacker near the device that
// keeps it busy, cannot hold the alarm off for long. A witness the device did not
// reach, with no connection completed, saw nothing: it is tried again at
// the next failed check.
func (v *Verifier) WitnessNoAnswer(address, witness string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.askNext(address, witness, uint64(v.now().Add(witnessRetry).Unix()))
}

// askNext sets when a witness of the log of an own address is asked next.
// Only witnesses the policy lists are kept, so the map stays as small as
// the policy. The caller holds v.mu.
func (v *Verifier) askNext(address, witness string, at uint64) {
	if _, ok := v.st.Own[address]; !ok {
		return
	}
	o, ok := v.ownNow(address, uint64(v.now().Unix()))
	if !ok {
		return
	}
	_, domain := dearpost.SplitAddress(address)
	keys := v.policy(domain).Witnesses.Keys
	if _, ok := keys[witness]; !ok {
		return
	}
	next := map[string]uint64{witness: at}
	for w, t := range o.WitnessNext {
		if _, ok := keys[w]; ok && w != witness {
			next[w] = t
		}
	}
	o.WitnessNext = next
	v.st.Own[address] = o
}

// answeredBy records a verified, fresh head of a log as an answer of the
// post office of every own address the log serves. Only those domains are
// kept, so the map stays as small as the device's own addresses. The
// caller holds v.mu.
func (v *Verifier) answeredBy(id string, now time.Time) {
	for address := range v.st.Own {
		_, domain := dearpost.SplitAddress(address)
		if pin, ok := v.st.Pins[domain]; ok && pin.id() == id {
			v.st.Answered[domain] = uint64(now.Unix())
		}
	}
}

// OwnOverdue returns an alarm when the run of failed checks of an own
// address has reached OwnCheckOverdue, counted as in CheckFailed, while
// its log kept publishing past the point the run reached it (Due): shown
// by verified answers of the post office, heads the log signed that came
// in letters, or witnesses' reports (section 16.8). An office that
// published nothing raises nothing: that is an outage, not hiding.
func (v *Verifier) OwnOverdue(address string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := uint64(v.now().Unix())
	if _, ok := v.st.Own[address]; !ok {
		return nil
	}
	o, ok := v.ownNow(address, t)
	if !ok || o.Due == 0 {
		return nil
	}
	_, domain := dearpost.SplitAddress(address)
	if v.answered(domain, t) < o.Due {
		return nil
	}
	return &AlarmError{Reason: fmt.Sprintf("the log of %s kept publishing, but every check of its history has failed since %s",
		address, time.Unix(int64(o.FailSince), 0).UTC().Format(time.RFC3339))}
}

// OwnUnverified returns the unverified alarm when the checks of an own
// address have failed for OwnUnverified while the device reached hosts,
// counted as in CheckFailed and CheckStopped (section 16.8). It does not
// depend on the witnesses, so it bounds how long a post office can keep a
// swapped key from the owner whatever answers the witnesses give; nor does
// it say the post office misbehaved: the owner is told that the address's
// keys could not be verified. Nothing is raised while the clock is behind.
func (v *Verifier) OwnUnverified(address string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.st.Own[address]; !ok {
		return nil
	}
	o, ok := v.ownNow(address, uint64(v.now().Unix()))
	if !ok || o.Unverified < uint64(OwnUnverified/time.Second) {
		return nil
	}
	e := &UnverifiedError{Address: address, For: time.Duration(o.Unverified) * time.Second}
	if o.OK != 0 {
		e.Since = time.Unix(int64(o.OK), 0).UTC()
	}
	return e
}

// UnverifiedError is the unverified alarm of an own address (section
// 16.8): its checks have failed for OwnUnverified or longer while the
// device reached hosts. The app tells the owner that the keys of the
// address could not be verified for 3 weeks. It is not evidence that the
// post office misbehaved.
type UnverifiedError struct {
	Address string
	// Since is when a check last passed, zero if none has.
	Since time.Time
	// For is how long the checks have failed, counted as in OwnUnverified.
	For time.Duration
}

func (e *UnverifiedError) Error() string {
	s := fmt.Sprintf("kt: the keys of %s could not be verified for %d days", e.Address, int(e.For/(24*time.Hour)))
	if !e.Since.IsZero() {
		s += ": no check of its history has passed since " + e.Since.Format(time.RFC3339)
	}
	return s
}

// Unchecked returns how long ago a check of an own address last passed,
// or, if none has, how long ago the device began to watch the address,
// once that is UncheckedNotice or more; 0 before, and 0 while the clock
// is behind (ownNow). It only reads: call WatchOwn first, as
// client.Unchecked does, so that a watch time a clock that ran ahead left
// in the future is brought back and the notice comes UncheckedNotice
// after it. A passed check cannot leave a time far ahead: it needs a head
// fresh by the device clock (MaxHeadAge). Checks that do not run, or keep
// failing without an alarm, leave the owner unprotected: the app tells
// the owner quietly, "Your post office hasn't been checked for N days",
// with the mail at the delivery hour and on the address screen. It is not
// an alarm and not a push (section 16.8).
func (v *Verifier) Unchecked(address string) time.Duration {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := uint64(v.now().Unix())
	if _, ok := v.st.Own[address]; !ok {
		return 0
	}
	o, ok := v.ownNow(address, t)
	if !ok {
		return 0
	}
	since := o.OK
	if since == 0 {
		since = o.Watched
	}
	if since == 0 || since >= t {
		return 0
	}
	if d := time.Duration(t-since) * time.Second; d >= UncheckedNotice {
		return d
	}
	return 0
}
