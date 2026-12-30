package kt

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Errors of lookup verification.
var (
	ErrNoProof     = errors.New("kt: answer has no key transparency proof")
	ErrInvalid     = errors.New("kt: invalid key transparency proof")
	ErrPinMismatch = errors.New("kt: domain key or log differs from the remembered one")
	ErrStaleHead   = errors.New("kt: head is older than one already seen")
	// ErrKeyWaits means the post office shows a new domain key that
	// nothing vouches for yet (section 5.1). The client takes it by itself
	// once the domain has shown it for dearpost.KeyChangeWait: until then
	// it waits and tries again, as for a post office that is down.
	ErrKeyWaits = errors.New("kt: the domain has a new key that nothing vouches for yet")
)

// ErrWentBack is ErrInvalid for an answer of a lower version than one the
// client verified before (PROTOCOL.md, section 16.7, step 8).
var ErrWentBack = fmt.Errorf("%w: the post office went back", ErrInvalid)

// AlarmError reports misbehaviour of a log. Evidence, when present, is
// self-contained: anyone can check it with VerifyEvidence (section 16.11).
type AlarmError struct {
	Reason   string
	Evidence *dearpost.KTEvidence
}

func (e *AlarmError) Error() string { return "kt: alarm: " + e.Reason }

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Pin is what a client remembers about a domain with key transparency.
type Pin struct {
	DomainKey dearpost.HybridPublicKey `cbor:"domain_key"`
	Log       string                   `cbor:"log"`
	VRFKey    []byte                   `cbor:"vrf_key"`
	Gen       uint64                   `cbor:"gen"`
}

// id names the log of a pin in the client's state. A descriptor may claim
// any log name, so the state goes by the key that signs the log, too: a
// post office that names its log after another one changes nothing about
// what the client knows of the other.
func (p Pin) id() string { return logID(p.Log, p.DomainKey.Fingerprint()) }

func logID(log string, key []byte) string { return log + "#" + hex.EncodeToString(key) }

// Anchor is the last version of an address that a client has verified,
// with the log's signed statement that proved it (section 16.7).
type Anchor struct {
	Version    uint64 `cbor:"version"`
	History    []byte `cbor:"history"`
	RecordHash []byte `cbor:"record_hash"`
	Log        string `cbor:"log"`
	// Key is the fingerprint of the domain key the log was signed with.
	// What was verified under a key the domain no longer has counts as of
	// an older generation of the log, whatever its number (section 16.12).
	Key   []byte `cbor:"key"`
	Gen   uint64 `cbor:"gen"`
	Index []byte `cbor:"index"`
	// Epoch is the epoch in which the version entered the tree, or the
	// promised one while Promise is set.
	Epoch uint64 `cbor:"epoch"`
	// The statement: the leaf (or empty position) at Index in the head of
	// epoch HeadEpoch, which State.Signed keeps, and while the version
	// waits for the tree the versions after the leaf with the promise.
	HeadEpoch uint64                   `cbor:"head_epoch"`
	Path      *dearpost.KTPath         `cbor:"path,omitempty"`
	Leaf      *dearpost.KTLeaf         `cbor:"leaf,omitempty"`
	Ahead     []dearpost.KTStep        `cbor:"ahead,omitempty"`
	Promise   *dearpost.PendingBinding `cbor:"promise,omitempty"`
	Learned   uint64                   `cbor:"learned"` // Unix time when this version was first verified
	// First is the Unix time when the client first verified any version
	// of the address, kept across versions and generations.
	First uint64 `cbor:"first,omitempty"`
	// Identity is the fingerprint of the identity key that signed the
	// record letters are sealed by, and Devices its devices, to notice a
	// later record that gives a device id to another device (section 6.4).
	Identity []byte               `cbor:"identity,omitempty"`
	Devices  []dearpost.DeviceRef `cbor:"devices,omitempty"`
	// Relinked and Replaced say that an answer had Verified.Relinked or
	// ChangedDevices and the person has not confirmed the address since
	// (Confirm).
	Relinked bool `cbor:"relinked,omitempty"`
	Replaced bool `cbor:"replaced,omitempty"`
}

// OwnState is what a device keeps about checks of its own address
// (section 16.8).
type OwnState struct {
	OK      uint64          `cbor:"ok"` // Unix time of the last successful check
	Unknown []UnknownDevice `cbor:"unknown,omitempty"`
	// Watched is the Unix time this device began to watch the address:
	// until a check passes, Unchecked counts from it.
	Watched uint64 `cbor:"watched,omitempty"`
	// Tried is the Unix time of the last counted check, passed or failed.
	Tried uint64 `cbor:"tried,omitempty"`
	// FailSince is the Unix time of the first failed check of the current
	// run of failing checks, 0 while the last check passed.
	FailSince uint64 `cbor:"fail_since,omitempty"`
	// Run is the length of the current run in seconds: each failed check
	// after the first adds the time since Tried, at most RunBreak.
	Run uint64 `cbor:"run,omitempty"`
	// Due is the Unix time at which Run reached OwnCheckOverdue, 0 before:
	// a head the log signed at Due or later shows that the log kept
	// publishing through the run.
	Due uint64 `cbor:"due,omitempty"`
	// Check is what the last successful history check verified. Only
	// VerifyHistory moves it: lookups of the own address move the anchor,
	// never the point the next history check starts from.
	Check *OwnCheckpoint `cbor:"check,omitempty"`
	// Uploads are versions this device uploaded itself and verified, which
	// no history check has passed yet: they are checked like any other
	// version but not reported back.
	Uploads []OwnUpload `cbor:"uploads,omitempty"`
	// Restored is set when a new generation of the log holds an older
	// version of the address than this device had verified, until the
	// device uploads its record again (Verifier.Restored).
	Restored *Restored `cbor:"restored,omitempty"`
	// WitnessNext is, by witness, the earliest Unix time this device asks
	// that witness of its log again whether the log keeps publishing
	// (section 16.8): set when the witness answered.
	WitnessNext map[string]uint64 `cbor:"witness_next,omitempty"`
	// Reached is the Unix time of the last failed check since the last
	// passed one that reached a host, counted or stopped (CheckFailed,
	// CheckStopped); 0 while the last check passed.
	Reached uint64 `cbor:"reached,omitempty"`
	// Unverified is how long, in seconds, the checks have failed since
	// the last passed one while they reached hosts: each such check after
	// the first adds the time since Reached, at most UnverifiedBreak.
	Unverified uint64 `cbor:"unverified,omitempty"`
}

// OwnCheckpoint is the version of an own address that the last history
// check ended at.
type OwnCheckpoint struct {
	Log     string                 `cbor:"log"`
	Key     []byte                 `cbor:"key"` // as in Anchor
	Gen     uint64                 `cbor:"gen"`
	Version uint64                 `cbor:"version"`
	History []byte                 `cbor:"history"`
	Record  dearpost.AddressRecord `cbor:"record"`
	// Seen is the Unix time of the last check that found Version current:
	// the post office keeps it for HistoryWindow after it is superseded.
	Seen uint64 `cbor:"seen"`
}

// OwnUpload is a version a device uploaded, by its record hash.
type OwnUpload struct {
	Version    uint64 `cbor:"version"`
	RecordHash []byte `cbor:"record_hash"`
}

// Restored is what a device keeps when the post office restored its
// address to an older version (section 16.12).
type Restored struct {
	Version uint64                 `cbor:"version"` // the version the log restored
	Record  dearpost.AddressRecord `cbor:"record"`  // the newest record the device had verified
}

// maxOwnUploads bounds the uploads a device remembers per address: more
// than the versions that can wait for the tree at once.
const maxOwnUploads = 4 * MaxPendingVersions

// UnknownDevice is a device added to the owner's address that the owner's
// devices did not know when it was seen; it becomes an alarm unless they
// learn it within DeviceGrace.
type UnknownDevice struct {
	DeviceID []byte               `cbor:"device_id"`
	Version  uint64               `cbor:"version"`
	Epoch    uint64               `cbor:"epoch"`
	Seen     uint64               `cbor:"seen"`
	Evidence *dearpost.KTEvidence `cbor:"evidence,omitempty"`
}

// maxUnknownDevices bounds the devices waiting for the grace period per
// address; beyond it they raise alarms at once.
const maxUnknownDevices = 64

// State is everything a client keeps for key transparency. It is plain
// data so that apps can store it; see Verifier.Export and Import.
type State struct {
	Pins map[string]Pin `cbor:"pins"` // by domain
	// Waiting keeps, by domain, a new domain key that nothing vouches for
	// yet (section 5.1).
	Waiting map[string]dearpost.WaitingKey `cbor:"waiting,omitempty"`
	// The maps by log go by its name and its domain key (Pin.id). Heads is
	// missing a log after a change of its key until the client verifies a
	// head signed with the new one; Tops is not.
	Heads   map[string]dearpost.SeenHead `cbor:"heads"`   // latest verified head, by log
	Tops    map[string]dearpost.TreeHead `cbor:"tops"`    // content of that head, by log
	Anchors map[string]Anchor            `cbor:"anchors"` // by address
	// Signed keeps the heads anchors refer to, without cosignatures, by
	// log, generation and epoch.
	Signed map[string]dearpost.SignedHead `cbor:"signed"`
	// Descriptors binds each log to its domain key, for evidence.
	Descriptors map[string]dearpost.OfficeDescriptor `cbor:"descriptors"` // by log
	Own         map[string]OwnState                  `cbor:"own"`         // by own address
	Answered    map[string]uint64                    `cbor:"answered"`    // by domain: last answer of its post office
	// Newer keeps, by log, a verified head of a newer generation than the
	// client's, until the client reaches that generation (section 16.10).
	Newer map[string]dearpost.SeenHead `cbor:"newer"`
	// HeadTimes keeps, by log of an own address, the time of the newest
	// head the log signed that the device verified. Real time is past it,
	// less MaxHeadFuture, whatever the device clock says: a clock behind it
	// is wrong (section 16.8).
	HeadTimes map[string]uint64 `cbor:"head_times,omitempty"`
	// Format is the version of this state's layout, 0 for states saved
	// before it was kept; Import brings older states up to stateFormat.
	Format uint64 `cbor:"format,omitempty"`
}

// stateFormat is the layout of State this code writes: 1 keeps the length
// of a run of failed checks (OwnState.Run and Due) and when the device
// began to watch each own address (OwnState.Watched).
const stateFormat = 1

// migrate brings a state saved in an older layout up to stateFormat. A
// run of failed checks saved before runs kept their length had no gap
// longer than RunBreak in it, since such a gap started a new run: its
// length is the time from its first failed check to its last. The device
// watched an address at least since the first check it recorded.
func (st *State) migrate() {
	if st.Format >= stateFormat {
		return
	}
	need := uint64(OwnCheckOverdue / time.Second)
	for address, o := range st.Own {
		if o.FailSince != 0 && o.Run == 0 && o.Due == 0 && o.Tried > o.FailSince {
			o.Run = o.Tried - o.FailSince
			if o.Run >= need {
				o.Due = o.FailSince + need
			}
		}
		if o.Watched == 0 {
			for _, t := range []uint64{o.OK, o.FailSince, o.Tried} {
				if t != 0 && (o.Watched == 0 || t < o.Watched) {
					o.Watched = t
				}
			}
		}
		st.Own[address] = o
	}
	st.Format = stateFormat
}

func (st *State) init() {
	if st.Pins == nil {
		st.Pins = map[string]Pin{}
	}
	if st.Waiting == nil {
		st.Waiting = map[string]dearpost.WaitingKey{}
	}
	if st.Heads == nil {
		st.Heads = map[string]dearpost.SeenHead{}
	}
	if st.Tops == nil {
		st.Tops = map[string]dearpost.TreeHead{}
	}
	if st.Anchors == nil {
		st.Anchors = map[string]Anchor{}
	}
	if st.Signed == nil {
		st.Signed = map[string]dearpost.SignedHead{}
	}
	if st.Descriptors == nil {
		st.Descriptors = map[string]dearpost.OfficeDescriptor{}
	}
	if st.Own == nil {
		st.Own = map[string]OwnState{}
	}
	if st.Answered == nil {
		st.Answered = map[string]uint64{}
	}
	if st.HeadTimes == nil {
		st.HeadTimes = map[string]uint64{}
	}
	if st.Newer == nil {
		st.Newer = map[string]dearpost.SeenHead{}
	}
}

// signedHead names the head that anchor a refers to.
func (a Anchor) signedHead() string {
	return logID(a.Log, a.Key) + "/" + strconv.FormatUint(a.Gen, 10) + "/" + strconv.FormatUint(a.HeadEpoch, 10)
}

// Policy is what a client requires of a domain besides a proof, which it
// requires of every domain from the first answer on (section 16.7).
type Policy struct {
	// DomainKeyFingerprint, when set, is the fingerprint the domain key
	// must have: the directory lists the domain. Without it the key is
	// trusted on first use.
	DomainKeyFingerprint []byte
	Witnesses            WitnessPolicy
}

// Verifier checks key transparency answers for one client and keeps its
// state. It is safe for concurrent use.
type Verifier struct {
	// Policy returns what is required of a domain; nil means no witnesses
	// and every domain key trusted on first use.
	Policy func(domain string) Policy
	// Now returns the current time; nil means time.Now.
	Now func() time.Time

	mu sync.Mutex
	st State
}

// NewVerifier returns a verifier with empty state.
func NewVerifier() *Verifier {
	v := &Verifier{}
	v.st.init()
	v.st.Format = stateFormat
	return v
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) policy(domain string) Policy {
	if v.Policy != nil {
		return v.Policy(domain)
	}
	return Policy{}
}

// Export returns the state as CBOR.
func (v *Verifier) Export() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return dearpost.Marshal(v.st)
}

// Import replaces the state with one returned by Export.
func (v *Verifier) Import(data []byte) error {
	var st State
	if err := dearpost.Unmarshal(data, &st); err != nil {
		return err
	}
	st.init()
	st.migrate()
	v.mu.Lock()
	v.st = st
	v.mu.Unlock()
	return nil
}

// Anchor returns the last verified version of an address.
func (v *Verifier) Anchor(address string) (Anchor, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a, ok := v.st.Anchors[address]
	return a, ok
}

// KnowsDomain reports whether the client knows a domain to have a post
// office: it verified an answer from it, or the directory lists it. Such a
// domain does not lose its post office by an unproven answer (section 5.2).
func (v *Verifier) KnowsDomain(domain string) bool {
	v.mu.Lock()
	_, ok := v.st.Pins[domain]
	v.mu.Unlock()
	return ok || v.policy(domain).DomainKeyFingerprint != nil
}

// Since returns the kt_since value to send for an address, or 0.
func (v *Verifier) Since(address string) uint64 {
	a, _ := v.Anchor(address)
	return a.Version
}

// TrustedKey returns the domain key pinned for a log, to check evidence
// with VerifyEvidence.
func (v *Verifier) TrustedKey(log string) (dearpost.HybridPublicKey, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, _, ok := v.pinOfLog(log, nil)
	return p.DomainKey, ok
}

// rekey moves what the client knows of a log to the new domain key of its
// post office, which the old key signed: the log goes on. What only the old
// key signed is dropped, since evidence is checked with one key (section
// 16.11): the signature of the latest head, whose content Tops keeps, the
// head of a newer generation and the statements of the anchors. Their
// versions and histories stay, so the log still cannot go back on them. The
// caller holds v.mu.
func (v *Verifier) rekey(old Pin, d dearpost.OfficeDescriptor) {
	next := old
	next.DomainKey = d.DomainKey
	from, to := old.id(), next.id()
	oldKey, newKey := old.DomainKey.Fingerprint(), d.DomainKey.Fingerprint()
	for domain, p := range v.st.Pins {
		if p.Log == old.Log && p.DomainKey.Equal(old.DomainKey) {
			p.DomainKey = d.DomainKey
			v.st.Pins[domain] = p
			delete(v.st.Waiting, domain)
		}
	}
	if top, ok := v.st.Tops[from]; ok {
		v.st.Tops[to] = top
	}
	if t, ok := v.st.HeadTimes[from]; ok {
		v.st.HeadTimes[to] = t
	}
	v.dropLog(from)
	for address, a := range v.st.Anchors {
		if a.Log == old.Log && bytes.Equal(a.Key, oldKey) {
			a.Key = newKey
			a.Path, a.Leaf, a.Ahead, a.Promise = nil, nil, nil, nil
			v.st.Anchors[address] = a
		}
	}
	for address, o := range v.st.Own {
		if c := o.Check; c != nil && c.Log == old.Log && bytes.Equal(c.Key, oldKey) {
			moved := *c
			moved.Key = newKey
			o.Check = &moved
			v.st.Own[address] = o
		}
	}
	v.collectSigned()
}

// dropLog forgets a log no domain has any more. The caller holds v.mu.
func (v *Verifier) dropLog(id string) {
	for _, p := range v.st.Pins {
		if p.id() == id {
			return
		}
	}
	delete(v.st.Heads, id)
	delete(v.st.Tops, id)
	delete(v.st.Descriptors, id)
	delete(v.st.Newer, id)
	delete(v.st.HeadTimes, id)
}

// pin remembers the domain key and log of a domain. The caller holds v.mu
// and has verified a head of the log.
func (v *Verifier) pin(domain string, p Pin, d dearpost.OfficeDescriptor) {
	old, ok := v.st.Pins[domain]
	v.st.Pins[domain] = p
	v.st.Descriptors[p.id()] = d
	delete(v.st.Waiting, domain)
	if !ok || old.id() == p.id() {
		return
	}
	if !old.DomainKey.Equal(p.DomainKey) {
		// While the key waited no check could pass: that was an outage,
		// nothing the post office hid.
		for address, o := range v.st.Own {
			if _, d := dearpost.SplitAddress(address); d == domain {
				o.FailSince, o.Run, o.Due = 0, 0, 0
				v.st.Own[address] = o
			}
		}
	}
	v.dropLog(old.id())
}

// Verified is a checked answer.
type Verified struct {
	Index   Index
	Head    dearpost.SignedHead
	Leaf    *Leaf // the leaf in the head's tree, if any
	Version uint64
	History Hash                     // of Version
	Pending *dearpost.PendingBinding // when Version is not in the tree yet
	// Relinked is set when the log started a new generation since the
	// client's last verified version of the address and the answer does
	// not continue it (a lower version, or another record at the same
	// version), or, for an address not the client's own, the generation
	// started less than NewContactGap after the client first verified the
	// address: the old generation may have shown the client a key its
	// owner never checked, and its owner can no longer check it. The app
	// treats it like a key change (section 16.12).
	Relinked bool
	// ChangedDevices lists the device ids that stand for another device in
	// the record than in the version the client verified before, or that
	// it lost, under the same identity key (section 6.4). No device of the
	// owner makes such a record: the app treats it like a key change.
	ChangedDevices [][]byte
}

// SeenHeads returns the latest verified heads of the given logs, for a
// letter (section 16.10). Unknown logs are skipped.
func (v *Verifier) SeenHeads(logs ...string) []dearpost.SeenHead {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []dearpost.SeenHead
	done := map[string]bool{}
	for _, l := range logs {
		p, _, ok := v.pinOfLog(l, nil)
		if !ok || done[l] || len(out) >= dearpost.MaxSeenHeads {
			continue
		}
		if h, ok := v.st.Heads[p.id()]; ok {
			out = append(out, h)
			done[l] = true
		}
	}
	return out
}

// Descriptor returns the descriptor of a domain from the newest answer of
// its post office that the verifier accepted: its domain key is the one
// pinned for the domain.
func (v *Verifier) Descriptor(domain string) (dearpost.OfficeDescriptor, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, ok := v.st.Pins[domain]
	if !ok {
		return dearpost.OfficeDescriptor{}, false
	}
	d, ok := v.st.Descriptors[p.id()]
	return d, ok && d.Domain == domain
}

// LogOf returns the log name pinned for a domain.
func (v *Verifier) LogOf(domain string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, ok := v.st.Pins[domain]
	return p.Log, ok
}

// DuePromises returns the addresses whose promised epoch should be
// published by now, judged by the newest head of the log and the epoch
// length, with a few minutes for closing. The client checks each with a
// lookup that sends kt_since, whether or not it sends a letter (section
// 16.6).
func (v *Verifier) DuePromises() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	var out []string
	for addr, a := range v.st.Anchors {
		if a.Promise == nil {
			continue
		}
		top, ok := v.st.Tops[logID(a.Log, a.Key)]
		if !ok || top.Gen != a.Gen {
			continue
		}
		due := time.Unix(int64(top.Time), 0).Add(PromiseCheckDelay)
		if a.Promise.Epoch > top.Epoch {
			due = due.Add(time.Duration(a.Promise.Epoch-top.Epoch) * EpochLength)
		}
		if !now.Before(due) {
			out = append(out, addr)
		}
	}
	sort.Strings(out)
	return out
}

// PromiseCheckDelay is how long after the expected close of a promised
// epoch a client checks the promise.
const PromiseCheckDelay = 10 * time.Minute

// VerifyLookup checks the answer to a lookup or prekey claim of address:
// the record and its proof (section 16.7). With a nil record it checks the
// proof that the address does not exist. An answer without a proof is
// ErrNoProof, whatever the client knows of the domain: every post office
// keeps a log, and a record without a proof could be made up by any post
// office on the way.
func (v *Verifier) VerifyLookup(address string, rec *dearpost.AddressRecord, p *dearpost.KTProof) (*Verified, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	res, commit, err := v.checkLookup(address, rec, p, v.st.Anchors[address].Version, nil)
	if err == nil && commit != nil {
		commit()
	}
	return res, err
}

// Unconfirmed reports why the record of an address may not be used before
// the person confirms it (sections 6.4 and 16.12): relinked as
// Verified.Relinked, replaced as Verified.ChangedDevices, of any answer
// since Confirm. An answer says so only once.
func (v *Verifier) Unconfirmed(address string) (relinked, replaced bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a := v.st.Anchors[address]
	return a.Relinked, a.Replaced
}

// Confirm keeps that the person confirmed the address.
func (v *Verifier) Confirm(address string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if a, ok := v.st.Anchors[address]; ok {
		a.Relinked, a.Replaced = false, false
		v.st.Anchors[address] = a
	}
}

// checkLookup verifies an answer to a request that sent since as the
// version the client knows, and returns a function that remembers it. hist
// is the history answer the lookup came in, if it came in one. The caller
// holds v.mu.
func (v *Verifier) checkLookup(address string, rec *dearpost.AddressRecord, p *dearpost.KTProof, since uint64, hist *dearpost.KTHistoryResponse) (*Verified, func(), error) {
	_, domain := dearpost.SplitAddress(address)
	now := v.now()
	pol := v.policy(domain)
	if p == nil {
		return nil, nil, ErrNoProof
	}
	pin, head, err := v.checkHead(domain, p.Descriptor, p.Head, pol, now)
	if err != nil {
		return nil, nil, err
	}
	res, err := proveLeaf(address, pin, head, p)
	if err != nil {
		return nil, nil, err
	}
	a, known := v.st.Anchors[address]
	sameGen := known && a.Gen == head.Head.Gen && logID(a.Log, a.Key) == pin.id()
	back := p.Back
	switch {
	case back == nil:
	case known && !sameGen:
		// The client sent the version it knew in an older generation; steps
		// from that number in the new one connect nothing it knows.
		back = nil
	case back.Version != since:
		return nil, nil, invalid("steps back from a version the client did not send")
	}
	// What this answer states, and what the client verified before.
	cur := &dearpost.KTStatement{Head: bare(head), Path: &p.Path, Leaf: p.Leaf, Steps: back}
	var prior *dearpost.KTStatement
	if sameGen {
		prior = v.anchorStatement(a)
	}
	// Steps 6 and 8 start with what the log signed: a contradiction with
	// the anchor is an alarm whatever the rest of the answer says.
	curFacts, err := v.contradiction(res.Index, pin, p.Descriptor, prior, cur, a.Promise != nil)
	if err != nil {
		return nil, nil, err
	}
	if err := checkRecord(address, rec, pin, p, res); err != nil {
		return nil, nil, err
	}
	if res.Pending != nil {
		cur.Ahead = append(append([]dearpost.KTStep(nil), p.Ahead...), dearpost.KTStep{Epoch: res.Pending.Epoch, RecordHash: recordHashOf(rec)})
		cur.Promise = res.Pending
		if curFacts, err = v.contradiction(res.Index, pin, p.Descriptor, prior, cur, a.Promise != nil); err != nil {
			return nil, nil, err
		}
	}
	switch {
	case sameGen:
		if err := checkContinuity(a, rec, res, curFacts, hist, now); err != nil {
			return nil, nil, err
		}
	case known && rec != nil:
		rh := RecordHash(*rec)
		_, own := v.st.Own[address]
		res.Relinked = rec.Version < a.Version || (rec.Version == a.Version && !bytes.Equal(rh[:], a.RecordHash)) ||
			(!own && newContact(a, p.Descriptor.KTStart))
	}
	if known && rec != nil {
		res.ChangedDevices = changedDevices(a, rec, sameGen, now)
	}
	return res, func() { v.accept(address, domain, rec, pin, p, res, cur, a, known) }, nil
}

// sealedBy returns the record whose devices letters are sealed to: while
// a rebind is on hold, the one it replaces (section 6.4).
func sealedBy(rec *dearpost.AddressRecord, now time.Time) *dearpost.AddressRecord {
	if rec.RebindPending(now) {
		return &rec.Rebind.Previous
	}
	return rec
}

// changedDevices returns the device ids of the version the client verified
// before that rec breaks the rules of section 6.4 for: given to another
// device, lost or back from "revoked". After a new generation of the log
// the record may be older than what the client knew, so only an id with
// another device counts.
func changedDevices(a Anchor, rec *dearpost.AddressRecord, sameGen bool, now time.Time) [][]byte {
	r := sealedBy(rec, now)
	if len(a.Identity) == 0 || !bytes.Equal(a.Identity, r.IdentityKey.Fingerprint()) {
		return nil // another identity key is a change of its own
	}
	ids := r.ChangedDevices(a.Devices)
	if sameGen {
		for _, id := range r.LostDevices(a.Devices) {
			if !containsID(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func recordHashOf(rec *dearpost.AddressRecord) []byte {
	h := RecordHash(*rec)
	return h[:]
}

// newContact reports whether a generation that started at start began
// less than NewContactGap after the client first verified the address of
// anchor a.
func newContact(a Anchor, start uint64) bool {
	first := a.First
	if first == 0 {
		first = a.Learned
	}
	return start < first || start-first < uint64(NewContactGap/time.Second)
}

// bare returns a signed head without cosignatures, as kept in statements.
func bare(h dearpost.SignedHead) *dearpost.SignedHead {
	return &dearpost.SignedHead{Head: h.Head, Sig: h.Sig, Cosigs: []dearpost.Cosignature{}}
}

// anchorStatement rebuilds the statement of an anchor, or nil if the state
// does not hold one.
func (v *Verifier) anchorStatement(a Anchor) *dearpost.KTStatement {
	st := &dearpost.KTStatement{Leaf: a.Leaf, Ahead: a.Ahead, Promise: a.Promise}
	if a.Path != nil {
		if h, ok := v.st.Signed[a.signedHead()]; ok {
			hh := h
			st.Head, st.Path = &hh, a.Path
		}
	}
	if st.Head == nil {
		st.Leaf = nil
		st.Ahead = nil
		if st.Promise == nil {
			return nil
		}
	}
	return st
}

// contradiction checks the statement of an answer, alone and against the
// statement of the anchor, and returns what the answer states. A
// contradiction is an alarm with evidence.
func (v *Verifier) contradiction(idx Index, pin Pin, d dearpost.OfficeDescriptor, prior, cur *dearpost.KTStatement, promised bool) (*facts, error) {
	curFacts := newFacts()
	if _, err := curFacts.add(cur, idx, pin.DomainKey, pin.Log); err != nil {
		return nil, invalid("%v", err)
	}
	ev := &dearpost.KTEvidence{Kind: dearpost.EvidenceRewrittenHistory, Descriptor: d, Index: clone(idx[:]), First: cur}
	reason := ""
	if curFacts.clash != "" {
		reason = curFacts.clash
	} else if prior != nil {
		all := newFacts()
		if _, err := all.add(prior, idx, pin.DomainKey, pin.Log); err == nil {
			all.add(cur, idx, pin.DomainKey, pin.Log)
			if all.clash != "" {
				reason = all.clash
				ev.First, ev.Second = prior, cur
				if promised {
					ev.Kind = dearpost.EvidenceBrokenPromise
				}
			}
		}
	}
	if reason == "" {
		return curFacts, nil
	}
	// Raise the alarm only on evidence anyone can check.
	if err := VerifyEvidence(*ev, pin.DomainKey); err != nil {
		return nil, invalid("%s", reason)
	}
	return nil, &AlarmError{Reason: "the log contradicts what it signed: " + reason, Evidence: ev}
}

func (v *Verifier) accept(address, domain string, rec *dearpost.AddressRecord, pin Pin, p *dearpost.KTProof, res *Verified, cur *dearpost.KTStatement, a Anchor, known bool) {
	now := v.now()
	head := res.Head
	v.pin(domain, pin, p.Descriptor)
	v.noteHead(pin.id(), head)
	v.answeredBy(pin.id(), now)
	if rec != nil {
		next := Anchor{
			Version: res.Version, History: clone(res.History[:]), RecordHash: recordHashOf(rec),
			Log: pin.Log, Key: pin.DomainKey.Fingerprint(), Gen: head.Head.Gen, Index: clone(res.Index[:]), Learned: uint64(now.Unix()),
			HeadEpoch: head.Head.Epoch, Path: cur.Path, Leaf: cur.Leaf, Ahead: cur.Ahead, Promise: cur.Promise,
		}
		if known && a.Gen == next.Gen && bytes.Equal(a.Key, next.Key) && a.Version == res.Version && bytes.Equal(a.History, next.History) {
			next.Learned = a.Learned
		}
		next.First = next.Learned
		if known {
			next.First = cmp.Or(a.First, a.Learned)
		}
		if res.Pending != nil {
			next.Epoch = res.Pending.Epoch
		} else {
			next.Epoch = res.Leaf.Epoch
		}
		sealed := sealedBy(rec, now)
		next.Identity, next.Devices = sealed.IdentityKey.Fingerprint(), sealed.DeviceRefs()
		next.Relinked, next.Replaced = a.Relinked || res.Relinked, a.Replaced || len(res.ChangedDevices) > 0
		v.st.Signed[next.signedHead()] = *bare(head)
		v.st.Anchors[address] = next
		v.collectSigned()
	}
}

// noteHead remembers a verified head if it is the newest of its log, named
// by its id (Pin.id), or the first one under a new key.
func (v *Verifier) noteHead(id string, h dearpost.SignedHead) {
	v.sawHead(id, h.Head.Time, true)
	cur, ok := v.st.Tops[id]
	_, signed := v.st.Heads[id]
	if !ok || cur.Gen < h.Head.Gen || (cur.Gen == h.Head.Gen && (cur.Epoch < h.Head.Epoch || cur.Epoch == h.Head.Epoch && !signed)) {
		v.st.Heads[id] = h.Seen()
		v.st.Tops[id] = h.Head
	}
	if n, ok := v.st.Newer[id]; ok && n.Gen <= h.Head.Gen {
		delete(v.st.Newer, id)
	}
}

// collectSigned drops the heads no anchor refers to.
func (v *Verifier) collectSigned() {
	used := map[string]bool{}
	for _, a := range v.st.Anchors {
		if a.Path != nil {
			used[a.signedHead()] = true
		}
	}
	for k := range v.st.Signed {
		if !used[k] {
			delete(v.st.Signed, k)
		}
	}
}

// checkHead runs steps 1 to 3 of section 16.7, with the rules for a new
// generation of the log (section 16.12).
func (v *Verifier) checkHead(domain string, d dearpost.OfficeDescriptor, h dearpost.SignedHead, pol Policy, now time.Time) (Pin, dearpost.SignedHead, error) {
	if err := d.Verify(now); err != nil {
		return Pin{}, h, invalid("descriptor: %v", err)
	}
	if d.Domain != domain || !d.KT || d.KTLog == "" || len(d.VRFKey) != dearpost.KTVRFKeySize {
		return Pin{}, h, invalid("descriptor does not describe key transparency for %s", domain)
	}
	if fp := pol.DomainKeyFingerprint; fp != nil && !bytes.Equal(d.DomainKey.Fingerprint(), fp) && !d.Follows(fp) {
		return Pin{}, h, ErrPinMismatch
	}
	pin := Pin{DomainKey: d.DomainKey, Log: d.KTLog, VRFKey: clone(d.VRFKey), Gen: d.KTGeneration}
	if old, ok := v.st.Pins[domain]; ok && old.Log == pin.Log && d.Follows(old.DomainKey.Fingerprint()) {
		v.rekey(old, d)
	}
	old, ok := v.st.Pins[domain]
	if ok && !old.DomainKey.Equal(pin.DomainKey) {
		// Another post office may answer for the domain now, under a log
		// of another name. A key the directory lists counts at once.
		if pol.DomainKeyFingerprint == nil {
			w := v.st.Waiting[domain]
			taken := w.Look(pin.DomainKey.Fingerprint(), now)
			v.st.Waiting[domain] = w
			if !taken {
				return Pin{}, h, ErrKeyWaits
			}
		}
	} else if ok {
		delete(v.st.Waiting, domain) // the key is the old one again
		if old.Log != pin.Log {
			return Pin{}, h, ErrPinMismatch
		}
		if pin.Gen < old.Gen {
			return Pin{}, h, invalid("descriptor of an older generation of the log")
		}
		if pin.Gen == old.Gen && !bytes.Equal(old.VRFKey, pin.VRFKey) {
			return Pin{}, h, ErrPinMismatch
		}
	}
	if h.Head.Gen != pin.Gen {
		return Pin{}, h, invalid("head of another generation than the descriptor")
	}
	if top, ok := v.st.Tops[pin.id()]; ok {
		switch {
		case top.Gen > pin.Gen:
			return Pin{}, h, invalid("descriptor of an older generation of the log")
		case top.Gen < pin.Gen && d.KTStart < top.Time:
			seen, signed := v.st.Heads[pin.id()]
			if !signed {
				return Pin{}, h, invalid("the log started a generation before a head the client verified")
			}
			return Pin{}, h, &AlarmError{Reason: "the log started a generation before a head the client verified", Evidence: &dearpost.KTEvidence{
				Kind: dearpost.EvidenceBadGeneration, Descriptor: d, A: &seen}}
		case top.Gen < pin.Gen && time.Unix(int64(d.KTStart), 0).After(now.Add(MaxHeadFuture)):
			return Pin{}, h, invalid("generation starts in the future")
		}
	}
	if err := v.checkSignedHead(pin, h, d, pol.Witnesses, now); err != nil {
		return Pin{}, h, err
	}
	return pin, h, nil
}

func (v *Verifier) checkSignedHead(pin Pin, h dearpost.SignedHead, d dearpost.OfficeDescriptor, wp WitnessPolicy, now time.Time) error {
	if h.Head.Log != pin.Log || !bytes.Equal(h.Head.VRFKey, pin.VRFKey) {
		return invalid("head is for another log or VRF key")
	}
	if err := h.Verify(pin.DomainKey); err != nil {
		return invalid("head: %v", err)
	}
	if err := checkFresh(h.Head, now); err != nil {
		return invalid("%v", err)
	}
	mine := h.Seen()
	if n, ok := v.st.Newer[pin.id()]; ok && n.Gen > mine.Gen && n.Time < mine.Time {
		// A head of a newer generation, from a letter, is earlier than
		// this one: the log runs two generations at once.
		return badGenerationAlarm(d, mine, &n)
	}
	if top, ok := v.st.Tops[pin.id()]; ok && top.Gen == h.Head.Gen {
		switch {
		case top.Epoch == mine.Epoch && (!bytes.Equal(top.Chain(), mine.Chain) || top.Time != mine.Time):
			seen, signed := v.st.Heads[pin.id()]
			if !signed {
				return invalid("another head of an epoch the client has seen")
			}
			return &AlarmError{Reason: "two different heads of one epoch", Evidence: &dearpost.KTEvidence{
				Kind: dearpost.EvidenceSplitView, Descriptor: d, A: &seen, B: &mine}}
		case top.Epoch > mine.Epoch:
			return ErrStaleHead
		}
	}
	if err := wp.CheckCosigs(h); err != nil {
		return err
	}
	return checkPresentCosigs(wp, h)
}

// checkPresentCosigs rejects a head that carries an invalid cosignature of
// a witness the client knows (section 16.9: checked when present).
func checkPresentCosigs(wp WitnessPolicy, h dearpost.SignedHead) error {
	cp := h.Head.Checkpoint()
	for _, c := range h.Cosigs {
		if key, ok := wp.Keys[c.Witness]; ok {
			if err := c.Verify(key, cp); err != nil {
				return invalid("cosignature of %s does not verify", c.Witness)
			}
		}
	}
	return nil
}

// proveLeaf runs steps 4 and 5 of section 16.7.
func proveLeaf(address string, pin Pin, h dearpost.SignedHead, p *dearpost.KTProof) (*Verified, error) {
	idx, err := VerifyIndex(pin.VRFKey, address, p.VRFProof)
	if err != nil {
		return nil, invalid("VRF proof: %v", err)
	}
	res := &Verified{Index: idx, Head: h}
	value := zero
	if p.Leaf != nil {
		l, err := LeafFromWire(p.Leaf)
		if err != nil {
			return nil, invalid("%v", err)
		}
		if l.Epoch > h.Head.Epoch {
			return nil, invalid("leaf from a later epoch than the head")
		}
		if l.Prev == zero && l.Version != 1 && l.Epoch != 0 {
			return nil, invalid("a first leaf above version 1 outside epoch 0")
		}
		res.Leaf = &l
		value = l.Hash(idx)
	}
	root, err := PathRoot(idx, value, p.Path)
	if err != nil {
		return nil, invalid("%v", err)
	}
	if !bytes.Equal(root[:], h.Head.Root) {
		return nil, invalid("path does not lead to the head's root")
	}
	return res, nil
}

// checkRecord runs step 7 of section 16.7 and completes res.
func checkRecord(address string, rec *dearpost.AddressRecord, pin Pin, p *dearpost.KTProof, res *Verified) error {
	h := res.Head
	idx := res.Index
	if rec == nil {
		if p.Leaf != nil || p.Pending != nil || len(p.Ahead) > 0 || p.Back != nil {
			return invalid("an absent address with a leaf or versions")
		}
		return nil
	}
	if rec.Address != address {
		return invalid("record is for another address")
	}
	var l uint64
	var lh Hash
	if res.Leaf != nil {
		l, lh = res.Leaf.Version, res.Leaf.History()
	}
	r := rec.Version
	rh := RecordHash(*rec)
	switch {
	case r < l:
		return invalid("record is older than the tree")
	case r == l:
		if rh != res.Leaf.RecordHash {
			return invalid("record differs from the tree")
		}
		if p.Pending != nil || len(p.Ahead) > 0 {
			return invalid("versions ahead of a record that is in the tree")
		}
		res.Version, res.History = l, lh
		return nil
	}
	// r > l: the record waits for the tree.
	if p.Pending == nil {
		return invalid("record is neither in the tree nor promised")
	}
	pb := *p.Pending
	if err := pb.Verify(pin.DomainKey); err != nil {
		return invalid("pending binding: %v", err)
	}
	if pb.Log != pin.Log || pb.Gen != h.Head.Gen || !bytes.Equal(pb.Index, idx[:]) || pb.Version != r || pb.Epoch <= h.Head.Epoch {
		return invalid("pending binding does not match")
	}
	if pb.Epoch > h.Head.Epoch+MaxPromiseAhead {
		return invalid("promise for epoch %d, more than %d epochs after the head", pb.Epoch, MaxPromiseAhead)
	}
	ahead, err := StepsFromWire(p.Ahead)
	if err != nil {
		return invalid("%v", err)
	}
	first := l + 1
	if res.Leaf == nil {
		// The first leaf enters after epoch 0, so it is version 1
		// (section 16.3).
		if uint64(len(ahead)) != r-1 {
			return invalid("versions ahead do not start at version 1")
		}
		first = 1
	} else if uint64(len(ahead)) != r-l-1 {
		return invalid("versions ahead do not reach the record")
	}
	last := h.Head.Epoch
	for _, s := range ahead {
		if s.Epoch <= last {
			return invalid("versions ahead are not in later epochs")
		}
		last = s.Epoch
	}
	if pb.Epoch <= last {
		return invalid("promised epoch is not after the versions ahead")
	}
	hist := FoldSteps(lh, first, ahead)
	hist = HistoryHash(r, pb.Epoch, rh, hist)
	if !bytes.Equal(hist[:], pb.History) {
		return invalid("versions ahead do not lead to the promise")
	}
	res.Version, res.History, res.Pending = r, hist, &pb
	return nil
}

// checkContinuity runs the parts of steps 6 and 8 of section 16.7 that
// remain once nothing the log signed contradicts the anchor: the answer
// must reach the anchored version. A history answer may show it in its
// versions: the device sent the version of its last check, which says
// nothing about the one it knows from a lookup (section 16.8).
func checkContinuity(a Anchor, rec *dearpost.AddressRecord, res *Verified, cur *facts, hist *dearpost.KTHistoryResponse, now time.Time) error {
	if rec == nil || a.Version > res.Version {
		return fmt.Errorf("%w from version %d", ErrWentBack, a.Version)
	}
	h, ok := cur.history[a.Version]
	if !ok && hist != nil {
		h, ok = foldedAt(hist, a.Version, res.History)
	}
	if ok {
		// What only the previous domain key signed was not compared above,
		// but the log is still held to it (section 16.12).
		if !bytes.Equal(h[:], a.History) {
			return invalid("another history of version %d", a.Version)
		}
		return nil
	}
	if now.Sub(time.Unix(int64(a.Learned), 0)) < HistoryWindow {
		return invalid("versions since %d are missing", a.Version)
	}
	return nil // older than the post office keeps: nothing to check
}

// foldedAt returns the history of a version that the versions of a history
// answer pass through, if they lead to end, the history the log signed for
// the current version.
func foldedAt(resp *dearpost.KTHistoryResponse, version uint64, end Hash) (Hash, bool) {
	h, err := HashFrom(resp.Base)
	if err != nil {
		return zero, false
	}
	at, found := h, version == resp.From
	for i, kv := range resp.Versions {
		n := resp.From + 1 + uint64(i)
		h = HistoryHash(n, kv.Epoch, RecordHash(kv.Record), h)
		if n == version {
			at, found = h, true
		}
	}
	return at, found && h == end
}
