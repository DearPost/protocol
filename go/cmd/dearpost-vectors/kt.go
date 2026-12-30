package main

// Key transparency test vectors (PROTOCOL.md, section 16), written to
// testvectors/kt-v0.1.json by "dearpost-vectors gen-kt". Hashes, VRF
// outputs, tree roots and paths are deterministic and must match exactly;
// signatures contain ML-DSA and are checked by verifying. The lookup cases
// are sequences of answers a client receives in order, each with the time
// at which it arrives and the outcome a client must reach.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
	"github.com/DearPost/protocol/go/vrf"
)

// ----- file format -----

type ktVectors struct {
	Description string          `json:"description"`
	Keys        ktKeys          `json:"keys"`
	VRF         ktVRF           `json:"vrf"`
	Hashes      ktHashes        `json:"hashes"`
	Tree        ktTreeVec       `json:"tree"`
	Signed      ktSigned        `json:"signed"`
	Lookups     []ktCase        `json:"lookups"`
	SplitView   ktSplitView     `json:"split_view"`
	Evidence    []ktEvidence    `json:"evidence"`
	History     []ktHistoryCase `json:"history"`
}

// ktEvidence is evidence a verifier checks against the trusted domain key
// of the log (keys.domain_public), with the result it must reach.
type ktEvidence struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"` // CBOR kt-evidence
	Valid       bool   `json:"valid"`
}

type ktNamedKey struct {
	Name   string `json:"name"`
	Seed   string `json:"seed"`   // 64 bytes
	Public string `json:"public"` // CBOR hybrid public key
}

type ktKeys struct {
	Log             string `json:"log"`
	DomainSeed      string `json:"domain_seed"`      // 64 bytes: Ed25519 seed || ML-DSA-65 seed
	DomainPublic    string `json:"domain_public"`    // CBOR hybrid public key
	VRFSeed         string `json:"vrf_seed"`         // RFC 9381 secret key
	VRFPublic       string `json:"vrf_public"`       // RFC 9381 public key
	Descriptor      string `json:"descriptor"`       // CBOR office descriptor of the log's domain
	Witness         string `json:"witness"`          // witness name (its domain)
	WitnessSeed     string `json:"witness_seed"`     // 64 bytes
	WitnessPublic   string `json:"witness_public"`   // CBOR hybrid public key
	TwinDomainSeed  string `json:"twin_domain_seed"` // another key that claims the same domain
	TwinDescriptor  string `json:"twin_descriptor"`  // CBOR office descriptor signed by the twin key
	DescriptorValid uint64 `json:"descriptor_valid"` // valid_until of both descriptors
	// More witnesses, for the majority rule of section 16.9.
	ExtraWitnesses []ktNamedKey `json:"extra_witnesses"`
}

type ktVRF struct {
	RFC9381 []ktVRFCase   `json:"rfc9381"` // ECVRF-EDWARDS25519-SHA512-TAI, RFC 9381 appendix B.3
	Index   []ktIndexCase `json:"index"`   // DearPost address indexes (section 16.2)
}

type ktVRFCase struct {
	SK    string `json:"sk"`
	PK    string `json:"pk"`
	Alpha string `json:"alpha"`
	Pi    string `json:"pi"`
	Beta  string `json:"beta"`
}

type ktIndexCase struct {
	VRFSeed string `json:"vrf_seed"`
	Address string `json:"address"`
	Alpha   string `json:"alpha"` // "DearPost-v0.1:kt-vrf" || 0x00 || address
	Proof   string `json:"proof"`
	Output  string `json:"output"` // beta, 64 bytes
	Index   string `json:"index"`  // first 32 bytes of beta
}

type ktHashes struct {
	Record  []ktRecordHash  `json:"record"`
	History []ktHistoryHash `json:"history"`
	Leaf    []ktLeafHash    `json:"leaf"`
	Node    []ktNodeHash    `json:"node"`
	Head    []ktHeadHash    `json:"head"`
}

type ktRecordHash struct {
	Record string `json:"record"` // CBOR address record, with its signature
	Hash   string `json:"hash"`
}

type ktHistoryHash struct {
	Version    uint64 `json:"version"`
	Epoch      uint64 `json:"epoch"`
	RecordHash string `json:"record_hash"`
	Prev       string `json:"prev"`
	History    string `json:"history"`
}

type ktLeafHash struct {
	Index   string `json:"index"`
	History string `json:"history"`
	Hash    string `json:"hash"`
}

type ktNodeHash struct {
	Left  string `json:"left"`
	Right string `json:"right"`
	Hash  string `json:"hash"`
}

type ktHeadHash struct {
	Head          string `json:"head"`           // CBOR tree head
	Chain         string `json:"chain"`          // its chain
	Checkpoint    string `json:"checkpoint"`     // CBOR checkpoint
	SignedBytes   string `json:"signed_bytes"`   // what the log signs ("kt-checkpoint")
	CosignedBytes string `json:"cosigned_bytes"` // what the witness signs ("kt-cosignature")
}

type ktTreeVec struct {
	Leaves []ktTreeLeaf  `json:"leaves"`
	Root   string        `json:"root"`
	Proofs []ktTreeProof `json:"proofs"`
	Update ktTreeUpdate  `json:"update"`
	Empty  ktTreeProof   `json:"empty"` // the empty tree: root of 32 zero bytes
}

type ktTreeLeaf struct {
	Index string `json:"index"`
	Leaf  string `json:"leaf"` // CBOR kt-leaf
	Hash  string `json:"hash"` // its value in the tree
}

type ktTreeProof struct {
	Name  string `json:"name"`
	Index string `json:"index"`
	Leaf  string `json:"leaf,omitempty"` // CBOR kt-leaf; absent for an empty position
	Path  string `json:"path"`           // CBOR kt-path
	Root  string `json:"root"`
}

type ktTreeUpdate struct {
	Changes string `json:"changes"` // CBOR array of kt-change, sorted by index
	Path    string `json:"path"`    // CBOR kt-path for all changed indexes
	OldRoot string `json:"old_root"`
	NewRoot string `json:"new_root"`
}

type ktSigned struct {
	Head               string `json:"head"`                 // CBOR signed head of epoch 1 with a cosignature
	HeadSignedBytes    string `json:"head_signed_bytes"`    // what the domain key signs
	CosignedBytes      string `json:"cosigned_bytes"`       // what the witness signs
	Pending            string `json:"pending"`              // CBOR pending binding
	PendingSignedBytes string `json:"pending_signed_bytes"` // what the domain key signs ("kt-pending")
	SeenHead           string `json:"seen_head"`            // CBOR seen head of the signed head
	Steps              string `json:"steps"`                // CBOR kt-steps
	StepsSignedBytes   string `json:"steps_signed_bytes"`   // what the domain key signs ("kt-steps")
	CheckTime          uint64 `json:"check_time"`           // a time at which the descriptors and the head are valid
}

type ktCase struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Policy      *ktPolicy `json:"policy,omitempty"`
	Steps       []ktStep  `json:"steps"`
}

// ktPolicy is what the client requires of the log's domain (section 16.9).
type ktPolicy struct {
	Witnesses map[string]string `json:"witnesses"` // witness name -> CBOR hybrid public key
	Quorum    int               `json:"quorum"`
}

type ktStep struct {
	Now     uint64  `json:"now"`
	Address string  `json:"address"`
	Since   uint64  `json:"kt_since"`
	Record  *string `json:"record"`   // CBOR address record; null for no-such-address
	Proof   *string `json:"kt_proof"` // CBOR kt-proof; null for an answer without one
	Expect  string  `json:"expect"`   // accept, reject or alarm
	Check   int     `json:"check,omitempty"`
	Error   string  `json:"error,omitempty"` // for reject: no-proof, invalid, pin-mismatch, key-waits, stale-head, witnesses; for alarm: the evidence kind
	// ChangedDevices are the device ids that stand for another device than
	// in the version the client verified before, or that the record lost
	// (section 6.4): the client accepts the answer, but asks the person
	// before it uses the record.
	ChangedDevices []string `json:"changed_devices,omitempty"`
	// Relinked: the log started a new generation, or a domain key that
	// nothing vouched for was taken, and the app asks the person to
	// confirm the address before it uses the record (section 16.12).
	Relinked bool `json:"relinked,omitempty"`
}

type ktSplitView struct {
	A        string `json:"a"`        // CBOR seen head
	B        string `json:"b"`        // CBOR seen head of the same epoch, another chain
	Evidence string `json:"evidence"` // CBOR kt-evidence built from them
}

// ktHistoryCase is a device's history checks of its own address
// (section 16.8), from a device that knows nothing.
type ktHistoryCase struct {
	Name         string           `json:"name"`
	Description  string           `json:"description"`
	Owner        string           `json:"owner"`
	Identity     string           `json:"identity"`      // CBOR hybrid public key of the owner
	Self         string           `json:"self"`          // this device's id
	KnownDevices []string         `json:"known_devices"` // device ids the owner's devices know
	Checks       []ktHistoryCheck `json:"checks"`
}

type ktHistoryCheck struct {
	Now      uint64 `json:"now"`
	Upload   string `json:"upload,omitempty"` // CBOR record this device uploaded and verified before the check
	Since    uint64 `json:"since"`            // what the device asks since
	Response string `json:"response"`         // CBOR kt-history-response
	// Expect is "accept", "skipped" (the answer leaves out versions the
	// post office keeps), "restart" (ask again from the start of a new
	// generation) or "key-waits" (a new domain key that nothing vouches
	// for yet); the events come in order either way.
	Expect string       `json:"expect"`
	Events []ktEventVec `json:"events"`
}

type ktEventVec struct {
	Kind     string `json:"kind"`
	Version  uint64 `json:"version"`
	DeviceID string `json:"device_id,omitempty"`
	Evidence string `json:"evidence,omitempty"` // CBOR kt-evidence, for alarms
	// Since and Until bound a generation-gap: the time of the last check
	// in the old generation and the start of the new one.
	Since uint64 `json:"since,omitempty"`
	Until uint64 `json:"until,omitempty"`
}

// ----- helpers -----

func cborHex(v any) string { return hx(dearpost.MustMarshal(v)) }

func strp(s string) *string { return &s }

// ktOutcome classifies the result of a lookup check the way the vectors
// name it.
func ktOutcome(err error) (expect, kind string) {
	var alarm *kt.AlarmError
	switch {
	case err == nil:
		return "accept", ""
	case errors.As(err, &alarm):
		if alarm.Evidence == nil {
			return "alarm", ""
		}
		return "alarm", alarm.Evidence.Kind
	case errors.Is(err, kt.ErrPinMismatch):
		return "reject", "pin-mismatch"
	case errors.Is(err, kt.ErrKeyWaits):
		return "reject", "key-waits"
	case errors.Is(err, kt.ErrStaleHead):
		return "reject", "stale-head"
	case errors.Is(err, kt.ErrWitnesses):
		return "reject", "witnesses"
	case errors.Is(err, kt.ErrNoProof):
		return "reject", "no-proof"
	case errors.Is(err, kt.ErrInvalid):
		return "reject", "invalid"
	default:
		return "reject", "other: " + err.Error()
	}
}

// ktPolicyFunc turns a vector policy into a verifier policy.
func ktPolicyFunc(p *ktPolicy) (func(string) kt.Policy, error) {
	if p == nil {
		return nil, nil
	}
	wp := kt.WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{}, Quorum: p.Quorum}
	for name, k := range p.Witnesses {
		b, err := hex.DecodeString(k)
		if err != nil {
			return nil, err
		}
		var key dearpost.HybridPublicKey
		if err := dearpost.Unmarshal(b, &key); err != nil {
			return nil, err
		}
		wp.Keys[name] = key
	}
	return func(string) kt.Policy { return kt.Policy{Witnesses: wp} }, nil
}

// ktDecodeStep decodes the record and proof of a step.
func ktDecodeStep(s ktStep) (*dearpost.AddressRecord, *dearpost.KTProof, error) {
	var rec *dearpost.AddressRecord
	if s.Record != nil {
		b, err := hex.DecodeString(*s.Record)
		if err != nil {
			return nil, nil, err
		}
		rec = &dearpost.AddressRecord{}
		if err := dearpost.Unmarshal(b, rec); err != nil {
			return nil, nil, err
		}
	}
	if s.Proof == nil {
		return rec, nil, nil
	}
	b, err := hex.DecodeString(*s.Proof)
	if err != nil {
		return nil, nil, err
	}
	var p dearpost.KTProof
	if err := dearpost.Unmarshal(b, &p); err != nil {
		return nil, nil, err
	}
	return rec, &p, nil
}

// ktRunCase replays a case on a fresh verifier and returns an error if any
// step does not end as the case says.
func ktRunCase(c ktCase) error {
	v := kt.NewVerifier()
	pol, err := ktPolicyFunc(c.Policy)
	if err != nil {
		return err
	}
	v.Policy = pol
	for i, s := range c.Steps {
		rec, p, err := ktDecodeStep(s)
		if err != nil {
			return fmt.Errorf("%s step %d: %w", c.Name, i, err)
		}
		now := time.Unix(int64(s.Now), 0)
		v.Now = func() time.Time { return now }
		if got := v.Since(s.Address); got != s.Since {
			return fmt.Errorf("%s step %d: client would send kt_since=%d, case says %d", c.Name, i, got, s.Since)
		}
		res, verr := v.VerifyLookup(s.Address, rec, p)
		expect, kind := ktOutcome(verr)
		if expect != s.Expect || kind != s.Error {
			return fmt.Errorf("%s step %d: got %s %s (%v), want %s %s", c.Name, i, expect, kind, verr, s.Expect, s.Error)
		}
		var changed []string
		if res != nil {
			for _, id := range res.ChangedDevices {
				changed = append(changed, hx(id))
			}
		}
		if !slices.Equal(changed, s.ChangedDevices) {
			return fmt.Errorf("%s step %d: changed devices %v, want %v", c.Name, i, changed, s.ChangedDevices)
		}
		if relinked := res != nil && res.Relinked; relinked != s.Relinked {
			return fmt.Errorf("%s step %d: relinked %v, want %v", c.Name, i, relinked, s.Relinked)
		}
	}
	return nil
}

// ----- a reference log -----

type refVersion struct {
	rec     dearpost.AddressRecord
	epoch   uint64
	history kt.Hash
	promise dearpost.PendingBinding
}

type refLog struct {
	t0    uint64 // when epoch 0 closed
	gen   uint64
	name  string
	key   *dearpost.SigningKey
	vrf   *vrf.PrivateKey
	desc  dearpost.OfficeDescriptor
	store *kt.MemStore
	heads []dearpost.SignedHead
	recs  map[string][]refVersion
	drop  map[string]uint64 // address -> version left out of the tree
}

func newRefLog(name string, key *dearpost.SigningKey, k *vrf.PrivateKey, desc dearpost.OfficeDescriptor) *refLog {
	return newRefLogGen(name, key, k, desc, created, nil)
}

// newRefLogGen starts the generation the descriptor names at time t0, with
// the given records in the tree of epoch 0 (section 16.12).
func newRefLogGen(name string, key *dearpost.SigningKey, k *vrf.PrivateKey, desc dearpost.OfficeDescriptor, t0 uint64, initial []dearpost.AddressRecord) *refLog {
	l := &refLog{t0: t0, gen: desc.KTGeneration, name: name, key: key, vrf: k, desc: desc, store: kt.NewMemStore(), recs: map[string][]refVersion{}, drop: map[string]uint64{}}
	var root kt.Hash
	if len(initial) > 0 {
		var changes []kt.Change
		for _, r := range initial {
			idx, _ := kt.ProveIndex(k, r.Address)
			leaf := kt.Leaf{Version: r.Version, RecordHash: kt.RecordHash(r)}
			must(l.store.PutLeaf(idx, leaf))
			changes = append(changes, kt.Change{Index: idx, New: leaf})
			l.recs[r.Address] = []refVersion{{rec: r, history: leaf.History()}}
		}
		sort.Slice(changes, func(i, j int) bool { return bytes.Compare(changes[i].Index[:], changes[j].Index[:]) < 0 })
		b, err := kt.Build(context.Background(), l.store, 0, changes)
		must(err)
		l.store.PutNodes(0, b.Nodes)
		root = b.NewRoot
	}
	g := dearpost.SignedHead{Head: kt.Genesis(name, desc.KTGeneration, k.Public(), time.Unix(int64(t0), 0), uint64(len(initial)), root), Cosigs: []dearpost.Cosignature{}}
	must(g.Sign(key))
	l.heads = []dearpost.SignedHead{g}
	return l
}

// ktTime is when epoch e closes.
func ktTime(e uint64) uint64 { return created + e*3600 }

func (l *refLog) open() uint64              { return uint64(len(l.heads)) }
func (l *refLog) head() dearpost.SignedHead { return l.heads[len(l.heads)-1] }

func (l *refLog) put(rec dearpost.AddressRecord) {
	vs := l.recs[rec.Address]
	e := l.open()
	var prev kt.Hash
	if n := len(vs); n > 0 {
		e = max(e, vs[n-1].epoch+1)
		prev = vs[n-1].history
	}
	idx, _ := kt.ProveIndex(l.vrf, rec.Address)
	h := kt.HistoryHash(rec.Version, e, kt.RecordHash(rec), prev)
	pb := dearpost.PendingBinding{Log: l.name, Gen: l.gen, Index: idx[:], Version: rec.Version, History: h[:], Epoch: e}
	must(pb.Sign(l.key))
	l.recs[rec.Address] = append(vs, refVersion{rec, e, h, pb})
}

func (l *refLog) close() {
	ctx := context.Background()
	e := l.open()
	var changes []kt.Change
	var added uint64
	addrs := make([]string, 0, len(l.recs))
	for a := range l.recs {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		for _, v := range l.recs[a] {
			if v.epoch != e || l.drop[a] == v.rec.Version {
				continue
			}
			idx, _ := kt.ProveIndex(l.vrf, a)
			c := kt.Change{Index: idx, New: kt.Leaf{Version: v.rec.Version, Epoch: e, RecordHash: kt.RecordHash(v.rec)}}
			if old, ok, _ := l.store.Leaf(ctx, idx, e-1); ok {
				o := old
				c.Old = &o
				c.New.Prev = old.History()
			} else {
				added++
			}
			changes = append(changes, c)
		}
	}
	sort.Slice(changes, func(i, j int) bool { return bytes.Compare(changes[i].Index[:], changes[j].Index[:]) < 0 })
	prev := l.head().Head
	root, _ := kt.HashFrom(prev.Root)
	if len(changes) > 0 {
		for _, c := range changes {
			must(l.store.PutLeaf(c.Index, c.New))
		}
		b, err := kt.Build(ctx, l.store, e, changes)
		must(err)
		l.store.PutNodes(e, b.Nodes)
		root = b.NewRoot
	}
	h := dearpost.SignedHead{Head: dearpost.TreeHead{V: dearpost.Version, Log: l.name, Gen: l.gen, Epoch: e, Time: l.t0 + e*3600,
		Size: prev.Size + added, Root: root[:], VRFKey: l.vrf.Public(), Prev: prev.Chain()}, Cosigs: []dearpost.Cosignature{}}
	must(h.Sign(l.key))
	l.heads = append(l.heads, h)
}

// changeKey gives the log a new domain key that the old one signed: the log
// goes on, with its heads signed again.
func (l *refLog) changeKey(next *dearpost.SigningKey) {
	kc, err := dearpost.NewKeyChange(l.key, next.Public())
	must(err)
	l.key, l.desc.KeyChange = next, &kc
	must(l.desc.Sign(next))
	for i := range l.heads {
		must(l.heads[i].Sign(next))
	}
}

// lookup answers like a post office: the current record and its proof.
func (l *refLog) lookup(address string, since uint64) (*dearpost.AddressRecord, dearpost.KTProof) {
	head := l.head()
	idx, pi := kt.ProveIndex(l.vrf, address)
	leaf, path, err := kt.Prove(context.Background(), l.store, head.Head.Epoch, idx)
	must(err)
	p := dearpost.KTProof{Descriptor: l.desc, Head: head, VRFProof: pi, Path: path}
	vs := l.recs[address]
	if len(vs) == 0 {
		return nil, p
	}
	var lv uint64
	if leaf != nil {
		p.Leaf = leaf.Wire()
		lv = leaf.Version
	}
	cur := vs[len(vs)-1]
	var back []dearpost.KTStep
	var base []byte
	for _, v := range vs {
		ver := v.rec.Version
		step := dearpost.KTStep{Epoch: v.epoch, RecordHash: hb(kt.RecordHash(v.rec))}
		if ver == since {
			base = hb(v.history)
		}
		switch {
		case since >= 1 && ver > since && ver < lv:
			back = append(back, step)
		case ver > lv && ver < cur.rec.Version:
			p.Ahead = append(p.Ahead, step)
		}
	}
	if len(back) > 0 && base != nil {
		// The steps back are signed (section 16.7).
		p.Back = &dearpost.KTSteps{Log: l.name, Gen: l.gen, Index: append([]byte(nil), idx[:]...), Epoch: head.Head.Epoch, Version: since, Base: base, Steps: back}
		must(p.Back.Sign(l.key))
	}
	if cur.rec.Version > lv {
		pb := cur.promise
		p.Pending = &pb
	}
	rec := cur.rec
	return &rec, p
}

// history answers like a post office: every version after since that it
// holds, from the first one after since, or the current one alone if
// since is not lower.
func (l *refLog) history(address string, since uint64) dearpost.KTHistoryResponse {
	rec, p := l.lookup(address, since)
	resp := dearpost.KTHistoryResponse{Lookup: dearpost.LookupResponse{Record: *rec, KTProof: &p}, Versions: []dearpost.KTVersion{}}
	vs := l.recs[address]
	var prev kt.Hash
	for i, v := range vs {
		if v.rec.Version > since {
			if len(resp.Versions) == 0 {
				resp.From, resp.Base = v.rec.Version-1, hb(prev)
			}
			resp.Versions = append(resp.Versions, dearpost.KTVersion{Epoch: v.epoch, Record: v.rec})
		}
		prev = vs[i].history
	}
	if len(resp.Versions) == 0 {
		cur := vs[len(vs)-1]
		resp.From, resp.Base = cur.rec.Version, hb(cur.history)
	}
	return resp
}

func hb(h kt.Hash) []byte { return append([]byte(nil), h[:]...) }

// step makes a lookup step from an answer.
func step(now uint64, address string, since uint64, rec *dearpost.AddressRecord, p dearpost.KTProof, expect string, check int, kind string) ktStep {
	s := ktStep{Now: now, Address: address, Since: since, Proof: strp(cborHex(p)), Expect: expect, Check: check, Error: kind}
	if rec != nil {
		s.Record = strp(cborHex(*rec))
	}
	return s
}

// cloneProof deep-copies a proof through CBOR so that changes do not leak.
func cloneProof(p dearpost.KTProof) dearpost.KTProof {
	var out dearpost.KTProof
	must(dearpost.Unmarshal(dearpost.MustMarshal(p), &out))
	return out
}

// ----- generation -----

func ktSeedKey(label string) *dearpost.SigningKey {
	k, err := dearpost.SigningKeyFromSeed(seed(label, 64))
	must(err)
	return k
}

func ktDevice(address, label string, identity *dearpost.SigningKey, at uint64) dearpost.DeviceCertificate {
	dev := ktSeedKey(label + " device")
	c := dearpost.DeviceCertificate{V: dearpost.Version, Address: address, DeviceID: seed(label+" device id", 16), DeviceKey: dev.Public(), Created: at, ActiveFrom: at}
	must(c.Sign(identity))
	return c
}

// ktReplaced gives the device id of a certificate to another device key, as
// whoever holds the identity key can.
func ktReplaced(c dearpost.DeviceCertificate, identity *dearpost.SigningKey) dearpost.DeviceCertificate {
	c.DeviceKey = ktSeedKey("another device key").Public()
	must(c.Sign(identity))
	return c
}

func ktRecord(identity *dearpost.SigningKey, address string, version uint64, devices []dearpost.DeviceCertificate, revoked [][]byte) dearpost.AddressRecord {
	r, err := dearpost.NewRecord(identity, address, version, devices, revoked)
	must(err)
	return r
}

func genKT(w io.Writer) {
	const (
		logName = "a.test"
		alice   = "alice@a.test"
		witness = "w.test"
	)
	ctx := context.Background()
	domainKey := ktSeedKey("a.test domain")
	twinKey := ktSeedKey("a.test twin domain")
	witnessKey := ktSeedKey("w.test domain")
	extraWitness := map[string]*dearpost.SigningKey{"w2.test": ktSeedKey("w2.test domain"), "w3.test": ktSeedKey("w3.test domain")}
	vrfKey, err := vrf.NewPrivateKey(seed("a.test vrf", vrf.SecretKeySize))
	must(err)
	validUntil := uint64(created + 60*86400)
	desc := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: logName, API: "https://post.a.test", DomainKey: domainKey.Public(),
		VRFKey: vrfKey.Public(), KT: true, KTLog: logName, ValidUntil: validUntil}
	must(desc.Sign(domainKey))
	twin := desc
	twin.DomainKey = twinKey.Public()
	must(twin.Sign(twinKey))

	out := ktVectors{
		Description: "DearPost v0.1 key transparency test vectors (PROTOCOL.md, section 16). Byte strings are hex; objects are deterministic CBOR. Hashes, VRF outputs, roots and paths must match exactly; signatures contain ML-DSA and are checked by verifying.",
		Keys: ktKeys{
			Log: logName, DomainSeed: hx(domainKey.Seed()), DomainPublic: cborHex(domainKey.Public()),
			VRFSeed: hx(vrfKey.Seed()), VRFPublic: hx(vrfKey.Public()), Descriptor: cborHex(desc),
			Witness: witness, WitnessSeed: hx(witnessKey.Seed()), WitnessPublic: cborHex(witnessKey.Public()),
			TwinDomainSeed: hx(twinKey.Seed()), TwinDescriptor: cborHex(twin), DescriptorValid: validUntil,
		},
	}
	for _, name := range []string{"w2.test", "w3.test"} {
		k := extraWitness[name]
		out.Keys.ExtraWitnesses = append(out.Keys.ExtraWitnesses, ktNamedKey{Name: name, Seed: hx(k.Seed()), Public: cborHex(k.Public())})
	}

	// VRF: the RFC's examples, checked before they are written, and the
	// indexes of a few addresses.
	for _, r := range rfc9381Examples {
		k, err := vrf.NewPrivateKey(unhexMust(r.SK))
		must(err)
		pi := k.Prove(unhexMust(r.Alpha))
		beta, err := vrf.Verify(k.Public(), unhexMust(r.Alpha), pi)
		must(err)
		if hx(k.Public()) != r.PK || hx(pi) != r.Pi || hx(beta) != r.Beta {
			panic("RFC 9381 example does not match")
		}
		out.VRF.RFC9381 = append(out.VRF.RFC9381, r)
	}
	otherVRF, err := vrf.NewPrivateKey(seed("b.test vrf", vrf.SecretKeySize))
	must(err)
	for _, c := range []struct {
		k       *vrf.PrivateKey
		address string
	}{{vrfKey, alice}, {vrfKey, "bob@a.test"}, {vrfKey, "nobody@a.test"}, {otherVRF, alice}} {
		idx, pi := kt.ProveIndex(c.k, c.address)
		beta, err := vrf.ProofToHash(pi)
		must(err)
		out.VRF.Index = append(out.VRF.Index, ktIndexCase{VRFSeed: hx(c.k.Seed()), Address: c.address, Alpha: hx(kt.Alpha(c.address)),
			Proof: hx(pi), Output: hx(beta), Index: hx(idx[:])})
	}

	// People and their records.
	aliceID := ktSeedKey("alice identity")
	phone := ktDevice(alice, "alice phone", aliceID, created)
	laptop := ktDevice(alice, "alice laptop", aliceID, ktTime(1)+60)
	tablet := ktDevice(alice, "alice tablet", aliceID, ktTime(2)+60)
	phone2 := ktDevice(alice, "alice phone 2", aliceID, ktTime(3)+120)
	a1 := ktRecord(aliceID, alice, 1, []dearpost.DeviceCertificate{phone}, nil)
	a2 := ktRecord(aliceID, alice, 2, []dearpost.DeviceCertificate{phone, laptop}, nil)
	a3 := ktRecord(aliceID, alice, 3, []dearpost.DeviceCertificate{phone, laptop, tablet}, nil)
	a4 := ktRecord(aliceID, alice, 4, []dearpost.DeviceCertificate{phone, laptop, tablet}, [][]byte{tablet.DeviceID})
	a5 := ktRecord(aliceID, alice, 5, []dearpost.DeviceCertificate{phone, laptop, tablet, phone2}, [][]byte{tablet.DeviceID})
	bobID := ktSeedKey("bob identity")
	b1 := ktRecord(bobID, "bob@a.test", 1, []dearpost.DeviceCertificate{ktDevice("bob@a.test", "bob phone", bobID, created)}, nil)
	carolID := ktSeedKey("carol identity")
	c1 := ktRecord(carolID, "carol@a.test", 1, []dearpost.DeviceCertificate{ktDevice("carol@a.test", "carol phone", carolID, created)}, nil)
	evilID := ktSeedKey("mallory identity")
	forged := ktRecord(evilID, alice, 1, []dearpost.DeviceCertificate{ktDevice(alice, "mallory phone", evilID, created)}, nil)

	// Two logs with the same keys and records: the honest one, and one that
	// leaves alice's version 4 out of epoch 4.
	honest := newRefLog(logName, domainKey, vrfKey, desc)
	liar := newRefLog(logName, domainKey, vrfKey, desc)
	liar.drop[alice] = 4
	type answer struct {
		rec *dearpost.AddressRecord
		p   dearpost.KTProof
	}
	ans := map[string]answer{}
	both := func(f func(l *refLog)) { f(honest); f(liar) }
	save := func(name string, l *refLog, address string, since uint64) {
		r, p := l.lookup(address, since)
		ans[name] = answer{r, p}
	}
	both(func(l *refLog) { l.put(a1); l.put(b1); l.put(c1) })
	save("a1 pending", honest, alice, 0)
	both(func(l *refLog) { l.close() })
	save("a1", honest, alice, 0)
	save("absent", honest, "nobody@a.test", 0)
	save("b1", honest, "bob@a.test", 0)
	both(func(l *refLog) { l.put(a2); l.close() })
	save("a2", honest, alice, 1)
	both(func(l *refLog) { l.put(a3); l.close() })
	save("a3 back", honest, alice, 1)
	save("a3 now", honest, alice, 3)
	both(func(l *refLog) { l.put(a4) })
	save("a4 pending", honest, alice, 3)
	save("liar a4 pending", liar, alice, 3)
	both(func(l *refLog) { l.put(a5) })
	save("a5 ahead", honest, alice, 0)
	both(func(l *refLog) { l.close() })
	save("a5 after 4", honest, alice, 4)
	save("liar a5 after 4", liar, alice, 4)
	if !bytes.Equal(honest.heads[3].Head.Chain(), liar.heads[3].Head.Chain()) ||
		bytes.Equal(honest.heads[4].Head.Chain(), liar.heads[4].Head.Chain()) {
		panic("the two logs should agree up to epoch 3 and differ at epoch 4")
	}
	// A log that rewrites alice's version 1, and one that drops her.
	rewriter := newRefLog(logName, domainKey, vrfKey, desc)
	rewriter.put(forged)
	rewriter.close()
	rewriter.close()
	save("rewritten a1 at 2", rewriter, alice, 1)
	dropper := newRefLog(logName, domainKey, vrfKey, desc)
	dropper.put(b1)
	dropper.close()
	dropper.close()
	save("gone at 2", dropper, alice, 1)
	// A new generation that starts after epoch 1 with alice's version 1,
	// and one that claims to have started before it.
	genDesc := func(start uint64) dearpost.OfficeDescriptor {
		d := desc
		d.KTGeneration, d.KTStart = 1, start
		must(d.Sign(domainKey))
		return d
	}
	gen1 := newRefLogGen(logName, domainKey, vrfKey, genDesc(ktTime(1)+600), ktTime(1)+600, []dearpost.AddressRecord{a1})
	gen1.close()
	save("gen1 a1", gen1, alice, 1)
	early := newRefLogGen(logName, domainKey, vrfKey, genDesc(ktTime(1)-600), ktTime(1)-600, []dearpost.AddressRecord{a1})
	early.close()
	save("early gen1 a1", early, alice, 1)
	// A log that lets carol enter at version 2 after epoch 0: in the tree,
	// and promised.
	c2 := ktRecord(carolID, "carol@a.test", 2, []dearpost.DeviceCertificate{ktDevice("carol@a.test", "carol phone", carolID, created)}, nil)
	skipper := newRefLog(logName, domainKey, vrfKey, desc)
	skipper.put(c2)
	save("c2 first pending", skipper, "carol@a.test", 0)
	skipper.close()
	save("c2 first in tree", skipper, "carol@a.test", 0)

	// Hashes.
	prevH := kt.Hash{}
	for i, v := range honest.recs[alice] {
		rh := kt.RecordHash(v.rec)
		out.Hashes.Record = append(out.Hashes.Record, ktRecordHash{Record: cborHex(v.rec), Hash: hx(rh[:])})
		hist := kt.HistoryHash(v.rec.Version, v.epoch, rh, prevH)
		if hist != v.history {
			panic(fmt.Sprintf("history of version %d", i+1))
		}
		out.Hashes.History = append(out.Hashes.History, ktHistoryHash{Version: v.rec.Version, Epoch: v.epoch, RecordHash: hx(rh[:]), Prev: hx(prevH[:]), History: hx(hist[:])})
		prevH = hist
	}
	aliceIdx, _ := kt.ProveIndex(vrfKey, alice)
	for _, v := range honest.recs[alice][:2] {
		lh := kt.LeafHash(aliceIdx, v.history)
		out.Hashes.Leaf = append(out.Hashes.Leaf, ktLeafHash{Index: hx(aliceIdx[:]), History: hx(v.history[:]), Hash: hx(lh[:])})
	}
	z := kt.Hash{}
	x := sha256.Sum256([]byte("left"))
	y := sha256.Sum256([]byte("right"))
	for _, pr := range [][2]kt.Hash{{z, z}, {x, z}, {z, y}, {x, y}} {
		out.Hashes.Node = append(out.Hashes.Node, ktNodeHash{Left: hx(pr[0][:]), Right: hx(pr[1][:]), Hash: hx(nodeHash(pr[0], pr[1]))})
	}
	for _, h := range honest.heads[:2] {
		cp := h.Head.Checkpoint()
		sb, err := dearpost.KTSignedBytes(dearpost.TypeKTCheckpoint, cp)
		must(err)
		cb, err := dearpost.CosignedBytes(cp, witness)
		must(err)
		out.Hashes.Head = append(out.Hashes.Head, ktHeadHash{Head: cborHex(h.Head), Chain: hx(h.Head.Chain()), Checkpoint: cborHex(cp), SignedBytes: hx(sb), CosignedBytes: hx(cb)})
	}

	// A small tree with chosen indexes.
	out.Tree = genTree(ctx)

	// Signed objects.
	h1 := honest.heads[1]
	cs, err := dearpost.Cosign(witnessKey, witness, h1.Head.Checkpoint())
	must(err)
	h1c := h1
	h1c.Cosigs = []dearpost.Cosignature{cs}
	pb := *ans["a1 pending"].p.Pending
	sb, _ := dearpost.KTSignedBytes(dearpost.TypeKTCheckpoint, h1.Head.Checkpoint())
	cb, _ := dearpost.CosignedBytes(h1.Head.Checkpoint(), witness)
	pbb, err := dearpost.KTSignedBytes(dearpost.TypeKTPending, pb)
	must(err)
	steps := *ans["a3 back"].p.Back
	stb, err := dearpost.KTSignedBytes(dearpost.TypeKTSteps, steps)
	must(err)
	out.Signed = ktSigned{Head: cborHex(h1c), HeadSignedBytes: hx(sb), CosignedBytes: hx(cb), Pending: cborHex(pb),
		PendingSignedBytes: hx(pbb), SeenHead: cborHex(h1.Seen()), Steps: cborHex(steps), StepsSignedBytes: hx(stb), CheckTime: ktTime(1) + 60}

	// Lookup cases.
	at := func(e uint64) uint64 { return ktTime(e) + 60 }
	get := func(name string) (*dearpost.AddressRecord, dearpost.KTProof) {
		a, ok := ans[name]
		if !ok {
			panic(name)
		}
		var r *dearpost.AddressRecord
		if a.rec != nil {
			c := *a.rec
			r = &c
		}
		return r, cloneProof(a.p)
	}
	ok := func(now uint64, address string, since uint64, name string) ktStep {
		r, p := get(name)
		return step(now, address, since, r, p, "accept", 0, "")
	}
	bad := func(now uint64, address string, since uint64, r *dearpost.AddressRecord, p dearpost.KTProof, check int, kind string) ktStep {
		expect := "reject"
		switch kind {
		case dearpost.EvidenceSplitView, dearpost.EvidenceBrokenPromise, dearpost.EvidenceRewrittenHistory, dearpost.EvidenceBadGeneration:
			expect = "alarm"
		}
		return step(now, address, since, r, p, expect, check, kind)
	}
	witnessPolicy := func(quorum int) *ktPolicy {
		return &ktPolicy{Witnesses: map[string]string{witness: cborHex(witnessKey.Public())}, Quorum: quorum}
	}
	var cases []ktCase
	add := func(name, desc string, pol *ktPolicy, steps ...ktStep) {
		cases = append(cases, ktCase{Name: name, Description: desc, Policy: pol, Steps: steps})
	}

	add("pending-then-in-tree", "A new address is promised for epoch 1, and the promise is kept.", nil,
		ok(at(0), alice, 0, "a1 pending"), ok(at(1), alice, 1, "a1"))
	add("absent-address", "no-such-address with the proof of an empty index.", nil,
		ok(at(1), "nobody@a.test", 0, "absent"))
	add("steps-back", "The client knew version 1; the tree holds version 3 and the answer carries version 2 as a step back.", nil,
		ok(at(1), alice, 0, "a1"), ok(at(3), alice, 1, "a3 back"))
	add("ahead-and-pending", "Version 3 is in the tree, version 4 waits for epoch 4 (ahead) and version 5 is promised for epoch 5.", nil,
		ok(at(3), alice, 0, "a5 ahead"))
	{
		r, p := get("a1")
		p.Head = h1c
		add("witness-quorum", "The client requires one cosignature of w.test, and the head has it.", witnessPolicy(1),
			step(at(1), alice, 0, r, p, "accept", 0, ""))
	}

	// Check 1: descriptor.
	{
		r, p := get("a1")
		p.Descriptor.API = "https://evil.a.test"
		add("check1-descriptor-signature", "The descriptor does not verify under its domain key.", nil, bad(at(1), alice, 0, r, p, 1, "invalid"))
		r, p = get("a1")
		p.Descriptor = twin
		add("check1-other-domain-key", "After trusting a.test's domain key, the client is shown a descriptor of a.test with another key, which nothing vouches for.", nil,
			ok(at(1), alice, 0, "a1"), bad(at(1), alice, 1, r, p, 1, "key-waits"))
		r, p = get("a1")
		p.Descriptor.KT = false
		must(p.Descriptor.Sign(domainKey))
		add("check1-descriptor-without-kt", "The descriptor, signed by the domain key, has \"kt\": false: a post office the client does not support, not ordinary email.", nil, bad(at(1), alice, 0, r, p, 1, "invalid"))
	}

	// Answers without a proof: refused before any check, from the first
	// contact on.
	{
		noProof := func(now uint64, address string, since uint64, r *dearpost.AddressRecord) ktStep {
			s := ktStep{Now: now, Address: address, Since: since, Expect: "reject", Error: "no-proof"}
			if r != nil {
				s.Record = strp(cborHex(*r))
			}
			return s
		}
		r, _ := get("a1")
		add("no-proof-at-first-contact", "A client that knows nothing of a.test gets alice's record without kt_proof, then no-such-address for nobody@a.test without kt_proof: both are rejected and nothing is kept, since every post office keeps a log. The same answers with their proofs are accepted.", nil,
			noProof(at(1), alice, 0, r), noProof(at(1), "nobody@a.test", 0, nil), ok(at(1), alice, 0, "a1"), ok(at(1), "nobody@a.test", 0, "absent"))
		add("no-proof-known-domain", "After verifying alice's record, the client gets it again without kt_proof.", nil,
			ok(at(1), alice, 0, "a1"), noProof(at(1), alice, 1, r))
	}
	// Check 2: head.
	{
		r, p := get("a1")
		p.Head.Head.Size++
		add("check2-head-signature", "The head was changed after it was signed.", nil, bad(at(1), alice, 0, r, p, 2, "invalid"))
		r, p = get("a1")
		add("check2-head-too-old", "The head is more than 2 hours 10 minutes old.", nil, bad(ktTime(1)+2*3600+11*60, alice, 0, r, p, 2, "invalid"))
		r, p = get("a1")
		add("check2-head-from-future", "The head is more than 5 minutes in the future.", nil, bad(ktTime(1)-6*60, alice, 0, r, p, 2, "invalid"))
		r, p = get("a2")
		add("check2-stale-epoch", "After a head of epoch 3, an answer with the head of epoch 2.", nil,
			ok(at(3), alice, 0, "a3 now"), bad(at(3), alice, 3, r, p, 2, "stale-head"))
		r, p = get("liar a5 after 4")
		add("check2-split-view", "Two heads of epoch 4 with different chains, both signed by the log.", nil,
			ok(at(4), alice, 0, "a5 after 4"), bad(at(4), alice, 5, r, p, 2, dearpost.EvidenceSplitView))
	}
	// Check 3: witnesses. Of three listed ones, two must cosign.
	three := &ktPolicy{Witnesses: map[string]string{witness: cborHex(witnessKey.Public())}, Quorum: kt.Majority(3)}
	for name, k := range extraWitness {
		three.Witnesses[name] = cborHex(k.Public())
	}
	{
		r, p := get("a1")
		add("check3-no-cosignature", "The client requires one cosignature of w.test; the head has none.", witnessPolicy(1), bad(at(1), alice, 0, r, p, 3, "witnesses"))
		r, p = get("a1")
		p.Head = h1c
		wrong, err := dearpost.Cosign(extraWitness["w2.test"], "w2.test", honest.heads[0].Head.Checkpoint())
		must(err)
		p.Head.Cosigs = append(p.Head.Cosigs, wrong)
		add("check3-invalid-cosignature", "Three witnesses are listed for the office; the head has the cosignature of one and one of w2.test for another checkpoint, which counts as missing.", three, bad(at(1), alice, 0, r, p, 3, "witnesses"))
	}
	// Check 4: index.
	{
		r, p := get("a1")
		_, p.VRFProof = kt.ProveIndex(vrfKey, "bob@a.test")
		add("check4-vrf-proof", "The VRF proof is for another address.", nil, bad(at(1), alice, 0, r, p, 4, "invalid"))
	}
	// Check 5: leaf.
	{
		r, p := get("a1")
		p.Leaf.RecordHash[0] ^= 1
		add("check5-path", "The leaf differs from the one the path proves.", nil, bad(at(1), alice, 0, r, p, 5, "invalid"))
		r, p = get("a1")
		_, bp := get("b1")
		p.Leaf, p.Path = bp.Leaf, bp.Path
		add("check5-other-leaf", "The leaf and path of another address.", nil, bad(at(1), alice, 0, r, p, 5, "invalid"))
	}
	// Check 6: a promise that is due.
	{
		r, p := get("liar a5 after 4")
		add("check6-broken-promise", "Version 4 was promised for epoch 4; the tree of epoch 4 still holds version 3.", nil,
			ok(at(3), alice, 0, "liar a4 pending"), bad(at(4), alice, 4, r, p, 6, dearpost.EvidenceBrokenPromise))
	}
	// Check 7: record.
	{
		r, p := get("a1")
		f := forged
		r = &f
		add("check7-record-not-in-tree", "The record (another identity key) is not the one in the tree.", nil, bad(at(1), alice, 0, r, p, 7, "invalid"))
		_, p = get("a1")
		r2 := a2
		add("check7-unpromised-version", "Version 2 is neither in the tree nor promised.", nil, bad(at(1), alice, 0, &r2, p, 7, "invalid"))
		_, p = get("a2")
		r1 := a1
		add("check7-older-than-tree", "The record is version 1 while the tree holds version 2.", nil, bad(at(2), alice, 0, &r1, p, 7, "invalid"))
		_, absent := get("absent")
		nobody := ktRecord(evilID, "nobody@a.test", 1, []dearpost.DeviceCertificate{ktDevice("nobody@a.test", "mallory phone", evilID, created)}, nil)
		add("check7-record-for-empty-index", "A record with the proof of an empty index and no promise.", nil, bad(at(1), "nobody@a.test", 0, &nobody, absent, 7, "invalid"))
	}
	// Check 8: continuity.
	{
		r, p := get("a3 now")
		add("check8-went-back", "The client holds the promise of version 4; the answer offers version 3 again, without the revocation.", nil,
			ok(at(3), alice, 0, "a4 pending"), bad(at(3), alice, 4, r, p, 8, "invalid"))
		r, p = get("a3 back")
		p.Back = nil
		add("check8-missing-steps", "The client knew version 1 two hours ago; the tree holds version 3 and the steps back are missing.", nil,
			ok(at(1), alice, 0, "a1"), bad(at(3), alice, 1, r, p, 8, "invalid"))
		r, p = get("a3 back")
		p.Back.Steps[0].RecordHash[0] ^= 1
		add("check8-unsigned-steps", "The steps back were changed after the log signed them.", nil,
			ok(at(1), alice, 0, "a1"), bad(at(3), alice, 1, r, p, 8, "invalid"))
		r, p = get("rewritten a1 at 2")
		add("check8-rewritten-history", "After verifying version 1 in the tree of epoch 1, the client is shown another version 1 in the tree of epoch 2.", nil,
			ok(at(1), alice, 0, "a1"), bad(at(2), alice, 1, r, p, 8, dearpost.EvidenceRewrittenHistory))
		r, p = get("gone at 2")
		add("check8-address-removed", "After verifying version 1 in the tree of epoch 1, the client is shown an empty index in the tree of epoch 2.", nil,
			ok(at(1), alice, 0, "a1"), bad(at(2), alice, 1, r, p, 8, dearpost.EvidenceRewrittenHistory))
	}
	// Check 7: a promise must fall due within kt.MaxPromiseAhead epochs;
	// check 6: once due, it is checked against the tree.
	forgedA2 := ktRecord(evilID, alice, 2, []dearpost.DeviceCertificate{ktDevice(alice, "mallory phone", evilID, created)}, nil)
	promise := func(epoch uint64) dearpost.KTProof {
		_, p := get("a1")
		leaf, _ := kt.LeafFromWire(p.Leaf)
		h := kt.HistoryHash(2, epoch, kt.RecordHash(forgedA2), leaf.History())
		pb := dearpost.PendingBinding{Log: logName, Index: append([]byte(nil), aliceIdxOf(vrfKey, alice)...), Version: 2, History: h[:], Epoch: epoch}
		must(pb.Sign(domainKey))
		p.Pending = &pb
		return p
	}
	{
		fa := forgedA2
		add("check7-promise-too-far", fmt.Sprintf("Version 2 is promised for epoch %d, more than %d epochs after the head of epoch 1.", 2+kt.MaxPromiseAhead, kt.MaxPromiseAhead), nil,
			bad(at(1), alice, 0, &fa, promise(2+kt.MaxPromiseAhead), 7, "invalid"))
	}
	// A first leaf is version 1 outside the tree of epoch 0 (section 16.3).
	{
		r, p := get("c2 first in tree")
		add("check5-first-leaf-above-1", "carol's first leaf, in the tree of epoch 1, is version 2.", nil, bad(at(1), "carol@a.test", 0, r, p, 5, "invalid"))
		r, p = get("c2 first pending")
		add("check7-first-version-above-1", "carol's first version, promised for epoch 1 with no versions ahead, is version 2.", nil, bad(at(0), "carol@a.test", 0, r, p, 7, "invalid"))
	}
	// The witness majority.
	{
		r, p := get("a1")
		p.Head = h1c
		add("check3-minority-of-witnesses", "Three witnesses are listed for the office; the head has the cosignature of one.", three, bad(at(1), alice, 0, r, p, 3, "witnesses"))
		r, p = get("a1")
		p.Head = h1c
		c2, err := dearpost.Cosign(extraWitness["w2.test"], "w2.test", h1.Head.Checkpoint())
		must(err)
		p.Head.Cosigs = append(p.Head.Cosigs, c2)
		add("witness-majority", "Three witnesses are listed for the office; the head has the cosignatures of two.", three, step(at(1), alice, 0, r, p, "accept", 0, ""))
		// w3.test signs with a key the client does not know, as after a
		// change of its key that the directory does not have yet.
		wrong, err := dearpost.Cosign(ktSeedKey("w3.test new domain"), "w3.test", h1.Head.Checkpoint())
		must(err)
		p.Head.Cosigs = append([]dearpost.Cosignature{wrong}, p.Head.Cosigs...)
		add("witness-majority-beside-invalid", "Three witnesses are listed for the office; the head has the cosignatures of two, and one of w3.test under another key, which counts as missing.", three, step(at(1), alice, 0, r, p, "accept", 0, ""))
	}
	// Generations (section 16.12).
	relinked := func(s ktStep) ktStep {
		s.Relinked = true
		return s
	}
	add("generation-new", "The log starts generation 1 after the head of epoch 1 that the client verified, with alice's version 1 in its first tree. The client first verified alice less than 7 days before, so the app asks the person.", nil,
		ok(at(1), alice, 0, "a1"), relinked(ok(gen1.t0+3600+60, alice, 1, "gen1 a1")))
	{
		r, p := get("early gen1 a1")
		add("generation-before-seen-head", "The log starts generation 1 at a time before the head of epoch 1 that the client verified.", nil,
			ok(at(1), alice, 0, "a1"), bad(early.t0+3600+60, alice, 1, r, p, 1, dearpost.EvidenceBadGeneration))
	}
	// The owner's history checks.
	out.History = genHistory(historyWorld{logName: logName, domainKey: domainKey, nextKey: twinKey, vrfKey: vrfKey, desc: desc, alice: alice, aliceID: aliceID,
		phone: phone, laptop: laptop, tablet: tablet, phone2: phone2, a1: a1, a2: a2, a3: a3, a4: a4, a5: a5})
	// The furthest promise allowed falls due, and the tree does not keep it.
	for honest.open() <= 1+kt.MaxPromiseAhead {
		honest.close()
	}
	save("a5 at far", honest, alice, 2)
	{
		fa := forgedA2
		r, p := get("a5 at far")
		add("check6-broken-far-promise", fmt.Sprintf("Version 2 is promised for epoch %d, the furthest allowed; the tree of that epoch continues another version 2.", 1+kt.MaxPromiseAhead), nil,
			ok(at(1), alice, 0, "a1"), step(at(1), alice, 1, &fa, promise(1+kt.MaxPromiseAhead), "accept", 0, ""),
			bad(at(1+kt.MaxPromiseAhead), alice, 2, r, p, 6, dearpost.EvidenceBrokenPromise))
	}

	// A device id keeps its device (section 6.4): version 3 gives the
	// laptop's id to another key, or drops it without revoking it; a
	// confirmed or revoked device is no such change.
	{
		seen := func(name, description string, last dearpost.AddressRecord, changed ...[]byte) {
			l := newRefLog(logName, domainKey, vrfKey, desc)
			l.put(a1)
			l.close()
			l.put(a2)
			l.close()
			r2, p2 := l.lookup(alice, 0)
			l.put(last)
			l.close()
			r3, p3 := l.lookup(alice, 2)
			s := step(at(3), alice, 2, r3, p3, "accept", 0, "")
			for _, id := range changed {
				s.ChangedDevices = append(s.ChangedDevices, hx(id))
			}
			add(name, description, nil, step(at(2), alice, 0, r2, p2, "accept", 0, ""), s)
		}
		seen("device-replaced", "The client verified version 2. Version 3, signed by the same identity key, gives the laptop's device id to another device key: the client accepts the answer and asks the person before it uses the record.",
			ktRecord(aliceID, alice, 3, []dearpost.DeviceCertificate{phone, ktReplaced(laptop, aliceID)}, nil), laptop.DeviceID)
		seen("device-lost", "Version 3 drops the laptop without revoking it, so its id could come back as another device.",
			ktRecord(aliceID, alice, 3, []dearpost.DeviceCertificate{phone}, nil), laptop.DeviceID)
		seen("device-revoked", "Version 3 revokes the laptop and leaves its certificate out: an ordinary change.",
			ktRecord(aliceID, alice, 3, []dearpost.DeviceCertificate{phone}, [][]byte{laptop.DeviceID}))
	}

	// The post office replaces its domain key (section 5.1).
	{
		l := newRefLog(logName, domainKey, vrfKey, desc)
		l.put(a1)
		l.close()
		l.put(a2)
		l.close()
		r2, p2 := l.lookup(alice, 0)
		first := step(at(2), alice, 0, r2, p2, "accept", 0, "")
		l.changeKey(twinKey)
		again, pAgain := l.lookup(alice, 2)
		l.put(a3)
		l.close()
		r3, p3 := l.lookup(alice, 2)
		add("key-change-signed", "The old domain key signed the new one (key_change): the client takes it at once and the log goes on. The second answer carries the head the client knows, signed again with the new key.", nil,
			first, step(at(2), alice, 2, again, pAgain, "accept", 0, ""), step(at(3), alice, 2, r3, p3, "accept", 0, ""))
		back := newRefLog(logName, domainKey, vrfKey, desc)
		back.put(a1)
		for back.open() <= 3 {
			back.close()
		}
		back.changeKey(twinKey)
		r1, p1 := back.lookup(alice, 2)
		add("key-change-signed-went-back", "The old key signed the new one, but the log goes back to version 1: rejected as without a change of key. No evidence: the old key signed what the new log contradicts, and evidence is checked with one key.", nil,
			first, bad(at(3), alice, 2, r1, p1, 8, "invalid"))

		// A key nothing vouches for, with a log that starts anew.
		d := desc
		d.KTStart = ktTime(3) + 60
		must(d.Sign(twinKey))
		lost := newRefLogGen(logName, twinKey, vrfKey, d, d.KTStart, []dearpost.AddressRecord{a1})
		shown := func(hours uint64, kind string) ktStep {
			for lost.open() <= hours {
				lost.close()
			}
			r, p := lost.lookup(alice, 2)
			now := lost.t0 + hours*3600 + 60
			if kind == "" {
				return relinked(step(now, alice, 2, r, p, "accept", 0, ""))
			}
			return bad(now, alice, 2, r, p, 1, kind)
		}
		add("key-change-waits", "The post office lost its domain key and its log and starts both anew. Nothing vouches for the new key: the client rejects it, and takes it once every look for 72 hours, none more than 48 hours apart, has found it. The log then counts as of a newer generation, whatever its number: version 1, older than the version the client knew, is accepted and the app asks the person, as after a new generation.", nil,
			first, shown(1, "key-waits"), shown(40, "key-waits"), shown(72, "key-waits"), shown(73, ""))
		lost = newRefLogGen(logName, twinKey, vrfKey, d, d.KTStart, []dearpost.AddressRecord{a1})
		steps := []ktStep{first, shown(1, "key-waits"), shown(50, "key-waits"), shown(99, "key-waits"), shown(147, "key-waits"), shown(171, "")}
		add("key-change-waits-again", "As above, but 49 hours pass without a look: the 72 hours start again with the next one.", nil, steps...)
	}
	// Another post office names its log after a.test's (section 16.2).
	{
		eveID := ktSeedKey("eve identity")
		e1 := ktRecord(eveID, "eve@evil.test", 1, []dearpost.DeviceCertificate{ktDevice("eve@evil.test", "eve phone", eveID, created)}, nil)
		d := twin
		d.Domain, d.KTGeneration, d.KTStart = "evil.test", 7, created
		must(d.Sign(twinKey))
		evil := newRefLogGen(logName, twinKey, vrfKey, d, d.KTStart, []dearpost.AddressRecord{e1})
		for evil.open() <= 2 {
			evil.close()
		}
		r, p := evil.lookup("eve@evil.test", 0)
		eve := step(at(2), "eve@evil.test", 0, r, p, "accept", 0, "")
		add("log-name-claimed", "evil.test names its log a.test, signed with its own key and in generation 7. The client keeps what it knows of a log by name and domain key, so nothing about a.test changes.", nil,
			ok(at(1), alice, 0, "a1"), eve, ok(at(2), alice, 1, "a2"))
		add("log-name-claimed-first", "The same, when the client meets evil.test first.", nil,
			eve, ok(at(2), alice, 0, "a2"))
	}

	for _, c := range cases {
		if err := ktRunCase(c); err != nil {
			panic(err)
		}
	}
	out.Lookups = cases

	// Split view from seen heads.
	a := honest.heads[4].Seen()
	b := liar.heads[4].Seen()
	ev := dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: desc, A: &a, B: &b}
	must(kt.VerifyEvidence(ev, domainKey.Public()))
	out.SplitView = ktSplitView{A: cborHex(a), B: cborHex(b), Evidence: cborHex(ev)}
	out.Evidence = genEvidence(cases, ev, desc, twin, domainKey, twinKey, ans["a1 pending"].p.Pending, ans["a3 back"].p, honest)
	// Two generations at once, from seen heads alone (section 16.12).
	{
		addEv := func(name, description string, ev dearpost.KTEvidence, valid bool) {
			if err := kt.VerifyEvidence(ev, domainKey.Public()); (err == nil) != valid {
				panic(fmt.Sprintf("evidence %s: %v", name, err))
			}
			out.Evidence = append(out.Evidence, ktEvidence{Name: name, Description: description, Evidence: cborHex(ev), Valid: valid})
		}
		a := honest.heads[1].Seen()
		b := early.heads[0].Seen()
		addEv("bad-generation-heads", "A signed head of generation 0 and a signed head of generation 1 with an earlier time.",
			dearpost.KTEvidence{Kind: dearpost.EvidenceBadGeneration, Descriptor: desc, A: &a, B: &b}, true)
		c := gen1.heads[0].Seen()
		addEv("successive-generations", "A signed head of generation 0 and the first head of generation 1, which starts after it.",
			dearpost.KTEvidence{Kind: dearpost.EvidenceBadGeneration, Descriptor: desc, A: &a, B: &c}, false)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(out))
}

// aliceIdxOf returns the index of an address.
func aliceIdxOf(k *vrf.PrivateKey, address string) []byte {
	idx, _ := kt.ProveIndex(k, address)
	return idx[:]
}

// historyWorld is what the history cases need from the vector world.
type historyWorld struct {
	logName                       string
	domainKey, nextKey            *dearpost.SigningKey
	vrfKey                        *vrf.PrivateKey
	desc                          dearpost.OfficeDescriptor
	alice                         string
	aliceID                       *dearpost.SigningKey
	phone, laptop, tablet, phone2 dearpost.DeviceCertificate
	a1, a2, a3, a4, a5            dearpost.AddressRecord
}

// genHistory makes the owner's history cases (section 16.8).
func genHistory(w historyWorld) []ktHistoryCase {
	at := func(e uint64) uint64 { return ktTime(e) + 60 }
	newCase := func(name, description string) ktHistoryCase {
		return ktHistoryCase{Name: name, Description: description, Owner: w.alice, Identity: cborHex(w.aliceID.Public()),
			Self: hx(w.phone.DeviceID), KnownDevices: []string{hx(w.phone.DeviceID), hx(w.laptop.DeviceID), hx(w.tablet.DeviceID)}}
	}
	check := func(now, since uint64, resp dearpost.KTHistoryResponse, upload *dearpost.AddressRecord) ktHistoryCheck {
		c := ktHistoryCheck{Now: now, Since: since, Response: cborHex(resp)}
		if upload != nil {
			c.Upload = cborHex(*upload)
		}
		return c
	}
	var out []ktHistoryCase

	// The phone uploads version 1, then its siblings change the record.
	l := newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c := newCase("monitor", "The phone registers the address; the laptop and the tablet are added, the tablet is revoked, and a device the owner's devices do not know is added. 12 hours later they still do not know it. Then the phone revokes that device itself: its own upload is not reported back.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	l.put(w.a2)
	l.close()
	l.put(w.a3)
	l.close()
	l.put(w.a4)
	l.put(w.a5)
	l.close()
	c.Checks = append(c.Checks, check(at(4), 1, l.history(w.alice, 1), nil))
	for l.open() <= 4+uint64(kt.DeviceGrace/time.Hour) {
		l.close()
	}
	c.Checks = append(c.Checks, check(at(4+uint64(kt.DeviceGrace/time.Hour)), 5, l.history(w.alice, 5), nil))
	a6 := ktRecord(w.aliceID, w.alice, 6, w.a5.Devices, [][]byte{w.tablet.DeviceID, w.phone2.DeviceID})
	l.put(a6)
	l.close()
	c.Checks = append(c.Checks, check(at(l.open()), 5, l.history(w.alice, 5), &a6))
	out = append(out, c)

	// An answer that starts after the last check, which the office keeps.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("skipped", "An hour after the last check at version 1, the post office answers from version 2. The current record is reported all the same.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	l.put(w.a2)
	l.close()
	l.put(w.a3)
	l.close()
	// A lookup answered for since 1, with the history from version 2.
	skip := l.history(w.alice, 1)
	skip.From, skip.Base, skip.Versions = 2, hb(l.recs[w.alice][1].history), skip.Versions[1:]
	c.Checks = append(c.Checks, check(at(3), 1, skip, nil))
	out = append(out, c)

	// A new generation that restores version 1 after the device checked
	// version 3.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("restored", "The device checked version 3. The log starts generation 1 from a backup that holds version 1: asked since 3, the answer starts in the new generation, so the device asks again from its start and learns that its address was restored.")
	for _, r := range []dearpost.AddressRecord{w.a1, w.a2, w.a3} {
		l.put(r)
		l.close()
	}
	c.Checks = append(c.Checks, check(at(3), 0, l.history(w.alice, 0), &w.a1))
	d := w.desc
	d.KTGeneration, d.KTStart = 1, ktTime(3)+600
	must(d.Sign(w.domainKey))
	g := newRefLogGen(w.logName, w.domainKey, w.vrfKey, d, d.KTStart, []dearpost.AddressRecord{w.a1})
	g.close()
	now := g.t0 + 3600 + 60
	c.Checks = append(c.Checks, check(now, 3, g.history(w.alice, 3), nil), check(now, 0, g.history(w.alice, 0), nil))
	out = append(out, c)

	// A device id that becomes another device.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("replaced-device", "The laptop is added. Version 3 gives its device id to another device key, and version 4 drops it without revoking it. Both are reported at once as a device the owner does not know, although the owner's devices know the id.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	l.put(w.a2)
	l.close()
	c.Checks = append(c.Checks, check(at(2), 1, l.history(w.alice, 1), nil))
	l.put(ktRecord(w.aliceID, w.alice, 3, []dearpost.DeviceCertificate{w.phone, ktReplaced(w.laptop, w.aliceID)}, nil))
	l.close()
	l.put(ktRecord(w.aliceID, w.alice, 4, []dearpost.DeviceCertificate{w.phone}, nil))
	l.close()
	c.Checks = append(c.Checks, check(at(4), 2, l.history(w.alice, 2), nil))
	out = append(out, c)

	// A device confirmed early, and one revoked whose certificate is left
	// out: nothing but an addition and a revocation to report.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("confirmed-device", "The laptop is added and waits 24 hours; the phone confirms it, which moves its active_from, and later revokes it and leaves its certificate out. Only the addition and the revocation are reported.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	waiting := w.laptop
	waiting.ActiveFrom += 86400
	must(waiting.Sign(w.aliceID))
	l.put(ktRecord(w.aliceID, w.alice, 2, []dearpost.DeviceCertificate{w.phone, waiting}, nil))
	l.close()
	l.put(ktRecord(w.aliceID, w.alice, 3, []dearpost.DeviceCertificate{w.phone, w.laptop}, nil))
	l.close()
	l.put(ktRecord(w.aliceID, w.alice, 4, []dearpost.DeviceCertificate{w.phone}, [][]byte{w.laptop.DeviceID}))
	l.close()
	c.Checks = append(c.Checks, check(at(4), 1, l.history(w.alice, 1), nil))
	out = append(out, c)

	// Versions that wait for the tree, one of them checked before.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("waiting-versions", "The device checks version 2 while it waits for the tree. Then version 3, which gives the laptop's id to another device, waits too: the answer holds version 3 alone, and the evidence needs the step of version 2 from the proof to lead from the leaf to the promise.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	l.put(w.a2)
	c.Checks = append(c.Checks, check(at(1)+60, 1, l.history(w.alice, 1), nil))
	l.put(ktRecord(w.aliceID, w.alice, 3, []dearpost.DeviceCertificate{w.phone, ktReplaced(w.laptop, w.aliceID)}, nil))
	c.Checks = append(c.Checks, check(at(1)+120, 2, l.history(w.alice, 2), nil))
	out = append(out, c)

	// A device that was away for longer than versions are kept, with a new
	// generation and an unchanged address.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("unchanged-in-new-generation", "The device checked version 1 and was away for 40 days. Meanwhile the log started generation 1 and the address did not change: asked since 1, the answer holds no version at all. The device asks again from the start of the generation and learns of the gap.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	d = w.desc
	d.KTGeneration, d.KTStart = 1, ktTime(1)+40*86400
	must(d.Sign(w.domainKey))
	g = newRefLogGen(w.logName, w.domainKey, w.vrfKey, d, d.KTStart, []dearpost.AddressRecord{w.a1})
	g.close()
	now = g.t0 + 3600 + 60
	c.Checks = append(c.Checks, check(now, 1, g.history(w.alice, 1), nil), check(now, 0, g.history(w.alice, 0), nil))
	out = append(out, c)

	// The post office replaces its domain key (section 5.1).
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("key-change-signed", "The old domain key signed the new one: the history goes on from the last check, with nothing to report about the key.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	l.changeKey(w.nextKey)
	l.put(w.a2)
	l.close()
	c.Checks = append(c.Checks, check(at(2), 1, l.history(w.alice, 1), nil))
	out = append(out, c)

	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("key-change-waits", "Nothing vouches for the new domain key: the checks fail until every look for 72 hours has found it. The log under the new key then counts as a newer generation, whatever its number: the device asks again since 0 and tells its owner of the gap.")
	l.put(w.a1)
	l.close()
	c.Checks = append(c.Checks, check(at(1), 0, l.history(w.alice, 0), &w.a1))
	d = w.desc
	d.KTStart = ktTime(2)
	must(d.Sign(w.nextKey))
	g = newRefLogGen(w.logName, w.nextKey, w.vrfKey, d, d.KTStart, []dearpost.AddressRecord{w.a1})
	for _, hours := range []uint64{1, 25, 49} {
		for g.open() <= hours {
			g.close()
		}
		c.Checks = append(c.Checks, check(g.t0+hours*3600+60, 1, g.history(w.alice, 1), nil))
	}
	for g.open() <= 73 {
		g.close()
	}
	now = g.t0 + 73*3600 + 60
	c.Checks = append(c.Checks, check(now, 1, g.history(w.alice, 1), nil), check(now, 0, g.history(w.alice, 0), nil))
	out = append(out, c)

	// A device that knows a version from a lookup before its first history
	// check passes: here the lookup of an answer whose versions are missing.
	l = newRefLog(w.logName, w.domainKey, w.vrfKey, w.desc)
	c = newCase("first-check-after-lookup", "The first answer leaves out its versions, so the history is rejected, but its lookup verified: the device knows version 1. Two more versions enter the tree. The next answer, still to since 0, has no signed steps from version 1, but its versions pass through it: it is accepted.")
	l.put(w.a1)
	l.close()
	none := l.history(w.alice, 0)
	none.From, none.Base, none.Versions = 1, hb(l.recs[w.alice][0].history), []dearpost.KTVersion{}
	c.Checks = append(c.Checks, check(at(1), 0, none, nil))
	l.put(w.a2)
	l.close()
	l.put(w.a3)
	l.close()
	c.Checks = append(c.Checks, check(at(3), 0, l.history(w.alice, 0), nil))
	out = append(out, c)

	// Run the cases to record what each check finds.
	for i := range out {
		_, err := ktRunHistory(&out[i], w.domainKey.Public())
		must(err)
	}
	return out
}

// genEvidence lists evidence that implementations must accept or refuse
// under the trusted domain key: what the lookup cases raise, and forgeries
// that must prove nothing (section 16.11).
func genEvidence(cases []ktCase, split dearpost.KTEvidence, desc, twin dearpost.OfficeDescriptor, domainKey, twinKey *dearpost.SigningKey, pb1 *dearpost.PendingBinding, back dearpost.KTProof, l *refLog) []ktEvidence {
	var out []ktEvidence
	add := func(name, description string, ev dearpost.KTEvidence, valid bool) {
		err := kt.VerifyEvidence(ev, domainKey.Public())
		if (err == nil) != valid {
			panic(fmt.Sprintf("evidence %s: %v", name, err))
		}
		out = append(out, ktEvidence{Name: name, Description: description, Evidence: cborHex(ev), Valid: valid})
	}
	add("split-view", "Two heads of epoch 4 with different chains, both signed by the log.", split, true)
	for _, c := range cases {
		if ev := alarmOf(c); ev != nil && ev.Kind != dearpost.EvidenceSplitView {
			add(c.Name, c.Description, *ev, true)
		}
	}
	// A descriptor signed by another key that claims the same log.
	mk := func(b byte) *dearpost.SeenHead {
		cp := dearpost.Checkpoint{Log: twin.KTLog, Epoch: 5, Time: ktTime(5), Chain: make([]byte, 32)}
		cp.Chain[0] = b
		sig, err := dearpost.SignCheckpoint(twinKey, cp)
		must(err)
		return &dearpost.SeenHead{Log: cp.Log, Epoch: cp.Epoch, Time: cp.Time, Chain: cp.Chain, Sig: sig}
	}
	add("forged-descriptor", "A split view made with a descriptor of the same domain signed by another key.",
		dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: twin, A: mk(1), B: mk(2)}, false)
	// The promise of version 1 against the tree of epoch 3, which kept it.
	head := back.Head
	kept := dearpost.KTEvidence{Kind: dearpost.EvidenceBrokenPromise, Descriptor: desc, Index: pb1.Index,
		First:  &dearpost.KTStatement{Promise: pb1},
		Second: &dearpost.KTStatement{Head: &head, Path: &back.Path, Leaf: back.Leaf, Steps: back.Back}}
	add("kept-promise", "A promise that the tree kept, with the steps the log signed.", kept, false)
	forgedSteps := *back.Back
	forgedSteps.Steps = []dearpost.KTStep{{Epoch: 99, RecordHash: make([]byte, 32)}}
	must(forgedSteps.Sign(twinKey))
	forged := kept
	second := *kept.Second
	second.Steps = &forgedSteps
	forged.Second = &second
	add("steps-not-signed-by-the-log", "A kept promise with invented steps back, signed by another key.", forged, false)
	// A head that commits to heads breaking the rules: time goes back.
	prev := l.heads[1].Head
	bad := prev
	bad.Epoch, bad.Time, bad.Prev = prev.Epoch+1, prev.Time-1, prev.Chain()
	sh := dearpost.SignedHead{Head: bad}
	must(sh.Sign(domainKey))
	b := sh.Seen()
	add("bad-chain", "A signed head of epoch 2 whose time is before that of epoch 1.",
		dearpost.KTEvidence{Kind: dearpost.EvidenceBadChain, Descriptor: desc, B: &b, Heads: []dearpost.TreeHead{prev, bad}}, true)
	// The log signs the checkpoint of a head with another time than the
	// head it names has.
	retimed := func(s dearpost.SeenHead) *dearpost.SeenHead {
		cp := s.Checkpoint()
		cp.Time++
		sig, err := dearpost.SignCheckpoint(domainKey, cp)
		must(err)
		return &dearpost.SeenHead{Log: cp.Log, Gen: cp.Gen, Epoch: cp.Epoch, Time: cp.Time, Chain: cp.Chain, Sig: sig}
	}
	honest2 := l.heads[2].Seen()
	add("bad-chain-time", "A signed checkpoint of epoch 2 whose time differs from the time of the head its chain names.",
		dearpost.KTEvidence{Kind: dearpost.EvidenceBadChain, Descriptor: desc, B: retimed(honest2), Heads: []dearpost.TreeHead{l.heads[1].Head, l.heads[2].Head}}, true)
	add("bad-chain-honest", "Heads that follow the rules, ending at the signed checkpoint of epoch 2 with its time.",
		dearpost.KTEvidence{Kind: dearpost.EvidenceBadChain, Descriptor: desc, B: &honest2, Heads: []dearpost.TreeHead{l.heads[1].Head, l.heads[2].Head}}, false)
	a4 := *split.A
	add("split-view-time", "Two signed checkpoints of epoch 4 with the same chain and different times.",
		dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: desc, A: &a4, B: retimed(a4)}, true)
	add("split-view-same-head", "The same signed checkpoint of epoch 4 twice.",
		dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: desc, A: &a4, B: &a4}, false)
	return out
}

// alarmOf replays a case and returns the evidence its last step raises.
func alarmOf(c ktCase) *dearpost.KTEvidence {
	v := kt.NewVerifier()
	pol, err := ktPolicyFunc(c.Policy)
	must(err)
	v.Policy = pol
	var last error
	for _, s := range c.Steps {
		rec, p, err := ktDecodeStep(s)
		must(err)
		now := time.Unix(int64(s.Now), 0)
		v.Now = func() time.Time { return now }
		_, last = v.VerifyLookup(s.Address, rec, p)
	}
	var alarm *kt.AlarmError
	if errors.As(last, &alarm) {
		return alarm.Evidence
	}
	return nil
}

// lookupAt returns the answer the log gave right after epoch e closed, for
// an address whose versions so far all entered the tree.
func (l *refLog) lookupAt(address string, e uint64) (*dearpost.AddressRecord, dearpost.KTProof) {
	ctx := context.Background()
	head := l.heads[e]
	idx, pi := kt.ProveIndex(l.vrf, address)
	leaf, path, err := kt.Prove(ctx, l.store, e, idx)
	must(err)
	p := dearpost.KTProof{Descriptor: l.desc, Head: head, VRFProof: pi, Path: path, Leaf: leaf.Wire()}
	for _, v := range l.recs[address] {
		if v.rec.Version == leaf.Version {
			rec := v.rec
			return &rec, p
		}
	}
	panic("no record for the leaf")
}

// ktRunHistory replays the checks of a history case. Filled in by the
// generator, it records the outcome and events of each check; for a loaded
// case it returns them for comparison.
func ktRunHistory(hc *ktHistoryCase, domainKey dearpost.HybridPublicKey) ([][]ktEventVec, error) {
	v := kt.NewVerifier()
	var now time.Time
	v.Now = func() time.Time { return now }
	o := kt.Owner{Address: hc.Owner}
	if err := unmarshalHex(hc.Identity, &o.Identity); err != nil {
		return nil, err
	}
	o.Self = unhexMust(hc.Self)
	known := map[string]bool{}
	for _, id := range hc.KnownDevices {
		known[id] = true
	}
	o.KnownDevice = func(id []byte) bool { return known[hx(id)] }
	var all [][]ktEventVec
	for i := range hc.Checks {
		c := &hc.Checks[i]
		now = time.Unix(int64(c.Now), 0)
		if c.Upload != "" {
			var rec dearpost.AddressRecord
			if err := unmarshalHex(c.Upload, &rec); err != nil {
				return nil, err
			}
			v.RecordUpload(hc.Owner, rec)
		}
		if got := v.MonitorSince(hc.Owner); got != c.Since {
			return nil, fmt.Errorf("%s check %d: the device would ask since %d, the case says %d", hc.Name, i, got, c.Since)
		}
		var resp dearpost.KTHistoryResponse
		if err := unmarshalHex(c.Response, &resp); err != nil {
			return nil, err
		}
		evs, err := v.VerifyHistory(o, c.Since, resp)
		expect := "accept"
		switch {
		case err == nil:
		case errors.Is(err, kt.ErrHistorySkipped):
			expect = "skipped"
		case errors.Is(err, kt.ErrHistoryRestart):
			expect = "restart"
		case errors.Is(err, kt.ErrKeyWaits):
			expect = "key-waits"
		default:
			return nil, fmt.Errorf("%s check %d: %w", hc.Name, i, err)
		}
		// The post offices of these cases answer every check.
		if err := v.OwnOverdue(hc.Owner); err != nil {
			return nil, fmt.Errorf("%s check %d: %w", hc.Name, i, err)
		}
		out := []ktEventVec{}
		for _, e := range evs {
			ev := ktEventVec{Kind: string(e.Kind), Version: e.Version, Since: e.Since, Until: e.Until}
			if e.DeviceID != nil {
				ev.DeviceID = hx(e.DeviceID)
			}
			if e.Evidence != nil {
				if err := kt.VerifyEvidence(*e.Evidence, domainKey); err != nil {
					return nil, fmt.Errorf("%s check %d: evidence of %s: %w", hc.Name, i, e.Kind, err)
				}
				ev.Evidence = cborHex(*e.Evidence)
			}
			out = append(out, ev)
		}
		if c.Expect == "" {
			c.Expect, c.Events = expect, out
		} else if c.Expect != expect {
			return nil, fmt.Errorf("%s check %d: got %s, want %s", hc.Name, i, expect, c.Expect)
		}
		all = append(all, out)
	}
	return all, nil
}

func unmarshalHex(s string, v any) error {
	b, err := hex.DecodeString(s)
	if err != nil {
		return err
	}
	return dearpost.Unmarshal(b, v)
}

func unhexMust(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err)
	return b
}

// nodeHash is the value of an inner node (section 16.4): zero if both
// children are zero, else SHA-256(0x01 || left || right).
func nodeHash(l, r kt.Hash) []byte {
	if l.IsZero() && r.IsZero() {
		return make([]byte, 32)
	}
	h := sha256.Sum256(append(append([]byte{0x01}, l[:]...), r[:]...))
	return h[:]
}

func ktIndex(prefix ...byte) kt.Index {
	var x kt.Index
	copy(x[:], prefix)
	return x
}

func ktIndexEnd(last byte) kt.Index {
	var x kt.Index
	x[31] = last
	return x
}

// genTree builds a tree with chosen indexes: two leaves that differ only in
// the last bit, two under the right half, and proofs for every leaf and for
// empty positions next to them.
func genTree(ctx context.Context) ktTreeVec {
	st := kt.NewMemStore()
	leaf := func(n byte, version, epoch uint64, prev kt.Hash) kt.Leaf {
		return kt.Leaf{Version: version, Epoch: epoch, RecordHash: sha256.Sum256([]byte{'r', n, byte(version)}), Prev: prev}
	}
	a, b, c, d := ktIndexEnd(0x00), ktIndexEnd(0x01), ktIndex(0x80), ktIndex(0xc0)
	leaves := map[kt.Index]kt.Leaf{a: leaf(1, 1, 1, kt.Hash{}), b: leaf(2, 1, 1, kt.Hash{}), c: leaf(3, 1, 1, kt.Hash{}), d: leaf(4, 1, 1, kt.Hash{})}
	var changes []kt.Change
	for _, idx := range []kt.Index{a, b, c, d} {
		must(st.PutLeaf(idx, leaves[idx]))
		changes = append(changes, kt.Change{Index: idx, New: leaves[idx]})
	}
	built, err := kt.Build(ctx, st, 1, changes)
	must(err)
	st.PutNodes(1, built.Nodes)
	root := built.NewRoot
	var tv ktTreeVec
	tv.Root = hx(root[:])
	for _, idx := range []kt.Index{a, b, c, d} {
		l := leaves[idx]
		h := l.Hash(idx)
		tv.Leaves = append(tv.Leaves, ktTreeLeaf{Index: hx(idx[:]), Leaf: cborHex(*l.Wire()), Hash: hx(h[:])})
	}
	prove := func(name string, s *kt.MemStore, e uint64, idx kt.Index, want kt.Hash) ktTreeProof {
		l, p, err := kt.Prove(ctx, s, e, idx)
		must(err)
		value := kt.Hash{}
		pr := ktTreeProof{Name: name, Index: hx(idx[:]), Path: cborHex(p), Root: hx(want[:])}
		if l != nil {
			value = l.Hash(idx)
			pr.Leaf = cborHex(*l.Wire())
		}
		got, err := kt.PathRoot(idx, value, p)
		must(err)
		if got != want {
			panic("tree proof " + name)
		}
		return pr
	}
	tv.Proofs = []ktTreeProof{
		prove("inclusion, sibling differs in the last bit", st, 1, a, root),
		prove("inclusion, the other of the last-bit pair", st, 1, b, root),
		prove("inclusion under the right half", st, 1, c, root),
		prove("inclusion, last leaf", st, 1, d, root),
		prove("non-inclusion next to the last-bit pair", st, 1, ktIndexEnd(0x03), root),
		prove("non-inclusion in an empty subtree (prefix 01)", st, 1, ktIndex(0x40), root),
		prove("non-inclusion beside a single leaf (prefix 101)", st, 1, ktIndex(0xa0), root),
		prove("non-inclusion at the top of the index space", st, 1, ktIndex(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), root),
	}
	tv.Empty = prove("the empty tree", kt.NewMemStore(), 0, ktIndex(0x12, 0x34), kt.Hash{})

	// Epoch 2: b gets version 2 and a new leaf appears in the empty subtree.
	x := ktIndex(0x40)
	nb := leaf(2, 2, 2, leaves[b].History())
	nx := leaf(5, 1, 2, kt.Hash{})
	ob := leaves[b]
	upd := []kt.Change{{Index: b, Old: &ob, New: nb}, {Index: x, New: nx}}
	sort.Slice(upd, func(i, j int) bool { return bytes.Compare(upd[i].Index[:], upd[j].Index[:]) < 0 })
	for _, ch := range upd {
		must(st.PutLeaf(ch.Index, ch.New))
	}
	built2, err := kt.Build(ctx, st, 2, upd)
	must(err)
	var wire []dearpost.KTChange
	idxs := make([]kt.Index, len(upd))
	olds := make([]kt.Hash, len(upd))
	news := make([]kt.Hash, len(upd))
	for i, ch := range upd {
		kc := dearpost.KTChange{Index: append([]byte(nil), ch.Index[:]...), New: *ch.New.Wire()}
		if ch.Old != nil {
			kc.Old = ch.Old.Wire()
			olds[i] = ch.Old.Hash(ch.Index)
		}
		idxs[i], news[i] = ch.Index, ch.New.Hash(ch.Index)
		wire = append(wire, kc)
	}
	or, nr, err := kt.UpdateRoots(idxs, olds, news, built2.Path)
	must(err)
	if or != root || nr != built2.NewRoot {
		panic("update roots")
	}
	tv.Update = ktTreeUpdate{Changes: cborHex(wire), Path: cborHex(built2.Path), OldRoot: hx(or[:]), NewRoot: hx(nr[:])}
	return tv
}

// rfc9381Examples are the ECVRF-EDWARDS25519-SHA512-TAI examples of
// RFC 9381, appendix B.3.
var rfc9381Examples = []ktVRFCase{
	{
		SK:    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		PK:    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		Alpha: "",
		Pi:    "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
		Beta:  "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae",
	},
	{
		SK:    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		PK:    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		Alpha: "72",
		Pi:    "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
		Beta:  "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848a0bef4553a41befc57663b56373a5031",
	},
	{
		SK:    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
		PK:    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
		Alpha: "af82",
		Pi:    "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e",
		Beta:  "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c452118fec1219202a0edcf038bb6373241578be7217ba85a2687f7a0310b2df19f",
	},
}

// genKTFile writes the vectors to a file or stdout.
func genKTFile(path string) {
	if path == "" || path == "-" {
		genKT(os.Stdout)
		return
	}
	var buf bytes.Buffer
	genKT(&buf)
	must(os.WriteFile(path, buf.Bytes(), 0o644))
}
