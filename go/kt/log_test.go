package kt

import (
	"bytes"
	"context"
	"sort"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/vrf"
)

// testLog is a straightforward in-memory log that follows section 16 and
// can be told to misbehave.
type testLog struct {
	t     testing.TB
	name  string
	key   *dearpost.SigningKey
	vrf   *vrf.PrivateKey
	desc  dearpost.OfficeDescriptor
	store *MemStore
	heads []dearpost.SignedHead
	recs  map[string][]version
	upd   map[uint64]dearpost.KTUpdate
	now   *time.Time
	// drop makes Close leave out the next version of these addresses.
	drop map[string]bool
	gen  uint64
}

// id names the log in a client's state.
func (l *testLog) id() string { return logID(l.name, l.key.Public().Fingerprint()) }

type version struct {
	rec     dearpost.AddressRecord
	epoch   uint64
	history Hash
	promise dearpost.PendingBinding
}

var testVRFSeed = bytes.Repeat([]byte{7}, 32)

func newTestLog(t testing.TB, name string, key *dearpost.SigningKey, now *time.Time) *testLog {
	return newTestLogGen(t, name, key, now, 0, nil)
}

// newTestLogGen starts generation gen of a log at *now, with the given
// records in its tree of epoch 0 (section 16.12).
func newTestLogGen(t testing.TB, name string, key *dearpost.SigningKey, now *time.Time, gen uint64, initial []dearpost.AddressRecord) *testLog {
	t.Helper()
	k, err := vrf.NewPrivateKey(testVRFSeed)
	if err != nil {
		t.Fatal(err)
	}
	l := &testLog{t: t, name: name, key: key, vrf: k, store: NewMemStore(), recs: map[string][]version{}, upd: map[uint64]dearpost.KTUpdate{}, now: now, drop: map[string]bool{}, gen: gen}
	l.desc = dearpost.OfficeDescriptor{V: dearpost.Version, Domain: name, API: "https://" + name, DomainKey: key.Public(),
		VRFKey: k.Public(), KT: true, KTLog: name, KTGeneration: gen, KTStart: uint64(now.Unix()), ValidUntil: uint64(now.Add(365 * 24 * time.Hour).Unix())}
	if err := l.desc.Sign(key); err != nil {
		t.Fatal(err)
	}
	var root Hash
	if len(initial) > 0 {
		var changes []Change
		for _, r := range initial {
			idx, _ := ProveIndex(k, r.Address)
			leaf := Leaf{Version: r.Version, Epoch: 0, RecordHash: RecordHash(r)}
			if err := l.store.PutLeaf(idx, leaf); err != nil {
				t.Fatal(err)
			}
			changes = append(changes, Change{Index: idx, New: leaf})
			l.recs[r.Address] = []version{{rec: r, epoch: 0, history: leaf.History()}}
		}
		sort.Slice(changes, func(i, j int) bool { return bytes.Compare(changes[i].Index[:], changes[j].Index[:]) < 0 })
		b, err := Build(context.Background(), l.store, 0, changes)
		if err != nil {
			t.Fatal(err)
		}
		l.store.PutNodes(0, b.Nodes)
		root = b.NewRoot
	}
	g := dearpost.SignedHead{Head: Genesis(name, gen, k.Public(), *now, uint64(len(initial)), root), Cosigs: []dearpost.Cosignature{}}
	if err := g.Sign(key); err != nil {
		t.Fatal(err)
	}
	l.heads = []dearpost.SignedHead{g}
	return l
}

func (l *testLog) open() uint64              { return uint64(len(l.heads)) }
func (l *testLog) head() dearpost.SignedHead { return l.heads[len(l.heads)-1] }

func (l *testLog) put(rec dearpost.AddressRecord) dearpost.PendingBinding {
	vs := l.recs[rec.Address]
	e := l.open()
	var prev Hash
	if n := len(vs); n > 0 {
		if vs[n-1].epoch >= e {
			e = vs[n-1].epoch + 1
		}
		prev = vs[n-1].history
	}
	idx, _ := ProveIndex(l.vrf, rec.Address)
	h := HistoryHash(rec.Version, e, RecordHash(rec), prev)
	pb := dearpost.PendingBinding{Log: l.name, Gen: l.gen, Index: idx[:], Version: rec.Version, History: h[:], Epoch: e}
	if err := pb.Sign(l.key); err != nil {
		l.t.Fatal(err)
	}
	l.recs[rec.Address] = append(vs, version{rec, e, h, pb})
	return pb
}

func (l *testLog) close() {
	ctx := context.Background()
	e := l.open()
	var changes []Change
	var added uint64
	addrs := make([]string, 0, len(l.recs))
	for a := range l.recs {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		for i, v := range l.recs[a] {
			if v.epoch != e {
				continue
			}
			if l.drop[a] {
				delete(l.drop, a)
				continue
			}
			idx, _ := ProveIndex(l.vrf, a)
			c := Change{Index: idx, New: Leaf{Version: v.rec.Version, Epoch: e, RecordHash: RecordHash(v.rec)}}
			if old, ok, _ := l.store.Leaf(ctx, idx, e-1); ok {
				o := old
				c.Old = &o
				c.New.Prev = old.History()
			} else {
				added++
				if i > 0 {
					c.New.Prev = l.recs[a][i-1].history
				}
			}
			changes = append(changes, c)
		}
	}
	sort.Slice(changes, func(i, j int) bool { return bytes.Compare(changes[i].Index[:], changes[j].Index[:]) < 0 })
	prev := l.head().Head
	root, _ := HashFrom(prev.Root)
	var path dearpost.KTPath
	if len(changes) > 0 {
		for _, c := range changes {
			if err := l.store.PutLeaf(c.Index, c.New); err != nil {
				l.t.Fatal(err)
			}
		}
		b, err := Build(ctx, l.store, e, changes)
		if err != nil {
			l.t.Fatal(err)
		}
		l.store.PutNodes(e, b.Nodes)
		root, path = b.NewRoot, b.Path
	}
	h := dearpost.SignedHead{Head: dearpost.TreeHead{V: dearpost.Version, Log: l.name, Gen: l.gen, Epoch: e, Time: uint64(l.now.Unix()),
		Size: prev.Size + added, Root: root[:], VRFKey: l.vrf.Public(), Prev: prev.Chain()}, Cosigs: []dearpost.Cosignature{}}
	if err := h.Sign(l.key); err != nil {
		l.t.Fatal(err)
	}
	l.heads = append(l.heads, h)
	u := dearpost.KTUpdate{Head: h, Path: path, Changes: []dearpost.KTChange{}}
	for _, c := range changes {
		kc := dearpost.KTChange{Index: clone(c.Index[:]), New: *c.New.Wire()}
		if c.Old != nil {
			kc.Old = c.Old.Wire()
		}
		u.Changes = append(u.Changes, kc)
	}
	l.upd[e] = u
}

// lookup answers like a post office: the current record and its proof.
func (l *testLog) lookup(address string, since uint64) (*dearpost.AddressRecord, *dearpost.KTProof) {
	ctx := context.Background()
	head := l.head()
	idx, pi := ProveIndex(l.vrf, address)
	leaf, path, err := Prove(ctx, l.store, head.Head.Epoch, idx)
	if err != nil {
		l.t.Fatal(err)
	}
	p := &dearpost.KTProof{Descriptor: l.desc, Head: head, VRFProof: pi, Path: path}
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
		if ver == since {
			base = hb(v.history)
		}
		switch {
		case ver > since && ver < lv:
			back = append(back, dearpost.KTStep{Epoch: v.epoch, RecordHash: hb(RecordHash(v.rec))})
		case ver > lv && ver < cur.rec.Version:
			p.Ahead = append(p.Ahead, dearpost.KTStep{Epoch: v.epoch, RecordHash: hb(RecordHash(v.rec))})
		}
	}
	if since >= 1 && since+1 < lv && base != nil {
		p.Back = l.steps(idx, head.Head.Epoch, since, base, back)
	}
	if cur.rec.Version > lv {
		pb := cur.promise
		p.Pending = &pb
	}
	rec := cur.rec
	return &rec, p
}

// steps signs the versions between since and the leaf, as a post office
// serves them.
func (l *testLog) steps(idx Index, epoch, since uint64, base []byte, steps []dearpost.KTStep) *dearpost.KTSteps {
	s := &dearpost.KTSteps{Log: l.name, Gen: l.gen, Index: clone(idx[:]), Epoch: epoch, Version: since, Base: base, Steps: steps}
	if err := s.Sign(l.key); err != nil {
		l.t.Fatal(err)
	}
	return s
}

// history answers like a post office: the versions after since, from the
// first one it holds, or the current one alone when since is not lower.
func (l *testLog) history(address string, since uint64) dearpost.KTHistoryResponse {
	rec, p := l.lookup(address, since)
	resp := dearpost.KTHistoryResponse{Lookup: dearpost.LookupResponse{Record: *rec, KTProof: p}}
	vs := l.recs[address]
	var prev Hash
	for _, v := range vs {
		if v.rec.Version > since {
			if resp.Versions == nil {
				resp.From, resp.Base = v.rec.Version-1, hb(prev)
			}
			resp.Versions = append(resp.Versions, dearpost.KTVersion{Epoch: v.epoch, Record: v.rec})
		}
		prev = v.history
	}
	if resp.Versions == nil {
		resp.From, resp.Base = rec.Version, hb(prev)
	}
	return resp
}

func (l *testLog) headRange(from, to uint64) dearpost.KTHeadsResponse {
	last := l.heads[to]
	r := dearpost.KTHeadsResponse{Descriptor: l.desc, Last: &last}
	for e := from; e <= to; e++ {
		r.Heads = append(r.Heads, l.heads[e].Head)
	}
	return r
}

func hb(h Hash) []byte { return clone(h[:]) }

// person is an owner with one device.
type person struct {
	identity *dearpost.SigningKey
	dev      *dearpost.Device
	address  string
	version  uint64
	devices  []dearpost.DeviceCertificate
}

func newPerson(t *testing.T, address string, now time.Time) *person {
	t.Helper()
	d, err := dearpost.NewDevice(address, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return &person{identity: d.Identity, dev: d, address: d.Address, devices: []dearpost.DeviceCertificate{d.Cert}}
}

// next returns the next version of the person's record.
func (p *person) next(t *testing.T, extra ...dearpost.DeviceCertificate) dearpost.AddressRecord {
	t.Helper()
	p.version++
	p.devices = append(p.devices, extra...)
	r, err := dearpost.NewRecord(p.identity, p.address, p.version, p.devices, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
