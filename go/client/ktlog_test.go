package client

import (
	"context"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
	"github.com/DearPost/protocol/go/vrf"
)

// testLog is the key transparency log of a test post office whose tree is
// still empty: every version of an address waits for the tree, version i
// for epoch i, so an answer carries the earlier versions as steps ahead and
// the promise of the last one (section 16.7). Every post office keeps a
// log, and clients accept no record without a proof.
type testLog struct {
	key  *dearpost.SigningKey
	vrf  *vrf.PrivateKey
	desc dearpost.OfficeDescriptor
	head dearpost.SignedHead
	path dearpost.KTPath
}

func newTestLog(t *testing.T, domain string, now time.Time) *testLog {
	t.Helper()
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := vrf.NewPrivateKey(dearpost.RandomBytes(vrf.SecretKeySize))
	if err != nil {
		t.Fatal(err)
	}
	l := &testLog{key: key, vrf: k}
	l.desc = dearpost.OfficeDescriptor{V: dearpost.Version, Domain: domain, API: "https://" + domain, DomainKey: key.Public(),
		KT: true, KTLog: domain, VRFKey: k.Public(), ValidUntil: uint64(now.Add(24 * time.Hour).Unix())}
	if err := l.desc.Sign(key); err != nil {
		t.Fatal(err)
	}
	l.head = dearpost.SignedHead{Head: kt.Genesis(domain, 0, k.Public(), now, 0, kt.Hash{}), Cosigs: []dearpost.Cosignature{}}
	if err := l.head.Sign(key); err != nil {
		t.Fatal(err)
	}
	return l
}

// proof answers for an address whose versions so far are recs (version
// i+1 at i), or, without recs, proves that it does not exist.
func (l *testLog) proof(t *testing.T, address string, recs []dearpost.AddressRecord) *dearpost.KTProof {
	t.Helper()
	idx, pi := kt.ProveIndex(l.vrf, address)
	_, path, err := kt.Prove(context.Background(), kt.NewMemStore(), 0, idx)
	if err != nil {
		t.Fatal(err)
	}
	p := &dearpost.KTProof{Descriptor: l.desc, Head: l.head, VRFProof: pi, Path: path}
	if len(recs) == 0 {
		return p
	}
	var h kt.Hash
	for i, r := range recs {
		rh := kt.RecordHash(r)
		h = kt.HistoryHash(r.Version, uint64(i+1), rh, h)
		if i < len(recs)-1 {
			p.Ahead = append(p.Ahead, dearpost.KTStep{Epoch: uint64(i + 1), RecordHash: rh[:]})
		}
	}
	last := recs[len(recs)-1]
	pb := dearpost.PendingBinding{Log: l.desc.KTLog, Index: idx[:], Version: last.Version, History: h[:], Epoch: uint64(len(recs))}
	if err := pb.Sign(l.key); err != nil {
		t.Fatal(err)
	}
	p.Pending = &pb
	return p
}
