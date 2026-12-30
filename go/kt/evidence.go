package kt

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Evidence (PROTOCOL.md, section 16.11).

// ErrNotEvidence reports evidence that proves nothing.
var ErrNotEvidence = errors.New("kt: not valid evidence")

func notEvidence(why string) error { return errors.Join(ErrNotEvidence, errors.New(why)) }

// VerifyEvidence checks evidence against the domain key the verifier
// trusts for the log: the key the client pinned for the log's domain, or
// the key whose fingerprint the post office directory lists. It returns
// nil if the evidence proves what its kind says. Nothing the evidence
// carries is trusted on its own: a descriptor signed by any other key
// proves nothing.
func VerifyEvidence(ev dearpost.KTEvidence, trusted dearpost.HybridPublicKey) error {
	d := ev.Descriptor
	// The descriptor binds the log to its key; it may have expired since.
	if err := d.Verify(time.Unix(int64(d.ValidUntil), 0)); err != nil || !d.KT || d.KTLog == "" {
		return notEvidence("descriptor")
	}
	if !d.DomainKey.Equal(trusted) {
		return notEvidence("descriptor is not signed by the trusted domain key")
	}
	key, log := d.DomainKey, d.KTLog
	switch ev.Kind {
	case dearpost.EvidenceSplitView:
		return splitView(ev, key, log)
	case dearpost.EvidenceBadChain:
		return badChain(ev, key, log)
	case dearpost.EvidenceBrokenPromise, dearpost.EvidenceRewrittenHistory:
		return conflict(ev, key, log)
	case dearpost.EvidencePublishedVersion:
		return publishedVersion(ev, key, log)
	case dearpost.EvidenceBadGeneration:
		return badGeneration(ev, key, log)
	}
	return notEvidence("unknown kind")
}

func seenOK(s *dearpost.SeenHead, key dearpost.HybridPublicKey, log string) bool {
	return s != nil && s.Log == log && len(s.Chain) == dearpost.KTHashSize && s.Verify(key) == nil
}

// names reports whether the log signed s for what its head h says; that
// its chain is the one of h is checked before.
func names(s dearpost.SeenHead, h dearpost.TreeHead) bool {
	return s.Log == h.Log && s.Gen == h.Gen && s.Time == h.Time
}

// linkedTo checks that heads are linked consecutive heads from epoch first
// to the head of b, which they end at.
func linkedTo(heads []dearpost.TreeHead, first uint64, b *dearpost.SeenHead) error {
	if len(heads) == 0 || heads[0].Epoch != first || uint64(len(heads)) != b.Epoch-first+1 {
		return notEvidence("heads do not cover the epochs")
	}
	if CheckLinks(heads) != nil {
		return notEvidence("heads do not link")
	}
	if !bytes.Equal(heads[len(heads)-1].Chain(), b.Chain) {
		return notEvidence("heads do not end at b")
	}
	return nil
}

// splitView: two signed heads of one log that cannot both be true. Only
// hash links are needed: a chain that breaks other rules is evidence of
// its own (bad-chain).
func splitView(ev dearpost.KTEvidence, key dearpost.HybridPublicKey, log string) error {
	a, b := ev.A, ev.B
	if !seenOK(a, key, log) || !seenOK(b, key, log) || a.Gen != b.Gen {
		return notEvidence("heads")
	}
	if a.Epoch == b.Epoch {
		// One head per epoch: another chain, or the same chain signed with
		// another time, is a second head.
		if bytes.Equal(a.Chain, b.Chain) && a.Time == b.Time {
			return notEvidence("same head twice")
		}
		return nil
	}
	if a.Epoch > b.Epoch {
		return notEvidence("a is later than b")
	}
	if err := linkedTo(ev.Heads, a.Epoch, b); err != nil {
		return err
	}
	if bytes.Equal(ev.Heads[0].Chain(), a.Chain) {
		return notEvidence("b continues a")
	}
	return nil
}

// badChain: a signed head that commits, through its chain, to heads that
// break the rules of section 16.5, or whose signed time, log or generation
// is not that of the head it names.
func badChain(ev dearpost.KTEvidence, key dearpost.HybridPublicKey, log string) error {
	b := ev.B
	if !seenOK(b, key, log) || len(ev.Heads) == 0 {
		return notEvidence("head")
	}
	if err := linkedTo(ev.Heads, ev.Heads[0].Epoch, b); err != nil {
		return err
	}
	if CheckChain(ev.Heads) == nil && names(*b, ev.Heads[len(ev.Heads)-1]) {
		return notEvidence("the heads follow the rules")
	}
	return nil
}

// badGeneration: the log ran two generations at once (section 16.12). a is
// a signed head of one generation; either b is a signed head of a later
// generation with an earlier time, or the descriptor names a later
// generation that starts before a's time.
func badGeneration(ev dearpost.KTEvidence, key dearpost.HybridPublicKey, log string) error {
	d, a, b := ev.Descriptor, ev.A, ev.B
	if !seenOK(a, key, log) {
		return notEvidence("head")
	}
	if b != nil {
		if !seenOK(b, key, log) || b.Gen <= a.Gen || b.Time >= a.Time {
			return notEvidence("the later generation is not earlier than the head")
		}
		return nil
	}
	if d.KTGeneration <= a.Gen || d.KTStart >= a.Time {
		return notEvidence("the generation started after the head")
	}
	return nil
}

// facts is what one or more statements of a log say about one index: the
// exact version in the tree of some epochs, and the history of versions.
type facts struct {
	gen     uint64
	genSet  bool
	tree    []treeFact
	history map[uint64]Hash
	clash   string // set when two facts contradict each other
}

type treeFact struct{ epoch, version uint64 }

func newFacts() *facts { return &facts{history: map[uint64]Hash{0: zero}} }

func (f *facts) setGen(g uint64) error {
	if f.genSet && f.gen != g {
		return errors.New("statements of different generations")
	}
	f.gen, f.genSet = g, true
	return nil
}

func (f *facts) addHistory(version uint64, h Hash) {
	if old, ok := f.history[version]; ok {
		if old != h && f.clash == "" {
			f.clash = fmt.Sprintf("two histories of version %d", version)
		}
		return
	}
	f.history[version] = h
}

func (f *facts) addTree(epoch, version uint64) {
	for _, t := range f.tree {
		if f.clash == "" && ((t.epoch <= epoch && version < t.version) || (epoch <= t.epoch && t.version < version)) {
			f.clash = fmt.Sprintf("version %d in the tree of epoch %d, version %d in epoch %d", t.version, t.epoch, version, epoch)
		}
	}
	f.tree = append(f.tree, treeFact{epoch, version})
}

// statementView is a checked statement.
type statementView struct {
	head *dearpost.SignedHead
	leaf *Leaf
}

// add checks a statement about idx and adds what it says to f. It fails if
// any part of the statement is not signed by the log or does not fit
// together; a statement whose signed parts contradict each other is not an
// error but a clash in f.
func (f *facts) add(st *dearpost.KTStatement, idx Index, key dearpost.HybridPublicKey, log string) (statementView, error) {
	var sv statementView
	if st == nil {
		return sv, errors.New("no statement")
	}
	var l uint64
	var lh Hash
	if st.Head != nil {
		h := st.Head
		if h.Head.Log != log || h.Verify(key) != nil || st.Path == nil {
			return sv, errors.New("head")
		}
		if err := f.setGen(h.Head.Gen); err != nil {
			return sv, err
		}
		value := zero
		if st.Leaf != nil {
			leaf, err := LeafFromWire(st.Leaf)
			if err != nil || leaf.Epoch > h.Head.Epoch {
				return sv, errors.New("leaf")
			}
			sv.leaf, value = &leaf, leaf.Hash(idx)
			l, lh = leaf.Version, leaf.History()
		}
		root, err := PathRoot(idx, value, *st.Path)
		if err != nil || !bytes.Equal(root[:], h.Head.Root) {
			return sv, errors.New("path")
		}
		sv.head = h
		f.addTree(h.Head.Epoch, l)
		if sv.leaf != nil {
			f.addHistory(l, lh)
			f.addHistory(l-1, sv.leaf.Prev)
		}
	} else if st.Leaf != nil || st.Path != nil || st.Steps != nil {
		return sv, errors.New("leaf without a head")
	}
	if s := st.Steps; s != nil {
		if sv.leaf == nil || s.Log != log || s.Verify(key) != nil || !bytes.Equal(s.Index, idx[:]) ||
			s.Epoch != sv.head.Head.Epoch || s.Version+uint64(len(s.Steps))+1 != l {
			return sv, errors.New("steps")
		}
		if err := f.setGen(s.Gen); err != nil {
			return sv, err
		}
		steps, _ := StepsFromWire(s.Steps)
		h, _ := HashFrom(s.Base)
		f.addHistory(s.Version, h)
		for i, x := range steps {
			v := s.Version + 1 + uint64(i)
			h = HistoryHash(v, x.Epoch, x.RecordHash, h)
			f.addHistory(v, h)
		}
	}
	if pr := st.Promise; pr != nil {
		if pr.Log != log || pr.Verify(key) != nil || !bytes.Equal(pr.Index, idx[:]) {
			return sv, errors.New("promise")
		}
		if err := f.setGen(pr.Gen); err != nil {
			return sv, err
		}
		promised, _ := HashFrom(pr.History)
		if len(st.Ahead) > 0 {
			// The versions between the leaf and the promise, the promised
			// one last, are bound by folding onto both signed ends.
			ahead, err := StepsFromWire(st.Ahead)
			if err != nil || uint64(len(ahead)) > pr.Version || (sv.leaf != nil && pr.Version-uint64(len(ahead)) != l) || ahead[len(ahead)-1].Epoch != pr.Epoch {
				return sv, errors.New("ahead")
			}
			first := pr.Version - uint64(len(ahead)) + 1
			hs := make([]Hash, len(ahead))
			h := lh
			for i, x := range ahead {
				h = HistoryHash(first+uint64(i), x.Epoch, x.RecordHash, h)
				hs[i] = h
			}
			if h != promised {
				return sv, errors.New("ahead does not lead to the promise")
			}
			for i, h := range hs {
				f.addHistory(first+uint64(i), h)
			}
		}
		f.addHistory(pr.Version, promised)
		f.addTree(pr.Epoch, pr.Version)
	} else if len(st.Ahead) > 0 {
		return sv, errors.New("ahead without a promise")
	}
	return sv, nil
}

// conflict: two statements of a log about one index that cannot both be
// true: two histories of one version, or a version that goes back in a
// later tree, including a promise the tree of its epoch does not keep.
// One statement may suffice when its own signed parts contradict.
func conflict(ev dearpost.KTEvidence, key dearpost.HybridPublicKey, log string) error {
	idx, err := IndexFrom(ev.Index)
	if err != nil {
		return notEvidence("index")
	}
	f := newFacts()
	if _, err := f.add(ev.First, idx, key, log); err != nil {
		return notEvidence("first statement: " + err.Error())
	}
	if ev.Second != nil {
		if _, err := f.add(ev.Second, idx, key, log); err != nil {
			return notEvidence("second statement: " + err.Error())
		}
	}
	if f.clash == "" {
		return notEvidence("the statements agree")
	}
	return nil
}

// publishedVersion: the log published (or promised) the given versions of
// an address. The VRF proof binds the address to the index.
func publishedVersion(ev dearpost.KTEvidence, key dearpost.HybridPublicKey, log string) error {
	st := ev.First
	if st == nil || st.Head == nil {
		return notEvidence("statement")
	}
	idx, err := VerifyIndex(st.Head.Head.VRFKey, ev.Address, ev.VRFProof)
	if err != nil || !bytes.Equal(idx[:], ev.Index) {
		return notEvidence("VRF proof")
	}
	f := newFacts()
	if _, err := f.add(st, idx, key, log); err != nil {
		return notEvidence("statement: " + err.Error())
	}
	if f.clash != "" {
		return notEvidence("the statement contradicts itself")
	}
	base, err := HashFrom(ev.Base)
	if err != nil || len(ev.Versions) == 0 {
		return notEvidence("versions")
	}
	hist := base
	var last uint64
	for i, kv := range ev.Versions {
		r := kv.Record
		if i > 0 && r.Version != last+1 {
			return notEvidence("versions not consecutive")
		}
		if r.Address != ev.Address || r.Verify() != nil {
			return notEvidence("record")
		}
		hist = HistoryHash(r.Version, kv.Epoch, RecordHash(r), hist)
		last = r.Version
	}
	// Folding onto an unsigned base reaches a signed history only if the
	// versions are the ones the log committed to.
	if h, ok := f.history[last]; !ok || h != hist || last == 0 {
		return notEvidence("versions do not reach what the log signed")
	}
	return nil
}
