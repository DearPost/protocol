package kt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/DearPost/protocol/go/dearpost"
)

// A post office keeps its tree in a Store. The structure of the tree is
// implied by the set of leaf indexes; the store only caches the values of
// inner nodes where two non-empty subtrees meet ("branching nodes"). Leaves
// are never removed, so a branching node, once created, stays one forever.
// Every read names an epoch, so that a new epoch can be built while proofs
// are served for the published one.

// NodeKey names a branching node: its depth and the bits of its prefix.
type NodeKey struct {
	Depth  uint8
	Prefix Index // bits from Depth on are zero
}

// KeyAt returns the key of the node at depth d on the path of x.
func KeyAt(d int, x *Index) NodeKey {
	lo, _ := rangeAt(x, d)
	return NodeKey{Depth: uint8(d), Prefix: lo}
}

// Bytes encodes the key as the depth byte followed by the prefix bytes that
// hold its bits.
func (k NodeKey) Bytes() []byte {
	n := (int(k.Depth) + 7) / 8
	out := make([]byte, 1+n)
	out[0] = k.Depth
	copy(out[1:], k.Prefix[:n])
	return out
}

// Store gives read access to the leaves and branching nodes of a tree as
// they were at the end of an epoch.
type Store interface {
	// First and Last return the lowest and highest index in [lo, hi] that
	// holds a leaf at epoch e.
	First(ctx context.Context, lo, hi Index, e uint64) (Index, bool, error)
	Last(ctx context.Context, lo, hi Index, e uint64) (Index, bool, error)
	// Leaf returns the leaf at idx as it was at epoch e.
	Leaf(ctx context.Context, idx Index, e uint64) (Leaf, bool, error)
	// Node returns the value of a branching node as it was at epoch e.
	Node(ctx context.Context, key NodeKey, e uint64) (Hash, error)
}

// ErrInconsistent reports a store whose contents contradict each other.
var ErrInconsistent = errors.New("kt: inconsistent tree store")

// subtree returns the value of the subtree at depth d whose lowest and
// highest leaves are first and last.
func subtree(ctx context.Context, s Store, e uint64, d int, first, last Index) (Hash, error) {
	if first == last {
		l, ok, err := s.Leaf(ctx, first, e)
		if err != nil {
			return zero, err
		}
		if !ok {
			return zero, fmt.Errorf("%w: leaf missing", ErrInconsistent)
		}
		return fold(l.Hash(first), 256, d, &first), nil
	}
	L := lcp(&first, &last)
	h, err := s.Node(ctx, KeyAt(L, &first), e)
	if err != nil {
		return zero, err
	}
	return fold(h, L, d, &first), nil
}

func bounds(ctx context.Context, s Store, e uint64, lo, hi Index) (first, last Index, ok bool, err error) {
	first, ok, err = s.First(ctx, lo, hi, e)
	if err != nil || !ok {
		return
	}
	last, ok, err = s.Last(ctx, lo, hi, e)
	if err == nil && !ok {
		err = fmt.Errorf("%w: range has a first but no last leaf", ErrInconsistent)
	}
	return
}

// Root returns the root of the tree at epoch e.
func Root(ctx context.Context, s Store, e uint64) (Hash, error) {
	var all Index
	lo, hi := rangeAt(&all, 0)
	first, last, ok, err := bounds(ctx, s, e, lo, hi)
	if err != nil || !ok {
		return zero, err
	}
	return subtree(ctx, s, e, 0, first, last)
}

// Prove returns the leaf at idx at epoch e, if any, and the path that
// proves it (or the empty position) against the root of that epoch.
func Prove(ctx context.Context, s Store, e uint64, idx Index) (*Leaf, dearpost.KTPath, error) {
	var sib [256]Hash
	finish := func(l *Leaf) (*Leaf, dearpost.KTPath, error) {
		var w pathWriter
		for d := 0; d < 256; d++ {
			w.off(sib[d])
		}
		return l, w.path(), nil
	}
	lo, hi := rangeAt(&idx, 0)
	first, last, ok, err := bounds(ctx, s, e, lo, hi)
	if err != nil {
		return nil, dearpost.KTPath{}, err
	}
	if !ok {
		return finish(nil)
	}
	for {
		if first == last {
			if first == idx {
				l, ok, err := s.Leaf(ctx, idx, e)
				if err != nil {
					return nil, dearpost.KTPath{}, err
				}
				if !ok {
					return nil, dearpost.KTPath{}, fmt.Errorf("%w: leaf missing", ErrInconsistent)
				}
				return finish(&l)
			}
			j := lcp(&first, &idx)
			h, err := subtree(ctx, s, e, j+1, first, first)
			if err != nil {
				return nil, dearpost.KTPath{}, err
			}
			sib[j] = h
			return finish(nil)
		}
		L := lcp(&first, &last)
		if j := lcp(&idx, &first); j < L {
			h, err := subtree(ctx, s, e, j+1, first, last)
			if err != nil {
				return nil, dearpost.KTPath{}, err
			}
			sib[j] = h
			return finish(nil)
		}
		llo, lhi := childRange(&first, L, 0)
		rlo, rhi := childRange(&first, L, 1)
		lLast, ok1, err := s.Last(ctx, llo, lhi, e)
		if err != nil {
			return nil, dearpost.KTPath{}, err
		}
		rFirst, ok2, err := s.First(ctx, rlo, rhi, e)
		if err != nil {
			return nil, dearpost.KTPath{}, err
		}
		if !ok1 || !ok2 {
			return nil, dearpost.KTPath{}, fmt.Errorf("%w: branching node with an empty side", ErrInconsistent)
		}
		var off Hash
		if bit(&idx, L) == 0 {
			off, err = subtree(ctx, s, e, L+1, rFirst, last)
			last = lLast
		} else {
			off, err = subtree(ctx, s, e, L+1, first, lLast)
			first = rFirst
		}
		if err != nil {
			return nil, dearpost.KTPath{}, err
		}
		sib[L] = off
	}
}

// Change is one leaf that changes in an epoch.
type Change struct {
	Index Index
	Old   *Leaf // nil when the leaf is new
	New   Leaf
}

// NodeWrite is a branching node value to store for the new epoch.
type NodeWrite struct {
	Key  NodeKey
	Hash Hash
}

// Built is the result of applying an epoch's changes.
type Built struct {
	OldRoot Hash
	NewRoot Hash
	Path    dearpost.KTPath // for the changed indexes, against OldRoot
	Nodes   []NodeWrite     // branching nodes on changed paths, with their new values
}

// Build applies changes to the tree. The store must already show the new
// set of leaves at epoch e (new leaves included), the old values of changed
// leaves for epochs before e, and branching node values up to epoch e-1.
// changes must be sorted by index without repeats.
func Build(ctx context.Context, s Store, e uint64, changes []Change) (Built, error) {
	if len(changes) == 0 {
		return Built{}, errors.New("kt: no changes to build")
	}
	for i := 1; i < len(changes); i++ {
		if bytes.Compare(changes[i-1].Index[:], changes[i].Index[:]) >= 0 {
			return Built{}, errors.New("kt: changes not sorted or repeated")
		}
	}
	b := builder{ctx: ctx, s: s, e: e, ch: changes}
	var all Index
	lo, hi := rangeAt(&all, 0)
	first, last, ok, err := bounds(ctx, s, e, lo, hi)
	if err != nil {
		return Built{}, err
	}
	if !ok {
		return Built{}, fmt.Errorf("%w: changed leaves are not in the store", ErrInconsistent)
	}
	root, err := b.walk(0, 0, len(changes), first, last)
	if err != nil {
		return Built{}, err
	}
	return Built{OldRoot: root.a, NewRoot: root.b, Path: b.w.path(), Nodes: b.nodes}, nil
}

type builder struct {
	ctx   context.Context
	s     Store
	e     uint64
	ch    []Change
	w     pathWriter
	nodes []NodeWrite
}

// walk handles the subtree at depth d that holds changes[lo:hi] and whose
// lowest and highest leaves at epoch e are first and last.
func (b *builder) walk(d, lo, hi int, first, last Index) (pair, error) {
	if first == last {
		if hi-lo != 1 || b.ch[lo].Index != first {
			return pair{}, fmt.Errorf("%w: changed leaf missing from the store", ErrInconsistent)
		}
		b.w.empty(256 - d)
		c := &b.ch[lo]
		var oh Hash
		if c.Old != nil {
			oh = c.Old.Hash(c.Index)
		}
		return pair{fold(oh, 256, d, &first), fold(c.New.Hash(c.Index), 256, d, &first)}, nil
	}
	L := lcp(&first, &last)
	b.w.empty(L - d)
	split := lo + sort.Search(hi-lo, func(i int) bool { return bit(&b.ch[lo+i].Index, L) == 1 })
	llo, lhi := childRange(&first, L, 0)
	rlo, rhi := childRange(&first, L, 1)
	lLast, ok1, err := b.s.Last(b.ctx, llo, lhi, b.e)
	if err != nil {
		return pair{}, err
	}
	rFirst, ok2, err := b.s.First(b.ctx, rlo, rhi, b.e)
	if err != nil {
		return pair{}, err
	}
	if !ok1 || !ok2 {
		return pair{}, fmt.Errorf("%w: branching node with an empty side", ErrInconsistent)
	}
	var l, r pair
	switch {
	case split > lo && split < hi:
		if l, err = b.walk(L+1, lo, split, first, lLast); err != nil {
			return pair{}, err
		}
		if r, err = b.walk(L+1, split, hi, rFirst, last); err != nil {
			return pair{}, err
		}
	case split == hi: // every change is on the left
		h, err := subtree(b.ctx, b.s, b.e, L+1, rFirst, last)
		if err != nil {
			return pair{}, err
		}
		b.w.off(h)
		if l, err = b.walk(L+1, lo, hi, first, lLast); err != nil {
			return pair{}, err
		}
		r = pair{h, h}
	default: // every change is on the right
		h, err := subtree(b.ctx, b.s, b.e, L+1, first, lLast)
		if err != nil {
			return pair{}, err
		}
		b.w.off(h)
		if r, err = b.walk(L+1, lo, hi, rFirst, last); err != nil {
			return pair{}, err
		}
		l = pair{h, h}
	}
	v := pair{node(l.a, r.a), node(l.b, r.b)}
	b.nodes = append(b.nodes, NodeWrite{Key: KeyAt(L, &first), Hash: v.b})
	return pair{fold(v.a, L, d, &first), fold(v.b, L, d, &first)}, nil
}

// SortedBuilder computes a tree from its leaves given in increasing index
// order, in one pass and with memory bounded by the depth of the tree. A
// post office uses it for the tree of epoch 0 of a generation that starts
// with existing addresses (section 16.12), which may hold millions of
// leaves. Every branching node is passed to emit, deepest first within each
// subtree; the values are those Build would store for the same leaves.
type SortedBuilder struct {
	emit  func(NodeWrite) error
	stack []sortedEntry
	last  Index
	n     uint64
}

// sortedEntry is a finished subtree: its value at depth top and one of its
// indexes.
type sortedEntry struct {
	top int
	h   Hash
	rep Index
}

// NewSortedBuilder returns a builder that passes branching nodes to emit.
func NewSortedBuilder(emit func(NodeWrite) error) *SortedBuilder {
	return &SortedBuilder{emit: emit}
}

// Add adds the next leaf. Indexes must strictly increase.
func (b *SortedBuilder) Add(idx Index, l Leaf) error {
	if b.n > 0 {
		if bytes.Compare(b.last[:], idx[:]) >= 0 {
			return errors.New("kt: leaves not in increasing index order")
		}
		if err := b.merge(lcp(&b.last, &idx)); err != nil {
			return err
		}
	}
	b.stack = append(b.stack, sortedEntry{top: 256, h: l.Hash(idx), rep: idx})
	b.last = idx
	b.n++
	return nil
}

// merge joins the finished subtrees on the stack that branch below depth
// above. Adjacent entries branch at strictly increasing depths from the
// bottom of the stack to its top, so the deepest pair is always on top.
func (b *SortedBuilder) merge(above int) error {
	for len(b.stack) >= 2 {
		l, r := b.stack[len(b.stack)-2], b.stack[len(b.stack)-1]
		d := lcp(&l.rep, &r.rep)
		if d <= above {
			return nil
		}
		v := node(fold(l.h, l.top, d+1, &l.rep), fold(r.h, r.top, d+1, &r.rep))
		if err := b.emit(NodeWrite{Key: KeyAt(d, &l.rep), Hash: v}); err != nil {
			return err
		}
		b.stack = b.stack[:len(b.stack)-1]
		b.stack[len(b.stack)-1] = sortedEntry{top: d, h: v, rep: l.rep}
	}
	return nil
}

// Finish merges what is left and returns the root and the number of
// leaves.
func (b *SortedBuilder) Finish() (Hash, uint64, error) {
	if b.n == 0 {
		return zero, 0, nil
	}
	if err := b.merge(-1); err != nil {
		return Hash{}, 0, err
	}
	top := b.stack[0]
	return fold(top.h, top.top, 0, &top.rep), b.n, nil
}
