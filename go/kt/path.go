package kt

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/DearPost/protocol/go/dearpost"
)

// Paths (PROTOCOL.md, section 16.4). For a sorted set of distinct indexes
// the traversal visits the union of their root-to-leaf paths in pre-order.
// Where all indexes take the same side, the other child is off-path: its bit
// is consumed and, if the bit is 1, its value; then the traversal goes on
// along the path. Where the indexes split, it visits left, then right.

// pathWriter collects the bitmap and siblings of a path.
type pathWriter struct {
	bitmap   []byte
	nbits    int
	siblings []byte
}

func (w *pathWriter) off(h Hash) {
	if w.nbits&7 == 0 {
		w.bitmap = append(w.bitmap, 0)
	}
	if h != zero {
		w.bitmap[w.nbits>>3] |= 0x80 >> uint(w.nbits&7)
		w.siblings = append(w.siblings, h[:]...)
	}
	w.nbits++
}

func (w *pathWriter) empty(n int) {
	for i := 0; i < n; i++ {
		w.off(zero)
	}
}

func (w *pathWriter) path() dearpost.KTPath {
	return dearpost.KTPath{Bitmap: nonNil(w.bitmap), Siblings: nonNil(w.siblings)}
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// pathReader consumes a path and enforces its canonical form.
type pathReader struct {
	bitmap   []byte
	siblings []byte
	nbits    int
	nsib     int
}

func (r *pathReader) next() (Hash, error) {
	if r.nbits >= len(r.bitmap)*8 {
		return zero, fmt.Errorf("%w: bitmap too short", ErrBadPath)
	}
	b := r.bitmap[r.nbits>>3] >> (7 - uint(r.nbits&7)) & 1
	r.nbits++
	if b == 0 {
		return zero, nil
	}
	off := r.nsib * 32
	if off+32 > len(r.siblings) {
		return zero, fmt.Errorf("%w: too few siblings", ErrBadPath)
	}
	var h Hash
	copy(h[:], r.siblings[off:off+32])
	r.nsib++
	if h == zero {
		return zero, fmt.Errorf("%w: empty sibling listed", ErrBadPath)
	}
	return h, nil
}

func (r *pathReader) done() error {
	if len(r.bitmap) != (r.nbits+7)/8 {
		return fmt.Errorf("%w: bitmap length", ErrBadPath)
	}
	if r.nbits&7 != 0 && r.bitmap[len(r.bitmap)-1]&(0xff>>uint(r.nbits&7)) != 0 {
		return fmt.Errorf("%w: padding bits set", ErrBadPath)
	}
	if r.nsib*32 != len(r.siblings) {
		return fmt.Errorf("%w: unused siblings", ErrBadPath)
	}
	return nil
}

// pair carries the value of a node in two trees at once (before and after
// an update). Single proofs use the same value twice.
type pair struct{ a, b Hash }

type multiWalker struct {
	r    pathReader
	idx  []Index
	vals []pair
}

func (m *multiWalker) walk(d, lo, hi int) (pair, error) {
	if hi-lo == 1 {
		x := &m.idx[lo]
		var sib [256]Hash
		for j := d; j < 256; j++ {
			h, err := m.r.next()
			if err != nil {
				return pair{}, err
			}
			sib[j] = h
		}
		v := m.vals[lo]
		for j := 255; j >= d; j-- {
			if bit(x, j) == 0 {
				v = pair{node(v.a, sib[j]), node(v.b, sib[j])}
			} else {
				v = pair{node(sib[j], v.a), node(sib[j], v.b)}
			}
		}
		return v, nil
	}
	// hi-lo >= 2, so d < 256 because the indexes are distinct.
	split := lo + sort.Search(hi-lo, func(i int) bool { return bit(&m.idx[lo+i], d) == 1 })
	if split == lo || split == hi {
		s, err := m.r.next()
		if err != nil {
			return pair{}, err
		}
		v, err := m.walk(d+1, lo, hi)
		if err != nil {
			return pair{}, err
		}
		if split == hi { // all go left
			return pair{node(v.a, s), node(v.b, s)}, nil
		}
		return pair{node(s, v.a), node(s, v.b)}, nil
	}
	l, err := m.walk(d+1, lo, split)
	if err != nil {
		return pair{}, err
	}
	r, err := m.walk(d+1, split, hi)
	if err != nil {
		return pair{}, err
	}
	return pair{node(l.a, r.a), node(l.b, r.b)}, nil
}

func walkPath(idx []Index, vals []pair, p dearpost.KTPath) (pair, error) {
	if len(idx) == 0 {
		return pair{}, fmt.Errorf("%w: no index", ErrBadPath)
	}
	for i := 1; i < len(idx); i++ {
		if bytes.Compare(idx[i-1][:], idx[i][:]) >= 0 {
			return pair{}, fmt.Errorf("%w: indexes not sorted or repeated", ErrBadPath)
		}
	}
	if len(p.Siblings)%32 != 0 {
		return pair{}, fmt.Errorf("%w: siblings length", ErrBadPath)
	}
	m := multiWalker{r: pathReader{bitmap: p.Bitmap, siblings: p.Siblings}, idx: idx, vals: vals}
	root, err := m.walk(0, 0, len(idx))
	if err != nil {
		return pair{}, err
	}
	return root, m.r.done()
}

// PathRoot returns the root that a single-index path gives for the value of
// the position (a leaf hash, or zero for an empty position).
func PathRoot(idx Index, value Hash, p dearpost.KTPath) (Hash, error) {
	r, err := walkPath([]Index{idx}, []pair{{value, value}}, p)
	return r.a, err
}

// UpdateRoots returns the roots that a multi-index path gives for the old
// and the new values of sorted, distinct positions.
func UpdateRoots(idx []Index, old, new []Hash, p dearpost.KTPath) (oldRoot, newRoot Hash, err error) {
	if len(old) != len(idx) || len(new) != len(idx) {
		return zero, zero, fmt.Errorf("%w: value count", ErrBadPath)
	}
	vals := make([]pair, len(idx))
	for i := range idx {
		vals[i] = pair{old[i], new[i]}
	}
	r, err := walkPath(idx, vals, p)
	return r.a, r.b, err
}
