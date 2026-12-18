// Package kt implements DearPost key transparency (PROTOCOL.md, section 16):
// the VRF index of an address, leaves that commit to the history of an
// address record, the depth-256 sparse Merkle tree with single and
// multi-index paths, building an epoch over any storage, verification of
// lookups by senders, monitoring by owners, auditing by witnesses, gossip
// of seen heads and self-contained evidence.
//
// Wire types live in package dearpost; this package holds the logic.
package kt

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/vrf"
)

// Hash is a SHA-256 value: a node, leaf, history or record hash.
type Hash [32]byte

// Index is the position of an address in the tree: the first 32 bytes of
// its VRF output.
type Index [32]byte

var zero Hash

// IsZero reports whether h is the empty value.
func (h Hash) IsZero() bool { return h == zero }

// Errors.
var (
	ErrMalformed = errors.New("kt: malformed object")
	ErrBadPath   = errors.New("kt: invalid path")
)

const prefix = "DearPost-v" + dearpost.Version + ":"

// bit returns bit d of an index (0 is the root level; 0 goes left).
func bit(x *Index, d int) int { return int(x[d>>3]>>(7-uint(d&7))) & 1 }

// lcp returns the number of leading bits two indexes share (0 to 256).
func lcp(a, b *Index) int {
	for i := 0; i < 32; i++ {
		if x := a[i] ^ b[i]; x != 0 {
			n := 0
			for x&0x80 == 0 {
				x <<= 1
				n++
			}
			return i*8 + n
		}
	}
	return 256
}

// rangeAt returns the lowest and highest index that share the first d bits
// of x.
func rangeAt(x *Index, d int) (lo, hi Index) {
	lo, hi = *x, *x
	for i := 0; i < 32; i++ {
		start := i * 8
		switch {
		case start >= d:
			lo[i], hi[i] = 0, 0xff
		case start+8 > d:
			keep := byte(0xff) << uint(8-(d-start))
			lo[i] &= keep
			hi[i] |= ^keep
		}
	}
	return lo, hi
}

// childRange returns the range of the child of the depth-d node on the path
// of x that goes to side b.
func childRange(x *Index, d, b int) (lo, hi Index) {
	y := *x
	mask := byte(0x80) >> uint(d&7)
	if b == 0 {
		y[d>>3] &^= mask
	} else {
		y[d>>3] |= mask
	}
	return rangeAt(&y, d+1)
}

// node combines two children (section 16.4).
func node(l, r Hash) Hash {
	if l == zero && r == zero {
		return zero
	}
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], l[:])
	copy(buf[33:], r[:])
	return sha256.Sum256(buf[:])
}

// fold lifts the value h of the node at depth from on the path of x up to
// depth to, with empty siblings on the way.
func fold(h Hash, from, to int, x *Index) Hash {
	for j := from - 1; j >= to; j-- {
		if bit(x, j) == 0 {
			h = node(h, zero)
		} else {
			h = node(zero, h)
		}
	}
	return h
}

// Alpha is the VRF input for an address (section 16.2). The address is
// normalized first, so that every spelling of one address has one index.
func Alpha(address string) []byte {
	if n, err := dearpost.NormalizeAddress(address); err == nil {
		address = n
	} else {
		address = asciiLower(strings.TrimSpace(address))
	}
	return append([]byte(prefix+"kt-vrf\x00"), address...)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// ProveIndex computes the index of an address and its VRF proof.
func ProveIndex(k *vrf.PrivateKey, address string) (Index, []byte) {
	pi := k.Prove(Alpha(address))
	beta, err := vrf.ProofToHash(pi)
	if err != nil {
		panic(err) // a proof made by Prove always decodes
	}
	var idx Index
	copy(idx[:], beta)
	return idx, pi
}

// VerifyIndex checks a VRF proof for an address and returns its index.
func VerifyIndex(vrfKey []byte, address string, proof []byte) (Index, error) {
	beta, err := vrf.Verify(vrfKey, Alpha(address), proof)
	if err != nil {
		return Index{}, err
	}
	var idx Index
	copy(idx[:], beta)
	return idx, nil
}

// RecordHash is the hash of an address record as published (section 16.3).
func RecordHash(rec dearpost.AddressRecord) Hash {
	return RecordHashBytes(dearpost.MustMarshal(rec))
}

// RecordHashBytes hashes an already encoded address record.
func RecordHashBytes(cborRecord []byte) Hash {
	d := sha256.New()
	d.Write([]byte(prefix + "kt-record\x00"))
	d.Write(cborRecord)
	var h Hash
	d.Sum(h[:0])
	return h
}

// HistoryHash folds one version onto the history of the previous one.
func HistoryHash(version, epoch uint64, recordHash, prev Hash) Hash {
	var buf [len(prefix) + len("kt-history\x00") + 16 + 64]byte
	n := copy(buf[:], prefix+"kt-history\x00")
	binary.BigEndian.PutUint64(buf[n:], version)
	binary.BigEndian.PutUint64(buf[n+8:], epoch)
	copy(buf[n+16:], recordHash[:])
	copy(buf[n+48:], prev[:])
	return sha256.Sum256(buf[:])
}

// LeafHash is the value of a tree position holding a leaf.
func LeafHash(idx Index, history Hash) Hash {
	var buf [len(prefix) + len("kt-leaf\x00") + 64]byte
	n := copy(buf[:], prefix+"kt-leaf\x00")
	copy(buf[n:], idx[:])
	copy(buf[n+32:], history[:])
	return sha256.Sum256(buf[:])
}

// Leaf is the content of a leaf (section 16.3).
type Leaf struct {
	Version    uint64
	Epoch      uint64
	RecordHash Hash
	Prev       Hash
}

// History returns the history hash of the leaf's version.
func (l Leaf) History() Hash { return HistoryHash(l.Version, l.Epoch, l.RecordHash, l.Prev) }

// Hash returns the value of the leaf at its index.
func (l Leaf) Hash(idx Index) Hash { return LeafHash(idx, l.History()) }

// Wire converts the leaf to its wire form.
func (l Leaf) Wire() *dearpost.KTLeaf {
	return &dearpost.KTLeaf{Version: l.Version, Epoch: l.Epoch, RecordHash: clone(l.RecordHash[:]), Prev: clone(l.Prev[:])}
}

// LeafFromWire converts and checks a wire leaf.
func LeafFromWire(w *dearpost.KTLeaf) (Leaf, error) {
	if w == nil || w.Version == 0 || len(w.RecordHash) != 32 || len(w.Prev) != 32 {
		return Leaf{}, fmt.Errorf("%w: leaf", ErrMalformed)
	}
	var l Leaf
	l.Version, l.Epoch = w.Version, w.Epoch
	copy(l.RecordHash[:], w.RecordHash)
	copy(l.Prev[:], w.Prev)
	return l, nil
}

// Step is one version of a record without the leaf around it.
type Step struct {
	Epoch      uint64
	RecordHash Hash
}

// StepsFromWire converts and checks wire steps.
func StepsFromWire(ws []dearpost.KTStep) ([]Step, error) {
	out := make([]Step, len(ws))
	for i, w := range ws {
		if len(w.RecordHash) != 32 {
			return nil, fmt.Errorf("%w: step", ErrMalformed)
		}
		out[i].Epoch = w.Epoch
		copy(out[i].RecordHash[:], w.RecordHash)
	}
	return out, nil
}

// WireSteps converts steps to their wire form.
func WireSteps(steps []Step) []dearpost.KTStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]dearpost.KTStep, len(steps))
	for i, s := range steps {
		out[i] = dearpost.KTStep{Epoch: s.Epoch, RecordHash: clone(s.RecordHash[:])}
	}
	return out
}

// FoldSteps folds versions first, first+1, ... onto history h.
func FoldSteps(h Hash, first uint64, steps []Step) Hash {
	for i, s := range steps {
		h = HistoryHash(first+uint64(i), s.Epoch, s.RecordHash, h)
	}
	return h
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

// HashFrom copies a 32-byte slice into a Hash.
func HashFrom(b []byte) (Hash, error) {
	var h Hash
	if len(b) != 32 {
		return h, fmt.Errorf("%w: hash size %d", ErrMalformed, len(b))
	}
	copy(h[:], b)
	return h, nil
}

// IndexFrom copies a 32-byte slice into an Index.
func IndexFrom(b []byte) (Index, error) {
	var x Index
	if len(b) != 32 {
		return x, fmt.Errorf("%w: index size %d", ErrMalformed, len(b))
	}
	copy(x[:], b)
	return x, nil
}
