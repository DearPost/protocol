package kt

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"sync"
)

// MemStore is an in-memory Store. It is the reference for other stores and
// serves tests and tools; a post office keeps its tree in a database.
type MemStore struct {
	mu     sync.RWMutex
	idx    []Index          // sorted, unique
	leaves map[Index][]Leaf // versions, oldest first
	nodes  map[NodeKey][]memNode
}

type memNode struct {
	epoch uint64
	h     Hash
}

// NewMemStore returns an empty store.
func NewMemStore() *MemStore {
	return &MemStore{leaves: map[Index][]Leaf{}, nodes: map[NodeKey][]memNode{}}
}

// PutLeaf adds a version of a leaf. Versions of one index must be added in
// order of their epochs.
func (m *MemStore) PutLeaf(idx Index, l Leaf) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs := m.leaves[idx]
	if n := len(vs); n > 0 && (vs[n-1].Version >= l.Version || vs[n-1].Epoch >= l.Epoch) {
		return fmt.Errorf("%w: versions out of order", ErrInconsistent)
	}
	if len(vs) == 0 {
		i := sort.Search(len(m.idx), func(i int) bool { return bytes.Compare(m.idx[i][:], idx[:]) >= 0 })
		m.idx = append(m.idx, Index{})
		copy(m.idx[i+1:], m.idx[i:])
		m.idx[i] = idx
	}
	m.leaves[idx] = append(vs, l)
	return nil
}

// PutNodes stores branching node values for epoch e.
func (m *MemStore) PutNodes(e uint64, nodes []NodeWrite) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range nodes {
		vs := m.nodes[n.Key]
		if k := len(vs); k > 0 && vs[k-1].epoch == e {
			vs[k-1].h = n.Hash
			continue
		}
		m.nodes[n.Key] = append(vs, memNode{e, n.Hash})
	}
}

// Versions returns all stored versions of an index, oldest first.
func (m *MemStore) Versions(idx Index) []Leaf {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Leaf(nil), m.leaves[idx]...)
}

func (m *MemStore) present(x Index, e uint64) bool {
	vs := m.leaves[x]
	return len(vs) > 0 && vs[0].Epoch <= e
}

// First implements Store.
func (m *MemStore) First(_ context.Context, lo, hi Index, e uint64) (Index, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	i := sort.Search(len(m.idx), func(i int) bool { return bytes.Compare(m.idx[i][:], lo[:]) >= 0 })
	for ; i < len(m.idx) && bytes.Compare(m.idx[i][:], hi[:]) <= 0; i++ {
		if m.present(m.idx[i], e) {
			return m.idx[i], true, nil
		}
	}
	return Index{}, false, nil
}

// Last implements Store.
func (m *MemStore) Last(_ context.Context, lo, hi Index, e uint64) (Index, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	i := sort.Search(len(m.idx), func(i int) bool { return bytes.Compare(m.idx[i][:], hi[:]) > 0 }) - 1
	for ; i >= 0 && bytes.Compare(m.idx[i][:], lo[:]) >= 0; i-- {
		if m.present(m.idx[i], e) {
			return m.idx[i], true, nil
		}
	}
	return Index{}, false, nil
}

// Leaf implements Store.
func (m *MemStore) Leaf(_ context.Context, idx Index, e uint64) (Leaf, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vs := m.leaves[idx]
	for i := len(vs) - 1; i >= 0; i-- {
		if vs[i].Epoch <= e {
			return vs[i], true, nil
		}
	}
	return Leaf{}, false, nil
}

// Node implements Store.
func (m *MemStore) Node(_ context.Context, key NodeKey, e uint64) (Hash, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vs := m.nodes[key]
	for i := len(vs) - 1; i >= 0; i-- {
		if vs[i].epoch <= e {
			return vs[i].h, nil
		}
	}
	return zero, fmt.Errorf("%w: node %d/%x missing", ErrInconsistent, key.Depth, key.Prefix[:])
}
