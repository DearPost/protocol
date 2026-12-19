package devicesync

import (
	"bytes"
	"sort"
)

// Store keeps one device's items with local versions, which is what
// sessions and the cloud copy send (SYNC.md 4.6). A version is a local
// stamp from a persisted high-water mark, max(now, high + 1): it only
// grows, also when the clock is set back, so a peer's cursor (the highest
// version it has received) never skips a change. An item gets a new
// version only when its merged value changes, so nothing is sent again
// unless it changed.
type Store struct {
	ID    [16]byte
	High  Stamp
	State *State
	items map[string]storedItem
}

type storedItem struct {
	data    []byte
	version Stamp
}

// NewStore returns an empty store.
func NewStore(id [16]byte) *Store {
	return &Store{ID: id, State: NewState(), items: map[string]storedItem{}}
}

func itemKeys(s *State) map[string][]byte {
	out := map[string][]byte{}
	for _, it := range s.items() {
		out[string(it.sortKey)] = enc(it.item)
	}
	return out
}

// Apply merges in (local operations or a peer's items) and gives every
// item whose value changed a new version.
func (st *Store) Apply(now Stamp, in *State) {
	st.State = Join(st.State, in)
	merged := itemKeys(st.State)
	for k := range itemKeys(in) {
		data := merged[k]
		if cur, ok := st.items[k]; ok && bytes.Equal(cur.data, data) {
			continue
		}
		st.High = max(now, st.High+1)
		st.items[k] = storedItem{data: data, version: st.High}
	}
}

// Changes returns the items with a version above cursor, in version
// order, and the cursor to ask with next time.
func (st *Store) Changes(cursor Stamp) ([][]byte, Stamp) {
	var list []storedItem
	for _, it := range st.items {
		if it.version > cursor {
			list = append(list, it)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].version < list[j].version })
	out := make([][]byte, len(list))
	next := cursor
	for i, x := range list {
		out[i] = x.data
		next = x.version
	}
	return out, next
}
