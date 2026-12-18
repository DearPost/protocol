package kt

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Auditing by witnesses (PROTOCOL.md, section 16.9).

// ErrRejected reports an update that breaks the rules of section 16.9.
var ErrRejected = errors.New("kt: update rejected")

func rejected(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRejected, fmt.Sprintf(format, a...))
}

// CheckUpdate audits the update of one epoch against the previous head the
// witness accepted. logKey is the log's domain key.
func CheckUpdate(prev dearpost.TreeHead, logKey dearpost.HybridPublicKey, u dearpost.KTUpdate, now time.Time) error {
	h := u.Head.Head
	// Rule 1: the head extends the previous one and is signed.
	if err := CheckNext(prev, h); err != nil {
		return rejected("%v", err)
	}
	if err := u.Head.Verify(logKey); err != nil {
		return rejected("head: %v", err)
	}
	if time.Unix(int64(h.Time), 0).After(now.Add(MaxHeadFuture)) {
		return rejected("head is from the future")
	}
	if len(u.Changes) > dearpost.MaxKTChanges {
		return rejected("too many changes")
	}
	if len(u.Changes) == 0 {
		if len(u.Path.Bitmap) != 0 || len(u.Path.Siblings) != 0 || !bytes.Equal(h.Root, prev.Root) || h.Size != prev.Size {
			return rejected("an epoch without changes changed the tree")
		}
		return nil
	}
	// Rule 2: every change follows the history rules.
	idx := make([]Index, len(u.Changes))
	olds := make([]Hash, len(u.Changes))
	news := make([]Hash, len(u.Changes))
	var added uint64
	for i, c := range u.Changes {
		x, err := IndexFrom(c.Index)
		if err != nil {
			return rejected("%v", err)
		}
		n, err := LeafFromWire(&c.New)
		if err != nil {
			return rejected("%v", err)
		}
		if n.Epoch != h.Epoch {
			return rejected("change not in this epoch")
		}
		if c.Old == nil {
			if n.Prev != zero {
				return rejected("a new leaf continues a history")
			}
			if n.Version != 1 {
				return rejected("a new leaf is not version 1")
			}
			added++
		} else {
			o, err := LeafFromWire(c.Old)
			if err != nil {
				return rejected("%v", err)
			}
			if n.Version != o.Version+1 || n.Prev != o.History() || o.Epoch >= h.Epoch {
				return rejected("a change does not continue its leaf")
			}
			olds[i] = o.Hash(x)
		}
		idx[i] = x
		news[i] = n.Hash(x)
	}
	// Rule 3: the path gives both roots (it also checks the order).
	oldRoot, newRoot, err := UpdateRoots(idx, olds, news, u.Path)
	if err != nil {
		return rejected("%v", err)
	}
	if !bytes.Equal(oldRoot[:], prev.Root) || !bytes.Equal(newRoot[:], h.Root) {
		return rejected("the path does not give the roots")
	}
	// Rule 4: the size grew by the new leaves.
	if h.Size != prev.Size+added {
		return rejected("size does not match the new leaves")
	}
	return nil
}
