package kt

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Timing and limits of key transparency (PROTOCOL.md, section 16).
const (
	EpochLength   = time.Hour
	MaxHeadAge    = 2*time.Hour + 10*time.Minute // oldest head a client accepts
	MaxHeadFuture = dearpost.MaxClockSkew        // newest head time a client or witness accepts
	HistoryWindow = 30 * 24 * time.Hour          // record versions, head signatures, former devices
	// UpdateWindow is how old every head of a gap must be before a witness
	// may cross it without the updates; UpdateRetention is how long a post
	// office serves each update. The day between is margin for clocks and
	// pruning (section 16.9).
	UpdateWindow    = 7 * 24 * time.Hour
	UpdateRetention = 8 * 24 * time.Hour
	// MaxPendingVersions is how many versions of one address may wait for
	// the tree. The last place is for a version that secures the address: a
	// revocation, a confirmation, a rebind or its cancel. Other changes are
	// admitted while fewer than MaxPendingChanges wait, and a device that
	// adds itself, which needs only the identity key, while fewer than
	// MaxPendingSelfAdds do. So whoever else changes the record, securing
	// it never finds every place taken.
	MaxPendingVersions = 6
	MaxPendingChanges  = 5
	MaxPendingSelfAdds = 4
	// AssignAhead is the furthest a post office assigns a version beyond
	// its latest published epoch: the open epoch and one for each further
	// waiting version of an address. The epochs a shorter queue leaves are
	// for epochs that are full.
	AssignAhead = 6
	// MaxPromiseAhead is the furthest a promise may lie beyond the head it
	// comes with: AssignAhead, plus the two epochs by which an accepted head
	// may lag the latest one (MaxHeadAge with heads at least an hour apart).
	MaxPromiseAhead = AssignAhead + 2
	// OwnCheckOverdue is how long an owner's device tolerates a run of
	// failing checks of its own address while its log keeps publishing
	// (section 16.8).
	OwnCheckOverdue = 48 * time.Hour
	// RunBreak is the most that one gap between two counted checks adds to
	// a run of failing checks: a device that was switched off or offline
	// did not watch its post office meanwhile, so a longer gap counts as
	// RunBreak, and no gap ends a run (section 16.8).
	RunBreak = 24 * time.Hour
	// RequestTimeout is how long a device waits for the answer to a request
	// of a check, headers and body; a request with no answer by then failed
	// (section 16.8). A check with less time left gives its history
	// requests half of it, so that the witnesses have the rest.
	RequestTimeout = 30 * time.Second
	// NewContactGap is how long after a client first verified an address
	// a new generation of its log makes the client warn as for a key
	// change (section 16.12): the owner's devices may not have checked a
	// key the old generation showed the client before the generation
	// took that history away. An owner's device that checks less often
	// than about every 3.5 days raises the overdue alarm more than this
	// after its first failed check (at its third); its owner is still
	// told of the generation-gap.
	NewContactGap = 7 * 24 * time.Hour
	// OwnUnverified is how long the checks of an own address may fail
	// while the device reaches hosts before it raises the unverified
	// alarm, whatever the witnesses show (section 16.8): with versions
	// kept HistoryWindow, it bounds how long a post office can keep a
	// swapped key from a device that keeps trying.
	OwnUnverified = 21 * 24 * time.Hour
	// UnverifiedBreak is the most one gap between two failed checks that
	// reached a host adds toward OwnUnverified: a device that was switched
	// off, or had no network, for longer adds a week.
	UnverifiedBreak = 7 * 24 * time.Hour
	// UncheckedNotice is how old the last passed check of an own address
	// may be before the app tells the owner, quietly, that the post
	// office has not been checked (Verifier.Unchecked, section 16.8).
	UncheckedNotice = 7 * 24 * time.Hour
	// DeviceGrace is how long a device waits for its siblings' copy to
	// learn a device added to its address before it raises an alarm.
	DeviceGrace = 12 * time.Hour
)

// ErrHeadRules reports heads that do not follow section 16.5.
var ErrHeadRules = errors.New("kt: heads do not link")

// Genesis returns the head of epoch 0 of a generation over a tree of size
// leaves with the given root (32 zero bytes for the empty tree).
func Genesis(log string, gen uint64, vrfKey []byte, t time.Time, size uint64, root Hash) dearpost.TreeHead {
	return dearpost.TreeHead{
		V:      dearpost.Version,
		Log:    log,
		Gen:    gen,
		Epoch:  0,
		Time:   uint64(t.Unix()),
		Size:   size,
		Root:   clone(root[:]),
		VRFKey: clone(vrfKey),
		Prev:   make([]byte, 32),
	}
}

// CheckGenesis checks the rules for the head of epoch 0.
func CheckGenesis(h dearpost.TreeHead) error {
	if err := h.CheckShape(); err != nil {
		return err
	}
	if h.Epoch != 0 || !bytes.Equal(h.Prev, zero[:]) || (h.Size == 0) != bytes.Equal(h.Root, zero[:]) {
		return fmt.Errorf("%w: malformed head of epoch 0", ErrHeadRules)
	}
	return nil
}

// Linked reports whether next follows prev by hash alone: the next epoch,
// and prev equal to the chain of prev.
func Linked(prev, next dearpost.TreeHead) bool {
	return next.Epoch == prev.Epoch+1 && bytes.Equal(next.Prev, prev.Chain())
}

// CheckRules checks the rules of section 16.5 between two linked heads:
// shape, log, generation, VRF key, time and size.
func CheckRules(prev, next dearpost.TreeHead) error {
	if err := next.CheckShape(); err != nil {
		return err
	}
	switch {
	case next.Log != prev.Log || next.Gen != prev.Gen:
		return fmt.Errorf("%w: another log or generation", ErrHeadRules)
	case !bytes.Equal(next.VRFKey, prev.VRFKey):
		return fmt.Errorf("%w: VRF key changed", ErrHeadRules)
	case next.Time < prev.Time:
		return fmt.Errorf("%w: time went back", ErrHeadRules)
	case next.Size < prev.Size:
		return fmt.Errorf("%w: size shrank", ErrHeadRules)
	}
	return nil
}

// CheckNext checks that next directly follows prev (section 16.5).
func CheckNext(prev, next dearpost.TreeHead) error {
	if !Linked(prev, next) {
		return fmt.Errorf("%w: epoch %d does not follow %d", ErrHeadRules, next.Epoch, prev.Epoch)
	}
	return CheckRules(prev, next)
}

// CheckLinks checks that heads are consecutive, each linked to the one
// before by its chain.
func CheckLinks(heads []dearpost.TreeHead) error {
	if len(heads) == 0 {
		return fmt.Errorf("%w: no heads", ErrHeadRules)
	}
	for i := 1; i < len(heads); i++ {
		if !Linked(heads[i-1], heads[i]) {
			return fmt.Errorf("%w: epoch %d does not follow %d", ErrHeadRules, heads[i].Epoch, heads[i-1].Epoch)
		}
	}
	return nil
}

// CheckChain checks that heads are consecutive, linked and follow the
// rules.
func CheckChain(heads []dearpost.TreeHead) error {
	if err := CheckLinks(heads); err != nil {
		return err
	}
	if err := heads[0].CheckShape(); err != nil {
		return err
	}
	if heads[0].Epoch == 0 {
		if err := CheckGenesis(heads[0]); err != nil {
			return err
		}
	}
	for i := 1; i < len(heads); i++ {
		if err := CheckRules(heads[i-1], heads[i]); err != nil {
			return err
		}
	}
	return nil
}

// Majority is the number of cosignatures a head needs from the n >= 1
// witnesses the directory lists for its post office: a strict majority,
// floor(n/2)+1 (section 16.9). Two majorities always share a witness, and
// a witness never cosigns two heads of one epoch. The directory lists at
// least one witness for every post office; for n = 0 it returns 1, which
// no head can meet.
func Majority(n int) int { return n/2 + 1 }

// WitnessPolicy says which witnesses a client trusts for a log and how many
// of them must cosign a head (section 16.9). For a directory office, Keys
// are the witnesses the directory lists for it and Quorum is
// Majority(len(Keys)).
type WitnessPolicy struct {
	Keys   map[string]dearpost.HybridPublicKey
	Quorum int
}

// ErrWitnesses reports a head without enough valid cosignatures.
var ErrWitnesses = errors.New("kt: not enough witness cosignatures")

// CheckCosigs counts distinct trusted witnesses with a valid cosignature on
// the head and checks the quorum, which alone lets a head pass. An invalid
// cosignature counts as a missing one: the log does not sign the
// cosignatures, so whoever passes a head on can leave one out, and refusing
// the head for it would only hold up letters after a witness changed its key.
func (p WitnessPolicy) CheckCosigs(h dearpost.SignedHead) error {
	if p.Quorum <= 0 {
		return nil
	}
	cp := h.Head.Checkpoint()
	ok := map[string]bool{}
	for _, c := range h.Cosigs {
		key, trusted := p.Keys[c.Witness]
		if !trusted || ok[c.Witness] {
			continue
		}
		if c.Verify(key, cp) == nil {
			ok[c.Witness] = true
		}
	}
	if len(ok) < p.Quorum {
		return fmt.Errorf("%w: %d of %d", ErrWitnesses, len(ok), p.Quorum)
	}
	return nil
}

// checkFresh checks a head's time against the client's clock.
func checkFresh(h dearpost.TreeHead, now time.Time) error {
	t := time.Unix(int64(h.Time), 0)
	if t.After(now.Add(MaxHeadFuture)) {
		return errors.New("kt: head is from the future")
	}
	if t.Before(now.Add(-MaxHeadAge)) {
		return errors.New("kt: head is too old")
	}
	return nil
}

// Directory is the post office directory (section 15) as far as key
// transparency needs it.
type Directory interface {
	// Office returns the entry of a domain served by a listed post office.
	Office(domain string) (DirectoryOffice, bool)
}

// DirectoryOffice is what the directory says about one post office.
type DirectoryOffice struct {
	DomainKeyFingerprint []byte
	// Witnesses are the witnesses the directory lists for this office,
	// by domain, with their keys.
	Witnesses map[string]dearpost.HybridPublicKey
}

// DirectoryPolicy returns the policy the directory sets: for a listed
// office its domain key must have the listed fingerprint, and its heads
// need cosignatures of a strict majority of its listed witnesses. Other
// domains are trusted on first use, and the cosignatures on their heads are
// not looked at: refusing an invalid one where none is needed would guard
// against nothing, and hold up letters after a witness changed its key. A
// proof is required of every domain alike.
func DirectoryPolicy(dir Directory) func(domain string) Policy {
	return func(domain string) Policy {
		o, ok := dir.Office(domain)
		if !ok {
			return Policy{}
		}
		return Policy{
			DomainKeyFingerprint: o.DomainKeyFingerprint,
			Witnesses:            WitnessPolicy{Keys: o.Witnesses, Quorum: Majority(len(o.Witnesses))},
		}
	}
}
