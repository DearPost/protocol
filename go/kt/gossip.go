package kt

import (
	"bytes"
	"errors"

	"github.com/DearPost/protocol/go/dearpost"
)

// Gossip of seen heads (PROTOCOL.md, section 16.10).

// ErrIgnored reports a seen head that does not verify and is ignored.
var ErrIgnored = errors.New("kt: seen head ignored")

// GossipNeed says what a client must fetch to finish checking a seen head.
type GossipNeed struct {
	Log string
	// UnknownLog is set when the client has never verified a head of the
	// log: fetch GET /v0/kt/log/{log} and pass it to LearnLog.
	UnknownLog bool
	// From and To are the epochs to fetch with
	// GET /v0/kt/log/{log}/heads?from=&to= (in ranges of at most
	// dearpost.MaxKTHeads) and pass to CheckLink.
	From, To uint64
}

// CheckSeen compares a head carried in a letter with the client's own view
// of that log. It returns nil when nothing more is needed, a GossipNeed
// when the client must fetch heads, an *AlarmError with evidence of a split
// view or of two generations at once, or ErrIgnored for a head whose
// signature does not verify.
//
// A head of a newer generation than the client knows is remembered: the
// client learns the log anew (GossipNeed.UnknownLog), and if the post
// office still shows the older generation, any head of it with a later
// time that the client verifies from then on is evidence (section 16.12).
func (v *Verifier) CheckSeen(s dearpost.SeenHead) (*GossipNeed, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	pin, d, ok := v.pinOfLog(s.Log)
	if !ok {
		return &GossipNeed{Log: s.Log, UnknownLog: true}, nil
	}
	if len(s.Chain) != dearpost.KTHashSize || s.Verify(pin.DomainKey) != nil {
		return nil, ErrIgnored
	}
	// The log signed it, so it was publishing then: something the post
	// office cannot hold back from one device (section 16.8).
	v.heardFrom(s.Log, s.Time)
	v.sawHead(s.Log, s.Time, false)
	mine, ok := v.st.Heads[s.Log]
	if !ok {
		return &GossipNeed{Log: s.Log, UnknownLog: true}, nil
	}
	switch {
	case s.Gen > mine.Gen:
		if s.Time < mine.Time {
			return nil, badGenerationAlarm(d, mine, &s)
		}
		v.noteNewer(s)
		return &GossipNeed{Log: s.Log, UnknownLog: true}, nil
	case s.Gen < mine.Gen:
		// The client's generation started at kt_start, after every head of
		// an older one.
		if d.KTGeneration > s.Gen && d.KTStart < s.Time {
			return nil, badGenerationAlarm(d, s, nil)
		}
		if mine.Time < s.Time {
			return nil, badGenerationAlarm(d, s, &mine)
		}
		return nil, nil
	case mine.Epoch == s.Epoch && bytes.Equal(mine.Chain, s.Chain) && mine.Time == s.Time:
		return nil, nil
	case mine.Epoch == s.Epoch:
		return nil, &AlarmError{Reason: "a letter carries another head of an epoch the client has seen", Evidence: &dearpost.KTEvidence{
			Kind: dearpost.EvidenceSplitView, Descriptor: d, A: &mine, B: &s}}
	case mine.Epoch < s.Epoch:
		return &GossipNeed{Log: s.Log, From: mine.Epoch, To: s.Epoch}, nil
	default:
		return &GossipNeed{Log: s.Log, From: s.Epoch, To: mine.Epoch}, nil
	}
}

// badGenerationAlarm reports heads of two generations of a log that ran at
// once: a, and b of a later generation with an earlier time, or without b
// the descriptor's generation that starts before a.
func badGenerationAlarm(d dearpost.OfficeDescriptor, a dearpost.SeenHead, b *dearpost.SeenHead) error {
	return &AlarmError{Reason: "the log ran two generations at once", Evidence: &dearpost.KTEvidence{
		Kind: dearpost.EvidenceBadGeneration, Descriptor: d, A: &a, B: b}}
}

// noteNewer remembers a verified head of a generation newer than the
// client's, keeping per log the one with the earliest time, which proves
// the most. The caller holds v.mu.
func (v *Verifier) noteNewer(s dearpost.SeenHead) {
	if n, ok := v.st.Newer[s.Log]; ok && n.Time <= s.Time {
		return
	}
	v.st.Newer[s.Log] = s
}

// pinOfLog finds the pin of a log and the descriptor that binds it to its
// domain key.
func (v *Verifier) pinOfLog(log string) (Pin, dearpost.OfficeDescriptor, bool) {
	d, ok := v.st.Descriptors[log]
	if !ok {
		return Pin{}, d, false
	}
	p, ok := v.st.Pins[d.Domain]
	if !ok || p.Log != log {
		return Pin{}, d, false
	}
	return p, d, true
}

// LearnLog verifies the answer to GET /v0/kt/log/{log} and remembers the
// log: its descriptor (trust on first use, or the policy's fingerprint)
// and its latest head.
func (v *Verifier) LearnLog(log string, resp dearpost.KTLogResponse) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	d := resp.Descriptor
	if d.Domain != log || d.KTLog != log {
		return invalid("descriptor does not name the log")
	}
	pin, _, err := v.checkHead(log, d, resp.Head, v.policy(log), v.now())
	if err != nil {
		return err
	}
	v.st.Pins[log] = pin
	v.st.Descriptors[log] = d
	v.noteHead(log, resp.Head)
	v.answeredBy(log, v.now())
	return nil
}

// CheckLink checks the heads that link a seen head with the client's own
// head of the same log. heads are the consecutive heads between the two
// epochs (several answers joined, each starting where the previous ended,
// without repeating that head); last is the signed head of the last epoch
// if the last answer carried one. Only hash links count: heads that link
// but break the rules of section 16.5 are evidence of a bad chain. If the
// heads link, the newer of the two heads becomes the client's latest head
// of the log.
func (v *Verifier) CheckLink(s dearpost.SeenHead, heads []dearpost.TreeHead, last *dearpost.SignedHead) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	pin, d, ok := v.pinOfLog(s.Log)
	if !ok {
		return invalid("unknown log")
	}
	if s.Verify(pin.DomainKey) != nil {
		return ErrIgnored
	}
	mine, ok := v.st.Heads[s.Log]
	if !ok || mine.Gen != s.Gen {
		return invalid("no head of this generation of the log")
	}
	a, b := mine, s
	if a.Epoch > b.Epoch {
		a, b = b, a
	}
	if len(heads) == 0 || heads[0].Epoch != a.Epoch || uint64(len(heads)) != b.Epoch-a.Epoch+1 {
		return invalid("heads do not cover the epochs")
	}
	for _, h := range heads {
		if h.Log != s.Log || h.Gen != s.Gen {
			return invalid("heads of another log")
		}
	}
	if err := CheckLinks(heads); err != nil {
		return invalid("%v", err)
	}
	end := heads[len(heads)-1]
	if bytes.Equal(end.Chain(), b.Chain) && end.Time != b.Time {
		// The log signed a time that is not the time of the head it names.
		return &AlarmError{Reason: "the log signed a head with another time than its own", Evidence: &dearpost.KTEvidence{
			Kind: dearpost.EvidenceBadChain, Descriptor: d, B: &b, Heads: heads}}
	}
	if !bytes.Equal(end.Chain(), b.Chain) {
		// The log answered with heads that end elsewhere. Only its
		// signature on that end makes it evidence.
		if last == nil || last.Verify(pin.DomainKey) != nil || !bytes.Equal(dearpost.MustMarshal(last.Head), dearpost.MustMarshal(end)) {
			return invalid("heads do not end at the seen head")
		}
		lastSeen := last.Seen()
		return &AlarmError{Reason: "the log answered with another head of the same epoch", Evidence: &dearpost.KTEvidence{
			Kind: dearpost.EvidenceSplitView, Descriptor: d, A: &b, B: &lastSeen}}
	}
	if !bytes.Equal(heads[0].Chain(), a.Chain) {
		return &AlarmError{Reason: "two heads of the log do not share a history", Evidence: &dearpost.KTEvidence{
			Kind: dearpost.EvidenceSplitView, Descriptor: d, A: &a, B: &b, Heads: heads}}
	}
	if heads[0].Time != a.Time {
		return &AlarmError{Reason: "the log signed a head with another time than its own", Evidence: &dearpost.KTEvidence{
			Kind: dearpost.EvidenceBadChain, Descriptor: d, B: &a, Heads: heads[:1]}}
	}
	if err := CheckChain(heads); err != nil {
		return &AlarmError{Reason: "the log signed a head whose history breaks the rules: " + err.Error(), Evidence: &dearpost.KTEvidence{
			Kind: dearpost.EvidenceBadChain, Descriptor: d, B: &b, Heads: heads}}
	}
	if s.Epoch > mine.Epoch {
		v.st.Heads[s.Log] = s
		v.st.Tops[s.Log] = end
	}
	return nil
}
