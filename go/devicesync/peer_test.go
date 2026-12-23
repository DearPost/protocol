package devicesync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Items built as raw CBOR, the way any peer could send them, and decoded
// with DecodeItem. Stamps come from 1..3 so that ties are everywhere.

type rawGen struct{ r *rand.Rand }

func (g rawGen) n(k int) int  { return g.r.IntN(k) }
func (g rawGen) st() uint64   { return uint64(1 + g.n(3)) }
func (g rawGen) coin() bool   { return g.n(2) == 0 }
func (g rawGen) fp() []byte   { return g.bytes(32, g.n(4)) }
func (g rawGen) env() []byte  { return g.bytes(16, 10+g.n(4)) }
func (g rawGen) addr() string { return []string{"aaa@x.test", "bbb@x.test", "ccc@y.test"}[g.n(3)] }

func (g rawGen) bytes(n, salt int) []byte {
	x := make([]byte, n)
	for i := range x {
		x[i] = byte(salt*7 + i)
	}
	return x
}

func (g rawGen) anyVal() any {
	return []any{"a", "b", uint64(1), uint64(2), []byte{1}, true, nil, []any{"z"}, map[string]any{"q": uint64(1)}}[g.n(9)]
}

func (g rawGen) ext(m map[string]any) {
	for i := g.n(3); i > 0; i-- {
		m[[]string{"x_a", "x_b", "x_c"}[g.n(3)]] = []any{g.st(), g.anyVal()}
	}
}

func (g rawGen) keyEntry() map[string]any {
	m := map[string]any{}
	if g.coin() {
		m["mail"] = []any{g.st(), g.env()}
	}
	if g.coin() {
		look := g.st()
		m["look"] = look
		if g.n(3) == 0 {
			m["found"] = look + uint64(g.n(2))
		}
	}
	decided := g.coin()
	if g.n(3) == 0 {
		p := g.st()
		m["person"] = p
		decided = true
		if g.coin() {
			m["overruled"] = uint64(1 + g.n(int(p)))
		}
	}
	if g.n(3) == 0 {
		m["invite"] = g.st()
		decided = true
	}
	if m["mail"] == nil && m["look"] == nil {
		decided = true
	}
	if decided {
		m["verdict"] = []any{g.st(), []string{VerdictAccept, VerdictRetire, VerdictRefuse}[g.n(3)]}
	}
	g.ext(m)
	return m
}

func (g rawGen) item() map[string]any {
	switch g.n(8) {
	case 0, 1:
		v := map[string]any{}
		if g.coin() {
			v["name"] = []any{g.st(), []string{"A", "B", "Ж"}[g.n(3)]}
		}
		if g.coin() {
			v["relation"] = []any{g.st(), []string{RelationContact, RelationDeclined}[g.n(2)]}
		}
		if g.coin() {
			b := g.st()
			v["blocked"] = b
			if g.coin() {
				v["unblocked"] = uint64(1 + g.n(int(b)))
			}
		}
		if g.coin() {
			km := map[cbor.ByteString]any{}
			for i := 1 + g.n(3); i > 0; i-- {
				km[cbor.ByteString(g.fp())] = g.keyEntry()
			}
			v["keys"] = km
		}
		if g.n(3) == 0 {
			v["answer_token"] = []any{g.st(), g.bytes(g.n(3), g.n(3))}
		}
		g.ext(v)
		return map[string]any{"kind": KindContact, "id": g.addr(), "value": v}
	case 2, 3:
		var v map[string]any
		if g.n(6) == 0 {
			v = map[string]any{"deleted": true}
		} else {
			v = map[string]any{}
			if g.coin() {
				h := map[string]any{"type": []string{TypeLetter, TypeOldEmail, TypeReturned, "postcard"}[g.n(4)], "content": g.bytes(32, g.n(2)), "size": uint64(g.n(3)),
					"from": g.addr(), "to": "own@x.test", "written": uint64(g.n(2))}
				if g.coin() {
					h["sender"] = g.fp()
				}
				if g.n(3) == 0 {
					h["token"] = g.bytes(16, 50+g.n(2))
				}
				if g.n(4) == 0 {
					h["x_future"] = g.anyVal()
				}
				v["head"] = h
				v["received"] = g.st()
			}
			for _, f := range []string{"opened", "revoked_device", "earlier_copy", "may_have_arrived"} {
				if g.n(3) == 0 {
					v[f] = true
				}
			}
			g.ext(v)
		}
		return map[string]any{"kind": KindLetter, "id": g.env(), "value": v}
	case 4:
		v := map[string]any{}
		if g.coin() {
			v["created"] = g.st()
		}
		if g.n(3) == 0 {
			v["old_email"] = []string{"p@q.test", "r@s.test"}[g.n(2)]
		}
		if g.coin() {
			v["claim"] = []any{g.st(), g.addr(), g.fp(), g.env()}
		}
		g.ext(v)
		return map[string]any{"kind": KindInvitation, "id": g.bytes(16, 50+g.n(2)), "value": v}
	case 5:
		v := map[string]any{}
		if g.coin() {
			v["name"] = []any{g.st(), []string{"Mac", "Phone"}[g.n(2)]}
		}
		g.ext(v)
		if g.coin() {
			return map[string]any{"kind": KindDevice, "id": g.bytes(16, 70+g.n(2)), "value": v}
		}
		s := map[string]any{}
		if g.coin() {
			s["schedule"] = []any{g.st(), randSchedule(g.r).tree()}
		}
		g.ext(s)
		return map[string]any{"kind": KindSettings, "id": "", "value": s}
	case 6:
		v := map[string]any{}
		if g.coin() {
			v["taken"] = g.st()
		}
		g.ext(v)
		return map[string]any{"kind": KindAddress, "id": []string{"own@x.test", "new@y.test"}[g.n(2)], "value": v}
	default:
		v := map[string]any{}
		g.ext(v)
		return map[string]any{"kind": []string{"reminder", "zz"}[g.n(2)], "id": []any{uint64(1), "k", []byte{9}}[g.n(3)], "value": v}
	}
}

func (g rawGen) state(t *testing.T) *State {
	s := NewState()
	for i := g.n(6); i > 0; i-- {
		one, err := DecodeItem(enc(g.item()))
		if err != nil {
			t.Fatalf("the generator made an invalid item: %v", err)
		}
		s = Join(s, one)
	}
	return s
}

// The laws hold on everything a peer can send, the join of valid items
// stays valid, and items applied one by one in any order give the same
// state and the same view.
func TestPeerItemsJoin(t *testing.T) {
	g := rawGen{rand.New(rand.NewPCG(2026, 1218))}
	for i := range trials(t, 30000, 3000) {
		a, b, c := g.state(t), g.state(t), g.state(t)
		ab := Join(a, b)
		if !Equal(ab, Join(b, a)) {
			t.Fatalf("%d: not commutative\nA %s\nB %s", i, diag(EncodeState(a)), diag(EncodeState(b)))
		}
		abc := Join(ab, c)
		if !Equal(abc, Join(a, Join(b, c))) {
			t.Fatalf("%d: not associative", i)
		}
		if !Equal(Join(a, a), a) || !Equal(Join(ab, a), ab) {
			t.Fatalf("%d: not idempotent", i)
		}
		enc := EncodeState(abc)
		back, err := DecodeState(enc)
		if err != nil {
			t.Fatalf("%d: a joined state does not decode: %v", i, err)
		}
		if !bytes.Equal(EncodeState(back), enc) {
			t.Fatalf("%d: the round trip changed the state", i)
		}
		its := append(append(EncodeItems(a), EncodeItems(b)...), EncodeItems(c)...)
		g.r.Shuffle(len(its), func(x, y int) { its[x], its[y] = its[y], its[x] })
		acc := NewState()
		for _, it := range its {
			one, err := DecodeItem(it)
			if err != nil {
				t.Fatalf("%d: %v", i, err)
			}
			acc = Join(acc, one)
		}
		if !Equal(acc, abc) {
			t.Fatalf("%d: the order of items changes the result", i)
		}
		v1, _ := json.Marshal(ViewOf(abc, nil))
		v2, _ := json.Marshal(ViewOf(back, nil))
		if !bytes.Equal(v1, v2) {
			t.Fatalf("%d: the view is not a function of the state\n%s\n%s", i, v1, v2)
		}
		if bad := CheckInvariants(abc, nil); len(bad) > 0 {
			t.Fatalf("%d: %v\nstate %s", i, bad, diag(enc))
		}
	}
}

// Counts are bounded where a device writes, so the join of two valid
// states with many entries is valid too.
func TestJoinOfFullStatesDecodes(t *testing.T) {
	a, b := NewState(), NewState()
	ca, cb := &Contact{Ext: Ext{}, Keys: map[Fingerprint]*KeyEntry{}}, &Contact{Ext: Ext{}, Keys: map[Fingerprint]*KeyEntry{}}
	for i := range MaxExtFields {
		ca.Ext[fmt.Sprintf("a%02d", i)] = LWW{T: 1, V: enc(uint64(1))}
		cb.Ext[fmt.Sprintf("b%02d", i)] = LWW{T: 1, V: enc(uint64(1))}
	}
	for i := range 1024 {
		var f1, f2 Fingerprint
		f1[0], f1[1], f1[2] = 1, byte(i), byte(i>>8)
		f2[0], f2[1], f2[2] = 2, byte(i), byte(i>>8)
		ca.Keys[f1] = &KeyEntry{Verdict: &Decision{T: 1, V: VerdictRefuse}}
		cb.Keys[f2] = &KeyEntry{Verdict: &Decision{T: 1, V: VerdictRefuse}}
	}
	a.Contacts[vX], b.Contacts[vX] = ca, cb
	if _, err := DecodeState(EncodeState(Join(a, b))); err != nil {
		t.Fatalf("the join of two valid states is invalid: %v", err)
	}
}

// A letter whose "from" is not the normalized address of the sender's
// certificate is malformed: no peer could decode a state holding it.
func TestLetterFromMustBeNormalized(t *testing.T) {
	head := enc(map[string]any{"type": TypeLetter, "content": vhash("content", "u"), "size": uint64(1),
		"from": "Xenia@Mail.Example", "to": vOwn, "written": uint64(1), "sender": vhash("key", "F1")})
	tree, err := decodeTree(head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseHead(tree); err == nil {
		t.Fatal("a letter head with an address that is not normalized was accepted")
	}
}

func headOf(typ, from, sender, token, label string) *LetterHead {
	return parsedHead(vHead(typ, from, sender, token, label))
}

func statusOf(t *testing.T, r *Replica, address, key string) string {
	t.Helper()
	cv, ok := r.View().Contact(address)
	if !ok {
		t.Fatalf("no contact %s", address)
	}
	return cv.Keys[hexOf(VectorKey(key))]
}

func currentOf(t *testing.T, r *Replica, address string) string {
	t.Helper()
	cv, _ := r.View().Contact(address)
	return cv.Current
}

func letterOn(t *testing.T, r *Replica, id string) LetterView {
	t.Helper()
	lv, ok := r.View().Letter(vEnv(id))
	if !ok {
		t.Fatalf("letter %s not shown", id)
	}
	return lv
}

// Comparing a key in person on the device that shows the key trusted on
// first use retires that key: its earlier letters stay in the Mailbox
// (SYNC.md 6.6, 12).
func TestCompareRetiresTheFirstUseKeyOnTheSameDevice(t *testing.T) {
	a := NewReplica()
	a.SetRelation(VectorTime, vX, RelationContact)
	a.ReceiveLetter(VectorTime+minute, vEnv("E1"), headOf(TypeLetter, vX, "F1", "", "E1"))
	a.Deliver(0, afterEveryLetter)
	a.ScanInPerson(VectorTime+2*minute, vX, VectorKey("R"))
	lv := letterOn(t, a, "E1")
	if st := statusOf(t, a, vX, "F1"); st != StatusRetired || lv.Section != SectionMailbox || lv.Warning {
		t.Fatalf("F1 %s, E1 %s warning %v; want retired, mailbox, no warning", st, lv.Section, lv.Warning)
	}
}

// Comparing on a device that never showed the first-use key leaves that key
// without a decision, so Rule S refuses it when the facts meet, and its
// earlier letters move to Requests with a warning (SYNC.md 7.2, 12).
func TestCompareRefusesTheFirstUseKeyFromAnotherDevice(t *testing.T) {
	a, b := NewReplica(), NewReplica()
	b.SetRelation(VectorTime, vX, RelationContact)
	b.ReceiveLetter(VectorTime+minute, vEnv("E1"), headOf(TypeLetter, vX, "F1", "", "E1"))
	b.Deliver(0, afterEveryLetter)
	a.ScanInPerson(VectorTime+2*minute, vX, VectorKey("R"))
	b.SyncFrom(a.State.Clone())
	b.Deliver(0, afterEveryLetter)
	lv := letterOn(t, b, "E1")
	if st := statusOf(t, b, vX, "F1"); st != StatusRefused || lv.Section != SectionRequests || !lv.Warning {
		t.Fatalf("F1 %s, E1 %s warning %v; want refused, requests, warning", st, lv.Section, lv.Warning)
	}
}

// A post office whose time is past 2100 takes a device's stamps at most 24
// hours ahead of its own clock (SYNC.md 5.1).
func TestOfficeTimeIsCapped(t *testing.T) {
	if got := Now(MaxStamp+10*day, VectorTime); got != VectorTime+MaxAhead {
		t.Fatalf("now %d, want %d", got, VectorTime+MaxAhead)
	}
	if got := Now(VectorTime, VectorTime+365*day); got != VectorTime {
		t.Fatalf("a device clock that runs ahead moved now to %d", got)
	}
}

// With the post office's time past 2100, the owner still blocks, unblocks
// and blocks again, unblocks, and accepts after declining.
func TestBadOfficeTimeDoesNotFreezeDecisions(t *testing.T) {
	far := MaxStamp + 10*day
	a := NewReplica()
	a.SetRelation(Now(far, VectorTime), vX, RelationBlocked)
	a.SetRelation(Now(far, VectorTime+minute), vX, RelationContact)
	a.SetRelation(Now(far, VectorTime+2*minute), vX, RelationBlocked)
	if cv, _ := a.View().Contact(vX); cv.Relation != RelationBlocked {
		t.Fatalf("blocked again, but the relation is %s", cv.Relation)
	}
	a.Unblock(Now(far, VectorTime+3*minute), vX)
	if cv, _ := a.View().Contact(vX); cv.Relation != RelationContact {
		t.Fatalf("unblocked, but the relation is %s", cv.Relation)
	}
	a.SetRelation(Now(far, VectorTime+4*minute), vX, RelationDeclined)
	a.SetRelation(Now(VectorTime+day, VectorTime+day), vX, RelationContact) // the office's time is right again
	a.ReceiveLetter(Now(VectorTime+2*day, VectorTime+2*day), vEnv("E2"), headOf(TypeLetter, vX, "K1", "", "E2"))
	a.Deliver(0, afterEveryLetter)
	cv, _ := a.View().Contact(vX)
	if lv := letterOn(t, a, "E2"); cv.Relation != RelationContact || lv.Section != SectionMailbox {
		t.Fatalf("accepted after declining, but the relation is %s and the letter in %s", cv.Relation, lv.Section)
	}
}

// One fetch under a bad office time does not carry a frozen clock to
// another device.
func TestBadOfficeTimeDoesNotSpread(t *testing.T) {
	a, b := NewReplica(), NewReplica()
	a.ReceiveLetter(Now(MaxStamp+day, VectorTime), vEnv("E1"), headOf(TypeLetter, vX, "K1", "", "E1"))
	b.SyncFrom(a.State.Clone())
	b.SetRelation(VectorTime, vX, RelationBlocked)
	b.SetRelation(VectorTime+minute, vX, RelationContact)
	b.SetRelation(VectorTime+2*minute, vX, RelationBlocked)
	cv, _ := b.View().Contact(vX)
	if b.HLC >= MaxStamp || cv.Relation != RelationBlocked {
		t.Fatalf("clock %d, relation %s after block, unblock, block", b.HLC, cv.Relation)
	}
}

// An invitation answered with another key after the owner compared the
// real key in person does not replace the compared key.
func TestAnswerAfterComparisonDoesNotReplaceTheKey(t *testing.T) {
	a := NewReplica()
	a.SetRelation(VectorTime, vX, RelationContact)
	a.ScanInPerson(VectorTime+minute, vX, VectorKey("R"))
	a.CreateInvitation(VectorTime+2*minute, vTok("T"), "")
	a.ReceiveLetter(VectorTime+3*minute, vEnv("E"), headOf(TypeLetter, vX, "F1", "T", "E"))
	if cur := currentOf(t, a, vX); cur != hexOf(VectorKey("R")) {
		t.Fatalf("current key %.8s, want R", cur)
	}
	if st := statusOf(t, a, vX, "F1"); st != StatusPending {
		t.Fatalf("F1 is %s, want pending", st)
	}
}

// A link opened after the comparison does not replace the compared key.
func TestLinkAfterComparisonDoesNotReplaceTheKey(t *testing.T) {
	a := NewReplica()
	a.ScanInPerson(VectorTime+minute, vX, VectorKey("R"))
	a.OpenInvitation(VectorTime+2*minute, vX, VectorKey("F1"), []byte{1})
	if cur := currentOf(t, a, vX); cur != hexOf(VectorKey("R")) {
		t.Fatalf("current key %.8s, want R", cur)
	}
}

// A block holds against a decision that did not see it, whatever the
// clocks say; an unblock that saw it lifts it and leaves the relation.
func TestBlockDoesNotDependOnClocks(t *testing.T) {
	for _, skew := range []Stamp{0, 4 * minute, 365 * 24 * hour} {
		a, b := NewReplica(), NewReplica()
		a.SetRelation(VectorTime+skew, vX, RelationContact)
		b.SetRelation(VectorTime, vX, RelationBlocked)
		a.SyncFrom(b.State)
		b.SyncFrom(a.State)
		for _, r := range []*Replica{a, b} {
			if cv, _ := r.View().Contact(vX); cv.Relation != RelationBlocked {
				t.Fatalf("skew %d: relation %s, want blocked", skew, cv.Relation)
			}
		}
		a.Unblock(VectorTime+skew+minute, vX)
		b.SyncFrom(a.State)
		if cv, _ := b.View().Contact(vX); cv.Relation != RelationContact {
			t.Fatalf("skew %d: relation %s after the unblock, want contact", skew, cv.Relation)
		}
	}
}

// Activity is the latest moment the key was seen or decided on: a key
// looked up before a comparison but first used in a letter after it is
// not settled by it.
func TestActivityCountsTheFirstLetter(t *testing.T) {
	s := NewState()
	s.Contacts[vX] = &Contact{Keys: map[Fingerprint]*KeyEntry{
		VectorKey("R"):  {Person: stampPtr(200), Verdict: &Decision{T: 200, V: VerdictAccept}},
		VectorKey("F1"): {Look: stampPtr(100), Mail: &MailSeen{T: 300, Via: vEnv("E")}},
	}}
	cv, _ := ViewOf(s, nil).Contact(vX)
	if st := cv.Keys[hexOf(VectorKey("F1"))]; st != StatusPending {
		t.Fatalf("F1 is %s, want pending", st)
	}
}
