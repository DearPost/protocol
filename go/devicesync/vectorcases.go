package devicesync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/fxamacker/cbor/v2"
)

// The inputs of the conformance vectors and the hand-written expectations
// about them. Fill computes the outputs.

const (
	vX   = "xenia@mail.example"
	vB   = "bob@b.test"
	vC   = "carol@letters.example"
	vOwn = "owner@mail.example"
	// VectorTime is the clock of the first step of every scenario:
	// 2027-01-15T08:00:00Z in milliseconds.
	VectorTime Stamp = 1_800_000_000_000
	minute     Stamp = 60_000
	day        Stamp = 24 * 3600 * 1000
)

func vhash(kind, label string) []byte {
	h := sha256.Sum256([]byte("DearPost sync vector " + kind + " " + label))
	return h[:]
}

// VectorKey is the fingerprint called label in the vectors.
func VectorKey(label string) Fingerprint {
	var f Fingerprint
	copy(f[:], vhash("key", label))
	return f
}

func vEnv(label string) EnvelopeID {
	var e EnvelopeID
	copy(e[:], vhash("envelope", label))
	return e
}

func vTok(label string) Token {
	var t Token
	copy(t[:], vhash("token", label))
	return t
}

func vDev(label string) DeviceID {
	var d DeviceID
	copy(d[:], vhash("device", label))
	return d
}

var vectorKeyLabels = []string{"K1", "K2", "K3", "K4", "R", "F1", "F2", "own"}

func ptrS(s string) *string { return &s }
func ptrB(b bool) *bool     { return &b }

// cur is the expected current key: a label, or "" for none.
func cur(label string) *string {
	if label == "" {
		return ptrS("")
	}
	return ptrS(hexOf(VectorKey(label)))
}

// ks turns {"K1": "current"} into fingerprints in hex. An empty status
// means the view must not list the key.
func ks(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[hexOf(VectorKey(k))] = v
	}
	return out
}

// vHead encodes a letter head: content is the hash of label.
func vHead(typ, from string, sender string, token string, label string) []byte {
	m := map[string]any{
		"type": typ, "content": vhash("content", label), "size": uint64(1000 + len(label)),
		"from": from, "to": vOwn, "written": uint64(VectorTime / 1000),
	}
	if sender != "" {
		fp := VectorKey(sender)
		m["sender"] = fp[:]
	}
	if token != "" {
		t := vTok(token)
		m["token"] = t[:]
	}
	if typ == TypeReturned {
		m["reason"] = "expired"
	}
	return enc(m)
}

func parsedHead(b []byte) *LetterHead {
	tree, err := decodeTree(b)
	if err != nil {
		panic(err)
	}
	h, err := parseHead(tree)
	if err != nil {
		panic(err)
	}
	return h
}

// ---------------------------------------------------------------- scenarios

type sb struct {
	c    ScenarioCase
	now  Stamp
	skew []int64
}

func scenario(name, covers, notes string, devices int) *sb {
	return &sb{c: ScenarioCase{Name: name, Covers: covers, Notes: notes, Devices: devices}, now: VectorTime - minute, skew: make([]int64, devices)}
}

func (b *sb) step(s Step) {
	switch s.Op {
	case "sync", "deliver", "expect":
	default:
		b.now += minute
		s.Now = Stamp(int64(b.now) + b.skew[s.Device])
	}
	b.c.Steps = append(b.c.Steps, s)
}

func keyp(label string) *Fingerprint {
	k := VectorKey(label)
	return &k
}

func envp(label string) *EnvelopeID {
	e := vEnv(label)
	return &e
}

func (b *sb) receive(dev int, id, from, sender string, hidden bool) {
	b.step(Step{Op: "receive", Device: dev, ID: envp(id), Head: vHead(TypeLetter, from, sender, "", id), Hidden: hidden})
}

func (b *sb) receiveTok(dev int, id, from, sender, token string, hidden bool) {
	b.step(Step{Op: "receive", Device: dev, ID: envp(id), Head: vHead(TypeLetter, from, sender, token, id), Hidden: hidden})
}

func (b *sb) receiveType(dev int, id, typ, from string) {
	b.step(Step{Op: "receive", Device: dev, ID: envp(id), Head: vHead(typ, from, "", "", id)})
}

func (b *sb) keyOp(op string, dev int, addr, key string) {
	b.step(Step{Op: op, Device: dev, Address: addr, Key: keyp(key)})
}

func (b *sb) rel(dev int, addr, rel string) {
	b.step(Step{Op: "relation", Device: dev, Address: addr, Relation: rel})
}

func (b *sb) blockAndDelete(dev int, addr string) {
	b.step(Step{Op: "block_and_delete", Device: dev, Address: addr})
}

func (b *sb) unblock(dev int, addr string) { b.step(Step{Op: "unblock", Device: dev, Address: addr}) }

func (b *sb) rename(dev int, addr, name string) {
	b.step(Step{Op: "rename", Device: dev, Address: addr, Name: name})
}

// sync passes from's state to to, and to's delivery hour comes.
func (b *sb) sync(from, to int) {
	b.syncHeld(from, to)
	b.deliver(to)
}

// syncHeld passes from's state to to, before to's delivery hour.
func (b *sb) syncHeld(from, to int) {
	f := from
	b.step(Step{Op: "sync", Device: to, From: &f})
}

// syncKinds passes only the items of the given kinds, before to's
// delivery hour.
func (b *sb) syncKinds(from, to int, kinds ...string) {
	f := from
	b.step(Step{Op: "sync", Device: to, From: &f, Kinds: kinds})
}

func (b *sb) syncAll() {
	for range 2 {
		for i := range b.c.Devices {
			for j := range b.c.Devices {
				if i != j {
					b.sync(i, j)
				}
			}
		}
	}
}

func (b *sb) deliver(dev int) { b.step(Step{Op: "deliver", Device: dev}) }

func (b *sb) expect(dev int, m *Must) { b.step(Step{Op: "expect", Device: dev, Must: m}) }

func (b *sb) expectAll(m *Must) {
	for i := range b.c.Devices {
		b.deliver(i)
		b.expect(i, m)
	}
}

func contactMust(contacts ...MustContact) *Must { return &Must{Contacts: contacts} }

func scenarios() []ScenarioCase {
	var out []ScenarioCase
	add := func(b *sb) { out = append(out, b.c) }

	{
		b := scenario("qr-rescan-settles-pending-on-every-device", "7.2 rule S; 6.6 scan",
			"A key pending on one device and the owner's scan on another. After the scan every device shows the scanned key, verified, with no warning; the other key is refused everywhere.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.sync(0, 1)
		b.receive(1, "L2", vX, "K2", false)
		b.expect(1, contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusCurrent, "K2": StatusPending})}))
		b.keyOp("scan", 0, vX, "K1")
		b.expect(0, contactMust(MustContact{Address: vX, Current: cur("K1"), Verified: ptrB(true), Warning: ptrB(false)}))
		b.sync(0, 1)
		b.sync(1, 0)
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K1"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("qr-scan-of-the-pending-key", "7.2 rule S; 6.6 scan",
			"The owner scans the key that waits: it becomes current and verified on every device, and the key it replaces is retired.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.receive(0, "L2", vX, "K2", false)
		b.sync(0, 1)
		b.keyOp("scan", 1, vX, "K2")
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Current: cur("K2"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}},
			Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox}, {ID: vEnv("L2"), Section: SectionMailbox}}})
		add(b)
	}
	{
		b := scenario("qr-scan-verifies-key-seen-on-another-device", "7.2; 6.6 scan",
			"One device saw the key in a letter, the other scanned it without a letter. After synchronisation both show it verified and not awaiting.", 2)
		b.receive(1, "L1", vX, "K1", false)
		b.keyOp("scan", 0, vX, "K1")
		b.expect(0, contactMust(MustContact{Address: vX, Current: cur("K1"), Awaiting: ptrB(true), Verified: ptrB(true)}))
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K1"), Awaiting: ptrB(false), Verified: ptrB(true), Warning: ptrB(false)}))
		add(b)
	}
	{
		b := scenario("refused-key-stays-refused-without-a-mark", "7.2 warning; 6.6 refuse",
			"After the owner refuses a waiting key, a later letter signed with it leaves the contact without a warning; the letter itself waits in Requests with its own warning.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.receive(0, "L2", vX, "K2", false)
		b.keyOp("refuse", 0, vX, "K2")
		b.receive(0, "L3", vX, "K2", false)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})}},
			Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox}, {ID: vEnv("L3"), Section: SectionRequests, Warning: ptrB(true), Photos: ptrB(false)}}})
		add(b)
	}
	{
		b := scenario("settled-warning-does-not-return-from-a-third-device", "7.2 warning; 5.3",
			"The owner keeps the current key on one device; a third device that still shows the old warning synchronises later and the warning does not come back anywhere.", 3)
		b.receive(0, "L1", vX, "K1", false)
		b.receive(0, "L2", vX, "K2", false)
		b.sync(0, 1)
		b.sync(0, 2)
		b.step(Step{Op: "keep", Device: 1, Address: vX})
		b.sync(1, 0)
		b.expect(0, contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(false)}))
		b.deliver(2)
		b.expect(2, contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true)}))
		b.sync(2, 0)
		b.sync(2, 1)
		b.sync(0, 2)
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("invitation-mismatch-settled-stays-settled", "7.2; 6.6 open_invitation, trust",
			"The contact's invitation link names K1; another device received a letter signed by K2. Merged, K1 (vouched by the link) is current and K2 waits. The owner decides for K2; the decision holds on every device and against a stale copy.", 3)
		b.step(Step{Op: "open_invitation", Device: 0, Address: vX, Key: keyp("K1"), Token: vhash("answer", "X")[:16]})
		b.sync(0, 2)
		b.receive(1, "L1", vX, "K2", false)
		b.sync(0, 1)
		b.expect(1, contactMust(MustContact{Address: vX, Current: cur("K1"), InvitationMatched: ptrB(true), Awaiting: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}))
		b.keyOp("trust", 1, vX, "K2")
		b.sync(1, 0)
		b.sync(2, 0)
		b.sync(0, 2)
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K2"), InvitationMatched: ptrB(false), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}))
		add(b)
	}
	{
		b := scenario("new-device-shows-the-waiting-key-with-a-warning", "7.2 warning",
			"A device that learns a contact for the first time through synchronisation, with a key waiting, shows the warning.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.receive(0, "L2", vX, "K2", false)
		b.sync(0, 1)
		b.deliver(1)
		b.expect(1, contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}))
		add(b)
	}
	{
		b := scenario("clock-a-year-ahead-then-fixed", "5.1",
			"A device whose clock is a year ahead declines, blocks and renames. Another device, after synchronising, unblocks and renames: its decisions win although its clock is a year behind, and the address is declined again, as before the block. When the first device's clock is fixed, its next decisions still win and still travel.", 2)
		b.skew[0] = int64(365 * day)
		b.rename(0, vX, "Old")
		b.rel(0, vX, RelationDeclined)
		b.rel(0, vX, RelationBlocked)
		b.sync(0, 1)
		b.unblock(1, vX)
		b.rename(1, vX, "New")
		b.sync(1, 0)
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationDeclined, Name: ptrS("New")}))
		b.skew[0] = 0
		b.rename(0, vX, "Fixed")
		b.rel(0, vX, RelationContact)
		b.sync(0, 1)
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationContact, Name: ptrS("Fixed")}))
		add(b)
	}
	{
		b := scenario("rename-after-a-decision-dated-a-year-ahead", "5.1",
			"A device whose clock runs a year ahead names and accepts the contact. A rename and a block made on another device after seeing them win, because the clock moves past every stamp it merges.", 2)
		b.skew[1] = yr
		b.rename(1, vX, "Future")
		b.rel(1, vX, RelationContact)
		b.sync(1, 0)
		b.rename(0, vX, "Mine")
		b.rel(0, vX, RelationBlocked)
		b.sync(0, 1)
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationBlocked, Name: ptrS("Mine")}))
		add(b)
	}
	{
		b := scenario("a-name-in-another-script-then-taken-away", "6.2; 6.6",
			"The owner names a contact in Arabic with a family emoji of several code points and a Latin word. The other device shows the very same text. A rename to nothing on that device takes the name away on both: an empty name is no name, and the contact stays.", 2)
		b.rel(0, vX, RelationContact)
		b.rename(0, vX, "سارة 👩‍👧‍👦 Sara")
		b.sync(0, 1)
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationContact, Name: ptrS("سارة 👩‍👧‍👦 Sara")}))
		b.rename(1, vX, "")
		b.sync(1, 0)
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationContact, Name: ptrS("")}))
		add(b)
	}
	{
		b := scenario("refused-key-later-scanned", "7.2 rule S",
			"The owner refused a key and later compares it by the code. The scan brings it back as current and verified, and retires the key it replaces.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.receive(0, "L2", vX, "K2", false)
		b.keyOp("refuse", 0, vX, "K2")
		b.sync(0, 1)
		b.keyOp("scan", 1, vX, "K2")
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Current: cur("K2"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}},
			Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionMailbox}}})
		add(b)
	}
	{
		b := scenario("invitation-answer-against-a-block", "7.2 relation; 6.5",
			"An answer to the owner's invitation never lifts a block, whether the block came before or after the invitation. Without a block the answer makes the address a contact and its letter goes to the Mailbox.", 2)
		b.rel(0, vB, RelationBlocked)
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I1"), Key: keyp("own"), OldEmail: "xenia@mail.test"})
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I2")})
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I3")})
		b.rel(0, vX, RelationBlocked)
		b.sync(0, 1)
		b.receiveTok(1, "LX", vX, "K1", "I1", false)
		b.receiveTok(1, "LB", vB, "K2", "I2", false)
		b.receiveTok(1, "LC", vC, "K3", "I3", false)
		b.syncAll()
		b.expectAll(&Must{
			Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}, {Address: vB, Relation: RelationBlocked},
				{Address: vC, Relation: RelationContact, Current: cur("K3"), InvitationMatched: ptrB(true), Warning: ptrB(false)}},
			Letters: []MustLetter{{ID: vEnv("LX"), Section: SectionHidden}, {ID: vEnv("LB"), Section: SectionHidden}, {ID: vEnv("LC"), Section: SectionMailbox, Photos: ptrB(true)}},
		})
		add(b)
	}
	{
		b := scenario("three-key-chain", "7.2; 6.6 trust",
			"Keys change twice, each change trusted on a different device after synchronising. A device that only ever saw the first key catches up to the third, with both earlier keys retired and no warning.", 3)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.sync(0, 1)
		b.sync(0, 2)
		b.receive(1, "L2", vX, "K2", false)
		b.keyOp("trust", 1, vX, "K2")
		b.sync(1, 2)
		b.receive(2, "L3", vX, "K3", false)
		b.deliver(2)
		b.keyOp("trust", 2, vX, "K3")
		b.sync(2, 0)
		b.deliver(0)
		b.expect(0, contactMust(MustContact{Address: vX, Current: cur("K3"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired, "K2": StatusRetired})}))
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Current: cur("K3"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired, "K2": StatusRetired})}},
			Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox}, {ID: vEnv("L2"), Section: SectionMailbox}, {ID: vEnv("L3"), Section: SectionMailbox}}})
		add(b)
	}
	{
		b := scenario("concurrent-key-decisions-warn", "7.2",
			"Two devices trust two different new keys without seeing each other's decision. Neither decision knew the other, so the later one is current and the other waits with a warning until the owner decides again.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.sync(0, 1)
		b.receive(0, "L2", vX, "K2", false)
		b.keyOp("trust", 0, vX, "K2")
		b.receive(1, "L3", vX, "K3", false)
		b.keyOp("trust", 1, vX, "K3")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K3"), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusRetired, "K2": StatusPending})}))
		b.step(Step{Op: "keep", Device: 0, Address: vX})
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K3"), Warning: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("delivery-hour-gates-what-a-letter-causes", "7.1",
			"A letter that brings a new key waits for the delivery hour of each device: until then neither the letter nor its key nor a warning shows, on the device that received it or on one that got it by synchronisation. A new device of the owner shows at once.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.sync(0, 1)
		b.deliver(1)
		b.receive(0, "L2", vX, "K2", true)
		b.step(Step{Op: "rename_device", Device: 0, DeviceID: func() *DeviceID { d := vDev("new phone"); return &d }(), Name: "New phone"})
		b.expect(0, &Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K2": ""})}},
			Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}}})
		b.syncHeld(0, 1)
		b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Warning: ptrB(false)}}, Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}},
			Devices: []DeviceView{{ID: hex.EncodeToString(vhash("device", "new phone")[:16]), Name: "New phone"}}})
		b.deliver(0)
		b.expect(0, &Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(true)}},
			Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionRequests, Warning: ptrB(true)}}})
		b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Warning: ptrB(false)}}, Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}}})
		b.deliver(1)
		b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Warning: ptrB(true)}}})
		add(b)
	}
	{
		b := scenario("shown-on-one-device-shows-on-all", "7.1; 6.1",
			"A letter shows on every device of the owner as soon as one of them shows it. The device that carries out its delivery hour marks what it shows; the others show it at once when they learn that, before their own delivery hour: one that fetched its own copy (L1), one that gets the letter only from that device (L2), and one that fetches its copy only afterwards (L3). A letter the owner opened on a device that does not mark letters shown (an earlier version) shows at once too (L4).", 2)
		b.receive(0, "L1", vX, "K1", true)
		b.receive(1, "L1", vX, "K1", true)
		b.receive(0, "L2", vX, "K1", true)
		b.receive(0, "L3", vX, "K1", true)
		b.expect(1, &Must{Letters: []MustLetter{{ID: vEnv("L1"), Absent: true}}})
		b.deliver(0)
		b.expect(0, &Must{Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionRequests}, {ID: vEnv("L2"), Section: SectionRequests}, {ID: vEnv("L3"), Section: SectionRequests}}})
		b.syncHeld(0, 1)
		b.receive(1, "L3", vX, "K1", true)
		b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Current: cur("K1")}},
			Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionRequests}, {ID: vEnv("L2"), Section: SectionRequests}, {ID: vEnv("L3"), Section: SectionRequests}}})
		b.receive(0, "L4", vX, "K1", false)
		b.step(Step{Op: "open_letter", Device: 0, ID: envp("L4")})
		b.receive(1, "L4", vX, "K1", true)
		b.expect(1, &Must{Letters: []MustLetter{{ID: vEnv("L4"), Absent: true}}})
		b.syncHeld(0, 1)
		b.expect(1, &Must{Letters: []MustLetter{{ID: vEnv("L4"), Section: SectionRequests, Opened: ptrB(true)}}})
		add(b)
	}
	{
		b := scenario("invitation-answer-waits-for-the-delivery-hour", "7.1; 6.5",
			"An answer to an invitation counts only once its letter may show on the device.", 1)
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I1")})
		b.receiveTok(0, "L1", vX, "K1", "I1", true)
		b.expect(0, contactMust(MustContact{Address: vX, Absent: true}))
		b.deliver(0)
		b.expect(0, &Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, InvitationMatched: ptrB(true)}}, Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox}}})
		add(b)
	}
	{
		b := scenario("first-answer-wins-and-the-window", "6.5",
			"Two people answer the same invitation on different devices: the earlier answer wins. An answer more than 180 days after the invitation does not count.", 2)
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I1")})
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I2")})
		b.sync(0, 1)
		b.receiveTok(0, "LB", vB, "K2", "I1", false)
		b.receiveTok(1, "LX", vX, "K1", "I1", false)
		b.now += 181 * 24 * hour
		b.receiveTok(1, "LC", vC, "K3", "I2", false)
		b.syncAll()
		b.expectAll(&Must{
			Contacts: []MustContact{{Address: vB, Relation: RelationContact, InvitationMatched: ptrB(true)}, {Address: vX, Relation: RelationNone, InvitationMatched: ptrB(false)},
				{Address: vC, Relation: RelationNone, InvitationMatched: ptrB(false)}},
			Letters: []MustLetter{{ID: vEnv("LB"), Section: SectionMailbox}, {ID: vEnv("LX"), Section: SectionRequests, Photos: ptrB(false)}, {ID: vEnv("LC"), Section: SectionRequests}},
		})
		add(b)
	}
	{
		b := scenario("earlier-key-writes-again", "7.3; 7.2",
			"Xenia's first key K1 is trusted on first use; the owner takes her new key K2. A later letter signed by K1 shows in Requests with a warning on every device, while K1's earlier letter stays in the Mailbox.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.receive(0, "L2", vX, "K2", false)
		b.keyOp("trust", 0, vX, "K2")
		b.sync(1, 0)
		b.receive(1, "L3", vX, "K1", false)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Current: cur("K2"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}},
			Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox}, {ID: vEnv("L2"), Section: SectionMailbox}, {ID: vEnv("L3"), Section: SectionRequests, Warning: ptrB(true)}}})
		add(b)
	}
	{
		b := scenario("letter-sections", "7.3; 6.1",
			"Where letters show: the Mailbox for a contact's trusted key, Requests for strangers (without photos) and for untrusted or revoked-device letters (with a warning), nothing for a blocked sender after the block, and Old Email and Returned by type. Opening and deleting travel to every device.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.receive(0, "L2", vB, "K2", false)
		b.rel(0, vC, RelationBlocked)
		b.receive(0, "L3", vC, "K3", false)
		b.receive(0, "L4", vX, "K1", false)
		b.step(Step{Op: "revoked_device", Device: 0, ID: envp("L4")})
		b.receiveType(0, "L5", TypeOldEmail, "friend@mail.test")
		b.receiveType(0, "L6", TypeReturned, vOwn)
		b.step(Step{Op: "earlier_copy", Device: 0, ID: envp("L6")})
		b.step(Step{Op: "may_have_arrived", Device: 1, ID: envp("L6")})
		b.receive(0, "L7", vX, "K1", false)
		b.step(Step{Op: "open_letter", Device: 0, ID: envp("L1")})
		b.step(Step{Op: "delete_letter", Device: 0, ID: envp("L7")})
		b.syncAll()
		b.expectAll(&Must{Letters: []MustLetter{
			{ID: vEnv("L1"), Section: SectionMailbox, Photos: ptrB(true), Opened: ptrB(true)},
			{ID: vEnv("L2"), Section: SectionRequests, Photos: ptrB(false), Warning: ptrB(false)},
			{ID: vEnv("L3"), Section: SectionHidden},
			{ID: vEnv("L4"), Section: SectionRequests, Warning: ptrB(true)},
			{ID: vEnv("L5"), Section: SectionOldEmail},
			{ID: vEnv("L6"), Section: SectionReturned},
			{ID: vEnv("L7"), Absent: true},
		}})
		add(b)
	}
	{
		b := scenario("settings-and-device-names", "6.7",
			"The delivery hour and device names travel between devices; the later choice wins.", 2)
		b.step(Step{Op: "schedule", Device: 0, Schedule: ptrSch(Twice(480, 1140))})
		b.step(Step{Op: "schedule", Device: 1, Schedule: ptrSch(Daily(1200))})
		b.step(Step{Op: "rename_device", Device: 0, DeviceID: func() *DeviceID { d := vDev("phone"); return &d }(), Name: "Phone"})
		b.step(Step{Op: "rename_device", Device: 1, DeviceID: func() *DeviceID { d := vDev("phone"); return &d }(), Name: "Anna's phone"})
		b.syncAll()
		b.expectAll(&Must{Schedule: ptrSch(Daily(1200)), Devices: []DeviceView{{ID: hex.EncodeToString(vhash("device", "phone")[:16]), Name: "Anna's phone"}}})
		add(b)
	}
	{
		b := scenario("fields-of-a-newer-version-travel-untouched", "8.2; 9.1",
			"A newer version writes a field this version does not know. Every device keeps it, merges it as a last-writer-wins register, and passes it on unchanged.", 3)
		b.step(Step{Op: "ext", Device: 0, Address: vX, Field: "x_color", Value: enc("blue")})
		b.sync(0, 1)
		b.rename(1, vX, "Xenia")
		b.step(Step{Op: "ext", Device: 2, Address: vX, Field: "x_color", Value: enc(map[string]any{"rgb": []any{uint64(1), uint64(2), uint64(3)}})})
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia")}))
		add(b)
	}
	{
		b := scenario("contact-before-its-letters-is-held", "6.7; 4.5",
			"A session that ends after the contact item, before the letters (or a peer that sends the kinds in another order). Device 1 gets the contact, which names K2 through letter L2, but not L2 itself. K2 stays held: before device 1's delivery hour it shows only K1, with no warning. After the rest arrives and the hour comes, K2 waits with a warning.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.sync(0, 1)
		b.receive(0, "L2", vX, "K2", false)
		b.syncKinds(0, 1, KindContact)
		b.expect(1, contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(false)}))
		b.deliver(1)
		b.expect(1, contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}))
		b.syncKinds(0, 1, KindInvitation, KindLetter)
		b.deliver(1)
		b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}},
			Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionRequests, Warning: ptrB(true)}}})
		add(b)
	}
	{
		b := scenario("refusing-a-compared-key-overrules-the-comparison", "6.6 refuse; 7.2",
			"The owner compared K2 by the code and later, on the same device, refuses it: the refusal saw the comparison, so it overrules it. K2 is refused on both devices. K1, which the comparison retired, stays retired, so no key is current until the owner chooses one.", 2)
		b.receive(0, "L1", vX, "K1", false)
		b.rel(0, vX, RelationContact)
		b.receive(0, "L2", vX, "K2", false)
		b.keyOp("scan", 0, vX, "K2")
		b.keyOp("refuse", 0, vX, "K2")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur(""), Verified: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired, "K2": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("unvetted-keys-are-capped", "6.4",
			"A stranger writes with nine different keys. A device records at most eight keys without a decision for one address; the ninth letter is kept, but its key gets no entry.", 1)
		labels := []string{"K1", "K2", "K3", "K4", "F1", "F2", "R", "own"}
		for i, k := range labels {
			b.receive(0, fmt.Sprintf("U%d", i), vB, k, false)
		}
		b.receive(0, "U8", vB, "K9", false)
		m := map[string]string{}
		for _, k := range labels {
			m[k] = StatusPending
		}
		m["K1"] = StatusCurrent
		b.expectAll(contactMust(MustContact{Address: vB, Keys: ks(m)}))
		add(b)
	}
	{
		b := scenario("late-invitation-answers-only-within-180-days", "6.5",
			"Device 1 holds a letter with an invitation token, and the invitation reaches it only later. Within 180 days of its creation the held letter answers it; after that it does not.", 2)
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I1")})
		b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I2")})
		b.receiveTok(1, "LA", vX, "K1", "I1", false)
		b.syncKinds(0, 1, KindInvitation)
		b.step(Step{Op: "claim_held", Device: 1})
		b.deliver(1)
		b.expect(1, contactMust(MustContact{Address: vX, Relation: RelationContact, Current: cur("K1"), InvitationMatched: ptrB(true)}))
		b.now += 181 * 24 * hour
		b.receiveTok(1, "LB", vB, "K2", "I2", false)
		b.syncKinds(0, 1, KindInvitation)
		b.step(Step{Op: "claim_held", Device: 1})
		b.deliver(1)
		b.expect(1, contactMust(MustContact{Address: vB, Relation: RelationNone, InvitationMatched: ptrB(false)}))
		add(b)
	}
	{
		b := scenario("a-post-office-time-after-2100-is-capped", "5.1",
			"Device 0 fetches a letter while its post office says the year is past 2100. Its stamp is capped at 24 hours after the device's own clock, so after a sync the owner can still block, unblock and block again on device 1, and the last decision holds. (Without the cap one sync would carry the stamp to every device, all later decisions would tie at the largest stamp, and the unblock would win for good.)", 2)
		b.step(Step{Op: "receive", Device: 0, ID: envp("L1"), Head: vHead(TypeLetter, vX, "K1", "", "L1"), Office: MaxStamp + day})
		b.sync(0, 1)
		b.rel(1, vX, RelationBlocked)
		b.rel(1, vX, RelationContact)
		b.rel(1, vX, RelationBlocked)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationBlocked}))
		add(b)
	}
	{
		b := scenario("block-holds-against-an-unaware-acceptance", "6.2; 5.1",
			"Device 0 blocks the address; device 1, before it heard of the block and with a clock 4 minutes ahead, accepts it. The block holds on both, and the acceptance is kept apart from it. Unblocking on device 1 after the sync lifts the block, and the address is the contact device 1 accepted.", 2)
		b.skew[1] = 4 * int64(minute)
		b.receive(0, "L1", vX, "K1", false)
		b.sync(0, 1)
		b.rel(0, vX, RelationBlocked)
		b.rel(1, vX, RelationContact)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationBlocked}))
		b.unblock(1, vX)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationContact}))
		add(b)
	}
	return out
}

// ---------------------------------------------------------------- merge cases

func vstate(fns ...func(*State)) *State {
	s := NewState()
	for _, f := range fns {
		f(s)
	}
	return s
}

func withContact(addr string, c *Contact) func(*State) {
	return func(s *State) {
		if cur, ok := s.Contacts[addr]; ok {
			c = joinContact(cur, c)
		}
		s.Contacts[addr] = c
	}
}

func withLetter(id string, l *Letter) func(*State) {
	return func(s *State) { s.Letters[vEnv(id)] = l }
}

func withInvitation(tok string, inv *Invitation) func(*State) {
	return func(s *State) { s.Invitations[vTok(tok)] = inv }
}

func at(n int) Stamp { return VectorTime + Stamp(n)*minute }

func known(n int, v string) *Decision { return &Decision{T: at(n), V: v} }

func name(n int, s string) *LWW { return &LWW{T: at(n), V: enc(s)} }

func keys(m map[string]*KeyEntry) map[Fingerprint]*KeyEntry {
	out := map[Fingerprint]*KeyEntry{}
	for k, v := range m {
		out[VectorKey(k)] = v
	}
	return out
}

func mail(n int, env string) *MailSeen { return &MailSeen{T: at(n), Via: vEnv(env)} }

func sAt(n int) *Stamp { t := at(n); return &t }

func letterFrom(id, from, sender string) *Letter {
	return &Letter{Head: parsedHead(vHead(TypeLetter, from, sender, "", id)), Received: sAt(0)}
}

func mergeCase(name, rule, notes string, a, b *State, m *Must, hidden ...string) MergeCase {
	c := MergeCase{Name: name, Rule: rule, Notes: notes, A: EncodeState(a), B: EncodeState(b), Must: m}
	for _, h := range hidden {
		c.Hidden = append(c.Hidden, vEnv(h))
	}
	return c
}

func mergeCases() []MergeCase {
	var out []MergeCase
	add := func(c MergeCase) { out = append(out, c) }
	contact := func(c *Contact) *State { return vstate(withContact(vX, c)) }
	accepted := func(n int) *KeyEntry {
		return &KeyEntry{Mail: mail(n, "L"+fmt.Sprint(n)), Verdict: known(n, VerdictAccept)}
	}

	add(mergeCase("lww-later-stamp-wins", "5.2", "Names: the later stamp wins.",
		contact(&Contact{Name: name(1, "Xenia")}), contact(&Contact{Name: name(2, "Ksenia")}),
		contactMust(MustContact{Address: vX, Name: ptrS("Ksenia")})))
	add(mergeCase("lww-equal-stamps-larger-encoding-wins", "5.2", "Equal stamps: the value whose deterministic encoding is larger wins (\"Боб\" encodes as 0x66 d0 91 ..., \"Bob\" as 0x63 42 ...).",
		contact(&Contact{Name: name(1, "Bob")}), contact(&Contact{Name: name(1, "Боб")}),
		contactMust(MustContact{Address: vX, Name: ptrS("Боб")})))
	add(mergeCase("relation-later-decision-wins", "5.3", "Accept and decline: the later decision wins.",
		contact(&Contact{Relation: known(2, RelationDeclined)}), contact(&Contact{Relation: known(3, RelationContact)}),
		contactMust(MustContact{Address: vX, Relation: RelationContact})))
	add(mergeCase("relation-equal-stamps-decline-wins", "5.3", "Equal stamps: declined beats contact.",
		contact(&Contact{Relation: known(1, RelationContact)}), contact(&Contact{Relation: known(1, RelationDeclined)}),
		contactMust(MustContact{Address: vX, Relation: RelationDeclined})))
	add(mergeCase("block-holds-against-a-decision-that-did-not-see-it", "6.2", "A block at minute 1 and an acceptance at minute 2 from a device that never saw the block: the address stays blocked, whatever the clocks say.",
		contact(&Contact{Blocked: sAt(1)}), contact(&Contact{Relation: known(2, RelationContact)}),
		contactMust(MustContact{Address: vX, Relation: RelationBlocked})))
	add(mergeCase("unblock-that-saw-the-block-lifts-it", "6.2", "The owner unblocked after seeing the block of minute 1: unblocked = 1 lifts it, and the contact the owner accepted at minute 0 is a contact again.",
		contact(&Contact{Relation: known(0, RelationContact), Blocked: sAt(1)}), contact(&Contact{Blocked: sAt(1), Unblocked: sAt(1)}),
		contactMust(MustContact{Address: vX, Relation: RelationContact})))
	add(mergeCase("block-after-an-unblock", "6.2", "A new block at minute 3 is later than the block the unblock lifted: blocked again.",
		contact(&Contact{Blocked: sAt(1), Unblocked: sAt(1)}), contact(&Contact{Blocked: sAt(3)}),
		contactMust(MustContact{Address: vX, Relation: RelationBlocked})))
	{
		// Xenia, a contact since minute 1 with key K1, wrote L1 (minute 2)
		// and the old email O1 (minute 2) before the block of minute 3,
		// and L2 and O2 (minute 4) after it.
		k1 := withContact(vX, &Contact{Relation: known(1, RelationContact), Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(2, "L1"), Verdict: known(1, VerdictAccept)}})})
		mailOf := func(id, typ string, n int) func(*State) {
			sender := "K1"
			if typ == TypeOldEmail {
				sender = ""
			}
			return withLetter(id, &Letter{Head: parsedHead(vHead(typ, vX, sender, "", id)), Received: sAt(n)})
		}
		letters := []func(*State){k1, mailOf("L1", TypeLetter, 2), mailOf("O1", TypeOldEmail, 2), mailOf("L2", TypeLetter, 4), mailOf("O2", TypeOldEmail, 4)}
		add(mergeCase("block-keeps-what-came-before-it", "6.2; 7.3", "A block hides the letters the person's address sends after it, old email too, and leaves those that came before it where they were: L1 in the Mailbox, O1 in Old Email. A letter came before the block if the first own device stored it (received) before the block's stamp.",
			vstate(letters...), contact(&Contact{Blocked: sAt(3)}),
			&Must{Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}}, Letters: []MustLetter{
				{ID: vEnv("L1"), Section: SectionMailbox, Photos: ptrB(true)}, {ID: vEnv("O1"), Section: SectionOldEmail},
				{ID: vEnv("L2"), Section: SectionHidden}, {ID: vEnv("O2"), Section: SectionHidden}}}))
		add(mergeCase("unblock-keeps-the-relation", "6.2; 6.6", "Unblocking lifts the block and nothing else: Xenia is a contact again, and L2, which came while she was blocked, shows in the Mailbox like L1.",
			vstate(append(letters, withContact(vX, &Contact{Blocked: sAt(3)}))...), contact(&Contact{Blocked: sAt(3), Unblocked: sAt(3)}),
			&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact}}, Letters: []MustLetter{
				{ID: vEnv("L1"), Section: SectionMailbox}, {ID: vEnv("L2"), Section: SectionMailbox}, {ID: vEnv("O2"), Section: SectionOldEmail}}}))
		add(mergeCase("a-blocked-person-never-writes-to-requests", "7.3", "A letter of a blocked contact that would be in Requests does not show, also one received before the block: L3, signed by a key Xenia's contact does not trust, came at minute 2, before the block of minute 3. (A device that held it when the owner blocked deleted it.)",
			vstate(append(letters, withLetter("L3", &Letter{Head: parsedHead(vHead(TypeLetter, vX, "K2", "", "L3")), Received: sAt(2)}),
				withContact(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(2, "L3")}})}))...),
			contact(&Contact{Blocked: sAt(3)}),
			&Must{Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}}, Letters: []MustLetter{
				{ID: vEnv("L1"), Section: SectionMailbox}, {ID: vEnv("L3"), Section: SectionHidden}}}))
	}
	add(mergeCase("verdicts-equal-stamps-refuse-wins", "5.3", "Equal stamps: refuse beats accept.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(1, "L1"), Verdict: known(2, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Verdict: known(2, VerdictRefuse)}})}),
		contactMust(MustContact{Address: vX, Keys: ks(map[string]string{"K2": StatusRefused})})))
	add(mergeCase("vouched-key-beats-a-later-unvouched-key", "7.2", "A key compared by the code wins over a key accepted later without a check; the other key waits with a warning.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": accepted(5)})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Person: sAt(3), Verdict: known(3, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K2"), Verified: ptrB(true), Awaiting: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending})})))
	add(mergeCase("key-compared-by-the-code-beats-a-later-invitation", "7.2 current key", "K1 was compared by the code at minute 3; K2 is vouched only by an invitation link opened at minute 5. The comparison ranks first: K1 stays current and verified, and K2 waits with a warning. (Earlier drafts let the later link win, so a forged link could replace a checked key.)",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(1, "L1"), Person: sAt(3), Verdict: known(3, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(2, "L2"), Invite: sAt(5), Verdict: known(5, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Verified: ptrB(true), InvitationMatched: ptrB(false), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})})))
	add(mergeCase("first-seen-key-is-trusted-on-first-use", "7.2", "No decision yet: the key seen first is current, the other waits.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(3, "L1")}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(5, "L2")}})}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})})))
	add(mergeCase("scan-settles-what-came-before-it", "7.2 rule S", "One side had K2 waiting, the other scanned K1 later. Everything about K2 is older than the scan, so it is refused and no warning stays.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": accepted(3), "K2": {Mail: mail(4, "L4")}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Person: sAt(6), Verdict: known(6, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})})))
	add(mergeCase("scan-brings-back-a-refused-key", "7.2 rule S", "A key refused at minute 4 and compared by the code at minute 6 is current; the key before it is retired.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": accepted(3), "K2": {Mail: mail(2, "L2"), Verdict: known(4, VerdictRefuse)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Person: sAt(6), Verdict: known(6, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K2"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})})))
	add(mergeCase("refusal-without-seeing-the-scan-does-not-overrule-it", "7.2 comparison by the code", "One device compares K2 by the code at minute 5; another, which has not seen that, refuses K2 at minute 6. The comparison stands: K2 is current and verified.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": accepted(1), "K2": {Person: sAt(5), Verdict: known(5, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": accepted(1), "K2": {Mail: mail(4, "L4"), Verdict: known(6, VerdictRefuse)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K2"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})})))
	add(mergeCase("refusal-after-seeing-the-scan-overrules-it", "7.2 comparison by the code; 6.3", "A device that showed the comparison of minute 5 refuses K2 at minute 6 and writes overruled = 5. The refusal stands, and K1, which the comparison had retired, is current again only through the owner's next choice: nothing is current, K1 stays retired.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": accepted(1), "K2": {Person: sAt(5), Verdict: known(5, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Person: sAt(5), Overruled: sAt(5), Verdict: known(6, VerdictRefuse)}})}),
		contactMust(MustContact{Address: vX, Current: cur(""), Verified: ptrB(false), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired, "K2": StatusRefused})})))
	add(mergeCase("key-seen-after-a-scan-still-warns", "7.2 rule S", "A scan settles only what came before it: a key first seen after the scan waits with a warning.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Person: sAt(3), Verdict: known(3, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(6, "L6")}})}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})})))
	{
		a, b := map[string]*KeyEntry{"K1": accepted(1)}, map[string]*KeyEntry{}
		for i := range 10 {
			a[fmt.Sprintf("R%d", i)] = &KeyEntry{Verdict: known(2+i, VerdictRefuse)}
		}
		for i := range 6 {
			b[fmt.Sprintf("R%d", 10+i)] = &KeyEntry{Verdict: known(20+i, VerdictRefuse)}
		}
		add(mergeCase("refusals-are-never-dropped", "6.3; 10", "Every refusal is kept: dropping one would let the refused key come back on the next merge.",
			contact(&Contact{Keys: keys(a)}), contact(&Contact{Keys: keys(b)}),
			contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(false)})))
	}
	created := func(n int) *Invitation { return &Invitation{Created: sAt(n)} }
	claim := func(n int, addr, key, via string) *Invitation {
		return &Invitation{Claim: &Claim{T: at(n), Address: addr, Key: VectorKey(key), Via: vEnv(via)}}
	}
	add(mergeCase("earliest-answer-wins", "6.5", "The first answer wins: a later one cannot take over a used invitation.",
		vstate(withInvitation("I1", joinInvitation(created(1), claim(3, vX, "K1", "LX"))), withLetter("LX", letterFrom("LX", vX, "K1"))),
		vstate(withInvitation("I1", joinInvitation(created(1), claim(2, vB, "K2", "LB"))), withLetter("LB", letterFrom("LB", vB, "K2"))),
		&Must{Contacts: []MustContact{{Address: vB, Relation: RelationContact, Current: cur("K2"), InvitationMatched: ptrB(true)}, {Address: vX, Absent: true}},
			Letters: []MustLetter{{ID: vEnv("LB"), Section: SectionMailbox}, {ID: vEnv("LX"), Section: SectionRequests}}}))
	add(mergeCase("answer-after-180-days-does-not-count", "6.5", "An answer more than 180 days after the invitation vouches for nothing.",
		vstate(withInvitation("I1", created(1))),
		vstate(withInvitation("I1", claim(1+181*24*60, vC, "K3", "LC")), withLetter("LC", letterFrom("LC", vC, "K3")),
			withContact(vC, &Contact{Keys: keys(map[string]*KeyEntry{"K3": {Mail: mail(1+181*24*60, "LC")}})})),
		&Must{Contacts: []MustContact{{Address: vC, Relation: RelationNone, Current: cur("K3"), InvitationMatched: ptrB(false)}}, Letters: []MustLetter{{ID: vEnv("LC"), Section: SectionRequests}}}))
	add(mergeCase("answer-never-lifts-a-block", "7.2 relation", "The owner blocked the address after making the invitation; the answer, which came after the block, does not lift it.",
		vstate(withInvitation("I1", created(1)), withContact(vX, &Contact{Blocked: sAt(3)})),
		vstate(withInvitation("I1", claim(5, vX, "K1", "LX")), withLetter("LX", &Letter{Head: letterFrom("LX", vX, "K1").Head, Received: sAt(5)})),
		&Must{Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}}, Letters: []MustLetter{{ID: vEnv("LX"), Section: SectionHidden}}}))
	add(mergeCase("answer-counts-from-the-invitation", "7.2 relation", "An answer makes the address a contact as of the invitation's creation: a decline made after the invitation was created wins over it.",
		vstate(withInvitation("I1", created(1)), withContact(vX, &Contact{Relation: known(3, RelationDeclined)})),
		vstate(withInvitation("I1", claim(5, vX, "K1", "LX")), withLetter("LX", letterFrom("LX", vX, "K1"))),
		&Must{Contacts: []MustContact{{Address: vX, Relation: RelationDeclined, InvitationMatched: ptrB(true)}}, Letters: []MustLetter{{ID: vEnv("LX"), Section: SectionRequests}}}))
	add(mergeCase("answer-lifts-an-earlier-decline", "7.2 relation", "A decline made before the invitation was created gives way to the answer.",
		vstate(withInvitation("I1", created(4)), withContact(vX, &Contact{Relation: known(3, RelationDeclined)})),
		vstate(withInvitation("I1", claim(5, vX, "K1", "LX")), withLetter("LX", letterFrom("LX", vX, "K1"))),
		&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact}}, Letters: []MustLetter{{ID: vEnv("LX"), Section: SectionMailbox}}}))
	{
		l1 := letterFrom("L1", vX, "K1")
		add(mergeCase("deleted-letter-stays-deleted", "6.1", "A deletion absorbs everything else about the letter.",
			vstate(withLetter("L1", &Letter{Head: l1.Head, Received: l1.Received, Opened: true})), vstate(withLetter("L1", &Letter{Deleted: true})),
			&Must{Letters: []MustLetter{{ID: vEnv("L1"), Absent: true}}}))
		add(mergeCase("letter-flags-add-up", "6.1", "Opened and revoked-device marks from different devices add up; the head is the same on both.",
			vstate(withLetter("L1", &Letter{Head: l1.Head, Received: l1.Received, Opened: true})), vstate(withLetter("L1", &Letter{Head: l1.Head, Received: sAt(1), RevokedDevice: true})),
			&Must{Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionRequests, Opened: ptrB(true), Warning: ptrB(true)}}}))
		add(mergeCase("letter-flags-without-the-head", "6.1", "A device may hold a letter's marks before its head arrives; the head joins them.",
			vstate(withLetter("L1", &Letter{Opened: true})), vstate(withLetter("L1", &Letter{Head: l1.Head, Received: l1.Received})),
			&Must{Letters: []MustLetter{{ID: vEnv("L1"), Opened: ptrB(true)}}}))
	}
	{
		early, late := letterFrom("L1", vX, "K1"), letterFrom("L2", vX, "K1")
		early.Received, late.Received = sAt(3), sAt(7)
		add(mergeCase("retired-key-is-trusted-only-for-earlier-letters", "7.3", "K1 was retired at minute 5 when the owner took K2. Its letter received at minute 3 stays in the Mailbox; one received at minute 7 goes to Requests with a warning, as from any key the owner does not trust now.",
			vstate(withContact(vX, &Contact{Relation: known(1, RelationContact), Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(2, "L0"), Verdict: known(5, VerdictRetire)}, "K2": {Mail: mail(4, "L4"), Verdict: known(5, VerdictAccept)}})}), withLetter("L1", early)),
			vstate(withLetter("L2", late)),
			&Must{Contacts: []MustContact{{Address: vX, Current: cur("K2"), Keys: ks(map[string]string{"K1": StatusRetired})}},
				Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox, Warning: ptrB(false)}, {ID: vEnv("L2"), Section: SectionRequests, Warning: ptrB(true)}}}))
	}
	add(mergeCase("key-observations-join", "6.3", "First letter (earliest stamp, then smaller envelope id), first lookup (earliest), latest scan, latest invitation link.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(4, "LB"), Look: sAt(6), Person: sAt(2), Invite: sAt(9), Verdict: known(2, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(4, "LA"), Look: sAt(5), Person: sAt(8), Invite: sAt(1), Verdict: known(1, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Verified: ptrB(true), InvitationMatched: ptrB(true)})))
	{
		reminder := func(n int, text string) func(*State) {
			return func(s *State) {
				s.Others[OtherKey{Kind: "reminder", ID: string(enc(uint64(7)))}] = Ext{"text": {T: at(n), V: enc(text)}}
			}
		}
		add(mergeCase("unknown-fields-and-kinds-are-kept", "8.2", "A field and an item kind this version does not know merge as last-writer-wins registers and stay in the merged state.",
			vstate(withContact(vX, &Contact{Name: name(1, "Xenia"), Ext: Ext{"x_color": {T: at(3), V: enc("blue")}}}), reminder(2, "call")),
			vstate(withContact(vX, &Contact{Ext: Ext{"x_color": {T: at(4), V: enc("green")}, "x_pin": {T: at(1), V: enc(true)}}}), reminder(5, "write")),
			contactMust(MustContact{Address: vX, Name: ptrS("Xenia")})))
	}
	{
		phone := vDev("phone")
		add(mergeCase("settings-and-device-names", "6.7", "The later delivery hour and device name win.",
			vstate(func(s *State) {
				s.Settings = &Settings{Schedule: &LWW{T: at(2), V: Twice(480, 1140).Encode()}}
				s.Devices[phone] = &Device{Name: name(1, "Phone")}
			}),
			vstate(func(s *State) {
				s.Settings = &Settings{Schedule: &LWW{T: at(1), V: Hourly(8, 21).Encode()}}
				s.Devices[phone] = &Device{Name: name(3, "Anna's phone")}
			}),
			&Must{Schedule: ptrSch(Twice(480, 1140)), Devices: []DeviceView{{ID: hex.EncodeToString(phone[:]), Name: "Anna's phone"}}}))
	}
	add(mergeCase("hidden-letter-hides-its-key", "7.1", "Until L2 may show on this device, the key it brought and the warning it would raise stay out of the view.",
		vstate(withContact(vX, &Contact{Relation: known(1, RelationContact), Keys: keys(map[string]*KeyEntry{"K1": accepted(1)})})),
		vstate(withLetter("L2", letterFrom("L2", vX, "K2")), withContact(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(5, "L2")}})})),
		&Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K2": ""})}}, Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}}},
		"L2"))
	add(mergeCase("key-shows-through-another-visible-letter", "7.1", "The key's first letter L2 is hidden, but L3, also signed by it, may show: the key shows.",
		vstate(withContact(vX, &Contact{Relation: known(1, RelationContact), Keys: keys(map[string]*KeyEntry{"K1": accepted(1)})}), withLetter("L3", letterFrom("L3", vX, "K2"))),
		vstate(withLetter("L2", letterFrom("L2", vX, "K2")), withContact(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(5, "L2")}})})),
		&Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}}},
		"L2"))
	// Ties and boundaries, so that every implementation breaks them the
	// same way. Each tie is given in both orders.
	both := func(name, rule, notes string, a, b *State, m *Must) {
		add(mergeCase(name+"-1", rule, notes, a, b, m))
		add(mergeCase(name+"-2", rule, notes, b, a, m))
	}
	both("first-letter-tie-smaller-envelope", "5.4", "Two first letters of K1 at the same stamp: the smaller envelope id stays.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(4, "LA")}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(4, "LB")}})}), nil)
	{
		head := func(size uint64) *Letter {
			return &Letter{Head: parsedHead(enc(map[string]any{"type": TypeLetter, "content": vhash("content", "L1"), "size": size,
				"from": vX, "to": vOwn, "written": uint64(VectorTime / 1000), "sender": vhash("key", "K1")})), Received: sAt(1)}
		}
		both("letter-heads-differ-smaller-stays", "5.4", "Two different heads of one envelope (a broken or lying sender device): the head with the smaller encoding stays on every device.",
			vstate(withLetter("L1", head(10))), vstate(withLetter("L1", head(11))), nil)
	}
	{
		inv := func(addr, key, via string) *State {
			return vstate(withInvitation("I1", joinInvitation(created(1), claim(3, addr, key, via))), withLetter(via, letterFrom(via, addr, key)))
		}
		both("answers-tie-address-by-encoding", "5.4; 6.5", "Two answers to one invitation at the same stamp: the address with the smaller encoding is the answer. The encoding puts the length first, so xenia@mail.example (18 bytes) wins over carol@letters.example (21 bytes), although carol sorts first as text.",
			inv(vX, "K1", "LX"), inv(vC, "K2", "LC"),
			&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, InvitationMatched: ptrB(true)}, {Address: vC, Absent: true}}})
	}
	{
		small, large := "K1", "K2"
		if k1, k2 := VectorKey("K1"), VectorKey("K2"); bytes.Compare(k2[:], k1[:]) < 0 {
			small, large = "K2", "K1"
		}
		both("first-use-tie-smaller-fingerprint", "7.2 first use", "Two keys first seen at the same stamp and nothing decided: the smaller fingerprint is current, the other waits.",
			contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(3, "L1")}})}),
			contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(3, "L2")}})}),
			contactMust(MustContact{Address: vX, Current: cur(small), Warning: ptrB(true), Keys: ks(map[string]string{large: StatusPending})}))
	}
	add(mergeCase("overruled-is-the-latest", "5.4; 7.2", "One device compared K2 again at minute 5 after overruling an earlier comparison (overruled 3); the other refused K2 at minute 6 after seeing the comparison of minute 5 (overruled 5). The latest overruled counts: K2 is refused.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(1, "L1"), Person: sAt(5), Overruled: sAt(3), Verdict: known(5, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Person: sAt(5), Overruled: sAt(5), Verdict: known(6, VerdictRefuse)}})}),
		contactMust(MustContact{Address: vX, Current: cur(""), Verified: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})})))
	{
		l := letterFrom("L1", vX, "K1")
		l.Received = sAt(5)
		add(mergeCase("letter-received-at-the-retirement-is-trusted", "7.3", "K1 was retired at minute 5, and its letter was received at minute 5: not later than the retirement, so it stays in the Mailbox.",
			vstate(withContact(vX, &Contact{Relation: known(1, RelationContact), Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(2, "L0"), Verdict: known(5, VerdictRetire)}, "K2": {Mail: mail(4, "L4"), Verdict: known(5, VerdictAccept)}})})),
			vstate(withLetter("L1", l)),
			&Must{Contacts: []MustContact{{Address: vX, Current: cur("K2"), Keys: ks(map[string]string{"K1": StatusRetired})}},
				Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox, Warning: ptrB(false)}}}))
	}
	{
		last := 1 + 180*24*60 // minutes: exactly 180 days after the invitation
		add(mergeCase("answer-on-the-last-day-counts", "6.5", "An answer exactly 180 days after the invitation was created still counts.",
			vstate(withInvitation("I1", created(1))),
			vstate(withInvitation("I1", claim(last, vX, "K1", "LX")), withLetter("LX", letterFrom("LX", vX, "K1")),
				withContact(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(last, "LX")}})})),
			&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), InvitationMatched: ptrB(true)}}, Letters: []MustLetter{{ID: vEnv("LX"), Section: SectionMailbox}}}))
	}
	{
		with := func(old string) *Invitation {
			inv := joinInvitation(created(1), claim(3, vX, "K1", "LX"))
			inv.OldEmail = &old
			return inv
		}
		first := "a@mail.test"
		if t1, t2 := vTok("I1"), vTok("I2"); bytes.Compare(t2[:], t1[:]) < 0 {
			first = "b@mail.test"
		}
		both("equal-answers-ordered-by-token", "6.5", "Two invitations answered by the same letter at the same stamp (only a broken or lying device writes this): the answer of the smaller token comes first, so its old email address is the one shown.",
			vstate(withInvitation("I1", with("a@mail.test")), withLetter("LX", letterFrom("LX", vX, "K1"))),
			vstate(withInvitation("I2", with("b@mail.test"))),
			&Must{Contacts: []MustContact{{Address: vX, FormerEmail: first}}})
	}
	add(mergeCase("vouched-key-beats-a-later-unvouched-decision", "7.2 current key", "One device opened a link naming K1 at minute 3; another, which never saw it, trusted K2 at minute 5. The vouched key is current and K2 waits with a warning, although its decision is later.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(1, "L1"), Invite: sAt(3), Verdict: known(3, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(2, "L2"), Verdict: known(5, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), InvitationMatched: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})})))
	add(mergeCase("decision-in-the-same-millisecond-as-a-comparison", "7.2 rule S", "R was compared by the code at minute 5, and on another device K2 was trusted at the same stamp. K2's activity is not earlier than the comparison, so it is not settled: R is current and verified, and K2 waits.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"R": {Person: sAt(5), Verdict: known(5, VerdictAccept)}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"K2": {Mail: mail(1, "L1"), Verdict: known(5, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})})))
	add(mergeCase("activity-counts-the-latest-letter", "7.2 activity", "F1 was looked up at minute 1 and its first letter came at minute 4; R was compared by the code at minute 3. F1 was active after the comparison, so it is not settled: it waits with a warning.",
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"F1": {Look: sAt(1), Mail: mail(4, "L4")}})}),
		contact(&Contact{Keys: keys(map[string]*KeyEntry{"R": {Person: sAt(3), Verdict: known(3, VerdictAccept)}})}),
		contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"F1": StatusPending})})))
	return out
}

// ---------------------------------------------------------------- decoding

func decodingCases() []DecodeCase {
	item := func(kind string, id, value any) []byte {
		return enc(map[string]any{"kind": kind, "id": id, "value": value})
	}
	state := func(items ...[]byte) []byte {
		list := make([]any, len(items))
		for i, it := range items {
			list[i] = rawItem(it)
		}
		return enc(map[string]any{"v": uint64(1), "items": list})
	}
	fp := VectorKey("K1")
	env := vEnv("L1")
	tok := vTok("I1")
	t := uint64(at(1))
	contactItem := func(value any) []byte { return item(KindContact, vX, value) }
	keyEntry := func(entry any) []byte {
		return contactItem(map[string]any{"keys": map[any]any{rawKey(fp[:]): entry}})
	}
	manyKeys := func(n int) map[any]any {
		km := map[any]any{}
		for i := range n {
			f := sha256.Sum256([]byte(fmt.Sprintf("key %d", i)))
			km[rawKey(f[:])] = map[string]any{"verdict": []any{t, "refuse"}}
		}
		return km
	}
	nested := func(depth int) any {
		var v any = uint64(1)
		for range depth {
			v = []any{v}
		}
		return v
	}
	tooMany := map[string]any{}
	for i := range 33 {
		tooMany[fmt.Sprintf("x_%02d", i)] = []any{t, uint64(i)}
	}
	full := EncodeState(fullState())
	good := contactItem(map[string]any{"name": []any{t, "Xenia"}})
	other := item(KindLetter, env[:], map[string]any{"opened": true})
	return []DecodeCase{
		{Name: "empty-state", What: "state", Data: state(), Valid: true},
		{Name: "every-kind", What: "state", Data: full, Valid: true},
		{Name: "unknown-version", What: "state", Data: enc(map[string]any{"v": uint64(2), "items": []any{}}), Valid: false},
		{Name: "items-in-order", What: "state", Data: state(other, good), Valid: true},
		{Name: "items-out-of-order", What: "state", Data: state(good, other), Valid: false},
		{Name: "same-item-twice", What: "state", Data: state(good, good), Valid: false},
		{Name: "map-keys-in-order", What: "item", Data: mustHex("a3626964" + hex.EncodeToString(enc(vX)) + "646b696e6467636f6e746163746576616c7565a0"), Valid: true},
		{Name: "map-keys-out-of-order", What: "item", Data: mustHex("a3646b696e6467636f6e74616374626964" + hex.EncodeToString(enc(vX)) + "6576616c7565a0"), Valid: false},
		{Name: "duplicate-map-key", What: "item", Data: mustHex("a4626964" + hex.EncodeToString(enc(vX)) + "626964" + hex.EncodeToString(enc(vX)) + "646b696e6467636f6e746163746576616c7565a0"), Valid: false},
		{Name: "indefinite-length", What: "state", Data: mustHex("a2617601656974656d739fff"), Valid: false},
		{Name: "tag", What: "item", Data: contactItemRaw(vX, "a1646e616d6582c11b"+fmt.Sprintf("%016x", t)+"6558656e6961"), Valid: false},
		{Name: "float-stamp", What: "item", Data: contactItemRaw(vX, "a1646e616d6582fb41da2d0e1bc00000"+"6558656e6961"), Valid: false},
		{Name: "integer-not-in-shortest-form", What: "item", Data: contactItemRaw(vX, "a1646e616d65821b"+fmt.Sprintf("%016x", uint64(5))+"6558656e6961"), Valid: false},
		{Name: "invalid-utf8", What: "item", Data: contactItemRaw(vX, "a1646e616d65821b"+fmt.Sprintf("%016x", t)+"62c328"), Valid: false},
		{Name: "address-not-normalized", What: "item", Data: item(KindContact, "Xenia@mail.example", map[string]any{}), Valid: false},
		{Name: "contact-with-nothing", What: "item", Data: contactItem(map[string]any{}), Valid: true},
		{Name: "stamp-zero", What: "item", Data: contactItem(map[string]any{"name": []any{uint64(0), "X"}}), Valid: false},
		{Name: "stamp-after-2100", What: "item", Data: contactItem(map[string]any{"name": []any{uint64(MaxStamp) + 1, "X"}}), Valid: false},
		{Name: "relation", What: "item", Data: contactItem(map[string]any{"relation": []any{t, "declined"}}), Valid: true},
		{Name: "relation-as-a-map", What: "item", Data: contactItem(map[string]any{"relation": map[string]any{"known": []any{t, "declined"}}}), Valid: false},
		{Name: "relation-blocked-is-not-a-value", What: "item", Data: contactItem(map[string]any{"relation": []any{t, "blocked"}}), Valid: false},
		{Name: "relation-unknown-value", What: "item", Data: contactItem(map[string]any{"relation": []any{t, "muted"}}), Valid: false},
		{Name: "blocked-and-unblocked", What: "item", Data: contactItem(map[string]any{"blocked": t + 1, "unblocked": t}), Valid: true},
		{Name: "unblocked-without-a-block", What: "item", Data: contactItem(map[string]any{"unblocked": t}), Valid: false},
		{Name: "unblocked-after-the-block", What: "item", Data: contactItem(map[string]any{"blocked": t, "unblocked": t + 1}), Valid: false},
		{Name: "verdict-unknown-value", What: "item", Data: keyEntry(map[string]any{"verdict": []any{t, "doubt"}}), Valid: false},
		{Name: "many-keys", What: "item", Data: contactItem(map[string]any{"keys": manyKeys(2000)}), Valid: true},
		{Name: "key-observed", What: "item", Data: keyEntry(map[string]any{"mail": []any{t, env[:]}}), Valid: true},
		{Name: "key-vouched-without-verdict", What: "item", Data: keyEntry(map[string]any{"look": t, "person": t}), Valid: false},
		{Name: "key-overruled", What: "item", Data: keyEntry(map[string]any{"person": t, "overruled": t, "verdict": []any{t + 1, "refuse"}}), Valid: true},
		{Name: "key-overruled-without-person", What: "item", Data: keyEntry(map[string]any{"overruled": t, "verdict": []any{t, "refuse"}}), Valid: false},
		{Name: "key-overruled-after-person", What: "item", Data: keyEntry(map[string]any{"person": t, "overruled": t + 1, "verdict": []any{t + 1, "refuse"}}), Valid: false},
		{Name: "key-without-observation-or-verdict", What: "item", Data: keyEntry(map[string]any{}), Valid: false},
		{Name: "key-fingerprint-31-bytes", What: "item", Data: contactItem(map[string]any{"keys": map[any]any{rawKey(fp[:31]): map[string]any{"look": t}}}), Valid: false},
		{Name: "deleted-letter", What: "item", Data: item(KindLetter, env[:], map[string]any{"deleted": true}), Valid: true},
		{Name: "deleted-letter-with-marks", What: "item", Data: item(KindLetter, env[:], map[string]any{"deleted": true, "opened": true}), Valid: false},
		{Name: "letter-flag-false", What: "item", Data: item(KindLetter, env[:], map[string]any{"opened": false}), Valid: false},
		{Name: "letter-head-with-a-new-field", What: "item", Data: item(KindLetter, env[:], map[string]any{"head": map[string]any{
			"type": TypeLetter, "content": vhash("content", "L1"), "size": uint64(10), "from": vX, "to": vOwn, "written": uint64(1), "x_mood": "calm"}, "received": t}), Valid: true},
		{Name: "letter-from-not-normalized", What: "item", Data: item(KindLetter, env[:], map[string]any{"head": map[string]any{
			"type": TypeLetter, "content": vhash("content", "L1"), "size": uint64(10), "from": "Xenia@Mail.Example", "to": vOwn, "written": uint64(1)}, "received": t}), Valid: false},
		{Name: "old-email-from-any-address", What: "item", Data: item(KindLetter, env[:], map[string]any{"head": map[string]any{
			"type": TypeOldEmail, "content": vhash("content", "L1"), "size": uint64(10), "from": "John.Doe+news@Mail.test", "to": vOwn, "written": uint64(1)}, "received": t}), Valid: true},
		{Name: "letter-head-without-received", What: "item", Data: item(KindLetter, env[:], map[string]any{"head": map[string]any{
			"type": TypeLetter, "content": vhash("content", "L1"), "size": uint64(10), "from": vX, "to": vOwn, "written": uint64(1)}}), Valid: false},
		{Name: "letter-received-without-head", What: "item", Data: item(KindLetter, env[:], map[string]any{"received": t, "opened": true}), Valid: false},
		{Name: "letter-head-without-content", What: "item", Data: item(KindLetter, env[:], map[string]any{"head": map[string]any{
			"type": TypeLetter, "size": uint64(10), "from": vX, "to": vOwn, "written": uint64(1)}, "received": t}), Valid: false},
		{Name: "claim", What: "item", Data: item(KindInvitation, tok[:], map[string]any{"claim": []any{t, vX, fp[:], env[:]}}), Valid: true},
		{Name: "claim-without-envelope", What: "item", Data: item(KindInvitation, tok[:], map[string]any{"claim": []any{t, vX, fp[:]}}), Valid: false},
		{Name: "invitation-fingerprint", What: "item", Data: item(KindInvitation, tok[:], map[string]any{"created": t, "fingerprint": fp[:]}), Valid: false},
		{Name: "settings-with-an-id", What: "item", Data: item(KindSettings, "x", map[string]any{}), Valid: false},
		{Name: "item-with-a-new-field", What: "item", Data: enc(map[string]any{"kind": KindContact, "id": vX, "value": map[string]any{}, "x": uint64(1)}), Valid: false},
		{Name: "extension-8-deep", What: "item", Data: contactItem(map[string]any{"x_deep": []any{t, nested(8)}}), Valid: true},
		{Name: "extension-9-deep", What: "item", Data: contactItem(map[string]any{"x_deep": []any{t, nested(9)}}), Valid: false},
		{Name: "extension-not-a-register", What: "item", Data: contactItem(map[string]any{"x_color": "blue"}), Valid: false},
		{Name: "33-extension-fields", What: "item", Data: contactItem(tooMany), Valid: true},
		{Name: "unknown-kind", What: "item", Data: item("reminder", uint64(7), map[string]any{"text": []any{t, "call"}}), Valid: true},
		{Name: "unknown-kind-with-a-compound-id", What: "item", Data: item("reminder", []any{uint64(7)}, map[string]any{}), Valid: false},
	}
}

// rawItem lets an encoded item sit in a list unchanged.
func rawItem(b []byte) any { return cbor.RawMessage(b) }

// rawKey is a byte string map key.
func rawKey(b []byte) any { return cbor.ByteString(b) }

func tokb(label string) HexBytes {
	t := vTok(label)
	return t[:]
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// contactItemRaw builds a contact item whose value is the given hex.
func contactItemRaw(addr, valueHex string) []byte {
	// {"id": addr, "kind": "contact", "value": <value>} in deterministic order.
	return mustHex("a3626964" + hex.EncodeToString(enc(addr)) + "646b696e6467636f6e74616374" + "6576616c7565" + valueHex)
}

// fullState holds an item of every kind and every field.
func fullState() *State {
	r := NewReplica()
	now := VectorTime
	tick := func() Stamp { now += minute; return now }
	r.CreateInvitation(tick(), vTok("I1"), "xenia@mail.test")
	r.ReceiveLetter(tick(), vEnv("L1"), parsedHead(vHead(TypeLetter, vX, "K1", "I1", "L1")))
	r.ReceiveLetter(tick(), vEnv("L2"), parsedHead(vHead(TypeOldEmail, "friend@mail.test", "", "", "L2")))
	r.ReceiveLetter(tick(), vEnv("L3"), parsedHead(vHead(TypeReturned, vOwn, "", "", "L3")))
	r.LookUp(tick(), vB, VectorKey("K2"))
	r.ScanInPerson(tick(), vB, VectorKey("K2"))
	r.OpenInvitation(tick(), vC, VectorKey("K3"), vhash("answer", "C")[:16])
	r.RefuseKey(tick(), vC, VectorKey("K4"))
	r.SetRelation(tick(), vB, RelationContact)
	r.Rename(tick(), vB, "Bob")
	r.OpenLetter(tick(), vEnv("L1"))
	r.MarkEarlierCopy(tick(), vEnv("L3"))
	r.MarkMayHaveArrived(tick(), vEnv("L3"))
	r.DeleteLetter(tick(), vEnv("L2"))
	r.RenameDevice(tick(), vDev("phone"), "Phone")
	r.SetSchedule(tick(), Twice(480, 1140))
	r.SetExt(tick(), vB, "x_color", "blue")
	r.SetRelation(tick(), "dora@mail.example", RelationBlocked)
	r.Mismatch(tick(), vC, VectorKey("K1"))
	s := r.State
	s.Others[OtherKey{Kind: "reminder", ID: string(enc(uint64(7)))}] = Ext{"text": {T: tick(), V: enc("call")}}
	return s
}

// BuildVectors returns every conformance vector with its expectations and
// without outputs; Fill computes them.
func BuildVectors() *Vectors {
	v := &Vectors{Keys: map[string]Fingerprint{}}
	for _, l := range vectorKeyLabels {
		v.Keys[l] = VectorKey(l)
	}
	v.Merge = append(append(append(mergeCases(), moveMerges()...), blockMerges()...), doubtMerges()...)
	v.Scenarios = append(append(append(append(scenarios(), randomScenarios()...), moveScenarios()...), blockScenarios()...), doubtScenarios()...)
	v.Decoding = append(append(append(decodingCases(), scheduleDecoding()...), moveDecoding()...), doubtDecoding()...)
	v.Schedule = scheduleVectors()
	v.Transport = BuildTransportVector()
	v.Computer = BuildAddComputerVector()
	v.Content = BuildContentVectors()
	names := map[string]bool{}
	for _, n := range v.names() {
		if names[n] {
			panic("duplicate vector name " + n)
		}
		names[n] = true
	}
	return v
}

func (v *Vectors) names() []string {
	var out []string
	for _, c := range v.Merge {
		out = append(out, "merge "+c.Name)
	}
	for _, c := range v.Scenarios {
		out = append(out, "scenario "+c.Name)
	}
	for _, c := range v.Decoding {
		out = append(out, "decoding "+c.Name)
	}
	for _, c := range v.Schedule.Clock {
		out = append(out, "schedule "+c.Name)
	}
	for _, c := range v.Schedule.Newest {
		out = append(out, "newest "+c.Name)
	}
	for _, c := range v.Content.Contents {
		out = append(out, "content "+c.Name)
	}
	for _, c := range v.Content.Decoding {
		out = append(out, "content decoding "+c.Name)
	}
	sort.Strings(out)
	return out
}
