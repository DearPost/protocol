package devicesync

// Scenarios a random search found to break designs that merge whole
// contacts. In each, several devices decide about the keys of a contact
// without seeing each other's decisions; the comparison by the code of the real
// key R must survive every concurrent decision that did not see it, and
// every device must settle on the same state.

const (
	hour = 3600 * 1000
	yr   = 365 * 24 * hour
)

func (b *sb) lookup(dev int, addr, key string) { b.keyOp("lookup", dev, addr, key) }

func (b *sb) both(i, j int) {
	b.sync(i, j)
	b.sync(j, i)
}

func (b *sb) openInv(dev int, addr, key string) {
	b.step(Step{Op: "open_invitation", Device: dev, Address: addr, Key: keyp(key), Token: vhash("answer", key)[:16]})
}

// verifiedR: the real key R is current and verified on every device.
func verifiedR(warning bool) *Must {
	return contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(warning)})
}

func randomScenarios() []ScenarioCase {
	var out []ScenarioCase
	add := func(b *sb) {
		b.c.Converge = true
		out = append(out, b.c)
	}
	{
		b := scenario("random-scan-and-block-with-a-slow-clock", "7.2 comparison by the code; 5.1",
			"With clocks corrected to the post office's time and 4 minutes apart: a device whose clock is behind compares R by the code, then blocks the address; another device, which never saw either, declines and refuses R later. The comparison and the block stand: R is current and verified, the keys seen in letters wait with a warning, and the address stays blocked.", 4)
		b.skew[0], b.skew[3] = -4*int64(minute), 4*int64(minute)
		b.receive(3, "F1a", vX, "F1", false)
		b.receive(2, "F2a", vX, "F2", false)
		b.keyOp("scan", 0, vX, "R")
		b.receive(1, "F2b", vX, "F2", false)
		b.rel(1, vX, RelationDeclined)
		b.lookup(1, vX, "R")
		b.keyOp("refuse", 1, vX, "R")
		b.rel(0, vX, RelationBlocked)
		b.both(1, 0)
		b.both(3, 1)
		b.receive(1, "F1b", vX, "F1", false)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationBlocked, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"F1": StatusPending, "F2": StatusPending})}))
		add(b)
	}
	{
		b := scenario("random-scan-beats-an-unaware-refusal", "7.2 comparison by the code",
			"R is compared by the code on one device while another, unaware, refuses it; a letter signed by a new key arrives after the comparison. R stays current and verified; the new key waits with a warning.", 4)
		b.skew[2], b.skew[3] = -hour, -hour
		b.receive(3, "F2a", vX, "F2", false)
		b.rel(1, vX, RelationBlocked)
		b.both(1, 2)
		b.rel(3, vX, RelationBlocked)
		b.both(3, 2)
		b.lookup(3, vX, "R")
		b.receive(0, "F2b", vX, "F2", false)
		b.openInv(2, vX, "R")
		b.both(0, 3)
		b.receive(2, "F2c", vX, "F2", false)
		b.rel(2, vX, RelationBlocked)
		b.both(3, 2)
		b.both(1, 2)
		b.keyOp("scan", 1, vX, "R")
		b.keyOp("refuse", 0, vX, "R")
		b.both(3, 1)
		b.receive(1, "F1", vX, "F1", false)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(true), Keys: ks(map[string]string{"F1": StatusPending})}))
		add(b)
	}
	{
		b := scenario("random-last-scan-settles", "7.2 rule S; 6.6 scan",
			"After keys were trusted and refused back and forth, the owner's last key decision is a comparison by the code of R. Every device settles on R, current and verified, with no warning.", 3)
		b.lookup(1, vX, "R")
		b.both(0, 1)
		b.both(0, 2)
		b.receive(0, "F1a", vX, "F1", false)
		b.both(2, 0)
		b.both(1, 0)
		b.rel(1, vX, RelationDeclined)
		b.lookup(0, vX, "R")
		b.both(1, 2)
		b.keyOp("trust", 2, vX, "F1")
		b.receive(2, "F2a", vX, "F2", false)
		b.keyOp("refuse", 2, vX, "F2")
		b.both(0, 1)
		b.receive(0, "F2b", vX, "F2", false)
		b.rel(0, vX, RelationDeclined)
		b.both(1, 2)
		b.both(0, 1)
		b.keyOp("scan", 2, vX, "R")
		b.both(0, 1)
		b.rel(2, vX, RelationBlocked)
		b.rel(1, vX, RelationBlocked)
		b.openInv(1, vX, "R")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"F1": StatusRetired, "F2": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("random-second-scan-settles-a-trusted-key", "7.2 rule S; 6.6 scan",
			"R is compared by the code, another device trusts F1 without seeing that, and the owner compares R by the code again. The last comparison settles F1 on every device.", 3)
		b.lookup(1, vX, "R")
		b.both(1, 2)
		b.receive(1, "F1a", vX, "F1", false)
		b.receive(1, "F1b", vX, "F1", false)
		b.keyOp("scan", 2, vX, "R")
		b.both(0, 2)
		b.rel(1, vX, RelationDeclined)
		b.keyOp("trust", 1, vX, "F1")
		b.receive(0, "F1c", vX, "F1", false)
		b.both(0, 1)
		b.keyOp("scan", 2, vX, "R")
		b.openInv(1, vX, "R")
		b.both(1, 0)
		b.both(2, 1)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"F1": StatusRetired})}))
		add(b)
	}
	{
		b := scenario("random-scan-beats-refusal-after-an-invitation", "7.2 comparison by the code",
			"One device compared R by the code; another had opened R's invitation and then refused R without seeing that comparison. R stays current and verified; F2, seen before the comparison, is refused.", 4)
		b.openInv(1, vX, "R")
		b.openInv(1, vX, "R")
		b.lookup(1, vX, "R")
		b.receive(2, "F2", vX, "F2", false)
		b.openInv(2, vX, "R")
		b.rel(2, vX, RelationBlocked)
		b.keyOp("refuse", 2, vX, "R")
		b.lookup(1, vX, "R")
		b.keyOp("scan", 1, vX, "R")
		b.rel(1, vX, RelationContact)
		b.both(3, 1)
		b.both(1, 2)
		b.rel(3, vX, RelationBlocked)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"F2": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("random-scan-beats-refusal-after-another-first-key", "7.2 comparison by the code",
			"One device saw R and compared it by the code; another that saw F1 first refuses R without seeing the comparison. R stays current and verified; F1, seen before the comparison, is refused.", 4)
		b.receive(3, "F1a", vX, "F1", false)
		b.openInv(3, vX, "R")
		b.lookup(1, vX, "R")
		b.keyOp("scan", 1, vX, "R")
		b.both(1, 2)
		b.lookup(3, vX, "R")
		b.rel(1, vX, RelationBlocked)
		b.keyOp("refuse", 3, vX, "R")
		b.receive(2, "F1b", vX, "F1", false)
		b.both(1, 3)
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"F1": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("random-scan-before-any-letter-beats-a-fast-clock", "7.2 comparison by the code; 5.1",
			"One device compared R before any letter showed it; a device whose clock is a year ahead refuses R without seeing that. R stays current and verified.", 4)
		b.skew[3] = yr
		b.lookup(3, vX, "R")
		b.receive(3, "F1", vX, "F1", false)
		b.rel(2, vX, RelationBlocked)
		b.receive(1, "F2a", vX, "F2", false)
		b.keyOp("scan", 0, vX, "R")
		b.receive(3, "F2b", vX, "F2", false)
		b.both(3, 1)
		b.openInv(1, vX, "R")
		b.rel(1, vX, RelationDeclined)
		b.both(0, 1)
		b.keyOp("refuse", 3, vX, "R")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Awaiting: ptrB(false), Warning: ptrB(true)}))
		add(b)
	}
	{
		b := scenario("random-synchronised-scan-beats-a-fast-clock", "7.2 comparison by the code; 5.1",
			"One device's comparison by the code of R reaches the others; a device whose stamps run a year ahead refuses R without seeing it. R stays current and verified.", 4)
		b.skew[1], b.skew[2], b.skew[3] = hour, hour, yr
		b.keyOp("scan", 0, vX, "R")
		b.rel(2, vX, RelationDeclined)
		b.receive(1, "F1", vX, "F1", false)
		b.receive(3, "F2a", vX, "F2", false)
		b.both(0, 1)
		b.both(2, 3)
		b.lookup(2, vX, "R")
		b.keyOp("refuse", 2, vX, "R")
		b.both(3, 2)
		b.skew[3] = 0
		b.both(1, 2)
		b.receive(0, "F2b", vX, "F2", false)
		b.openInv(2, vX, "R")
		b.openInv(1, vX, "R")
		b.syncAll()
		b.expectAll(verifiedR(true))
		add(b)
	}
	{
		b := scenario("random-two-scans-beat-a-refusal", "7.2 comparison by the code",
			"R is compared by the code on two devices; a device that saw none of it refuses R. R stays current and verified, and F1, seen before the last comparison, is refused.", 4)
		b.skew[1] = hour
		b.openInv(3, vX, "R")
		b.rel(2, vX, RelationBlocked)
		b.rel(2, vX, RelationDeclined)
		b.keyOp("scan", 2, vX, "R")
		b.openInv(2, vX, "R")
		b.rel(3, vX, RelationBlocked)
		b.lookup(3, vX, "R")
		b.receive(1, "F1", vX, "F1", false)
		b.receive(3, "F1o", vX, "F1", false)
		b.rel(3, vX, RelationBlocked)
		b.keyOp("scan", 3, vX, "R")
		b.lookup(2, vX, "R")
		b.rel(2, vX, RelationDeclined)
		b.both(2, 3)
		b.rel(1, vX, RelationDeclined)
		b.lookup(1, vX, "R")
		b.keyOp("refuse", 1, vX, "R")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"F1": StatusRefused})}))
		add(b)
	}
	{
		b := scenario("random-late-decisions-converge", "5.3; convergence",
			"Invitations opened, keys refused and a comparison by the code on several devices, with an older device's decisions arriving late. Every device reaches the same state after one round.", 4)
		b.openInv(3, vX, "R")
		b.receive(1, "F2", vX, "F2", false)
		b.openInv(2, vX, "R")
		b.rel(2, vX, RelationBlocked)
		b.both(1, 3)
		b.rel(3, vX, RelationDeclined)
		b.rel(1, vX, RelationDeclined)
		b.both(2, 3)
		b.both(3, 1)
		b.keyOp("refuse", 3, vX, "F2")
		b.receive(1, "F1", vX, "F1", false)
		b.both(3, 1)
		b.lookup(0, vX, "R")
		b.openInv(0, vX, "R")
		b.receive(0, "F2o", vX, "F2", false)
		b.keyOp("scan", 1, vX, "R")
		b.openInv(2, vX, "R")
		b.both(2, 0)
		b.keyOp("scan", 2, vX, "R")
		b.syncAll()
		b.expectAll(verifiedR(false))
		add(b)
	}
	{
		b := scenario("random-slow-clock-converges", "5.3; 5.1; convergence",
			"A device a year behind opens R's invitation and compares R by the code, new letters bring F1 and F2, and another device looked up F2 earlier. Every device reaches the same state after one round; F2, seen after the last comparison, waits.", 4)
		b.skew[2] = -yr
		b.openInv(2, vX, "R")
		b.lookup(2, vX, "R")
		b.lookup(0, vX, "F2")
		b.receive(3, "F2a", vX, "F2", false)
		b.both(3, 0)
		b.keyOp("scan", 2, vX, "R")
		b.keyOp("scan", 1, vX, "R")
		b.receive(2, "F2b", vX, "F2", false)
		b.both(0, 2)
		b.receive(2, "F1", vX, "F1", false)
		b.both(1, 2)
		b.keyOp("refuse", 1, vX, "F1")
		b.lookup(2, vX, "R")
		b.keyOp("scan", 2, vX, "R")
		b.both(2, 1)
		b.both(1, 3)
		b.openInv(3, vX, "R")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true)}))
		add(b)
	}
	return out
}
