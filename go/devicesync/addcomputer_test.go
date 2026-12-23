package devicesync

import (
	"bytes"
	"errors"
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

// addRun is a phone with an address and a computer that shows a code.
type addRun struct {
	root     []byte
	identity *dearpost.SigningKey
	record   dearpost.AddressRecord
	key      *dearpost.SigningKey
	code     ComputerCode
}

func newAddRun(t *testing.T) *addRun {
	t.Helper()
	r := &addRun{root: vectorSeed("run root", 32), identity: must(dearpost.IdentityFromRoot(vectorSeed("run root", 32))), key: must(dearpost.NewSigningKey())}
	phone := must(NewCertificate(dearpost.AddressRecord{Address: "yourname@writeme.here", IdentityKey: r.identity.Public()}, must(dearpost.NewSigningKey()).Public(), r.identity, 1000))
	r.record = must(dearpost.NewRecord(r.identity, phone.Address, 1, []dearpost.DeviceCertificate{phone}, nil))
	r.code = must(NewComputerCode(r.key))
	return r
}

// handshake connects the computer to the phone up to the confirmation.
func (r *addRun) handshake(t *testing.T) (*ComputerSession, *PhoneSession, *Computer) {
	t.Helper()
	c, m1, err := NewComputerSession(r.code, r.key, "Office", "linux")
	if err != nil {
		t.Fatal(err)
	}
	p, m2, err := NewPhoneSession(must(ParseComputerLink(r.code.Link())), m1)
	if err != nil {
		t.Fatal(err)
	}
	m3, err := c.Hello(m2)
	if err != nil {
		t.Fatal(err)
	}
	who, err := p.Computer(m3)
	if err != nil {
		t.Fatal(err)
	}
	return c, p, who
}

func (r *addRun) setup(who *Computer, now uint64) DeviceSetup {
	return DeviceSetup{r.record.Address, r.root, must(NewCertificate(r.record, who.Key, r.identity, now)), r.record}
}

func TestAddComputer(t *testing.T) {
	r := newAddRun(t)
	c, p, who := r.handshake(t)
	if who.Name != "Office" || who.Platform != "linux" || !who.Key.Equal(r.key.Public()) {
		t.Fatalf("%+v", who)
	}
	frame, err := p.Setup(r.setup(who, 5000))
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.Setup(frame)
	if err != nil || d == nil || !bytes.Equal(d.RecoveryRoot, r.root) {
		t.Fatal(d, err)
	}
	if ok, err := p.Stored(must(c.Stored())); !ok || err != nil {
		t.Fatal(ok, err)
	}
	next, err := NextRecord(r.record, d.Certificate, r.identity, 5001)
	if err != nil || r.record.CheckNext(next) != nil || PlaceOf(d.Certificate, next, 5001) != PlaceAdded {
		t.Fatal(err)
	}
	if ok, err := c.Added(must(p.Added())); !ok || err != nil {
		t.Fatal(ok, err)
	}
}

// The phone never said `stored`: the computer adds itself, as any device
// that comes back with the recovery code, and the phone's certificate
// confirms it.
func TestComputerAddsItselfAndThePhoneConfirms(t *testing.T) {
	r := newAddRun(t)
	cert := r.setup(&Computer{Key: r.key.Public()}, 5000).Certificate
	self := must(SelfAdded(cert, r.identity, 6000))
	waiting, err := NextRecord(r.record, self, r.identity, 6000)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.record.CheckAddsItself(waiting, cert.DeviceID); err != nil {
		t.Fatal(err)
	}
	if self.ActiveFrom < 6000+24*3600 || PlaceOf(cert, waiting, 6001) != PlaceWaiting || PlaceOf(self, waiting, 6001) != PlaceAdded {
		t.Fatal("not waiting")
	}
	confirmed, err := NextRecord(waiting, cert, r.identity, 6001)
	if err != nil || waiting.CheckNext(confirmed) != nil || PlaceOf(cert, confirmed, 6001) != PlaceAdded || len(confirmed.Devices) != 2 {
		t.Fatal(err)
	}
	if _, err := NextRecord(confirmed, cert, r.identity, 6002); !errors.Is(err, ErrAddBadSetup) {
		t.Fatal("added twice")
	}
}

// Someone who photographed the code between the two sides gets neither of
// them to finish: the computer signs the exchange it made itself.
func TestPhotographerInTheMiddle(t *testing.T) {
	r := newAddRun(t)
	c, m1, _ := NewComputerSession(r.code, r.key, "Office", "linux")
	thief := must(dearpost.NewSigningKey())

	// To the phone with their own key.
	fake := ComputerCode{KeyHash: thief.Public().Fingerprint(), Secret: r.code.Secret}
	t1, tm1, _ := NewComputerSession(fake, thief, "Office", "linux")
	p, m2, _ := NewPhoneSession(r.code, tm1)
	if _, err := p.Computer(must(t1.Hello(m2))); !errors.Is(err, ErrAddWrongKey) {
		t.Fatal(err)
	}
	// To the phone with the box the computer made for them.
	p, m2, _ = NewPhoneSession(r.code, tm1)
	_, toComputer, _ := NewPhoneSession(r.code, m1)
	if _, err := p.Computer(must(c.Hello(toComputer))); !errors.Is(err, ErrAddNoSecret) {
		t.Fatal(err)
	}
	if _, err := p.Setup(DeviceSetup{}); !errors.Is(err, ErrAddOrder) {
		t.Fatal("a session went on after an error")
	}
}

func TestAddOrderAndFrames(t *testing.T) {
	r := newAddRun(t)
	c, p, who := r.handshake(t)
	if _, err := p.Stored(nil); !errors.Is(err, ErrAddOrder) {
		t.Fatal(err)
	}
	if _, err := p.Setup(r.setup(who, 5000)); !errors.Is(err, ErrAddOrder) {
		t.Fatal("the session went on")
	}
	if _, err := c.Stored(); !errors.Is(err, ErrAddOrder) {
		t.Fatal(err)
	}

	c, p, who = r.handshake(t)
	frame := must(p.Setup(r.setup(who, 5000)))
	frame[len(frame)-1] ^= 1
	if _, err := c.Setup(frame); !errors.Is(err, ErrAddMalformed) {
		t.Fatal(err)
	}

	// A frame of another session, and one given twice.
	c, p, who = r.handshake(t)
	other, _, _ := r.handshake(t)
	frame = must(p.Setup(r.setup(who, 5000)))
	if _, err := other.Setup(frame); err == nil {
		t.Fatal("took a frame of another session")
	}
	if _, err := c.Setup(frame); err != nil {
		t.Fatal(err)
	}
	must(c.Stored())
	if _, err := c.Added(frame); err == nil {
		t.Fatal("took a frame twice")
	}

	// The phone refuses to send what the computer would refuse.
	_, p, who = r.handshake(t)
	d := r.setup(who, 5000)
	d.RecoveryRoot = vectorSeed("another", 32)
	if _, err := p.Setup(d); !errors.Is(err, ErrAddBadSetup) {
		t.Fatal(err)
	}
}

// Neither reader takes the other's link.
func TestComputerLinkIsNoInvitation(t *testing.T) {
	r := newAddRun(t)
	if _, err := dearpost.ParseInvitationLink(r.code.Link()); err == nil {
		t.Fatal("a computer's code opened as an invitation")
	}
	inv := dearpost.Invitation{Address: r.record.Address, IdentityFingerprint: r.code.KeyHash}.Link("")
	if _, err := ParseComputerLink(inv); !errors.Is(err, ErrNotComputerLink) {
		t.Fatal(err)
	}
}
