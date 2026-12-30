package dearpost

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/cloudflare/circl/kem/xwing"
)

// A reader refuses an object of a version it does not know (section 17).
func TestUnknownVersionIsRefused(t *testing.T) {
	p := setup(t)
	now := time.Now()
	cert := p.alice.Cert
	cert.V = "9.9"
	if err := cert.Sign(p.alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := cert.Verify(); err == nil {
		t.Error("a device certificate of version 9.9 verifies")
	}
	rec, err := NewRecord(p.alice.Identity, p.alice.Address, 1, []DeviceCertificate{cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Verify(); err == nil {
		t.Error("a record with a certificate of version 9.9 verifies")
	}
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	d := OfficeDescriptor{V: "9.9", Domain: "b.test", API: "https://b.test", KT: true, ValidUntil: uint64(now.Add(time.Hour).Unix())}
	if err := d.Sign(k); err != nil {
		t.Fatal(err)
	}
	if err := d.Verify(now); err == nil {
		t.Error("a descriptor of version 9.9 verifies")
	}
	l := rawLetter(LetterTypeLetter, "Hello", nil)
	delete(l, "format")
	l["v"] = "9.9"
	env, _ := sealRaw(t, l, p, now)
	if _, err := p.bob.Open(env); err == nil {
		t.Error("a letter of version 9.9 opens")
	}
}

// What a letter of each type carries (sections 6.5 and 7.1): above all, the
// recovery root goes only to the person's own address.
func TestSealChecksTheType(t *testing.T) {
	p := setup(t)
	now := time.Now()
	root := make([]byte, RecoveryRootSize)
	photo := []Photo{{MediaType: "image/jpeg", Data: []byte{1}}}
	seal := func(l Letter, by *Device, last []Prekey) error {
		l.From, l.Written = by.Address, uint64(now.Unix())/60*60
		if l.To == "" {
			l.To = p.bobRecord.Address
		}
		_, err := Seal(SealOptions{Letter: l, SenderCert: by.Cert, SenderKey: by.Key, Recipient: p.bobRecord, Prekeys: last, Now: now})
		return err
	}
	for why, l := range map[string]Letter{
		"photos":       {Type: LetterTypeLetter, Photos: []Photo{{MediaType: "image/jpeg", Data: []byte{1}}, {MediaType: "image/heic", Data: []byte{1}}}},
		"device setup": {Type: LetterTypeDeviceSetup, RecoveryRoot: root},
	} {
		if err := seal(l, p.bob, p.bobLastResort); err != nil {
			t.Errorf("%s: %v", why, err)
		}
	}
	for why, l := range map[string]Letter{
		"a type nobody knows":          {Type: "later-type", Body: "Hello"},
		"no type":                      {Body: "Hello"},
		"the root in a letter":         {Type: LetterTypeLetter, Body: "Hello", RecoveryRoot: root},
		"a photo of another type":      {Type: LetterTypeLetter, Photos: []Photo{{MediaType: "text/html", Data: []byte{1}}}},
		"a device setup without root":  {Type: LetterTypeDeviceSetup},
		"a device setup, short root":   {Type: LetterTypeDeviceSetup, RecoveryRoot: root[:31]},
		"a device setup with a body":   {Type: LetterTypeDeviceSetup, RecoveryRoot: root, Body: "Hello"},
		"a device setup with a photo":  {Type: LetterTypeDeviceSetup, RecoveryRoot: root, Photos: photo},
		"a device setup with a code":   {Type: LetterTypeDeviceSetup, RecoveryRoot: root, InviteToken: []byte{1}},
		"a device setup for a service": {Type: LetterTypeDeviceSetup, RecoveryRoot: root, WrittenTo: "support@b.test"},
	} {
		if err := seal(l, p.bob, p.bobLastResort); err == nil {
			t.Errorf("%s: sealed", why)
		}
	}
	if err := seal(Letter{Type: LetterTypeDeviceSetup, RecoveryRoot: root}, p.alice, p.bobLastResort); err == nil {
		t.Error("sealed the recovery root for somebody else")
	}
}

// A reader discards a broken device setup and one from somebody else, and
// keeps a letter with what it does not understand (sections 7.1 and 7.3).
func TestOpenChecksTheType(t *testing.T) {
	now := time.Now()
	root := make([]byte, RecoveryRootSize)
	for _, tc := range []struct {
		why    string
		own    bool // from another device of the person
		change func(l map[string]any)
		opens  bool
	}{
		{"a device setup", true, func(l map[string]any) {}, true},
		{"a device setup from a stranger", false, func(l map[string]any) {}, false},
		{"a device setup with a body", true, func(l map[string]any) { l["body"] = "Hello" }, false},
		{"a device setup without root", true, func(l map[string]any) { delete(l, "recovery_root") }, false},
		{"a device setup, short root", true, func(l map[string]any) { l["recovery_root"] = root[:31] }, false},
		{"a type nobody knows", false, func(l map[string]any) { l["type"] = "later-type" }, true},
		{"a letter with a root", false, func(l map[string]any) { l["type"] = LetterTypeLetter }, true},
		{"a photo of another type", false, func(l map[string]any) {
			l["type"] = LetterTypeLetter
			delete(l, "recovery_root")
			l["photos"] = []any{map[string]any{"media_type": "text/html", "data": []byte{1}}}
		}, true},
	} {
		p := setup(t)
		l := rawLetter(LetterTypeDeviceSetup, "", nil)
		delete(l, "format")
		l["recovery_root"] = root
		if tc.own {
			l["from"] = p.bob.Address
			p.alice = p.bobMac
		}
		tc.change(l)
		env, _ := sealRaw(t, l, p, now)
		if _, err := p.bob.Open(env); (err == nil) != tc.opens {
			t.Errorf("%s: %v", tc.why, err)
		}
	}
}

// Once a one-time prekey has opened a content key, its private part goes,
// whatever the content turns out to be (section 7.3).
func TestOpenDeletesThePrekeyOfABadLetter(t *testing.T) {
	now := time.Now()
	forged := func(p pair, prekeys []Prekey) Envelope {
		l := rawLetter(LetterTypeLetter, "Hello", nil)
		delete(l, "format")
		l["from"] = "eve@a.test" // not the certificate's address
		p.bobLastResort = prekeys
		env, _ := sealRaw(t, l, p, now)
		return env
	}
	p := setup(t)
	before := p.bob.PrekeyCount()
	env := forged(p, p.bobPrekeys)
	_, err := p.bob.Open(env)
	var bad *ContentError
	if !errors.As(err, &bad) || bad.PrekeyID != p.bobPrekeys[0].PrekeyID {
		t.Fatalf("a forged letter: %v", err)
	}
	if n := p.bob.PrekeyCount(); n != before-1 {
		t.Errorf("%d private prekeys after a forged letter, %d before", n, before)
	}
	env.Ciphertext[0] ^= 1
	if _, err := p.bobMac.Open(env); err == nil || p.bobMac.PrekeyCount() != before-1 {
		t.Errorf("a damaged letter: %v, %d private prekeys, %d before", err, p.bobMac.PrekeyCount(), before)
	}

	// A last-resort prekey opens other letters too, and stays.
	p = setup(t)
	if _, err := p.bob.Open(forged(p, p.bobLastResort)); err == nil || p.bob.PrekeyCount() != before {
		t.Errorf("a last-resort prekey: %v, %d private prekeys", err, p.bob.PrekeyCount())
	}

	// A sealed key that does not open proves nothing: anyone can name any
	// prekey, and a letter that still travels needs it.
	p = setup(t)
	env = forged(p, p.bobPrekeys)
	env.Keys[0].SealedKey[0] ^= 1
	if _, err := p.bob.Open(env); err == nil || errors.As(err, &bad) || p.bob.PrekeyCount() != before {
		t.Errorf("a sealed key that does not open: %v, %d private prekeys", err, p.bob.PrekeyCount())
	}
}

// The key of a letter is 256 bits (section 7.2): a shorter one would open
// as AES-128 without a word.
func TestOpenRefusesAShortContentKey(t *testing.T) {
	p := setup(t)
	id, key, nonce := RandomBytes(EnvelopeIDSize), RandomBytes(16), RandomBytes(12)
	pub, err := xwing.Scheme().UnmarshalBinaryPublicKey(p.bobPrekeys[0].Public)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := suite.NewSender(pub, sealInfo(id, "bob@b.test", p.bob.ID))
	if err != nil {
		t.Fatal(err)
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealer.Seal(key, id)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	env := Envelope{V: Version, EnvelopeID: id, To: "bob@b.test", Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, []byte("Hello"), id),
		Keys: []SealedKey{{DeviceID: p.bob.ID, PrekeyID: p.bobPrekeys[0].PrekeyID, Enc: enc, SealedKey: sealed}}}
	seeds := p.bob.prekeys
	if plain, _, err := openContent(env, "bob@b.test", p.bob.ID, func(id uint64) ([]byte, bool) { s, ok := seeds[id]; return s, ok }); err == nil {
		t.Fatalf("opened %q with a key of 128 bits", plain)
	}
}
