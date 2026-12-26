package dearpost

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func sealTestOldEmail(t *testing.T, p pair, office *SigningKey, msg []byte) Envelope {
	t.Helper()
	env, err := SealOldEmail(SealOldEmailOptions{
		Mail:       OldEmail{To: "bob@b.test", Received: 1767225600, MailFrom: "friend@example.org", From: "Friend <friend@example.org>", Message: msg},
		EnvelopeID: bytes.Repeat([]byte{7}, EnvelopeIDSize),
		OfficeKey:  office,
		Recipient:  p.bobRecord,
		Prekeys:    p.bobLastResort,
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// TestUndeliveredNotice: a notice that an old email could not be delivered
// has no message and no From, which nothing authenticates, and a message
// is never a notice. A notice names at most the domain SPF authenticated,
// never a sender address.
func TestUndeliveredNotice(t *testing.T) {
	p := setup(t)
	office, _ := NewSigningKey()
	env, err := SealOldEmail(SealOldEmailOptions{
		Mail:       OldEmail{To: "bob@b.test", Received: 1767225600, MailFrom: "example.org", Undelivered: true},
		EnvelopeID: bytes.Repeat([]byte{8}, EnvelopeIDSize),
		OfficeKey:  office,
		Recipient:  p.bobRecord,
		Prekeys:    p.bobLastResort,
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := p.bob.OpenOldEmail(env, office.Public())
	if err != nil || !m.Undelivered || len(m.Message) != 0 || m.SenderDomain() != "example.org" {
		t.Fatalf("%+v %v", m, err)
	}
	for mailFrom, domain := range map[string]string{"friend@example.org": "example.org", `"a@b"@x.org`: "x.org", "example.org": "example.org", "": ""} {
		if d := (OldEmail{MailFrom: mailFrom}).SenderDomain(); d != domain {
			t.Errorf("%q: %q", mailFrom, d)
		}
	}
	for _, bad := range []OldEmail{
		{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Office: "b.test", Undelivered: true, Message: []byte("x")},
		{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Office: "b.test", Undelivered: true, From: "Your bank"},
		{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Office: "b.test"},
		{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Office: "b.test", Undelivered: true, MailFrom: "friend@example.org"},
	} {
		if bad.CheckShape() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, mailFrom := range []string{"example.org", ""} {
		ok := OldEmail{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Office: "b.test", Undelivered: true, MailFrom: mailFrom}
		if err := ok.CheckShape(); err != nil {
			t.Errorf("notice from %q: %v", mailFrom, err)
		}
	}
}

func TestOldEmailSealOpen(t *testing.T) {
	p := setup(t)
	office, _ := NewSigningKey()
	msg := []byte("From: Friend <friend@example.org>\r\nSubject: hi\r\n\r\nHello Bob\r\n")
	env := sealTestOldEmail(t, p, office, msg)
	if env.Kind != EnvelopeKindOldEmail || len(env.Keys) != 2 {
		t.Fatalf("kind %q keys %d", env.Kind, len(env.Keys))
	}
	// A letter decoder refuses it, so old email never shows up as a letter.
	if _, err := p.bob.Open(env); err == nil {
		t.Fatal("old email opened as a letter")
	}
	other, _ := NewSigningKey()
	if _, err := p.bob.OpenOldEmail(env, other.Public()); err == nil {
		t.Fatal("old email accepted with another office key")
	}
	m, err := p.bobMac.OpenOldEmail(env, office.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.Message, msg) || m.MailFrom != "friend@example.org" || m.Office != "b.test" {
		t.Fatalf("got %+v", m)
	}
	// Old email takes no one-time prekeys: the last-resort prekey stays.
	if _, err := p.bobMac.OpenOldEmail(env, office.Public()); err != nil {
		t.Fatal(err)
	}
	// A post office cannot spend one-time prekeys on old email.
	_, err = SealOldEmail(SealOldEmailOptions{
		Mail:       OldEmail{To: "bob@b.test", Received: 1767225600, Message: msg},
		EnvelopeID: bytes.Repeat([]byte{7}, EnvelopeIDSize),
		OfficeKey:  office,
		Recipient:  p.bobRecord,
		Prekeys:    p.bobPrekeys,
	})
	if err == nil {
		t.Fatal("old email sealed to one-time prekeys")
	}
}

func TestOldEmailCannotBeForgedByASender(t *testing.T) {
	p := setup(t)
	// Alice seals her own "old email" without the office key.
	mallory, _ := NewSigningKey()
	env := sealTestOldEmail(t, p, mallory, []byte("From: bank\r\n\r\npay"))
	office, _ := NewSigningKey()
	if _, err := p.bob.OpenOldEmail(env, office.Public()); err == nil {
		t.Fatal("forged old email accepted")
	}
	// A letter envelope relabelled as old email does not open either.
	letter, err := Seal(SealOptions{
		Letter:     Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Body: "x"},
		SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobPrekeys,
	})
	if err != nil {
		t.Fatal(err)
	}
	letter.Kind = EnvelopeKindOldEmail
	if _, err := p.bobMac.OpenOldEmail(letter, office.Public()); err == nil {
		t.Fatal("letter accepted as old email")
	}
}

// TestForwardedRoleMail: role mail that the post office of a.test received
// for postmaster@a.test and forwarded to bob@b.test, its service address
// (section 12.10), is signed by that post office and names the role
// address. It opens only with keys for it, never as old email of the
// device's own post office, and its signature covers the role address.
func TestForwardedRoleMail(t *testing.T) {
	p := setup(t)
	forwarder, _ := NewSigningKey()
	own, _ := NewSigningKey()
	msg := []byte("From: Reporter <abuse-desk@example.org>\r\nSubject: report\r\n\r\nspam from a.test\r\n")
	env, err := SealOldEmail(SealOldEmailOptions{
		Mail:       OldEmail{To: "bob@b.test", WrittenTo: "postmaster@a.test", Received: 1767225600, MailFrom: "abuse-desk@example.org", Message: msg},
		EnvelopeID: bytes.Repeat([]byte{9}, EnvelopeIDSize),
		OfficeKey:  forwarder,
		Recipient:  p.bobRecord,
		Prekeys:    p.bobLastResort,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.bob.OpenOldEmail(env, own.Public()); err == nil {
		t.Fatal("forwarded role mail opened as old email of the own post office")
	}
	if _, err := p.bob.OpenOldEmail(env, forwarder.Public()); err == nil {
		t.Fatal("forwarded role mail opened by OpenOldEmail")
	}
	var asked OldEmail
	m, err := p.bob.OpenOldEmailWith(env, func(m OldEmail) ([]HybridPublicKey, error) {
		asked = m
		return []HybridPublicKey{own.Public(), forwarder.Public()}, nil
	})
	if err != nil || m.WrittenTo != "postmaster@a.test" || m.Office != "a.test" || m.To != "bob@b.test" || !bytes.Equal(m.Message, msg) {
		t.Fatalf("%+v %v", m, err)
	}
	if asked.Office != "a.test" || asked.WrittenTo != "postmaster@a.test" {
		t.Fatalf("keys asked for %+v", asked)
	}
	if _, err := p.bobMac.OpenOldEmailWith(env, func(OldEmail) ([]HybridPublicKey, error) {
		return []HybridPublicKey{own.Public()}, nil
	}); err == nil {
		t.Fatal("forwarded role mail opened with another key")
	}
	// The role address is signed: the same object naming another one
	// does not verify.
	m.WrittenTo = "abuse@a.test"
	if err := verifyObject(forwarder.Public(), TypeOldEmail, m.unsigned(), m.Sig); err == nil {
		t.Fatal("written_to is not signed")
	}
	// Only a service name at the forwarding domain, and never a notice.
	for name, w := range map[string]OldEmail{
		"person":  {To: "bob@b.test", WrittenTo: "anna@a.test", Received: 1, MailFrom: "x@example.org", Message: msg},
		"syntax":  {To: "bob@b.test", WrittenTo: "Postmaster@a.test", Received: 1, MailFrom: "x@example.org", Message: msg},
		"notice":  {To: "bob@b.test", WrittenTo: "postmaster@a.test", Received: 1, MailFrom: "example.org", Undelivered: true},
		"unknown": {To: "bob@b.test", WrittenTo: "nobody", Received: 1, Message: msg},
	} {
		if _, err := SealOldEmail(SealOldEmailOptions{Mail: w, EnvelopeID: make([]byte, EnvelopeIDSize), OfficeKey: forwarder, Recipient: p.bobRecord, Prekeys: p.bobLastResort}); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	other := OldEmail{V: Version, To: "bob@b.test", WrittenTo: "abuse@a.test", EnvelopeID: make([]byte, 16), Message: []byte("x"), Office: "c.test"}
	if other.CheckShape() == nil {
		t.Error("forwarded role mail signed for another domain")
	}
}

func TestOldEmailShape(t *testing.T) {
	good := OldEmail{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, 16), Message: []byte("x"), Office: "b.test"}
	if err := good.CheckShape(); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]OldEmail{
		"office":  {V: Version, To: "bob@b.test", EnvelopeID: make([]byte, 16), Message: []byte("x"), Office: "c.test"},
		"empty":   {V: Version, To: "bob@b.test", EnvelopeID: make([]byte, 16), Office: "b.test"},
		"id":      {V: Version, To: "bob@b.test", EnvelopeID: make([]byte, 3), Message: []byte("x"), Office: "b.test"},
		"utf8":    {V: Version, To: "bob@b.test", EnvelopeID: make([]byte, 16), Message: []byte("x"), Office: "b.test", From: "\xff"},
		"version": {V: "9", To: "bob@b.test", EnvelopeID: make([]byte, 16), Message: []byte("x"), Office: "b.test"},
	} {
		if m.CheckShape() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSanitizeHeaderText(t *testing.T) {
	got := string(SanitizeHeaderText([]byte("A\x00b\xffc\td\r\n\u0085\u009b")))
	if got != "Ab�c\td" {
		t.Fatalf("got %q", got)
	}
	// Bidirectional overrides could make "Bank <evil@example.org>" read
	// differently; they are removed.
	if got := string(SanitizeHeaderText([]byte("Ann\u202e<gro.elpmaxe@live>\u2066x\u2069"))); got != "Ann<gro.elpmaxe@live>x" {
		t.Fatalf("got %q", got)
	}
	long := string(SanitizeHeaderText([]byte(strings.Repeat("я", 5000))))
	if len(long) > MaxOldEmailHeaderField || !utf8.ValidString(long) {
		t.Fatalf("len %d", len(long))
	}
}

func TestAcceptance(t *testing.T) {
	now := time.Unix(1767225720, 0)
	key := []byte("office key")
	epoch := AcceptanceKeyEpoch(now)
	mk := func(from, to, office string, exp uint64) Acceptance {
		return Acceptance{V: Version, From: from, To: to, Office: office, Expires: exp, Tag: ReferenceAcceptanceTag(key, epoch, from, to, office, exp)}
	}
	exp := AcceptanceExpiry(now)
	if exp%86400 != 0 || time.Unix(int64(exp), 0).Sub(now) <= AcceptanceTTL || time.Unix(int64(exp), 0).Sub(now) > AcceptanceTTL+AcceptanceEpoch {
		t.Fatalf("expiry %d", exp)
	}
	// The expiry tells only the epoch: every time in it gives the same.
	start := time.Unix(int64(epoch)*int64(AcceptanceEpoch/time.Second), 0)
	if AcceptanceExpiry(start) != exp || AcceptanceExpiry(start.Add(AcceptanceEpoch-time.Second)) != exp ||
		AcceptanceExpiry(start.Add(AcceptanceEpoch)) == exp || AcceptanceEpochExpiry(epoch) != exp {
		t.Fatal("expiry depends on more than the epoch")
	}
	if tag := mk("alice@a.test", "bob@b.test", "a.test", exp).Tag; len(tag) != 4+TagMACSize || binary.BigEndian.Uint32(tag) != epoch {
		t.Fatalf("tag %x does not name its key epoch", tag)
	}
	a := mk("alice@a.test", "bob@b.test", "a.test", exp)
	if err := a.CheckShape(); err != nil || !a.Current(now) {
		t.Fatalf("%v %v", err, a.Current(now))
	}
	if a.Current(time.Unix(int64(exp), 0)) {
		t.Fatal("expired acceptance is current")
	}
	// An acceptance running longer than AcceptanceTTL from today is not
	// current: no post office issues one.
	if mk("alice@a.test", "bob@b.test", "a.test", exp+uint64(AcceptanceEpoch/time.Second)).Current(now) {
		t.Fatal("acceptance from the future is current")
	}
	for name, bad := range map[string]Acceptance{
		"third office": mk("alice@a.test", "bob@b.test", "c.test", exp),
		"self":         mk("alice@a.test", "alice@a.test", "a.test", exp),
		"upper case":   mk("Alice@a.test", "bob@b.test", "a.test", exp),
		"no tag":       {V: Version, From: "alice@a.test", To: "bob@b.test", Office: "a.test", Expires: exp},
		"long tag":     {V: Version, From: "alice@a.test", To: "bob@b.test", Office: "a.test", Expires: exp, Tag: make([]byte, MaxAcceptanceTag+1)},
		"not a day":    mk("alice@a.test", "bob@b.test", "a.test", exp+1),
		"version":      {V: "0.2", From: "alice@a.test", To: "bob@b.test", Office: "a.test", Expires: exp, Tag: []byte{1}},
	} {
		if bad.CheckShape() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The tag binds every field.
	if bytes.Equal(a.Tag, ReferenceAcceptanceTag(key, epoch, "bob@b.test", "alice@a.test", "a.test", exp)) ||
		bytes.Equal(a.Tag, ReferenceAcceptanceTag(key, epoch, "alice@a.test", "bob@b.test", "b.test", exp)) ||
		bytes.Equal(a.Tag, ReferenceAcceptanceTag(key, epoch, "alice@a.test", "bob@b.test", "a.test", exp+86400)) ||
		bytes.Equal(a.Tag[4:], ReferenceAcceptanceTag([]byte("other key"), epoch, "alice@a.test", "bob@b.test", "a.test", exp)[4:]) {
		t.Fatal("acceptance tag does not bind its fields")
	}
	// A client keeps, per issuing office, the acceptance that runs longest,
	// and only current ones about its correspondent.
	older := mk("alice@a.test", "bob@b.test", "a.test", exp-86400)
	byB := mk("alice@a.test", "bob@b.test", "b.test", exp)
	stale := mk("alice@a.test", "bob@b.test", "b.test", AcceptanceExpiry(now.Add(-AcceptanceTTL-AcceptanceEpoch-48*time.Hour)))
	kept, err := KeepAcceptances([]Acceptance{older, stale}, []Acceptance{a, byB}, "alice@a.test", "bob@b.test", now)
	if err != nil || len(kept) != 2 || kept[0].Expires != exp || kept[0].Office != "a.test" || kept[1].Office != "b.test" {
		t.Fatalf("kept %+v %v", kept, err)
	}
	// A letter signed by alice whose post offices name carol as its
	// writer, or another recipient, is forged: nothing of it is kept.
	for _, bad := range []Acceptance{mk("carol@a.test", "bob@b.test", "a.test", exp), mk("alice@a.test", "dan@b.test", "b.test", exp)} {
		got, err := KeepAcceptances([]Acceptance{older}, []Acceptance{a, bad}, "alice@a.test", "bob@b.test", now)
		if !errors.Is(err, ErrForgedSender) || len(got) != 1 || got[0].Expires != older.Expires {
			t.Fatalf("forged letter: %+v %v", got, err)
		}
	}
	// A post and a delivery carry at most two, and only well-formed ones.
	two := []Acceptance{mk("bob@b.test", "alice@a.test", "a.test", exp), mk("bob@b.test", "alice@a.test", "b.test", exp)}
	for _, c := range []struct {
		list []Acceptance
		ok   bool
	}{{two, true}, {append(two[:2:2], two[0]), false}, {[]Acceptance{{V: Version}}, false}} {
		b, _ := Marshal(PostMeta{Acceptances: c.list})
		_, perr := ParsePostMeta(base64.RawURLEncoding.EncodeToString(b))
		_, derr := Delivery{Meta: b}.DecodeMeta()
		if (perr == nil) != c.ok || (derr == nil) != c.ok {
			t.Fatalf("%d acceptances: post %v, delivery %v", len(c.list), perr, derr)
		}
	}
	if (ClaimRequest{Acceptances: make([]Acceptance, 3)}).CheckShape() == nil || (LookupRequest{Acceptances: []Acceptance{{}}}).CheckShape() == nil {
		t.Fatal("bad acceptances in requests accepted")
	}
}

func TestSettings(t *testing.T) {
	p := setup(t)
	s := AddressSettings{Address: "bob@b.test", Version: 1, OldEmail: false, Language: "ru"}
	if err := s.Sign(p.bobMac.ID, p.bobMac.Key); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(p.bobRecord); err != nil {
		t.Fatal(err)
	}
	var back AddressSettings
	if err := Unmarshal(MustMarshal(s), &back); err != nil || back.OldEmail || back.Language != "ru" {
		t.Fatalf("%v %+v", err, back)
	}
	forged := s
	forged.OldEmail = true
	if forged.Verify(p.bobRecord) == nil {
		t.Fatal("changed settings verified")
	}
	alien := AddressSettings{Address: "bob@b.test", Version: 1, Language: "en"}
	alien.Sign(p.alice.ID, p.alice.Key)
	if alien.Verify(p.bobRecord) == nil {
		t.Fatal("settings by a foreign device verified")
	}

	// The record does not list the device that signed them any more: whoever reads them accepts them, or nobody could replace them.
	gone := p.bobRecord
	gone.Devices = slices.DeleteFunc(slices.Clone(gone.Devices), func(d DeviceCertificate) bool { return bytes.Equal(d.DeviceID, p.bobMac.ID) })
	if s.Verify(gone) == nil {
		t.Fatal("a signature nobody can check verified")
	}
	if err := s.VerifyServed(gone); err != nil {
		t.Fatal(err)
	}
	if forged.VerifyServed(p.bobRecord) == nil {
		t.Fatal("bad settings accepted")
	}
	other := s
	other.Address = "eve@b.test"
	if other.VerifyServed(gone) == nil {
		t.Fatal("settings for another address accepted")
	}
	for tag, ok := range map[string]bool{"en": true, "ru": true, "pt-br": true, "zh-hant-tw": true, "e": false, "EN": false, "en-": false, "-en": false, "english": false, "en--us": false, "1a": false} {
		if ValidLanguageTag(tag) != ok {
			t.Errorf("ValidLanguageTag(%q) != %v", tag, ok)
		}
	}
}

func TestReport(t *testing.T) {
	r := Report{Sender: "alice@a.test", EnvelopeID: make([]byte, 16), Reason: ReportUnwanted, ReportTag: make([]byte, 32)}
	if err := r.CheckShape(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]Report{
		"reason": {Sender: "alice@a.test", EnvelopeID: make([]byte, 16), Reason: "dislike", ReportTag: make([]byte, 32)},
		"tag":    {Sender: "alice@a.test", EnvelopeID: make([]byte, 16), Reason: ReportAbuse},
		"long":   {Sender: "alice@a.test", EnvelopeID: make([]byte, 16), Reason: ReportAbuse, ReportTag: make([]byte, MaxReportTag+1)},
		"id":     {Sender: "alice@a.test", EnvelopeID: make([]byte, 15), Reason: ReportAbuse, ReportTag: make([]byte, 32)},
		"sender": {Sender: "Alice@a.test", EnvelopeID: make([]byte, 16), Reason: ReportAbuse, ReportTag: make([]byte, 32)},
	} {
		if bad.CheckShape() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := FederatedReport{Sender: "alice@a.test", EnvelopeID: make([]byte, 16), Reason: ReportAbuse, ReportTag: make([]byte, 20)}
	if err := f.CheckShape(); err != nil {
		t.Fatal(err)
	}
	f.ReportTag = nil
	if f.CheckShape() == nil {
		t.Fatal("report without a tag accepted")
	}
	f.ReportTag, f.Sender = make([]byte, 20), "x"
	if f.CheckShape() == nil {
		t.Fatal("bad sender accepted")
	}
}

func TestInvitationLink(t *testing.T) {
	p := setup(t)
	inv := Invitation{Address: "bob@b.test", IdentityFingerprint: p.bob.Identity.Public().Fingerprint()}
	link := inv.Link("")
	if !strings.HasPrefix(link, InviteLinkBase+"#") {
		t.Fatalf("link %q", link)
	}
	back, err := ParseInvitationLink(link)
	if err != nil || back.Address != "bob@b.test" || !bytes.Equal(back.IdentityFingerprint, inv.IdentityFingerprint) || back.Token != nil {
		t.Fatalf("%v %+v", err, back)
	}
	if bytes.Contains(MustMarshal(inv), []byte("token")) {
		t.Fatal("absent token encoded")
	}
	inv.Token = make([]byte, 16)
	if back, err := ParseInvitationLink(inv.Link("https://example.org/i")); err != nil || len(back.Token) != 16 {
		t.Fatalf("%v %+v", err, back)
	}
	for _, bad := range []string{"https://dearpost.app/invite", "https://dearpost.app/invite#!!", "https://dearpost.app/invite#" + B64(MustMarshal(Invitation{Address: "x", IdentityFingerprint: make([]byte, 32)}))} {
		if _, err := ParseInvitationLink(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestInvitationQRMark: the link a QR code carries has "qr": true, which
// the text link lacks; any other value of "qr" makes the link malformed,
// and fields a reader does not know are ignored.
func TestInvitationQRMark(t *testing.T) {
	inv := Invitation{Address: "bob@b.test", IdentityFingerprint: bytes.Repeat([]byte{7}, 32), Token: bytes.Repeat([]byte{9}, 16)}
	plain := MustMarshal(inv)
	if bytes.Contains(plain, []byte("qr")) {
		t.Fatal("a link without the mark encodes it")
	}
	inv.QR = true
	marked := MustMarshal(inv)
	if !bytes.HasPrefix(marked, []byte{0xa4, 0x62, 'q', 'r', 0xf5}) {
		t.Fatalf("marked invitation %x", marked)
	}
	back, err := ParseInvitationLink(inv.Link(""))
	if err != nil || !back.QR || !bytes.Equal(back.Token, inv.Token) {
		t.Fatalf("%v %+v", err, back)
	}
	if back, err := ParseInvitationLink(InviteLinkBase + "#" + B64(plain)); err != nil || back.QR {
		t.Fatalf("%v %+v", err, back)
	}
	fields := map[string]any{"address": inv.Address, "identity_fingerprint": inv.IdentityFingerprint, "token": inv.Token}
	for _, v := range []any{false, uint64(1), "true", nil, []byte{1}} {
		fields["qr"] = v
		if _, err := ParseInvitationLink(InviteLinkBase + "#" + B64(MustMarshal(fields))); err == nil {
			t.Errorf("\"qr\": %#v accepted", v)
		}
	}
	fields["qr"] = true
	fields["later"] = []any{uint64(1), map[string]any{"x": nil}}
	if back, err := ParseInvitationLink(InviteLinkBase + "#" + B64(MustMarshal(fields))); err != nil || !back.QR {
		t.Fatalf("a field of a later version: %v %+v", err, back)
	}
	// The encoding must be deterministic, as everywhere (section 3.2).
	loose := append([]byte{0xa3}, MustMarshal(map[string]any{"identity_fingerprint": inv.IdentityFingerprint})[1:]...)
	loose = append(loose, MustMarshal(map[string]any{"address": inv.Address})[1:]...)
	loose = append(loose, MustMarshal(map[string]any{"token": inv.Token})[1:]...)
	if err := Unmarshal(loose, new(Invitation)); err != nil {
		t.Fatalf("the loose encoding does not decode: %v", err)
	}
	if _, err := ParseInvitationLink(InviteLinkBase + "#" + B64(loose)); err == nil {
		t.Error("an invitation with its keys out of order accepted")
	}
}

func TestEnvelopeKinds(t *testing.T) {
	e := Envelope{V: Version, EnvelopeID: make([]byte, 16), To: "bob@b.test", Keys: []SealedKey{{DeviceID: make([]byte, 16)}}, Nonce: make([]byte, 12)}
	if err := e.CheckShape(); err != nil {
		t.Fatal(err)
	}
	e.Kind = "postcard"
	if e.CheckShape() == nil {
		t.Fatal("unknown kind accepted")
	}
	// A letter envelope without the new optional fields encodes as before.
	e.Kind = ""
	b := MustMarshal(e)
	if bytes.Contains(b, []byte("kind")) || bytes.Contains(b, []byte("acceptance")) {
		t.Fatal("optional fields encoded when empty")
	}
}

func TestEnvelopeNeedsNormalizedTo(t *testing.T) {
	p := setup(t)
	env, err := Seal(SealOptions{
		Letter:     Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Body: "x"},
		SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobPrekeys,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.CheckShape(); err != nil {
		t.Fatal(err)
	}
	// Post offices compare addresses byte for byte, so a recipient in
	// another spelling would slip past blocks and limits.
	for _, to := range []string{"Bob@b.test", "bob@B.TEST", " bob@b.test"} {
		e := env
		e.To = to
		if e.CheckShape() == nil {
			t.Errorf("%q accepted", to)
		}
	}
}

func TestReportShapes(t *testing.T) {
	id := make([]byte, EnvelopeIDSize)
	fr := FederatedReport{Sender: "alice@a.test", EnvelopeID: id, Reason: ReportAbuse, ReportTag: make([]byte, MaxDeliveryTag)}
	if err := fr.CheckShape(); err != nil {
		t.Fatal(err)
	}
	fr.ReportTag = make([]byte, MaxDeliveryTag+1)
	if fr.CheckShape() == nil {
		t.Fatal("delivery tag over the maximum accepted")
	}
	r := Report{Sender: "alice@a.test", EnvelopeID: id, Reason: ReportUnwanted, ReportTag: make([]byte, MaxReportTag)}
	if err := r.CheckShape(); err != nil {
		t.Fatal(err)
	}
}

// TestRefusalLink: the link of a refusal names the owner's language before
// the "#", where a web server sees it, and parses as the invitation.
func TestRefusalLink(t *testing.T) {
	inv := Invitation{Address: "bob@b.test", IdentityFingerprint: bytes.Repeat([]byte{3}, 32)}
	link := inv.RefusalLink("", "zh-hant")
	if want := InviteLinkBase + "?lang=zh-hant#" + B64(MustMarshal(inv)); link != want {
		t.Fatalf("%q, want %q", link, want)
	}
	if back, err := ParseInvitationLink(link); err != nil || back.Address != inv.Address || !bytes.Equal(back.IdentityFingerprint, inv.IdentityFingerprint) {
		t.Fatalf("%+v %v", back, err)
	}
	if got := LanguageLink("https://example.org/invite?x=1", "de"); got != "https://example.org/invite?x=1&lang=de" {
		t.Fatalf("%q", got)
	}
	if got := LanguageLink("", "en"); got != InviteLinkBase+"?lang=en" {
		t.Fatalf("%q", got)
	}
}
