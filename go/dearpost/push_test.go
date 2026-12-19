package dearpost

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func testGateway(t testing.TB, now time.Time) (*SigningKey, PrekeyPair, PushGatewayDescriptor) {
	t.Helper()
	sk, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := NewPrekeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := PushGatewayDescriptor{
		V:          Version,
		URL:        "https://push.example.org",
		KEMKey:     kem.Public,
		KEMKeyID:   42,
		ValidUntil: uint64(now.Add(time.Hour).Unix()),
	}
	if err := d.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return sk, kem, d
}

func TestPushGatewayDescriptor(t *testing.T) {
	now := time.Now()
	sk, _, d := testGateway(t, now)
	if err := d.VerifyPinned(sk.Public(), now); err != nil {
		t.Fatal(err)
	}
	// Survives encoding.
	var back PushGatewayDescriptor
	if err := Unmarshal(MustMarshal(d), &back); err != nil {
		t.Fatal(err)
	}
	if err := back.VerifyPinned(sk.Public(), now); err != nil {
		t.Fatal(err)
	}
	other, _ := NewSigningKey()
	if d.VerifyPinned(other.Public(), now) == nil {
		t.Fatal("descriptor accepted under another pinned key")
	}
	if d.Verify(now.Add(2*time.Hour)) == nil {
		t.Fatal("expired descriptor accepted")
	}
	tampered := d
	tampered.KEMKeyID++
	if tampered.Verify(now) == nil {
		t.Fatal("tampered descriptor accepted")
	}
	// A descriptor re-signed by another key is valid on its own but not
	// for an app that pins the real key.
	forged := d
	if err := forged.Sign(other); err != nil {
		t.Fatal(err)
	}
	if forged.Verify(now) != nil || forged.VerifyPinned(sk.Public(), now) == nil {
		t.Fatal("pinning does not hold")
	}
}

func TestPushTokenSealOpen(t *testing.T) {
	now := time.Now()
	_, kem, d := testGateway(t, now)
	tok := PushToken{Platform: PushPlatformAPNs, Token: bytes.Repeat([]byte{0xab}, 32), App: "app.dearpost.ios", Sandbox: true, Time: uint64(now.Unix())}
	s, err := SealPushToken(d, "mail.example", tok)
	if err != nil {
		t.Fatal(err)
	}
	if s.KEMKeyID != 42 {
		t.Fatalf("key id %d", s.KEMKeyID)
	}
	got, err := OpenPushToken(kem.Seed, "mail.example", s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Platform != tok.Platform || !bytes.Equal(got.Token, tok.Token) || got.App != tok.App || !got.Sandbox || got.Time != tok.Time {
		t.Fatalf("got %+v", got)
	}
	// Bound to the post office domain.
	if _, err := OpenPushToken(kem.Seed, "evil.example", s); err == nil {
		t.Fatal("token opened for another post office")
	}
	// Domains are case insensitive: the binding is to the lowercase name.
	upper, err := SealPushToken(d, "Mail.Example", tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPushToken(kem.Seed, "mail.example", upper); err != nil {
		t.Fatalf("token sealed for Mail.Example: %v", err)
	}
	if _, err := OpenPushToken(kem.Seed, "MAIL.EXAMPLE", s); err != nil {
		t.Fatalf("opened as MAIL.EXAMPLE: %v", err)
	}
	if !bytes.Equal(PushTokenInfo("B.Test"), PushTokenInfo("b.test")) {
		t.Fatal("info depends on case")
	}
	// Bound to the gateway key.
	other, _ := NewPrekeyPair()
	if _, err := OpenPushToken(other.Seed, "mail.example", s); err == nil {
		t.Fatal("token opened with another key")
	}
	// Integrity.
	bad := s
	bad.Ciphertext = append([]byte(nil), s.Ciphertext...)
	bad.Ciphertext[3] ^= 1
	if _, err := OpenPushToken(kem.Seed, "mail.example", bad); err == nil {
		t.Fatal("tampered token opened")
	}
	// Two seals of the same token share nothing.
	s2, _ := SealPushToken(d, "mail.example", tok)
	if bytes.Equal(s.Enc, s2.Enc) || bytes.Equal(s.Ciphertext, s2.Ciphertext) {
		t.Fatal("sealing is not randomized")
	}
	// Invalid tokens are refused before sealing.
	if _, err := SealPushToken(d, "mail.example", PushToken{Platform: "webpush", Token: []byte{1}, App: "x"}); err == nil {
		t.Fatal("unknown platform sealed")
	}
}

func TestPushTokenCheck(t *testing.T) {
	apns := bytes.Repeat([]byte{1}, 32)
	fcm := []byte("dXk3:APA91bH-abc_DEF.123")
	cases := []struct {
		name string
		tok  PushToken
		ok   bool
	}{
		{"apns", PushToken{Platform: PushPlatformAPNs, Token: apns, App: "app.dearpost.ios"}, true},
		{"apns sandbox", PushToken{Platform: PushPlatformAPNs, Token: apns, App: "app.dearpost.ios", Sandbox: true}, true},
		{"apns empty", PushToken{Platform: PushPlatformAPNs, App: "a"}, false},
		{"apns long", PushToken{Platform: PushPlatformAPNs, Token: make([]byte, MaxAPNsTokenSize+1), App: "a"}, false},
		{"fcm", PushToken{Platform: PushPlatformFCM, Token: fcm, App: "app.dearpost.android"}, true},
		{"fcm sandbox", PushToken{Platform: PushPlatformFCM, Token: fcm, App: "a", Sandbox: true}, false},
		{"fcm quote", PushToken{Platform: PushPlatformFCM, Token: []byte(`abc"def`), App: "a"}, false},
		{"fcm long", PushToken{Platform: PushPlatformFCM, Token: bytes.Repeat([]byte("a"), MaxPushTokenSize+1), App: "a"}, false},
		{"no app", PushToken{Platform: PushPlatformAPNs, Token: apns}, false},
		{"bad app", PushToken{Platform: PushPlatformAPNs, Token: apns, App: "app/../x"}, false},
		{"long app", PushToken{Platform: PushPlatformAPNs, Token: apns, App: strings.Repeat("a", MaxPushAppSize+1)}, false},
		{"platform", PushToken{Platform: "webpush", Token: apns, App: "a"}, false},
	}
	for _, c := range cases {
		if err := c.tok.Check(); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestNormalizeGatewayURL(t *testing.T) {
	good := map[string]string{
		"https://push.dearpost.app":       "https://push.dearpost.app",
		"https://Push.DearPost.app/":      "https://push.dearpost.app",
		"https://push.dearpost.app:8443":  "https://push.dearpost.app:8443",
		"http://127.0.0.1:4000":           "http://127.0.0.1:4000",
		"http://localhost:4000/":          "http://localhost:4000",
		"http://[::1]:4000":               "http://[::1]:4000",
		"HTTPS://push.example.org":        "https://push.example.org",
		"https://push.example.org:443///": "",
	}
	for in, want := range good {
		got, err := NormalizeGatewayURL(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted as %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "push.dearpost.app", "ftp://push.dearpost.app", "http://push.dearpost.app",
		"https://push.dearpost.app/gw", "https://push.dearpost.app?x=1", "https://push.dearpost.app#f",
		"https://user@push.dearpost.app", "http://10.0.0.1", "https:opaque",
	} {
		if got, err := NormalizeGatewayURL(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func FuzzOpenPushToken(f *testing.F) {
	now := time.Now()
	_, kem, d := testGateway(f, now)
	tok := PushToken{Platform: PushPlatformFCM, Token: []byte("abc:def"), App: "app.dearpost.android", Time: uint64(now.Unix())}
	s, err := SealPushToken(d, "mail.example", tok)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(MustMarshal(s))
	f.Add([]byte{0xa0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		var s SealedPushToken
		if Unmarshal(data, &s) != nil {
			return
		}
		got, err := OpenPushToken(kem.Seed, "mail.example", s)
		if err == nil && got.Check() != nil {
			t.Fatal("opened an invalid token")
		}
	})
}
