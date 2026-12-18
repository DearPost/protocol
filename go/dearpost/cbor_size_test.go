package dearpost

import "testing"

func TestSizeHintIsAnUpperBound(t *testing.T) {
	for _, n := range []int{0, 1, 23, 24, 255, 256, 65535, 65536, 1 << 20} {
		env := Envelope{
			V:          Version,
			EnvelopeID: RandomBytes(EnvelopeIDSize),
			To:         "someone.with.a.long.name@post.example.org",
			Keys: []SealedKey{
				{DeviceID: RandomBytes(DeviceIDSize), PrekeyID: 1 << 40, Enc: RandomBytes(1120), SealedKey: RandomBytes(48)},
				{DeviceID: RandomBytes(DeviceIDSize), PrekeyID: 3, Enc: RandomBytes(1120), SealedKey: RandomBytes(48)},
			},
			Nonce:      RandomBytes(12),
			Ciphertext: RandomBytes(n),
		}
		item := InboxItem{Kind: ItemEnvelope, Envelope: &env}
		for _, c := range []struct {
			v    any
			hint int
		}{{env, env.SizeHint()}, {item, item.SizeHint()}, {InboxItem{Kind: ItemReturn, Return: &ReturnNotice{EnvelopeID: env.EnvelopeID, Reason: ReturnExpired}}, (&InboxItem{Kind: ItemReturn, Return: &ReturnNotice{EnvelopeID: env.EnvelopeID, Reason: ReturnExpired}}).SizeHint()}} {
			b, err := Marshal(c.v)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > c.hint {
				t.Fatalf("%T with %d bytes of ciphertext: encoding %d > hint %d", c.v, n, len(b), c.hint)
			}
			if e, ok := c.v.(Envelope); ok && e.EncodedSize() != len(b) {
				t.Fatalf("EncodedSize %d, encoding %d bytes", e.EncodedSize(), len(b))
			}
			// MarshalAppend into a buffer of the hinted size does not grow it.
			buf := make([]byte, 0, c.hint)
			out, err := MarshalAppend(buf, c.v)
			if err != nil || &out[:1][0] != &buf[:1][0] || string(out) != string(b) {
				t.Fatalf("MarshalAppend reallocated or differs (err %v)", err)
			}
		}
	}
}

func TestEncodedSizeIsExact(t *testing.T) {
	for _, env := range []Envelope{
		{},
		{V: Version, EnvelopeID: RandomBytes(EnvelopeIDSize), To: "a@b.test", Nonce: RandomBytes(12),
			Keys: []SealedKey{{PrekeyID: 23}, {PrekeyID: 24}, {PrekeyID: 1 << 16}, {PrekeyID: 1 << 33, Enc: RandomBytes(300), SealedKey: RandomBytes(70000)}}},
		{Ciphertext: RandomBytes(1 << 16), Keys: make([]SealedKey, 24)},
		{V: Version, Kind: EnvelopeKindOldEmail, EnvelopeID: RandomBytes(EnvelopeIDSize), To: "a@b.test", Nonce: RandomBytes(12), Keys: []SealedKey{{DeviceID: RandomBytes(DeviceIDSize)}}},
	} {
		b, err := Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if env.EncodedSize() != len(b) {
			t.Fatalf("EncodedSize %d, encoding %d bytes", env.EncodedSize(), len(b))
		}
	}
}

func TestCheckShapeLimitsSize(t *testing.T) {
	env := Envelope{V: Version, EnvelopeID: RandomBytes(EnvelopeIDSize), To: "anna@b.test", Nonce: RandomBytes(12), Keys: []SealedKey{{DeviceID: RandomBytes(DeviceIDSize)}}}
	env.Ciphertext = make([]byte, MaxEnvelopeSize-env.EncodedSize()-4) // the head grows by 4 bytes
	if n := env.EncodedSize(); n != MaxEnvelopeSize {
		t.Fatalf("test envelope is %d bytes", n)
	}
	if err := env.CheckShape(); err != nil {
		t.Fatal(err)
	}
	env.Ciphertext = append(env.Ciphertext, 0)
	if err := env.CheckShape(); err != ErrEnvelopeTooLarge {
		t.Fatalf("one byte over: %v", err)
	}
}

func TestSizeHintCoversAlerts(t *testing.T) {
	for _, item := range []InboxItem{
		{Kind: ItemRebind, Rebind: &RebindAlert{ID: RandomBytes(16), Address: "someone.with.a.long.name@post.example.org",
			IdentityFingerprint: RandomBytes(32), Version: 1 << 62, Requested: 1 << 62, ActiveFrom: 1 << 62}},
		{Kind: ItemDomain, Domain: &DomainAlert{ID: RandomBytes(16), Domain: "a-rather-long-hosted-domain.example.org", Event: "takeover-started", At: 1 << 62}},
	} {
		b, err := Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		if hint := item.SizeHint(); len(b) > hint {
			t.Fatalf("%s alert: encoding %d > hint %d", item.Kind, len(b), hint)
		}
	}
}
