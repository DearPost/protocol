package vrf

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Test vectors from RFC 9381, Appendix B.3 (examples 16, 17 and 18).
var rfc9381Vectors = []struct {
	sk, pk, alpha, h, pi, beta string
}{
	{
		sk:    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		pk:    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		alpha: "",
		h:     "91bbed02a99461df1ad4c6564a5f5d829d0b90cfc7903e7a5797bd658abf3318",
		pi:    "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
		beta:  "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae",
	},
	{
		sk:    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		pk:    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		alpha: "72",
		h:     "5b659fc3d4e9263fd9a4ed1d022d75eaacc20df5e09f9ea937502396598dc551",
		pi:    "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
		beta:  "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848a0bef4553a41befc57663b56373a5031",
	},
	{
		sk:    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
		pk:    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
		alpha: "af82",
		h:     "bf4339376f5542811de615e3313d2b36f6f53c0acfebb482159711201192576a",
		pi:    "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e",
		beta:  "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c452118fec1219202a0edcf038bb6373241578be7217ba85a2687f7a0310b2df19f",
	},
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRFC9381Vectors(t *testing.T) {
	for i, v := range rfc9381Vectors {
		k, err := NewPrivateKey(unhex(t, v.sk))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(k.Public()); got != v.pk {
			t.Fatalf("vector %d: pk %s", i, got)
		}
		alpha := unhex(t, v.alpha)
		if h := encodeToCurve(k.Public(), alpha); hex.EncodeToString(h.Bytes()) != v.h {
			t.Fatalf("vector %d: H %x", i, h.Bytes())
		}
		pi := k.Prove(alpha)
		if got := hex.EncodeToString(pi); got != v.pi {
			t.Fatalf("vector %d: pi %s", i, got)
		}
		beta, err := Verify(k.Public(), alpha, pi)
		if err != nil {
			t.Fatalf("vector %d: verify: %v", i, err)
		}
		if got := hex.EncodeToString(beta); got != v.beta {
			t.Fatalf("vector %d: beta %s", i, got)
		}
		if got := k.Hash(alpha); !bytes.Equal(got, beta) {
			t.Fatalf("vector %d: Hash differs from Verify", i)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	v := rfc9381Vectors[1]
	k, _ := NewPrivateKey(unhex(t, v.sk))
	alpha := unhex(t, v.alpha)
	pi := k.Prove(alpha)
	// Wrong input.
	if _, err := Verify(k.Public(), []byte("other"), pi); err == nil {
		t.Fatal("proof accepted for another input")
	}
	// Every single-bit change of the proof is rejected.
	for i := 0; i < len(pi)*8; i++ {
		bad := append([]byte(nil), pi...)
		bad[i/8] ^= 1 << (i % 8)
		if _, err := Verify(k.Public(), alpha, bad); err == nil {
			t.Fatalf("proof with bit %d flipped accepted", i)
		}
	}
	// Wrong key.
	other, _ := NewPrivateKey(unhex(t, rfc9381Vectors[0].sk))
	if _, err := Verify(other.Public(), alpha, pi); err == nil {
		t.Fatal("proof accepted under another key")
	}
	// Small-order public keys are refused (validate_key = TRUE).
	identity := make([]byte, 32)
	identity[0] = 1
	if _, err := Verify(identity, alpha, pi); err != ErrInvalidPublicKey {
		t.Fatalf("identity key: %v", err)
	}
	// s >= q is refused.
	bad := append([]byte(nil), pi...)
	for i := 48; i < 80; i++ {
		bad[i] = 0xff
	}
	if _, err := Verify(k.Public(), alpha, bad); err == nil {
		t.Fatal("non-canonical s accepted")
	}
	if _, err := Verify(k.Public(), alpha, pi[:79]); err == nil {
		t.Fatal("short proof accepted")
	}
}

func TestNonCanonicalPoint(t *testing.T) {
	// y = p (all ones except the top bit and the low bits of 2^255-19)
	// does not decode under RFC 8032.
	p := unhex(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	if _, err := decodePoint(p); err == nil {
		t.Fatal("y = p accepted")
	}
	// x = 0 with the sign bit set: the encoding of the identity with bit 255.
	neg0 := make([]byte, 32)
	neg0[0] = 1
	neg0[31] = 0x80
	if _, err := decodePoint(neg0); err == nil {
		t.Fatal("x = 0 with sign bit accepted")
	}
}

func TestRoundTrip(t *testing.T) {
	for i := 0; i < 50; i++ {
		sk := bytes.Repeat([]byte{byte(i)}, 32)
		k, _ := NewPrivateKey(sk)
		alpha := []byte{byte(i), 'x'}
		beta, err := Verify(k.Public(), alpha, k.Prove(alpha))
		if err != nil {
			t.Fatal(err)
		}
		if len(beta) != OutputSize {
			t.Fatal("beta size")
		}
	}
}

func FuzzVerify(f *testing.F) {
	v := rfc9381Vectors[0]
	f.Add(unhex(f, v.pk), unhex(f, v.alpha), unhex(f, v.pi))
	f.Fuzz(func(t *testing.T, pk, alpha, pi []byte) {
		beta, err := Verify(pk, alpha, pi)
		if err == nil && len(beta) != OutputSize {
			t.Fatal("bad beta size")
		}
	})
}
