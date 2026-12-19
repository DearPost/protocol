package devicesync

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/DearPost/protocol/go/dearpost"
)

// The key schedule of the local network transport and the cloud copy
// (SYNC.md sections 4.1, 4.2, 4.4, 4.5 and 4.7), for the transport vectors.

// TransportKeys are the keys a device derives from the recovery root.
type TransportKeys struct {
	L, C, D, S, N []byte
}

func kdf(ikm, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, salt, info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func sha(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// DeriveTransportKeys derives L, C and the keys made from them.
func DeriveTransportKeys(root []byte) TransportKeys {
	salt := []byte("DearPost-v0.1:recovery-root")
	k := TransportKeys{L: kdf(root, salt, "local-network"), C: kdf(root, salt, "cloud-copy")}
	k.D = kdf(k.L, nil, "DearPost-sync-v3 discovery")
	k.S = kdf(k.C, nil, "DearPost-cloud-v1 seal")
	k.N = kdf(k.C, nil, "DearPost-cloud-v1 names")
	return k
}

// ServiceName is the DNS-SD service name for the 6 random bytes r.
func ServiceName(d, r []byte) string {
	t := mac(d, []byte("DearPost-sync-v3 service"), r)[:6]
	return "dp" + hex.EncodeToString(r) + hex.EncodeToString(t)
}

// CloudName is h(label, data) of the cloud copy.
func CloudName(n []byte, label string, data []byte) string {
	return hex.EncodeToString(mac(n, []byte(label), []byte{0}, data)[:16])
}

// Seal is AES-256-GCM with the nonce 4 zero bytes || counter.
func Seal(key []byte, counter uint64, aad, plain []byte) []byte {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return g.Seal(nil, nonce[:], plain, aad)
}

// HandshakeSide is what one side sends about itself: P2 or P3.
type HandshakeSide struct {
	Cert  dearpost.DeviceCertificate `cbor:"cert"`
	Store []byte                     `cbor:"store"`
}

// Handshake is a transcript of section 4.4. Sig2 and Sig3 are inputs:
// hybrid signatures are randomized, so a client verifies them and uses
// them as given.
type Handshake struct {
	L                []byte
	M1, Enc, SS      []byte
	P2, P3           []byte
	Sig2, Sig3       dearpost.HybridSignature
	KHS, TH, TH3     []byte
	Box2, Box3       []byte
	M2, M3           []byte
	KI2R, KR2I       []byte
	Signed2, Signed3 []byte // the messages Sig2 and Sig3 sign
}

// M1 is the initiator's first message.
func M1(eph []byte) []byte {
	return dearpost.MustMarshal(map[string]any{"v": uint64(3), "eph": eph})
}

// Transcript computes everything that follows from m1, enc, ss and the
// two sides' P2 and P3; sign signs as the given side when the signatures
// are not yet known.
func Transcript(l, m1, enc, ss, p2, p3 []byte, sign func(side int, msg []byte) dearpost.HybridSignature) *Handshake {
	h := &Handshake{L: l, M1: m1, Enc: enc, SS: ss, P2: p2, P3: p3}
	ikm := append(append([]byte{}, ss...), l...)
	h.KHS = kdf(ikm, sha(m1), "DearPost-sync-v3 handshake")
	h.TH = sha(m1, enc, p2)
	h.Signed2 = append([]byte("DearPost-sync-v3:responder"), h.TH...)
	h.Sig2 = sign(2, h.Signed2)
	h.Box2 = Seal(h.KHS, 1, sha(m1, enc), dearpost.MustMarshal(map[string]any{"p": p2, "sig": h.Sig2}))
	h.M2 = dearpost.MustMarshal(map[string]any{"enc": enc, "box": h.Box2})
	h.TH3 = sha(h.TH, p3)
	h.Signed3 = append([]byte("DearPost-sync-v3:initiator"), h.TH3...)
	h.Sig3 = sign(3, h.Signed3)
	h.Box3 = Seal(h.KHS, 2, h.TH, dearpost.MustMarshal(map[string]any{"p": p3, "sig": h.Sig3}))
	h.M3 = dearpost.MustMarshal(map[string]any{"box": h.Box3})
	h.KI2R = kdf(ikm, h.TH3, "DearPost-sync-v3 i2r")
	h.KR2I = kdf(ikm, h.TH3, "DearPost-sync-v3 r2i")
	return h
}
