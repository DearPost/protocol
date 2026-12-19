package devicesync

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// TransportVector fixes every input of the key schedule, the names and one
// handshake, so that two clients can check they derive the same bytes. A
// client recomputes each output from the inputs above it.
type TransportVector struct {
	Description string `json:"description"`

	RecoveryRoot HexBytes `json:"recovery_root"`
	L            HexBytes `json:"l"`
	C            HexBytes `json:"c"`
	D            HexBytes `json:"d"`
	S            HexBytes `json:"s"`
	N            HexBytes `json:"n"`

	R           HexBytes `json:"r"`
	ServiceName string   `json:"service_name"`

	DeviceID    HexBytes `json:"device_id"`
	EnvelopeID  HexBytes `json:"envelope_id"`
	Space       string   `json:"space"`
	Tag         string   `json:"tag"`
	ContentName string   `json:"content_name"`

	EphSeed    HexBytes `json:"eph_seed"`
	Eph        HexBytes `json:"eph"`
	EncapsSeed HexBytes `json:"encaps_seed"`
	Enc        HexBytes `json:"enc"`
	SS         HexBytes `json:"ss"`
	M1         HexBytes `json:"m1"`
	KHS        HexBytes `json:"k_hs"`
	P2         HexBytes `json:"p2"`
	TH         HexBytes `json:"th"`
	Signed2    HexBytes `json:"signed2"`
	Sig2       HexBytes `json:"sig2"`
	Box2       HexBytes `json:"box2"`
	M2         HexBytes `json:"m2"`
	P3         HexBytes `json:"p3"`
	TH3        HexBytes `json:"th3"`
	Signed3    HexBytes `json:"signed3"`
	Sig3       HexBytes `json:"sig3"`
	Box3       HexBytes `json:"box3"`
	M3         HexBytes `json:"m3"`
	KI2R       HexBytes `json:"k_i2r"`
	KR2I       HexBytes `json:"k_r2i"`
	Pull       HexBytes `json:"pull"`
	Frame      HexBytes `json:"frame"`
}

// detSign is the hybrid signature with ML-DSA in its deterministic
// variant, so that the vectors are the same every time they are made.
func detSign(seed, msg []byte) dearpost.HybridSignature {
	var ms [mldsa65.SeedSize]byte
	copy(ms[:], seed[ed25519.SeedSize:])
	_, priv := mldsa65.NewKeyFromSeed(&ms)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, msg, nil, false, sig); err != nil {
		panic(err)
	}
	return dearpost.HybridSignature{Ed25519: ed25519.Sign(ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), msg), MLDSA65: sig}
}

func vectorSeed(label string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		out = append(out, vhash("seed", fmt.Sprintf("%s %d", label, i))...)
	}
	return out[:n]
}

func vectorCert(identitySeed []byte, device string) (dearpost.DeviceCertificate, []byte) {
	idKey, err := dearpost.SigningKeyFromSeed(identitySeed)
	if err != nil {
		panic(err)
	}
	devSeed := vectorSeed("device key "+device, dearpost.SigningSeedSize)
	devKey, err := dearpost.SigningKeyFromSeed(devSeed)
	if err != nil {
		panic(err)
	}
	t := uint64(VectorTime / 1000)
	id := vDev(device)
	c := dearpost.DeviceCertificate{V: "0.1", Address: vOwn, DeviceID: id[:], DeviceKey: devKey.Public(), Created: t, ActiveFrom: t, IdentityKey: idKey.Public()}
	signed, err := dearpost.SignedBytesOf(dearpost.TypeDeviceCertificate, c)
	if err != nil {
		panic(err)
	}
	c.Sig = detSign(identitySeed, signed)
	return c, devSeed
}

func side(cert dearpost.DeviceCertificate, store string) []byte {
	return dearpost.MustMarshal(HandshakeSide{Cert: cert, Store: vhash("store", store)[:16]})
}

// BuildTransportVector makes the transport vector.
func BuildTransportVector() *TransportVector {
	v := &TransportVector{Description: "SYNC.md 4: keys, names and one handshake with fixed randomness. sig2 and sig3 are inputs (hybrid signatures are randomized): verify them with the device keys of the certificates in p2 and p3, then recompute every other output."}
	v.RecoveryRoot = vectorSeed("recovery root", 32)
	k := DeriveTransportKeys(v.RecoveryRoot)
	v.L, v.C, v.D, v.S, v.N = k.L, k.C, k.D, k.S, k.N
	v.R = vectorSeed("r", 6)
	v.ServiceName = ServiceName(k.D, v.R)
	dev, env := vDev("responder"), vEnv("L1")
	v.DeviceID, v.EnvelopeID = dev[:], env[:]
	v.Space, v.Tag, v.ContentName = CloudName(k.N, "space", nil), CloudName(k.N, "device", dev[:]), CloudName(k.N, "content", env[:])

	v.EphSeed = vectorSeed("eph", xwing.SeedSize)
	_, v.Eph = xwing.DeriveKeyPairPacked(v.EphSeed)
	v.EncapsSeed = vectorSeed("encapsulation", xwing.EncapsulationSeedSize)
	ss, enc, err := xwing.Encapsulate(v.Eph, v.EncapsSeed)
	if err != nil {
		panic(err)
	}
	v.SS, v.Enc = ss, enc
	v.M1 = M1(v.Eph)

	idSeed := vectorSeed("identity", dearpost.SigningSeedSize)
	rc, rSeed := vectorCert(idSeed, "responder")
	ic, iSeed := vectorCert(idSeed, "initiator")
	v.P2, v.P3 = side(rc, "responder"), side(ic, "initiator")
	h := Transcript(v.L, v.M1, v.Enc, v.SS, v.P2, v.P3, func(s int, msg []byte) dearpost.HybridSignature {
		if s == 2 {
			return detSign(rSeed, msg)
		}
		return detSign(iSeed, msg)
	})
	v.setHandshake(h)
	return v
}

func (v *TransportVector) setHandshake(h *Handshake) {
	v.KHS, v.TH, v.Signed2, v.Box2, v.M2 = h.KHS, h.TH, h.Signed2, h.Box2, h.M2
	v.TH3, v.Signed3, v.Box3, v.M3 = h.TH3, h.Signed3, h.Box3, h.M3
	v.Sig2, v.Sig3 = dearpost.MustMarshal(h.Sig2), dearpost.MustMarshal(h.Sig3)
	v.KI2R, v.KR2I = h.KI2R, h.KR2I
	v.Pull = dearpost.MustMarshal(map[string]any{"t": "pull", "after": uint64(0)})
	v.Frame = Seal(h.KI2R, 0, nil, v.Pull)
}

// CheckTransport recomputes the outputs of v from its inputs and returns
// every difference.
func CheckTransport(v *TransportVector) []string {
	if v == nil {
		return []string{"transport: missing"}
	}
	var sigs [4]dearpost.HybridSignature
	var sides [4]HandshakeSide
	var bad []string
	for i, x := range map[int][2][]byte{2: {v.Sig2, v.P2}, 3: {v.Sig3, v.P3}} {
		if err := dearpost.Unmarshal(x[0], &sigs[i]); err != nil {
			return []string{fmt.Sprintf("transport: sig%d: %v", i, err)}
		}
		if err := dearpost.Unmarshal(x[1], &sides[i]); err != nil {
			return []string{fmt.Sprintf("transport: p%d: %v", i, err)}
		}
		if err := sides[i].Cert.Verify(); err != nil {
			bad = append(bad, fmt.Sprintf("transport: p%d certificate: %v", i, err))
		}
	}
	k := DeriveTransportKeys(v.RecoveryRoot)
	got := &TransportVector{Description: v.Description, RecoveryRoot: v.RecoveryRoot, L: k.L, C: k.C, D: k.D, S: k.S, N: k.N, R: v.R, ServiceName: ServiceName(k.D, v.R),
		DeviceID: v.DeviceID, EnvelopeID: v.EnvelopeID, Space: CloudName(k.N, "space", nil), Tag: CloudName(k.N, "device", v.DeviceID), ContentName: CloudName(k.N, "content", v.EnvelopeID),
		EphSeed: v.EphSeed, EncapsSeed: v.EncapsSeed, P2: v.P2, P3: v.P3}
	_, got.Eph = xwing.DeriveKeyPairPacked(v.EphSeed)
	ss, enc, err := xwing.Encapsulate(got.Eph, v.EncapsSeed)
	if err != nil {
		return append(bad, "transport: encapsulate: "+err.Error())
	}
	got.SS, got.Enc = ss, enc
	if sk, _ := xwing.DeriveKeyPairPacked(v.EphSeed); !bytes.Equal(xwing.Decapsulate(enc, sk), ss) {
		bad = append(bad, "transport: decapsulation differs")
	}
	got.M1 = M1(got.Eph)
	h := Transcript(got.L, got.M1, got.Enc, got.SS, v.P2, v.P3, func(s int, _ []byte) dearpost.HybridSignature { return sigs[s] })
	got.setHandshake(h)
	for i, msg := range map[int][]byte{2: h.Signed2, 3: h.Signed3} {
		if err := sides[i].Cert.DeviceKey.VerifyRaw(msg, sigs[i]); err != nil {
			bad = append(bad, fmt.Sprintf("transport: sig%d: %v", i, err))
		}
	}
	a, b := marshalFile(v), marshalFile(got)
	if !bytes.Equal(a, b) {
		bad = append(bad, fmt.Sprintf("transport: outputs differ\n  want %s\n  got  %s", a, b))
	}
	return bad
}
