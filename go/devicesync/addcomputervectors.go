package devicesync

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/cloudflare/circl/kem/xwing"
)

// AddComputerVector fixes one run of adding a computer (SYNC.md section
// 4.8), the inputs each side refuses, and where a computer stands in later
// versions of the record.
type AddComputerVector struct {
	Description string `json:"description"`

	DeviceSeed HexBytes  `json:"device_seed"`
	KeyHash    HexBytes  `json:"key_hash"`
	Secret     HexBytes  `json:"secret"`
	Code       HexBytes  `json:"code"`
	Link       string    `json:"link"`
	Links      []AddLink `json:"links"`

	D           HexBytes     `json:"d"`
	R           HexBytes     `json:"r"`
	ServiceName string       `json:"service_name"`
	Names       []AddService `json:"names"`

	Handshake AddHandshake   `json:"handshake"`
	M1Refused []AddRefused   `json:"m1_refused"`
	M2Refused []AddRefused   `json:"m2_refused"`
	M3        []AddThird     `json:"m3"`
	Setup     AddSetup       `json:"setup"`
	Setups    []AddSetupCase `json:"setups"`
	Places    []AddPlace     `json:"places"`
	SelfAdded AddSelfAdded   `json:"self_added"`
}

// AddLink is a link and what a reader makes of it.
type AddLink struct {
	Why string `json:"why"`
	// Link is the text of the QR code.
	Link string `json:"link"`
	// Result is "ok" (the code of the vector), "later" (made by a later
	// version of the app) or "no" (not the code of a computer).
	Result string `json:"result"`
}

// AddService is a service name and whether it is the phone's.
type AddService struct {
	Why  string `json:"why"`
	Name string `json:"name"`
	OK   bool   `json:"ok"`
}

// AddHandshake is the handshake with fixed randomness.
type AddHandshake struct {
	EphSeed    HexBytes `json:"eph_seed"`
	Eph        HexBytes `json:"eph"`
	EncapsSeed HexBytes `json:"encaps_seed"`
	Enc        HexBytes `json:"enc"`
	SS         HexBytes `json:"ss"`
	M1         HexBytes `json:"m1"`
	KHS        HexBytes `json:"k_hs"`
	P2         HexBytes `json:"p2"`
	TH         HexBytes `json:"th"`
	Box2       HexBytes `json:"box2"`
	M2         HexBytes `json:"m2"`
	Name       string   `json:"name"`
	Platform   string   `json:"platform"`
	P3         HexBytes `json:"p3"`
	TH3        HexBytes `json:"th3"`
	Signed3    HexBytes `json:"signed3"`
	Sig3       HexBytes `json:"sig3"`
	Box3       HexBytes `json:"box3"`
	M3         HexBytes `json:"m3"`
	KC2P       HexBytes `json:"k_c2p"`
	KP2C       HexBytes `json:"k_p2c"`
}

// AddRefused is a message a side refuses.
type AddRefused struct {
	Why     string   `json:"why"`
	Message HexBytes `json:"message"`
}

// AddThird is an m3 the phone of the handshake gets.
type AddThird struct {
	Why      string   `json:"why"`
	Message  HexBytes `json:"message"`
	OK       bool     `json:"ok"`
	Name     string   `json:"name"`
	Platform string   `json:"platform"`
}

// AddSetup is the setup and the frames after the handshake.
type AddSetup struct {
	RecoveryRoot HexBytes `json:"recovery_root"`
	IdentitySeed HexBytes `json:"identity_seed"`
	Address      string   `json:"address"`
	Certificate  HexBytes `json:"certificate"`
	Record       HexBytes `json:"record"`
	Message      HexBytes `json:"message"`
	Frame        HexBytes `json:"frame"`
	Later        HexBytes `json:"later"`
	LaterFrame   HexBytes `json:"later_frame"`
	Stored       HexBytes `json:"stored"`
	StoredFrame  HexBytes `json:"stored_frame"`
	Added        HexBytes `json:"added"`
	AddedFrame   HexBytes `json:"added_frame"`
}

// AddSetupCase is a setup message and whether the computer takes it.
type AddSetupCase struct {
	Why     string   `json:"why"`
	Message HexBytes `json:"message"`
	OK      bool     `json:"ok"`
}

// AddPlace is a record the phone or the computer finds when it looks the
// address up after the setup was made.
type AddPlace struct {
	Why    string   `json:"why"`
	Record HexBytes `json:"record"`
	Now    uint64   `json:"now"`
	Place  Place    `json:"place"`
	// NextSigned are the bytes the signature of the next version covers
	// when the phone adds the certificate of the setup to Record; empty
	// when it must not.
	NextSigned HexBytes `json:"next_signed"`
}

// AddSelfAdded is what the computer uploads when it adds itself to the
// record of the setup at Now.
type AddSelfAdded struct {
	Now               uint64   `json:"now"`
	ActiveFrom        uint64   `json:"active_from"`
	CertificateSigned HexBytes `json:"certificate_signed"`
}

const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

const (
	addAddress = "anna@example.org"
	addTime    = uint64(VectorTime / 1000)
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func detCert(identitySeed []byte, address string, id []byte, key dearpost.HybridPublicKey, created, active uint64) dearpost.DeviceCertificate {
	c := dearpost.DeviceCertificate{V: dearpost.Version, Address: address, DeviceID: id, DeviceKey: key, Created: created, ActiveFrom: active,
		IdentityKey: must(dearpost.SigningKeyFromSeed(identitySeed)).Public()}
	c.Sig = detSign(identitySeed, must(dearpost.SignedBytesOf(dearpost.TypeDeviceCertificate, c)))
	return c
}

func detRecord(identitySeed []byte, r dearpost.AddressRecord) dearpost.AddressRecord {
	r.IdentityKey = must(dearpost.SigningKeyFromSeed(identitySeed)).Public()
	r.Sig = dearpost.HybridSignature{}
	r.Sig = detSign(identitySeed, must(dearpost.SignedBytesOf(dearpost.TypeAddressRecord, r)))
	return r
}

func addID(label string) []byte { return vhash("device", label)[:dearpost.DeviceIDSize] }

// BuildAddComputerVector makes the vector.
func BuildAddComputerVector() *AddComputerVector {
	v := &AddComputerVector{Description: "SYNC.md 4.8: adding a computer from the phone, with fixed randomness. sig3 is an input (hybrid signatures are randomized): verify it, then use it. Then recompute every other output, refuse what each side must refuse, and place the certificate of the setup in each record of places."}
	v.DeviceSeed = vectorSeed("computer key", dearpost.SigningSeedSize)
	key := must(dearpost.SigningKeyFromSeed(v.DeviceSeed))
	code := ComputerCode{KeyHash: key.Public().Fingerprint(), Secret: vectorSeed("computer secret", AddSecretSize)}
	v.KeyHash, v.Secret, v.Link = code.KeyHash, code.Secret, code.Link()
	_, frag, _ := strings.Cut(v.Link, "#")
	v.Code = must(dearpost.FromB64(frag))
	v.Links = addLinks(code, frag)

	v.D, v.R = addDiscovery(code.Secret), vectorSeed("computer r", 6)
	v.ServiceName = code.PhoneServiceName(v.R)
	other := ComputerCode{KeyHash: code.KeyHash, Secret: vectorSeed("another secret", AddSecretSize)}
	v.Names = []AddService{
		{"the phone", v.ServiceName, true},
		{"the phone, advertised again", code.PhoneServiceName(vectorSeed("computer r again", 6)), true},
		{"a phone that scanned another code", other.PhoneServiceName(v.R), false},
		{"the name of a device that synchronises", ServiceName(v.D, v.R), false},
		{"the prefix of section 4.2 on the phone's name", "dp" + v.ServiceName[2:], false},
		{"upper case", strings.ToUpper(v.ServiceName), false},
		{"a name the system changed", v.ServiceName + " (2)", false},
		{"cut short", v.ServiceName[:24], false},
		{"not hex", v.ServiceName[:25] + "g", false},
	}
	v.buildHandshake(code, other)
	v.buildSetup(key)
	return v
}

func addLinks(code ComputerCode, frag string) []AddLink {
	enc := func(m map[string]any) string { return ComputerLinkBase + "#" + dearpost.B64(dearpost.MustMarshal(m)) }
	fields := func(change func(m map[string]any)) string {
		m := map[string]any{"v": uint64(1), "key": code.KeyHash, "secret": code.Secret}
		change(m)
		return enc(m)
	}
	raw := must(dearpost.FromB64(frag))
	inv := dearpost.Invitation{Address: addAddress, IdentityFingerprint: code.KeyHash, Token: code.Secret[:16], QR: true}.Link("")
	_, invFrag, _ := strings.Cut(inv, "#")
	return []AddLink{
		{"the link of the QR code", code.Link(), "ok"},
		{"scheme and host in upper case", "HTTPS://DEARPOST.APP/computer#" + frag, "ok"},
		{"a slash at the end of the path", ComputerLinkBase + "/#" + frag, "ok"},
		{"a query, which is ignored", ComputerLinkBase + "?lang=de#" + frag, "ok"},
		{"a field of a later version, which is ignored", fields(func(m map[string]any) { m["later"] = true }), "ok"},
		{"version 2", fields(func(m map[string]any) { m["v"] = uint64(2) }), "later"},
		{"version 2 with other fields", enc(map[string]any{"v": uint64(2), "k": code.KeyHash}), "later"},
		{"no version", fields(func(m map[string]any) { delete(m, "v") }), "no"},
		{"an invitation", inv, "no"},
		{"an invitation under the path of a computer", ComputerLinkBase + "#" + invFrag, "no"},
		{"the code of a computer under the path of an invitation", dearpost.InviteLinkBase + "#" + frag, "no"},
		{"another host", "https://dearpost.example.org/computer#" + frag, "no"},
		{"a host that only starts like it", "https://dearpost.app.example.org/computer#" + frag, "no"},
		{"not https", "http://dearpost.app/computer#" + frag, "no"},
		{"a longer path", ComputerLinkBase + "/x#" + frag, "no"},
		{"path in upper case", "https://dearpost.app/COMPUTER#" + frag, "no"},
		{"no fragment", ComputerLinkBase, "no"},
		{"the code in the query", ComputerLinkBase + "?" + frag, "no"},
		{"padded", code.Link() + "==", "no"},
		{"bits after the last byte", code.Link()[:len(code.Link())-1] + string(b64Alphabet[strings.IndexByte(b64Alphabet, frag[len(frag)-1])|1]), "no"},
		{"not base64url", ComputerLinkBase + "#!" + frag[1:], "no"},
		{"a byte after the map", ComputerLinkBase + "#" + dearpost.B64(append(bytes.Clone(raw), 0)), "no"},
		{"a key hash of 31 bytes", fields(func(m map[string]any) { m["key"] = code.KeyHash[:31] }), "no"},
		{"a secret of 16 bytes", fields(func(m map[string]any) { m["secret"] = code.Secret[:16] }), "no"},
		{"no secret", fields(func(m map[string]any) { delete(m, "secret") }), "no"},
	}
}

func (v *AddComputerVector) buildHandshake(code, other ComputerCode) {
	h := &v.Handshake
	h.EphSeed = vectorSeed("computer eph", xwing.SeedSize)
	_, h.Eph = xwing.DeriveKeyPairPacked(h.EphSeed)
	h.EncapsSeed = vectorSeed("computer encapsulation", xwing.EncapsulationSeedSize)
	ss, enc, err := xwing.Encapsulate(h.Eph, h.EncapsSeed)
	if err != nil {
		panic(err)
	}
	h.SS, h.Enc = ss, enc
	h.M1, h.P2 = addM1(h.Eph), phoneSide()
	h.Name, h.Platform = "Anna’s computer", "windows"
	h.P3 = dearpost.MustMarshal(computerSide{must(dearpost.SigningKeyFromSeed(v.DeviceSeed)).Public(), h.Name, h.Platform})
	k := newAddKeys(code.Secret, h.M1, h.Enc, h.SS, h.P2)
	h.Sig3 = dearpost.MustMarshal(detSign(v.DeviceSeed, computerSigned(k.th3(h.P3))))
	h.fill(code.Secret)

	m1 := func(m map[string]any) []byte { return dearpost.MustMarshal(m) }
	v.M1Refused = []AddRefused{
		{"the m1 of a synchronisation (section 4.4)", M1(h.Eph)},
		{"version 2", m1(map[string]any{"add": uint64(2), "eph": []byte(h.Eph)})},
		{"a short key", m1(map[string]any{"add": uint64(1), "eph": []byte(h.Eph[:1184])})},
		{"no key", m1(map[string]any{"add": uint64(1)})},
	}
	wrong := newAddKeys(other.Secret, h.M1, h.Enc, h.SS, h.P2)
	synced := kdf(append(bytes.Clone(h.SS), code.Secret...), sha(h.M1), "DearPost-sync-v3 handshake")
	v.M2Refused = []AddRefused{
		{"a phone that scanned another code", addM2(h.Enc, wrong.box2(h.P2))},
		{"the labels of section 4.4", addM2(h.Enc, Seal(synced, 1, sha(h.M1, h.Enc), dearpost.MustMarshal(map[string]any{"p": []byte(h.P2)})))},
		{"another m1 in the transcript", addM2(h.Enc, newAddKeys(code.Secret, addM1(vectorSeed("another eph", xwing.PublicKeySize)), h.Enc, h.SS, h.P2).box2(h.P2))},
		{"a short encapsulation", addM2(h.Enc[:1088], h.Box2)},
	}

	strangerSeed := vectorSeed("stranger key", dearpost.SigningSeedSize)
	stranger := must(dearpost.SigningKeyFromSeed(strangerSeed)).Public()
	own := must(dearpost.SigningKeyFromSeed(v.DeviceSeed)).Public()
	third := func(p3, seed []byte) []byte {
		return addM3(k.box3(p3, detSign(seed, computerSigned(k.th3(p3)))))
	}
	side := func(name, platform string) []byte { return dearpost.MustMarshal(computerSide{own, name, platform}) }
	named := func(why, name, platform, shownName, shownPlatform string) AddThird {
		return AddThird{why, third(side(name, platform), v.DeviceSeed), true, shownName, shownPlatform}
	}
	refused := func(why string, m3 []byte) AddThird { return AddThird{Why: why, Message: m3} }
	halves := detSign(v.DeviceSeed, h.Signed3)
	halves.MLDSA65 = detSign(strangerSeed, h.Signed3).MLDSA65
	v.M3 = []AddThird{
		{"the computer", h.M3, true, h.Name, h.Platform},
		named("no name, and a platform this version does not know", "", "plan9", "", ""),
		named("a name with a bidirectional override is not shown", "Anna\u202e", "linux", "", "linux"),
		named("a name with a line break is not shown", "Anna\nDearPost", "macos", "", "macos"),
		named("a name of 65 characters is not shown", strings.Repeat("a", 65), "linux", "", "linux"),
		refused("someone who photographed the code, with their own key", third(dearpost.MustMarshal(computerSide{stranger, h.Name, h.Platform}), strangerSeed)),
		refused("the computer's key, signed by another", third(h.P3, strangerSeed)),
		refused("only one half of the signature is the computer's", addM3(k.box3(h.P3, halves))),
		refused("the computer's signature over another transcript", addM3(k.box3(h.P3, detSign(v.DeviceSeed, computerSigned(sha(h.TH3)))))),
		refused("the signature of section 4.4", addM3(k.box3(h.P3, detSign(v.DeviceSeed, append([]byte("DearPost-sync-v3:initiator"), h.TH3...))))),
		refused("a computer that does not know the secret", addM3(wrong.box3(h.P3, detSign(v.DeviceSeed, h.Signed3)))),
	}
}

// fill computes the outputs of a handshake from its inputs.
func (h *AddHandshake) fill(secret []byte) {
	var sig dearpost.HybridSignature
	if err := dearpost.Unmarshal(h.Sig3, &sig); err != nil {
		return
	}
	k := newAddKeys(secret, h.M1, h.Enc, h.SS, h.P2)
	h.KHS, h.TH, h.Box2 = k.kHS, k.th, k.box2(h.P2)
	h.M2 = addM2(h.Enc, h.Box2)
	h.TH3 = k.th3(h.P3)
	h.Signed3 = computerSigned(h.TH3)
	h.Box3 = k.box3(h.P3, sig)
	h.M3 = addM3(h.Box3)
	h.KC2P, h.KP2C = k.traffic(h.TH3)
}

func (v *AddComputerVector) buildSetup(key *dearpost.SigningKey) {
	s := &v.Setup
	s.RecoveryRoot = vectorSeed("recovery root", dearpost.RecoveryRootSize)
	s.IdentitySeed = must(dearpost.IdentityFromRoot(s.RecoveryRoot)).Seed()
	s.Address = addAddress
	id := []byte(s.IdentitySeed)
	deviceKey := func(label string) dearpost.HybridPublicKey {
		return must(dearpost.SigningKeyFromSeed(vectorSeed("device key "+label, dearpost.SigningSeedSize))).Public()
	}
	phone := detCert(id, addAddress, addID("phone"), deviceKey("phone"), addTime-1000, addTime-1000)
	tablet := detCert(id, addAddress, addID("tablet"), deviceKey("tablet"), addTime-900, addTime-900)
	cert := detCert(id, addAddress, addID("computer"), key.Public(), addTime, addTime)
	rec := func(version uint64, revoked [][]byte, devices ...dearpost.DeviceCertificate) dearpost.AddressRecord {
		if revoked == nil {
			revoked = [][]byte{}
		}
		return detRecord(id, dearpost.AddressRecord{Address: addAddress, Version: version, Devices: devices, Revoked: revoked})
	}
	lost := [][]byte{addID("lost")}
	record := rec(5, lost, phone, tablet)
	setup := DeviceSetup{addAddress, bytes.Clone(s.RecoveryRoot), cert, record}
	enc := func(d DeviceSetup) []byte { return dearpost.MustMarshal(setupMessage{msgSetup, d}) }
	s.Certificate, s.Record, s.Message = dearpost.MustMarshal(cert), dearpost.MustMarshal(record), enc(setup)
	s.Later = dearpost.MustMarshal(map[string]any{"t": "later", "note": "ignored"})
	s.Stored = dearpost.MustMarshal(map[string]any{"t": msgStored})
	s.Added = dearpost.MustMarshal(map[string]any{"t": msgAdded})
	v.sealFrames()

	otherRoot := vectorSeed("another recovery root", dearpost.RecoveryRootSize)
	other := must(dearpost.IdentityFromRoot(otherRoot)).Seed()
	otherCert := detCert(other, addAddress, addID("thief"), deviceKey("thief"), addTime, addTime+8*86400)
	hold := addTime + 8*86400
	taken := detRecord(other, dearpost.AddressRecord{Address: addAddress, Version: 6, Devices: []dearpost.DeviceCertificate{otherCert}, Revoked: [][]byte{},
		Rebind: &dearpost.Rebind{ActiveFrom: hold, Previous: record}})
	// The person's identity came by a rebind that ended before the setup.
	before := detRecord(other, dearpost.AddressRecord{Address: addAddress, Version: 4, Revoked: [][]byte{addID("computer")},
		Devices: []dearpost.DeviceCertificate{detCert(other, addAddress, addID("old"), deviceKey("old"), 1000, 1000)}})
	ended := detRecord(id, dearpost.AddressRecord{Address: addAddress, Version: 5, Devices: []dearpost.DeviceCertificate{phone}, Revoked: [][]byte{},
		Rebind: &dearpost.Rebind{ActiveFrom: addTime - 1000, Previous: before}})
	beforeClean := detRecord(other, dearpost.AddressRecord{Address: addAddress, Version: 4, Revoked: [][]byte{}, Devices: before.Devices})
	endedClean := detRecord(id, dearpost.AddressRecord{Address: addAddress, Version: 5, Devices: []dearpost.DeviceCertificate{phone}, Revoked: [][]byte{},
		Rebind: &dearpost.Rebind{ActiveFrom: addTime - 1000, Previous: beforeClean}})

	with := func(change func(d *DeviceSetup)) []byte {
		d := setup
		change(&d)
		return enc(d)
	}
	certWith := func(address string, device []byte, k dearpost.HybridPublicKey, created, active uint64) []byte {
		return with(func(d *DeviceSetup) { d.Certificate = detCert(id, address, device, k, created, active) })
	}
	extra := map[string]any{"t": msgSetup, "address": setup.Address, "recovery_root": setup.RecoveryRoot, "certificate": cert, "record": record, "later": true}
	lacking := map[string]any{"t": msgSetup, "address": setup.Address, "recovery_root": setup.RecoveryRoot, "certificate": cert}
	unsignedCert := cert
	unsignedCert.Sig = detSign(other, must(dearpost.SignedBytesOf(dearpost.TypeDeviceCertificate, cert)))
	changed := record
	changed.Version++
	v.Setups = []AddSetupCase{
		{"the setup", s.Message, true},
		{"a field of a later version", dearpost.MustMarshal(extra), true},
		{"an address whose rebind ended", with(func(d *DeviceSetup) { d.Record = endedClean }), true},
		{"the root of another identity", with(func(d *DeviceSetup) { d.RecoveryRoot = otherRoot }), false},
		{"a root of 31 bytes", with(func(d *DeviceSetup) { d.RecoveryRoot = d.RecoveryRoot[:31] }), false},
		{"the address in upper case", with(func(d *DeviceSetup) { d.Address = strings.ToUpper(d.Address) }), false},
		{"another address than the record's", with(func(d *DeviceSetup) { d.Address = "olga@example.org" }), false},
		{"a certificate for another address", certWith("olga@example.org", cert.DeviceID, key.Public(), addTime, addTime), false},
		{"the certificate of another device", certWith(addAddress, cert.DeviceID, deviceKey("stranger"), addTime, addTime), false},
		{"a certificate that waits 24 hours", certWith(addAddress, cert.DeviceID, key.Public(), addTime, addTime+86400), false},
		{"a certificate another key signed", with(func(d *DeviceSetup) { d.Certificate = unsignedCert }), false},
		{"a certificate under the id of the phone", certWith(addAddress, phone.DeviceID, key.Public(), addTime, addTime), false},
		{"a certificate under a revoked id", certWith(addAddress, lost[0], key.Public(), addTime, addTime), false},
		{"a certificate under an id of the identity a rebind replaced", with(func(d *DeviceSetup) { d.Record = ended }), false},
		{"a record that lists the computer already", with(func(d *DeviceSetup) { d.Record = rec(6, lost, phone, tablet, cert) }), false},
		{"a record changed after it was signed", with(func(d *DeviceSetup) { d.Record = changed }), false},
		{"a record that rebinds the address, on hold", with(func(d *DeviceSetup) { d.Record = taken }), false},
		{"no record", dearpost.MustMarshal(lacking), false},
		{"a byte after the message", append(bytes.Clone(s.Message), 0), false},
	}

	now := addTime + 1200
	self := detCert(id, addAddress, cert.DeviceID, cert.DeviceKey, cert.Created, now+SelfAddDelay)
	sameID := detCert(id, addAddress, cert.DeviceID, deviceKey("stranger"), addTime, addTime)
	moved := detRecord(id, dearpost.AddressRecord{Address: "anna.b@example.org", Version: 1, Revoked: [][]byte{},
		Devices: []dearpost.DeviceCertificate{detCert(id, "anna.b@example.org", phone.DeviceID, phone.DeviceKey, phone.Created, phone.ActiveFrom)}})
	for _, c := range []struct {
		why string
		r   dearpost.AddressRecord
		now uint64
	}{
		{"the record of the setup", record, now},
		{"the phone added it", rec(6, lost, phone, tablet, cert), now},
		{"another device was revoked meanwhile", rec(7, [][]byte{lost[0], tablet.DeviceID}, phone), now},
		{"another device was added meanwhile", rec(6, lost, phone, tablet, detCert(id, addAddress, addID("mac"), deviceKey("mac"), addTime+5, addTime+5)), now},
		{"the computer added itself and waits", rec(6, lost, phone, tablet, self), now},
		{"the owner removed it", rec(8, [][]byte{lost[0], cert.DeviceID}, phone, tablet), now},
		{"removed, its certificate still listed", rec(7, [][]byte{lost[0], cert.DeviceID}, phone, tablet, cert), now},
		{"its id stands for another device", rec(6, lost, phone, tablet, sameID), now},
		{"a rebind is on hold", taken, now},
		{"the rebind took the address", taken, hold},
		{"the person's own rebind ended", endedClean, now},
		{"its id was a device of the identity before", ended, now},
		{"another address", moved, now},
	} {
		p := AddPlace{Why: c.why, Record: dearpost.MustMarshal(c.r), Now: c.now, Place: PlaceOf(cert, c.r, c.now), NextSigned: HexBytes{}}
		if next, err := nextRecord(c.r, cert, c.now); err == nil {
			p.NextSigned = must(dearpost.SignedBytesOf(dearpost.TypeAddressRecord, next))
		}
		v.Places = append(v.Places, p)
	}
	v.SelfAdded = AddSelfAdded{Now: now, ActiveFrom: self.ActiveFrom, CertificateSigned: must(dearpost.SignedBytesOf(dearpost.TypeDeviceCertificate, self))}
}

func (v *AddComputerVector) sealFrames() {
	s, h := &v.Setup, &v.Handshake
	s.LaterFrame = Seal(h.KP2C, 0, nil, s.Later)
	s.Frame = Seal(h.KP2C, 1, nil, s.Message)
	s.StoredFrame = Seal(h.KC2P, 0, nil, s.Stored)
	s.AddedFrame = Seal(h.KP2C, 2, nil, s.Added)
}

// CheckAddComputer runs both sides over v and returns every difference.
func CheckAddComputer(v *AddComputerVector) []string {
	if v == nil {
		return []string{"add-computer: missing"}
	}
	var bad []string
	say := func(format string, a ...any) { bad = append(bad, "add-computer: "+fmt.Sprintf(format, a...)) }
	eq := func(what string, want, got []byte) {
		if !bytes.Equal(want, got) {
			say("%s differs", what)
		}
	}
	key, err := dearpost.SigningKeyFromSeed(v.DeviceSeed)
	if err != nil {
		return append(bad, err.Error())
	}
	code := ComputerCode{KeyHash: key.Public().Fingerprint(), Secret: v.Secret}
	eq("key_hash", v.KeyHash, code.KeyHash)
	if code.Link() != v.Link {
		say("link differs")
	}
	for _, l := range v.Links {
		got, err := ParseComputerLink(l.Link)
		result := "ok"
		switch {
		case errors.Is(err, ErrAddVersion):
			result = "later"
		case err != nil:
			result = "no"
		case !bytes.Equal(got.KeyHash, code.KeyHash) || !bytes.Equal(got.Secret, code.Secret):
			result = "another code"
		}
		if result != l.Result {
			say("link %q: %s, want %s", l.Why, result, l.Result)
		}
	}
	eq("d", v.D, addDiscovery(code.Secret))
	if code.PhoneServiceName(v.R) != v.ServiceName {
		say("service name differs")
	}
	for _, n := range v.Names {
		if code.IsPhone(n.Name) != n.OK {
			say("name %q: want %v", n.Why, n.OK)
		}
	}

	h := v.Handshake
	again := h
	again.M1, again.P2 = nil, phoneSide()
	computer, m1, err := newComputerSession(code, key, h.Name, h.Platform, bytes.Clone(h.EphSeed))
	if err != nil {
		return append(bad, err.Error())
	}
	again.M1 = m1
	_, again.Eph = xwing.DeriveKeyPairPacked(h.EphSeed)
	again.SS, again.Enc, err = xwing.Encapsulate(again.Eph, h.EncapsSeed)
	if err != nil {
		return append(bad, err.Error())
	}
	again.P3 = dearpost.MustMarshal(computerSide{key.Public(), h.Name, h.Platform})
	again.fill(code.Secret)
	eq("handshake", marshalFile(h), marshalFile(again))
	phone, m2, err := newPhoneSession(code, m1, bytes.Clone(h.EncapsSeed))
	if err != nil {
		return append(bad, err.Error())
	}
	eq("m2", h.M2, m2)
	for _, r := range v.M1Refused {
		if _, _, err := NewPhoneSession(code, r.Message); err == nil {
			say("m1 %q was taken", r.Why)
		}
	}
	for _, r := range v.M2Refused {
		s, _, _ := newComputerSession(code, key, h.Name, h.Platform, bytes.Clone(h.EphSeed))
		if _, err := s.Hello(r.Message); err == nil {
			say("m2 %q was taken", r.Why)
		}
	}
	for _, r := range v.M3 {
		s, _, _ := newPhoneSession(code, m1, bytes.Clone(h.EncapsSeed))
		c, err := s.Computer(r.Message)
		if (err == nil) != r.OK || err == nil && (c.Name != r.Name || c.Platform != r.Platform || !c.Key.Equal(key.Public())) {
			say("m3 %q: %v %v", r.Why, c, err)
		}
	}

	// A run with a fresh signature, then the recorded frames.
	m3, err := computer.Hello(m2)
	if err != nil {
		return append(bad, "add-computer: m2: "+err.Error())
	}
	if s, _, _ := newPhoneSession(code, m1, bytes.Clone(h.EncapsSeed)); s != nil {
		if _, err := s.Computer(m3); err != nil {
			say("a fresh m3: %v", err)
		}
	}
	if _, err := phone.Computer(h.M3); err != nil {
		return append(bad, "add-computer: m3: "+err.Error())
	}
	s := v.Setup
	identity, err := dearpost.IdentityFromRoot(s.RecoveryRoot)
	if err != nil {
		return append(bad, err.Error())
	}
	eq("identity_seed", s.IdentitySeed, identity.Seed())
	computer.ch = addChannel{send: bytes.Clone(h.KC2P), receive: bytes.Clone(h.KP2C)}
	if d, err := computer.Setup(s.LaterFrame); d != nil || err != nil {
		say("a message of a later version: %v", err)
	}
	d, err := computer.Setup(s.Frame)
	if err != nil {
		return append(bad, "add-computer: setup: "+err.Error())
	}
	eq("setup", s.Message, dearpost.MustMarshal(setupMessage{msgSetup, *d}))
	eq("certificate", s.Certificate, dearpost.MustMarshal(d.Certificate))
	eq("record", s.Record, dearpost.MustMarshal(d.Record))
	phone.ch.sent++ // the message of a later version went first
	frame, err := phone.Setup(*d)
	if err != nil {
		return append(bad, "add-computer: the phone's setup: "+err.Error())
	}
	eq("setup frame", s.Frame, frame)
	stored, _ := computer.Stored()
	eq("stored frame", s.StoredFrame, stored)
	if ok, err := phone.Stored(stored); !ok || err != nil {
		say("stored: %v", err)
	}
	added, _ := phone.Added()
	eq("added frame", s.AddedFrame, added)
	if ok, err := computer.Added(added); !ok || err != nil {
		say("added: %v", err)
	}
	for _, c := range v.Setups {
		if _, err := decodeSetup(c.Message, key.Public()); (err == nil) != c.OK {
			say("setup %q: %v", c.Why, err)
		}
	}
	for _, p := range v.Places {
		var r dearpost.AddressRecord
		if err := dearpost.Unmarshal(p.Record, &r); err != nil {
			say("record %q: %v", p.Why, err)
			continue
		}
		if err := r.Verify(); err != nil {
			say("record %q: %v", p.Why, err)
		}
		if got := PlaceOf(d.Certificate, r, p.Now); got != p.Place {
			say("record %q: %s, want %s", p.Why, got, p.Place)
		}
		next, err := NextRecord(r, d.Certificate, identity, p.Now)
		if (err == nil) != (len(p.NextSigned) > 0) {
			say("next after %q: %v", p.Why, err)
		} else if err == nil {
			eq("next after "+p.Why, p.NextSigned, must(dearpost.SignedBytesOf(dearpost.TypeAddressRecord, next)))
			if err := errors.Join(next.Verify(), r.CheckNext(next)); err != nil {
				say("next after %q: %v", p.Why, err)
			}
		}
	}
	self, err := SelfAdded(d.Certificate, identity, v.SelfAdded.Now)
	if err != nil || self.ActiveFrom != v.SelfAdded.ActiveFrom {
		say("self_added: %d %v", self.ActiveFrom, err)
	} else {
		eq("self_added", v.SelfAdded.CertificateSigned, must(dearpost.SignedBytesOf(dearpost.TypeDeviceCertificate, self)))
	}
	return bad
}
