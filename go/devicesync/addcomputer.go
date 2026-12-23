package devicesync

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/cloudflare/circl/kem/xwing"
)

// Adding a computer from the phone (SYNC.md section 4.8): the code the
// computer shows, the service name of the phone, the handshake and the
// messages after it. No I/O: the caller carries whole frames.

// AddVersion is the version of the code and of the handshake.
const AddVersion = 1

// ComputerLinkBase is the prefix of the link in the QR code of a computer.
const ComputerLinkBase = "https://dearpost.app/computer"

// Sizes and limits of section 4.8.
const (
	AddSecretSize = 32
	// MaxSetupFrame bounds the frame that carries the setup; every other
	// frame is at most MaxAddFrame.
	MaxSetupFrame = 1 << 20
	MaxAddFrame   = 64 << 10
	maxFragment   = 1024
)

// Errors of section 4.8. After any of them the session is over: the
// caller closes the connection.
var (
	ErrNotComputerLink = errors.New("devicesync: not the code of a computer")
	ErrAddVersion      = errors.New("devicesync: made by a later version of the app")
	ErrAddMalformed    = errors.New("devicesync: malformed message")
	ErrAddNoSecret     = errors.New("devicesync: the other side did not see the code")
	ErrAddWrongKey     = errors.New("devicesync: not the computer that showed the code")
	ErrAddBadSetup     = errors.New("devicesync: the setup does not hold together")
	ErrAddOrder        = errors.New("devicesync: not expected now, or the session is over")
)

// ComputerCode is what the QR code of a computer says.
type ComputerCode struct {
	// KeyHash is the fingerprint of the computer's device key.
	KeyHash []byte
	// Secret is the one-time secret S.
	Secret []byte
}

type computerCodeFields struct {
	V      uint64 `cbor:"v"`
	Key    []byte `cbor:"key"`
	Secret []byte `cbor:"secret"`
}

// Link is the link the QR code holds.
func (c ComputerCode) Link() string {
	return ComputerLinkBase + "#" + dearpost.B64(dearpost.MustMarshal(computerCodeFields{AddVersion, c.KeyHash, c.Secret}))
}

// ParseComputerLink reads the link of a computer's QR code. It returns
// ErrNotComputerLink for any other link, an invitation included, and
// ErrAddVersion for a code of a later version.
func ParseComputerLink(link string) (ComputerCode, error) {
	const origin, path = "https://dearpost.app", "/computer"
	base, frag, ok := strings.Cut(link, "#")
	base, _, _ = strings.Cut(base, "?")
	if !ok || len(frag) > maxFragment || len(base) < len(origin) || !strings.EqualFold(base[:len(origin)], origin) ||
		strings.TrimSuffix(base[len(origin):], "/") != path {
		return ComputerCode{}, ErrNotComputerLink
	}
	raw, err := dearpost.FromB64(frag)
	// Written back, so that padding and stray bits are refused.
	if err != nil || dearpost.B64(raw) != frag || dearpost.CheckDeterministic(raw) != nil {
		return ComputerCode{}, ErrNotComputerLink
	}
	var v struct {
		V uint64 `cbor:"v"`
	}
	if err := dearpost.Unmarshal(raw, &v); err != nil || v.V == 0 {
		return ComputerCode{}, ErrNotComputerLink
	}
	if v.V != AddVersion {
		return ComputerCode{}, ErrAddVersion
	}
	var f computerCodeFields
	if err := dearpost.Unmarshal(raw, &f); err != nil || len(f.Key) != 32 || len(f.Secret) != AddSecretSize {
		return ComputerCode{}, ErrNotComputerLink
	}
	return ComputerCode{KeyHash: f.Key, Secret: f.Secret}, nil
}

// addDiscovery is the key of the phone's service names.
func addDiscovery(secret []byte) []byte { return kdf(secret, nil, "DearPost-add-v1 discovery") }

// PhoneServiceName is the DNS-SD service name of the phone for the 6
// random bytes r.
func (c ComputerCode) PhoneServiceName(r []byte) string {
	t := mac(addDiscovery(c.Secret), []byte("DearPost-add-v1 service"), r)[:6]
	return "dc" + hex.EncodeToString(r) + hex.EncodeToString(t)
}

// IsPhone tells whether name is the service name of a phone that scanned
// this code.
func (c ComputerCode) IsPhone(name string) bool {
	if len(name) != 26 || !strings.HasPrefix(name, "dc") || name != strings.ToLower(name) {
		return false
	}
	b, err := hex.DecodeString(name[2:])
	return err == nil && hmac.Equal([]byte(name), []byte(c.PhoneServiceName(b[:6])))
}

// openBox opens AES-256-GCM with the nonce of Seal.
func openBox(key []byte, counter uint64, aad, box []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return g.Open(nil, nonce[:], box, aad)
}

// addKeys are the keys and hashes of one handshake.
type addKeys struct {
	ikm, m1, enc, kHS, th []byte
}

func newAddKeys(secret, m1, enc, ss, p2 []byte) *addKeys {
	k := &addKeys{ikm: append(bytes.Clone(ss), secret...), m1: m1, enc: enc}
	k.kHS = kdf(k.ikm, sha(m1), "DearPost-add-v1 handshake")
	k.th = sha(m1, enc, p2)
	return k
}

func (k *addKeys) box2(p2 []byte) []byte {
	return Seal(k.kHS, 1, sha(k.m1, k.enc), dearpost.MustMarshal(map[string]any{"p": p2}))
}

func (k *addKeys) box3(p3 []byte, sig dearpost.HybridSignature) []byte {
	return Seal(k.kHS, 2, k.th, dearpost.MustMarshal(map[string]any{"p": p3, "sig": sig}))
}

func (k *addKeys) th3(p3 []byte) []byte { return sha(k.th, p3) }

// computerSigned is what the computer signs with its device key.
func computerSigned(th3 []byte) []byte { return append([]byte("DearPost-add-v1:computer"), th3...) }

func (k *addKeys) traffic(th3 []byte) (c2p, p2c []byte) {
	return kdf(k.ikm, th3, "DearPost-add-v1 c2p"), kdf(k.ikm, th3, "DearPost-add-v1 p2c")
}

func (k *addKeys) wipe() {
	clear(k.ikm)
	clear(k.kHS)
}

func addM1(eph []byte) []byte {
	return dearpost.MustMarshal(map[string]any{"add": uint64(AddVersion), "eph": eph})
}
func addM2(enc, box []byte) []byte {
	return dearpost.MustMarshal(map[string]any{"enc": enc, "box": box})
}
func addM3(box []byte) []byte { return dearpost.MustMarshal(map[string]any{"box": box}) }

// phoneSide is P2: the phone says nothing about itself before it knows
// the computer.
func phoneSide() []byte { return dearpost.MustMarshal(map[string]any{}) }

type computerSide struct {
	Key      dearpost.HybridPublicKey `cbor:"key"`
	Name     string                   `cbor:"name"`
	Platform string                   `cbor:"platform"`
}

func decodeAdd(data []byte, dst any) error {
	if err := dearpost.CheckDeterministic(data); err != nil {
		return fmt.Errorf("%w: %v", ErrAddMalformed, err)
	}
	if err := dearpost.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("%w: %v", ErrAddMalformed, err)
	}
	return nil
}

// addChannel carries the messages after the handshake.
type addChannel struct {
	send, receive []byte
	sent, got     uint64
}

func (c *addChannel) seal(msg any) []byte {
	f := Seal(c.send, c.sent, nil, dearpost.MustMarshal(msg))
	c.sent++
	return f
}

// open opens the next frame and returns its message if it has type want,
// and nil for a type this version does not know.
func (c *addChannel) open(frame []byte, want string, limit int) ([]byte, error) {
	if len(frame) > limit {
		return nil, ErrAddMalformed
	}
	b, err := openBox(c.receive, c.got, nil, frame)
	if err != nil {
		return nil, ErrAddMalformed
	}
	c.got++
	var t struct {
		T string `cbor:"t"`
	}
	if err := decodeAdd(b, &t); err != nil {
		return nil, err
	}
	switch t.T {
	case want:
		return b, nil
	case "":
		return nil, ErrAddMalformed
	case msgSetup, msgStored, msgAdded:
		return nil, ErrAddOrder
	}
	return nil, nil
}

const (
	msgSetup  = "setup"
	msgStored = "stored"
	msgAdded  = "added"
)

// DeviceSetup is what the phone gives the computer.
type DeviceSetup struct {
	Address      string                     `cbor:"address"`
	RecoveryRoot []byte                     `cbor:"recovery_root"`
	Certificate  dearpost.DeviceCertificate `cbor:"certificate"`
	Record       dearpost.AddressRecord     `cbor:"record"`
}

type setupMessage struct {
	T string `cbor:"t"`
	DeviceSetup
}

// Check checks a setup for the computer with the device key given
// (section 4.8, step 6). The phone checks it too before it sends it.
func (s DeviceSetup) Check(computer dearpost.HybridPublicKey) error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrAddBadSetup, what) }
	c, r := s.Certificate, s.Record
	if a, err := dearpost.NormalizeAddress(s.Address); err != nil || a != s.Address {
		return bad("address")
	}
	identity, err := dearpost.IdentityFromRoot(s.RecoveryRoot)
	if err != nil {
		return bad("recovery root")
	}
	switch {
	case r.Address != s.Address || c.Address != s.Address:
		return bad("another address")
	case !r.IdentityKey.Equal(identity.Public()) || !c.IdentityKey.Equal(identity.Public()):
		return bad("the root is not that of the address")
	case c.V != dearpost.Version:
		return bad("certificate version")
	case !c.DeviceKey.Equal(computer):
		return bad("certificate of another device")
	case c.Created == 0 || c.ActiveFrom != c.Created:
		return bad("certificate not active at once")
	}
	if err := c.Verify(); err != nil {
		return bad(err.Error())
	}
	if err := r.Verify(); err != nil {
		return bad(err.Error())
	}
	if p := PlaceOf(c, r, c.Created); p != PlaceAbsent {
		return bad("the record says " + string(p))
	}
	return nil
}

// Place is where a computer stands in an address record.
type Place string

const (
	// PlaceAdded: listed and active at least as early as its setup says.
	PlaceAdded Place = "added"
	// PlaceWaiting: it added itself and waits for its 24 hours.
	PlaceWaiting Place = "waiting"
	// PlaceAbsent: not in the record.
	PlaceAbsent Place = "absent"
	// PlaceRevoked: the owner removed it. It forgets the address.
	PlaceRevoked Place = "revoked"
	// PlaceOnHold: a rebind is on hold; nobody can change the record.
	PlaceOnHold Place = "on-hold"
	// PlaceVoid: another address, another identity, or its id stands for
	// another device. The certificate is good for nothing.
	PlaceVoid Place = "void"
)

// PlaceOf tells where the device of cert, the certificate of a setup,
// stands in a verified record at now (Unix seconds).
func PlaceOf(cert dearpost.DeviceCertificate, r dearpost.AddressRecord, now uint64) Place {
	if r.Address != cert.Address {
		return PlaceVoid
	}
	held := r.Rebind != nil && now < r.Rebind.ActiveFrom
	if !r.IdentityKey.Equal(cert.IdentityKey) {
		if held && r.Rebind.Previous.IdentityKey.Equal(cert.IdentityKey) {
			return PlaceOnHold
		}
		return PlaceVoid
	}
	if held {
		return PlaceOnHold
	}
	if r.IsRevoked(cert.DeviceID) {
		return PlaceRevoked
	}
	if d, ok := r.Device(cert.DeviceID); ok {
		switch {
		case !d.DeviceKey.Equal(cert.DeviceKey) || d.Created != cert.Created || d.V != cert.V:
			return PlaceVoid
		case d.ActiveFrom <= cert.ActiveFrom:
			return PlaceAdded
		}
		return PlaceWaiting
	}
	for b := r.Rebind; b != nil; b = b.Previous.Rebind {
		if _, ok := b.Previous.Device(cert.DeviceID); ok || b.Previous.IsRevoked(cert.DeviceID) {
			return PlaceVoid
		}
	}
	return PlaceAbsent
}

// NextRecord is the version after current that lists cert, signed by the
// identity key: the phone's upload, with the certificate of the setup, and
// the computer's when it adds itself, with that of SelfAdded. A waiting
// entry of the same device is replaced, which confirms it. It fails with
// ErrAddBadSetup if PlaceOf(cert, current, now) is neither PlaceAbsent nor
// PlaceWaiting.
func NextRecord(current dearpost.AddressRecord, cert dearpost.DeviceCertificate, identity *dearpost.SigningKey, now uint64) (dearpost.AddressRecord, error) {
	next, err := nextRecord(current, cert, now)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	err = next.Sign(identity)
	return next, err
}

func nextRecord(current dearpost.AddressRecord, cert dearpost.DeviceCertificate, now uint64) (dearpost.AddressRecord, error) {
	next := dearpost.AddressRecord{Address: current.Address, Version: current.Version + 1, IdentityKey: current.IdentityKey, Revoked: current.Revoked}
	switch p := PlaceOf(cert, current, now); p {
	case PlaceAbsent:
		next.Devices = append(append([]dearpost.DeviceCertificate{}, current.Devices...), cert)
	case PlaceWaiting:
		for _, d := range current.Devices {
			if bytes.Equal(d.DeviceID, cert.DeviceID) {
				d = cert
			}
			next.Devices = append(next.Devices, d)
		}
	default:
		return next, fmt.Errorf("%w: the record says %s", ErrAddBadSetup, p)
	}
	return next, nil
}

// SelfAddDelay is how far ahead active_from is when a computer adds
// itself: the 24 hours of PROTOCOL.md 6.5 and 10 minutes for clocks.
const SelfAddDelay = 24*3600 + 600

// NewCertificate makes the certificate of the computer with device key
// computer for a setup: a new id, active at now, by the post office's clock.
func NewCertificate(current dearpost.AddressRecord, computer dearpost.HybridPublicKey, identity *dearpost.SigningKey, now uint64) (dearpost.DeviceCertificate, error) {
	c := dearpost.DeviceCertificate{V: dearpost.Version, Address: current.Address, DeviceKey: computer, Created: now, ActiveFrom: now, IdentityKey: identity.Public()}
	c.DeviceID = make([]byte, dearpost.DeviceIDSize)
	if _, err := rand.Read(c.DeviceID); err != nil {
		return c, err
	}
	if p := PlaceOf(c, current, now); p != PlaceAbsent {
		return c, fmt.Errorf("%w: the record says %s", ErrAddBadSetup, p)
	}
	err := c.Sign(identity)
	return c, err
}

// SelfAdded is the certificate with which a computer adds itself when the
// phone did not: that of the setup, the same id, key and created, but
// active only SelfAddDelay after now.
func SelfAdded(cert dearpost.DeviceCertificate, identity *dearpost.SigningKey, now uint64) (dearpost.DeviceCertificate, error) {
	cert.ActiveFrom = now + SelfAddDelay
	err := cert.Sign(identity)
	return cert, err
}

// ComputerSession is the computer's side of a connection to the phone.
// The methods are called in the order they are listed; any error ends the
// session.
type ComputerSession struct {
	code     ComputerCode
	key      *dearpost.SigningKey
	name     string
	platform string
	eph      []byte // seed
	m1       []byte
	step     int
	ch       addChannel
}

// NewComputerCode makes the code for a device key made for it.
func NewComputerCode(key *dearpost.SigningKey) (ComputerCode, error) {
	s := make([]byte, AddSecretSize)
	if _, err := rand.Read(s); err != nil {
		return ComputerCode{}, err
	}
	return ComputerCode{KeyHash: key.Public().Fingerprint(), Secret: s}, nil
}

// NewComputerSession starts a handshake and returns m1.
func NewComputerSession(code ComputerCode, key *dearpost.SigningKey, name, platform string) (*ComputerSession, []byte, error) {
	seed := make([]byte, xwing.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	return newComputerSession(code, key, name, platform, seed)
}

func newComputerSession(code ComputerCode, key *dearpost.SigningKey, name, platform string, seed []byte) (*ComputerSession, []byte, error) {
	if !hmac.Equal(code.KeyHash, key.Public().Fingerprint()) {
		return nil, nil, ErrAddWrongKey
	}
	_, eph := xwing.DeriveKeyPairPacked(seed)
	s := &ComputerSession{code: code, key: key, name: name, platform: platform, eph: seed, m1: addM1(eph), step: 1}
	return s, s.m1, nil
}

// Hello takes m2 and returns m3. An error before it returns does not use
// up the code; after it, the code is used.
func (s *ComputerSession) Hello(m2 []byte) ([]byte, error) {
	if s.step != 1 {
		return nil, s.fail(ErrAddOrder)
	}
	var m struct {
		Enc []byte `cbor:"enc"`
		Box []byte `cbor:"box"`
	}
	if len(m2) > MaxAddFrame {
		return nil, s.fail(ErrAddMalformed)
	}
	if err := decodeAdd(m2, &m); err != nil {
		return nil, s.fail(err)
	}
	if len(m.Enc) != xwing.CiphertextSize {
		return nil, s.fail(ErrAddMalformed)
	}
	sk, _ := xwing.DeriveKeyPairPacked(s.eph)
	ss := xwing.Decapsulate(m.Enc, sk)
	defer clear(ss)
	// k_hs does not depend on P2, which is in the box it opens.
	k := newAddKeys(s.code.Secret, s.m1, m.Enc, ss, nil)
	defer k.wipe()
	inner, err := openBox(k.kHS, 1, sha(s.m1, m.Enc), m.Box)
	if err != nil {
		return nil, s.fail(ErrAddNoSecret)
	}
	var p struct {
		P []byte `cbor:"p"`
	}
	if err := decodeAdd(inner, &p); err != nil {
		return nil, s.fail(err)
	}
	var phone struct{}
	if err := decodeAdd(p.P, &phone); err != nil {
		return nil, s.fail(err)
	}
	k.th = sha(s.m1, m.Enc, p.P)
	p3 := dearpost.MustMarshal(computerSide{s.key.Public(), s.name, s.platform})
	th3 := k.th3(p3)
	sig, err := s.key.SignRaw(computerSigned(th3))
	if err != nil {
		return nil, s.fail(err)
	}
	s.ch.send, s.ch.receive = k.traffic(th3)
	s.step = 2
	return addM3(k.box3(p3, sig)), nil
}

// Setup takes the next frame while the computer waits for the setup. It
// returns nil for a message of a later version, which is ignored. The
// setup is checked; the caller refuses one for an address it already has,
// stores it durably, and only then calls Stored.
func (s *ComputerSession) Setup(frame []byte) (*DeviceSetup, error) {
	if s.step != 2 {
		return nil, s.fail(ErrAddOrder)
	}
	b, err := s.ch.open(frame, msgSetup, MaxSetupFrame)
	if err != nil {
		return nil, s.fail(err)
	}
	if b == nil {
		return nil, nil
	}
	d, err := decodeSetup(b, s.key.Public())
	if err != nil {
		return nil, s.fail(err)
	}
	s.step = 3
	return d, nil
}

func decodeSetup(b []byte, computer dearpost.HybridPublicKey) (*DeviceSetup, error) {
	var m setupMessage
	if err := decodeAdd(b, &m); err != nil {
		return nil, err
	}
	if err := m.DeviceSetup.Check(computer); err != nil {
		return nil, err
	}
	return &m.DeviceSetup, nil
}

// Stored returns the frame that says the setup is stored.
func (s *ComputerSession) Stored() ([]byte, error) {
	if s.step != 3 {
		return nil, s.fail(ErrAddOrder)
	}
	s.step = 4
	return s.ch.seal(map[string]any{"t": msgStored}), nil
}

// Added takes the next frame while the computer waits for the phone's
// upload; false for a message of a later version. True is a hint to look
// the address up now, not a proof.
func (s *ComputerSession) Added(frame []byte) (bool, error) {
	if s.step != 4 {
		return false, s.fail(ErrAddOrder)
	}
	b, err := s.ch.open(frame, msgAdded, MaxAddFrame)
	if err != nil {
		return false, s.fail(err)
	}
	if b == nil {
		return false, nil
	}
	s.end()
	return true, nil
}

func (s *ComputerSession) fail(err error) error {
	s.end()
	return err
}

func (s *ComputerSession) end() {
	s.step = 0
	clear(s.eph)
	s.ch.wipe()
}

func (c *addChannel) wipe() {
	clear(c.send)
	clear(c.receive)
}

// Computer is what a computer said about itself. It holds the key whose
// hash the code named; the name and the platform are its own claim.
type Computer struct {
	Key dearpost.HybridPublicKey
	// Name is "" if the computer gave none or one that breaks the rules
	// of PROTOCOL.md 7.1.1.
	Name string
	// Platform is "windows", "linux", "macos", or "" for any other.
	Platform string
}

// PhoneSession is the phone's side of a connection from a computer. The
// methods are called in the order they are listed; any error ends the
// session.
type PhoneSession struct {
	code     ComputerCode
	keys     *addKeys
	computer dearpost.HybridPublicKey
	step     int
	ch       addChannel
}

// NewPhoneSession takes m1 and returns m2.
func NewPhoneSession(code ComputerCode, m1 []byte) (*PhoneSession, []byte, error) {
	seed := make([]byte, xwing.EncapsulationSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	return newPhoneSession(code, m1, seed)
}

func newPhoneSession(code ComputerCode, m1, seed []byte) (*PhoneSession, []byte, error) {
	defer clear(seed)
	if len(m1) > MaxAddFrame {
		return nil, nil, ErrAddMalformed
	}
	var m struct {
		Add uint64 `cbor:"add"`
		Eph []byte `cbor:"eph"`
	}
	if err := decodeAdd(m1, &m); err != nil {
		return nil, nil, err
	}
	if m.Add == 0 {
		return nil, nil, ErrAddMalformed
	}
	if m.Add != AddVersion {
		return nil, nil, ErrAddVersion
	}
	if len(m.Eph) != xwing.PublicKeySize {
		return nil, nil, ErrAddMalformed
	}
	ss, enc, err := xwing.Encapsulate(m.Eph, seed)
	if err != nil {
		return nil, nil, ErrAddMalformed
	}
	defer clear(ss)
	p2 := phoneSide()
	k := newAddKeys(code.Secret, bytes.Clone(m1), enc, ss, p2)
	return &PhoneSession{code: code, keys: k, step: 1}, addM2(enc, k.box2(p2)), nil
}

// Computer takes m3 and returns the computer that showed the code. The
// app then asks the person, and only after their confirmation calls Setup.
func (s *PhoneSession) Computer(m3 []byte) (*Computer, error) {
	if s.step != 1 {
		return nil, s.fail(ErrAddOrder)
	}
	defer s.keys.wipe()
	if len(m3) > MaxAddFrame {
		return nil, s.fail(ErrAddMalformed)
	}
	var m struct {
		Box []byte `cbor:"box"`
	}
	if err := decodeAdd(m3, &m); err != nil {
		return nil, s.fail(err)
	}
	inner, err := openBox(s.keys.kHS, 2, s.keys.th, m.Box)
	if err != nil {
		return nil, s.fail(ErrAddNoSecret)
	}
	var p struct {
		P   []byte                   `cbor:"p"`
		Sig dearpost.HybridSignature `cbor:"sig"`
	}
	if err := decodeAdd(inner, &p); err != nil {
		return nil, s.fail(err)
	}
	var c computerSide
	if err := decodeAdd(p.P, &c); err != nil {
		return nil, s.fail(err)
	}
	th3 := s.keys.th3(p.P)
	if !hmac.Equal(c.Key.Fingerprint(), s.code.KeyHash) || c.Key.VerifyRaw(computerSigned(th3), p.Sig) != nil {
		return nil, s.fail(ErrAddWrongKey)
	}
	s.ch.receive, s.ch.send = s.keys.traffic(th3)
	s.computer = c.Key
	s.step = 2
	out := &Computer{Key: c.Key}
	if dearpost.ValidWriterName(c.Name) {
		out.Name = c.Name
	}
	switch c.Platform {
	case "windows", "linux", "macos":
		out.Platform = c.Platform
	}
	return out, nil
}

// Setup returns the frame with the setup. The phone stores the
// certificate before it sends the frame.
func (s *PhoneSession) Setup(d DeviceSetup) ([]byte, error) {
	if s.step != 2 {
		return nil, s.fail(ErrAddOrder)
	}
	if err := d.Check(s.computer); err != nil {
		return nil, s.fail(err)
	}
	f := s.ch.seal(setupMessage{msgSetup, d})
	if len(f) > MaxSetupFrame {
		return nil, s.fail(ErrAddMalformed)
	}
	s.step = 3
	return f, nil
}

// Stored takes the next frame while the phone waits for the computer to
// store the setup; false for a message of a later version. After true the
// phone uploads the record.
func (s *PhoneSession) Stored(frame []byte) (bool, error) {
	if s.step != 3 {
		return false, s.fail(ErrAddOrder)
	}
	b, err := s.ch.open(frame, msgStored, MaxAddFrame)
	if err != nil {
		return false, s.fail(err)
	}
	if b == nil {
		return false, nil
	}
	s.step = 4
	return true, nil
}

// Added returns the frame that says the post office took the record.
func (s *PhoneSession) Added() ([]byte, error) {
	if s.step != 4 {
		return nil, s.fail(ErrAddOrder)
	}
	f := s.ch.seal(map[string]any{"t": msgAdded})
	s.end()
	return f, nil
}

func (s *PhoneSession) fail(err error) error {
	s.end()
	return err
}

func (s *PhoneSession) end() {
	s.step = 0
	s.keys.wipe()
	s.ch.wipe()
}
