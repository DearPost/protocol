package dearpost

import (
	"errors"
	"sync"
	"time"
)

// Device holds the private state of one installation: identity key (shared
// by all devices of a person), device key, and private prekeys.
type Device struct {
	Address  string
	Identity *SigningKey
	Key      *SigningKey
	ID       []byte
	Cert     DeviceCertificate
	// Left are the addresses the person left, newest first (section 6.8).
	// Envelopes sealed for them before the change still open.
	Left []string

	mu         sync.Mutex
	nextPrekey uint64
	prekeys    map[uint64][]byte // prekey id -> seed
	lastResort map[uint64]bool   // ids of last-resort prekeys, never deleted on use
	stock      stock             // what the device knows about its prekeys at the post office (stock.go)
}

// NewDevice creates a device for an identity. If identity is nil, a new
// identity is created (the first device of a person).
func NewDevice(address string, identity *SigningKey, now time.Time) (*Device, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		if identity, err = NewSigningKey(); err != nil {
			return nil, err
		}
	}
	key, err := NewSigningKey()
	if err != nil {
		return nil, err
	}
	d := &Device{Address: addr, Identity: identity, Key: key, ID: RandomBytes(DeviceIDSize), prekeys: map[uint64][]byte{}, lastResort: map[uint64]bool{}, nextPrekey: 1}
	d.Cert = DeviceCertificate{
		V:          Version,
		Address:    addr,
		DeviceID:   d.ID,
		DeviceKey:  key.Public(),
		Created:    uint64(now.Unix()),
		ActiveFrom: uint64(now.Unix()),
	}
	if err := d.Cert.Sign(identity); err != nil {
		return nil, err
	}
	return d, nil
}

// NewRecord builds and signs an address record with the given devices.
func NewRecord(identity *SigningKey, address string, version uint64, devices []DeviceCertificate, revoked [][]byte) (AddressRecord, error) {
	r := AddressRecord{Address: address, Version: version, Devices: devices, Revoked: revoked}
	err := r.Sign(identity)
	return r, err
}

// MakePrekeys creates n one-time prekeys and, if lastResort is true, a new
// last-resort prekey valid for LastResortLifetime. Private seeds stay in the
// device. It makes nothing if the ids would pass MaxPrekeyID.
func (d *Device) MakePrekeys(n int, lastResort bool, now time.Time) ([]Prekey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	count := uint64(max(n, 0))
	if lastResort {
		count++
	}
	if count > 0 && d.nextPrekey+count-1 > MaxPrekeyID {
		return nil, ErrPrekeyIDsUsedUp
	}
	var out []Prekey
	mk := func(kind string, expires uint64) error {
		pair, err := NewPrekeyPair()
		if err != nil {
			return err
		}
		id := d.nextPrekey
		d.nextPrekey++
		p := Prekey{DeviceID: d.ID, PrekeyID: id, Kind: kind, Public: pair.Public, Expires: expires}
		if err := p.Sign(d.Key); err != nil {
			return err
		}
		d.prekeys[id] = pair.Seed
		d.stock.made(p)
		out = append(out, p)
		if kind == PrekeyLastResort {
			// Previous last-resort seeds stay so that envelopes still in
			// flight can be opened. PrunePrekeys removes old ones.
			d.lastResort[id] = true
		}
		return nil
	}
	for i := 0; i < n; i++ {
		if err := mk(PrekeyOneTime, 0); err != nil {
			return nil, err
		}
	}
	if lastResort {
		if err := mk(PrekeyLastResort, uint64(now.Add(LastResortLifetime).Unix())); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Open decrypts an envelope and deletes the one-time prekey it used, so the
// envelope can never be opened again (forward secrecy).
func (d *Device) Open(env Envelope) (SignedLetter, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	opened, err := Open(env, d.ownAddress(env.To), d.ID, func(id uint64) ([]byte, bool) {
		s, ok := d.prekeys[id]
		return s, ok
	})
	if err != nil {
		var bad *ContentError
		if errors.As(err, &bad) {
			d.used(bad.PrekeyID)
		}
		return SignedLetter{}, err
	}
	d.used(opened.PrekeyID)
	return opened.Signed, nil
}

// used deletes the private part of a one-time prekey that opened a content
// key. A last-resort prekey stays until PrunePrekeys.
func (d *Device) used(id uint64) {
	if !d.lastResort[id] {
		delete(d.prekeys, id)
		d.stock.opened(id)
	}
}

// OpenOldEmail decrypts an old email envelope, checks that officeKey (the
// domain key of the device's own post office) signed it, and deletes the
// one-time prekey it used.
func (d *Device) OpenOldEmail(env Envelope, officeKey HybridPublicKey) (OldEmail, error) {
	return d.OpenOldEmailWith(env, func(m OldEmail) ([]HybridPublicKey, error) {
		if m.WrittenTo != "" {
			return nil, errors.New("dearpost: forwarded role mail")
		}
		return []HybridPublicKey{officeKey}, nil
	})
}

// OpenOldEmailWith decrypts an old email envelope and verifies it with the
// keys that keys returns for it (OpenOldEmailWith), which may be forwarded
// role mail (section 12.10). keys must not call the device.
func (d *Device) OpenOldEmailWith(env Envelope, keys OldEmailKeys) (OldEmail, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	opened, err := OpenOldEmailWith(env, d.ownAddress(env.To), d.ID, func(id uint64) ([]byte, bool) {
		s, ok := d.prekeys[id]
		return s, ok
	}, keys)
	if err != nil {
		return OldEmail{}, err
	}
	d.used(opened.PrekeyID)
	return opened.Mail, nil
}

// PrekeyCount returns how many private prekeys the device still holds.
func (d *Device) PrekeyCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.prekeys)
}

// ErrNoDevice is returned when a device is missing from a record.
var ErrNoDevice = errors.New("dearpost: device not in record")
