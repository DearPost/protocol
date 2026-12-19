package dearpost

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

// What a new version of an address record may do to the devices of the
// version before (PROTOCOL.md, section 6.4). A device id stands for one
// device for ever: its certificate keeps its device key and created, and an
// id that left the record stays in "revoked". Without this rule whoever
// holds the identity key could give the id of an active device to a key of
// their own, and skip the 24 hours a new device waits.

// DeviceRef is what a client remembers of a device id of an address, so
// that it sees when a later record gives the id to another device.
type DeviceRef struct {
	DeviceID []byte `cbor:"device_id"`
	// Key is the SHA-256 of the certificate's device key and created. It is
	// absent for a revoked device whose certificate the record no longer
	// lists.
	Key     []byte `cbor:"key,omitempty"`
	Revoked bool   `cbor:"revoked,omitempty"`
}

func (c DeviceCertificate) ref() []byte {
	h := sha256.Sum256(MustMarshal(struct {
		DeviceKey HybridPublicKey `cbor:"device_key"`
		Created   uint64          `cbor:"created"`
	}{c.DeviceKey, c.Created}))
	return h[:]
}

// DeviceRefs returns what to remember of the devices of a record.
func (r AddressRecord) DeviceRefs() []DeviceRef {
	refs := make([]DeviceRef, 0, len(r.Devices)+len(r.Revoked))
	for _, d := range r.Devices {
		refs = append(refs, DeviceRef{DeviceID: bytes.Clone(d.DeviceID), Key: d.ref(), Revoked: r.IsRevoked(d.DeviceID)})
	}
	for _, id := range r.Revoked {
		if _, ok := r.Device(id); !ok {
			refs = append(refs, DeviceRef{DeviceID: bytes.Clone(id), Revoked: true})
		}
	}
	return refs
}

// ChangedDevices returns the device ids of refs, taken from another record
// of the same identity key, under which r lists another device: another
// device key, or another created. No record may do that, whichever of the
// two is the later one.
func (r AddressRecord) ChangedDevices(refs []DeviceRef) [][]byte {
	var out [][]byte
	for _, f := range refs {
		if d, ok := r.Device(f.DeviceID); ok && f.Key != nil && !bytes.Equal(d.ref(), f.Key) {
			out = append(out, f.DeviceID)
		}
	}
	return out
}

// LostDevices returns the device ids of refs, taken from an earlier record
// of the same identity key, that r lost: a device that left "devices"
// without entering "revoked", and a revoked one that is no longer revoked
// or got a new certificate. An id lost this way could come back under
// another key.
func (r AddressRecord) LostDevices(refs []DeviceRef) [][]byte {
	var out [][]byte
	for _, f := range refs {
		_, listed := r.Device(f.DeviceID)
		revoked := r.IsRevoked(f.DeviceID)
		if !listed && !revoked || f.Revoked && !revoked || f.Key == nil && listed {
			out = append(out, f.DeviceID)
		}
	}
	return out
}

// Errors of CheckNext and CheckAddsItself.
var (
	ErrDeviceChanged = errors.New("dearpost: a device_id keeps its device key, its created and an active_from no later than before")
	ErrDeviceLost    = errors.New("dearpost: a device that leaves the record stays in revoked, and never comes back")
	ErrAddsItself    = errors.New("dearpost: a device that adds itself changes nothing else")
)

// CheckNext checks that next may follow r under the same identity key
// (section 6.4), whoever uploads it:
//
//   - a device listed in both has the same certificate, but for its
//     signature and an active_from that moved to an earlier time, as when
//     the person confirms a waiting device;
//   - a device that is no longer listed is revoked, and a revoked one stays
//     revoked;
//   - a new device_id was never one of the address, the identity that a
//     rebind replaced included.
//
// Who may move active_from is for the post office to check: only a device
// that is active itself.
func (r AddressRecord) CheckNext(next AddressRecord) error {
	refs := r.DeviceRefs()
	if len(next.ChangedDevices(refs)) > 0 {
		return ErrDeviceChanged
	}
	if len(next.LostDevices(refs)) > 0 {
		return ErrDeviceLost
	}
	for _, d := range next.Devices {
		old, ok := r.Device(d.DeviceID)
		switch {
		case ok && (d.V != old.V || d.ActiveFrom > old.ActiveFrom):
			return ErrDeviceChanged
		case !ok && r.usedDevice(d.DeviceID):
			return ErrDeviceLost
		}
	}
	return nil
}

// usedDevice reports whether an id stands for a device in r or in a record
// a rebind in it replaced.
func (r AddressRecord) usedDevice(id []byte) bool {
	for x := &r; ; x = &x.Rebind.Previous {
		if _, ok := x.Device(id); ok || x.IsRevoked(id) {
			return true
		}
		if x.Rebind == nil {
			return false
		}
	}
}

// CheckAddsItself checks that next only adds the device id to r (section
// 6.5): every certificate of r and its "revoked" stay byte for byte the
// same.
func (r AddressRecord) CheckAddsItself(next AddressRecord, id []byte) error {
	if err := r.CheckNext(next); err != nil {
		return err
	}
	if _, ok := next.Device(id); !ok || r.usedDevice(id) || next.IsRevoked(id) || len(next.Devices) != len(r.Devices)+1 || !r.sameRevoked(next) {
		return ErrAddsItself
	}
	for _, old := range r.Devices {
		if d, ok := next.Device(old.DeviceID); !ok || !bytes.Equal(MustMarshal(d), MustMarshal(old)) {
			return ErrAddsItself
		}
	}
	return nil
}

// SameDevices reports whether two records hold the same certificates and
// the same revocations, byte for byte and in the same order: what a cancel
// of a rebind restores (section 6.7).
func (r AddressRecord) SameDevices(o AddressRecord) bool {
	return bytes.Equal(MustMarshal(r.Devices), MustMarshal(o.Devices)) && r.sameRevoked(o)
}

func (r AddressRecord) sameRevoked(o AddressRecord) bool {
	if len(r.Revoked) != len(o.Revoked) {
		return false
	}
	for i := range r.Revoked {
		if !bytes.Equal(r.Revoked[i], o.Revoked[i]) {
			return false
		}
	}
	return true
}

// TakesUsedDevice reports whether a record that rebinds an address gives
// its new device an id of the identity it replaces (section 6.7).
func (r AddressRecord) TakesUsedDevice() bool {
	if r.Rebind == nil {
		return false
	}
	for _, d := range r.Devices {
		if r.Rebind.Previous.usedDevice(d.DeviceID) {
			return true
		}
	}
	return false
}
