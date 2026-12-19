package dearpost

import (
	"errors"
	"testing"
	"time"
)

// TestCheckNext checks what a new version of an address record may do to
// the devices of the version before (section 6.4).
func TestCheckNext(t *testing.T) {
	const addr = "anna@example.org"
	now := time.Unix(1_800_000_000, 0)
	phone, err := NewDevice(addr, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	id := phone.Identity
	dev := func(activeFrom time.Time) DeviceCertificate {
		d, err := NewDevice(addr, id, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetActiveFrom(uint64(activeFrom.Unix())); err != nil {
			t.Fatal(err)
		}
		return d.Cert
	}
	as := func(c DeviceCertificate, change func(*DeviceCertificate)) DeviceCertificate {
		change(&c)
		if err := c.Sign(id); err != nil {
			t.Fatal(err)
		}
		return c
	}
	rec := func(devices []DeviceCertificate, revoked ...[]byte) AddressRecord {
		r, err := NewRecord(id, addr, 1, devices, revoked)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	p, waiting, gone := phone.Cert, dev(now.Add(24*time.Hour)), dev(now)
	other, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	old := rec([]DeviceCertificate{p, waiting}, gone.DeviceID)
	newer := dev(now)
	confirm := as(waiting, func(c *DeviceCertificate) { c.ActiveFrom = uint64(now.Unix()) })
	otherKey := as(p, func(c *DeviceCertificate) { c.DeviceKey = other.Public() })
	for _, c := range []struct {
		name string
		next AddressRecord
		want error
	}{
		{"the same", rec(old.Devices, old.Revoked...), nil},
		{"signed again", rec([]DeviceCertificate{as(p, func(*DeviceCertificate) {}), waiting}, gone.DeviceID), nil},
		{"a device added", rec([]DeviceCertificate{p, waiting, newer}, gone.DeviceID), nil},
		{"a device confirmed", rec([]DeviceCertificate{p, confirm}, gone.DeviceID), nil},
		{"a device revoked", rec([]DeviceCertificate{p, waiting}, waiting.DeviceID, gone.DeviceID), nil},
		{"a device revoked and left out", rec([]DeviceCertificate{p}, gone.DeviceID, waiting.DeviceID), nil},
		{"a revoked device the old record lacks", rec([]DeviceCertificate{p, waiting, newer}, gone.DeviceID, newer.DeviceID), nil},
		{"another device key", rec([]DeviceCertificate{otherKey, waiting}, gone.DeviceID), ErrDeviceChanged},
		{"another created", rec([]DeviceCertificate{as(p, func(c *DeviceCertificate) { c.Created++ }), waiting}, gone.DeviceID), ErrDeviceChanged},
		{"a later active_from", rec([]DeviceCertificate{p, as(waiting, func(c *DeviceCertificate) { c.ActiveFrom++ })}, gone.DeviceID), ErrDeviceChanged},
		{"a device left out", rec([]DeviceCertificate{p}, gone.DeviceID), ErrDeviceLost},
		{"a revocation left out", rec([]DeviceCertificate{p, waiting}), ErrDeviceLost},
		{"a revoked device back", rec([]DeviceCertificate{p, waiting, gone}), ErrDeviceLost},
		{"a revoked id with a certificate", rec([]DeviceCertificate{p, waiting, gone}, gone.DeviceID), ErrDeviceLost},
	} {
		if err := old.CheckNext(c.next); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		changed := len(c.next.ChangedDevices(old.DeviceRefs())) > 0
		lost := len(c.next.LostDevices(old.DeviceRefs())) > 0
		if c.name != "a later active_from" && (changed != errors.Is(c.want, ErrDeviceChanged) || lost != errors.Is(c.want, ErrDeviceLost)) {
			t.Errorf("%s: a client sees changed %v, lost %v", c.name, changed, lost)
		}
	}

	// A device that adds itself changes nothing else.
	added := rec([]DeviceCertificate{p, waiting, newer}, gone.DeviceID)
	if err := old.CheckAddsItself(added, newer.DeviceID); err != nil {
		t.Errorf("adds itself: %v", err)
	}
	for name, next := range map[string]AddressRecord{
		"nothing":               old,
		"a device confirmed":    rec([]DeviceCertificate{p, confirm, newer}, gone.DeviceID),
		"a device signed again": rec([]DeviceCertificate{as(p, func(*DeviceCertificate) {}), waiting, newer}, gone.DeviceID),
		"a device revoked":      rec([]DeviceCertificate{p, waiting, newer}, gone.DeviceID, p.DeviceID),
		"two devices":           rec([]DeviceCertificate{p, waiting, newer, dev(now)}, gone.DeviceID),
		"itself revoked":        rec([]DeviceCertificate{p, waiting, newer}, newer.DeviceID),
	} {
		if err := old.CheckAddsItself(next, newer.DeviceID); err == nil {
			t.Errorf("a device that adds itself with %s passed", name)
		}
	}

	// A new identity takes no id of the one it replaced, not even after the
	// rebind.
	id2, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	activeFrom := uint64(now.Add(RebindHold).Unix())
	rebound := func(devID []byte) AddressRecord {
		c := DeviceCertificate{V: Version, Address: addr, DeviceID: devID, DeviceKey: other.Public(), Created: uint64(now.Unix()), ActiveFrom: activeFrom}
		if err := c.Sign(id2); err != nil {
			t.Fatal(err)
		}
		r, err := NewRebindRecord(RebindTicket{Record: old, ActiveFrom: activeFrom}, id2, []DeviceCertificate{c})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, used := range [][]byte{p.DeviceID, gone.DeviceID} {
		if !rebound(used).TakesUsedDevice() {
			t.Error("a rebind to a used device id passed")
		}
	}
	r := rebound(RandomBytes(DeviceIDSize))
	if r.TakesUsedDevice() {
		t.Error("a rebind to a new device id was refused")
	}
	stale := DeviceCertificate{V: Version, Address: addr, DeviceID: gone.DeviceID, DeviceKey: other.Public(), Created: uint64(now.Unix()), ActiveFrom: activeFrom}
	if err := stale.Sign(id2); err != nil {
		t.Fatal(err)
	}
	next, _ := NewRecord(id2, addr, r.Version+1, append(r.Devices[:1:1], stale), nil)
	if err := r.CheckNext(next); !errors.Is(err, ErrDeviceLost) {
		t.Errorf("an id of the replaced identity after the rebind: %v", err)
	}
}
