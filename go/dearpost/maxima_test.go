package dearpost

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// maximaMaker builds records of one address with many devices.
type maximaMaker struct {
	t    *testing.T
	addr string
	now  time.Time
	dev  *Device
}

func newMaximaMaker(t *testing.T, addr string) *maximaMaker {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	d, err := NewDevice(addr, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return &maximaMaker{t: t, addr: d.Address, now: now, dev: d}
}

func (m *maximaMaker) cert(activeFrom time.Time) DeviceCertificate {
	m.t.Helper()
	c := m.dev.Cert
	c.DeviceID, c.ActiveFrom = RandomBytes(DeviceIDSize), uint64(activeFrom.Unix())
	if err := c.Sign(m.dev.Identity); err != nil {
		m.t.Fatal(err)
	}
	return c
}

func (m *maximaMaker) certs(n int) (out []DeviceCertificate) {
	m.t.Helper()
	for range n {
		out = append(out, m.cert(m.now))
	}
	return out
}

func (m *maximaMaker) record(devices []DeviceCertificate, revoked ...[]byte) AddressRecord {
	m.t.Helper()
	r, err := NewRecord(m.dev.Identity, m.addr, 2, devices, revoked)
	if err != nil {
		m.t.Fatal(err)
	}
	return r
}

// received is r as somebody who gets it decodes it.
func (m *maximaMaker) received(r AddressRecord) AddressRecord {
	m.t.Helper()
	var out AddressRecord
	if err := Unmarshal(MustMarshal(r), &out); err != nil {
		m.t.Fatal(err)
	}
	return out
}

// plus returns a longer copy of s, whatever room s has.
func plus[T any](s []T, more ...T) []T { return append(s[:len(s):len(s)], more...) }

// TestRecordMaxima checks what a record may hold (section 6.4), and that a
// record which holds all of it can still have every device revoked.
func TestRecordMaxima(t *testing.T) {
	// A long address: its certificates are the largest an app makes.
	m := newMaximaMaker(t, strings.Repeat("a", 32)+"@"+strings.Repeat(strings.Repeat("b", 60)+".", 3)+"example")
	devices := m.certs(MaxRecordCertificates)
	var revoked [][]byte
	for _, c := range devices[MaxRecordDevices:] {
		revoked = append(revoked, c.DeviceID)
	}
	for len(revoked) < MaxRecordDeviceIDs-MaxRecordDevices {
		revoked = append(revoked, RandomBytes(DeviceIDSize))
	}
	full := m.received(m.record(devices, revoked...))
	if err := full.Verify(); err != nil {
		t.Fatalf("a record at every maximum: %v", err)
	}
	if n := len(MustMarshal(full.Devices[0])); n > MaxCertificateSize-2<<10 {
		t.Errorf("a certificate for a long address takes %d bytes, near the maximum of %d", n, MaxCertificateSize)
	}
	most := MaxRecordCertificates*MaxCertificateSize + MaxRecordDeviceIDs*revokedIDSize + MaxRecordRest
	if most > 1<<20-64<<10 {
		t.Errorf("a record may take %d bytes, near what a request body may", most)
	}

	// Every device can be revoked, one by one, though the record is full.
	prev, gone := full, revoked
	for i, d := range devices[:MaxRecordDevices] {
		gone = plus(gone, d.DeviceID)
		next := m.record(devices, gone...)
		if err := errors.Join(next.VerifySignature(), next.VerifyDevices(&prev), next.checkSize(nil)); err != nil {
			t.Fatalf("revoking device %d of a full record: %v", i, err)
		}
		prev = next
	}

	extra := m.cert(m.now)
	for _, c := range []struct {
		name string
		rec  AddressRecord
	}{
		{"a device too many", m.record(m.certs(MaxRecordDevices + 1))},
		{"a certificate too many", m.record(plus(devices, extra), plus(revoked[:40], extra.DeviceID)...)},
		{"an id too many", m.record(devices, plus(revoked, RandomBytes(DeviceIDSize))...)},
	} {
		if err := m.received(c.rec).Verify(); !errors.Is(err, ErrRecordTooLarge) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if err := m.record(devices, plus(revoked, revoked[0])...).Verify(); err != nil {
		t.Errorf("an id revoked twice: %v", err)
	}
	if err := m.record(devices[:1], RandomBytes(DeviceIDSize-1)).Verify(); err == nil {
		t.Error("a revoked id of another size passed")
	}
}

// TestUnknownFieldsHaveAMaximum checks that fields of later versions have
// room in a certificate and in a record, and that they count.
func TestUnknownFieldsHaveAMaximum(t *testing.T) {
	m := newMaximaMaker(t, "anna@example.org")
	withField := func(objectType string, v any, n int, out any) {
		t.Helper()
		f := mustFields(t, v)
		delete(f, "sig")
		f["zz"] = cbor.RawMessage(MustMarshal(make([]byte, n)))
		if err := Unmarshal(signFields(t, m.dev.Identity, objectType, f), out); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		inCert, inRecord int
		want             error
	}{
		{0, 0, nil},
		{2 << 10, 8 << 10, nil},
		{MaxCertificateSize, 0, ErrRecordTooLarge},
		{0, MaxRecordRest, ErrRecordTooLarge},
	} {
		var cert DeviceCertificate
		var rec AddressRecord
		withField(TypeDeviceCertificate, m.dev.Cert, c.inCert, &cert)
		withField(TypeAddressRecord, m.record([]DeviceCertificate{cert}), c.inRecord, &rec)
		if err := rec.Verify(); !errors.Is(err, c.want) {
			t.Errorf("%d more bytes in the certificate and %d in the record: %v, want %v", c.inCert, c.inRecord, err, c.want)
		}
	}
}

// TestRecordAboveTheMaxima checks the way on for the owner of a record from
// before the maxima: devices can be revoked, left out and confirmed, and
// only none added.
func TestRecordAboveTheMaxima(t *testing.T) {
	m := newMaximaMaker(t, "anna@example.org")
	devices := plus([]DeviceCertificate{m.cert(m.now.Add(24 * time.Hour))}, m.certs(MaxRecordCertificates+5)...)
	old := m.record(devices)
	if err := old.Verify(); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("the old record: %v", err)
	}
	confirmed := plus(devices)
	confirmed[0].ActiveFrom = uint64(m.now.Unix())
	if err := confirmed[0].Sign(m.dev.Identity); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		next AddressRecord
		want error
	}{
		{"a device revoked", m.record(devices, devices[1].DeviceID), nil},
		{"a device revoked and left out", m.record(devices[1:], devices[0].DeviceID), nil},
		{"a device confirmed", m.record(confirmed), nil},
		{"a device added", m.record(plus(devices, m.cert(m.now))), ErrRecordTooLarge},
	} {
		if err := errors.Join(c.next.VerifySignature(), c.next.VerifyDevices(&old)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// TestVerifyDevicesOfTheNextVersion checks that a certificate the version
// before holds byte for byte is not checked again, and any other is.
func TestVerifyDevicesOfTheNextVersion(t *testing.T) {
	m := newMaximaMaker(t, "anna@example.org")
	good := m.cert(m.now)
	// The signature of bad is not of its device id. That it passes beside
	// a record that holds it shows that nobody looked.
	bad := good
	bad.DeviceID = RandomBytes(DeviceIDSize)
	next, before := m.record([]DeviceCertificate{good, bad}), m.record([]DeviceCertificate{good})
	if err := next.VerifyDevices(&next); err != nil {
		t.Errorf("certificates of the version before: %v", err)
	}
	if err := next.VerifyDevices(&before); err == nil {
		t.Error("a new certificate was not checked")
	}
	changed := good
	changed.ActiveFrom++
	if err := m.record([]DeviceCertificate{changed}).VerifyDevices(&before); err == nil {
		t.Error("a changed certificate was not checked")
	}
	if err := next.Verify(); err == nil {
		t.Error("Verify passed a certificate with another signature")
	}
	if err := next.VerifySignature(); err != nil {
		t.Errorf("VerifySignature looks at the devices: %v", err)
	}
}
