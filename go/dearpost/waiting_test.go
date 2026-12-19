package dearpost

import (
	"errors"
	"testing"
	"time"
)

// TestCheckSentWhileActive: a letter is the sender's only if its device was
// active when the recipient's post office took it, give or take the clock
// skew of two post offices; without that time, the time the device
// received the letter counts.
func TestCheckSentWhileActive(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	margin := uint64(WaitingMargin / time.Second)
	cert := func(activeFrom uint64) DeviceCertificate { return DeviceCertificate{ActiveFrom: activeFrom} }
	base := uint64(at.Unix())
	for _, c := range []struct {
		name       string
		activeFrom uint64
		accepted   uint64
		received   time.Time
		ok         bool
	}{
		{"active long before", base - 86400, base, at, true},
		{"active at the time", base, base, at, true},
		{"within the skew of two offices", base + margin, base, at, true},
		{"a second beyond it", base + margin + 1, base, at, false},
		{"a device that waits a day", base + 86400, base, at.Add(48 * time.Hour), false},
		{"accepted after its day", base + 86400, base + 86400, at, true},
		{"no time from the office: received now", base + 86400, 0, at, false},
		{"no time from the office: received later", base + 86400, 0, at.Add(24 * time.Hour), true},
	} {
		err := CheckSentWhileActive(cert(c.activeFrom), c.accepted, c.received)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrSentBeforeActive)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
