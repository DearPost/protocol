package dearpost

import (
	"errors"
	"time"
)

// A device added without a confirmation waits 24 hours before it becomes
// active (section 6.5). Until then its post office takes nothing from it
// that acts in the person's name, letters least of all, and a recipient
// discards a letter whose certificate shows that it left such a device.
// That covers honest apps: a waiting device holds the identity key and
// can sign itself a certificate that is active at once. Against that, the
// owner sees the new device on their other devices and in key
// transparency, and revokes it.

// WaitingMargin is how much earlier than its sender device's active_from
// a letter may have reached the recipient's post office and still be
// opened. The sender's post office takes envelopes from a device whose
// active_from is up to MaxClockSkew ahead of its clock, and its clock may
// be up to MaxClockSkew behind the recipient post office's.
const WaitingMargin = 2 * MaxClockSkew

// ErrSentBeforeActive means a letter reached the recipient's post office
// before its sender device was active (section 7.3). The recipient
// discards it silently, like a letter that fails any other check.
var ErrSentBeforeActive = errors.New("dearpost: the letter left a device of its sender that was not active yet")

// CheckSentWhileActive checks that a letter's sender device was active
// when the recipient's post office took the letter: by accepted, the time
// the office stamped on the inbox item, or if it has none by received, the
// time the recipient's device took the item, which is later. The
// certificate is the one in the letter, so the check does not hold
// against a device that signed its own (section 7.3).
func CheckSentWhileActive(sender DeviceCertificate, accepted uint64, received time.Time) error {
	at := accepted
	if at == 0 {
		at = uint64(max(received.Unix(), 0))
	}
	if sender.ActiveFrom > at+uint64(WaitingMargin.Seconds()) {
		return ErrSentBeforeActive
	}
	return nil
}
