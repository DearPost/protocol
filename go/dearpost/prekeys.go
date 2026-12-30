package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// Prekey stock rules (PROTOCOL.md, sections 6.3 and 9.10).
const (
	// PathPrekeys uploads prekeys; with no prekeys it answers the status.
	PathPrekeys = "/v0/prekeys"
	// PathPrekeysReplace replaces the whole one-time stock of a device.
	PathPrekeysReplace = "/v0/prekeys/replace"

	// OneTimeStock is how many one-time prekeys a device keeps at its post
	// office, and LowOneTimeStock the number below which its post office
	// asks it to fill them up again (section 13.5).
	OneTimeStock    = 10
	LowOneTimeStock = 8

	// MaxOneTimeStock is the least stock limit a post office must allow:
	// the most one-time prekeys a device may hold there and send in one
	// stock replace.
	MaxOneTimeStock = 200

	// MaxPrekeyID is the highest prekey id: ids and next_prekey_id stay
	// exact integers in every language.
	MaxPrekeyID = 1<<53 - 1

	// PrekeyGrace is how long a device keeps the private part of a prekey
	// after it learned that its post office no longer hands that prekey
	// out: a sender sends an envelope at most SendWindow after it claimed
	// the prekeys, the post office holds it at most EnvelopeTTL, and two
	// days cover clocks and sweeps.
	PrekeyGrace = SendWindow + EnvelopeTTL + 2*24*time.Hour

	// SendWindow is the longest a sender may send an envelope after it
	// claimed the prekeys the envelope is sealed to.
	SendWindow = 7 * 24 * time.Hour

	// StockRotation is the longest a device keeps a one-time stock before
	// it replaces the whole stock.
	StockRotation = 7 * 24 * time.Hour

	// UpkeepEvery is how often the reference device runs its prekey upkeep
	// while it can reach its post office. It starts a rotation UpkeepEvery
	// before StockRotation, so one missed upkeep still rotates in time.
	UpkeepEvery = 24 * time.Hour

	// LastResortLifetime is how long a last-resort prekey stays valid: a
	// day past StockRotation, so the rotation, which brings the next one,
	// always comes first and the post office never lacks a valid one.
	LastResortLifetime = StockRotation + UpkeepEvery
)

// PrekeyReplace is the body of POST /v0/prekeys/replace (section 9.10): the
// new one-time stock of the signing device, and at most one last-resort
// prekey. It is authenticated by the request signature (section 9.2).
type PrekeyReplace struct {
	Address string          `cbor:"address"`
	Prekeys KeyList[Prekey] `cbor:"prekeys"`
}

// Errors of prekey requests. ErrPrekeyIDRepeated and ErrPrekeyBatch mean a
// malformed request (400); ErrPrekeyIDLow and ErrPrekeyStockFull a request
// that does not fit the stock the post office holds (409).
var (
	ErrPrekeyIDRepeated = errors.New("dearpost: two prekeys with the same id")
	ErrPrekeyIDLow      = errors.New("dearpost: prekey id below next_prekey_id")
	ErrPrekeyStockFull  = errors.New("dearpost: the one-time stock would exceed the limit")
	ErrPrekeyBatch      = errors.New("dearpost: malformed prekey replace")
	ErrPrekeyIDsUsedUp  = errors.New("dearpost: the device has used up its prekey ids")
)

// CheckPrekeyIDs reports ErrPrekeyIDRepeated if two prekeys share an id,
// and ErrPrekeyBatch if an id is above MaxPrekeyID.
func CheckPrekeyIDs(prekeys []Prekey) error {
	seen := make(map[uint64]struct{}, len(prekeys))
	for _, p := range prekeys {
		if p.PrekeyID > MaxPrekeyID {
			return fmt.Errorf("%w: prekey id above 2^53-1", ErrPrekeyBatch)
		}
		if _, dup := seen[p.PrekeyID]; dup {
			return ErrPrekeyIDRepeated
		}
		seen[p.PrekeyID] = struct{}{}
	}
	return nil
}

// Check validates the shape of a replace for a device of an address with a
// stock limit of maxOneTime: the address, 1 to maxOneTime one-time prekeys
// and at most one last-resort prekey, all of that device and with distinct
// ids. It does not check signatures (Prekey.Verify) or next_prekey_id.
func (r PrekeyReplace) Check(address string, deviceID []byte, maxOneTime int) error {
	if r.Address != address {
		return fmt.Errorf("%w: the replace names another address", ErrPrekeyBatch)
	}
	var oneTime, lastResort int
	for _, p := range r.Prekeys {
		if !bytes.Equal(p.DeviceID, deviceID) {
			return fmt.Errorf("%w: a prekey of another device", ErrPrekeyBatch)
		}
		switch p.Kind {
		case PrekeyOneTime:
			oneTime++
		case PrekeyLastResort:
			lastResort++
		default:
			return fmt.Errorf("%w: unknown prekey kind", ErrPrekeyBatch)
		}
	}
	if oneTime < 1 || oneTime > maxOneTime || lastResort > 1 {
		return fmt.Errorf("%w: 1 to %d one-time prekeys and at most one last-resort prekey", ErrPrekeyBatch, maxOneTime)
	}
	return CheckPrekeyIDs(r.Prekeys)
}

// Verify checks a replace from the device of cert against a stock limit of
// maxOneTime: its shape (Check), the signature of every prekey, and that a
// last-resort prekey has not expired at now.
func (r PrekeyReplace) Verify(cert DeviceCertificate, maxOneTime int, now time.Time) error {
	if err := r.Check(cert.Address, cert.DeviceID, maxOneTime); err != nil {
		return err
	}
	for _, p := range r.Prekeys {
		if err := p.Verify(cert.DeviceKey); err != nil {
			return err
		}
		if p.Kind == PrekeyLastResort && int64(p.Expires) <= now.Unix() {
			return fmt.Errorf("%w: the last-resort prekey has expired", ErrPrekeyBatch)
		}
	}
	return nil
}
