package devicesync

import (
	"encoding/hex"
	"fmt"
)

// HexBytes is a byte string written as lowercase hex in JSON.
type HexBytes []byte

func (h HexBytes) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h)), nil }

func (h *HexBytes) UnmarshalText(b []byte) error {
	out, err := hex.DecodeString(string(b))
	*h = out
	return err
}

func fixedText(dst []byte, b []byte) error {
	out, err := hex.DecodeString(string(b))
	if err != nil {
		return err
	}
	if len(out) != len(dst) {
		return fmt.Errorf("devicesync: want %d bytes of hex, got %d", len(dst), len(out))
	}
	copy(dst, out)
	return nil
}

func (f Fingerprint) MarshalText() ([]byte, error)  { return []byte(hex.EncodeToString(f[:])), nil }
func (f *Fingerprint) UnmarshalText(b []byte) error { return fixedText(f[:], b) }
func (e EnvelopeID) MarshalText() ([]byte, error)   { return []byte(hex.EncodeToString(e[:])), nil }
func (e *EnvelopeID) UnmarshalText(b []byte) error  { return fixedText(e[:], b) }
func (t Token) MarshalText() ([]byte, error)        { return []byte(hex.EncodeToString(t[:])), nil }
func (t *Token) UnmarshalText(b []byte) error       { return fixedText(t[:], b) }
func (d DeviceID) MarshalText() ([]byte, error)     { return []byte(hex.EncodeToString(d[:])), nil }
func (d *DeviceID) UnmarshalText(b []byte) error    { return fixedText(d[:], b) }
