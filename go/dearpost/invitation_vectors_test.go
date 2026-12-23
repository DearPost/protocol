package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestInvitationVectors checks testvectors/invitation-v0.1.json (section 7.5).
func TestInvitationVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/invitation-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Description string
		Valid       []struct {
			Why, Link, Address  string
			IdentityFingerprint string `json:"identity_fingerprint"`
			Token               string
			QR                  bool
			Reencodes           bool
		}
		Invalid []struct{ Why, Link string }
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) == 0 || len(v.Invalid) == 0 {
		t.Fatal("no vectors")
	}
	qr := false
	for _, c := range v.Valid {
		inv, err := ParseInvitationLink(c.Link)
		if err != nil {
			t.Errorf("%s: %v", c.Why, err)
			continue
		}
		if inv.Address != c.Address || hex.EncodeToString(inv.IdentityFingerprint) != c.IdentityFingerprint || hex.EncodeToString(inv.Token) != c.Token || inv.QR != c.QR {
			t.Errorf("%s: got %+v", c.Why, inv)
		}
		if (inv.Link(InviteLinkBase) == c.Link) != c.Reencodes {
			t.Errorf("%s: re-encoding gives %s", c.Why, inv.Link(InviteLinkBase))
		}
		qr = qr || c.QR
	}
	if !qr {
		t.Error("no link with the QR mark")
	}
	for _, c := range v.Invalid {
		if inv, err := ParseInvitationLink(c.Link); err == nil {
			t.Errorf("%s: parsed as %+v", c.Why, inv)
		}
	}
}
