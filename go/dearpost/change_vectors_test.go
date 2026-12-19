package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestChangeVectors checks testvectors/change-v0.1.json (sections 6.8 and 6.9).
func TestChangeVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/change-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now           int64
		CurrentRecord string `json:"current_record"`
		AskingDevice  string `json:"asking_device"`
		Change        struct {
			Change         string
			PointerSigned  string `json:"pointer_signed"`
			Record         string
			RecordSigned   string `json:"record_signed"`
			SettingsSigned string `json:"settings_signed"`
		}
		ChangeBack struct {
			Change  string
			Version uint64
		} `json:"change_back"`
		ChangeAway struct{ Change string } `json:"change_away"`
		Refused    []struct{ Why, Change string }
		MoveReq    string `json:"move_request"`
		Moved      []struct {
			Why, Address, Body, To string
			Pinned                 string `json:"pinned_identity"`
		} `json:"moved_answers"`
		Deletion  struct{ Deletion, Signed, Response string }
		Deletions []struct {
			Why, Address, Deletion string
			Now                    int64
			OK                     bool
		}
		Notices []struct {
			Why, Item string
			OK        bool
		}
		MoveNotice  struct{ Letter, Envelope string } `json:"move_notice"`
		Discarded   []struct{ Why, Letter string }
		Acceptances []struct {
			Why                  string
			Held, Received, Kept []string
			Signers, Mine        []string
			Forged               bool
		}
		SettingsAnswers []string `json:"settings_answers"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	decode := func(s string, out any) {
		t.Helper()
		if err := Unmarshal(unhex(s), out); err != nil {
			t.Fatal(err)
		}
	}
	again := func(what, s string, v any) {
		t.Helper()
		if !bytes.Equal(MustMarshal(v), unhex(s)) {
			t.Errorf("%s does not encode to the same bytes", what)
		}
	}
	signed := func(what, typ, want string, v any) {
		t.Helper()
		if b, err := SignedBytesOf(typ, v); err != nil || !bytes.Equal(b, unhex(want)) {
			t.Errorf("%s: other signed bytes (%v)", what, err)
		}
	}
	get := loadBaseVectors(t)
	now := time.Unix(v.Now, 0)
	var current AddressRecord
	decode(v.CurrentRecord, &current)
	asking := unhex(v.AskingDevice)

	var c AddressChange
	decode(v.Change.Change, &c)
	again("change", v.Change.Change, c)
	again("record", v.Change.Record, *c.Record)
	signed("pointer", TypeMovePointer, v.Change.PointerSigned, c.Move)
	signed("record", TypeAddressRecord, v.Change.RecordSigned, *c.Record)
	signed("settings", TypeAddressSettings, v.Change.SettingsSigned, *c.Settings)
	if err := c.Check(current, asking, 1); err != nil {
		t.Errorf("change: %v", err)
	}
	var away AddressChange
	decode(v.ChangeAway.Change, &away)
	again("change away", v.ChangeAway.Change, away)
	if err := away.Check(current, asking, 1); err != nil || !away.Away() {
		t.Errorf("change away: %v", err)
	}
	var back AddressChange
	decode(v.ChangeBack.Change, &back)
	if err := back.Check(*c.Record, asking, v.ChangeBack.Version); err != nil {
		t.Errorf("change back: %v", err)
	}
	if back.Check(*c.Record, asking, 1) == nil {
		t.Error("an address taken back started again at version 1")
	}
	for _, r := range v.Refused {
		var bad AddressChange
		decode(r.Change, &bad)
		if bad.Check(current, asking, 1) == nil {
			t.Errorf("accepted: %s", r.Why)
		}
	}
	var mr MoveRequest
	decode(v.MoveReq, &mr)
	again("move request", v.MoveReq, mr)

	for _, a := range v.Moved {
		var e ErrorResponse
		decode(a.Body, &e)
		again(a.Why, a.Body, e)
		var pinned *HybridPublicKey
		if a.Pinned != "" {
			pinned = new(HybridPublicKey)
			decode(a.Pinned, pinned)
		}
		if m, err := e.CheckMoved(a.Address, pinned); (err == nil) != (a.To != "") || (err == nil && m.To != a.To) {
			t.Errorf("%s: leads to %q (%v), want %q", a.Why, m.To, err, a.To)
		}
	}

	var d AddressDeletion
	decode(v.Deletion.Deletion, &d)
	again("deletion", v.Deletion.Deletion, d)
	signed("deletion", TypeAddressDeletion, v.Deletion.Signed, d)
	var dr DeletionResponse
	decode(v.Deletion.Response, &dr)
	if dr.At != uint64(v.Now)+uint64(DeletionDelay/time.Second) {
		t.Errorf("deletion at %d", dr.At)
	}
	for _, x := range v.Deletions {
		var d AddressDeletion
		decode(x.Deletion, &d)
		if err := d.Verify(x.Address, current.IdentityKey, time.Unix(x.Now, 0)); (err == nil) != x.OK {
			t.Errorf("deletion %s: %v", x.Why, err)
		}
	}
	for _, n := range v.Notices {
		var it InboxItem
		decode(n.Item, &it)
		again(n.Why, n.Item, it)
		if it.Kind != ItemAddress || it.Address == nil || (it.Address.CheckShape() == nil) != n.OK {
			t.Errorf("notice %s: %+v", n.Why, it)
		}
	}

	var env Envelope
	decode(v.MoveNotice.Envelope, &env)
	opened, err := Open(env, "bob@b.test", get("bob", "device_id"), func(id uint64) ([]byte, bool) { return get("bob", "prekey_seed"), id == 7 })
	if err != nil {
		t.Fatal(err)
	}
	again("move notice", v.MoveNotice.Letter, opened.Signed.Letter)
	for _, x := range v.Discarded {
		var l Letter
		decode(x.Letter, &l)
		if l.checkMove() == nil {
			t.Errorf("letter not discarded: %s", x.Why)
		}
	}

	accs := func(list []string) []Acceptance {
		var out []Acceptance
		for _, s := range list {
			var a Acceptance
			decode(s, &a)
			out = append(out, a)
		}
		return out
	}
	for _, x := range v.Acceptances {
		got, err := KeepAcceptancesOf(accs(x.Held), accs(x.Received), x.Signers, x.Mine, now)
		if (err != nil) != x.Forged || !bytes.Equal(MustMarshal(got), MustMarshal(accs(x.Kept))) {
			t.Errorf("acceptances, %s: %+v (%v)", x.Why, got, err)
		}
	}
	for _, s := range v.SettingsAnswers {
		var r SettingsResponse
		decode(s, &r)
		again("settings answer", s, r)
	}
}
