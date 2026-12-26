package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// hexBytes are bytes written as hex in JSON.
type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

// TestLimitsVectors checks testvectors/limits-v0.1.json (sections 5.3, 6.8,
// 6.9, 9.1 and 9.9), and that a reader from before these fields reads the
// same answers without them.
func TestLimitsVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/limits-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Refusals []struct {
			Why    string `json:"why"`
			Status int    `json:"status"`
			Error  string `json:"error"`
			Until  uint64 `json:"until"`
			Body   hexBytes
		} `json:"refusals"`
		Settings []struct {
			Why  string `json:"why"`
			Body hexBytes
		} `json:"settings"`
		Deletions []struct {
			Why     string `json:"why"`
			At      uint64 `json:"at"`
			PlaceAt uint64 `json:"place_at"`
			Body    hexBytes
		} `json:"deletions"`
		HandOver struct {
			Domain  string   `json:"domain"`
			To      string   `json:"to"`
			Request hexBytes `json:"request"`
			Item    hexBytes `json:"item"`
		} `json:"hand_over"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Refusals) == 0 || len(v.Settings) == 0 || len(v.Deletions) == 0 {
		t.Fatal("empty vectors")
	}
	same := func(why string, body []byte, out any) {
		t.Helper()
		if err := Unmarshal(body, out); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		if again := MustMarshal(out); !bytes.Equal(again, body) {
			t.Fatalf("%s: encoded again as %x", why, again)
		}
	}
	for _, r := range v.Refusals {
		var e ErrorResponse
		same(r.Why, r.Body, &e)
		if e.Error != r.Error || e.Until != r.Until {
			t.Fatalf("%s: %+v", r.Why, e)
		}
		var old struct {
			Error   string `cbor:"error"`
			Message string `cbor:"message,omitempty"`
		}
		if err := Unmarshal(r.Body, &old); err != nil || old.Error != r.Error {
			t.Fatalf("%s, to a reader from before: %+v %v", r.Why, old, err)
		}
	}
	for _, s := range v.Settings {
		var r SettingsResponse
		same(s.Why, s.Body, &r)
		var old struct {
			OldEmailHere bool    `cbor:"old_email_here"`
			ChangesLeft  *uint64 `cbor:"changes_left,omitempty"`
		}
		if err := Unmarshal(s.Body, &old); err != nil || !old.OldEmailHere || (old.ChangesLeft == nil) != (r.ChangesLeft == nil) || old.ChangesLeft != nil && *old.ChangesLeft != *r.ChangesLeft {
			t.Fatalf("%s, to a reader from before: %+v %v", s.Why, old, err)
		}
	}
	for _, d := range v.Deletions {
		var r DeletionResponse
		same(d.Why, d.Body, &r)
		if r.At != d.At || r.PlaceAt != d.PlaceAt {
			t.Fatalf("%s: %+v", d.Why, r)
		}
		var old struct {
			At uint64 `cbor:"at"`
		}
		if err := Unmarshal(d.Body, &old); err != nil || old.At != d.At {
			t.Fatalf("%s, to a reader from before: %+v %v", d.Why, old, err)
		}
	}
	var req HandOverRequest
	same("hand-over", v.HandOver.Request, &req)
	var it InboxItem
	same("hand-over item", v.HandOver.Item, &it)
	if req.To != v.HandOver.To || it.Domain == nil || it.Domain.Event != DomainEventHandedOver || it.Domain.Domain != v.HandOver.Domain || it.Domain.To != v.HandOver.To {
		t.Fatalf("hand-over: %+v %+v", req, it.Domain)
	}
}
