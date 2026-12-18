package dearpost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestPrekeyVectors checks testvectors/prekeys-v0.1.json against this
// implementation (PROTOCOL.md, sections 6.3 and 9.10).
func TestPrekeyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/prekeys-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Bob     map[string]string `json:"bob"`
		Replace struct {
			PrekeySeeds map[string]string `json:"prekey_seeds"`
			Body        string            `json:"body"`
			BodySHA256  string            `json:"body_sha256"`
			Now         string            `json:"now"`
		} `json:"replace"`
		Request map[string]string `json:"request"`
		Status  map[string]string `json:"status"`
		Refused []struct {
			Why    string `json:"why"`
			Status int    `json:"status"`
			Error  string `json:"error"`
			Body   string `json:"body"`
		} `json:"refused"`
		Inference []struct {
			Accepted  []uint64          `json:"accepted"`
			Highest   uint64            `json:"highest"`
			Status    map[string]uint64 `json:"status"`
			Claimed   []uint64          `json:"claimed"`
			LostTrack bool              `json:"lost_track"`
		} `json:"inference"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) == 0 {
			t.Fatalf("hex %q: %v", s, err)
		}
		return b
	}
	var cert DeviceCertificate
	if err := Unmarshal(h(v.Bob["device_certificate"]), &cert); err != nil {
		t.Fatal(err)
	}
	devKey, _ := SigningKeyFromSeed(h(v.Bob["device_seed"]))
	if !devKey.Public().Equal(cert.DeviceKey) || !bytes.Equal(cert.DeviceID, h(v.Bob["device_id"])) {
		t.Fatal("device key or id differs from the certificate")
	}
	nowUnix, _ := strconv.ParseInt(v.Replace.Now, 10, 64)
	now := time.Unix(nowUnix, 0)

	// The replace decodes, re-encodes to the same bytes and verifies, and
	// its prekeys come from the listed seeds.
	body := h(v.Replace.Body)
	var r PrekeyReplace
	if err := Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(r), body) {
		t.Fatal("replace does not re-encode to the same bytes")
	}
	if err := r.Verify(cert, MaxOneTimeStock, now); err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Prekeys {
		pair, err := PrekeyPairFromSeed(h(v.Replace.PrekeySeeds[strconv.FormatUint(p.PrekeyID, 10)]))
		if err != nil || !bytes.Equal(pair.Public, p.Public) {
			t.Fatalf("prekey %d does not match its seed", p.PrekeyID)
		}
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != v.Replace.BodySHA256 {
		t.Fatal("body hash differs")
	}

	// The request signature.
	ts, _ := strconv.ParseUint(v.Request["time"], 10, 64)
	req := RequestToSign{Method: v.Request["method"], Path: v.Request["path"], Time: ts, Nonce: h(v.Request["nonce"]), BodySHA256: sum[:], Signer: v.Request["signer"]}
	if req.Path != PathPrekeysReplace || req.Signer != B64(cert.DeviceID) {
		t.Fatal("request path or signer differs")
	}
	signed, err := SignedBytesOf(TypeRequest, req)
	if err != nil || hex.EncodeToString(signed) != v.Request["signed"] {
		t.Fatalf("request signed bytes differ: %v", err)
	}
	var sig HybridSignature
	if err := Unmarshal(h(v.Request["signature"]), &sig); err != nil {
		t.Fatal(err)
	}
	if err := cert.DeviceKey.VerifyRaw(signed, sig); err != nil {
		t.Fatal(err)
	}

	// The status.
	var st PrekeysStatus
	if err := Unmarshal(h(v.Status["cbor"]), &st); err != nil {
		t.Fatal(err)
	}
	if strconv.Itoa(st.OneTimeLeft) != v.Status["one_time_left"] || strconv.FormatUint(st.NextPrekeyID, 10) != v.Status["next_prekey_id"] || !bytes.Equal(MustMarshal(st), h(v.Status["cbor"])) {
		t.Fatalf("status differs: %+v", st)
	}

	// Refused replaces: 400 ones fail Verify, 409 ones pass it and fail
	// only on next_prekey_id.
	if len(v.Refused) == 0 {
		t.Fatal("no refused replaces")
	}
	for _, c := range v.Refused {
		var bad PrekeyReplace
		if err := Unmarshal(h(c.Body), &bad); err != nil {
			t.Fatalf("%s: %v", c.Why, err)
		}
		err := bad.Verify(cert, MaxOneTimeStock, now)
		switch c.Status {
		case 400:
			if err == nil {
				t.Errorf("%s: passed", c.Why)
			}
		case 409:
			low := slices.ContainsFunc(bad.Prekeys, func(p Prekey) bool { return p.PrekeyID < st.NextPrekeyID })
			if err != nil || !low {
				t.Errorf("%s: %v, below next_prekey_id: %v", c.Why, err, low)
			}
		default:
			t.Errorf("%s: unexpected status %d", c.Why, c.Status)
		}
	}

	// Inference.
	if len(v.Inference) == 0 {
		t.Fatal("no inference cases")
	}
	for i, c := range v.Inference {
		var s stock
		var keys []Prekey
		for _, id := range c.Accepted {
			keys = append(keys, Prekey{PrekeyID: id, Kind: PrekeyOneTime})
		}
		keys = append(keys, Prekey{PrekeyID: c.Highest, Kind: PrekeyLastResort, Expires: uint64(now.Add(time.Hour).Unix())})
		s.accept(keys, now)
		ok := s.reconcile(PrekeysStatus{OneTimeLeft: int(c.Status["one_time_left"]), NextPrekeyID: c.Status["next_prekey_id"]}, now)
		var claimed []uint64
		for id, e := range s.entries {
			if e.state == stockGone {
				claimed = append(claimed, id)
			}
		}
		slices.Sort(claimed)
		if ok == c.LostTrack || len(claimed) != len(c.Claimed) || (len(claimed) > 0 && !slices.Equal(claimed, c.Claimed)) {
			t.Errorf("case %d: ok %v, claimed %v, want lost %v, claimed %v", i, ok, claimed, c.LostTrack, c.Claimed)
		}
	}
}
