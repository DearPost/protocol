package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/DearPost/protocol/go/dearpost"
)

// Prekey stock vectors (testvectors/prekeys-v0.1.json): a signed stock
// replace from Bob's device of v0.1.json, its request signature, a
// prekeys-status, replaces a post office must refuse, and inference cases
// for the device side (PROTOCOL.md, sections 6.3 and 9.10).

const replaceTime = created + 600

func prekeyOf(bob party, id uint64, kind string, expires uint64) (dearpost.Prekey, []byte) {
	s := seed(fmt.Sprintf("bob stock prekey %d", id), dearpost.KEMSeedSize)
	pair, err := dearpost.PrekeyPairFromSeed(s)
	must(err)
	p := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: id, Kind: kind, Public: pair.Public, Expires: expires}
	must(p.Sign(bob.device))
	return p, s
}

func genPrekeys() {
	bob := makeParty(recipient, "bob")
	lastExpires := uint64(replaceTime + 7*86400)

	var stock []dearpost.Prekey
	seeds := map[string]string{}
	for id := uint64(20); id <= 22; id++ {
		p, s := prekeyOf(bob, id, dearpost.PrekeyOneTime, 0)
		stock = append(stock, p)
		seeds[fmt.Sprint(id)] = hx(s)
	}
	last, s := prekeyOf(bob, 23, dearpost.PrekeyLastResort, lastExpires)
	seeds["23"] = hx(s)
	replace := dearpost.PrekeyReplace{Address: recipient, Prekeys: append(append([]dearpost.Prekey(nil), stock...), last)}
	body := dearpost.MustMarshal(replace)

	reqObj := dearpost.RequestToSign{Method: http.MethodPost, Path: dearpost.PathPrekeysReplace, Time: replaceTime, Nonce: seed("prekeys replace nonce", 16), BodySHA256: sha(body), Signer: dearpost.B64(bob.deviceID)}
	reqSig, err := bob.device.SignRaw(signedBytes(dearpost.TypeRequest, reqObj))
	must(err)

	status := dearpost.PrekeysStatus{OneTimeLeft: 3, NextPrekeyID: 24}

	// Replaces the post office must refuse when its next_prekey_id for the
	// device is 24 (after the replace above) and its stock limit is 200.
	p := func(id uint64, kind string) dearpost.Prekey {
		var exp uint64
		if kind == dearpost.PrekeyLastResort {
			exp = lastExpires
		}
		k, _ := prekeyOf(bob, id, kind, exp)
		return k
	}
	refused := []map[string]any{}
	add := func(why string, status int, code string, r dearpost.PrekeyReplace) {
		refused = append(refused, map[string]any{"why": why, "status": status, "error": code, "body": hx(dearpost.MustMarshal(r))})
	}
	add("an id below next_prekey_id", 409, dearpost.ErrCodeConflict, dearpost.PrekeyReplace{Address: recipient, Prekeys: []dearpost.Prekey{p(23, dearpost.PrekeyOneTime), p(24, dearpost.PrekeyOneTime)}})
	add("a repeated id", 400, dearpost.ErrCodeBadRequest, dearpost.PrekeyReplace{Address: recipient, Prekeys: []dearpost.Prekey{p(24, dearpost.PrekeyOneTime), p(24, dearpost.PrekeyOneTime)}})
	add("another address", 400, dearpost.ErrCodeBadRequest, dearpost.PrekeyReplace{Address: sender, Prekeys: []dearpost.Prekey{p(24, dearpost.PrekeyOneTime)}})
	add("no one-time prekey", 400, dearpost.ErrCodeBadRequest, dearpost.PrekeyReplace{Address: recipient, Prekeys: []dearpost.Prekey{p(24, dearpost.PrekeyLastResort)}})
	add("two last-resort prekeys", 400, dearpost.ErrCodeBadRequest, dearpost.PrekeyReplace{Address: recipient, Prekeys: []dearpost.Prekey{p(24, dearpost.PrekeyOneTime), p(25, dearpost.PrekeyLastResort), p(26, dearpost.PrekeyLastResort)}})
	bad := p(24, dearpost.PrekeyOneTime)
	bad.Public = append([]byte(nil), stock[0].Public...)
	add("a prekey whose signature does not verify", 400, dearpost.ErrCodeBadRequest, dearpost.PrekeyReplace{Address: recipient, Prekeys: []dearpost.Prekey{bad}})

	// Inference: the device's accepted one-time ids since its last replace,
	// the highest id the post office accepted (its last-resort prekey), and
	// a status answering the device's own request.
	inference := []map[string]any{
		{"accepted": []uint64{20, 21, 22}, "highest": 23, "status": map[string]uint64{"one_time_left": 3, "next_prekey_id": 24}, "claimed": []uint64{}, "lost_track": false},
		{"accepted": []uint64{20, 21, 22}, "highest": 23, "status": map[string]uint64{"one_time_left": 1, "next_prekey_id": 24}, "claimed": []uint64{20, 21}, "lost_track": false},
		{"accepted": []uint64{20, 21, 22, 24, 25}, "highest": 26, "status": map[string]uint64{"one_time_left": 2, "next_prekey_id": 27}, "claimed": []uint64{20, 21, 22}, "lost_track": false},
		{"accepted": []uint64{20, 21, 22}, "highest": 23, "status": map[string]uint64{"one_time_left": 0, "next_prekey_id": 24}, "claimed": []uint64{20, 21, 22}, "lost_track": false},
		{"accepted": []uint64{20, 21, 22}, "highest": 23, "status": map[string]uint64{"one_time_left": 4, "next_prekey_id": 24}, "claimed": []uint64{}, "lost_track": true},
		{"accepted": []uint64{20, 21, 22}, "highest": 23, "status": map[string]uint64{"one_time_left": 3, "next_prekey_id": 30}, "claimed": []uint64{}, "lost_track": true},
		{"accepted": []uint64{20, 21, 22}, "highest": 23, "status": map[string]uint64{"one_time_left": 1, "next_prekey_id": 23}, "claimed": []uint64{}, "lost_track": true},
	}

	v := map[string]any{
		"description": "DearPost v0.1 prekey stock vectors (PROTOCOL.md, sections 6.3 and 9.10). Bob's keys are those of v0.1.json. All byte strings are hex. Signatures with ML-DSA are randomized, so check them by verifying, not by comparing bytes.",
		"bob": map[string]string{
			"address":            recipient,
			"device_seed":        hx(bob.device.Seed()),
			"device_id":          hx(bob.deviceID),
			"device_certificate": hx(dearpost.MustMarshal(bob.cert)),
		},
		"replace": map[string]any{
			"prekey_seeds": seeds,
			"body":         hx(body),
			"body_sha256":  hx(sha(body)),
			"now":          fmt.Sprint(replaceTime),
		},
		"request": map[string]string{
			"method":      reqObj.Method,
			"path":        reqObj.Path,
			"time":        fmt.Sprint(reqObj.Time),
			"nonce":       hx(reqObj.Nonce),
			"body_sha256": hx(reqObj.BodySHA256),
			"signer":      reqObj.Signer,
			"signed":      hx(signedBytes(dearpost.TypeRequest, reqObj)),
			"signature":   hx(dearpost.MustMarshal(reqSig)),
		},
		"status": map[string]string{
			"one_time_left":  fmt.Sprint(status.OneTimeLeft),
			"next_prekey_id": fmt.Sprint(status.NextPrekeyID),
			"cbor":           hx(dearpost.MustMarshal(status)),
		},
		"refused":   refused,
		"inference": inference,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}
