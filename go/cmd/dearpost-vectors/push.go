package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Push vectors (testvectors/push-v0.1.json): a gateway descriptor with a
// fixed KEM key, the HPKE info string and a push token sealed by Go. Other
// implementations check that they open the sealed token with the fixed seed
// and that the gateway opens tokens they seal (open-push).

const (
	pushOffice  = "b.test"
	pushKeyID   = 2920
	pushGateway = "https://push.b.test"
)

func pushKeys() (*dearpost.SigningKey, dearpost.PrekeyPair) {
	sk, err := dearpost.SigningKeyFromSeed(seed("push gateway signing", 64))
	must(err)
	kem, err := dearpost.PrekeyPairFromSeed(seed("push gateway kem", dearpost.KEMSeedSize))
	must(err)
	return sk, kem
}

func genPush() {
	sk, kem := pushKeys()
	desc := dearpost.PushGatewayDescriptor{
		V:          dearpost.Version,
		URL:        pushGateway,
		KEMKey:     kem.Public,
		KEMKeyID:   pushKeyID,
		ValidUntil: created + 14*86400,
	}
	must(desc.Sign(sk))
	descSigned, err := desc.SignedBytes()
	must(err)
	tok := dearpost.PushToken{
		Platform: dearpost.PushPlatformAPNs,
		Token:    seed("apns device token", 32),
		App:      "app.dearpost.ios",
		Sandbox:  false,
		Time:     created + 300,
	}
	sealed, err := dearpost.SealPushToken(desc, pushOffice, tok)
	must(err)
	withNotice := tok
	withNotice.Notice = true
	sealedNotice, err := dearpost.SealPushToken(desc, pushOffice, withNotice)
	must(err)
	signal := func(notice string) string {
		return hx(dearpost.MustMarshal(dearpost.SignalRequest{Handles: [][]byte{seed("push handle", 32)}, Notice: notice}))
	}
	device := dearpost.DeviceAlert{ID: seed("added device id", dearpost.DeviceIDSize), Version: 7}
	v := map[string]any{
		"description": "DearPost v0.1 push gateway vectors (PROTOCOL.md, section 11). All byte strings are hex. The sealed token is randomized; check it by opening, not by comparing bytes.",
		"gateway": map[string]string{
			"url":               pushGateway,
			"signing_seed":      hx(sk.Seed()),
			"kem_seed":          hx(kem.Seed),
			"kem_public":        hx(kem.Public),
			"kem_key_id":        fmt.Sprint(pushKeyID),
			"descriptor":        hx(dearpost.MustMarshal(desc)),
			"descriptor_signed": hx(descSigned),
		},
		"push_token": map[string]string{
			"office_domain": pushOffice,
			"info":          hx(dearpost.PushTokenInfo(pushOffice)),
			"cbor":          hx(dearpost.MustMarshal(tok)),
			"sealed":        hx(dearpost.MustMarshal(sealed)),
		},
		// The same token from an app that carries the texts of the
		// notices (section 11.7).
		"push_token_notice": map[string]string{
			"office_domain": pushOffice,
			"cbor":          hx(dearpost.MustMarshal(withNotice)),
			"sealed":        hx(dearpost.MustMarshal(sealedNotice)),
		},
		// Bodies of POST /v0/signal for one made-up handle.
		"signal": map[string]string{
			"ordinary": signal(""),
			"letters":  signal(dearpost.NoticeLetters),
			"security": signal(dearpost.NoticeSecurity),
		},
		// The inbox item that warns of an added device (section 6.5).
		"device_item": map[string]string{
			"cbor":    hx(dearpost.MustMarshal(dearpost.InboxItem{Kind: dearpost.ItemDevice, Device: &device})),
			"id":      hx(device.ID),
			"version": fmt.Sprint(device.Version),
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}

// openPush opens a sealed push token made by another implementation for
// the vector gateway and office.
func openPush(path string) {
	raw, err := os.ReadFile(path)
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	must(err)
	var s dearpost.SealedPushToken
	must(dearpost.Unmarshal(data, &s))
	if s.KEMKeyID != pushKeyID {
		fmt.Fprintf(os.Stderr, "kem_key_id is %d, want %d\n", s.KEMKeyID, pushKeyID)
		os.Exit(1)
	}
	_, kem := pushKeys()
	tok, err := dearpost.OpenPushToken(kem.Seed, pushOffice, s)
	must(err)
	fmt.Printf("opened push token: platform %s, app %s, sandbox %v, notice %v, %d token bytes, sealed at %s\n",
		tok.Platform, tok.App, tok.Sandbox, tok.Notice, len(tok.Token), time.Unix(int64(tok.Time), 0).UTC().Format(time.RFC3339))
}
