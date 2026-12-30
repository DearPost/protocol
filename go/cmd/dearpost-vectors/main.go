// Command dearpost-vectors writes the cross-implementation test vectors
// (testvectors/v0.1.json, registration-v0.1.json, push-v0.1.json,
// prekeys-v0.1.json, kt-v0.1.json, service-v0.1.json, change-v0.1.json,
// limits-v0.1.json, oldmail-v0.1.json, directory-v0.1.json,
// unknown-fields-v0.1.json, name-v0.1.json, format-v0.1.json,
// earlier-v0.1.json, invitation-v0.1.json and request-v0.1.json) and opens
// envelopes, old email and push tokens sealed by other implementations.
//
//	dearpost-vectors gen > ../testvectors/v0.1.json
//	dearpost-vectors gen-registration > ../testvectors/registration-v0.1.json
//	dearpost-vectors gen-kt [file]      (testvectors/kt-v0.1.json)
//	dearpost-vectors gen-directory [file] (testvectors/directory-v0.1.json)
//	dearpost-vectors gen-unknown > ../testvectors/unknown-fields-v0.1.json
//	dearpost-vectors open <file with hex envelope>
//	dearpost-vectors gen-push > ../testvectors/push-v0.1.json
//	dearpost-vectors open-push <file with hex sealed push token>
//	dearpost-vectors gen-prekeys > ../testvectors/prekeys-v0.1.json
//	dearpost-vectors gen-service > ../testvectors/service-v0.1.json
//	dearpost-vectors gen-change > ../testvectors/change-v0.1.json
//	dearpost-vectors gen-limits > ../testvectors/limits-v0.1.json
//	dearpost-vectors gen-name > ../testvectors/name-v0.1.json
//	dearpost-vectors gen-format > ../testvectors/format-v0.1.json
//	dearpost-vectors gen-earlier > ../testvectors/earlier-v0.1.json
//	dearpost-vectors gen-invitation > ../testvectors/invitation-v0.1.json
//	dearpost-vectors gen-request > ../testvectors/request-v0.1.json
//	dearpost-vectors oldmail > ../testvectors/oldmail-v0.1.json
//	dearpost-vectors open-old-email <file with hex envelope>
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Fixed inputs. Seeds are SHA-256 based so anyone can recompute them.
func seed(label string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("DearPost test vector %s %d", label, i)))
		out = append(out, h[:]...)
	}
	return out[:n]
}

const (
	created   = 1767225600 // 2026-01-01T00:00:00Z
	recipient = "bob@b.test"
	sender    = "alice@a.test"
)

type party struct {
	identity *dearpost.SigningKey
	device   *dearpost.SigningKey
	deviceID []byte
	cert     dearpost.DeviceCertificate
	record   dearpost.AddressRecord
}

func makeParty(address, label string) party {
	id, _ := dearpost.SigningKeyFromSeed(seed(label+" identity", 64))
	dev, _ := dearpost.SigningKeyFromSeed(seed(label+" device", 64))
	p := party{identity: id, device: dev, deviceID: seed(label+" device id", 16)}
	p.cert = dearpost.DeviceCertificate{V: dearpost.Version, Address: address, DeviceID: p.deviceID, DeviceKey: dev.Public(), Created: created, ActiveFrom: created}
	must(p.cert.Sign(id))
	p.record = dearpost.AddressRecord{Address: address, Version: 1, Devices: []dearpost.DeviceCertificate{p.cert}}
	must(p.record.Sign(id))
	return p
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func signedBytes(t string, obj any) []byte {
	// Rebuild via the exported helper: decode-free, using the object minus sig.
	b, err := dearpost.SignedBytesOf(t, obj)
	must(err)
	return b
}

func gen() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	pkSeed := seed("bob prekey", dearpost.KEMSeedSize)
	pair, _ := dearpost.PrekeyPairFromSeed(pkSeed)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))
	lastSeed := seed("bob last resort", dearpost.KEMSeedSize)
	lastPair, _ := dearpost.PrekeyPairFromSeed(lastSeed)
	last := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 8, Kind: dearpost.PrekeyLastResort, Public: lastPair.Public, Expires: created + 7*86400}
	must(last.Sign(bob.device))

	body := "Dear Bob,\nthis letter was sealed by the Go implementation.\nПривет! 👋"
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: body},
		SenderCert: alice.cert,
		SenderKey:  alice.device,
		Recipient:  bob.record,
		Prekeys:    []dearpost.Prekey{prekey},
		Now:        time.Unix(created+60, 0),
	})
	must(err)

	req, _ := http.NewRequest(http.MethodPost, "https://post.b.test/v0/envelopes", nil)
	reqObj := dearpost.RequestToSign{Method: "POST", Path: req.URL.EscapedPath(), Time: created + 120, Nonce: seed("nonce", 16), BodySHA256: sha(dearpost.MustMarshal(env)), Signer: dearpost.B64(alice.deviceID)}
	reqSig, err := alice.device.SignRaw(signedBytes(dearpost.TypeRequest, reqObj))
	must(err)

	letterOnly := dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: body}

	v := map[string]any{
		"description": "DearPost v0.1 test vectors. All byte strings are hex. Signatures with ML-DSA are randomized, so check them by verifying, not by comparing bytes.",
		"bob": map[string]string{
			"address":                   recipient,
			"identity_seed":             hx(bob.identity.Seed()),
			"identity_public_cbor":      hx(dearpost.MustMarshal(bob.identity.Public())),
			"identity_fingerprint":      hx(bob.identity.Public().Fingerprint()),
			"device_seed":               hx(bob.device.Seed()),
			"device_public_cbor":        hx(dearpost.MustMarshal(bob.device.Public())),
			"device_id":                 hx(bob.deviceID),
			"device_certificate":        hx(dearpost.MustMarshal(bob.cert)),
			"device_certificate_signed": hx(signedBytes(dearpost.TypeDeviceCertificate, bob.cert)),
			"address_record":            hx(dearpost.MustMarshal(bob.record)),
			"address_record_signed":     hx(signedBytes(dearpost.TypeAddressRecord, bob.record)),
			"prekey_seed":               hx(pkSeed),
			"prekey_public":             hx(pair.Public),
			"prekey":                    hx(dearpost.MustMarshal(prekey)),
			"prekey_signed":             hx(signedBytes(dearpost.TypePrekey, prekey)),
			"last_resort_seed":          hx(lastSeed),
			"last_resort_prekey":        hx(dearpost.MustMarshal(last)),
			"last_resort_prekey_signed": hx(signedBytes(dearpost.TypePrekey, last)),
		},
		"alice": map[string]string{
			"address":            sender,
			"identity_seed":      hx(alice.identity.Seed()),
			"device_seed":        hx(alice.device.Seed()),
			"device_id":          hx(alice.deviceID),
			"device_certificate": hx(dearpost.MustMarshal(alice.cert)),
			"address_record":     hx(dearpost.MustMarshal(alice.record)),
		},
		"letter": map[string]string{
			"body": body,
			"cbor": hx(dearpost.MustMarshal(letterOnly)),
		},
		"envelope": map[string]string{
			"cbor": hx(dearpost.MustMarshal(env)),
		},
		"delivery": deliveryVectors(env, sender, dearpost.MustMarshal(map[string]string{"note": "a test vector"})),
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
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}

func sha(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// deliveryVectors are the deliveries of an envelope between post offices
// (section 10.2), without and with meta, and their prefixes.
func deliveryVectors(env dearpost.Envelope, from string, meta []byte) map[string]string {
	sum := sha(dearpost.MustMarshal(env))
	return map[string]string{
		"from":             from,
		"envelope_sha256":  hx(sum),
		"meta":             hx(meta),
		"plain":            hx(dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: from, SHA256: sum})),
		"plain_prefix":     hx(dearpost.DeliveryPrefix(from, nil, sum)),
		"with_meta":        hx(dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: from, Meta: meta, SHA256: sum})),
		"with_meta_prefix": hx(dearpost.DeliveryPrefix(from, meta, sum)),
	}
}

func open(path string) {
	raw, err := os.ReadFile(path)
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	must(err)
	var env dearpost.Envelope
	must(dearpost.Unmarshal(data, &env))
	bob := makeParty(recipient, "bob")
	seeds := map[uint64][]byte{7: seed("bob prekey", dearpost.KEMSeedSize), 8: seed("bob last resort", dearpost.KEMSeedSize)}
	opened, err := dearpost.Open(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { s, ok := seeds[id]; return s, ok })
	must(err)
	if !bytesEqual(dearpost.MustMarshal(env), data) {
		fmt.Fprintln(os.Stderr, "warning: envelope does not re-encode to the same bytes")
		os.Exit(1)
	}
	fmt.Printf("opened envelope %x from %s: %q\n", env.EnvelopeID, opened.Signed.Letter.From, opened.Signed.Letter.Body)
	if name := opened.Signed.Letter.WriterName(); name != "" {
		fmt.Printf("the writer's name: %q\n", name)
	}
	if ids := opened.Signed.Letter.Earlier; ids != nil {
		fmt.Printf("earlier envelopes of the same letter: %v\n", idsHex(ids))
	}
	if f := opened.Signed.Letter.Format; f != nil {
		fmt.Printf("formatting: %d spans, shown %v\n", len(f), spanJSON(opened.Signed.Letter.ShownFormat()))
	}
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: dearpost-vectors gen | gen-registration | gen-kt [file] | gen-directory [file] | gen-unknown | open <hexfile> | gen-push | open-push <hexfile> | gen-prekeys | gen-service | gen-change | gen-limits | gen-name | gen-format | gen-earlier | gen-invitation | gen-request | oldmail | open-old-email <hexfile> | gen-role-mail")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "gen":
		gen()
	case "gen-registration":
		genRegistration()
	case "gen-kt":
		path := ""
		if len(os.Args) > 2 {
			path = os.Args[2]
		}
		genKTFile(path)
	case "gen-unknown":
		genUnknown()
	case "gen-directory":
		path := ""
		if len(os.Args) > 2 {
			path = os.Args[2]
		}
		genDirectoryFile(path)
	case "open":
		open(os.Args[2])
	case "gen-push":
		genPush()
	case "open-push":
		openPush(os.Args[2])
	case "gen-service":
		genService()
	case "gen-change":
		genChange()
	case "gen-limits":
		genLimits()
	case "gen-name":
		genName()
	case "gen-format":
		genFormat()
	case "gen-earlier":
		genEarlier()
	case "gen-invitation":
		genInvitation()
	case "gen-prekeys":
		genPrekeys()
	case "gen-request":
		genRequest()
	case "oldmail":
		genOldMail()
	case "open-old-email":
		openOldMail(os.Args[2])
	case "gen-role-mail":
		genRoleMail()
	default:
		os.Exit(2)
	}
}
