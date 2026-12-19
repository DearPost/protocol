package main

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/vrf"
)

// Role mail vectors (testvectors/rolemail-v0.1.json, PROTOCOL.md, section
// 12.10): the post office of a.test received ordinary email for
// abuse@a.test and forwarded it to Bob, the service address its
// descriptor names, sealed to Bob's last-resort prekey of
// oldmail-v0.1.json and signed with the a.test domain key.

const roleMailMessage = "Return-Path: <fbl@example.org>\r\n" +
	"Received: from mx.example.org by a.test with ESMTPS; Thu, 1 Jan 2026 00:03:00 +0000\r\n" +
	"From: Feedback <fbl@example.org>\r\n" +
	"To: abuse@a.test\r\n" +
	"Subject: Abuse report\r\n" +
	"\r\n" +
	"A message from a.test was reported as spam.\r\n"

func genRoleMail() {
	bob := makeParty(recipient, "bob")
	const domain, writtenTo = "a.test", "abuse@a.test"
	key, err := dearpost.SigningKeyFromSeed(seed("a.test domain key", 64))
	must(err)
	vrfKey, err := vrf.NewPrivateKey(seed("a.test vrf", vrf.SecretKeySize))
	must(err)
	desc := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: domain, API: "https://post.a.test", KT: true, KTLog: domain, VRFKey: vrfKey.Public(),
		Registration: dearpost.RegistrationClosed, ServiceAddress: recipient, ValidUntil: created + 30*86400}
	must(desc.Sign(key))

	lastSeed := seed("bob last resort", dearpost.KEMSeedSize)
	lastPair, err := dearpost.PrekeyPairFromSeed(lastSeed)
	must(err)
	last := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 8, Kind: dearpost.PrekeyLastResort, Public: lastPair.Public, Expires: created + 7*86400}
	must(last.Sign(bob.device))
	now := time.Unix(created+180, 0)
	idKey := seed("office a.test old email id key", 32)
	id := dearpost.ReferenceOldEmailID(idKey, recipient, "fbl@example.org", []byte(roleMailMessage))
	env, err := dearpost.SealOldEmail(dearpost.SealOldEmailOptions{
		Mail: dearpost.OldEmail{
			To:        recipient,
			WrittenTo: writtenTo,
			Received:  uint64(now.Unix()) / 60 * 60,
			MailFrom:  "fbl@example.org",
			From:      "Feedback <fbl@example.org>",
			Message:   []byte(roleMailMessage),
		},
		EnvelopeID: id, OfficeKey: key, Recipient: bob.record, Prekeys: []dearpost.Prekey{last}, Now: now,
	})
	must(err)
	opened, err := dearpost.OpenOldEmailWith(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { return lastSeed, id == 8 },
		func(m dearpost.OldEmail) ([]dearpost.HybridPublicKey, error) {
			return []dearpost.HybridPublicKey{desc.DomainKey}, nil
		})
	must(err)
	mail := opened.Mail
	data := dearpost.MustMarshal(env)
	sum := sha256.Sum256(data)
	delivery := dearpost.Delivery{From: writtenTo, SHA256: sum[:], Envelope: env}

	// Objects a device refuses whatever signs them.
	bad := map[string]dearpost.OldEmail{}
	for why, w := range map[string]string{
		"written_to is a person's address":            "carol@a.test",
		"written_to is at another domain than office": "abuse@c.test",
		"written_to is not normalized":                "Abuse@a.test",
	} {
		m := mail
		m.WrittenTo = w
		bad[why] = m
	}
	notice := mail
	notice.Undelivered, notice.Message, notice.From, notice.MailFrom = true, nil, "", "example.org"
	bad["a notice is never forwarded"] = notice
	for _, m := range bad {
		if m.CheckShape() == nil {
			panic("bad role mail passes")
		}
	}
	badHex := map[string]string{}
	for why, m := range bad {
		badHex[why] = hx(dearpost.MustMarshal(m))
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description":          "Role mail forwarded to the service address of another post office (PROTOCOL.md, section 12.10). Bob and his last-resort prekey are those of oldmail-v0.1.json. Byte strings are hex. Check signatures by verifying.",
		"now":                  now.Unix(),
		"domain_key_seed":      hx(key.Seed()),
		"descriptor":           hx(dearpost.MustMarshal(desc)),
		"descriptor_signed":    hx(signedBytes(dearpost.TypeOfficeDescriptor, desc)),
		"bob_last_resort_seed": hx(lastSeed),
		"claim_request":        hx(dearpost.MustMarshal(dearpost.ClaimRequest{From: writtenTo, OldEmail: true})),
		"id_key":               hx(idKey),
		"message":              hx([]byte(roleMailMessage)),
		"envelope_id":          hx(id),
		"object":               hx(dearpost.MustMarshal(mail)),
		"object_signed":        hx(signedBytes(dearpost.TypeOldEmail, mail)),
		"envelope":             hx(data),
		"delivery":             hx(dearpost.MustMarshal(delivery)),
		"bad":                  badHex,
	}))
}
