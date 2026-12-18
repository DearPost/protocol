package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Vectors of old email, address settings, acceptances, reports and the
// reference tags (sections 9.8, 9.9, 10.3, 10.5, 12 and 13), written to
// testvectors/oldmail-v0.1.json. Bob and Alice are the parties of
// v0.1.json; b.test is Bob's post office.

const officeDomain = "b.test"

func officeKey() *dearpost.SigningKey {
	k, err := dearpost.SigningKeyFromSeed(seed("office b.test domain", 64))
	must(err)
	return k
}

// oldEmailMessage is the message as the post office received it, with the
// trace fields it added in front.
const oldEmailMessage = "Return-Path: <friend@example.org>\r\n" +
	"Received: from mail.example.org by b.test with ESMTPS; Thu, 1 Jan 2026 00:02:00 +0000\r\n" +
	"From: Friend <friend@example.org>\r\n" +
	"To: bob@b.test\r\n" +
	"Subject: Hello\r\n" +
	"\r\n" +
	"Dear Bob,\r\nI write from my ordinary address.\r\n"

func genOldMail() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	office := officeKey()
	lastSeed := seed("bob last resort", dearpost.KEMSeedSize)
	lastPair, _ := dearpost.PrekeyPairFromSeed(lastSeed)
	last := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 8, Kind: dearpost.PrekeyLastResort, Public: lastPair.Public, Expires: created + 7*86400}
	must(last.Sign(bob.device))
	prekeySeed := seed("bob prekey", dearpost.KEMSeedSize)
	pair, _ := dearpost.PrekeyPairFromSeed(prekeySeed)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))
	now := time.Unix(created+120, 0)

	// Acceptances (section 13.2). Bob wrote to Alice earlier: b.test issued
	// one when it took his letter, a.test one when it delivered it. Alice's
	// device posts the reply with both in its meta; each post office checks
	// its own. a.test passes the envelope on unchanged, with b.test's
	// acceptance and its own statement that Alice wrote to Bob in the
	// delivery's meta; b.test gives Bob's device the same envelope and both
	// statements about Alice next to it.
	aKey := seed("office a.test acceptance key", 32)
	bKey := seed("office b.test acceptance key", 32)
	expires := dearpost.AcceptanceExpiry(now)
	epoch := dearpost.AcceptanceKeyEpoch(now)
	accept := func(key []byte, from, to, office string) dearpost.Acceptance {
		return dearpost.Acceptance{V: dearpost.Version, From: from, To: to, Office: office, Expires: expires,
			Tag: dearpost.ReferenceAcceptanceTag(key, epoch, from, to, office, expires)}
	}
	bobByB := accept(bKey, recipient, sender, officeDomain)
	bobByA := accept(aKey, recipient, sender, "a.test")
	aliceByA := accept(aKey, sender, recipient, "a.test")
	aliceByB := accept(bKey, sender, recipient, officeDomain)
	replyBody := "Dear Bob,\nthank you for your letter."
	reply, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 120, Body: replyBody},
		SenderCert: alice.cert,
		SenderKey:  alice.device,
		Recipient:  bob.record,
		Prekeys:    []dearpost.Prekey{prekey},
		Now:        now,
	})
	must(err)
	replyPostMeta, err := dearpost.PostMeta{Acceptances: []dearpost.Acceptance{bobByB, bobByA}}.Header()
	must(err)
	replyMeta, err := dearpost.DeliveryMeta{Acceptance: &aliceByA, Acceptances: []dearpost.Acceptance{bobByB}}.Encode()
	must(err)
	replySum := sha256.Sum256(dearpost.MustMarshal(reply))
	replyDelivery := dearpost.Delivery{Envelope: reply, From: sender, Meta: replyMeta, SHA256: replySum[:]}
	replyItem := dearpost.InboxItem{Kind: dearpost.ItemEnvelope, Envelope: &reply, Acceptances: []dearpost.Acceptance{aliceByA, aliceByB}}

	// Settings: Bob turns old email off, refusals in Russian.
	settings := dearpost.AddressSettings{Address: recipient, Version: 1, OldEmail: false, Language: "ru"}
	must(settings.Sign(bob.deviceID, bob.device))
	settingsResp := dearpost.SettingsResponse{Settings: &settings, OldEmailHere: true, Languages: []string{"en", "ru"}}

	// Old email, sealed to Bob's last-resort prekey.
	idKey := seed("office b.test old email id key", 32)
	id := dearpost.ReferenceOldEmailID(idKey, recipient, "friend@example.org", []byte(oldEmailMessage))
	mail := dearpost.OldEmail{
		To:       recipient,
		Received: uint64(created+120) / 60 * 60,
		MailFrom: "friend@example.org",
		From:     string(dearpost.SanitizeHeaderText([]byte("Friend <friend@example.org>"))),
		Message:  []byte(oldEmailMessage),
	}
	oldEnv, err := dearpost.SealOldEmail(dearpost.SealOldEmailOptions{
		Mail: mail, EnvelopeID: id, OfficeKey: office, Recipient: bob.record,
		Prekeys: []dearpost.Prekey{last}, Now: now,
	})
	must(err)
	opened, err := dearpost.OpenOldEmail(oldEnv, recipient, bob.deviceID, func(pid uint64) ([]byte, bool) { return lastSeed, pid == 8 }, office.Public())
	must(err)
	signedMail := opened.Mail
	// A notice that an old email from a sender SPF authenticated could not
	// be delivered (section 12.7): the sender's domain only, and no From.
	notice := dearpost.OldEmail{
		V:           dearpost.Version,
		To:          recipient,
		EnvelopeID:  seed("undelivered notice id", dearpost.EnvelopeIDSize),
		Received:    mail.Received,
		MailFrom:    mail.SenderDomain(),
		Office:      officeDomain,
		Undelivered: true,
	}
	must(notice.CheckShape())

	// Header text that must be sanitized.
	dirty := []byte("Fri\x00end \xc2\x85\xe2\x80\xaeReversed\xe2\x80\xac \xff<f@example.org>\tx")

	// Reference tags: Alice at a.test wrote a first letter to Bob at
	// b.test; and a first letter from carol@b.test to Bob, local to b.test.
	envID := seed("tag envelope id", dearpost.EnvelopeIDSize)
	day := dearpost.TagDay(now)
	fedKey := seed("office a.test delivery tag key", 32)
	tagKey := seed("office b.test report tag key", 32)
	delivery := dearpost.ReferenceDeliveryTag(fedKey, day, envID, sender, officeDomain)
	remoteTag := dearpost.ReferenceReportTag(tagKey, day, envID, sender, recipient, delivery)
	localTag := dearpost.ReferenceReportTag(tagKey, day, envID, "carol@b.test", recipient, nil)

	report := dearpost.Report{Sender: sender, EnvelopeID: envID, Reason: dearpost.ReportAbuse, ReportTag: remoteTag}
	fedReport := dearpost.FederatedReport{Sender: sender, EnvelopeID: envID, Reason: dearpost.ReportAbuse, ReportTag: delivery}

	v := map[string]any{
		"description": "DearPost v0.1 test vectors for acceptances, address settings, old email, reports and the reference tags. " +
			"Bob, Alice and their seeds are those of v0.1.json. All byte strings are hex. Signatures are randomized: check them by verifying.",
		"office": map[string]string{
			"domain":               officeDomain,
			"domain_key_seed":      hx(seed("office b.test domain", 64)),
			"domain_public_cbor":   hx(dearpost.MustMarshal(office.Public())),
			"bob_last_resort_seed": hx(lastSeed),
			"bob_prekey_seed":      hx(prekeySeed),
		},
		"acceptance": map[string]string{
			"time":              fmt.Sprint(now.Unix()),
			"expires":           fmt.Sprint(expires),
			"epoch":             fmt.Sprint(epoch),
			"a_key":             hx(aKey),
			"b_key":             hx(bKey),
			"bob_wrote_by_b":    hx(dearpost.MustMarshal(bobByB)),
			"bob_wrote_by_a":    hx(dearpost.MustMarshal(bobByA)),
			"alice_wrote_by_a":  hx(dearpost.MustMarshal(aliceByA)),
			"alice_wrote_by_b":  hx(dearpost.MustMarshal(aliceByB)),
			"reply_body":        replyBody,
			"reply_envelope":    hx(dearpost.MustMarshal(reply)),
			"reply_post_meta":   replyPostMeta,
			"reply_delivery":    hx(dearpost.MustMarshal(replyDelivery)),
			"reply_inbox_item":  hx(dearpost.MustMarshal(replyItem)),
			"claim_with_accept": hx(dearpost.MustMarshal(dearpost.ClaimRequest{From: sender, Acceptances: []dearpost.Acceptance{bobByB}})),
			"client_claim":      hx(dearpost.MustMarshal(dearpost.ClaimRequest{Acceptances: []dearpost.Acceptance{bobByB, bobByA}})),
		},
		"settings": map[string]string{
			"settings":          hx(dearpost.MustMarshal(settings)),
			"settings_signed":   hx(signedBytes(dearpost.TypeAddressSettings, settings)),
			"settings_response": hx(dearpost.MustMarshal(settingsResp)),
			"defaults":          hx(dearpost.MustMarshal(dearpost.DefaultSettings(recipient))),
		},
		"old_email": map[string]string{
			"id_key":        hx(idKey),
			"message":       hx([]byte(oldEmailMessage)),
			"mail_from":     mail.MailFrom,
			"envelope_id":   hx(id),
			"received":      fmt.Sprint(mail.Received),
			"object":        hx(dearpost.MustMarshal(signedMail)),
			"object_signed": hx(signedBytes(dearpost.TypeOldEmail, signedMail)),
			"envelope":      hx(dearpost.MustMarshal(oldEnv)),
			"notice_id":     hx(notice.EnvelopeID),
			"notice_signed": hx(signedBytes(dearpost.TypeOldEmail, notice)),
			"dirty_header":  hx(dirty),
			"sanitized":     string(dearpost.SanitizeHeaderText(dirty)),
		},
		"tags": map[string]string{
			"day":              fmt.Sprint(day),
			"envelope_id":      hx(envID),
			"sender":           sender,
			"recipient":        recipient,
			"recipient_domain": officeDomain,
			"delivery_tag_key": hx(fedKey),
			"report_tag_key":   hx(tagKey),
			"delivery_tag":     hx(delivery),
			"report_tag":       hx(remoteTag),
			"local_sender":     "carol@b.test",
			"local_report_tag": hx(localTag),
		},
		"requests": map[string]string{
			"report":           hx(dearpost.MustMarshal(report)),
			"federated_report": hx(dearpost.MustMarshal(fedReport)),
			"claim_request":    hx(dearpost.MustMarshal(dearpost.ClaimRequest{From: sender})),
			"lookup_request":   hx(dearpost.MustMarshal(dearpost.LookupRequest{From: sender})),
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}

// openOldMail opens an old email envelope sealed by another implementation
// to Bob's last-resort prekey and signed with the b.test domain key.
func openOldMail(path string) {
	raw, err := os.ReadFile(path)
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	must(err)
	var env dearpost.Envelope
	must(dearpost.Unmarshal(data, &env))
	bob := makeParty(recipient, "bob")
	lastSeed := seed("bob last resort", dearpost.KEMSeedSize)
	opened, err := dearpost.OpenOldEmail(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { return lastSeed, id == 8 }, officeKey().Public())
	must(err)
	if !bytesEqual(dearpost.MustMarshal(env), data) {
		fmt.Fprintln(os.Stderr, "warning: envelope does not re-encode to the same bytes")
		os.Exit(1)
	}
	fmt.Printf("opened old email %x from %q: %d bytes\n", env.EnvelopeID, opened.Mail.MailFrom, len(opened.Mail.Message))
}
