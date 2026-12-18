package dearpost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestOldMailVectors checks testvectors/oldmail-v0.1.json against this
// implementation: every object re-encodes to the same bytes, signed bytes
// match, signatures verify, the old email opens with Bob's last-resort
// prekey, and the reference tags and ids are reproduced.
func TestOldMailVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/oldmail-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	v := map[string]map[string]string{}
	for k, m := range top {
		var sec map[string]string
		if json.Unmarshal(m, &sec) == nil {
			v[k] = sec
		}
	}
	base := loadBaseVectors(t)
	h := func(sec, key string) []byte {
		t.Helper()
		b, err := hex.DecodeString(v[sec][key])
		if err != nil || len(b) == 0 {
			t.Fatalf("%s.%s: %v", sec, key, err)
		}
		return b
	}
	// decode checks that bytes decode into out and encode back unchanged.
	decode := func(name string, b []byte, out any) {
		t.Helper()
		if err := Unmarshal(b, out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(MustMarshal(out), b) {
			t.Fatalf("%s does not re-encode to the same bytes", name)
		}
	}
	signedEqual := func(name, typ string, obj any, want []byte) {
		t.Helper()
		got, err := SignedBytesOf(typ, obj)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: signed bytes differ: %v", name, err)
		}
	}

	var bobRec, aliceRec AddressRecord
	decode("bob record", base("bob", "address_record"), &bobRec)
	decode("alice record", base("alice", "address_record"), &aliceRec)
	bobDevice := base("bob", "device_id")

	// Acceptances.
	ts, _ := strconv.ParseInt(v["acceptance"]["time"], 10, 64)
	now := time.Unix(ts, 0)
	exp, _ := strconv.ParseUint(v["acceptance"]["expires"], 10, 64)
	if AcceptanceExpiry(now) != exp {
		t.Fatal("acceptance expiry differs")
	}
	epoch, _ := strconv.ParseUint(v["acceptance"]["epoch"], 10, 32)
	if AcceptanceKeyEpoch(now) != uint32(epoch) {
		t.Fatal("acceptance key epoch differs")
	}
	keys := map[string][]byte{"a.test": h("acceptance", "a_key"), "b.test": h("acceptance", "b_key")}
	acc := func(name, from, to, office string) Acceptance {
		t.Helper()
		var a Acceptance
		decode(name, h("acceptance", name), &a)
		if a.CheckShape() != nil || !a.Current(now) || a.From != from || a.To != to || a.Office != office ||
			!bytes.Equal(a.Tag, ReferenceAcceptanceTag(keys[office], uint32(epoch), from, to, office, exp)) {
			t.Fatalf("%s differs", name)
		}
		return a
	}
	bobByB := acc("bob_wrote_by_b", "bob@b.test", "alice@a.test", "b.test")
	bobByA := acc("bob_wrote_by_a", "bob@b.test", "alice@a.test", "a.test")
	aliceByA := acc("alice_wrote_by_a", "alice@a.test", "bob@b.test", "a.test")
	aliceByB := acc("alice_wrote_by_b", "alice@a.test", "bob@b.test", "b.test")
	same := func(a, b Acceptance) bool { return bytes.Equal(MustMarshal(a), MustMarshal(b)) }
	replyBytes := h("acceptance", "reply_envelope")
	var reply Envelope
	decode("reply", replyBytes, &reply)
	if reply.CheckShape() != nil || !bytes.Equal(MustMarshal(reply), replyBytes) {
		t.Fatal("reply envelope differs")
	}
	post, err := ParsePostMeta(v["acceptance"]["reply_post_meta"])
	if err != nil || len(post.Acceptances) != 2 || !same(post.Acceptances[0], bobByB) || !same(post.Acceptances[1], bobByA) {
		t.Fatalf("acceptances of the reply differ: %v", err)
	}
	prekeySeed := h("office", "bob_prekey_seed")
	opened, err := Open(reply, "bob@b.test", bobDevice, func(id uint64) ([]byte, bool) { return prekeySeed, id == 7 })
	if err != nil || opened.Signed.Letter.Body != v["acceptance"]["reply_body"] {
		t.Fatalf("reply does not open: %v", err)
	}
	// The envelope goes from device to device unchanged: the delivery and
	// the inbox item hold the bytes the device posted.
	deliveryBytes := h("acceptance", "reply_delivery")
	var d Delivery
	decode("reply delivery", deliveryBytes, &d)
	meta, err := d.DecodeMeta()
	if err != nil || meta.Acceptance == nil || !same(*meta.Acceptance, aliceByA) || len(meta.Acceptances) != 1 ||
		!same(meta.Acceptances[0], bobByB) || meta.ReportTag != nil || !bytes.HasSuffix(deliveryBytes, replyBytes) ||
		!bytes.Equal(d.SHA256, sha256Of(replyBytes)) {
		t.Fatalf("reply delivery differs: %v", err)
	}
	var item InboxItem
	decode("reply inbox item", h("acceptance", "reply_inbox_item"), &item)
	if item.Envelope == nil || !bytes.Equal(MustMarshal(*item.Envelope), replyBytes) || len(item.Acceptances) != 2 ||
		!same(item.Acceptances[1], aliceByB) {
		t.Fatal("reply inbox item differs")
	}
	var acr, ccr ClaimRequest
	decode("claim with acceptance", h("acceptance", "claim_with_accept"), &acr)
	decode("client claim", h("acceptance", "client_claim"), &ccr)
	if acr.From != "alice@a.test" || acr.CheckShape() != nil || ccr.From != "" || len(ccr.Acceptances) != 2 || ccr.CheckShape() != nil {
		t.Fatal("claims with acceptances differ")
	}

	// Settings.
	var st AddressSettings
	decode("settings", h("settings", "settings"), &st)
	signedEqual("settings", TypeAddressSettings, st, h("settings", "settings_signed"))
	if err := st.Verify(bobRec); err != nil || st.OldEmail || st.Language != "ru" || st.Version != 1 {
		t.Fatalf("settings %+v %v", st, err)
	}
	var sr SettingsResponse
	decode("settings response", h("settings", "settings_response"), &sr)
	var def AddressSettings
	decode("default settings", h("settings", "defaults"), &def)
	if !def.OldEmail || def.Language != DefaultLanguage {
		t.Fatalf("defaults %+v", def)
	}

	// Old email.
	officeKey, err := SigningKeyFromSeed(h("office", "domain_key_seed"))
	if err != nil || !bytes.Equal(MustMarshal(officeKey.Public()), h("office", "domain_public_cbor")) {
		t.Fatal("office key differs")
	}
	message := h("old_email", "message")
	id := ReferenceOldEmailID(h("old_email", "id_key"), "bob@b.test", v["old_email"]["mail_from"], message)
	if !bytes.Equal(id, h("old_email", "envelope_id")) {
		t.Fatal("old email id differs")
	}
	var obj OldEmail
	decode("old email", h("old_email", "object"), &obj)
	signedEqual("old email", TypeOldEmail, obj, h("old_email", "object_signed"))
	var env Envelope
	decode("old email envelope", h("old_email", "envelope"), &env)
	last := h("office", "bob_last_resort_seed")
	om, err := OpenOldEmail(env, "bob@b.test", bobDevice, func(id uint64) ([]byte, bool) { return last, id == 8 }, officeKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(om.Mail), h("old_email", "object")) || !bytes.Equal(om.Mail.Message, message) ||
		!bytes.Equal(om.Mail.EnvelopeID, id) || om.PrekeyID != 8 || strconv.FormatUint(om.Mail.Received, 10) != v["old_email"]["received"] {
		t.Fatal("opened old email differs")
	}
	if _, err := Open(env, "bob@b.test", bobDevice, func(id uint64) ([]byte, bool) { return last, id == 8 }); err == nil {
		t.Fatal("old email opens as a letter")
	}
	// The notice of an old email that could not be delivered, from a
	// sender SPF authenticated, signs the same fields with "undelivered",
	// the sender's domain alone, and no From or message.
	notice := obj
	notice.EnvelopeID, notice.Message, notice.Undelivered, notice.Sig = h("old_email", "notice_id"), nil, true, HybridSignature{}
	notice.MailFrom, notice.From = obj.SenderDomain(), ""
	if notice.CheckShape() != nil {
		t.Fatal("notice shape")
	}
	signedEqual("notice", TypeOldEmail, notice, h("old_email", "notice_signed"))
	if string(SanitizeHeaderText(h("old_email", "dirty_header"))) != v["old_email"]["sanitized"] {
		t.Fatal("sanitized header text differs")
	}

	// Reference tags.
	day, _ := strconv.ParseUint(v["tags"]["day"], 10, 32)
	envID := h("tags", "envelope_id")
	delivery := ReferenceDeliveryTag(h("tags", "delivery_tag_key"), uint32(day), envID, v["tags"]["sender"], v["tags"]["recipient_domain"])
	if !bytes.Equal(delivery, h("tags", "delivery_tag")) {
		t.Fatal("delivery tag differs")
	}
	if !bytes.Equal(ReferenceReportTag(h("tags", "report_tag_key"), uint32(day), envID, v["tags"]["sender"], v["tags"]["recipient"], delivery), h("tags", "report_tag")) {
		t.Fatal("report tag differs")
	}
	if !bytes.Equal(ReferenceReportTag(h("tags", "report_tag_key"), uint32(day), envID, v["tags"]["local_sender"], v["tags"]["recipient"], nil), h("tags", "local_report_tag")) {
		t.Fatal("local report tag differs")
	}

	// Requests.
	var rep Report
	decode("report", h("requests", "report"), &rep)
	var fr FederatedReport
	decode("federated report", h("requests", "federated_report"), &fr)
	if rep.CheckShape() != nil || fr.CheckShape() != nil || !bytes.Equal(fr.ReportTag, delivery) {
		t.Fatal("reports do not check")
	}
	var cr ClaimRequest
	decode("claim request", h("requests", "claim_request"), &cr)
	var lr LookupRequest
	decode("lookup request", h("requests", "lookup_request"), &lr)
}

// loadBaseVectors returns a getter for hex values of v0.1.json.
func loadBaseVectors(t *testing.T) func(sec, key string) []byte {
	raw, err := os.ReadFile("../../testvectors/v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	return func(sec, key string) []byte {
		t.Helper()
		var m map[string]string
		json.Unmarshal(top[sec], &m)
		b, err := hex.DecodeString(m[key])
		if err != nil || len(b) == 0 {
			t.Fatalf("v0.1.json %s.%s: %v", sec, key, err)
		}
		return b
	}
}

func TestReferenceTags(t *testing.T) {
	key := []byte("k")
	id := make([]byte, EnvelopeIDSize)
	d := ReferenceDeliveryTag(key, 20454, id, "alice@a.test", "b.test")
	if len(d) != 4+TagMACSize || len(d) > MaxDeliveryTag {
		t.Fatalf("delivery tag of %d bytes", len(d))
	}
	r := ReferenceReportTag(key, 20454, id, "alice@a.test", "bob@b.test", d)
	if len(r) != 2*(4+TagMACSize) || len(r) > MaxReportTag || !bytes.Equal(r[4+TagMACSize:], d) {
		t.Fatalf("report tag of %d bytes", len(r))
	}
	// Every input is bound, and splits do not collide.
	if bytes.Equal(ReferenceDeliveryTag(key, 20454, id, "alice@a.test", "b.tesT"), d) ||
		bytes.Equal(ReferenceDeliveryTag(key, 20455, id, "alice@a.test", "b.test"), d) ||
		bytes.Equal(KeyedMAC(key, []byte("ab"), []byte("c")), KeyedMAC(key, []byte("a"), []byte("bc"))) {
		t.Fatal("tag inputs are not bound")
	}
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}
