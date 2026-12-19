package main

import (
	"encoding/json"
	"os"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/vrf"
)

// Service address vectors (testvectors/service-v0.1.json, PROTOCOL.md,
// section 5.4): the descriptor of Bob's post office, which names Bob as the
// address that answers for its service addresses, which addresses lead to
// him, and a letter that Alice wrote to one of them.

func genService() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	const domain, writtenTo = "b.test", "abuse@b.test"

	key, err := dearpost.SigningKeyFromSeed(seed("b.test domain key", 64))
	must(err)
	vrfKey, err := vrf.NewPrivateKey(seed("b.test vrf", vrf.SecretKeySize))
	must(err)
	desc := func(service string) dearpost.OfficeDescriptor {
		d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: domain, API: "https://post.b.test", KT: true, KTLog: domain, VRFKey: vrfKey.Public(),
			Registration: dearpost.RegistrationClosed, ServiceAddress: service, ValidUntil: created + 30*86400}
		must(d.Sign(key))
		return d
	}
	d := desc(recipient)

	var cases []map[string]any
	add := func(d dearpost.OfficeDescriptor, address, why string) {
		to, _ := d.ServiceAddressOf(address)
		cases = append(cases, map[string]any{"service_address": d.ServiceAddress, "address": address, "to": to, "why": why})
	}
	for _, name := range dearpost.ServiceNames {
		add(d, name+"@"+domain, "a service name at this domain")
	}
	add(d, "carol@"+domain, "a person's name is never redirected")
	add(d, "p0stmaster@"+domain, "only names exactly as listed")
	add(d, "abuse@a.test", "another domain")
	add(desc(""), writtenTo, "the post office names no address")
	add(desc("support@b.test"), writtenTo, "a service name cannot answer for the others")
	add(desc("Bob@b.test"), writtenTo, "not normalized")
	add(desc("post@other.example"), writtenTo, "an address at another post office")

	prekeySeed := seed("bob prekey", dearpost.KEMSeedSize)
	pair, err := dearpost.PrekeyPairFromSeed(prekeySeed)
	must(err)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))
	letter := dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: "Someone writes to me after I blocked them.", WrittenTo: writtenTo}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter: letter, SenderCert: alice.cert, SenderKey: alice.device, Recipient: bob.record,
		Prekeys: []dearpost.Prekey{prekey}, Now: time.Unix(created+60, 0),
	})
	must(err)

	var labels []map[string]string
	for _, w := range []string{writtenTo, "support@other.example", "", "carol@b.test", "Abuse@b.test", "abuse", "abuse@b.test\nFrom: carol@b.test"} {
		l := letter
		l.WrittenTo = w
		labels = append(labels, map[string]string{"written_to": w, "shown": l.ServiceAddress()})
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description":       "Service addresses (PROTOCOL.md, section 5.4). Alice, Bob and Bob's prekey are those of v0.1.json. Byte strings are hex. Check signatures by verifying.",
		"now":               created + 60,
		"names":             dearpost.ServiceNames,
		"domain_key_seed":   hx(key.Seed()),
		"descriptor":        hx(dearpost.MustMarshal(d)),
		"descriptor_signed": hx(signedBytes(dearpost.TypeOfficeDescriptor, d)),
		"redirects":         cases,
		"letter":            hx(dearpost.MustMarshal(letter)),
		"envelope":          hx(dearpost.MustMarshal(env)),
		"labels":            labels,
	}))
}
