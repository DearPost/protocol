package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// genRegistration writes testvectors/registration-v0.1.json: the bindings
// of register and rebind requests (section 9.1), the records of a rebind
// and its cancel (section 6.7), name skeletons (section 4.3) and the owner
// TXT record of a hosted domain (section 5.3).
func genRegistration() {
	bob := makeParty(recipient, "bob")
	pair, _ := dearpost.PrekeyPairFromSeed(seed("bob last resort", dearpost.KEMSeedSize))
	last := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 8, Kind: dearpost.PrekeyLastResort, Public: pair.Public, Expires: created + 7*86400}
	must(last.Sign(bob.device))
	challenge := seed("register challenge", 41)
	grant := seed("hosted grant", 16)

	register := dearpost.RegisterRequest{Record: bob.record, Prekeys: []dearpost.Prekey{last}, Challenge: challenge}
	registerSigned := signedBytes2(dearpost.TypeRegisterRequest, struct {
		Record    dearpost.AddressRecord `cbor:"record"`
		Prekeys   []dearpost.Prekey      `cbor:"prekeys"`
		Challenge []byte                 `cbor:"challenge,omitempty"`
		Grant     []byte                 `cbor:"grant,omitempty"`
	}{register.Record, register.Prekeys, register.Challenge, register.Grant})
	checkBinding(registerSigned, register.Binding())
	register.Attestation = dearpost.Attestation{Kind: dearpost.AttestPlayIntegrity, Token: []byte("integrity token"), SignIn: dearpost.SignInGoogle, IDToken: []byte("id token")}

	hosted := dearpost.RegisterRequest{Record: bob.record, Prekeys: []dearpost.Prekey{last}, Challenge: challenge, Grant: grant}
	hostedSigned := signedBytes2(dearpost.TypeRegisterRequest, struct {
		Record    dearpost.AddressRecord `cbor:"record"`
		Prekeys   []dearpost.Prekey      `cbor:"prekeys"`
		Challenge []byte                 `cbor:"challenge,omitempty"`
		Grant     []byte                 `cbor:"grant,omitempty"`
	}{hosted.Record, hosted.Prekeys, hosted.Challenge, hosted.Grant})
	checkBinding(hostedSigned, hosted.Binding())

	newID, _ := dearpost.SigningKeyFromSeed(seed("bob new identity", 64))
	newDev, _ := dearpost.SigningKeyFromSeed(seed("bob new device", 64))
	rebind := dearpost.RebindRequest{Address: recipient, IdentityKey: newID.Public(), Challenge: challenge}
	rebindSigned := signedBytes2(dearpost.TypeRebindRequest, struct {
		Address     string                   `cbor:"address"`
		IdentityKey dearpost.HybridPublicKey `cbor:"identity_key"`
		Challenge   []byte                   `cbor:"challenge"`
	}{rebind.Address, rebind.IdentityKey, rebind.Challenge})
	checkBinding(rebindSigned, rebind.Binding())
	rebind.Attestation = dearpost.Attestation{Kind: dearpost.AttestAppAttestAssertion, KeyID: seed("app attest key id", 32), Token: []byte("assertion"), SignIn: dearpost.SignInApple, IDToken: []byte("id token")}
	deviceToken := seed("devicecheck token", 48)

	activeFrom := uint64(created + 7*86400 + 1)
	cert := dearpost.DeviceCertificate{V: dearpost.Version, Address: recipient, DeviceID: seed("bob new device id", 16), DeviceKey: newDev.Public(), Created: created, ActiveFrom: activeFrom}
	must(cert.Sign(newID))
	rebound, err := dearpost.NewRebindRecord(dearpost.RebindTicket{Record: bob.record, ActiveFrom: activeFrom}, newID, []dearpost.DeviceCertificate{cert})
	must(err)
	cancel, err := dearpost.CancelRebindRecord(rebound, bob.identity)
	must(err)
	alert := dearpost.RebindAlert{ID: seed("rebind alert", 16), Address: recipient, IdentityFingerprint: newID.Public().Fingerprint(), Version: 2, Requested: created, ActiveFrom: activeFrom}

	var skeletons []map[string]string
	for _, name := range []string{"anna.k", "anna_k", "annak", "rnaria", "b0r1s", "dear-post"} {
		addr := name + "@" + "b.test"
		skeletons = append(skeletons, map[string]string{
			"address":  addr,
			"skeleton": dearpost.NameSkeleton(name),
			"hash":     hx(dearpost.SkeletonHash(addr)),
		})
	}

	move, err := dearpost.NewMovePointer(bob.identity, recipient, "bob@new.test", time.Unix(created+30*86400, 0))
	must(err)
	moveSigned := signedBytes2(dearpost.TypeMovePointer, struct {
		Address string `cbor:"address"`
		To      string `cbor:"to"`
		Issued  uint64 `cbor:"issued"`
	}{move.Address, move.To, move.Issued})

	office, _ := dearpost.SigningKeyFromSeed(seed("hosting office domain key", 64))
	token := seed("owner token", 16)

	v := map[string]any{
		"description": "DearPost v0.1 registration test vectors. Byte strings are hex. Signatures with ML-DSA are randomized, so check them by verifying, not by comparing bytes. Bob's keys and record are those of v0.1.json.",
		"register": map[string]string{
			"request":        hx(dearpost.MustMarshal(register)),
			"binding_signed": hx(registerSigned),
			"binding":        hx(register.Binding()),
			"binding_nonce":  dearpost.BindingNonce(register.Binding()),
		},
		"register_hosted": map[string]string{
			"request":        hx(dearpost.MustMarshal(hosted)),
			"binding_signed": hx(hostedSigned),
			"binding":        hx(hosted.Binding()),
			"binding_nonce":  dearpost.BindingNonce(hosted.Binding()),
		},
		"rebind": map[string]string{
			"new_identity_seed":        hx(newID.Seed()),
			"new_device_seed":          hx(newDev.Seed()),
			"request":                  hx(dearpost.MustMarshal(rebind)),
			"binding_signed":           hx(rebindSigned),
			"binding":                  hx(rebind.Binding()),
			"binding_nonce":            dearpost.BindingNonce(rebind.Binding()),
			"active_from":              fmt.Sprint(activeFrom),
			"record":                   hx(dearpost.MustMarshal(rebound)),
			"record_signed":            hx(signedBytes(dearpost.TypeAddressRecord, rebound)),
			"cancel_record":            hx(dearpost.MustMarshal(cancel)),
			"cancel_record_signed":     hx(signedBytes(dearpost.TypeAddressRecord, cancel)),
			"alert":                    hx(dearpost.MustMarshal(alert)),
			"new_identity_fingerprint": hx(newID.Public().Fingerprint()),
		},
		"app_attest_client_data": map[string]string{
			"binding":                        hx(register.Binding()),
			"device_token":                   hx(deviceToken),
			"client_data_hash":               hx(dearpost.AppAttestClientData(register.Binding(), deviceToken)),
			"client_data_hash_without_token": hx(dearpost.AppAttestClientData(register.Binding(), nil)),
		},
		"skeletons": skeletons,
		"move_pointer": map[string]string{
			"pointer":        hx(dearpost.MustMarshal(move)),
			"pointer_signed": hx(moveSigned),
			"error_response": hx(dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Move: &move})),
		},
		"domain_owner": map[string]string{
			"domain":             "example.org",
			"txt_name":           dearpost.DomainOwnerName("example.org"),
			"office_fingerprint": hx(office.Public().Fingerprint()),
			"token":              hx(token),
			"txt_value":          dearpost.DomainOwnerTXT(office.Public().Fingerprint(), token),
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}

func signedBytes2(t string, v any) []byte {
	b, err := dearpost.SignedBytes(t, v)
	must(err)
	return b
}

// checkBinding makes sure the vectors describe what the library does.
func checkBinding(signed, binding []byte) {
	if !bytes.Equal(sha(signed), binding) {
		panic("binding is not SHA-256 of the signed bytes")
	}
}
