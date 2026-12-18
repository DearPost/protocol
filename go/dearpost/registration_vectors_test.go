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

// TestRegistrationVectors checks testvectors/registration-v0.1.json
// against this implementation.
func TestRegistrationVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/registration-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Register       map[string]string   `json:"register"`
		RegisterHosted map[string]string   `json:"register_hosted"`
		Rebind         map[string]string   `json:"rebind"`
		ClientData     map[string]string   `json:"app_attest_client_data"`
		Move           map[string]string   `json:"move_pointer"`
		DomainOwner    map[string]string   `json:"domain_owner"`
		Skeletons      []map[string]string `json:"skeletons"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := func(m map[string]string, key string) []byte {
		t.Helper()
		b, err := hex.DecodeString(m[key])
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v", key, err)
		}
		return b
	}
	reencodes := func(b []byte, into any) {
		t.Helper()
		if err := Unmarshal(b, into); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(MustMarshal(into), b) {
			t.Fatalf("%T does not encode to the same bytes", into)
		}
	}
	checkBinding := func(m map[string]string, binding []byte, signed []byte) {
		t.Helper()
		if !bytes.Equal(signed, h(m, "binding_signed")) {
			t.Fatal("binding signed bytes differ")
		}
		sum := sha256.Sum256(signed)
		if !bytes.Equal(sum[:], binding) || !bytes.Equal(binding, h(m, "binding")) || BindingNonce(binding) != m["binding_nonce"] {
			t.Fatal("binding differs")
		}
	}

	for _, m := range []map[string]string{v.Register, v.RegisterHosted} {
		var req RegisterRequest
		reencodes(h(m, "request"), &req)
		if err := req.Record.Verify(); err != nil {
			t.Fatal(err)
		}
		signed, _ := SignedBytes(TypeRegisterRequest, req.bindingInput())
		checkBinding(m, req.Binding(), signed)
		// The attestation is not part of the binding.
		req.Attestation = Attestation{}
		if !bytes.Equal(req.Binding(), h(m, "binding")) {
			t.Fatal("the binding depends on the attestation")
		}
	}

	var rb RebindRequest
	reencodes(h(v.Rebind, "request"), &rb)
	signed, _ := SignedBytes(TypeRebindRequest, rb.bindingInput())
	checkBinding(v.Rebind, rb.Binding(), signed)
	newID, _ := SigningKeyFromSeed(h(v.Rebind, "new_identity_seed"))
	if !rb.IdentityKey.Equal(newID.Public()) || !bytes.Equal(newID.Public().Fingerprint(), h(v.Rebind, "new_identity_fingerprint")) {
		t.Fatal("new identity key differs")
	}

	var rec AddressRecord
	reencodes(h(v.Rebind, "record"), &rec)
	if err := rec.Verify(); err != nil {
		t.Fatal(err)
	}
	if s, _ := SignedBytesOf(TypeAddressRecord, rec); !bytes.Equal(s, h(v.Rebind, "record_signed")) {
		t.Fatal("rebind record signed bytes differ")
	}
	activeFrom, _ := strconv.ParseUint(v.Rebind["active_from"], 10, 64)
	if rec.Rebind == nil || rec.Rebind.ActiveFrom != activeFrom || !rec.IdentityKey.Equal(newID.Public()) {
		t.Fatal("rebind record content")
	}
	before := time.Unix(int64(activeFrom)-1, 0)
	if !rec.RebindPending(before) || len(rec.ActiveDevices(before)) != 1 ||
		!bytes.Equal(rec.ActiveDevices(before)[0].DeviceID, rec.Rebind.Previous.Devices[0].DeviceID) {
		t.Fatal("during the hold the old device must be the active one")
	}
	after := time.Unix(int64(activeFrom), 0)
	if rec.RebindPending(after) || !bytes.Equal(rec.ActiveDevices(after)[0].DeviceID, rec.Devices[0].DeviceID) {
		t.Fatal("after the hold the new device must be the active one")
	}
	var cancel AddressRecord
	reencodes(h(v.Rebind, "cancel_record"), &cancel)
	if err := cancel.Verify(); err != nil {
		t.Fatal(err)
	}
	if s, _ := SignedBytesOf(TypeAddressRecord, cancel); !bytes.Equal(s, h(v.Rebind, "cancel_record_signed")) {
		t.Fatal("cancel record signed bytes differ")
	}
	if cancel.Version != rec.Version+1 || cancel.Rebind != nil || !cancel.IdentityKey.Equal(rec.Rebind.Previous.IdentityKey) {
		t.Fatal("cancel record content")
	}
	var alert RebindAlert
	reencodes(h(v.Rebind, "alert"), &alert)
	if !bytes.Equal(alert.IdentityFingerprint, newID.Public().Fingerprint()) || alert.ActiveFrom != activeFrom {
		t.Fatal("alert content")
	}

	cd := v.ClientData
	if !bytes.Equal(h(cd, "binding"), h(v.Register, "binding")) ||
		!bytes.Equal(AppAttestClientData(h(cd, "binding"), h(cd, "device_token")), h(cd, "client_data_hash")) ||
		!bytes.Equal(AppAttestClientData(h(cd, "binding"), nil), h(cd, "client_data_hash_without_token")) ||
		bytes.Equal(h(cd, "client_data_hash"), h(cd, "binding")) {
		t.Fatal("App Attest client data hash differs")
	}

	var move MovePointer
	reencodes(h(v.Move, "pointer"), &move)
	if s, _ := SignedBytesOf(TypeMovePointer, move); !bytes.Equal(s, h(v.Move, "pointer_signed")) {
		t.Fatal("move pointer signed bytes differ")
	}
	if err := move.Verify(rec.Rebind.Previous.IdentityKey); err != nil || move.Address != rec.Address {
		t.Fatalf("move pointer: %v", err)
	}
	var closed ErrorResponse
	reencodes(h(v.Move, "error_response"), &closed)
	if closed.Error != ErrCodeAddressClosed || closed.Move == nil || !bytes.Equal(MustMarshal(*closed.Move), h(v.Move, "pointer")) {
		t.Fatal("address-closed answer")
	}

	if len(v.Skeletons) == 0 {
		t.Fatal("no skeletons")
	}
	for _, s := range v.Skeletons {
		local, _ := SplitAddress(s["address"])
		if NameSkeleton(local) != s["skeleton"] || hex.EncodeToString(SkeletonHash(s["address"])) != s["hash"] {
			t.Errorf("skeleton of %s", s["address"])
		}
	}

	d := v.DomainOwner
	if DomainOwnerName(d["domain"]) != d["txt_name"] || DomainOwnerTXT(h(d, "office_fingerprint"), h(d, "token")) != d["txt_value"] {
		t.Fatal("owner TXT record differs")
	}
	fp, tok, err := ParseDomainOwnerTXT(d["txt_value"])
	if err != nil || !bytes.Equal(fp, h(d, "office_fingerprint")) || !bytes.Equal(tok, h(d, "token")) {
		t.Fatalf("parse owner TXT: %v", err)
	}
}
