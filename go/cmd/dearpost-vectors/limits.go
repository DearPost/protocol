package main

import (
	"encoding/json"
	"net/http"
	"os"

	"github.com/DearPost/protocol/go/dearpost"
)

// Vectors of the limits (testvectors/limits-v0.1.json, PROTOCOL.md, sections
// 5.3, 6.8, 6.9, 9.1 and 9.9): what a refusal, the settings and the answer to
// a deletion say about when more comes back, and a hosted domain handed over.
// Nothing here is signed, so the file is the same every time.

func genLimits() {
	const (
		now  = created + 30*86400
		week = now + 7*86400
	)
	hex := func(v any) string { return hx(dearpost.MustMarshal(v)) }
	n := func(v uint64) *uint64 { return &v }

	var refusals []map[string]any
	refusal := func(why, code string, until uint64) {
		refusals = append(refusals, map[string]any{"why": why, "status": http.StatusForbidden, "error": code, "until": until,
			"body": hex(dearpost.ErrorResponse{Error: code, Until: until})})
	}
	refusal("every place is held by an address in use: delete one or choose another post office", dearpost.ErrCodeAccountLimit, 0)
	refusal("the place of a deleted address comes back", dearpost.ErrCodeAccountLimit, week)
	refusal("the device may register again", dearpost.ErrCodeDeviceLimit, now+12*86400)
	refusal("the next changes come", dearpost.ErrCodeChangeLimit, week)

	var settings []map[string]any
	answer := func(why string, s dearpost.SettingsResponse) {
		s.OldEmailHere = true
		settings = append(settings, map[string]any{"why": why, "body": hex(s)})
	}
	answer("nothing used but the address itself", dearpost.SettingsResponse{ChangesLeft: n(3), OwnDomainChangesLeft: n(10), AddressesLeft: n(2), OwnDomainAddressesLeft: n(10)})
	answer("no change left, and a place that comes back", dearpost.SettingsResponse{
		ChangesLeft: n(0), ChangesNext: week, OwnDomainChangesLeft: n(10), AddressesLeft: n(0), AddressesNext: week + 86400, OwnDomainAddressesLeft: n(10)})
	answer("the same on the person's own domains", dearpost.SettingsResponse{
		ChangesLeft: n(3), OwnDomainChangesLeft: n(0), OwnDomainChangesNext: week, AddressesLeft: n(2), OwnDomainAddressesLeft: n(0), OwnDomainAddressesNext: week + 86400})
	answer("a place comes back while others are left", dearpost.SettingsResponse{ChangesLeft: n(3), OwnDomainChangesLeft: n(10), AddressesLeft: n(1), AddressesNext: week, OwnDomainAddressesLeft: n(10)})
	answer("a post office that counts nothing, or one from before these fields", dearpost.SettingsResponse{})

	alert := dearpost.DomainAlert{ID: seed("alert id", 16), Domain: "example.org", Event: dearpost.DomainEventHandedOver, At: now, To: "vera@example.org"}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description": "Limits and when more comes back (PROTOCOL.md, sections 5.3, 6.8, 6.9, 9.1 and 9.9). Byte strings are hex; times are Unix times, 0 for one that is absent.",
		"now":         now,
		"refusals":    refusals,
		"settings":    settings,
		"deletions": []map[string]any{
			{"why": "the place comes back with the deletion", "at": week, "place_at": week, "body": hex(dearpost.DeletionResponse{At: week, PlaceAt: week})},
			{"why": "the place comes back later", "at": week, "place_at": now + 30*86400, "body": hex(dearpost.DeletionResponse{At: week, PlaceAt: now + 30*86400})},
			{"why": "the address holds no place", "at": week, "place_at": 0, "body": hex(dearpost.DeletionResponse{At: week})},
		},
		"hand_over": map[string]any{
			"domain": alert.Domain, "to": alert.To,
			"request": hex(dearpost.HandOverRequest{To: alert.To}),
			"item":    hex(dearpost.InboxItem{Kind: dearpost.ItemDomain, Domain: &alert}),
		},
	}))
}
