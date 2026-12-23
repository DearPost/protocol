package main

import (
	"encoding/json"
	"os"

	"github.com/DearPost/protocol/go/dearpost"
)

// Invitation link vectors (testvectors/invitation-v0.1.json, PROTOCOL.md,
// section 7.5): links every reader takes, with what they carry, and links
// every reader refuses. The CBOR of the refused links is written by hand,
// because no conforming encoder writes it.

// cborHead is the shortest head of a CBOR item of the given major type
// and argument.
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }

// cborMap encodes the entries in the order given, which need not be the
// deterministic one.
func cborMap(entries ...[2][]byte) []byte {
	out := cborHead(5, len(entries))
	for _, e := range entries {
		out = append(append(out, e[0]...), e[1]...)
	}
	return out
}

func entry(key string, value []byte) [2][]byte { return [2][]byte{cborText(key), value} }

func genInvitation() {
	const base = dearpost.InviteLinkBase
	fp := seed("invitation identity fingerprint", 32)
	token := seed("invitation token", 16)
	link := func(raw []byte) string { return base + "#" + dearpost.B64(raw) }
	// The fields in the deterministic order: "qr", "token", "address",
	// "identity_fingerprint" (shorter keys first, PROTOCOL.md 3.2).
	qr := entry("qr", []byte{0xf5})
	tok := entry("token", cborBytes(token))
	addr := entry("address", cborText(sender))
	fprint := entry("identity_fingerprint", cborBytes(fp))

	var valid []map[string]any
	ok := func(why, l string, inv dearpost.Invitation, reencodes bool) {
		c := map[string]any{"why": why, "link": l, "address": inv.Address, "identity_fingerprint": hx(inv.IdentityFingerprint), "token": hx(inv.Token), "qr": inv.QR, "reencodes": reencodes}
		got, err := dearpost.ParseInvitationLink(l)
		must(err)
		if got.Address != inv.Address || hx(got.IdentityFingerprint) != hx(inv.IdentityFingerprint) || hx(got.Token) != hx(inv.Token) || got.QR != inv.QR {
			panic("invitation vector does not parse to what it says: " + why)
		}
		if (got.Link(base) == l) != reencodes {
			panic("invitation vector re-encodes otherwise than it says: " + why)
		}
		valid = append(valid, c)
	}
	invite := dearpost.Invitation{Address: sender, IdentityFingerprint: fp, Token: token}
	shown := invite
	shown.QR = true
	refusal := dearpost.Invitation{Address: sender, IdentityFingerprint: fp}
	ok("the link of the Invite button: it only invites", invite.Link(base), invite, true)
	ok("the link a QR code on the screen holds: opened by any means, it compares the key by the code", shown.Link(base), shown, true)
	ok("the link of a refusal of old email: no token, a language before the #", refusal.RefusalLink(base, "ru"), refusal, false)
	ok("a field of a later version: ignored", link(cborMap(qr, entry("ext", cborText("later")), tok, addr, fprint)), shown, false)
	if string(dearpost.MustMarshal(shown)) != string(cborMap(qr, tok, addr, fprint)) {
		panic("the QR mark is not encoded as the vectors say")
	}

	var invalid []map[string]any
	bad := func(why, l string) {
		if _, err := dearpost.ParseInvitationLink(l); err == nil {
			panic("invitation vector parses: " + why)
		}
		invalid = append(invalid, map[string]any{"why": why, "link": l})
	}
	mark := func(v []byte) []byte { return cborMap(entry("qr", v), tok, addr, fprint) }
	bad(`"qr" false: the mark is true or absent`, link(mark([]byte{0xf4})))
	bad(`"qr" null`, link(mark([]byte{0xf6})))
	bad(`"qr" 1`, link(mark([]byte{0x01})))
	bad(`"qr" the text "true"`, link(mark(cborText("true"))))
	bad(`"qr" an empty byte string`, link(mark(cborBytes(nil))))
	bad("keys out of the deterministic order", link(cborMap(addr, fprint, qr, tok)))
	bad(`"qr" twice`, link(cborMap(qr, qr, tok, addr, fprint)))
	bad("an identity fingerprint of 31 bytes", link(cborMap(qr, tok, addr, entry("identity_fingerprint", cborBytes(fp[:31])))))
	bad("a token of 15 bytes", link(cborMap(qr, entry("token", cborBytes(token[:15])), addr, fprint)))
	bad("no identity fingerprint", link(cborMap(qr, tok, addr)))
	bad("an address that is not normalised", link(cborMap(qr, tok, entry("address", cborText("Alice@a.test")), fprint)))
	bad("no #", base)

	out := map[string]any{
		"description": "Invitation links (PROTOCOL.md, section 7.5). A reader takes every link of valid and gets the address, the identity fingerprint, the token (hex, empty if absent) and the QR mark; it refuses every link of invalid. reencodes: the invitation, encoded again with the base " + base + ", gives the same link. Byte strings are hex.",
		"valid":       valid,
		"invalid":     invalid,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(out))
}
