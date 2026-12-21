package main

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Writer's name vectors (testvectors/name-v0.1.json, PROTOCOL.md, section
// 7.1.1): a letter from Alice to Bob that carries her name, how a writer
// prepares a name the person typed, which names a reader shows, and
// letters a reader discards because they carry a name.
//
// Names are hex of their UTF-8: some hold invisible or bidirectional
// characters, or are not valid UTF-8, which JSON text would hide or change.

const vectorName = "Аня Петрова"

func genName() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	prekeySeed := seed("bob prekey", dearpost.KEMSeedSize)
	pair, err := dearpost.PrekeyPairFromSeed(prekeySeed)
	must(err)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))

	letter := dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, Name: vectorName, To: recipient, Written: created + 60, Body: "Dear Bob,\nthis letter carries my name.", Photos: []dearpost.Photo{}}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter: letter, SenderCert: alice.cert, SenderKey: alice.device, Recipient: bob.record,
		Prekeys: []dearpost.Prekey{prekey}, Now: time.Unix(created+60, 0),
	})
	must(err)

	long := strings.Repeat("я", dearpost.MaxWriterName)
	var writer []map[string]any
	write := func(why, typed string) {
		clean, ok := dearpost.CleanWriterName(typed)
		c := map[string]any{"why": why, "typed": hx([]byte(typed)), "ok": ok, "clean": ""}
		if ok {
			c["clean"] = hx([]byte(clean))
		}
		writer = append(writer, c)
	}
	write("Cyrillic", "Аня Петрова")
	write("Chinese", "張偉")
	write("right to left", "مريم")
	write("empty: no name", "")
	write("only white space: no name", " \t\u3000 ")
	write("white space at both ends", "\u2003 Anna Petrova\n")
	write("white space inside stays", "Anna  Petrova")
	write("NFC", "Zoe\u0301")
	write("NFC of Hangul jamo", "\u1112\u1161\u11ab")
	write("64 scalar values", long)
	write("64 scalar values after NFC", strings.Repeat("e\u0301", dearpost.MaxWriterName))
	write("65 scalar values", long+"я")
	write("zero width non-joiner in Persian", "می\u200cخواهم")
	write("zero width joiner in Devanagari", "क्\u200dष")
	write("emoji with zero width joiners", "Anna 👩\u200d👩\u200d👧")
	write("tab inside", "Anna\tPetrova")
	write("line feed inside", "Anna\nPetrova")
	write("C1 control", "Anna\u0085Petrova")
	write("line separator", "Anna\u2028Petrova")
	write("paragraph separator", "Anna\u2029Petrova")
	write("right-to-left override", "Anna\u202eavortep")
	write("first strong isolate", "\u2068Anna\u2069")
	write("right-to-left mark", "Anna\u200f")
	write("left-to-right mark", "\u200eمريم")
	write("Arabic letter mark", "مريم\u061c")
	write("invalid UTF-8", "Anna\xff")

	var reader []map[string]any
	read := func(why, name string) {
		reader = append(reader, map[string]any{"why": why, "name": hx([]byte(name)), "valid": dearpost.ValidWriterName(name)})
	}
	read("Cyrillic", vectorName)
	read("Chinese", "張偉")
	read("64 scalar values", long)
	read("zero width non-joiner in Persian", "می\u200cخواهم")
	read("emoji with zero width joiners", "👩\u200d👩\u200d👧")
	read("65 scalar values", long+"я")
	read("not NFC", "Zoe\u0301")
	read("white space at the start", " Anna")
	read("white space at the end", "Anna\u00a0")
	read("ideographic space at the end", "張偉\u3000")
	read("control character", "Anna\x07")
	read("line separator", "A\u2028B")
	read("right-to-left isolate", "\u2067Anna")
	read("left-to-right override", "\u202dAnna")
	read("invalid UTF-8", "Anna\xc3")

	var discarded []map[string]any
	discard := func(why string, l dearpost.Letter) {
		discarded = append(discarded, map[string]any{"why": why, "letter": hx(dearpost.MustMarshal(l))})
	}
	discard("a move notice with a name", dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeMove, From: sender, Name: vectorName, To: recipient, Written: created + 60, Photos: []dearpost.Photo{}, MovedFrom: "alice@old.test"})
	discard("a device setup with a name", dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeDeviceSetup, From: recipient, Name: "Bob", To: recipient, Written: created + 60, Photos: []dearpost.Photo{}, RecoveryRoot: seed("recovery root", 32)})

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description": "The writer's name (PROTOCOL.md, section 7.1.1). Alice, Bob and Bob's prekey (id 7) are those of v0.1.json. Byte strings are hex; names are hex of their UTF-8. Check signatures by verifying.",
		"now":         created + 60,
		"name":        vectorName,
		"letter":      hx(dearpost.MustMarshal(letter)),
		"envelope":    hx(dearpost.MustMarshal(env)),
		"writer":      writer,
		"reader":      reader,
		"discarded":   discarded,
	}))
}
