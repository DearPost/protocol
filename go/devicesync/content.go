package devicesync

import (
	"crypto/sha256"
	"math"

	"github.com/DearPost/protocol/go/dearpost"
)

// LetterContent is the content of a letter (SYNC.md 6.1 letter-content). It
// travels apart from the letter's item and is taken only if the hash of
// its bytes as received is the head's content (ContentHash).
type LetterContent struct {
	ID   EnvelopeID
	Body string
	// Subject and Raw are those of old email; nil for none.
	Subject *string
	Raw     []byte
	Photos  []Photo
	// UnreadablePhotos counts photos left out on arrival because they
	// were not valid images.
	UnreadablePhotos uint64
	// Format is the encoding of the item "format" of the letter, byte for
	// byte as the letter carries it (PROTOCOL.md 7.1.2,
	// dearpost.SignedLetter.FormatBytes), spans a reader ignores included,
	// or nil for a letter without it. The content holds it in a byte
	// string, so nothing a writer put there keeps a device from taking the
	// content. Show it with ShownFormat.
	Format []byte
}

// Photo is a photo of a letter's content.
type Photo struct {
	MediaType string
	Data      []byte
}

// Encode returns cbor(letter-content) in its one form (SYNC.md 6.1):
// subject and raw only when set, unreadable_photos only above 0, format
// only when the letter has it.
func (c LetterContent) Encode() []byte {
	photos := make([]any, len(c.Photos))
	for i, p := range c.Photos {
		photos[i] = map[string]any{"media_type": p.MediaType, "data": p.Data}
	}
	m := map[string]any{"id": c.ID[:], "body": c.Body, "photos": photos}
	if c.Subject != nil {
		m["subject"] = *c.Subject
	}
	if c.Raw != nil {
		m["raw"] = c.Raw
	}
	if c.UnreadablePhotos > 0 {
		m["unreadable_photos"] = c.UnreadablePhotos
	}
	if c.Format != nil {
		m["format"] = c.Format
	}
	return enc(m)
}

// ContentHash is sha(cbor(letter-content)): the head's content.
func ContentHash(content []byte) [32]byte { return sha256.Sum256(content) }

// DecodeLetterContent reads cbor(letter-content). It ignores fields of
// later versions, also in photos (SYNC.md 8.2): Encode of the result then
// gives other bytes, and a device that keeps only the result does not
// serve the content. It does not look into Format.
func DecodeLetterContent(data []byte) (LetterContent, error) {
	var c LetterContent
	if len(data) > MaxContentSize {
		return c, malformed("letter-content larger than %d bytes", MaxContentSize)
	}
	v, err := decodeTree(data)
	if err != nil {
		return c, err
	}
	m, err := asFields(v, "letter-content")
	if err != nil {
		return c, err
	}
	id, err := asBytes(m["id"], "letter-content.id", 16, 16)
	if err != nil {
		return c, err
	}
	copy(c.ID[:], id)
	if c.Body, err = asText(m["body"], "letter-content.body", MaxContentSize); err != nil {
		return c, err
	}
	if x, ok := m["subject"]; ok {
		s, err := asText(x, "letter-content.subject", MaxContentSize)
		if err != nil {
			return c, err
		}
		c.Subject = &s
	}
	if x, ok := m["raw"]; ok {
		if c.Raw, err = asBytes(x, "letter-content.raw", 0, MaxContentSize); err != nil {
			return c, err
		}
	}
	photos, err := asArray(m["photos"], "letter-content.photos", 0, MaxContentSize)
	if err != nil {
		return c, err
	}
	c.Photos = make([]Photo, len(photos))
	for i, x := range photos {
		p, err := asFields(x, "letter-content.photo")
		if err != nil {
			return c, err
		}
		if c.Photos[i].MediaType, err = asText(p["media_type"], "letter-content.photo.media_type", MaxContentSize); err != nil {
			return c, err
		}
		if c.Photos[i].Data, err = asBytes(p["data"], "letter-content.photo.data", 0, MaxContentSize); err != nil {
			return c, err
		}
	}
	if x, ok := m["unreadable_photos"]; ok {
		if c.UnreadablePhotos, err = asUint(x, "letter-content.unreadable_photos", math.MaxUint64); err != nil {
			return c, err
		}
	}
	if x, ok := m["format"]; ok {
		if c.Format, err = asBytes(x, "letter-content.format", 0, MaxContentSize); err != nil {
			return c, err
		}
	}
	return c, nil
}

// ShownFormat returns the spans a device shows of the letter, as
// PROTOCOL.md 7.1.2 says (dearpost.ShownSpans): none if Format is not a
// CBOR item.
func (c LetterContent) ShownFormat() []dearpost.Span {
	if c.Format == nil {
		return nil
	}
	var f dearpost.Format
	if dearpost.Unmarshal(c.Format, &f) != nil {
		return nil
	}
	return dearpost.ShownSpans(c.Body, f)
}
