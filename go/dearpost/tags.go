package dearpost

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

// Reference forms of the values a post office derives with keys only it
// knows: report tags, delivery tags (section 13.3) and envelope ids of old
// email (section 12.5). Only the post office that makes them checks them,
// so another post office may use other forms; these are the ones of the
// reference post office, with test vectors for implementations that want
// the same.

// TagMACSize is the length of the MAC in the reference tags.
const TagMACSize = 16

// tagKind names the kind of letter a tag is made for. Only first letters
// carry tags, so a tag can never stand for a reply.
const tagKind = "first letter"

// KeyedMAC is HMAC-SHA-256 under key over the parts, each prefixed with
// its length as 4 bytes, big-endian, so that no two lists of parts give the
// same input.
func KeyedMAC(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	var n [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	return h.Sum(nil)
}

// TagDay is the day number in tags: whole days since 1970 (UTC).
func TagDay(t time.Time) uint32 { return uint32(t.Unix() / 86400) }

func dayBytes(day uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], day)
	return b[:]
}

// ReferenceDeliveryTag is the delivery tag a sending post office puts on a
// first letter to another domain: day || MAC(key, "first letter", day,
// envelope id, sender, recipient domain)[:16], 20 bytes.
func ReferenceDeliveryTag(key []byte, day uint32, envelopeID []byte, sender, recipientDomain string) []byte {
	d := dayBytes(day)
	m := KeyedMAC(key, []byte(tagKind), d, envelopeID, []byte(sender), []byte(recipientDomain))
	return append(d, m[:TagMACSize]...)
}

// ReferenceReportTag is the report tag a recipient's post office puts on a
// first letter it gives to a device: day || MAC(key, "first letter", day,
// envelope id, sender, recipient, delivery tag)[:16] || delivery tag. The
// delivery tag is empty for a letter from the same post office.
func ReferenceReportTag(key []byte, day uint32, envelopeID []byte, sender, recipient string, deliveryTag []byte) []byte {
	d := dayBytes(day)
	m := KeyedMAC(key, []byte(tagKind), d, envelopeID, []byte(sender), []byte(recipient), deliveryTag)
	tag := append(d, m[:TagMACSize]...)
	return append(tag, deliveryTag...)
}

// ReferenceOldEmailID is the envelope id of old email: MAC(key, to,
// mail from, SHA-256(message as received))[:16]. A message retried by its
// sending server gets the same id.
func ReferenceOldEmailID(key []byte, to, mailFrom string, message []byte) []byte {
	digest := sha256.Sum256(message)
	return KeyedMAC(key, []byte(to), []byte(mailFrom), digest[:])[:EnvelopeIDSize]
}

// ReferenceAcceptanceTag is the tag of an acceptance (section 13.2): the
// key epoch as 4 bytes, big-endian, followed by MAC(key, "acceptance",
// from, to, office, expires as 8 bytes, big-endian)[:16], where key is the
// post office's key of that epoch.
func ReferenceAcceptanceTag(key []byte, epoch uint32, from, to, office string, expires uint64) []byte {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], expires)
	tag := binary.BigEndian.AppendUint32(make([]byte, 0, 4+TagMACSize), epoch)
	return append(tag, KeyedMAC(key, []byte("acceptance"), []byte(from), []byte(to), []byte(office), e[:])[:TagMACSize]...)
}
