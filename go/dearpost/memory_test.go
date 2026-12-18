package dearpost

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"
)

// heapHolds writes a dump of the heap and reports which of the markers it
// holds. Each marker is kept masked until the dump is written, so that the
// test itself holds no copy of it. With the collector off since before the
// markers were made, the dump lists every object made since, whether or
// not anything still holds it: the memory of freed objects keeps their
// bytes until it is reused.
func heapHolds(t *testing.T, masked map[string][]byte, mask []byte) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "heap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	debug.WriteHeapDump(f.Fd())
	f.Close()
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for name, m := range masked {
		marker := make([]byte, len(m))
		for i := range m {
			marker[i] = m[i] ^ mask[i]
		}
		if bytes.Contains(dump, marker) {
			found = append(found, name)
		}
	}
	return found
}

// newMarker returns a random marker, as text, written into dst at offset,
// and its masked form.
func newMarker(dst []byte, offset int, mask []byte) []byte {
	raw := make([]byte, 16)
	rand.Read(raw)
	n := hex.Encode(dst[offset:], raw)
	clear(raw)
	masked := make([]byte, n)
	for i := range masked {
		masked[i] = dst[offset+i] ^ mask[i]
	}
	return masked
}

// Sealing old email leaves no copy of its plaintext in memory once the
// caller wiped the message and the From text: the encoder kept the
// encoding of the old email and of the bytes its signature covers in
// buffers of its shared pool, for the next caller, and in the smaller
// buffers it outgrew on the way. What this cannot show: memory outside
// the Go heap and stacks, such as the kernel's socket buffers and what the
// SMTP engine read before; and copies inside the cryptography libraries,
// whose hash states hold at most the last block, which here is not the
// markers.
func TestSealOldEmailLeavesNoPlaintext(t *testing.T) {
	p := setup(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	office, _ := NewSigningKey()
	mask := make([]byte, 64)
	rand.Read(mask)
	// The markers come first, so that hashes end on other bytes.
	message := append([]byte("Subject: "), make([]byte, 32)...)
	message = append(message, bytes.Repeat([]byte("filler "), 600)...)
	from := append([]byte("Friend "), make([]byte, 32)...)
	from = append(from, " <friend@example.org>"...)
	// A marker the test keeps shows that the dump finds what is held.
	held := make([]byte, 32)
	masked := map[string][]byte{
		"message": newMarker(message, len("Subject: "), mask),
		"from":    newMarker(from, len("Friend "), mask),
		"held":    newMarker(held, 0, mask),
	}
	env, err := SealOldEmail(SealOldEmailOptions{
		Mail:       OldEmail{To: "bob@b.test", Received: 1767225600, MailFrom: "friend@example.org", Message: message},
		FromText:   from,
		EnvelopeID: bytes.Repeat([]byte{7}, EnvelopeIDSize),
		OfficeKey:  office,
		Recipient:  p.bobRecord,
		Prekeys:    p.bobLastResort,
	})
	if err != nil {
		t.Fatal(err)
	}
	clear(message)
	clear(from)
	found := heapHolds(t, masked, mask)
	slices.Sort(found)
	if !slices.Equal(found, []string{"held"}) {
		t.Fatalf("after sealing, the heap holds the markers %v, want only the one held", found)
	}
	runtime.KeepAlive(env)
	runtime.KeepAlive(held)
	runtime.KeepAlive(message)
	runtime.KeepAlive(from)
}

// The bound of an old email's encoding holds at the limits of its fields,
// so that its buffer never grows.
func TestOldEmailBound(t *testing.T) {
	office, _ := NewSigningKey()
	for _, n := range []int{0, 1, 23, 24, 255, 256, 65535, 65536, MaxOldEmailMessage} {
		m := OldEmail{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Received: 1 << 40,
			MailFrom: string(bytes.Repeat([]byte("m"), min(n, MaxOldEmailHeaderField))),
			From:     string(bytes.Repeat([]byte("f"), min(n, MaxOldEmailHeaderField))),
			Message:  make([]byte, n), Office: "b.test"}
		sig, err := signObject(office, TypeOldEmail, m.unsigned())
		if err != nil {
			t.Fatal(err)
		}
		m.Sig = sig
		b, err := marshalPrivate(nil, m, m.encodedBound())
		if err != nil || !bytes.Equal(b, MustMarshal(m)) {
			t.Fatalf("message of %d bytes: %v", n, err)
		}
	}
	if _, err := marshalPrivate(nil, OldEmail{Message: make([]byte, 100)}, 50); err == nil {
		t.Fatal("an encoding over its bound was taken")
	}
}

// The encoder's Marshal keeps a copy of what it encoded in its pool, which
// the caller cannot wipe; marshalPrivate keeps none.
func TestMarshalPrivateLeavesNoCopy(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	mask := make([]byte, 64)
	rand.Read(mask)
	shared := append(make([]byte, 32), bytes.Repeat([]byte("filler "), 100)...)
	private := append(make([]byte, 32), bytes.Repeat([]byte("filler "), 100)...)
	masked := map[string][]byte{"shared": newMarker(shared, 0, mask), "private": newMarker(private, 0, mask)}
	m := OldEmail{V: Version, To: "bob@b.test", EnvelopeID: make([]byte, EnvelopeIDSize), Office: "b.test", Message: shared}
	// The bound first: it encodes too, into the pool, over what is there.
	bound := m.encodedBound()
	b, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	clear(b)
	clear(shared)
	m.Message = private
	b, err = marshalPrivate(nil, m, bound)
	if err != nil {
		t.Fatal(err)
	}
	clear(b)
	clear(private)
	if found := heapHolds(t, masked, mask); !slices.Equal(found, []string{"shared"}) {
		t.Fatalf("the heap holds the markers %v, want only the one Marshal encoded", found)
	}
}
