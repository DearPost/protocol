package dearpost

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// What a body costs to decode (received.go): anybody can send one, and most
// are decoded before a signature in them can be checked.

const (
	// maxSmallBody is the largest body a post office decodes whole, but for
	// a witness's update.
	maxSmallBody = 1 << 20
	// decodeFactor bounds the bytes allocated per byte of a body, all
	// passes over it together, and decodeBase what any body may take.
	decodeFactor = 192
	decodeBase   = 64 << 10
)

// rawArray encodes an array of n times the encoded element elem.
func rawArray(elem []byte, n int) cbor.RawMessage {
	head := MustMarshal(uint64(n))
	head[0] |= 4 << 5
	return append(head, bytes.Repeat(elem, n)...)
}

// filled returns about size bytes of elem in one array, or in several
// inside one if the decoder takes no array that long.
func filled(elem string, size int) cbor.RawMessage {
	n := size / len(elem)
	const most = 1 << 16
	if n <= most {
		return rawArray([]byte(elem), n)
	}
	return rawArray(rawArray([]byte(elem), most), n/most)
}

// manyKeys returns a map of about size bytes with as many keys as the
// decoder takes.
func manyKeys(size int) cbor.RawMessage {
	m := map[string]cbor.RawMessage{}
	n := min(1<<12, max(1, size/8))
	for i := range n {
		m[fmt.Sprintf("k%05d", i)] = filled("\x00", max(0, size/n-8))
	}
	return MustMarshal(m)
}

// inside puts the encoded v under the fields of path, the outermost first.
func inside(v []byte, path ...string) cbor.RawMessage {
	for i := len(path) - 1; i >= 0; i-- {
		v = MustMarshal(map[string]cbor.RawMessage{path[i]: v})
	}
	return v
}

// underRebinds puts a record under depth rebinds.
func underRebinds(record cbor.RawMessage, depth int) cbor.RawMessage {
	for range depth {
		record = inside(record, "rebind", "previous")
	}
	return record
}

// hostileBody makes a body of about size bytes that costs as much as it can,
// and the object a post office decodes it into.
type hostileBody struct {
	name string
	make func(size int) (cbor.RawMessage, any)
}

func hostileBodies() (all []hostileBody) {
	add := func(name string, into func() any, body func(size int) cbor.RawMessage) {
		all = append(all, hostileBody{name, func(size int) (cbor.RawMessage, any) { return body(size), into() }})
	}
	types := []struct {
		name string
		into func() any
	}{
		{"register", func() any { return new(RegisterRequest) }},
		{"rebind", func() any { return new(RebindRequest) }},
		{"commit", func() any { return new(RebindCommit) }},
		{"record", func() any { return new(AddressRecord) }},
		{"replace", func() any { return new(PrekeyReplace) }},
		{"claim", func() any { return new(ClaimRequest) }},
		{"change", func() any { return new(AddressChange) }},
		{"descriptor", func() any { return new(OfficeDescriptor) }},
		{"bundle", func() any { return new(PrekeyBundle) }},
	}
	for _, t := range types {
		add(t.name+"/unknown elements", t.into, func(n int) cbor.RawMessage { return inside(filled("\x00", n), "zz") })
		add(t.name+"/unknown arrays", t.into, func(n int) cbor.RawMessage { return inside(filled("\x80", n), "zz") })
		add(t.name+"/unknown keys", t.into, manyKeys)
		add(t.name+"/unknown nested", t.into, func(n int) cbor.RawMessage {
			return inside(append(bytes.Repeat([]byte{0x81}, 28), filled("\x00", n)...), "zz")
		})
	}

	// Lists of objects that are far larger decoded than an empty element.
	register, commit, record, replace, upload := types[0].into, types[2].into, types[3].into, types[4].into, func() any { return new(PrekeysUpload) }
	heads := func() any { return new(KTHeadsResponse) } // of another post office
	for _, e := range []struct{ name, elem string }{{"empty", "\xa0"}, {"null", "\xf6"}, {"wrong", "\x00"}} {
		add("register/prekeys "+e.name, register, func(n int) cbor.RawMessage { return inside(filled(e.elem, n), "prekeys") })
		add("commit/prekeys "+e.name, commit, func(n int) cbor.RawMessage { return inside(filled(e.elem, n), "prekeys") })
		add("replace/prekeys "+e.name, replace, func(n int) cbor.RawMessage { return inside(filled(e.elem, n), "prekeys") })
		add("upload/prekeys "+e.name, upload, func(n int) cbor.RawMessage { return inside(filled(e.elem, n), "prekeys") })
		add("record/devices "+e.name, record, func(n int) cbor.RawMessage { return inside(filled(e.elem, n), "devices") })
		add("heads/heads "+e.name, heads, func(n int) cbor.RawMessage { return inside(filled(e.elem, n), "heads") })
	}
	add("replace/prekeys of indefinite length", replace, func(n int) cbor.RawMessage {
		b := append([]byte("\xa1\x67prekeys\x9f"), bytes.Repeat([]byte{0xa0}, n)...)
		return append(b, 0xff)
	})
	add("record/revoked", record, func(n int) cbor.RawMessage { return inside(filled("\x40", n), "revoked") })
	for _, l := range []struct {
		name, elem string
		into       func() any
		path       []string
	}{
		{"claim/acceptances", "\xa0", types[5].into, []string{"acceptances"}},
		{"ack/acks", "\xa0", func() any { return new(AckRequest) }, []string{"acks"}},
		{"signal/handles", "\x40", func() any { return new(SignalRequest) }, []string{"handles"}},
		{"update/changes", "\xa0", func() any { return new(KTUpdate) }, []string{"changes"}},
		{"update/cosignatures", "\xa0", func() any { return new(KTUpdate) }, []string{"head", "cosigs"}},
		{"bundle/steps ahead", "\xa0", types[8].into, []string{"kt_proof", "ahead"}},
	} {
		add(l.name, l.into, func(n int) cbor.RawMessage { return inside(filled(l.elem, n), l.path...) })
		add(l.name+" wrong", l.into, func(n int) cbor.RawMessage { return inside(filled("\x00", n), l.path...) })
	}

	// Records inside records: each one is kept as received and encoded
	// again to compare, with all those inside it.
	for _, depth := range []int{0, 2, 3, 14} {
		under := fmt.Sprintf(" under %d rebinds", depth)
		add("register/text"+under, register, func(n int) cbor.RawMessage {
			return inside(underRebinds(inside(MustMarshal(strings.Repeat("a", n)), "address"), depth), "record")
		})
		add("register/empty devices"+under, register, func(n int) cbor.RawMessage {
			return inside(underRebinds(inside(filled("\xa0", n), "devices"), depth), "record")
		})
		add("register/empty devices in each record"+under, register, func(n int) cbor.RawMessage {
			devices := filled("\xa0", n/(depth+1))
			record := inside(devices, "devices")
			for range depth {
				record = MustMarshal(map[string]cbor.RawMessage{"devices": devices, "rebind": inside(record, "previous")})
			}
			return inside(record, "record")
		})
		add("register/short devices"+under, register, func(n int) cbor.RawMessage {
			cert := manyKeys(minKeyed + 64)
			return inside(underRebinds(inside(rawArray(cert, n/len(cert)), "devices"), depth), "record")
		})
		add("register/devices of text"+under, register, func(n int) cbor.RawMessage {
			cert := inside(MustMarshal(strings.Repeat("a", minKeyed)), "address")
			return inside(underRebinds(inside(rawArray(cert, n/len(cert)), "devices"), depth), "record")
		})
		add("register/revoked"+under, register, func(n int) cbor.RawMessage {
			return inside(underRebinds(inside(filled("\x40", n), "revoked"), depth), "record")
		})
		add("register/unknown elements"+under, register, func(n int) cbor.RawMessage {
			return inside(underRebinds(inside(filled("\x00", n), "aa"), depth), "record")
		})
	}
	return all
}

// decodeCost decodes body into v and reports the bytes allocated and the
// time taken.
func decodeCost(body []byte, v any) (allocated uint64, took time.Duration) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	_ = Unmarshal(body, v) // a body may be refused, but not cost more for it
	took = time.Since(start)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, took
}

func TestDecodeCostFollowsTheSize(t *testing.T) {
	for _, h := range hostileBodies() {
		line := fmt.Sprintf("%-44s", h.name)
		for _, size := range []int{4 << 10, 64 << 10, maxSmallBody - 8<<10} {
			body, into := h.make(size)
			if len(body) > maxSmallBody {
				t.Fatalf("%s: a body of %d bytes", h.name, len(body))
			}
			allocated, took := decodeCost(body, into)
			line += fmt.Sprintf("  %7d bytes: %6.1fx %8v", len(body), float64(allocated)/float64(len(body)), took.Round(10*time.Microsecond))
			if limit := uint64(decodeBase + decodeFactor*len(body)); allocated > limit {
				t.Errorf("%s: a body of %d bytes allocated %d, over %d", h.name, len(body), allocated, limit)
			}
		}
		t.Log(line)
	}
}

func BenchmarkDecodeHostile(b *testing.B) {
	for _, h := range hostileBodies() {
		for _, size := range []int{4 << 10, 64 << 10, maxSmallBody - 8<<10} {
			body, _ := h.make(size)
			b.Run(fmt.Sprintf("%s/%dKB", h.name, len(body)>>10), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(body)))
				for b.Loop() {
					_, into := h.make(0)
					_ = Unmarshal(body, into)
				}
			})
		}
	}
}

// The largest honest messages decode: a whole stock of prekeys, and a
// record of a person with many devices, rebound as often as Verify takes.
func TestLargestHonestBodiesDecode(t *testing.T) {
	now := time.Now()
	dev, err := NewDevice("yourname@b.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	prekeys, err := dev.MakePrekeys(MaxOneTimeStock, true, now)
	if err != nil {
		t.Fatal(err)
	}
	body := MustMarshal(PrekeyReplace{Address: dev.Address, Prekeys: prekeys})
	var replace PrekeyReplace
	if err := Unmarshal(body, &replace); err != nil {
		t.Fatalf("a stock of %d bytes: %v", len(body), err)
	}
	if len(body) > maxSmallBody || len(replace.Prekeys) != MaxOneTimeStock+1 || !bytes.Equal(MustMarshal(replace), body) {
		t.Fatalf("a stock of %d bytes decoded to %d prekeys", len(body), len(replace.Prekeys))
	}

	record := func(identity *SigningKey, version uint64, rebind *Rebind) AddressRecord {
		t.Helper()
		r := AddressRecord{Address: dev.Address, Version: version, Rebind: rebind}
		for range 20 {
			c := DeviceCertificate{V: Version, Address: dev.Address, DeviceID: RandomBytes(DeviceIDSize), DeviceKey: dev.Key.Public(), Created: uint64(now.Unix())}
			if rebind != nil {
				c.ActiveFrom = rebind.ActiveFrom
			}
			if err := c.Sign(identity); err != nil {
				t.Fatal(err)
			}
			r.Devices = append(r.Devices, c)
			r.Revoked = append(r.Revoked, RandomBytes(DeviceIDSize), RandomBytes(DeviceIDSize))
		}
		if err := r.Sign(identity); err != nil {
			t.Fatal(err)
		}
		return r
	}
	rec := record(dev.Identity, 1, nil)
	active := uint64(now.Unix())
	for depth := 1; depth <= MaxRebindDepth+1; depth++ {
		identity, err := NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		active += uint64(RebindHold / time.Second)
		rec = record(identity, rec.Version+1, &Rebind{ActiveFrom: active, Previous: rec})
		body := MustMarshal(RebindCommit{Ticket: RandomBytes(64), Record: rec, Prekeys: prekeys[:MaxFirstPrekeys]})
		var commit RebindCommit
		err = Unmarshal(body, &commit)
		if depth > MaxRebindDepth {
			if !errors.Is(err, ErrDecodeLimit) || rec.Verify() == nil {
				t.Fatalf("a record under %d rebinds: %v", depth, err)
			}
			break
		}
		if err != nil {
			t.Fatalf("a record of %d bytes under %d rebinds: %v", len(body), depth, err)
		}
		if err := commit.Record.Verify(); err != nil || !bytes.Equal(MustMarshal(commit), body) {
			t.Fatalf("a record under %d rebinds changed: %v", depth, err)
		}
		if allocated, _ := decodeCost(body, new(RebindCommit)); allocated > uint64(decodeBase+decodeFactor*len(body)) {
			t.Fatalf("an honest body of %d bytes allocated %d", len(body), allocated)
		}
	}
}

// Every limit of the decoder says that it was one: a post office counts
// those refusals.
func TestDecodeLimitsAreTold(t *testing.T) {
	for name, body := range map[string]cbor.RawMessage{
		"keys":     inside(filled("\xa0", 4<<10), "record", "devices"),
		"elements": inside(rawArray([]byte{0}, 1<<16+1), "zz"),
		"pairs":    append([]byte{0xb9, 0x10, 0x01}, bytes.Repeat([]byte{0}, 2*(1<<12+1))...),
		"levels":   append(bytes.Repeat([]byte{0x81}, 40), 0),
	} {
		if err := Unmarshal(body, new(RegisterRequest)); !errors.Is(err, ErrDecodeLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, body := range map[string][]byte{"text": []byte("not cbor"), "wrong type": MustMarshal(map[string]string{"record": "a"})} {
		if err := Unmarshal(body, new(RegisterRequest)); err == nil || errors.Is(err, ErrDecodeLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
