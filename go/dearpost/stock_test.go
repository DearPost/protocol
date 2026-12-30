package dearpost

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func ids(from, to uint64) []uint64 {
	var out []uint64
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}

// registered is a device whose registration put one-time prekeys 1..10 and
// last-resort prekey 11 at its post office at t0.
func registered(t *testing.T, t0 time.Time) *Device {
	t.Helper()
	d, err := NewDevice("bob@b.test", nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := d.MakePrekeys(10, true, t0)
	if err != nil {
		t.Fatal(err)
	}
	d.RegisteredPrekeys(keys, t0)
	return d
}

func TestStockInference(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d := registered(t, t0)
	if v := d.Stock(); !slices.Equal(v.Held, ids(1, 10)) || len(v.Gone) != 0 || v.LostTrack {
		t.Fatalf("after registration: %+v", v)
	}
	if d.NeedsReplace(t0) {
		t.Fatal("a fresh stock needs no replace")
	}
	// 3 claimed: the post office holds the 7 highest.
	if !d.Reconcile(PrekeysStatus{OneTimeLeft: 7, NextPrekeyID: 12}, t0) {
		t.Fatal("a fitting status refused")
	}
	if v := d.Stock(); !slices.Equal(v.Held, ids(4, 10)) || !slices.Equal(v.Gone, ids(1, 3)) {
		t.Fatalf("after 3 claims: %+v", v)
	}
	// The same status again changes nothing; claims only add up.
	d.Reconcile(PrekeysStatus{OneTimeLeft: 7, NextPrekeyID: 12}, t0)
	d.Reconcile(PrekeysStatus{OneTimeLeft: 5, NextPrekeyID: 12}, t0)
	if v := d.Stock(); !slices.Equal(v.Held, ids(6, 10)) {
		t.Fatalf("after 5 claims: %+v", v)
	}

	// An upload of 5 more (12..16) answered with 8 left: 2 more claimed.
	keys, _ := d.MakePrekeys(5, false, t0)
	if !d.PrekeysAccepted(keys, PrekeysStatus{OneTimeLeft: 8, NextPrekeyID: 17}, t0) {
		t.Fatal("upload status refused")
	}
	if v := d.Stock(); !slices.Equal(v.Held, append(ids(8, 10), ids(12, 16)...)) {
		t.Fatalf("after the upload: %+v", v)
	}
}

func TestStockLostTrack(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	for name, st := range map[string]PrekeysStatus{
		"next_prekey_id above what the device knows": {OneTimeLeft: 10, NextPrekeyID: 40},
		"next_prekey_id below what the device knows": {OneTimeLeft: 10, NextPrekeyID: 5},
		"more held than uploaded":                    {OneTimeLeft: 11, NextPrekeyID: 12},
	} {
		d := registered(t, t0)
		if d.Reconcile(st, t0) {
			t.Errorf("%s: accepted", name)
		}
		if v := d.Stock(); !v.LostTrack || len(v.Gone) != 0 || !d.NeedsReplace(t0) {
			t.Errorf("%s: %+v", name, v)
		}
	}

	// An upload without an answer: its prekeys may or may not be stored.
	d := registered(t, t0)
	keys, _ := d.MakePrekeys(3, false, t0)
	d.PrekeysUnanswered(keys)
	if v := d.Stock(); !v.LostTrack || !slices.Equal(v.Unsure, ids(12, 14)) {
		t.Fatalf("unanswered upload: %+v", v)
	}
	if d.Reconcile(PrekeysStatus{OneTimeLeft: 13, NextPrekeyID: 15}, t0) {
		t.Fatal("inferred while lost")
	}

	// A refused upload was never stored and does not disturb the count.
	d = registered(t, t0)
	keys, _ = d.MakePrekeys(3, false, t0)
	d.PrekeysRefused(keys, false, t0)
	if !d.Reconcile(PrekeysStatus{OneTimeLeft: 10, NextPrekeyID: 12}, t0) {
		t.Fatal("a refused upload broke the count")
	}
	if v := d.Stock(); !slices.Equal(v.Gone, ids(12, 14)) || !slices.Equal(v.Held, ids(1, 10)) {
		t.Fatalf("refused upload: %+v", v)
	}
	// A conflict means the device's view is wrong.
	keys, _ = d.MakePrekeys(1, false, t0)
	d.PrekeysRefused(keys, true, t0)
	if v := d.Stock(); !v.LostTrack || !d.NeedsReplace(t0) || !slices.Contains(v.Gone, 15) {
		t.Fatalf("conflict on upload: %+v", v)
	}
}

func TestStockReplace(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d := registered(t, t0)
	d.Reconcile(PrekeysStatus{OneTimeLeft: 8, NextPrekeyID: 12}, t0) // 1, 2 claimed
	t1 := t0.Add(StockRotation)
	if !d.NeedsReplace(t1) {
		t.Fatal("a week-old stock must be replaced")
	}
	body, err := d.MakeReplace(5, t1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.MakeReplace(5, t1); !errors.Is(err, ErrReplacePending) {
		t.Fatalf("second replace while one is pending: %v", err)
	}
	if string(d.PendingReplace()) != string(body) {
		t.Fatal("pending bytes differ")
	}
	var r PrekeyReplace
	if err := Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(d.Cert, MaxOneTimeStock, t1); err != nil {
		t.Fatal(err)
	}
	if len(r.Prekeys) != 6 || r.Prekeys[5].Kind != PrekeyLastResort || r.Prekeys[0].PrekeyID != 12 {
		t.Fatalf("replace body: %d prekeys", len(r.Prekeys))
	}
	if !d.ReplaceAccepted(PrekeysStatus{OneTimeLeft: 5, NextPrekeyID: 18}, t1) {
		t.Fatal("replace status refused")
	}
	v := d.Stock()
	if !slices.Equal(v.Held, ids(12, 16)) || v.LostTrack || d.PendingReplace() != nil || d.NeedsReplace(t1) {
		t.Fatalf("after the replace: %+v", v)
	}
	// Every older one-time prekey and the older last-resort prekey are no
	// longer handed out; their private parts stay for PrekeyGrace.
	if !slices.Equal(v.Gone, ids(1, 11)) {
		t.Fatalf("gone after the replace: %v", v.Gone)
	}

	// A refused replace was never stored.
	if _, err := d.MakeReplace(3, t1); err != nil {
		t.Fatal(err)
	}
	d.ReplaceRefused(t1)
	if v := d.Stock(); d.PendingReplace() != nil || !slices.Equal(v.Gone, append(ids(1, 11), ids(18, 21)...)) || !slices.Equal(v.Held, ids(12, 16)) {
		t.Fatalf("after a refused replace: %+v", v)
	}

	// 1 and 2 were known claimed a week earlier; the rest goes PrekeyGrace
	// after the replace.
	if n := d.PrunePrekeys(t1.Add(PrekeyGrace - time.Second)); n != 2 {
		t.Fatalf("pruned %d before the grace of the replace ended, want 2", n)
	}
	if n := d.PrunePrekeys(t1.Add(PrekeyGrace)); n != 13 {
		t.Fatalf("pruned %d, want 13", n)
	}
	if d.HasPrekey(3) || d.HasPrekey(18) || !d.HasPrekey(12) || !d.HasPrekey(17) {
		t.Fatal("wrong private parts deleted")
	}
}

// The week of a stock counts from when it was made, not from the answer: the
// last-resort prekey of a replace answered days later expires all the same.
func TestStockWeekFromWhenItWasMade(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d := registered(t, t0)
	if _, err := d.MakeReplace(5, t0); err != nil {
		t.Fatal(err)
	}
	if !d.ReplaceAccepted(PrekeysStatus{OneTimeLeft: 5, NextPrekeyID: d.Stock().Next}, t0.Add(3*24*time.Hour)) {
		t.Fatal("replace status refused")
	}
	if d.NeedsReplace(t0.Add(StockRotation - UpkeepEvery - time.Second)) {
		t.Fatal("replaced too early")
	}
	if !d.NeedsReplace(t0.Add(StockRotation - UpkeepEvery)) {
		t.Fatal("the stock is kept longer than a week")
	}
}

func TestStockOpenAndLastResort(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	alice, _ := NewDevice("alice@a.test", nil, t0)
	d := registered(t, t0)
	rec, err := NewRecord(d.Identity, d.Address, 1, []DeviceCertificate{d.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(p Prekey) Envelope {
		env, err := Seal(SealOptions{
			Letter:     Letter{Type: LetterTypeLetter, From: alice.Address, To: d.Address, Body: "hi"},
			SenderCert: alice.Cert, SenderKey: alice.Key, Recipient: rec, Prekeys: []Prekey{p}, Now: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	// Opening deletes the private part at once and keeps the count exact:
	// prekey 1 was claimed, so it is outside the post office's stock.
	p1 := d.publicPrekey(t, 1)
	if _, err := d.Open(seal(p1)); err != nil {
		t.Fatal(err)
	}
	if d.HasPrekey(1) {
		t.Fatal("opened prekey kept")
	}
	if !d.Reconcile(PrekeysStatus{OneTimeLeft: 8, NextPrekeyID: 12}, t0) {
		t.Fatal("status after an open refused")
	}
	if v := d.Stock(); !slices.Equal(v.Held, ids(3, 10)) || !slices.Equal(v.Gone, []uint64{2}) {
		t.Fatalf("after open and status: %+v", v)
	}

	// The last-resort prekey (11) is kept after use, stops being handed out
	// when a newer one is accepted, and goes PrekeyGrace later. Until then
	// every letter sealed to it opens.
	lr := d.publicPrekey(t, 11)
	late := seal(lr)
	for range 2 {
		if _, err := d.Open(seal(lr)); err != nil {
			t.Fatal(err)
		}
	}
	if !d.HasPrekey(11) {
		t.Fatal("last-resort prekey deleted on use")
	}
	t1 := t0.Add(24 * time.Hour)
	newer, _ := d.MakePrekeys(0, true, t1)
	d.PrekeysAccepted(newer, PrekeysStatus{OneTimeLeft: 8, NextPrekeyID: 13}, t1)
	if v := d.Stock(); !slices.Contains(v.Gone, 11) || slices.Contains(v.Gone, 12) {
		t.Fatalf("last-resort after a newer one: %+v", v)
	}
	d.PrunePrekeys(t1.Add(PrekeyGrace - time.Second))
	if _, err := d.Open(late); err != nil {
		t.Fatalf("a letter sealed before the newer one: %v", err)
	}
	d.PrunePrekeys(t1.Add(PrekeyGrace))
	if d.HasPrekey(11) || !d.HasPrekey(12) {
		t.Fatal("last-resort prekeys pruned wrongly")
	}
	// The newest one goes PrekeyGrace after its expiry.
	exp := t1.Add(LastResortLifetime)
	d.PrunePrekeys(exp.Add(PrekeyGrace - time.Second))
	if !d.HasPrekey(12) {
		t.Fatal("last-resort pruned before expiry plus grace")
	}
	d.PrunePrekeys(exp.Add(PrekeyGrace))
	if d.HasPrekey(12) {
		t.Fatal("expired last-resort kept after the grace")
	}
}

// publicPrekey rebuilds the signed public prekey of a private part the
// device holds, as the post office would hand it out.
func (d *Device) publicPrekey(t *testing.T, id uint64) Prekey {
	t.Helper()
	d.mu.Lock()
	seed, ok := d.prekeys[id]
	e := d.stock.entries[id]
	d.mu.Unlock()
	if !ok || e == nil {
		t.Fatalf("no prekey %d", id)
	}
	pair, err := PrekeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	p := Prekey{DeviceID: d.ID, PrekeyID: id, Kind: e.kind, Public: pair.Public}
	if e.kind == PrekeyLastResort {
		p.Expires = uint64(e.expires.Unix())
	}
	if err := p.Sign(d.Key); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrekeyReplaceCheck(t *testing.T) {
	dev := RandomBytes(DeviceIDSize)
	mk := func(id uint64, kind string) Prekey { return Prekey{DeviceID: dev, PrekeyID: id, Kind: kind} }
	stock := func(n int) []Prekey {
		var out []Prekey
		for i := 1; i <= n; i++ {
			out = append(out, mk(uint64(i), PrekeyOneTime))
		}
		return out
	}
	ok := PrekeyReplace{Address: "bob@b.test", Prekeys: append(stock(200), mk(201, PrekeyLastResort))}
	if err := ok.Check("bob@b.test", dev, MaxOneTimeStock); err != nil {
		t.Fatal(err)
	}
	bad := map[string]PrekeyReplace{
		"another address":    {Address: "eve@b.test", Prekeys: stock(1)},
		"no one-time prekey": {Address: "bob@b.test", Prekeys: []Prekey{mk(1, PrekeyLastResort)}},
		"over the limit":     {Address: "bob@b.test", Prekeys: stock(201)},
		"two last-resort":    {Address: "bob@b.test", Prekeys: append(stock(2), mk(3, PrekeyLastResort), mk(4, PrekeyLastResort))},
		"repeated id":        {Address: "bob@b.test", Prekeys: append(stock(2), mk(2, PrekeyLastResort))},
		"another device":     {Address: "bob@b.test", Prekeys: append(stock(2), Prekey{DeviceID: RandomBytes(16), PrekeyID: 9, Kind: PrekeyOneTime})},
		"unknown kind":       {Address: "bob@b.test", Prekeys: append(stock(2), mk(3, "spare"))},
	}
	for name, r := range bad {
		err := r.Check("bob@b.test", dev, MaxOneTimeStock)
		if !errors.Is(err, ErrPrekeyBatch) && !errors.Is(err, ErrPrekeyIDRepeated) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Signatures and expiry.
	t0 := time.Unix(1_800_000_000, 0)
	d, _ := NewDevice("bob@b.test", nil, t0)
	body, err := d.MakeReplace(2, t0)
	if err != nil {
		t.Fatal(err)
	}
	var r PrekeyReplace
	Unmarshal(body, &r)
	if err := r.Verify(d.Cert, MaxOneTimeStock, t0.Add(LastResortLifetime)); !errors.Is(err, ErrPrekeyBatch) {
		t.Fatalf("expired last-resort prekey: %v", err)
	}
	r.Prekeys[0].Public = append([]byte(nil), r.Prekeys[1].Public...)
	if err := r.Verify(d.Cert, MaxOneTimeStock, t0); err == nil {
		t.Fatal("a prekey with a broken signature passed")
	}
}

func TestRestoreDevice(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d := registered(t, t0)
	r := RestoreDevice(d.Identity, d.Key, d.Cert)
	if !r.NeedsReplace(t0) || r.PrekeyCount() != 0 || r.Stock().Next != 1 || r.Address != d.Address {
		t.Fatalf("restored device: %+v", r.Stock())
	}
	r.SkipPrekeyIDs(12)
	r.SkipPrekeyIDs(5)
	if r.Stock().Next != 12 {
		t.Fatalf("next %d", r.Stock().Next)
	}
}

func TestPrekeyIDLimits(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d, _ := NewDevice("bob@b.test", nil, t0)
	d.SkipPrekeyIDs(MaxPrekeyID - 5)
	if keys, err := d.MakePrekeys(6, true, t0); !errors.Is(err, ErrPrekeyIDsUsedUp) || keys != nil || d.Stock().Next != MaxPrekeyID-5 {
		t.Fatalf("past MaxPrekeyID: %d keys, %v", len(keys), err)
	}
	keys, err := d.MakePrekeys(5, true, t0)
	if err != nil || len(keys) != 6 || keys[5].PrekeyID != MaxPrekeyID {
		t.Fatalf("up to MaxPrekeyID: %d keys, %v", len(keys), err)
	}

	// A replace carries 1 to MaxOneTimeStock one-time prekeys.
	for n, want := range map[int]int{500: MaxOneTimeStock, 0: 1} {
		d, _ := NewDevice("bob@b.test", nil, t0)
		body, err := d.MakeReplace(n, t0)
		if err != nil {
			t.Fatal(err)
		}
		var r PrekeyReplace
		if err := Unmarshal(body, &r); err != nil || len(r.Prekeys) != want+1 || r.Check(d.Address, d.ID, MaxOneTimeStock) != nil {
			t.Fatalf("replace for %d: %d prekeys, %v", n, len(r.Prekeys), err)
		}
	}
}
