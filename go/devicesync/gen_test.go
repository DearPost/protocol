package devicesync

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
)

// Small pools, so that random states share addresses, keys and letters.
var (
	poolAddr  = []string{"xenia@mail.example", "bob@b.test", "carol@letters.example"}
	poolFP    = makeFPs(6)
	poolEnv   = makeEnvs(6)
	poolTok   = makeToks(3)
	poolDev   = makeDevs(3)
	poolNames = []string{"Xenia", "X", "Bob", "Боб", ""}
)

func makeFPs(n int) []Fingerprint {
	out := make([]Fingerprint, n)
	for i := range out {
		out[i] = sha256.Sum256([]byte(fmt.Sprintf("key %d", i)))
	}
	return out
}

func makeEnvs(n int) []EnvelopeID {
	out := make([]EnvelopeID, n)
	for i := range out {
		h := sha256.Sum256([]byte(fmt.Sprintf("envelope %d", i)))
		copy(out[i][:], h[:])
	}
	return out
}

func makeToks(n int) []Token {
	out := make([]Token, n)
	for i := range out {
		h := sha256.Sum256([]byte(fmt.Sprintf("token %d", i)))
		copy(out[i][:], h[:])
	}
	return out
}

func makeDevs(n int) []DeviceID {
	out := make([]DeviceID, n)
	for i := range out {
		h := sha256.Sum256([]byte(fmt.Sprintf("device %d", i)))
		copy(out[i][:], h[:])
	}
	return out
}

func pick[T any](r *rand.Rand, list []T) T { return list[r.IntN(len(list))] }

func randStamp(r *rand.Rand) Stamp { return Stamp(1 + r.IntN(30)) }

func randDecision(r *rand.Rand, values []string) *Decision {
	return &Decision{T: randStamp(r), V: pick(r, values)}
}

func randExt(r *rand.Rand) Ext {
	if r.IntN(4) != 0 {
		return nil
	}
	return Ext{pick(r, []string{"x_color", "x_pin"}): {T: randStamp(r), V: enc(pick(r, []any{"blue", uint64(7), []any{"a", true}}))}}
}

func randStampPtr(r *rand.Rand) *Stamp {
	if r.IntN(2) == 0 {
		return nil
	}
	return stampPtr(randStamp(r))
}

func randKey(r *rand.Rand) *KeyEntry {
	k := &KeyEntry{Look: randStampPtr(r), Ext: randExt(r)}
	if r.IntN(2) == 0 {
		k.Mail = &MailSeen{T: randStamp(r), Via: pick(r, poolEnv)}
	}
	if k.Look != nil && r.IntN(4) == 0 {
		k.Found = stampPtr(*k.Look + Stamp(r.IntN(5)))
	}
	if k.Look != nil && r.IntN(4) == 0 {
		k.Contradicted = stampPtr(*k.Look + Stamp(r.IntN(5)))
	}
	if r.IntN(4) == 0 {
		k.Person = randStampPtr(r)
	}
	if k.Person != nil && r.IntN(3) == 0 {
		k.Overruled = stampPtr(*k.Person - Stamp(r.IntN(int(*k.Person))))
	}
	if r.IntN(4) == 0 {
		k.Invite = randStampPtr(r)
	}
	if r.IntN(2) == 0 || k.Person != nil || k.Invite != nil || (k.Mail == nil && k.Look == nil) {
		k.Verdict = randDecision(r, []string{VerdictAccept, VerdictRetire, VerdictRefuse})
	}
	return k
}

func randHead(r *rand.Rand, id EnvelopeID) *LetterHead {
	typ := pick(r, []string{TypeLetter, TypeLetter, TypeLetter, TypeOldEmail, TypeReturned, "postcard"})
	m := map[string]any{
		"type": typ, "content": sha256Of(id[:], []byte{byte(r.IntN(2))}), "size": uint64(r.IntN(5000)),
		"from": pick(r, poolAddr), "to": "owner@mail.example", "written": uint64(1_800_000_000 + r.IntN(100)),
	}
	if typ == TypeLetter {
		fp := pick(r, poolFP)
		m["sender"] = fp[:]
		if r.IntN(3) == 0 {
			t := pick(r, poolTok)
			m["token"] = t[:]
		}
	}
	if typ == TypeReturned {
		m["reason"] = "expired"
	}
	if r.IntN(5) == 0 {
		m["x_future"] = "kept"
	}
	tree, err := decodeTree(enc(m))
	if err != nil {
		panic(err)
	}
	h, err := parseHead(tree)
	if err != nil {
		panic(err)
	}
	return h
}

func sha256Of(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func randSchedule(r *rand.Rand) Schedule {
	switch r.IntN(3) {
	case 0:
		first := FirstHour + uint64(r.IntN(LastHour-FirstHour))
		return Hourly(first, first+1+uint64(r.IntN(LastHour-int(first))))
	case 1:
		first := FirstMinute + uint64(r.IntN(LastMinute-DeliveryGap-FirstMinute+1))
		return Twice(first, first+DeliveryGap+uint64(r.IntN(LastMinute-DeliveryGap-int(first)+1)))
	default:
		return Daily(FirstMinute + uint64(r.IntN(LastMinute-FirstMinute+1)))
	}
}

func randState(r *rand.Rand) *State {
	s := NewState()
	for i := r.IntN(4); i > 0; i-- {
		c := &Contact{Ext: randExt(r)}
		if r.IntN(2) == 0 {
			c.Name = &LWW{T: randStamp(r), V: enc(pick(r, poolNames))}
		}
		if r.IntN(2) == 0 {
			c.Relation = randDecision(r, []string{RelationContact, RelationDeclined})
		}
		if r.IntN(3) == 0 {
			c.Blocked = stampPtr(randStamp(r))
			if r.IntN(2) == 0 {
				c.Unblocked = stampPtr(*c.Blocked - Stamp(r.IntN(int(*c.Blocked))))
			}
		}
		for j := r.IntN(4); j > 0; j-- {
			if c.Keys == nil {
				c.Keys = map[Fingerprint]*KeyEntry{}
			}
			c.Keys[pick(r, poolFP)] = randKey(r)
		}
		if r.IntN(4) == 0 {
			c.AnswerToken = &LWW{T: randStamp(r), V: enc([]byte{byte(r.IntN(3))})}
		}
		s = Join(s, one(pick(r, poolAddr), c))
	}
	for i := r.IntN(4); i > 0; i-- {
		id := pick(r, poolEnv)
		l := &Letter{Ext: randExt(r)}
		if r.IntN(6) == 0 {
			l = &Letter{Deleted: true}
		} else {
			if r.IntN(4) > 0 {
				l.Head = randHead(r, id)
				l.Received = stampPtr(randStamp(r))
			}
			l.Opened, l.RevokedDevice, l.EarlierCopy, l.MayHaveArrived = r.IntN(2) == 0, r.IntN(5) == 0, r.IntN(5) == 0, r.IntN(5) == 0
		}
		x := NewState()
		x.Letters[id] = l
		s = Join(s, x)
	}
	for i := r.IntN(3); i > 0; i-- {
		inv := &Invitation{Ext: randExt(r)}
		if r.IntN(4) > 0 {
			inv.Created = stampPtr(randStamp(r))
		}
		if r.IntN(4) == 0 {
			e := pick(r, []string{"x@mail.test", "y@mail.test"})
			inv.OldEmail = &e
		}
		if r.IntN(2) == 0 {
			inv.Claim = &Claim{T: randStamp(r), Address: pick(r, poolAddr), Key: pick(r, poolFP), Via: pick(r, poolEnv)}
		}
		x := NewState()
		x.Invitations[pick(r, poolTok)] = inv
		s = Join(s, x)
	}
	for i := r.IntN(3); i > 0; i-- {
		x := NewState()
		x.Devices[pick(r, poolDev)] = &Device{Name: &LWW{T: randStamp(r), V: enc(pick(r, poolNames))}, Ext: randExt(r)}
		s = Join(s, x)
	}
	if r.IntN(3) == 0 {
		x := NewState()
		x.Settings = &Settings{Schedule: &LWW{T: randStamp(r), V: randSchedule(r).Encode()}}
		if r.IntN(2) == 0 {
			x.Settings.Name = &LWW{T: randStamp(r), V: enc(pick(r, poolNames))}
		}
		s = Join(s, x)
	}
	if r.IntN(4) == 0 {
		x := NewState()
		x.Addresses[pick(r, []string{"owner@mail.example", "owner.new@mail.example"})] = &OwnAddress{Taken: randStampPtr(r), Ext: randExt(r)}
		s = Join(s, x)
	}
	if r.IntN(5) == 0 {
		x := NewState()
		x.Others[OtherKey{Kind: "reminder", ID: string(enc(uint64(r.IntN(2))))}] = Ext{"text": {T: randStamp(r), V: enc(pick(r, poolNames))}}
		s = Join(s, x)
	}
	return s
}
