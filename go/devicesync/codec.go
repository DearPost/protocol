package devicesync

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/fxamacker/cbor/v2"
)

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	opts := cbor.CoreDetEncOptions()
	opts.NilContainers = cbor.NilContainerAsEmpty
	encMode, err = opts.EncMode()
	if err != nil {
		panic(err)
	}
	decMode, err = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  32,
		MaxArrayElements: MaxStateItems,
		MaxMapPairs:      MaxItemSize,
		IntDec:           cbor.IntDecConvertNone,
		MapKeyByteString: cbor.MapKeyByteStringAllowed,
		UTF8:             cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
}

// ErrMalformed wraps every decoding error.
var ErrMalformed = errors.New("devicesync: malformed")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

func enc(v any) []byte {
	b, err := encMode.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("devicesync: encode: %v", err))
	}
	return b
}

// textKey is the deterministic encoding of a text string: the order in
// which text values are compared.
func textKey(s string) []byte { return enc(s) }

// decodeTree decodes deterministic CBOR into a tree of any values and
// rejects every input that is not in deterministic form, so that one
// state has exactly one encoding.
func decodeTree(data []byte) (any, error) {
	var v any
	if err := decMode.Unmarshal(data, &v); err != nil {
		return nil, malformed("%v", err)
	}
	if err := checkValue(v, 0); err != nil {
		return nil, err
	}
	again, err := encMode.Marshal(v)
	if err != nil || !bytes.Equal(again, data) {
		return nil, malformed("not in deterministic encoding")
	}
	return v, nil
}

// checkValue allows only the CBOR types sync uses: integers, byte and
// text strings, arrays, maps, booleans and null.
func checkValue(v any, depth int) error {
	if depth > 32 {
		return malformed("nested too deep")
	}
	switch x := v.(type) {
	case uint64, int64, []byte, string, bool, nil:
		return nil
	case []any:
		for _, e := range x {
			if err := checkValue(e, depth+1); err != nil {
				return err
			}
		}
		return nil
	case map[any]any:
		for k, e := range x {
			switch k.(type) {
			case string, cbor.ByteString, uint64, int64:
			default:
				return malformed("map key of type %T", k)
			}
			if err := checkValue(e, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return malformed("value of type %T", v)
	}
}

func nesting(v any) int {
	switch x := v.(type) {
	case []any:
		d := 0
		for _, e := range x {
			d = max(d, nesting(e))
		}
		return d + 1
	case map[any]any:
		d := 0
		for _, e := range x {
			d = max(d, nesting(e))
		}
		return d + 1
	default:
		return 0
	}
}

// ---------------------------------------------------------------- parsing

type fields map[any]any

func asFields(v any, what string) (fields, error) {
	m, ok := v.(map[any]any)
	if !ok {
		return nil, malformed("%s is not a map", what)
	}
	for k := range m {
		if _, ok := k.(string); !ok {
			return nil, malformed("%s has a key that is not text", what)
		}
	}
	return fields(m), nil
}

func asArray(v any, what string, minLen, maxLen int) ([]any, error) {
	a, ok := v.([]any)
	if !ok || len(a) < minLen || len(a) > maxLen {
		return nil, malformed("%s is not an array of %d to %d elements", what, minLen, maxLen)
	}
	return a, nil
}

func asUint(v any, what string, maxV uint64) (uint64, error) {
	u, ok := v.(uint64)
	if !ok || u > maxV {
		return 0, malformed("%s is not an unsigned integer up to %d", what, maxV)
	}
	return u, nil
}

// asStamp reads a known stamp: 1 to MaxStamp.
func asStamp(v any, what string) (Stamp, error) {
	u, err := asUint(v, what, uint64(MaxStamp))
	if err != nil {
		return 0, err
	}
	if u == 0 {
		return 0, malformed("%s is 0", what)
	}
	return Stamp(u), nil
}

func asText(v any, what string, maxLen int) (string, error) {
	s, ok := v.(string)
	if !ok || len(s) > maxLen {
		return "", malformed("%s is not text of at most %d bytes", what, maxLen)
	}
	return s, nil
}

func asBytes(v any, what string, minLen, maxLen int) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok || len(b) < minLen || len(b) > maxLen {
		return nil, malformed("%s is not %d to %d bytes", what, minLen, maxLen)
	}
	return b, nil
}

func asTrue(v any, what string) error {
	if b, ok := v.(bool); !ok || !b {
		return malformed("%s is not true", what)
	}
	return nil
}

func asAddress(v any, what string) (string, error) {
	s, err := asText(v, what, MaxAddress)
	if err != nil {
		return "", err
	}
	n, err := dearpost.NormalizeAddress(s)
	if err != nil || n != s {
		return "", malformed("%s is not a normalized address", what)
	}
	return s, nil
}

func asFingerprint(v any, what string) (Fingerprint, error) {
	b, err := asBytes(v, what, 32, 32)
	var f Fingerprint
	copy(f[:], b)
	return f, err
}

func asEnvelopeID(v any, what string) (EnvelopeID, error) {
	b, err := asBytes(v, what, 16, 16)
	var e EnvelopeID
	copy(e[:], b)
	return e, err
}

// parseExt reads the fields of m that are not in known: each must be a
// last-writer-wins register [stamp, value].
func parseExt(m fields, known map[string]bool, what string) (Ext, error) {
	var ext Ext
	for k, v := range m {
		name := k.(string)
		if known[name] {
			continue
		}
		if len(name) > MaxShortText {
			return nil, malformed("%s: extension name too long", what)
		}
		if ext == nil {
			ext = Ext{}
		}
		l, err := parseLWWAny(v, what+"."+name)
		if err != nil {
			return nil, err
		}
		if len(l.V) > MaxExtValue {
			return nil, malformed("%s.%s: extension value too large", what, name)
		}
		ext[name] = l
	}
	return ext, nil
}

func parseLWWAny(v any, what string) (LWW, error) {
	a, err := asArray(v, what, 2, 2)
	if err != nil {
		return LWW{}, err
	}
	t, err := asStamp(a[0], what+" stamp")
	if err != nil {
		return LWW{}, err
	}
	if nesting(a[1]) > MaxNesting {
		return LWW{}, malformed("%s nested too deep", what)
	}
	return LWW{T: t, V: enc(a[1])}, nil
}

func parseLWWText(v any, what string, maxLen int) (*LWW, error) {
	a, err := asArray(v, what, 2, 2)
	if err != nil {
		return nil, err
	}
	t, err := asStamp(a[0], what+" stamp")
	if err != nil {
		return nil, err
	}
	s, err := asText(a[1], what, maxLen)
	if err != nil {
		return nil, err
	}
	return &LWW{T: t, V: enc(s)}, nil
}

func parseLWWBytes(v any, what string, maxLen int) (*LWW, error) {
	a, err := asArray(v, what, 2, 2)
	if err != nil {
		return nil, err
	}
	t, err := asStamp(a[0], what+" stamp")
	if err != nil {
		return nil, err
	}
	b, err := asBytes(a[1], what, 0, maxLen)
	if err != nil {
		return nil, err
	}
	return &LWW{T: t, V: enc(b)}, nil
}

// parseDecision reads a decision [stamp, value] whose value is one of
// values.
func parseDecision(v any, what string, values ...string) (*Decision, error) {
	a, err := asArray(v, what, 2, 2)
	if err != nil {
		return nil, err
	}
	t, err := asStamp(a[0], what+" stamp")
	if err != nil {
		return nil, err
	}
	val, err := asText(a[1], what+" value", MaxShortText)
	if err != nil {
		return nil, err
	}
	for _, ok := range values {
		if val == ok {
			return &Decision{T: t, V: val}, nil
		}
	}
	return nil, malformed("%s has the unknown value %q", what, val)
}

var keyFields = map[string]bool{"mail": true, "look": true, "found": true, "person": true, "overruled": true, "invite": true, "contradicted": true, "verdict": true}

func parseKeyEntry(v any, what string) (*KeyEntry, error) {
	m, err := asFields(v, what)
	if err != nil {
		return nil, err
	}
	k := &KeyEntry{}
	if x, ok := m["mail"]; ok {
		a, err := asArray(x, what+".mail", 2, 2)
		if err != nil {
			return nil, err
		}
		t, err := asStamp(a[0], what+".mail stamp")
		if err != nil {
			return nil, err
		}
		via, err := asEnvelopeID(a[1], what+".mail envelope")
		if err != nil {
			return nil, err
		}
		k.Mail = &MailSeen{T: t, Via: via}
	}
	for name, dst := range map[string]**Stamp{"look": &k.Look, "found": &k.Found, "person": &k.Person, "overruled": &k.Overruled, "invite": &k.Invite} {
		if x, ok := m[name]; ok {
			t, err := asStamp(x, what+"."+name)
			if err != nil {
				return nil, err
			}
			*dst = &t
		}
	}
	if x, ok := m["contradicted"]; ok {
		// Newer than the fields above, so a register [stamp, true] that
		// devices of earlier versions keep (SYNC.md 8.2).
		a, err := asArray(x, what+".contradicted", 2, 2)
		if err != nil {
			return nil, err
		}
		t, err := asStamp(a[0], what+".contradicted stamp")
		if err != nil {
			return nil, err
		}
		if err := asTrue(a[1], what+".contradicted value"); err != nil {
			return nil, err
		}
		k.Contradicted = &t
	}
	if x, ok := m["verdict"]; ok {
		if k.Verdict, err = parseDecision(x, what+".verdict", VerdictAccept, VerdictRetire, VerdictRefuse); err != nil {
			return nil, err
		}
	}
	if k.Ext, err = parseExt(m, keyFields, what); err != nil {
		return nil, err
	}
	// Every operation that vouches for a key also decides about it, and
	// every entry starts with an observation or a decision; the merge
	// keeps both properties.
	if (k.Person != nil || k.Invite != nil) && k.Verdict == nil {
		return nil, malformed("%s is vouched for without a verdict", what)
	}
	if k.Overruled != nil && (k.Person == nil || *k.Overruled > *k.Person) {
		return nil, malformed("%s overrules a comparison by the code it does not have", what)
	}
	if k.Found != nil && (k.Look == nil || *k.Found < *k.Look) {
		return nil, malformed("%s was found without a lookup", what)
	}
	if k.Contradicted != nil && (k.Look == nil || *k.Contradicted < *k.Look) {
		return nil, malformed("%s was contradicted without a lookup", what)
	}
	if k.Mail == nil && k.Look == nil && k.Verdict == nil {
		return nil, malformed("%s has neither an observation nor a verdict", what)
	}
	return k, nil
}

var contactFields = map[string]bool{"name": true, "relation": true, "blocked": true, "unblocked": true, "keys": true, "answer_token": true}

func parseContact(v any) (*Contact, error) {
	m, err := asFields(v, "contact")
	if err != nil {
		return nil, err
	}
	c := &Contact{}
	if x, ok := m["name"]; ok {
		if c.Name, err = parseLWWText(x, "contact.name", MaxName); err != nil {
			return nil, err
		}
	}
	if x, ok := m["relation"]; ok {
		if c.Relation, err = parseDecision(x, "contact.relation", RelationContact, RelationDeclined); err != nil {
			return nil, err
		}
	}
	for name, dst := range map[string]**Stamp{"blocked": &c.Blocked, "unblocked": &c.Unblocked} {
		if x, ok := m[name]; ok {
			t, err := asStamp(x, "contact."+name)
			if err != nil {
				return nil, err
			}
			*dst = &t
		}
	}
	if c.Unblocked != nil && (c.Blocked == nil || *c.Unblocked > *c.Blocked) {
		return nil, malformed("contact.unblocked lifts no block")
	}
	if x, ok := m["keys"]; ok {
		km, ok := x.(map[any]any)
		if !ok || len(km) == 0 {
			return nil, malformed("contact.keys is not a map of keys")
		}
		c.Keys = map[Fingerprint]*KeyEntry{}
		for fk, fv := range km {
			bs, ok := fk.(cbor.ByteString)
			if !ok || len(bs) != 32 {
				return nil, malformed("contact.keys has a key that is not a fingerprint")
			}
			var fp Fingerprint
			copy(fp[:], bs)
			if c.Keys[fp], err = parseKeyEntry(fv, "contact.keys entry"); err != nil {
				return nil, err
			}
		}
	}
	if x, ok := m["answer_token"]; ok {
		if c.AnswerToken, err = parseLWWBytes(x, "contact.answer_token", 64); err != nil {
			return nil, err
		}
	}
	if c.Ext, err = parseExt(m, contactFields, "contact"); err != nil {
		return nil, err
	}
	return c, nil
}

var invitationFields = map[string]bool{"created": true, "old_email": true, "claim": true}

func parseInvitation(v any) (*Invitation, error) {
	m, err := asFields(v, "invitation")
	if err != nil {
		return nil, err
	}
	inv := &Invitation{}
	if x, ok := m["created"]; ok {
		t, err := asStamp(x, "invitation.created")
		if err != nil {
			return nil, err
		}
		inv.Created = &t
	}
	if x, ok := m["old_email"]; ok {
		s, err := asText(x, "invitation.old_email", MaxAddress)
		if err != nil {
			return nil, err
		}
		inv.OldEmail = &s
	}
	if x, ok := m["claim"]; ok {
		a, err := asArray(x, "invitation.claim", 4, 4)
		if err != nil {
			return nil, err
		}
		cl := &Claim{}
		if cl.T, err = asStamp(a[0], "invitation.claim stamp"); err != nil {
			return nil, err
		}
		if cl.Address, err = asAddress(a[1], "invitation.claim address"); err != nil {
			return nil, err
		}
		if cl.Key, err = asFingerprint(a[2], "invitation.claim key"); err != nil {
			return nil, err
		}
		if cl.Via, err = asEnvelopeID(a[3], "invitation.claim envelope"); err != nil {
			return nil, err
		}
		inv.Claim = cl
	}
	if inv.Ext, err = parseExt(m, invitationFields, "invitation"); err != nil {
		return nil, err
	}
	return inv, nil
}

var headFields = map[string]bool{"type": true, "content": true, "size": true, "from": true, "to": true, "written": true, "sender": true, "token": true, "reason": true, "name": true}

func parseHead(v any) (*LetterHead, error) {
	m, err := asFields(v, "letter.head")
	if err != nil {
		return nil, err
	}
	h := &LetterHead{Raw: enc(v)}
	if len(h.Raw) > MaxHead {
		return nil, malformed("letter.head too large")
	}
	need := func(k string) (any, error) {
		x, ok := m[k]
		if !ok {
			return nil, malformed("letter.head has no %s", k)
		}
		return x, nil
	}
	x, err := need("type")
	if err != nil {
		return nil, err
	}
	if h.Type, err = asText(x, "letter.head.type", MaxShortText); err != nil {
		return nil, err
	}
	if x, err = need("content"); err != nil {
		return nil, err
	}
	c, err := asBytes(x, "letter.head.content", 32, 32)
	if err != nil {
		return nil, err
	}
	copy(h.Content[:], c)
	if x, err = need("size"); err != nil {
		return nil, err
	}
	if h.Size, err = asUint(x, "letter.head.size", MaxContentSize); err != nil {
		return nil, err
	}
	if x, err = need("from"); err != nil {
		return nil, err
	}
	if h.Type == TypeLetter {
		// The sender's certificate address, which the receiving device
		// checked against "from" (PROTOCOL.md 7.3).
		h.From, err = asAddress(x, "letter.head.from")
	} else {
		h.From, err = asText(x, "letter.head.from", MaxAddress)
	}
	if err != nil {
		return nil, err
	}
	if x, err = need("to"); err != nil {
		return nil, err
	}
	if h.To, err = asText(x, "letter.head.to", MaxAddress); err != nil {
		return nil, err
	}
	if x, err = need("written"); err != nil {
		return nil, err
	}
	if h.Written, err = asUint(x, "letter.head.written", MaxSeconds); err != nil {
		return nil, err
	}
	if x, ok := m["sender"]; ok {
		f, err := asFingerprint(x, "letter.head.sender")
		if err != nil {
			return nil, err
		}
		h.Sender = &f
	}
	if x, ok := m["token"]; ok {
		b, err := asBytes(x, "letter.head.token", 16, 16)
		if err != nil {
			return nil, err
		}
		var t Token
		copy(t[:], b)
		h.Token = &t
	}
	if x, ok := m["reason"]; ok {
		if h.Reason, err = asText(x, "letter.head.reason", MaxShortText); err != nil {
			return nil, err
		}
	}
	if x, ok := m["name"]; ok {
		if h.Name, err = asText(x, "letter.head.name", MaxName); err != nil {
			return nil, err
		}
	}
	for k, x := range m {
		if !headFields[k.(string)] && nesting(x) > MaxNesting {
			return nil, malformed("letter.head.%v nested too deep", k)
		}
	}
	return h, nil
}

var letterFields = map[string]bool{"head": true, "received": true, "opened": true, "shown": true, "revoked_device": true, "earlier_copy": true, "may_have_arrived": true, "deleted": true}

func parseLetter(v any) (*Letter, error) {
	m, err := asFields(v, "letter")
	if err != nil {
		return nil, err
	}
	l := &Letter{}
	if x, ok := m["deleted"]; ok {
		if err := asTrue(x, "letter.deleted"); err != nil {
			return nil, err
		}
		if len(m) != 1 {
			return nil, malformed("a deleted letter has other fields")
		}
		return &Letter{Deleted: true}, nil
	}
	if x, ok := m["head"]; ok {
		if l.Head, err = parseHead(x); err != nil {
			return nil, err
		}
	}
	if x, ok := m["received"]; ok {
		t, err := asStamp(x, "letter.received")
		if err != nil {
			return nil, err
		}
		l.Received = &t
	}
	if (l.Head == nil) != (l.Received == nil) {
		return nil, malformed("letter.head and letter.received come together")
	}
	for name, dst := range map[string]*bool{"opened": &l.Opened, "shown": &l.Shown, "revoked_device": &l.RevokedDevice, "earlier_copy": &l.EarlierCopy, "may_have_arrived": &l.MayHaveArrived} {
		if x, ok := m[name]; ok {
			if err := asTrue(x, "letter."+name); err != nil {
				return nil, err
			}
			*dst = true
		}
	}
	if l.Ext, err = parseExt(m, letterFields, "letter"); err != nil {
		return nil, err
	}
	return l, nil
}

func parseDevice(v any) (*Device, error) {
	m, err := asFields(v, "device")
	if err != nil {
		return nil, err
	}
	d := &Device{}
	if x, ok := m["name"]; ok {
		if d.Name, err = parseLWWText(x, "device.name", MaxName); err != nil {
			return nil, err
		}
	}
	if d.Ext, err = parseExt(m, map[string]bool{"name": true}, "device"); err != nil {
		return nil, err
	}
	return d, nil
}

func parseSettings(v any) (*Settings, error) {
	m, err := asFields(v, "settings")
	if err != nil {
		return nil, err
	}
	s := &Settings{}
	if x, ok := m["schedule"]; ok {
		a, err := asArray(x, "settings.schedule", 2, 2)
		if err != nil {
			return nil, err
		}
		t, err := asStamp(a[0], "settings.schedule stamp")
		if err != nil {
			return nil, err
		}
		if _, err := parseSchedule(a[1]); err != nil {
			return nil, err
		}
		s.Schedule = &LWW{T: t, V: enc(a[1])}
	}
	if x, ok := m["name"]; ok {
		if s.Name, err = parseLWWText(x, "settings.name", MaxName); err != nil {
			return nil, err
		}
	}
	if s.Ext, err = parseExt(m, map[string]bool{"schedule": true, "name": true}, "settings"); err != nil {
		return nil, err
	}
	return s, nil
}

func parseOwnAddress(v any) (*OwnAddress, error) {
	m, err := asFields(v, "address")
	if err != nil {
		return nil, err
	}
	o := &OwnAddress{}
	if x, ok := m["taken"]; ok {
		t, err := asStamp(x, "address.taken")
		if err != nil {
			return nil, err
		}
		o.Taken = &t
	}
	if o.Ext, err = parseExt(m, map[string]bool{"taken": true}, "address"); err != nil {
		return nil, err
	}
	return o, nil
}

// Item is one synchronised item as it travels: kind, id and value.
type Item struct {
	Kind string
	ID   any
	// Value is the decoded value map.
	Value any
}

// applyItem parses one item and joins it into s. An item that is already
// in s is joined with it, so a state with the same item twice is
// rejected by the deterministic-encoding check of the caller.
func (s *State) applyTree(v any) error {
	m, err := asFields(v, "item")
	if err != nil {
		return err
	}
	if len(m) != 3 {
		return malformed("item must have kind, id and value")
	}
	kind, err := asText(m["kind"], "item.kind", MaxShortText)
	if err != nil {
		return err
	}
	id, ok := m["id"]
	if !ok {
		return malformed("item has no id")
	}
	val, ok := m["value"]
	if !ok {
		return malformed("item has no value")
	}
	switch kind {
	case KindContact:
		addr, err := asAddress(id, "contact id")
		if err != nil {
			return err
		}
		c, err := parseContact(val)
		if err != nil {
			return err
		}
		if cur, ok := s.Contacts[addr]; ok {
			c = joinContact(cur, c)
		}
		s.Contacts[addr] = c
	case KindLetter:
		eid, err := asEnvelopeID(id, "letter id")
		if err != nil {
			return err
		}
		l, err := parseLetter(val)
		if err != nil {
			return err
		}
		if cur, ok := s.Letters[eid]; ok {
			l = joinLetter(cur, l)
		}
		s.Letters[eid] = l
	case KindInvitation:
		b, err := asBytes(id, "invitation id", 16, 16)
		if err != nil {
			return err
		}
		var tok Token
		copy(tok[:], b)
		inv, err := parseInvitation(val)
		if err != nil {
			return err
		}
		if cur, ok := s.Invitations[tok]; ok {
			inv = joinInvitation(cur, inv)
		}
		s.Invitations[tok] = inv
	case KindDevice:
		b, err := asBytes(id, "device id", 16, 16)
		if err != nil {
			return err
		}
		var did DeviceID
		copy(did[:], b)
		d, err := parseDevice(val)
		if err != nil {
			return err
		}
		if cur, ok := s.Devices[did]; ok {
			d = joinDevice(cur, d)
		}
		s.Devices[did] = d
	case KindSettings:
		if sid, ok := id.(string); !ok || sid != "" {
			return malformed("settings id must be empty text")
		}
		st, err := parseSettings(val)
		if err != nil {
			return err
		}
		if s.Settings != nil {
			st = joinSettings(s.Settings, st)
		}
		s.Settings = st
	case KindAddress:
		addr, err := asAddress(id, "address id")
		if err != nil {
			return err
		}
		o, err := parseOwnAddress(val)
		if err != nil {
			return err
		}
		if cur, ok := s.Addresses[addr]; ok {
			o = joinOwnAddress(cur, o)
		}
		s.Addresses[addr] = o
	default:
		if nesting(id) > 0 {
			return malformed("item id of unknown kind must be a single value")
		}
		ext, err := asFields(val, "item value")
		if err != nil {
			return err
		}
		e, err := parseExt(ext, nil, "item value")
		if err != nil {
			return err
		}
		key := OtherKey{Kind: kind, ID: string(enc(id))}
		s.Others[key] = joinExt(s.Others[key], e)
	}
	return nil
}

// DecodeItem decodes one item and returns it as a state that holds only
// that item.
func DecodeItem(data []byte) (*State, error) {
	if len(data) > MaxItemSize {
		return nil, malformed("item too large")
	}
	v, err := decodeTree(data)
	if err != nil {
		return nil, err
	}
	s := NewState()
	if err := s.applyTree(v); err != nil {
		return nil, err
	}
	if its := EncodeItems(s); len(its) != 1 || !bytes.Equal(its[0], data) {
		return nil, malformed("item is not in canonical form")
	}
	return s, nil
}

// DecodeState decodes a whole state. It must be in the one encoding that
// EncodeState produces.
func DecodeState(data []byte) (*State, error) {
	v, err := decodeTree(data)
	if err != nil {
		return nil, err
	}
	m, err := asFields(v, "state")
	if err != nil {
		return nil, err
	}
	if len(m) != 2 {
		return nil, malformed("state must have v and items")
	}
	if ver, err := asUint(m["v"], "state.v", 1<<32); err != nil || ver != FormatVersion {
		return nil, malformed("state.v is not %d", FormatVersion)
	}
	items, err := asArray(m["items"], "state.items", 0, MaxStateItems)
	if err != nil {
		return nil, err
	}
	s := NewState()
	for _, it := range items {
		if len(enc(it)) > MaxItemSize {
			return nil, malformed("item too large")
		}
		if err := s.applyTree(it); err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(EncodeState(s), data) {
		return nil, malformed("state is not in canonical form")
	}
	return s, nil
}

// ---------------------------------------------------------------- encoding

func lwwValue(l *LWW) []any { return []any{uint64(l.T), cbor.RawMessage(l.V)} }

func putExt(m map[string]any, e Ext) {
	for k, v := range e {
		v := v
		m[k] = lwwValue(&v)
	}
}

func decisionValue(d *Decision) []any { return []any{uint64(d.T), d.V} }

func keyValue(k *KeyEntry) map[string]any {
	m := map[string]any{}
	if k.Mail != nil {
		m["mail"] = []any{uint64(k.Mail.T), k.Mail.Via[:]}
	}
	if k.Look != nil {
		m["look"] = uint64(*k.Look)
	}
	if k.Found != nil {
		m["found"] = uint64(*k.Found)
	}
	if k.Person != nil {
		m["person"] = uint64(*k.Person)
	}
	if k.Overruled != nil {
		m["overruled"] = uint64(*k.Overruled)
	}
	if k.Invite != nil {
		m["invite"] = uint64(*k.Invite)
	}
	if k.Contradicted != nil {
		m["contradicted"] = []any{uint64(*k.Contradicted), true}
	}
	if k.Verdict != nil {
		m["verdict"] = decisionValue(k.Verdict)
	}
	putExt(m, k.Ext)
	return m
}

func contactValue(c *Contact) map[string]any {
	m := map[string]any{}
	if c.Name != nil {
		m["name"] = lwwValue(c.Name)
	}
	if c.Relation != nil {
		m["relation"] = decisionValue(c.Relation)
	}
	if c.Blocked != nil {
		m["blocked"] = uint64(*c.Blocked)
	}
	if c.Unblocked != nil {
		m["unblocked"] = uint64(*c.Unblocked)
	}
	if len(c.Keys) > 0 {
		km := map[cbor.ByteString]any{}
		for fp, k := range c.Keys {
			km[cbor.ByteString(fp[:])] = keyValue(k)
		}
		m["keys"] = km
	}
	if c.AnswerToken != nil {
		m["answer_token"] = lwwValue(c.AnswerToken)
	}
	putExt(m, c.Ext)
	return m
}

func invitationValue(i *Invitation) map[string]any {
	m := map[string]any{}
	if i.Created != nil {
		m["created"] = uint64(*i.Created)
	}
	if i.OldEmail != nil {
		m["old_email"] = *i.OldEmail
	}
	if i.Claim != nil {
		m["claim"] = []any{uint64(i.Claim.T), i.Claim.Address, i.Claim.Key[:], i.Claim.Via[:]}
	}
	putExt(m, i.Ext)
	return m
}

func letterValue(l *Letter) map[string]any {
	if l.Deleted {
		return map[string]any{"deleted": true}
	}
	m := map[string]any{}
	if l.Head != nil {
		m["head"] = cbor.RawMessage(l.Head.Raw)
	}
	if l.Received != nil {
		m["received"] = uint64(*l.Received)
	}
	if l.Opened {
		m["opened"] = true
	}
	if l.Shown {
		m["shown"] = true
	}
	if l.RevokedDevice {
		m["revoked_device"] = true
	}
	if l.EarlierCopy {
		m["earlier_copy"] = true
	}
	if l.MayHaveArrived {
		m["may_have_arrived"] = true
	}
	putExt(m, l.Ext)
	return m
}

func extValue(e Ext) map[string]any {
	m := map[string]any{}
	putExt(m, e)
	return m
}

type encodedItem struct {
	sortKey []byte
	item    map[string]any
}

func item(kind string, id any, value any) encodedItem {
	return encodedItem{sortKey: enc([]any{kind, id}), item: map[string]any{"kind": kind, "id": id, "value": value}}
}

// items returns every item of s in canonical order.
func (s *State) items() []encodedItem {
	var out []encodedItem
	for addr, c := range s.Contacts {
		out = append(out, item(KindContact, addr, contactValue(c)))
	}
	for id, l := range s.Letters {
		out = append(out, item(KindLetter, append([]byte(nil), id[:]...), letterValue(l)))
	}
	for tok, i := range s.Invitations {
		out = append(out, item(KindInvitation, append([]byte(nil), tok[:]...), invitationValue(i)))
	}
	for id, d := range s.Devices {
		v := extValue(d.Ext)
		if d.Name != nil {
			v["name"] = lwwValue(d.Name)
		}
		out = append(out, item(KindDevice, append([]byte(nil), id[:]...), v))
	}
	if s.Settings != nil {
		v := extValue(s.Settings.Ext)
		if s.Settings.Schedule != nil {
			v["schedule"] = lwwValue(s.Settings.Schedule)
		}
		if s.Settings.Name != nil {
			v["name"] = lwwValue(s.Settings.Name)
		}
		out = append(out, item(KindSettings, "", v))
	}
	for addr, o := range s.Addresses {
		v := extValue(o.Ext)
		if o.Taken != nil {
			v["taken"] = uint64(*o.Taken)
		}
		out = append(out, item(KindAddress, addr, v))
	}
	for k, e := range s.Others {
		var id any
		if err := decMode.Unmarshal([]byte(k.ID), &id); err != nil {
			panic(err)
		}
		out = append(out, item(k.Kind, id, extValue(e)))
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].sortKey, out[j].sortKey) < 0 })
	return out
}

// EncodeState encodes s in its one canonical form: deterministic CBOR,
// items sorted by the encoding of [kind, id].
func EncodeState(s *State) []byte {
	its := s.items()
	list := make([]any, len(its))
	for i, it := range its {
		list[i] = it.item
	}
	return enc(map[string]any{"v": uint64(FormatVersion), "items": list})
}

// EncodeItems encodes every item of s separately, in canonical order, as
// they travel in batches and cloud files.
// JoinItems joins into s every item that decodes and returns how many
// did not. A device skips such an item, reports it locally and moves its
// cursor past it, so one bad item never stops synchronisation (SYNC.md 4.5).
func JoinItems(s *State, items [][]byte) (*State, int) {
	skipped := 0
	for _, it := range items {
		one, err := DecodeItem(it)
		if err != nil {
			skipped++
			continue
		}
		s = Join(s, one)
	}
	return s, skipped
}

func EncodeItems(s *State) [][]byte {
	its := s.items()
	out := make([][]byte, len(its))
	for i, it := range its {
		out[i] = enc(it.item)
	}
	return out
}

// Equal reports whether two states are the same.
func Equal(a, b *State) bool { return bytes.Equal(EncodeState(a), EncodeState(b)) }
