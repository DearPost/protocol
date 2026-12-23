package devicesync

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

// Conformance vectors (SYNC.md 11). An implementation decodes the inputs,
// computes the outputs with its own code, and compares them with the
// recorded ones, or writes them as Results for dearpost-sync-vectors.

// Must is a hand-written expectation about a view. The generator refuses
// to write a vector whose view does not meet it, so the recorded outputs
// are checked by people, not only by this implementation.
type Must struct {
	Contacts []MustContact `json:"contacts,omitempty"`
	Letters  []MustLetter  `json:"letters,omitempty"`
	Devices  []DeviceView  `json:"devices,omitempty"`
	Schedule *Schedule     `json:"schedule,omitempty"`
	// OwnAddresses are all the owner's addresses, the present one first.
	OwnAddresses []string `json:"own_addresses,omitempty"`
}

// MustContact is an expectation about one contact. Absent fields are not
// checked.
type MustContact struct {
	// Address is the present or a former address of the contact.
	Address string `json:"address"`
	// Now is the present address, Former are all the others.
	Now    string    `json:"now,omitempty"`
	Former *[]string `json:"former,omitempty"`

	Absent            bool              `json:"absent,omitempty"`
	Relation          string            `json:"relation,omitempty"`
	Name              *string           `json:"name,omitempty"`
	Current           *string           `json:"current,omitempty"`
	Awaiting          *bool             `json:"awaiting,omitempty"`
	Verified          *bool             `json:"verified,omitempty"`
	InvitationMatched *bool             `json:"invitation_matched,omitempty"`
	Warning           *bool             `json:"warning,omitempty"`
	Keys              map[string]string `json:"keys,omitempty"`
	FormerEmail       string            `json:"former_email,omitempty"`
}

// MustLetter is an expectation about one letter.
type MustLetter struct {
	ID      EnvelopeID `json:"id"`
	Absent  bool       `json:"absent,omitempty"`
	Section string     `json:"section,omitempty"`
	Warning *bool      `json:"warning,omitempty"`
	Photos  *bool      `json:"photos,omitempty"`
	Opened  *bool      `json:"opened,omitempty"`
	Forged  *bool      `json:"forged,omitempty"`
	// Returned letters.
	EarlierCopy    *bool `json:"earlier_copy,omitempty"`
	MayHaveArrived *bool `json:"may_have_arrived,omitempty"`
}

// Check returns every way v does not meet m.
func (m *Must) Check(v View) []string {
	if m == nil {
		return nil
	}
	var bad []string
	f := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	for _, mc := range m.Contacts {
		cv, ok := v.Contact(mc.Address)
		if mc.Absent {
			if ok {
				f("%s: present, want absent", mc.Address)
			}
			continue
		}
		if !ok {
			f("%s: absent", mc.Address)
			continue
		}
		if mc.Now != "" && cv.Address != mc.Now {
			f("%s: letters go to %s, want %s", mc.Address, cv.Address, mc.Now)
		}
		if mc.Former != nil {
			want := slices.Sorted(slices.Values(*mc.Former))
			if !slices.Equal(want, cv.FormerAddresses) {
				f("%s: former addresses %v, want %v", mc.Address, cv.FormerAddresses, want)
			}
		}
		if mc.Relation != "" && cv.Relation != mc.Relation {
			f("%s: relation %s, want %s", mc.Address, cv.Relation, mc.Relation)
		}
		if mc.FormerEmail != "" && cv.FormerEmail != mc.FormerEmail {
			f("%s: former email %s, want %s", mc.Address, cv.FormerEmail, mc.FormerEmail)
		}
		if mc.Name != nil && cv.Name != *mc.Name {
			f("%s: name %q, want %q", mc.Address, cv.Name, *mc.Name)
		}
		if mc.Current != nil && cv.Current != *mc.Current {
			f("%s: current %.8s, want %.8s", mc.Address, cv.Current, *mc.Current)
		}
		for name, pair := range map[string][2]*bool{
			"awaiting":           {mc.Awaiting, &cv.Awaiting},
			"verified":           {mc.Verified, &cv.Verified},
			"invitation_matched": {mc.InvitationMatched, &cv.InvitationMatched},
			"warning":            {mc.Warning, &cv.Warning},
		} {
			if pair[0] != nil && *pair[0] != *pair[1] {
				f("%s: %s %v, want %v", mc.Address, name, *pair[1], *pair[0])
			}
		}
		for k, st := range mc.Keys {
			got := cv.Keys[k]
			if st == "" && got != "" || st != "" && got != st {
				f("%s: key %.8s is %q, want %q", mc.Address, k, got, st)
			}
		}
	}
	for _, ml := range m.Letters {
		lv, ok := v.Letter(ml.ID)
		if ml.Absent {
			if ok {
				f("letter %x: shown, want not shown", ml.ID[:4])
			}
			continue
		}
		if !ok {
			f("letter %x: not shown", ml.ID[:4])
			continue
		}
		if ml.Section != "" && lv.Section != ml.Section {
			f("letter %x: section %s, want %s", ml.ID[:4], lv.Section, ml.Section)
		}
		for name, pair := range map[string][2]*bool{"warning": {ml.Warning, &lv.Warning}, "photos": {ml.Photos, &lv.Photos}, "opened": {ml.Opened, &lv.Opened}, "forged": {ml.Forged, &lv.Forged}, "earlier_copy": {ml.EarlierCopy, &lv.EarlierCopy}, "may_have_arrived": {ml.MayHaveArrived, &lv.MayHaveArrived}} {
			if pair[0] != nil && *pair[0] != *pair[1] {
				f("letter %x: %s %v, want %v", ml.ID[:4], name, *pair[1], *pair[0])
			}
		}
	}
	for _, md := range m.Devices {
		found := false
		for _, d := range v.Devices {
			if d.ID == md.ID {
				found = true
				if d.Name != md.Name {
					f("device %.8s: name %q, want %q", md.ID, d.Name, md.Name)
				}
			}
		}
		if !found {
			f("device %.8s: absent", md.ID)
		}
	}
	if m.Schedule != nil && (v.Schedule == nil || !v.Schedule.Equal(*m.Schedule)) {
		f("schedule %v, want %v", v.Schedule, *m.Schedule)
	}
	if m.OwnAddresses != nil && !slices.Equal(m.OwnAddresses, v.OwnAddresses) {
		f("own addresses %v, want %v", v.OwnAddresses, m.OwnAddresses)
	}
	return bad
}

// MergeCase: merge A and B, encode the result, derive the view with the
// Hidden letters not visible.
type MergeCase struct {
	Name   string       `json:"name"`
	Rule   string       `json:"rule"`
	Notes  string       `json:"notes,omitempty"`
	A      HexBytes     `json:"a"`
	B      HexBytes     `json:"b"`
	ADiag  string       `json:"a_diag"`
	BDiag  string       `json:"b_diag"`
	Hidden []EnvelopeID `json:"hidden,omitempty"`
	Must   *Must        `json:"must,omitempty"`
	// Outputs.
	Merged     HexBytes `json:"merged"`
	MergedDiag string   `json:"merged_diag"`
	View       View     `json:"view"`
}

// Step is one step of a scenario. Op names the operation (SYNC.md 6.6);
// the other fields are its arguments. An "expect" step records the
// device's whole state and view at that point.
type Step struct {
	Op       string       `json:"op"`
	Device   int          `json:"device"`
	From     *int         `json:"from,omitempty"`
	Now      Stamp        `json:"now,omitempty"`
	Address  string       `json:"address,omitempty"`
	Left     string       `json:"left,omitempty"`
	Key      *Fingerprint `json:"key,omitempty"`
	Token    HexBytes     `json:"token,omitempty"`
	Relation string       `json:"relation,omitempty"`
	Name     string       `json:"name,omitempty"`
	ID       *EnvelopeID  `json:"id,omitempty"`
	Head     HexBytes     `json:"head,omitempty"`
	HeadDiag string       `json:"head_diag,omitempty"`
	Hidden   bool         `json:"hidden,omitempty"`
	// QR: the invitation link of an open_invitation step has the QR mark
	// (PROTOCOL.md 7.5).
	QR bool `json:"qr,omitempty"`
	// Lookup is the key the lookup of the address returns that a scan or
	// open_invitation step starts (SYNC.md 6.6). If it is not Key, the
	// device writes the mismatch and nothing of the code or link; if it is
	// Key, it writes the lookup and then the code or link. Without it the
	// step writes the code or link alone.
	Lookup   *Fingerprint `json:"lookup,omitempty"`
	OldEmail string       `json:"old_email,omitempty"`
	DeviceID *DeviceID    `json:"device_id,omitempty"`
	Schedule *Schedule    `json:"schedule,omitempty"`
	Field    string       `json:"field,omitempty"`
	Value    HexBytes     `json:"value,omitempty"`
	Must     *Must        `json:"must,omitempty"`
	// Office is the device's clock corrected to its post office's time,
	// when it differs from the device's own clock now: the step runs at
	// Now(office, now).
	Office Stamp `json:"office,omitempty"`
	// Kinds limits a sync step to the items of these kinds, as when a
	// session ends early or items arrive in another order.
	Kinds []string `json:"kinds,omitempty"`
	// Outputs of an expect step.
	State HexBytes `json:"state,omitempty"`
	View  *View    `json:"view,omitempty"`
}

// ScenarioCase is a run of operations on several devices.
type ScenarioCase struct {
	Name    string `json:"name"`
	Covers  string `json:"covers"`
	Notes   string `json:"notes,omitempty"`
	Devices int    `json:"devices"`
	// Converge: the last expect step of every device records the same state.
	Converge bool   `json:"converge,omitempty"`
	Steps    []Step `json:"steps"`
}

// DecodeCase: Data must decode (Valid) or be rejected.
type DecodeCase struct {
	Name  string   `json:"name"`
	What  string   `json:"what"` // "state" or "item"
	Data  HexBytes `json:"data"`
	Diag  string   `json:"diag,omitempty"`
	Valid bool     `json:"valid"`
}

// Vectors are all conformance vectors.
type Vectors struct {
	Keys      map[string]Fingerprint `json:"keys"`
	Merge     []MergeCase            `json:"merge"`
	Scenarios []ScenarioCase         `json:"scenarios"`
	Decoding  []DecodeCase           `json:"decoding"`
	Schedule  ScheduleVectors        `json:"schedule"`
	Transport *TransportVector       `json:"transport"`
	Computer  *AddComputerVector     `json:"computer"`
	Content   *ContentVectors        `json:"content"`
}

// Checkpoint is the output of one expect step.
type Checkpoint struct {
	State HexBytes `json:"state"`
	View  View     `json:"view"`
}

// Results are what an implementation computed for every vector, by name.
type Results struct {
	Merge     map[string]Checkpoint   `json:"merge"`
	Scenarios map[string][]Checkpoint `json:"scenarios"`
	Decoding  map[string]bool         `json:"decoding"`
	// Schedule has the delivery hours of every step of every clock case.
	Schedule map[string][]DeliveryHours `json:"schedule"`
	// Newest has the schedule of every case of several addresses.
	Newest map[string]*Schedule `json:"newest"`
}

func diag(b []byte) string {
	s, err := cbor.Diagnose(b)
	if err != nil {
		return ""
	}
	return s
}

func hiddenSet(ids []EnvelopeID) Visible {
	if len(ids) == 0 {
		return nil
	}
	h := map[EnvelopeID]bool{}
	for _, id := range ids {
		h[id] = true
	}
	return func(id EnvelopeID) bool { return !h[id] }
}

// RunMerge computes the outputs of a merge case.
func RunMerge(c MergeCase) (Checkpoint, error) {
	a, err := DecodeState(c.A)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("a: %w", err)
	}
	b, err := DecodeState(c.B)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("b: %w", err)
	}
	m := Join(a, b)
	return Checkpoint{State: EncodeState(m), View: ViewOf(m, hiddenSet(c.Hidden))}, nil
}

// afterEveryLetter is the time of a delivery hour later than when any
// letter reached the owner: stamps end at MaxStamp.
const afterEveryLetter = MaxStamp + 1

// RunScenario replays a scenario and returns the checkpoint of every
// expect step.
func RunScenario(c ScenarioCase) ([]Checkpoint, error) {
	devs := make([]*Replica, c.Devices)
	for i := range devs {
		devs[i] = NewReplica()
	}
	var out []Checkpoint
	for i, s := range c.Steps {
		if s.Device < 0 || s.Device >= len(devs) {
			return nil, fmt.Errorf("step %d: no device %d", i, s.Device)
		}
		d := devs[s.Device]
		if s.Office != 0 {
			s.Now = Now(s.Office, s.Now)
		}
		var key Fingerprint
		if s.Key != nil {
			key = *s.Key
		}
		var id EnvelopeID
		if s.ID != nil {
			id = *s.ID
		}
		switch s.Op {
		case "receive":
			tree, err := decodeTree(s.Head)
			if err != nil {
				return nil, fmt.Errorf("step %d: head: %w", i, err)
			}
			head, err := parseHead(tree)
			if err != nil {
				return nil, fmt.Errorf("step %d: head: %w", i, err)
			}
			d.ReceiveLetter(s.Now, id, head)
			if s.Hidden {
				d.Hold(id)
			}
		case "lookup":
			d.LookUp(s.Now, s.Address, key)
		case "found":
			d.FindPerson(s.Now, s.Address, key)
		case "separate":
			d.SeparateAddress(s.Now, s.Address)
		case "take_address":
			d.TakeAddress(s.Now, s.Left, s.Address)
		case "trust":
			d.TrustKey(s.Now, s.Address, key)
		case "keep":
			if err := d.KeepCurrent(s.Now, s.Address); err != nil {
				return nil, fmt.Errorf("step %d: %w", i, err)
			}
		case "refuse":
			d.RefuseKey(s.Now, s.Address, key)
		case "scan", "open_invitation":
			// A code or a link is written only once the lookup it starts
			// returns the key it names.
			if s.Lookup != nil && *s.Lookup != key {
				d.Mismatch(s.Now, s.Address, *s.Lookup)
				break
			}
			if s.Lookup != nil {
				d.LookUp(s.Now, s.Address, key)
			}
			if s.Op == "scan" {
				d.ScanInPerson(s.Now, s.Address, key)
			} else {
				d.OpenLink(s.Now, s.Address, key, s.Token, s.QR)
			}
		case "use_answer_token":
			d.UseAnswerToken(s.Now, s.Address)
		case "relation":
			switch s.Relation {
			case RelationContact, RelationDeclined, RelationBlocked:
				d.SetRelation(s.Now, s.Address, s.Relation)
			default:
				return nil, fmt.Errorf("step %d: relation %q", i, s.Relation)
			}
		case "block_and_delete":
			d.BlockAndDelete(s.Now, s.Address)
		case "unblock":
			d.Unblock(s.Now, s.Address)
		case "rename":
			d.Rename(s.Now, s.Address, s.Name)
		case "create_invitation":
			var tok Token
			if len(s.Token) != len(tok) {
				return nil, fmt.Errorf("step %d: token", i)
			}
			copy(tok[:], s.Token)
			d.CreateInvitation(s.Now, tok, s.OldEmail)
		case "claim_held":
			d.ClaimHeld(s.Now)
		case "open_letter":
			d.OpenLetter(s.Now, id)
		case "delete_letter":
			d.DeleteLetter(s.Now, id)
		case "revoked_device":
			d.MarkRevokedDevice(s.Now, id)
		case "earlier_copy":
			d.MarkEarlierCopy(s.Now, id)
		case "may_have_arrived":
			d.MarkMayHaveArrived(s.Now, id)
		case "rename_device":
			if s.DeviceID == nil {
				return nil, fmt.Errorf("step %d: device_id", i)
			}
			d.RenameDevice(s.Now, *s.DeviceID, s.Name)
		case "schedule":
			if s.Schedule == nil {
				return nil, fmt.Errorf("step %d: schedule", i)
			}
			d.SetSchedule(s.Now, *s.Schedule)
		case "ext":
			var v any
			if err := decMode.Unmarshal(s.Value, &v); err != nil {
				return nil, fmt.Errorf("step %d: value: %w", i, err)
			}
			d.SetExt(s.Now, s.Address, s.Field, v)
		case "sync":
			if s.From == nil || *s.From < 0 || *s.From >= len(devs) {
				return nil, fmt.Errorf("step %d: from", i)
			}
			// What travels is the encoded state.
			in, err := DecodeState(EncodeState(devs[*s.From].State))
			if err != nil {
				return nil, fmt.Errorf("step %d: %w", i, err)
			}
			if len(s.Kinds) > 0 {
				in = onlyKinds(in, s.Kinds)
			}
			d.SyncFrom(in)
		case "deliver":
			// The delivery hour of a scenario comes after every letter
			// the device holds reached the owner.
			d.Deliver(s.Now, afterEveryLetter)
		case "expect":
			out = append(out, Checkpoint{State: EncodeState(d.State), View: d.View()})
		default:
			return nil, fmt.Errorf("step %d: unknown op %q", i, s.Op)
		}
	}
	return out, nil
}

// RunDecode reports whether a decoding case decodes.
func RunDecode(c DecodeCase) bool {
	var err error
	if c.What == "item" {
		_, err = DecodeItem(c.Data)
	} else {
		_, err = DecodeState(c.Data)
	}
	return err == nil
}

// Run computes the results of this implementation for every vector.
func Run(v *Vectors) (*Results, error) {
	r := &Results{Merge: map[string]Checkpoint{}, Scenarios: map[string][]Checkpoint{}, Decoding: map[string]bool{}}
	for _, c := range v.Merge {
		cp, err := RunMerge(c)
		if err != nil {
			return nil, fmt.Errorf("merge %s: %w", c.Name, err)
		}
		r.Merge[c.Name] = cp
	}
	for _, c := range v.Scenarios {
		cps, err := RunScenario(c)
		if err != nil {
			return nil, fmt.Errorf("scenario %s: %w", c.Name, err)
		}
		r.Scenarios[c.Name] = cps
	}
	for _, c := range v.Decoding {
		r.Decoding[c.Name] = RunDecode(c)
	}
	var err error
	r.Schedule, r.Newest, err = v.Schedule.run()
	return r, err
}

func sameView(a, b View) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

func compareCheckpoint(what string, want, got Checkpoint) []string {
	var bad []string
	if !bytes.Equal(want.State, got.State) {
		bad = append(bad, fmt.Sprintf("%s: state differs\n  want %s\n  got  %s", what, diag(want.State), diag(got.State)))
	}
	if !sameView(want.View, got.View) {
		w, _ := json.Marshal(want.View)
		g, _ := json.Marshal(got.View)
		bad = append(bad, fmt.Sprintf("%s: view differs\n  want %s\n  got  %s", what, w, g))
	}
	return bad
}

// Compare returns every difference between the recorded outputs of v and
// the results r of an implementation. A vector missing from r counts.
func Compare(v *Vectors, r *Results) []string {
	var bad []string
	bad = append(bad, CheckTransport(v.Transport)...)
	bad = append(bad, CheckAddComputer(v.Computer)...)
	bad = append(bad, CheckContent(v.Content)...)
	for _, c := range v.Merge {
		got, ok := r.Merge[c.Name]
		if !ok {
			bad = append(bad, "merge "+c.Name+": missing")
			continue
		}
		bad = append(bad, compareCheckpoint("merge "+c.Name, Checkpoint{State: c.Merged, View: c.View}, got)...)
	}
	for _, c := range v.Scenarios {
		got := r.Scenarios[c.Name]
		n := 0
		for i, s := range c.Steps {
			if s.Op != "expect" {
				continue
			}
			what := fmt.Sprintf("scenario %s step %d", c.Name, i)
			if n >= len(got) {
				bad = append(bad, what+": missing")
				n++
				continue
			}
			bad = append(bad, compareCheckpoint(what, Checkpoint{State: s.State, View: *s.View}, got[n])...)
			n++
		}
		if len(got) > n {
			bad = append(bad, fmt.Sprintf("scenario %s: %d checkpoints, want %d", c.Name, len(got), n))
		}
	}
	for _, c := range v.Decoding {
		got, ok := r.Decoding[c.Name]
		if !ok {
			bad = append(bad, "decoding "+c.Name+": missing")
			continue
		}
		if got != c.Valid {
			bad = append(bad, fmt.Sprintf("decoding %s: valid %v, want %v", c.Name, got, c.Valid))
		}
	}
	return append(bad, v.Schedule.compare(r)...)
}

// Fill computes and records the outputs of every vector and checks each
// hand-written expectation. It fails if any expectation is not met.
func Fill(v *Vectors) error {
	var errs []error
	for i := range v.Merge {
		c := &v.Merge[i]
		c.ADiag, c.BDiag = diag(c.A), diag(c.B)
		cp, err := RunMerge(*c)
		if err != nil {
			errs = append(errs, fmt.Errorf("merge %s: %w", c.Name, err))
			continue
		}
		c.Merged, c.MergedDiag, c.View = cp.State, diag(cp.State), cp.View
		for _, b := range c.Must.Check(cp.View) {
			errs = append(errs, fmt.Errorf("merge %s: %s", c.Name, b))
		}
		if bad := CheckInvariants(mustDecode(cp.State), hiddenSet(c.Hidden)); len(bad) > 0 {
			errs = append(errs, fmt.Errorf("merge %s: invariants: %v", c.Name, bad))
		}
	}
	for i := range v.Scenarios {
		c := &v.Scenarios[i]
		for j := range c.Steps {
			if len(c.Steps[j].Head) > 0 {
				c.Steps[j].HeadDiag = diag(c.Steps[j].Head)
			}
		}
		cps, err := RunScenario(*c)
		if err != nil {
			errs = append(errs, fmt.Errorf("scenario %s: %w", c.Name, err))
			continue
		}
		n := 0
		last := map[int][]byte{}
		for j := range c.Steps {
			s := &c.Steps[j]
			if s.Op != "expect" {
				continue
			}
			cp := cps[n]
			n++
			s.State, s.View = cp.State, &cp.View
			last[s.Device] = cp.State
			for _, b := range s.Must.Check(cp.View) {
				errs = append(errs, fmt.Errorf("scenario %s step %d: %s", c.Name, j, b))
			}
		}
		if c.Converge {
			for d := range c.Devices {
				if !bytes.Equal(last[d], last[0]) {
					errs = append(errs, fmt.Errorf("scenario %s: device %d did not converge", c.Name, d))
				}
			}
		}
	}
	for i := range v.Decoding {
		c := &v.Decoding[i]
		c.Diag = diag(c.Data)
		if got := RunDecode(*c); got != c.Valid {
			errs = append(errs, fmt.Errorf("decoding %s: valid %v, want %v", c.Name, got, c.Valid))
		}
	}
	return errors.Join(append(errs, v.Schedule.fill()...)...)
}

func mustDecode(b []byte) *State {
	s, err := DecodeState(b)
	if err != nil {
		panic(err)
	}
	return s
}

// hexOf is the hex form of a fingerprint, as views write it.
func hexOf(fp Fingerprint) string { return hex.EncodeToString(fp[:]) }

// Vector file names in testvectors/sync.
const (
	FileMerge       = "merge.json"
	FileScenarios   = "scenarios.json"
	FileDecoding    = "decoding.json"
	FileSchedule    = "schedule.json"
	FileTransport   = "transport.json"
	FileAddComputer = "add-computer.json"
	FileContent     = "content.json"
)

type mergeFile struct {
	Description string                 `json:"description"`
	Keys        map[string]Fingerprint `json:"keys"`
	Cases       []MergeCase            `json:"cases"`
}

type scenarioFile struct {
	Description string                 `json:"description"`
	Keys        map[string]Fingerprint `json:"keys"`
	Cases       []ScenarioCase         `json:"cases"`
}

type decodingFile struct {
	Description string       `json:"description"`
	Cases       []DecodeCase `json:"cases"`
}

func marshalFile(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// VectorFiles renders the vectors as the files of testvectors/sync.
func VectorFiles(v *Vectors) map[string][]byte {
	return map[string][]byte{
		FileMerge: marshalFile(mergeFile{Description: "SYNC.md 11: decode a and b, merge them, encode the result (merged) and derive the view with the hidden letters not visible (view). keys names the fingerprints used in the notes.",
			Keys: v.Keys, Cases: v.Merge}),
		FileScenarios: marshalFile(scenarioFile{Description: "SYNC.md 11: replay the steps on fresh devices; every expect step records that device's encoded state and view. A receive step with hidden false means the letter arrived and its delivery hour has come. A scan or open_invitation step with lookup starts a lookup of the address that returns the key lookup: if it is not key, the device writes the mismatch of SYNC.md 6.6 (the lookup and contradicted on that key) and nothing of the code or link; if it is key, it writes the lookup and then the code or link.",
			Keys: v.Keys, Cases: v.Scenarios}),
		FileDecoding: marshalFile(decodingFile{Description: "SYNC.md 8: data must decode as a whole state or as one item (what) when valid is true, and be rejected otherwise.",
			Cases: v.Decoding}),
		FileSchedule:    marshalFile(v.Schedule),
		FileTransport:   marshalFile(v.Transport),
		FileAddComputer: marshalFile(v.Computer),
		FileContent:     marshalFile(v.Content),
	}
}

// ReadVectorFiles reads the files of testvectors/sync.
func ReadVectorFiles(read func(name string) ([]byte, error)) (*Vectors, error) {
	v := &Vectors{}
	var mf mergeFile
	var sf scenarioFile
	var df decodingFile
	tv := &TransportVector{}
	av := &AddComputerVector{}
	cv := &ContentVectors{}
	for name, dst := range map[string]any{FileMerge: &mf, FileScenarios: &sf, FileDecoding: &df, FileSchedule: &v.Schedule, FileTransport: tv, FileAddComputer: av, FileContent: cv} {
		b, err := read(name)
		if err != nil {
			return nil, err
		}
		if err := strictJSON(b, dst); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	v.Keys, v.Merge, v.Scenarios, v.Decoding, v.Transport, v.Computer, v.Content = mf.Keys, mf.Cases, sf.Cases, df.Cases, tv, av, cv
	return v, nil
}

// strictJSON decodes b into dst and fails on an unknown field, a missing
// field or trailing data, so a misnamed field never reads as a zero value.
func strictJSON(b []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.More() {
		return errors.New("data after the object")
	}
	var in, out any
	again, err := json.Marshal(dst)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, &in) != nil || json.Unmarshal(again, &out) != nil || !sameShape(in, out) {
		return errors.New("a field is missing or has another form")
	}
	return nil
}

// sameShape tells whether two decoded JSON values have the same objects
// with the same keys at every level.
func sameShape(a, b any) bool {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok || !sameShape(v, w) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !sameShape(x[i], y[i]) {
				return false
			}
		}
		return true
	default:
		_, isMap := b.(map[string]any)
		_, isList := b.([]any)
		return !isMap && !isList
	}
}

// DecodeResults reads the results of an implementation strictly.
func DecodeResults(b []byte) (*Results, error) {
	r := &Results{}
	if err := strictJSON(b, r); err != nil {
		return nil, err
	}
	return r, nil
}

// onlyKinds keeps the items of s of the given kinds.
func onlyKinds(s *State, kinds []string) *State {
	out := NewState()
	for _, k := range kinds {
		switch k {
		case KindContact:
			out.Contacts = s.Contacts
		case KindLetter:
			out.Letters = s.Letters
		case KindInvitation:
			out.Invitations = s.Invitations
		case KindDevice:
			out.Devices = s.Devices
		case KindSettings:
			out.Settings = s.Settings
		case KindAddress:
			out.Addresses = s.Addresses
		}
	}
	return out
}
