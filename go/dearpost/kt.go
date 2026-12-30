package dearpost

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// Wire types and signatures of key transparency (PROTOCOL.md, section 16).
// The tree, proofs and verification logic live in package kt.

// Object types of key transparency signatures.
const (
	TypeKTCheckpoint  = "kt-checkpoint"
	TypeKTCosignature = "kt-cosignature"
	TypeKTPending     = "kt-pending"
	TypeKTSteps       = "kt-steps"
	TypeKTReport      = "kt-witness-report"
)

// Key transparency sizes.
const (
	KTHashSize     = 32
	KTVRFProofSize = 80
	KTVRFKeySize   = 32
)

// TreeHead is the head of a log at one epoch (section 16.5).
type TreeHead struct {
	V      string `cbor:"v"`
	Log    string `cbor:"log"`
	Gen    uint64 `cbor:"gen"` // generation of the log (section 16.12)
	Epoch  uint64 `cbor:"epoch"`
	Time   uint64 `cbor:"time"`
	Size   uint64 `cbor:"size"`
	Root   []byte `cbor:"root"`
	VRFKey []byte `cbor:"vrf_key"`
	Prev   []byte `cbor:"prev"`

	rcv received // as received, while unchanged (received.go)
}

type treeHeadFields TreeHead

// UnmarshalCBOR decodes a tree head and keeps it as received: its chain
// value covers it as the log encoded it (section 16.5).
func (h *TreeHead) UnmarshalCBOR(data []byte) error {
	var f treeHeadFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*h = TreeHead(f)
	h.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received tree head as it was received.
func (h TreeHead) MarshalCBOR() ([]byte, error) {
	return marshalReceived(h.rcv, treeHeadFields(h))
}

// asReceived returns the bytes h was decoded from, or nil if it was
// built here or changed since.
func (h TreeHead) asReceived() []byte { return receivedBytes(h.rcv, treeHeadFields(h)) }

// MaxKTEpoch is the highest epoch of a log, 2^63 - 1, so that clients with
// signed 64-bit integers hold every epoch. A post office never publishes a
// later one, and a head, checkpoint or promise of a later one does not
// verify (section 16.5).
const MaxKTEpoch = 1<<63 - 1

// CheckShape validates field sizes and the epoch.
func (h TreeHead) CheckShape() error {
	if h.V != Version {
		return fmt.Errorf("dearpost: unsupported tree head version %q", h.V)
	}
	if h.Log == "" || len(h.Root) != KTHashSize || len(h.VRFKey) != KTVRFKeySize || len(h.Prev) != KTHashSize || h.Epoch > MaxKTEpoch {
		return errors.New("dearpost: malformed tree head")
	}
	return nil
}

// Chain is SHA-256("DearPost-v0.1:kt-chain" || 0x00 || cbor(head)).
func (h TreeHead) Chain() []byte {
	d := sha256.New()
	d.Write([]byte("DearPost-v" + Version + ":kt-chain"))
	d.Write([]byte{0})
	d.Write(MustMarshal(h))
	return d.Sum(nil)
}

// Checkpoint returns the object the log and its witnesses sign.
func (h TreeHead) Checkpoint() Checkpoint {
	return Checkpoint{Log: h.Log, Gen: h.Gen, Epoch: h.Epoch, Time: h.Time, Chain: h.Chain()}
}

// Checkpoint names one head of a log by its chain value. Time repeats the
// head's time, so that a signed checkpoint alone shows when its generation
// was running (section 16.12).
type Checkpoint struct {
	Log   string `cbor:"log"`
	Gen   uint64 `cbor:"gen"`
	Epoch uint64 `cbor:"epoch"`
	Time  uint64 `cbor:"time"`
	Chain []byte `cbor:"chain"`
}

// SignCheckpoint signs a checkpoint with the log's domain key.
func SignCheckpoint(domainKey *SigningKey, c Checkpoint) (HybridSignature, error) {
	return signObject(domainKey, TypeKTCheckpoint, c)
}

// VerifyCheckpoint checks the log's signature on a checkpoint.
func VerifyCheckpoint(domainKey HybridPublicKey, c Checkpoint, sig HybridSignature) error {
	if len(c.Chain) != KTHashSize || c.Epoch > MaxKTEpoch {
		return errors.New("dearpost: malformed checkpoint")
	}
	return verifyObject(domainKey, TypeKTCheckpoint, c, sig)
}

// SignedHead is a tree head with the log's signature and witness
// cosignatures.
type SignedHead struct {
	Head   TreeHead        `cbor:"head"`
	Sig    HybridSignature `cbor:"sig"`
	Cosigs []Cosignature   `cbor:"cosigs"`
}

// Sign signs the head with the log's domain key.
func (s *SignedHead) Sign(domainKey *SigningKey) error {
	sig, err := SignCheckpoint(domainKey, s.Head.Checkpoint())
	s.Sig = sig
	return err
}

// Verify checks the head's shape and the log's signature. Cosignatures are
// checked separately against a witness policy.
func (s SignedHead) Verify(domainKey HybridPublicKey) error {
	if err := s.Head.CheckShape(); err != nil {
		return err
	}
	return VerifyCheckpoint(domainKey, s.Head.Checkpoint(), s.Sig)
}

// Seen returns the head as carried in letters (section 16.10).
func (s SignedHead) Seen() SeenHead {
	c := s.Head.Checkpoint()
	return SeenHead{Log: c.Log, Gen: c.Gen, Epoch: c.Epoch, Time: c.Time, Chain: c.Chain, Sig: s.Sig}
}

// Cosignature is a witness signature on a checkpoint (section 16.9).
type Cosignature struct {
	Witness string          `cbor:"witness"`
	Sig     HybridSignature `cbor:"sig"`
}

type cosigned struct {
	Log     string `cbor:"log"`
	Gen     uint64 `cbor:"gen"`
	Epoch   uint64 `cbor:"epoch"`
	Time    uint64 `cbor:"time"`
	Chain   []byte `cbor:"chain"`
	Witness string `cbor:"witness"`
}

// Cosign signs a checkpoint as witness.
func Cosign(witnessKey *SigningKey, witness string, c Checkpoint) (Cosignature, error) {
	sig, err := signObject(witnessKey, TypeKTCosignature, cosigned{c.Log, c.Gen, c.Epoch, c.Time, c.Chain, witness})
	return Cosignature{Witness: witness, Sig: sig}, err
}

// Verify checks a cosignature on a checkpoint under the witness's key.
func (c Cosignature) Verify(witnessKey HybridPublicKey, cp Checkpoint) error {
	return verifyObject(witnessKey, TypeKTCosignature, cosigned{cp.Log, cp.Gen, cp.Epoch, cp.Time, cp.Chain, c.Witness}, c.Sig)
}

// SeenHead is a signed checkpoint carried inside letters (section 16.10).
type SeenHead struct {
	Log   string          `cbor:"log"`
	Gen   uint64          `cbor:"gen"`
	Epoch uint64          `cbor:"epoch"`
	Time  uint64          `cbor:"time"`
	Chain []byte          `cbor:"chain"`
	Sig   HybridSignature `cbor:"sig"`
}

// Checkpoint returns the signed part of the seen head.
func (s SeenHead) Checkpoint() Checkpoint {
	return Checkpoint{Log: s.Log, Gen: s.Gen, Epoch: s.Epoch, Time: s.Time, Chain: s.Chain}
}

// Verify checks the log's signature.
func (s SeenHead) Verify(domainKey HybridPublicKey) error {
	return VerifyCheckpoint(domainKey, s.Checkpoint(), s.Sig)
}

// MaxSeenHeads is the most seen heads a letter carries.
const MaxSeenHeads = 4

// PendingBinding promises that a record version will be in the tree of a
// given epoch (section 16.6).
type PendingBinding struct {
	Log     string          `cbor:"log"`
	Gen     uint64          `cbor:"gen"`
	Index   []byte          `cbor:"index"`
	Version uint64          `cbor:"version"`
	History []byte          `cbor:"history"`
	Epoch   uint64          `cbor:"epoch"`
	Sig     HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type pendingBindingFields PendingBinding

// UnmarshalCBOR decodes a pending binding and keeps it as received.
func (p *PendingBinding) UnmarshalCBOR(data []byte) error {
	var f pendingBindingFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*p = PendingBinding(f)
	p.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received pending binding as it was received.
func (p PendingBinding) MarshalCBOR() ([]byte, error) {
	return marshalReceived(p.rcv, pendingBindingFields(p))
}

// asReceived returns the bytes p was decoded from, or nil if it was
// built here or changed since.
func (p PendingBinding) asReceived() []byte { return receivedBytes(p.rcv, pendingBindingFields(p)) }

func (p PendingBinding) unsigned() any {
	return struct {
		Log     string `cbor:"log"`
		Gen     uint64 `cbor:"gen"`
		Index   []byte `cbor:"index"`
		Version uint64 `cbor:"version"`
		History []byte `cbor:"history"`
		Epoch   uint64 `cbor:"epoch"`
	}{p.Log, p.Gen, p.Index, p.Version, p.History, p.Epoch}
}

// Sign signs the promise with the log's domain key.
func (p *PendingBinding) Sign(domainKey *SigningKey) error {
	p.rcv = received{}
	sig, err := signObject(domainKey, TypeKTPending, p.unsigned())
	p.Sig = sig
	return err
}

// Verify checks the promise's shape and signature.
func (p PendingBinding) Verify(domainKey HybridPublicKey) error {
	if len(p.Index) != KTHashSize || len(p.History) != KTHashSize || p.Version == 0 || p.Epoch > MaxKTEpoch {
		return errors.New("dearpost: malformed pending binding")
	}
	return verifySigned(domainKey, TypeKTPending, p.asReceived(), "sig", p.unsigned, p.Sig)
}

// KTLeaf is the content of a leaf (section 16.3).
type KTLeaf struct {
	Version    uint64 `cbor:"version"`
	Epoch      uint64 `cbor:"epoch"`
	RecordHash []byte `cbor:"record_hash"`
	Prev       []byte `cbor:"prev"`
}

// KTStep is one version of a record without the leaf around it.
type KTStep struct {
	Epoch      uint64 `cbor:"epoch"`
	RecordHash []byte `cbor:"record_hash"`
}

// KTSteps is the log's signed statement of the versions of an index
// between a version a client knows and the leaf of a head (section 16.7).
type KTSteps struct {
	Log     string          `cbor:"log"`
	Gen     uint64          `cbor:"gen"`
	Index   []byte          `cbor:"index"`
	Epoch   uint64          `cbor:"epoch"`   // of the head whose leaf the steps lead to
	Version uint64          `cbor:"version"` // the version Base is the history of
	Base    []byte          `cbor:"base"`
	Steps   []KTStep        `cbor:"steps"` // versions Version+1 .. leaf.version-1
	Sig     HybridSignature `cbor:"sig"`

	rcv received // as received, while unchanged (received.go)
}

type ktStepsFields KTSteps

// UnmarshalCBOR decodes a step list and keeps it as received.
func (s *KTSteps) UnmarshalCBOR(data []byte) error {
	var f ktStepsFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*s = KTSteps(f)
	s.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received step list as it was received.
func (s KTSteps) MarshalCBOR() ([]byte, error) {
	return marshalReceived(s.rcv, ktStepsFields(s))
}

// asReceived returns the bytes s was decoded from, or nil if it was
// built here or changed since.
func (s KTSteps) asReceived() []byte { return receivedBytes(s.rcv, ktStepsFields(s)) }

func (s KTSteps) unsigned() any {
	steps := s.Steps
	if steps == nil {
		steps = []KTStep{}
	}
	return struct {
		Log     string   `cbor:"log"`
		Gen     uint64   `cbor:"gen"`
		Index   []byte   `cbor:"index"`
		Epoch   uint64   `cbor:"epoch"`
		Version uint64   `cbor:"version"`
		Base    []byte   `cbor:"base"`
		Steps   []KTStep `cbor:"steps"`
	}{s.Log, s.Gen, s.Index, s.Epoch, s.Version, s.Base, steps}
}

// Sign signs the steps with the log's domain key.
func (s *KTSteps) Sign(domainKey *SigningKey) error {
	s.rcv = received{}
	sig, err := signObject(domainKey, TypeKTSteps, s.unsigned())
	s.Sig = sig
	return err
}

// Verify checks the shape and signature of the steps.
func (s KTSteps) Verify(domainKey HybridPublicKey) error {
	if len(s.Index) != KTHashSize || len(s.Base) != KTHashSize || len(s.Steps) == 0 || len(s.Steps) > MaxKTSteps {
		return errors.New("dearpost: malformed key transparency steps")
	}
	for _, st := range s.Steps {
		if len(st.RecordHash) != KTHashSize {
			return errors.New("dearpost: malformed key transparency steps")
		}
	}
	return verifySigned(domainKey, TypeKTSteps, s.asReceived(), "sig", s.unsigned, s.Sig)
}

// MaxKTSteps is the most steps one KTSteps carries: the versions of 30
// days, one per epoch.
const MaxKTSteps = 720

// KTPath proves the values of one or more tree positions (section 16.4).
type KTPath struct {
	Bitmap   []byte `cbor:"bitmap"`
	Siblings []byte `cbor:"siblings"` // 32 bytes each
}

// KTProof accompanies an address record (section 16.7).
type KTProof struct {
	Descriptor OfficeDescriptor `cbor:"descriptor"`
	Head       SignedHead       `cbor:"head"`
	VRFProof   []byte           `cbor:"vrf_proof"`
	Leaf       *KTLeaf          `cbor:"leaf,omitempty"`
	Path       KTPath           `cbor:"path"`
	Back       *KTSteps         `cbor:"back,omitempty"`
	Ahead      []KTStep         `cbor:"ahead,omitempty"`
	Pending    *PendingBinding  `cbor:"pending,omitempty"`
}

// KTVersion is one version of the owner's record (section 16.8).
type KTVersion struct {
	Epoch  uint64        `cbor:"epoch"`
	Record AddressRecord `cbor:"record"`
}

// KTHistoryResponse answers GET /v0/kt/history.
type KTHistoryResponse struct {
	Lookup   LookupResponse `cbor:"lookup"`
	From     uint64         `cbor:"from"`
	Base     []byte         `cbor:"base"`
	Versions []KTVersion    `cbor:"versions"`
}

// KTLogResponse answers GET /v0/kt/log/{log}.
type KTLogResponse struct {
	Descriptor OfficeDescriptor `cbor:"descriptor"`
	Head       SignedHead       `cbor:"head"`
}

// MaxKTHeads is the most heads one KTHeadsResponse carries.
const MaxKTHeads = 1024

// HeadList is a list of heads. Like a KeyList it is refused, before it is
// decoded, if it is too short for its elements: each holds three hashes.
type HeadList []TreeHead

// UnmarshalCBOR decodes the list if it is long enough for its elements.
func (l *HeadList) UnmarshalCBOR(data []byte) error {
	return decodeList(data, 3*KTHashSize, (*[]TreeHead)(l))
}

// KTHeadsResponse answers GET /v0/kt/log/{log}/heads. Last is the signed
// head of the last epoch, present when that head is still signed.
type KTHeadsResponse struct {
	Descriptor OfficeDescriptor `cbor:"descriptor"`
	Heads      HeadList         `cbor:"heads"`
	Last       *SignedHead      `cbor:"last,omitempty"`
}

// KTWitnessedResponse answers GET /v0/federation/kt/witnessed/{log}: the
// last head of the log a witness has accepted (section 16.12).
type KTWitnessedResponse struct {
	Head SignedHead `cbor:"head"`
}

// KTWitnessReport answers GET /v0/kt/witness/{log}: what a witness keeps
// about a log it audits, signed by the witness, for directory maintainers
// and for owners' devices whose post office stops answering them (section
// 16.9).
type KTWitnessReport struct {
	Witness string `cbor:"witness"`
	Log     string `cbor:"log"`
	Time    uint64 `cbor:"time"` // when the witness made the report
	// Head is the last head of the log the witness accepted, as the log
	// signed it; absent before the first.
	Head *SignedHead `cbor:"head,omitempty"`
	// Stalled is set while the log withholds an update the witness needs.
	Stalled *KTStall `cbor:"stalled,omitempty"`
	// Restarts are the generations the log started while the witness held
	// it stalled, newest first, for a year.
	Restarts []KTRestart `cbor:"restarts"`
	// Evidence is the newest evidence of misbehaviour the witness keeps.
	Evidence []KTEvidence    `cbor:"evidence"`
	Sig      HybridSignature `cbor:"sig"` // by the witness domain key, object type "kt-witness-report"

	rcv received // as received, while unchanged (received.go)
}

type ktWitnessReportFields KTWitnessReport

// UnmarshalCBOR decodes a witness report and keeps it as received.
func (r *KTWitnessReport) UnmarshalCBOR(data []byte) error {
	var f ktWitnessReportFields
	rcv, err := decodeReceived(data, &f)
	if err != nil {
		return err
	}
	*r = KTWitnessReport(f)
	r.rcv = rcv
	return nil
}

// MarshalCBOR encodes a received witness report as it was received.
func (r KTWitnessReport) MarshalCBOR() ([]byte, error) {
	return marshalReceived(r.rcv, ktWitnessReportFields(r))
}

// asReceived returns the bytes r was decoded from, or nil if it was
// built here or changed since.
func (r KTWitnessReport) asReceived() []byte { return receivedBytes(r.rcv, ktWitnessReportFields(r)) }

type unsignedReport struct {
	Witness  string       `cbor:"witness"`
	Log      string       `cbor:"log"`
	Time     uint64       `cbor:"time"`
	Head     *SignedHead  `cbor:"head,omitempty"`
	Stalled  *KTStall     `cbor:"stalled,omitempty"`
	Restarts []KTRestart  `cbor:"restarts"`
	Evidence []KTEvidence `cbor:"evidence"`
}

func (r KTWitnessReport) unsigned() unsignedReport {
	return unsignedReport{r.Witness, r.Log, r.Time, r.Head, r.Stalled, r.Restarts, r.Evidence}
}

// Sign signs the report with the witness's domain key.
func (r *KTWitnessReport) Sign(witnessKey *SigningKey) error {
	r.rcv = received{}
	sig, err := signObject(witnessKey, TypeKTReport, r.unsigned())
	r.Sig = sig
	return err
}

// Verify checks the report's signature under the witness's domain key.
func (r KTWitnessReport) Verify(witnessKey HybridPublicKey) error {
	return verifySigned(witnessKey, TypeKTReport, r.asReceived(), "sig", func() any { return r.unsigned() }, r.Sig)
}

// KTStall is an update a log withholds: the first missing epoch, since
// when, and the heads around it as the log signed them: the last head the
// witness accepted and a later one the log asked it to cosign. A stall
// proves nothing by itself; a log that withholds updates from most of its
// witnesses is not listed (section 15).
type KTStall struct {
	Epoch uint64      `cbor:"epoch"`
	Since uint64      `cbor:"since"`
	Last  *SignedHead `cbor:"last,omitempty"`
	Ahead *SignedHead `cbor:"ahead,omitempty"`
}

// KTRestart is a generation a log started while a witness held it
// stalled: the stall it left behind.
type KTRestart struct {
	Gen     uint64  `cbor:"gen"`     // the generation that started
	Stall   KTStall `cbor:"stall"`   // of the generation before
	Started uint64  `cbor:"started"` // when the witness accepted the new generation
}

// MaxKTWitnessReport bounds the restarts and the evidence in one report.
const MaxKTWitnessReport = 16

// MaxKTChanges is the most changes one epoch holds.
const MaxKTChanges = 16384

// KTUpdate is what a witness audits for one epoch (section 16.9).
type KTUpdate struct {
	Head    SignedHead `cbor:"head"`
	Changes []KTChange `cbor:"changes"`
	Path    KTPath     `cbor:"path"`
}

// KTChange is one changed leaf of an epoch.
type KTChange struct {
	Index []byte  `cbor:"index"`
	Old   *KTLeaf `cbor:"old,omitempty"`
	New   KTLeaf  `cbor:"new"`
}

// Kinds of key transparency evidence (section 16.11).
const (
	EvidenceSplitView        = "split-view"
	EvidenceBadChain         = "bad-chain"
	EvidenceBrokenPromise    = "broken-promise"
	EvidenceRewrittenHistory = "rewritten-history"
	EvidencePublishedVersion = "published-version"
	EvidenceBadGeneration    = "bad-generation"
)

// KTStatement is what a log has signed about one index (section 16.11):
// the leaf (or an empty position) in a signed head, the signed steps below
// that leaf, and a signed promise with the versions between the leaf and
// it. Any part may be absent; Path and Leaf need Head, Steps needs Head,
// Ahead needs Promise.
type KTStatement struct {
	Head    *SignedHead     `cbor:"head,omitempty"`
	Path    *KTPath         `cbor:"path,omitempty"`
	Leaf    *KTLeaf         `cbor:"leaf,omitempty"`
	Steps   *KTSteps        `cbor:"steps,omitempty"`
	Ahead   []KTStep        `cbor:"ahead,omitempty"` // versions leaf.version+1 .. promise.version
	Promise *PendingBinding `cbor:"promise,omitempty"`
}

// KTEvidence is self-contained proof of a log's misbehaviour, or of what it
// published (section 16.11).
type KTEvidence struct {
	Kind       string           `cbor:"kind"`
	Descriptor OfficeDescriptor `cbor:"descriptor"`
	// split-view, bad-chain and bad-generation
	A     *SeenHead  `cbor:"a,omitempty"`
	B     *SeenHead  `cbor:"b,omitempty"`
	Heads []TreeHead `cbor:"heads,omitempty"`
	// broken-promise, rewritten-history and published-version
	Index  []byte       `cbor:"index,omitempty"`
	First  *KTStatement `cbor:"first,omitempty"`
	Second *KTStatement `cbor:"second,omitempty"`
	// published-version
	Address  string      `cbor:"address,omitempty"`
	VRFProof []byte      `cbor:"vrf_proof,omitempty"`
	Base     []byte      `cbor:"base,omitempty"`
	Versions []KTVersion `cbor:"versions,omitempty"`
}

// KTSignedBytes returns the exact bytes a key transparency signature covers,
// for test vectors and other implementations.
func KTSignedBytes(objectType string, obj any) ([]byte, error) {
	switch o := obj.(type) {
	case Checkpoint:
		return SignedBytes(objectType, o)
	case PendingBinding:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case KTSteps:
		return signedBytesFor(objectType, o.asReceived(), "sig", o.unsigned)
	case Cosignature:
		return nil, errors.New("dearpost: pass the checkpoint and witness to CosignedBytes")
	default:
		return nil, errors.New("dearpost: unknown key transparency object")
	}
}

// CosignedBytes returns the bytes a witness signs for a checkpoint.
func CosignedBytes(c Checkpoint, witness string) ([]byte, error) {
	return SignedBytes(TypeKTCosignature, cosigned{c.Log, c.Gen, c.Epoch, c.Time, c.Chain, witness})
}
