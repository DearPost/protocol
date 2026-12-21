package devicesync

// Stamp is a time on the hybrid logical clock of the owner's devices, in
// milliseconds since 1970-01-01T00:00:00Z (SYNC.md, section 5.1).
type Stamp uint64

// Bounds (SYNC.md, section 10). Counts of entries in a map are bounded
// where a device writes them, not when it decodes: the join of two valid
// items must stay valid.
const (
	// FormatVersion is the "v" of an encoded state.
	FormatVersion = 1

	// MaxStamp is 2100-01-01T00:00:00Z. A later stamp is malformed.
	MaxStamp Stamp = 4_102_444_800_000
	// MaxAhead is how far ahead of the device's own clock the post
	// office's time may take its stamps: 24 hours (SYNC.md 5.1).
	MaxAhead Stamp = 24 * 3600 * 1000
	// MaxSeconds bounds times in seconds (a letter's "written").
	MaxSeconds = 4_102_444_800

	// InvitationWindow is how long after its creation an invitation can be
	// answered: 180 days.
	InvitationWindow Stamp = 180 * 24 * 3600 * 1000

	// MaxUnvettedRecorded is how many keys without a decision a device
	// records for one contact; it does not record more (SYNC.md 6.4).
	MaxUnvettedRecorded = 8
	// MaxAddressesRecorded is at how many addresses a device records one
	// key: nobody grows a contact by writing from ever new addresses
	// (SYNC.md 6.4).
	MaxAddressesRecorded = 32
	// MaxExtFields is how many extension fields a device writes in one map.
	MaxExtFields = 32
	// MaxExtValue bounds the encoding of one extension value.
	MaxExtValue = 4096
	// MaxAddress bounds addresses, including old email addresses.
	MaxAddress = 320
	// MaxName bounds contact and device names, the owner's own name and
	// the name in a letter head, in bytes of UTF-8.
	MaxName = 1024
	// MaxShortText bounds enumerations: relation, verdict, letter type, return reason.
	MaxShortText = 64
	// MaxContentSize bounds the content of one letter.
	MaxContentSize = 32 << 20
	// MaxHead bounds an encoded letter head.
	MaxHead = 8 << 10
	// MaxItemSize bounds one encoded item.
	MaxItemSize = 1 << 20
	// MaxStateItems bounds the items of one encoded state.
	MaxStateItems = 1 << 20
	// MaxNesting bounds the nesting of extension values.
	MaxNesting = 8
)

// Kinds of items.
const (
	KindContact    = "contact"
	KindLetter     = "letter"
	KindInvitation = "invitation"
	KindDevice     = "device"
	KindSettings   = "settings"
	KindAddress    = "address"
)

// Relation values. A state holds only contact and declined; blocked is
// shown while the address is blocked (SYNC.md 6.2).
const (
	RelationContact  = "contact"
	RelationDeclined = "declined"
	RelationBlocked  = "blocked"
	// RelationNone is what View shows when the owner never decided.
	RelationNone = "none"
)

// Verdict values: the owner's decision about one identity key.
const (
	VerdictAccept = "accept"
	VerdictRetire = "retire"
	VerdictRefuse = "refuse"
)

// Letter types.
const (
	TypeLetter   = "letter"
	TypeOldEmail = "old-email"
	TypeReturned = "returned"
)

// relationStrength orders decisions with equal stamps: a decline holds
// over an acceptance. Other values are malformed.
func relationStrength(v string) int {
	if v == RelationDeclined {
		return 1
	}
	return 0
}

// verdictStrength orders decisions with equal stamps: the safer one holds.
// Other values are malformed.
func verdictStrength(v string) int {
	switch v {
	case VerdictRefuse:
		return 2
	case VerdictRetire:
		return 1
	}
	return 0
}
