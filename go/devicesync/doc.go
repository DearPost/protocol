// Package devicesync is the reference implementation of the state that a
// person's own devices synchronise with each other (SYNC.md in the
// repository root): letters, contacts, invitations, device names, the
// owner's addresses and settings, and the merge that every device applies to two versions of it.
//
// The merge is a join-semilattice: it is commutative, associative and
// idempotent, so every device reaches the same state whatever the order in
// which versions arrive, how often they arrive, and how many devices pass
// them on. Every field is merged on its own by a small lattice (a
// last-writer-wins register on a hybrid logical clock, a minimum, a
// maximum, a flag that only turns on). Nothing that is shown to the person is stored:
// which identity key of a contact is the current one, which keys wait for
// the owner, whether a warning shows and where a letter belongs are derived
// by View from the merged facts, so a settlement on one device settles
// every device and no mark can outlive what caused it.
//
// The package has no I/O. Transport (local network and the cloud copy) is
// specified in SYNC.md and implemented by the clients; transport.go holds
// only its key schedule, for the transport vectors.
package devicesync
