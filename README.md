# DearPost Protocol

DearPost is calm, end-to-end encrypted mail for the people you care about: only letters from people, no ads or spam, and only the sender and the recipient can read them.

This repository holds the open protocol: the specification, a reference implementation in Go and test vectors. It is for people who build a DearPost client or run a post office.

## What is here

| Path | What it holds |
|---|---|
| [PROTOCOL.md](PROTOCOL.md) | The specification, draft v0.1. |
| [SYNC.md](SYNC.md) | Synchronisation between a person's own devices, draft v0.1. |
| [go/](go/) | The reference implementation in Go (below). |
| [directory/](directory/) | The source of the post office directory, and how a post office applies to be listed. |
| [testvectors/](testvectors/) | Cross-implementation test vectors for the protocol and for device sync. [testvectors/README.md](testvectors/README.md) lists the files and what an implementation must do with each. |

The Go packages and commands in `go/`:

| Package | What it does |
|---|---|
| `dearpost` | Protocol objects and cryptography: letters and envelopes, old email sealed by a post office, acceptances that tell replies from first letters, reports, address settings and the post office directory. |
| `kt` | Key transparency ([PROTOCOL.md, section 16](PROTOCOL.md#16-key-transparency)): the sparse Merkle tree and its proofs, head rules, the sender's verifier, the owner's monitor, the witness's audit of an epoch, gossip checks and evidence. |
| `vrf` | ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381), tested against the RFC's vectors. |
| `devicesync` | The state a person's devices share and merge, and its encoding (SYNC.md). It has no I/O; the clients implement the transport, and the package holds only its key schedule, for the transport vectors. |
| `client` | A simple client that verifies every lookup against the log before it seals a letter, and keeps what it verified in a file (`LoadKT`). `DirectoryKeeper` fetches and keeps the post office directory as apps do. |
| `conformance` | The checks that `dearpost-conformance` runs against a post office (below). |
| `cmd/dearpost-directory` | Builds, signs, verifies and shows the post office directory, and checks its source. |
| `cmd/dearpost-vectors`, `cmd/dearpost-sync-vectors` | Write the test vectors. `dearpost-vectors` also opens what other implementations seal, and `dearpost-sync-vectors` checks their results. |
| `cmd/dearpost-smoke`, `cmd/dearpost-conformance` | Test running post offices (below). |

## Cryptography at a glance

| Purpose | Algorithm |
|---|---|
| Key encapsulation | X-Wing (X25519 + ML-KEM-768) in HPKE (RFC 9180), HKDF-SHA256, AES-256-GCM |
| Signatures | Ed25519 + ML-DSA-65, both must verify |
| Letter content | AES-256-GCM with a random key per letter |
| Encoding | Deterministic CBOR (RFC 8949, section 4.2.1) |
| Key transparency | Sparse Merkle tree over SHA-256, indexes from ECVRF (RFC 9381), heads signed by the domain key and cosigned by witnesses |

A letter is sealed to a one-time prekey of each recipient device, and the device deletes that prekey after opening the letter, so a key stolen later does not open old letters. Only when a device has run out of one-time prekeys is a letter sealed to its last-resort prekey. Such a letter has the same protection only once the device has deleted that prekey: the device replaces it every week and deletes it 16 days later.

Every post office publishes the keys it hands out in a public, append-only log.

- A sender checks that the key it got is in the log.
- Owners check daily that no key was added in their name.
- Witnesses check that the log never rewrites history.
- Letters carry the heads their sender saw, so an office that shows different people different logs is caught with signed evidence.

## Build and test

```bash
cd go && go test ./...
```

`dearpost-smoke` sends a letter each way between two running post offices with open registration:

```bash
cd go && go run ./cmd/dearpost-smoke -a http://localhost:8081 -a-domain a.test -b http://localhost:8082 -b-domain b.test
```

`dearpost-conformance` checks a running post office against the specification ([PROTOCOL.md, section 17](PROTOCOL.md#17-versioning-and-conformance)). The maintainers check every post office that applies to the directory with it. By default it only reads. With `-write` and the operator's grants of two test names, or on a post office with open registration, it also registers them, exchanges letters (with another post office too, if `-reference` names one) and asks for their deletion:

```bash
cd go && go run ./cmd/dearpost-conformance -domain example.org
```

## Notes for other implementations

An owner's device checks its own address in the background ([PROTOCOL.md, section 16.8](PROTOCOL.md#168-monitoring-by-the-owner)):

- Give every check a deadline that ends a few seconds before the time the system allows the app: on iOS about 30 seconds for a background app refresh task, on Android up to 10 minutes for a `WorkManager` worker. Save the state before the deadline.
- Do not rely on cancellation alone. A suspended app is told nothing, and a check cut off that way would count as a failure of the post office.
- A check must open its connections anew, so that a host it reaches shows the network now.

In the Go client:

- `Client.Monitor` takes the deadline from the context passed to it, and gives a context without one a deadline of twice the request timeout.
- `Client.Monitor` closes the idle connections of its HTTP client first, and refuses a transport that cannot (`ErrKeepsConnections`). A `RoundTripper` that wraps `http.Transport` must pass `CloseIdleConnections` on.

## Name

The protocol is called DearPost, like the app. Other clients and post offices are welcome and may describe themselves as "compatible with DearPost", but may not name their product DearPost, or anything that could be mistaken for it ([how to name your work](https://dearpost.org/compatible/)). The license covers what is in this repository, not the name DearPost or its logo.

The DearPost project decides what goes into the protocol. Anyone can propose a change or add an extension ([Contributing](CONTRIBUTING.md)).

## License

Apache License 2.0, see [LICENSE](LICENSE).
