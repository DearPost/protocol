# DearPost Protocol

DearPost is calm, end-to-end encrypted mail for the people you care about: only letters from people, no ads or spam, and only the sender and the recipient can read them.

This repository holds the open protocol:

- [PROTOCOL.md](PROTOCOL.md): the specification, draft v0.1.
- [SYNC.md](SYNC.md): synchronisation between a person's own devices, draft v0.1.
- [go/](go/): the reference implementation in Go:
  - `dearpost`: protocol objects and cryptography: letters and envelopes, old email sealed by a post office, acceptances that tell replies from first letters, reports and address settings;
  - `kt`: key transparency (section 16): the sparse Merkle tree and its proofs, head rules, the sender's verifier, the owner's monitor, the witness's audit of an epoch, gossip checks and evidence;
  - `vrf`: ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381), tested against the RFC's vectors;
  - `devicesync`: the state a person's devices share and merge, its encoding and the local network transport (SYNC.md);
  - `client`: a simple client that verifies every lookup against the log before it seals a letter, and keeps what it verified in a file (`LoadKT`).
- [testvectors/](testvectors/): cross-implementation vectors: `v0.1.json` for objects, signatures and sealing, `registration-v0.1.json`, `push-v0.1.json` and `prekeys-v0.1.json` for registration, the push gateway and prekey stocks, `kt-v0.1.json` for key transparency, `oldmail-v0.1.json` for old email, settings, acceptances and reports, and `sync/` for device sync.

## Cryptography at a glance

| Purpose | Algorithm |
|---|---|
| Key encapsulation | X-Wing (X25519 + ML-KEM-768) in HPKE (RFC 9180), HKDF-SHA256, AES-256-GCM |
| Signatures | Ed25519 + ML-DSA-65, both must verify |
| Letter content | AES-256-GCM with a random key per letter |
| Encoding | Deterministic CBOR (RFC 8949, section 4.2.1) |
| Key transparency | Sparse Merkle tree over SHA-256, indexes from ECVRF (RFC 9381), heads signed by the domain key and cosigned by witnesses |

Every letter is sealed to a one-time prekey of each recipient device, and the device deletes that prekey after opening the letter, so a key stolen later does not open old letters.

Every post office publishes the keys it hands out in a public, append-only log. A sender checks that the key it got is in the log, owners check daily that no key was added in their name, witnesses check that the log never rewrites history, and letters carry the heads their sender saw, so an office that shows different people different logs is caught with signed evidence.

## Build and test

```bash
cd go && go test ./...
```

## Notes for other implementations

An owner's device checks its own address in the background (PROTOCOL.md, section 16.8). Give every check a deadline that ends a few seconds before the time the system allows the app (on iOS about 30 seconds for a background app refresh task, on Android up to 10 minutes for a `WorkManager` worker), and save the state before it. Do not rely on cancellation alone: a suspended app is told nothing, and a check cut off that way would count as a failure of the post office. The Go client takes the deadline from the context passed to `Client.Monitor`, and gives a context without one a deadline of twice the request timeout. A check must open its connections anew, so that a host it reaches shows the network now: `Client.Monitor` closes the idle connections of its HTTP client first, and refuses a transport that cannot (`ErrKeepsConnections`); a `RoundTripper` that wraps `http.Transport` must pass `CloseIdleConnections` on.

## Name

The protocol is called DearPost, like the app. Other clients and post offices are welcome and may describe themselves as "compatible with DearPost", but may not name their product DearPost.

## License

Apache License 2.0, see [LICENSE](LICENSE).
