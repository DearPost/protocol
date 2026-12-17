# DearPost Protocol

DearPost is calm, end-to-end encrypted mail for the people you care about: only letters from people, no ads or spam, and only the sender and the recipient can read them.

This repository holds the open protocol:

- [PROTOCOL.md](PROTOCOL.md): the specification, draft v0.1.
- [go/](go/): the reference implementation of protocol objects and cryptography in Go (`github.com/DearPost/protocol/go/dearpost`).

## Cryptography at a glance

| Purpose | Algorithm |
|---|---|
| Key encapsulation | X-Wing (X25519 + ML-KEM-768) in HPKE (RFC 9180), HKDF-SHA256, AES-256-GCM |
| Signatures | Ed25519 + ML-DSA-65, both must verify |
| Letter content | AES-256-GCM with a random key per letter |
| Encoding | Deterministic CBOR (RFC 8949, section 4.2.1) |

Every letter is sealed to a one-time prekey of each recipient device, and the device deletes that prekey after opening the letter, so a key stolen later does not open old letters.

## Build and test

```bash
cd go && go test ./...
```

## Name

The protocol is called DearPost, like the app. Other clients and post offices are welcome and may describe themselves as "compatible with DearPost", but may not name their product DearPost.

## License

Apache License 2.0, see [LICENSE](LICENSE).
