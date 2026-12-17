# Test vectors

`v0.1.json` is written by the Go reference implementation (`go run ./go/cmd/dearpost-vectors gen`). Every implementation must:

1. Derive the listed public keys from the listed seeds.
2. Decode every object and encode it again to the same bytes.
3. Produce the same signed bytes (`*_signed`) and verify the signatures.
4. Open the envelope with Bob's prekey seed and read the letter body.
5. Seal a letter to Bob's last-resort prekey that `go run ./go/cmd/dearpost-vectors open <file>` opens.

ML-DSA and CryptoKit's Ed25519 signatures are randomized, so signatures are checked by verifying, not by comparing bytes.
