# Test vectors

`v0.1.json` is written by the Go reference implementation (`go run ./go/cmd/dearpost-vectors gen`). Every implementation must:

1. Derive the listed public keys from the listed seeds.
2. Decode every object and encode it again to the same bytes.
3. Produce the same signed bytes (`*_signed`) and verify the signatures.
4. Open the envelope with Bob's prekey seed and read the letter body.
5. Seal a letter to Bob's last-resort prekey that `go run ./go/cmd/dearpost-vectors open <file>` opens.
6. A post office: decode both deliveries of the envelope (`delivery.plain`, without meta, and `delivery.with_meta`), encode them again to the same bytes, and read the sender, the meta and the envelope's hash from each prefix (`*_prefix`) without reading into the envelope.

ML-DSA and CryptoKit's Ed25519 signatures are randomized, so signatures are checked by verifying, not by comparing bytes.

## Registration

`registration-v0.1.json` is written by `go run ./go/cmd/dearpost-vectors gen-registration`. It uses Bob's keys and record from `v0.1.json`. Every implementation must:

1. Decode the `register`, `register_hosted` and `rebind` requests and encode them again to the same bytes.
2. Produce the same binding signed bytes (`binding_signed`, the request without `attestation`, [section 9.1](../PROTOCOL.md#91-registration)), the same `binding` (SHA-256 of them) and the same `binding_nonce` (unpadded base64url).
3. Verify the rebind record and the cancel record, produce their signed bytes, and treat Bob's old device as the active one before `active_from` and the new device from then on ([section 6.7](../PROTOCOL.md#67-losing-everything-and-rebinding-an-address)).
4. Compute the same name skeletons and skeleton hashes ([section 4.3](../PROTOCOL.md#43-no-reuse)).
5. Write and parse the same owner TXT record of a hosted domain ([section 5.3](../PROTOCOL.md#53-domains-hosted-for-their-owners)).
6. Decode the `move_pointer` and the `address-closed` error answer that carries it, encode them again to the same bytes, produce the same `pointer_signed` and verify the pointer with Bob's identity key ([section 6.8](../PROTOCOL.md#68-moving-to-another-post-office)).
7. Compute the same App Attest `client_data_hash` from `binding` (the `register` binding) and `device_token`, and `client_data_hash_without_token` from the binding alone ([section 9.1](../PROTOCOL.md#91-registration)).

## Push gateway

`push-v0.1.json` is written by `go run ./go/cmd/dearpost-vectors gen-push`. It holds a push gateway with fixed keys (PROTOCOL.md, section 11). Every client implementation must:

1. Derive `kem_public` from `kem_seed`, decode the descriptor, re-encode it to the same bytes, produce `descriptor_signed` and verify the signature with the key derived from `signing_seed`.
2. Build the HPKE info string `info` for `office_domain` and open `sealed` with `kem_seed`: the plaintext is `cbor`.
3. Seal a push token with the descriptor for `office_domain` that `go run ./go/cmd/dearpost-vectors open-push <file>` opens.

## Prekey stock

`prekeys-v0.1.json` is written by `go run ./go/cmd/dearpost-vectors gen-prekeys`. It holds a stock replace from Bob's device of `v0.1.json` (PROTOCOL.md, sections 6.3 and 9.9). Every implementation must:

1. Decode `replace.body`, encode it again to the same bytes, derive each prekey's public key from `prekey_seeds` and verify every prekey signature at `replace.now`.
2. Produce the same request signed bytes (`request.signed`) and verify `request.signature` with Bob's device key.
3. Decode `status.cbor` and encode it again to the same bytes.
4. Post offices: refuse each body in `refused` with its `status` and `error` when the device's `next_prekey_id` is 24.
5. Devices: for each `inference` case, with `accepted` one-time prekeys and a last-resort prekey with id `highest` accepted since the last replace, apply `status` and find exactly the `claimed` ids, or that the device lost track.
