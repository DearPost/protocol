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

`prekeys-v0.1.json` is written by `go run ./go/cmd/dearpost-vectors gen-prekeys`. It holds a stock replace from Bob's device of `v0.1.json` (PROTOCOL.md, sections 6.3 and 9.10). Every implementation must:

1. Decode `replace.body`, encode it again to the same bytes, derive each prekey's public key from `prekey_seeds` and verify every prekey signature at `replace.now`.
2. Produce the same request signed bytes (`request.signed`) and verify `request.signature` with Bob's device key.
3. Decode `status.cbor` and encode it again to the same bytes.
4. Post offices: refuse each body in `refused` with its `status` and `error` when the device's `next_prekey_id` is 24.
5. Devices: for each `inference` case, with `accepted` one-time prekeys and a last-resort prekey with id `highest` accepted since the last replace, apply `status` and find exactly the `claimed` ids, or that the device lost track.

## Service addresses

`service-v0.1.json` is written by `go run ./go/cmd/dearpost-vectors gen-service`. It covers the service addresses of a post office (PROTOCOL.md, section 5.4) and uses Alice, Bob and Bob's prekey from `v0.1.json`. Every client must:

1. Know exactly the service `names`.
2. Decode `descriptor`, encode it again to the same bytes, produce `descriptor_signed` and verify the signature with the key derived from `domain_key_seed`.
3. For each of `redirects`, a descriptor of `b.test` with that `service_address` and an `address` that does not exist: send to `to`, or, if `to` is empty, treat the address as ordinary email.
4. Decode `letter` and encode it again to the same bytes, and open `envelope` with Bob's prekey seed: its letter is `letter`.
5. For each of `labels`, show `shown` for a letter with that `written_to`, and nothing if it is empty.

## Key transparency

`kt-v0.1.json` covers PROTOCOL.md section 16. It is written by `go run ./cmd/dearpost-vectors gen-kt ../testvectors/kt-v0.1.json` in `go/`, and `go test ./cmd/dearpost-vectors` there checks the file against the reference implementation. Byte strings are hex and objects are deterministic CBOR; decode every object and encode it again to the same bytes. Hashes, VRF outputs, roots and paths must match exactly. Signatures contain ML-DSA, so check them by verifying.

| Section | What to check |
|---|---|
| `keys` | Derive the log's domain key, the witness key and the VRF key from their seeds. Both descriptors (`descriptor` and the `twin_descriptor` signed by another key for the same domain) verify at `signed.check_time`. `extra_witnesses` are two more witnesses with their keys, for the majority cases. |
| `vrf.rfc9381` | The ECVRF-EDWARDS25519-SHA512-TAI examples of RFC 9381, appendix B.3: public key, proof `pi` and output `beta`. |
| `vrf.index` | For each address: `alpha` is `"DearPost-v0.1:kt-vrf" \|\| 0x00 \|\| address`, the proof and output from the VRF key, and the index (the first 32 bytes of the output). |
| `hashes` | `record_hash` of whole records, the history chain of one address (each `prev` is the history before it), leaf values, inner nodes (32 zero bytes when both children are zero) and, for heads of epochs 0 and 1, the chain, the checkpoint, the bytes the log signs and the bytes a witness signs. |
| `tree` | Four leaves at chosen indexes: two that differ only in the last bit and two under the right half. Build the tree and get `root`. Every proof gives `root` from its path, with the leaf's value or, without `leaf`, the empty value; the same path must not prove the opposite. Cases cover the last-bit pair, an empty subtree, a position beside a single leaf, the top of the index space and the empty tree. `update` is the multi-index path of an epoch that changes one leaf and adds one: it gives both `old_root` and `new_root`. |
| `signed` | A head of epoch 1 with its log signature and a cosignature of the witness, a pending binding, a seen head and signed steps back (`kt-steps`), each with the bytes signed. |
| `lookups` | Sender checks of section 16.7, see below. |
| `split_view` | Two seen heads of one epoch with different chains, both signed by the log, and the evidence built from them. |
| `evidence` | Evidence of each kind of section 16.11, checked against the log's domain key from `keys`: `valid` says whether it proves its kind. `bad-generation` appears in both forms: a descriptor that starts a generation before a signed head, and two signed heads in which the later generation has the earlier time. `split-view-time` is two signed checkpoints of one epoch with the same chain and different times, and `bad-chain-time` a signed checkpoint whose time differs from that of the head its chain names: both are valid. The invalid ones are a descriptor signed by another key, a promise the tree kept, steps that the log did not sign, two generations that follow each other, the same checkpoint twice (`split-view-same-head`) and heads that follow the rules up to a checkpoint with their time (`bad-chain-honest`). |
| `history` | The owner's history checks of section 16.8, each case from a device that knows nothing: `owner`, its `identity`, this device's id `self` and the `known_devices` of the owner. Run the `checks` in order, each at its `now`: if it has an `upload`, the device uploaded that record and verified the answer before the check; the device must ask with `since` (its checkpoint's version: 0 at first and after a new generation); verify `response`. `expect` is `accept`, `skipped` (the answer leaves out versions the post office keeps: rejected, the checkpoint stays) or `restart` (the answer starts in a newer generation of the log: rejected, the device asks again with `since` 0). Either way you must report `events` in order, evidence verifying: devices added and revoked, `device-unconfirmed` and, 12 hours later, `unknown-device` for a device the owner's devices do not know, `unchecked-before`, `generation-gap` (with `since`, the time of the last check in the old generation, and `until`, the start of the new one), `restored`, and nothing for the device's own uploads. Case `monitor` covers events and uploads, `skipped` a history that starts after the checkpoint (the current record is reported all the same), `restored` a new generation that holds an older version. |

Each `lookups` case starts with a client that knows nothing about the log. If `policy` is present, the client requires `quorum` cosignatures from the listed `witnesses` for this domain (a majority of them, at least 2, for a directory-listed office), and refuses an invalid cosignature of a listed witness. The client verifies the `steps` in order, with its clock at the step's `now`. Before each step it would send `kt_since` equal to the step's `kt_since`. A step has a `record` (null for `no-such-address`) and a `kt_proof`, and must end as `expect` says:

- `accept`: the answer verifies, and the client remembers the version, its history and any promise for the steps after it;
- `reject`: the answer fails check `check` of section 16.7 (`error` is `invalid`, `pin-mismatch` for a different domain key or log, `stale-head` for a head older than one already seen, or `witnesses` for too few cosignatures), and the client keeps nothing from it;
- `alarm`: check `check` finds misbehaviour, and the client must produce evidence of kind `error` that verifies as in section 16.11 under the log's domain key.

There is at least one failing case for each of the 8 checks. The `generation-*` cases start a new generation of the log (section 16.12): one after the head the client verified, which the client accepts, and one that claims to start before it, which is a `bad-generation` alarm at check 1.

## Old email, settings, acceptances and reports

`oldmail-v0.1.json` is written by `go run ./go/cmd/dearpost-vectors oldmail`. Bob, Alice and their seeds are those of `v0.1.json`; `b.test` is Bob's post office, with the domain key derived from `office.domain_key_seed`. Every implementation must:

1. Decode every object and encode it again to the same bytes.
2. Produce the same signed bytes (`*_signed`) for the address settings, the old email and the notice of an old email that could not be delivered (`old_email.notice_signed`: the fields of `old_email.object` with `old_email.notice_id`, `mail_from` cut to its domain, an empty `from`, no message and `"undelivered": true`), and verify the signatures: the settings against Bob's address record, the old email with the office's domain key.
3. Open `acceptance.reply_envelope` with Bob's one-time prekey (id 7): a reply from Alice ([section 13.2](../PROTOCOL.md#132-first-letters)). `reply_post_meta` is the `DearPost-Meta` header Alice's device posts it with: the acceptances b.test and a.test issued when Bob wrote to Alice. `reply_delivery` is that reply as a.test passes it on: the same envelope bytes, last, named by their SHA-256 in `sha256`, with b.test's acceptance and a.test's own statement that Alice wrote to Bob in its `meta`; `reply_inbox_item` is what b.test gives Bob's device: the same envelope bytes, with both statements about Alice. `client_claim` and `claim_with_accept` are the claim bodies of Alice's client and of a.test.
4. Open `old_email.envelope` with Bob's last-resort prekey (id 8) as old email ([section 12.5](../PROTOCOL.md#125-sealing)), check that the object matches `old_email.object`, and refuse to open it as a letter.
5. Turn `old_email.dirty_header` into `old_email.sanitized`: invalid UTF-8 becomes U+FFFD; C0 and C1 controls other than tab and the bidirectional controls are dropped.

Post office implementations that use the reference forms also reproduce `old_email.envelope_id` from `old_email.id_key`, the acceptance tags from `acceptance.a_key` and `acceptance.b_key`, the keys of key epoch `acceptance.epoch`, with `acceptance.expires`, and the delivery tag and report tags in `tags` from the keys there ([section 13.3](../PROTOCOL.md#133-reports)). A post office that seals old email can check its envelopes with `go run ./go/cmd/dearpost-vectors open-old-email <file>`, which opens a hex envelope sealed to Bob's last-resort prekey and signed with the `b.test` domain key.

## Device sync

`sync/` holds the vectors of [SYNC.md](../SYNC.md), written by `go run ./cmd/dearpost-sync-vectors gen` in `go/`. Every implementation of the device sync must:

1. Join the two states of every case in `merge.json` to exactly the recorded bytes and derive the recorded view.
2. Replay every scenario of `scenarios.json` and reach the recorded state and view at every `expect` step.
3. Accept exactly the inputs of `decoding.json` marked valid.
4. Derive every output of `transport.json` from its inputs: the keys, the service name, the cloud copy's names and one handshake.

`go run ./cmd/dearpost-sync-vectors check results.json` compares an implementation's results with the files (SYNC.md section 11).
