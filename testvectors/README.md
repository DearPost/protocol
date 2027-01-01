# Test vectors

These files let an implementation of a DearPost client or post office check that it writes and reads the same bytes as the Go reference implementation. Each section below says which command writes a file and what an implementation must do with it.

- The commands run in `go/` of this repository. Those that write vectors write them to standard output, unless a file is named.
- ML-DSA and CryptoKit's Ed25519 signatures are randomized, so signatures are checked by verifying, not by comparing bytes.

## Contents

| Section | File |
|---|---|
| [Objects, signatures and sealing](#objects-signatures-and-sealing) | `v0.1.json` |
| [Signed requests](#signed-requests) | `request-v0.1.json` |
| [Registration](#registration) | `registration-v0.1.json` |
| [Push gateway](#push-gateway) | `push-v0.1.json` |
| [Prekey stock](#prekey-stock) | `prekeys-v0.1.json` |
| [Service addresses](#service-addresses) | `service-v0.1.json` |
| [The writer's name](#the-writers-name) | `name-v0.1.json` |
| [Formatting](#formatting) | `format-v0.1.json` |
| [Earlier envelopes](#earlier-envelopes) | `earlier-v0.1.json` |
| [Invitation links](#invitation-links) | `invitation-v0.1.json` |
| [Changing and deleting an address](#changing-and-deleting-an-address) | `change-v0.1.json` |
| [Limits](#limits) | `limits-v0.1.json` |
| [Key transparency](#key-transparency) | `kt-v0.1.json` |
| [Old email, settings, acceptances and reports](#old-email-settings-acceptances-and-reports) | `oldmail-v0.1.json` |
| [Role mail for another post office](#role-mail-for-another-post-office) | `rolemail-v0.1.json` |
| [Post office directory](#post-office-directory) | `directory-v0.1.json` |
| [Fields a reader does not know](#fields-a-reader-does-not-know) | `unknown-fields-v0.1.json` |
| [Device sync](#device-sync) | `sync/` |

## Objects, signatures and sealing

`v0.1.json` is written by the Go reference implementation (`go run ./cmd/dearpost-vectors gen`). Every implementation must:

1. Derive the listed public keys from the listed seeds.
2. Decode every object and encode it again to the same bytes.
3. Produce the same signed bytes (`*_signed`) and verify the signatures.
4. Open the envelope with Bob's prekey seed and read the letter body.
5. Seal a letter to Bob's last-resort prekey that `go run ./cmd/dearpost-vectors open <file>` opens.
6. A post office: decode both deliveries of the envelope (`delivery.plain`, without meta, and `delivery.with_meta`), encode them again to the same bytes, and read the sender, the meta and the envelope's hash from each prefix (`*_prefix`) without reading into the envelope.

## Signed requests

`request-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-request`: requests signed by Bob's device key and by his identity key, whose public keys it repeats from `v0.1.json` ([PROTOCOL.md, section 9.2](../PROTOCOL.md#92-authentication)). Every implementation must:

1. Form the `host` of each URL in `hosts` and `requests`, and none for `refused_urls`.
2. Encode each of `requests` to the same `cbor` and the same signed bytes (`signed`), and verify `signature` with the key that `signer_header` names.
3. A post office: accept each of `requests` only under its own `host`, whatever the HTTP `Host` header says.

`old_request` names no host. A post office that still accepts such requests verifies it without the field; a client never signs one. The `request` objects of `v0.1.json` and `prekeys-v0.1.json` are in this old form too: they fix how a request is encoded and signed, not whom it is for.

## Registration

`registration-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-registration`. It uses Bob's keys and record from `v0.1.json`. Every implementation must:

1. Decode the `register`, `register_hosted` and `rebind` requests and encode them again to the same bytes.
2. Produce the same binding signed bytes (`binding_signed`, the request without `attestation`, [section 9.1](../PROTOCOL.md#91-registration)), the same `binding` (SHA-256 of them) and the same `binding_nonce` (unpadded base64url).
3. Verify the rebind record and the cancel record, produce their signed bytes, and treat Bob's old device as the active one before `active_from` and the new device from then on ([section 6.7](../PROTOCOL.md#67-losing-everything-and-rebinding-an-address)).
4. Compute the same name skeletons and skeleton hashes ([section 4.3](../PROTOCOL.md#43-no-reuse)).
5. Write and parse the same owner TXT record of a hosted domain ([section 5.3](../PROTOCOL.md#53-domains-hosted-for-their-owners)).
6. Decode the `move_pointer` and the `address-closed` error answer that carries it, encode them again to the same bytes, produce the same `pointer_signed` and verify the pointer with Bob's identity key ([section 6.8](../PROTOCOL.md#68-changing-the-address)).
7. Compute the same App Attest `client_data_hash` from `binding` (the `register` binding) and `device_token`, and `client_data_hash_without_token` from the binding alone ([section 9.1](../PROTOCOL.md#91-registration)).

## Push gateway

`push-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-push`. It holds a push gateway with fixed keys ([PROTOCOL.md, section 11](../PROTOCOL.md#11-push-gateway)). Every client implementation must:

1. Derive `kem_public` from `kem_seed`, decode the descriptor, re-encode it to the same bytes, produce `descriptor_signed` and verify the signature with the key derived from `signing_seed`.
2. Build the HPKE info string `info` for `office_domain` and open `sealed` with `kem_seed`: the plaintext is `cbor`.
3. Seal a push token with the descriptor for `office_domain` that `go run ./cmd/dearpost-vectors open-push <file>` opens. The app that carries the texts of the notices ([PROTOCOL.md, section 11.7](../PROTOCOL.md#117-platform-delivery)) seals `notice`: `true`, as in `push_token_notice`, whose plaintext is its `cbor`; one that does not leaves the field out.

`signal` is for post offices and gateways: the body of `POST /v0/signal` for one made-up handle, `ordinary` without `notice` and `letters` and `security` with it. The first is what a post office of an earlier version sends, and a gateway of an earlier version takes the others as an ordinary signal.

`device_item` is the inbox item that warns of an added device ([PROTOCOL.md, section 6.5](../PROTOCOL.md#65-adding-a-device)). Every client decodes `cbor` to the `id` of the added device and the `version` of the record, and acknowledges it with kind `device` and that id. A client that does not know the kind skips it, reads the items behind it, and reaches the end of its inbox all the same.

## Prekey stock

`prekeys-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-prekeys`. It holds a stock replace from Bob's device of `v0.1.json` (PROTOCOL.md, sections [6.3](../PROTOCOL.md#63-prekeys) and [9.10](../PROTOCOL.md#910-replace-the-prekey-stock)). Every implementation must:

1. Decode `replace.body`, encode it again to the same bytes, derive each prekey's public key from `prekey_seeds` and verify every prekey signature at `replace.now`.
2. Produce the same request signed bytes (`request.signed`) and verify `request.signature` with Bob's device key.
3. Decode `status.cbor` and encode it again to the same bytes.
4. Post offices: refuse each body in `refused` with its `status` and `error` when the device's `next_prekey_id` is 24.
5. Devices: for each `inference` case, with `accepted` one-time prekeys and a last-resort prekey with id `highest` accepted since the last replace, apply `status` and find exactly the `claimed` ids, or that the device lost track.

## Service addresses

`service-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-service`. It covers the service addresses of a post office ([PROTOCOL.md, section 5.4](../PROTOCOL.md#54-service-addresses)) and uses Alice, Bob and Bob's prekey from `v0.1.json`. Every client must:

1. Know exactly the service `names`.
2. Decode `descriptor`, encode it again to the same bytes, produce `descriptor_signed` and verify the signature with the key derived from `domain_key_seed`.
3. For each of `redirects`, a descriptor of `b.test` with that `service_address` and an `address` that does not exist: send to `to`, or, if `to` is empty, treat the address as ordinary email.
4. Decode `letter` and encode it again to the same bytes, and open `envelope` with Bob's prekey seed: its letter is `letter`.
5. For each of `labels`, show `shown` for a letter with that `written_to`, and nothing if it is empty.

## The writer's name

`name-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-name`. It covers the writer's name in a letter ([PROTOCOL.md, section 7.1.1](../PROTOCOL.md#711-the-writers-name)) and uses Alice, Bob and Bob's prekey from `v0.1.json`. Names are hex of their UTF-8, because some of them hold invisible or bidirectional characters, or are not valid UTF-8. Every client must:

1. Decode `letter` and encode it again to the same bytes, and open `envelope` with Bob's prekey seed: its letter is `letter`, and the writer's name it shows is `name`.
2. For each of `writer`, prepare `typed` as a writer does: refuse it if `ok` is false, and otherwise put `clean` in the letter, or no name if `clean` is empty.
3. For each of `reader`, show the name of a letter of type `letter` that carries `name` if `valid` is true, and otherwise show the letter without a name.
4. Discard each letter of `discarded`: a move notice and a device setup that carry a name.

A client that seals a letter with a name can check it with `go run ./cmd/dearpost-vectors open <file>`, which prints the name too.

## Formatting

`format-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-format`. It covers the formatting of a letter ([PROTOCOL.md, section 7.1.2](../PROTOCOL.md#712-formatting)) and uses Alice, Bob and Bob's prekey from `v0.1.json`. A span is `[start, end, style]`. Positions count Unicode scalar values of the body, and the bodies hold emoji, combining marks, right-to-left text and CRLF line ends, where UTF-16 code units, UTF-8 bytes and grapheme clusters count otherwise. Every client must:

1. Build a letter of type `letter` from the fields of `letter` (`from`, `to`, `written`, `body`, `format` and no photos) and encode it to exactly `letter.cbor`. Open `letter.envelope` with Bob's prekey seed: its plain text is `letter.signed_letter`, which decodes and encodes again to the same bytes. Produce `letter.signed` from it, and again from the fields with the sender certificate and the envelope id it holds, and verify its signature with Alice's device key. The letter shows exactly the spans of `letter.format`.
2. For each of `reader`, decode `letter` and show exactly the spans of `shown`, listed in the order the letter has them; each covers the text at the same place in `covered`. `body` is the body of the letter and `scalars` its number of Unicode scalar values. Decoding never fails on formatting: some letters hold spans that are not two unsigned integers and a text string, a `format` that is not an array, positions of 2^63 and more, beyond a signed 64-bit integer, or more than 4096 spans.
3. For each of `writer`, send the formatting of `letter` if `ok` is true, and refuse to send it otherwise.
4. Discard each letter of `discarded`: move notices and device setups that carry `format`, whatever its value.

A client that seals a letter with formatting can check it with `go run ./cmd/dearpost-vectors open <file>`, which prints the spans it shows.

## Earlier envelopes

`earlier-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-earlier`. It covers a letter that was sealed anew and names the earlier envelopes that may have arrived ([PROTOCOL.md, section 7.1.3](../PROTOCOL.md#713-earlier-envelopes)), and uses Alice, Bob and Bob's prekey from `v0.1.json`. Every client must:

1. Build a letter from the fields of `letter` (`from`, `to`, `written`, `body`, `earlier` and no photos) and encode it to exactly `letter.cbor`. Open `letter.envelope` with Bob's prekey seed: its plain text is `letter.signed_letter`, which decodes and encodes again to the same bytes. Produce `letter.signed` from it and verify its signature with Alice's device key. The letter was written 30 days before `now`, and shows like any other.
2. For each of `reader`, decode `letter` and go by exactly the ids of `names`. Decoding never fails on `earlier`, and the letter shows whatever it holds: a list that breaks a rule names nothing.
3. Discard each letter of `discarded`: move notices and device setups that carry `earlier`, whatever its value.
4. For each of `seen`, start with a device that has no letters and take the letters of `steps` one after another. `sender` is the identity fingerprint that signed the letter, `earlier` the ids it names. A step with `own_device` is a letter the device gets from another own device: it is always taken. For a letter from the post office, `result` says what the device does with it, and it acknowledges it in any case:
   - `new`: it keeps the letter and shows it;
   - `repeat`: it discards the letter silently;
   - `copy`: it discards the letter silently, and writes its item as deleted for the owner's other devices ([SYNC.md, section 6.1](../SYNC.md#61-letters)).

A client that seals a letter anew can check it with `go run ./cmd/dearpost-vectors open <file>`, which prints the envelopes it names.

## Invitation links

`invitation-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-invitation`. It covers invitation links and the QR mark ([PROTOCOL.md, section 7.5](../PROTOCOL.md#75-invitations)). Every client, and the invitation page of the website, must:

1. For each of `valid`, take `link` and read `address`, `identity_fingerprint` and `token` (empty: none), and the QR mark `qr`. Where `reencodes` is true, the invitation encoded again with the base `https://dearpost.app/invite` is exactly `link`. A client opens a link with the mark as a comparison by the code and one without it as an invitation ([SYNC.md, section 6.6](../SYNC.md#66-operations)); the website shows both the same way and ignores `qr` and the field of a later version.
2. Refuse every link of `invalid`.

## Changing and deleting an address

`change-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-change`. It covers PROTOCOL.md, sections [6.8](../PROTOCOL.md#68-changing-the-address) and [6.9](../PROTOCOL.md#69-deleting-the-address), and uses Alice, Bob and Bob's prekey from `v0.1.json`. Bob changes his address, takes the first one back, moves to another post office and asks for a deletion; Alice moves and tells Bob. Every client must:

1. Decode `current_record`, `change.change`, `change_back.change`, `change_away.change`, `move_request`, `deletion.deletion` and `deletion.response`, and encode them again to the same bytes.
2. Build `change.record` from `current_record` (the same devices without the revoked one, with certificates for the new address, the same `revoked`, version 1) up to its signatures, and produce `pointer_signed`, `record_signed` and `settings_signed`. The record of an address taken back has `change_back.version`, one more than the last version of that address.
3. For each of `moved_answers`, the body of a `410 address-moved` about `address`: follow it to `to`, or nowhere if `to` is empty. `pinned_identity` is the key remembered for a contact. The proof of the record, left out here, is checked as for any lookup, and the identity key at `to` must be the same.
4. Produce `deletion.signed`.
5. For each of `notices`, take the inbox item if `ok` is true and ignore it otherwise.
6. Decode `move_notice.letter`, encode it again to the same bytes, and open `move_notice.envelope` with Bob's prekey seed: its letter is `letter`. Discard each letter of `discarded`.
7. For each of `acceptances`, keep `kept` of those `held` for a contact and `received` with a letter, or show the letter as forged if `forged` is true. `signers` are the contact's addresses, the one that signed the letter first, and `mine` the person's own, the present one first.

   Before it shows a letter as forged, a client looks up the address the acceptances name as `from`. If its record, or the last record of an address left, carries the identity key that signed the letter, the person changed the address after the letter was sealed, and the client keeps the acceptances with that address as the signer ([PROTOCOL.md, section 13.2](../PROTOCOL.md#132-first-letters)).
8. Decode `settings_answers` and encode them again to the same bytes.
9. Open the envelope of `v0.1.json` also after Bob changed his address: it was sealed for the address he left.

A post office must accept `change.change`, `change_away.change` and, with `change.record` as the current record, `change_back.change` from `asking_device`, refuse every change of `refused` with 400, and take exactly the deletions with `ok` true at their time `now`.

## Limits

`limits-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-limits`. It covers what a post office says about its limits and about when more comes back (PROTOCOL.md, sections [6.8](../PROTOCOL.md#68-changing-the-address), [6.9](../PROTOCOL.md#69-deleting-the-address), [9.1](../PROTOCOL.md#91-registration) and [9.9](../PROTOCOL.md#99-address-settings)), and a hosted domain handed over ([section 5.3](../PROTOCOL.md#53-domains-hosted-for-their-owners)). Nothing in it is signed. Every client must:

1. Decode the `body` of each of `refusals`, `settings` and `deletions`, and `hand_over.request` and `hand_over.item`, and encode them again to the same bytes.
2. Read `until` of a refusal and `place_at` of a deletion, 0 where the field is absent, and never show a time for an absent one.
3. Read `hand_over.item` as the news that `domain` now belongs to the person at `to`.

A client from before these fields reads the same answers and ignores them ([section 3.2](../PROTOCOL.md#32-encoding)).

## Key transparency

`kt-v0.1.json` covers [PROTOCOL.md, section 16](../PROTOCOL.md#16-key-transparency). It is written by `go run ./cmd/dearpost-vectors gen-kt ../testvectors/kt-v0.1.json` in `go/`, and `go test ./cmd/dearpost-vectors` there checks the file against the reference implementation.

Byte strings are hex and objects are deterministic CBOR; decode every object and encode it again to the same bytes. Hashes, VRF outputs, roots and paths must match exactly.

| Section | What to check |
|---|---|
| `keys` | Derive the log's domain key, the witness key and the VRF key from their seeds. Both descriptors (`descriptor` and the `twin_descriptor` signed by another key for the same domain) verify at `signed.check_time`. `extra_witnesses` are two more witnesses with their keys, for the majority cases. |
| `vrf.rfc9381` | The ECVRF-EDWARDS25519-SHA512-TAI examples of RFC 9381, appendix B.3: public key, proof `pi` and output `beta`. |
| `vrf.index` | For each address: `alpha` is `"DearPost-v0.1:kt-vrf" \|\| 0x00 \|\| address`, the proof and output from the VRF key, and the index (the first 32 bytes of the output). |
| `hashes` | `record_hash` of whole records, the history chain of one address (each `prev` is the history before it), leaf values, inner nodes (32 zero bytes when both children are zero) and, for heads of epochs 0 and 1, the chain, the checkpoint, the bytes the log signs and the bytes a witness signs. |
| `tree` | Four leaves at chosen indexes: two that differ only in the last bit and two under the right half. Build the tree and get `root`. Every proof gives `root` from its path, with the leaf's value or, without `leaf`, the empty value; the same path must not prove the opposite. Cases cover the last-bit pair, an empty subtree, a position beside a single leaf, the top of the index space and the empty tree. `update` is the multi-index path of an epoch that changes one leaf and adds one: it gives both `old_root` and `new_root`. |
| `signed` | A head of epoch 1 with its log signature and a cosignature of the witness, a pending binding, a seen head and signed steps back (`kt-steps`), each with the bytes signed. |
| `lookups` | Sender checks of section 16.7: see [`lookups`](#lookups). |
| `split_view` | Two seen heads of one epoch with different chains, both signed by the log, and the evidence built from them. |
| `evidence` | Evidence of each kind of section 16.11: see [`evidence`](#evidence). |
| `history` | The owner's history checks of section 16.8: see [`history`](#history). |

### `lookups`

The sender checks of [section 16.7](../PROTOCOL.md#167-proofs-for-senders). Each case starts with a client that knows nothing about the log.

- If `policy` is present, the client requires `quorum` cosignatures from the listed `witnesses` for this domain (a strict majority of them, `floor(n / 2) + 1` of `n`, for a directory-listed office: [section 15.4](../PROTOCOL.md#154-witnesses)). An invalid cosignature counts as a missing one: `witness-majority-beside-invalid` passes with the two valid ones, `check3-invalid-cosignature` fails with one.
- The client verifies the `steps` in order, with its clock at the step's `now`. Before each step it would send `kt_since` equal to the step's `kt_since`.
- A step has a `record` (null for `no-such-address`) and a `kt_proof` (null for an answer that came without one).

Each step must end as `expect` says:

- `accept`: the answer verifies, and the client remembers the version, its history and any promise for the steps after it.
  - If the step has `changed_devices`, exactly these ids stand for another device than in the version verified before, or were lost: the client asks the person before it uses the record. Without it, no device changed.
  - If the step has `relinked`, the log started a new generation, or goes on under a new domain key that the old one did not sign, and the client asks the person to confirm the address before it uses the record ([section 16.12](../PROTOCOL.md#1612-generations-endpoints-and-errors)).
- `reject`: the answer has no proof, or fails check `check` of section 16.7, and the client keeps nothing from it except the look at a waiting key.
  - Without a proof, `error` is `no-proof` and there is no `check`.
  - When check `check` fails, `error` is `invalid` or names the reason:
    - `pin-mismatch`: another log, or a domain key the directory does not list;
    - `key-waits`: a new domain key that nothing vouches for yet;
    - `stale-head`: a head older than one already seen;
    - `witnesses`: too few cosignatures.
- `alarm`: check `check` finds misbehaviour, and the client must produce evidence of kind `error` that verifies as in [section 16.11](../PROTOCOL.md#1611-evidence-and-alarms) under the log's domain key.

There is at least one failing case for each of the 8 checks. Particular cases:

- Every post office keeps a log, so an answer without a proof is rejected from the first contact on (`no-proof-at-first-contact`, for a record and for `no-such-address`) as later (`no-proof-known-domain`).
- A descriptor with `"kt": false` fails check 1 (`check1-descriptor-without-kt`).
- The `generation-*` cases start a new generation of the log (section 16.12): one after the head the client verified, which the client accepts, and one that claims to start before it, which is a `bad-generation` alarm at check 1.
- The `key-change-*` cases change the domain key of the post office ([section 5.1](../PROTOCOL.md#51-finding-a-post-office)): signed by the old key, and not signed, with the 72 hours that then pass, once with a gap between two looks that starts them again.
- In the `log-name-claimed*` cases another post office names its log after this one's ([section 16.2](../PROTOCOL.md#162-log-vrf-and-index)).

### `evidence`

Evidence of each kind of [section 16.11](../PROTOCOL.md#1611-evidence-and-alarms), checked against the log's domain key from `keys`. `valid` says whether it proves its kind.

Valid cases include:

- `bad-generation`, in both forms: a descriptor that starts a generation before a signed head, and two signed heads in which the later generation has the earlier time;
- `split-view-time`: two signed checkpoints of one epoch with the same chain and different times;
- `bad-chain-time`: a signed checkpoint whose time differs from that of the head its chain names.

The invalid cases:

- a descriptor signed by another key;
- a promise the tree kept;
- steps that the log did not sign;
- two generations that follow each other;
- the same checkpoint twice (`split-view-same-head`);
- heads that follow the rules up to a checkpoint with their time (`bad-chain-honest`).

### `history`

The owner's history checks of [section 16.8](../PROTOCOL.md#168-monitoring-by-the-owner). Each case starts from a device that knows nothing, and gives `owner`, its `identity`, this device's id `self` and the `known_devices` of the owner.

Run the `checks` in order, each at its `now`:

1. If the check has an `upload`, the device uploaded that record and verified the answer before the check.
2. The device must ask with `since`: its checkpoint's version, 0 at first and after a new generation.
3. Verify `response`. `expect` is one of:
   - `accept`.
   - `skipped`: the answer leaves out versions the post office keeps. It is rejected, and the checkpoint stays.
   - `restart`: the answer starts in a newer generation of the log. It is rejected, and the device asks again with `since` 0.
   - `key-waits`: a new domain key that nothing vouches for yet.
4. Whatever `expect` is, you must report `events` in order, and their evidence must verify. The events are:
   - devices added and revoked;
   - `device-unconfirmed` and, 12 hours later, `unknown-device` for a device the owner's devices do not know;
   - `unchecked-before`;
   - `generation-gap`, with `since` (the time of the last check in the old generation) and `until` (the start of the new one);
   - `restored`;
   - nothing for the device's own uploads.
5. After every check, whatever `expect` is, the overdue alarm must not be due: the post offices of these cases answer every check, and the run of failed checks ends when a new domain key begins to count (case `key-change-waits`).

A device id that becomes another device, or that a record loses without revoking it, is reported as `unknown-device` at once, after `device-added` if the record lists it, whether or not the owner's devices know the id (case `replaced-device`). A confirmation is not reported (case `confirmed-device`).

| Case | Covers |
|---|---|
| `monitor` | events and uploads |
| `skipped` | a history that starts after the checkpoint (the current record is reported all the same) |
| `restored` | a new generation that holds an older version |
| `waiting-versions` | evidence about a version that waits for the tree behind one already checked |
| `unchanged-in-new-generation` | an answer without any version |
| `key-change-signed`, `key-change-waits` | a new domain key with and without the old key's signature |
| `first-check-after-lookup` | a version known from a lookup, which only the versions of the answer show again |

## Old email, settings, acceptances and reports

`oldmail-v0.1.json` is written by `go run ./cmd/dearpost-vectors oldmail`. Bob, Alice and their seeds are those of `v0.1.json`; `b.test` is Bob's post office, with the domain key derived from `office.domain_key_seed`. Every implementation must:

1. Decode every object and encode it again to the same bytes.
2. Produce the same signed bytes (`*_signed`) for the address settings, the old email and the notice of an old email that could not be delivered, and verify the signatures: the settings against Bob's address record, the old email with the office's domain key. `old_email.notice_signed` is made from the fields of `old_email.object` with `old_email.notice_id`, `mail_from` cut to its domain, an empty `from`, no message and `"undelivered": true`.
3. Open `acceptance.reply_envelope` with Bob's one-time prekey (id 7): a reply from Alice ([section 13.2](../PROTOCOL.md#132-first-letters)).
   - `reply_post_meta` is the `DearPost-Meta` header Alice's device posts it with: the acceptances b.test and a.test issued when Bob wrote to Alice.
   - `reply_delivery` is that reply as a.test passes it on: the same envelope bytes, last, named by their SHA-256 in `sha256`, with b.test's acceptance and a.test's own statement that Alice wrote to Bob in its `meta`.
   - `reply_inbox_item` is what b.test gives Bob's device: the same envelope bytes, with both statements about Alice.
   - `client_claim` and `claim_with_accept` are the claim bodies of Alice's client and of a.test.
4. Open `old_email.envelope` with Bob's last-resort prekey (id 8) as old email ([section 12.5](../PROTOCOL.md#125-sealing)), check that the object matches `old_email.object`, and refuse to open it as a letter.
5. Turn `old_email.dirty_header` into `old_email.sanitized`: invalid UTF-8 becomes U+FFFD; C0 and C1 controls other than tab and the bidirectional controls are dropped.

Post office implementations that use the reference forms also reproduce:

- `old_email.envelope_id` from `old_email.id_key`;
- the acceptance tags from `acceptance.a_key` and `acceptance.b_key`, the keys of key epoch `acceptance.epoch`, with `acceptance.expires`;
- the delivery tag and report tags in `tags` from the keys there ([section 13.3](../PROTOCOL.md#133-reports)).

A post office that seals old email can check its envelopes with `go run ./cmd/dearpost-vectors open-old-email <file>`, which opens a hex envelope sealed to Bob's last-resort prekey and signed with the `b.test` domain key.

## Role mail for another post office

`rolemail-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-role-mail`. The post office of `a.test` received ordinary email for `abuse@a.test` and forwarded it to Bob, the service address its descriptor names ([section 12.10](../PROTOCOL.md#1210-role-mail-for-another-post-office)). Bob and his last-resort prekey (id 8, `bob_last_resort_seed`) are those of `oldmail-v0.1.json`. Every implementation must:

1. Decode `descriptor`, `claim_request`, `object`, `envelope` and `delivery`, and encode them again to the same bytes; produce `descriptor_signed` and `object_signed` and verify both signatures with the key derived from `domain_key_seed`.
2. Clients: open `envelope` with Bob's last-resort prekey as old email whose `written_to` is a service name at `office`, verify it with the domain key of `descriptor`, whose `service_address` for `written_to` is Bob, and refuse to verify it as old email of Bob's own post office. Refuse every object in `bad`, whatever signs it.
3. Post offices: read `delivery` as a stream, the envelope's kind included, from the role address `abuse@a.test` and without meta. A forwarder reproduces `envelope_id` from `id_key` with Bob as `to` and claims with `claim_request`.

## Post office directory

`directory-v0.1.json` covers the directory of [section 15](../PROTOCOL.md#15-post-office-directory). It is written by `go run ./cmd/dearpost-vectors gen-directory ../testvectors/directory-v0.1.json` in `go/`, and `go test ./cmd/dearpost-vectors` there checks the file against the reference implementation. Byte strings are hex; the keys are throwaway keys of the vectors, not the maintainers' keys. Every client must:

1. Derive every public key and its fingerprint from its seed. `keys.directory` are the three directory keys an app ships, with their lines of a `dearpost-directory` keys file; no app ships `keys.unlisted`.
2. Accept `directory.cbor` at `check_time`: produce `directory.signed` from the bytes as received (the document without its `"sigs"` entry, the map one entry shorter, after `"DearPost-v0.1:directory" || 0x00`), find that `directory.signers` signed it, and derive for each office in `directory.offices` the quorum of its witnesses.
3. Read `confirmation.cbor`, a confirmation of that directory ([section 15.6](../PROTOCOL.md#156-confirmations)): produce `confirmation.digest` from the directory, `confirmation.signed` from the confirmation, and find that the domain key of `a.test` signed it.
4. For each of `cases`, a directory with its confirmations (`cbor`, in the form of `GET /v0/directory`) fetched at `check_time` while the client holds another (`held`, in the same form; none if absent): if `error` is empty, accept it and count it as the newest until `fresh_until`; otherwise refuse it for that reason:
   - `invalid`: not deterministic CBOR, or breaks a rule of section 15.1 or the form of section 15.3;
   - `version`;
   - `signatures`: fewer than two shipped keys signed it;
   - `future`;
   - `expired`;
   - `rollback`: not newer than the one held.

## Fields a reader does not know

`unknown-fields-v0.1.json` is written by `go run ./cmd/dearpost-vectors gen-unknown`, and `go test ./cmd/dearpost-vectors` checks it. It holds signed objects as a later version would make them, with fields this version does not know at every level (PROTOCOL.md, sections [3.2](../PROTOCOL.md#32-encoding) and [17](../PROTOCOL.md#17-versioning-and-conformance)), signed with the keys of Alice and Bob from `v0.1.json` and a post office key. Every implementation must:

1. For each of `valid`: decode `cbor`, verify it with the key named by `key` (`signed_letter`: its sender certificate with Alice's identity key, then the letter with the device key in that certificate), and encode it again to exactly `cbor`, the fields of `unknown` included. Build `signed` from `cbor` itself, the entry `sig` taken out and the count of the map one less, never from an encoding of the decoded object. A record has `record_hash`, a tree head `chain`.
2. For each of `invalid`: refuse it. With `error` `encoding` the bytes are not deterministic CBOR or use a type objects do not use, and are refused before anything is read from them; with `signature` the signature does not verify over the bytes as received.

## Device sync

`sync/` holds the vectors of [SYNC.md](../SYNC.md), written by `go run ./cmd/dearpost-sync-vectors gen` in `go/`. Every implementation of the device sync must:

1. Join the two states of every case in `merge.json` to exactly the recorded bytes and derive the recorded view.
2. Replay every scenario of `scenarios.json` and reach the recorded state and view at every `expect` step.
3. Accept exactly the inputs of `decoding.json` marked valid.
4. Give the delivery hours of every step of `schedule.json` and the letters each shows, and the one schedule of several addresses.
5. Derive every output of `transport.json` from its inputs: the keys, the service name, the cloud copy's names and one handshake.
6. Pass `add-computer.json`, as the phone, the computer or both, whichever the client can be: the code, the names, the handshake, the setup, what each side refuses, and what a later record says about the computer ([SYNC.md, section 4.8](../SYNC.md#48-adding-a-computer)).
7. Encode every letter content of `content.json` to exactly its `cbor`, carrying the letter's `format` byte for byte, and show the recorded spans; take exactly the contents marked valid, and serve one only if what it kept encodes to the same bytes.

`go run ./cmd/dearpost-sync-vectors check results.json` compares an implementation's results with the files ([SYNC.md, section 11](../SYNC.md#11-conformance-vectors)).
