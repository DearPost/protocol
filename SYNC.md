# DearPost Device Sync

**Version:** 0.1 (draft), companion to [PROTOCOL.md](PROTOCOL.md) v0.1
**Status:** Work in progress. Breaking changes are expected until 1.0.

A person's devices pass letters, contacts and decisions to each other without the post office. This document specifies what they share, how two versions of it merge, how a device derives what it shows, and the two ways the devices talk: directly on the local network, and through an end-to-end encrypted copy in the person's own cloud storage.

Every client follows this document, so an iPhone and an Android tablet of one person synchronise directly, and every device of a person reaches the same state whatever the order in which changes arrive.

- Reference implementation of the state, the merge and the view: [go/devicesync](go/devicesync) (no I/O).
- Conformance vectors: [testvectors/sync](testvectors/sync), checked with `go run ./cmd/dearpost-sync-vectors` (section 11).

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

## Contents

1. [Scope](#1-scope)
2. [Terms](#2-terms)
3. [Overview](#3-overview)
4. [Transport](#4-transport)
5. [Clocks and registers](#5-clocks-and-registers)
6. [Data model and operations](#6-data-model-and-operations)
7. [View](#7-view)
8. [Encoding](#8-encoding)
9. [Versions and compatibility](#9-versions-and-compatibility)
10. [Bounds](#10-bounds)
11. [Conformance vectors](#11-conformance-vectors)
12. [Rationale](#12-rationale)
13. [Open items and future work](#13-open-items-and-future-work)

## 1. Scope

Synchronised between the owner's devices:

- **Letters** the owner received, letters of the owner that came back (Returned), old email, and the owner's marks on them: opened, deleted.
- **Contacts**: the owner's relation to each address (contact, declined, blocked), the name the owner gave, every identity key seen for the address and the owner's decision about it, and the token for the owner's first letter to a person who invited them.
- **The owner's invitations** and the first answer to each.
- **Device names** and the **delivery hour**.

Not synchronised: drafts, letters in transit (the sender's copy "in transit" stays on the device that sent it), prekeys and their private parts, device keys, the identity key and the recovery root (they travel through the platform keychain, [PROTOCOL.md section 6.1](PROTOCOL.md#61-identity-key)), push tokens, and anything a device can fetch again from a post office (address records, the owner's own included, and lookup results).

The order in which a post office hands out prekeys ([PROTOCOL.md section 9.4](PROTOCOL.md#94-claim-prekeys)) is a matter between a device and its post office and is not part of synchronisation.

A post office takes no part in anything this document specifies and never stores anything for it ([PROTOCOL.md section 8.5](PROTOCOL.md#85-between-the-owners-devices)).

## 2. Terms

| Term | Meaning |
|---|---|
| Own device | A device in the owner's address record that is active (`active_from` has passed) and not revoked. |
| State | Everything one device synchronises: a set of items. |
| Item | One letter, contact, invitation, device, or the settings: `kind`, `id` and `value`. |
| Stamp | A time on the devices' hybrid logical clock, in milliseconds since 1970-01-01T00:00:00Z (section 5.1). |
| Join | The merge of two states. It is commutative, associative and idempotent. |
| View | What a device shows and acts on, derived from its state (section 7). Never stored, never synchronised. |
| Delivery hour | When letters show: every hour, every 6 hours, or once a day at a time the owner chose. Letters are fetched at once and quietly, and shown only then. |
| Held | A letter a device stores but may not show yet, because its delivery hour has not come on that device. |
| Store | A device's local database of items, with a random 16-byte store id and local versions (section 4.6). |
| Cursor | The highest local version of a peer's store that a device has received and stored. |

## 3. Overview

The state is a set of facts, and every fact merges on its own. A fact is a field of an item: a last-writer-wins register, a decision, a first or last time, or a mark that only turns on. Joining two states joins each field. Because every field is a join-semilattice, every device reaches the same state once it has received, directly or through other devices, every change made anywhere, in any order and any number of times.

Nothing a device shows is stored. Which identity key of a contact is current, which keys wait for the owner, whether a warning shows, and where a letter belongs are all derived from the merged facts by the view (section 7). A settlement on one device therefore settles every device, and no mark can outlive what caused it.

A change goes this way:

1. The owner acts, or something happens (a letter arrives). The device takes a stamp from its clock and writes the facts of section 6.6.
2. Every item whose merged value changed gets a new local version in the device's store.
3. Another own device pulls the items above its cursor, on the local network or from the cloud copy, and joins them into its state.
4. That device holds whatever a letter caused until its own delivery hour (section 7.1), and derives its view.

## 4. Transport

### 4.1. Keys

Each person's devices share a 32-byte **recovery root** ([PROTOCOL.md section 6.1](PROTOCOL.md#61-identity-key)), kept in the platform's end-to-end encrypted keychain next to the identity key (iCloud Keychain, Block Store). From it:

```
L = HKDF-SHA256(ikm = recovery root, salt = "DearPost-v0.1:recovery-root", info = "local-network", 32 bytes)
C = HKDF-SHA256(ikm = recovery root, salt = "DearPost-v0.1:recovery-root", info = "cloud-copy", 32 bytes)
```

`L` is the local network key, `C` the cloud key. They do not change when a device is revoked: changing them means a new recovery root, which is a new identity. A revoked device that kept them can still read the cloud copy and open handshake boxes. It cannot take part: section 4.4 stops its handshakes and section 4.7 ignores its files, because both check its certificate against the owner's current address record.

Notation in this section: `||` concatenates byte strings, `sha(x)` is SHA-256, `HKDF(ikm, salt, info)` is HKDF-SHA256 with 32 bytes of output and the ASCII bytes of `info`, `AEAD(k, n, aad, p)` is AES-256-GCM with the 12-byte nonce `nonce(n)` = 4 zero bytes followed by `n` as a 64-bit big-endian integer, `sign_D(m)` is the hybrid signature of the raw message `m` by the sending device's device key ([PROTOCOL.md section 3.1](PROTOCOL.md#31-algorithms)), and `cbor(x)` is deterministic CBOR.

### 4.2. Discovery on the local network

- DNS-SD on the local link, service type `_dearpost._tcp`, no TXT record.
- `D = HKDF(ikm = L, salt = empty, info = "DearPost-sync-v3 discovery")`.
- **Service name:** `"dp" || hex(r) || hex(t)`. `r` is 6 random bytes, chosen anew every time the app comes to the foreground, and again whenever the name is taken on the network (a device never keeps a name the system renamed). `t` is the first 6 bytes of `HMAC-SHA256(D, "DearPost-sync-v3 service" || r)`. Hex is lowercase; a name has 26 characters.
  - To anyone without `L` a name is random and does not link a device across runs. A device recognises the names of its other devices by checking the tag in constant time, and ignores every other name and its own.
  - The SRV record names the host by the name the operating system gives the device on the local network (on Apple devices often the device's name); an app cannot change it.
- **Who connects.** Of two own devices, the one whose own service name sorts first in byte order connects at once. The other connects after 15 seconds unless an own device has connected to it meanwhile, so a lost announcement does not stop synchronisation. A device does not connect to the same name again within 120 seconds.
- **Who takes part.** A device takes part only while it has an address, its own certificate is active, and its own address record does not revoke it. The platform's local network permission is required where the platform has one (iOS, macOS, Android 17 and later).

### 4.3. Where and when a device listens

- A device advertises and accepts connections **only while its address record lists another own device**, and **only on its Wi-Fi interface**: the listener is bound to that interface, never to every interface. Without Wi-Fi it neither advertises nor listens.
- **Port.** A random TCP port, chosen anew with every `r`, so on a public network (a café) the name and the port change each time the app comes to the foreground.
- **Addresses.** The device closes at once every connection whose remote address is not private or link-local IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`) or link-local or unique local IPv6 (`fe80::/10`, `fc00::/7`), so it cannot be reached over mobile data, a VPN or the internet. Strangers on the same network get no further than the handshake (section 4.4).

### 4.4. Handshake

TCP to the address and port resolved from the service; connecting and resolving each time out after 10 seconds. Every frame is a 4-byte big-endian unsigned length followed by that many bytes. The connecting device is the **initiator**.

```
m1 = { "v": 3, "eph": bstr .size 1216 }      ; initiator -> responder, in clear
```

`eph` is an X-Wing public key made fresh for this session. The responder checks the size and that `v` is 3, encapsulates to `eph` (shared secret `ss`, 32 bytes; ciphertext `enc`, 1120 bytes), and answers:

```
k_hs = HKDF(ikm = ss || L, salt = sha(m1), info = "DearPost-sync-v3 handshake")
P2   = cbor({ "cert": device-certificate, "store": bstr .size 16 })
th   = sha(m1 || enc || P2)
m2   = { "enc": bstr .size 1120,
         "box": AEAD(k_hs, 1, aad = sha(m1 || enc), cbor({ "p": P2, "sig": sign_D("DearPost-sync-v3:responder" || th) })) }

P3   = cbor({ "cert": device-certificate, "store": bstr .size 16 })
th3  = sha(th || P3)
m3   = { "box": AEAD(k_hs, 2, aad = th, cbor({ "p": P3, "sig": sign_D("DearPost-sync-v3:initiator" || th3) })) }

k_i2r = HKDF(ikm = ss || L, salt = th3, info = "DearPost-sync-v3 i2r")
k_r2i = HKDF(ikm = ss || L, salt = th3, info = "DearPost-sync-v3 r2i")
```

- `m1` in the transcript is the exact byte string received, and `P2` and `P3` the exact bytes in the box, so no side re-encodes anything to check a signature.
- `cert` is the sender's device certificate ([PROTOCOL.md section 6.2](PROTOCOL.md#62-device-certificate)); `store` the sender's store id.
- `transport.json` (section 11) fixes the keys, the names and one handshake, so two clients can check they derive the same bytes.
- A box that does not open means the other side does not have `L` and is not one of the person's devices.
- **Certificate acceptance.** A device accepts the other side's certificate only if the very same certificate (byte-equal encoding) is listed in its own address record, that device is not revoked there, the certificate verifies under the record's identity key and is active, and it is not the receiving device's own. If the certificate is unknown, the device MAY first fetch its own address record from its post office, at most once every 5 minutes.
- **What this proves.** The keys derive from `ss` and `L`, so both sides hold `L`. The signatures cover the transcript, which binds the fresh key exchange, so both hold a device key of the same address record. A stolen certificate without `L` does not connect, nor does `L` without a device key. Nothing that identifies the person or the device travels in clear.
- **Replay.** The initiator's ephemeral key and the responder's encapsulation are fresh in every session and both are in the signed transcript, so a recorded `m2` or `m3` fails against a new `m1`, and a recorded `m1` yields keys the attacker cannot use. After the handshake, the frame counters of section 4.5 reject a replayed, reordered, changed or dropped frame.
- Both sides wipe `ss` and `k_hs` after the handshake.
- **Versions.** Versions 1 and 2 were development formats of the two clients (Apple `lan-v1`, Android `lan-v2`), which never shipped. A device rejects any `v` other than 3 and never falls back to an older version. A later version that changes the handshake raises `v`.

**Strangers on the network.** A connection is unauthenticated until it completes the handshake. A responder holds at most 8 unauthenticated connections at once (2 per remote address), each must complete the handshake within 10 seconds, and it takes at most 20 connections a minute (5 per remote address). Authenticated sessions are counted apart (3 at once), so strangers never take their place.
- The per-address limits count each remote address on its own. A device with several addresses (IPv4 and IPv6, or IPv6 privacy addresses) therefore gets a budget for each, and a stranger who cycles addresses can use up the 20 a minute. That only delays the owner's devices, which try again (section 4.2).

### 4.5. Session

After the handshake every frame is `AEAD(k, counter, aad = empty, cbor(message))` with the key of its direction; `counter` starts at 0 for each direction and increases by one per frame. A frame that fails to open ends the session. Messages:

```
pull    = { "t": "pull", "after": uint }
batch   = { "t": "batch", "items": [* item], "last": uint, "more": bool }
want    = { "t": "want", "ids": [1*16 envelope-id] }
content = { "t": "content", "id": envelope-id, ? "content": letter-content }
done    = { "t": "done" }
```

- **pull**: "send me the items of your store with a version above `after`" (section 4.6).
- **batch**: at most 500 items and at most 4 MiB of encoded items, at least one item when there are any, in version order. `last` is the version of the last item (or `after` when there is none); `more` says whether items above `last` remain. Each item is an item of section 8 and decodes by itself in canonical form.
- **An item that does not decode** (a bug of the other side, or a form this version cannot read) is skipped: the side stores the rest of the batch, reports the skipped item locally for diagnostics, and moves its cursor past it. One bad item never stops synchronisation.
- **want**: asks for the content of letters. Cursors cover items, not contents, so a side MUST ask for the content of every letter it holds with a head, not deleted, whose content it does not hold, in every session until it has it, not only for the letters of the last batch. The answer is one `content` per id, in order; `content` is absent when the side does not hold it.
- **content**: the receiver takes the content only if `sha(cbor(letter-content))` equals the head's `content` and `id` names the letter; otherwise the session ends.
- **done**: "I have pulled everything, stored it, and asked for every content I miss." A limit on a session (its length, ids per `want`) never makes a side give up a content: what is left is asked for in the next session.
- A message with an unknown `t` is ignored, so later versions can add messages; unknown fields in a message are ignored.

Order of a session:
1. Both sides start with a `pull` with `after` = their cursor for the other side's store id (0 the first time).
2. Each side answers every `pull` and `want` of the other, in order.
3. After storing a batch and receiving the contents it wanted, a side sets its cursor for that store id to `last`, and pulls again while `more` is true.
4. When it has pulled everything, it sends `done`. The session ends when a side has both sent and received `done`; both close the connection.

Flow control: a side keeps reading while it writes; it has at most one `pull` and one `want` unanswered; a `batch` that arrives while contents of the previous batch are still expected is a protocol error.

Errors are never sent on the wire: on any error a side closes the connection. What was stored before stays, and the next session continues from the cursors.

### 4.6. Store versions and cursors

Each device keeps its items in a store with a random 16-byte **store id** and a persisted **high-water mark** `high`.

- When an item's merged value changes, by a local operation or by a join, it gets the version `v = max(now_ms, high + 1)`, and `high = v`. The item and `high` are written atomically.
- An item whose merged value did not change keeps its version. So nothing is sent again unless it changed, and an item a device received and passed on comes back at most once (and then changes nothing).
- Versions only grow, whatever the device clock does. A cursor taken while the clock ran a year ahead still sees every change made after the clock was fixed.
- A pull with `after` above the store's `high` (a store restored from an old backup) is answered as if `after` were 0.
- A device that loses its store takes a new store id, so its peers send everything again.

Versions are local: they never appear in items and never decide a merge. Stamps (section 5.1) decide merges.

The reference implementation is `devicesync.Store`.

### 4.7. Cloud copy

The cloud copy is a flat set of named files in the person's own cloud storage: on Apple platforms a custom zone of the app's CloudKit private database, one record per file with the file name as record name and the file's bytes in one field; on Android Google Drive's hidden `appDataFolder`. Devices on different platforms do not share a cloud copy; they synchronise directly (section 4.2).

- With one device the copy is optional. With several devices it is always on, because the devices pass letters to each other through it. If the person's cloud storage is off, the app says that letters between devices will only pass directly, when the devices are near each other.
- When the person turns the copy off on their only device, the device deletes every file of the copy.

**Keys and names.**

```
S = HKDF(ikm = C, salt = empty, info = "DearPost-cloud-v1 seal")
N = HKDF(ikm = C, salt = empty, info = "DearPost-cloud-v1 names")
h(label, data) = first 16 bytes of HMAC-SHA256(N, label || 0x00 || data), in lowercase hex
```

| File | Name | Holds |
|---|---|---|
| Pointer | `<space>.p` | `{"v": 1, "address": tstr}`: the owner's address, so a device that has only the recovery code finds it. |
| Segment | `<space>.s.<tag>.<seq>` | Items one device wrote, after its previous segment. |
| Snapshot part | `<space>.n.<tag>.<seq>.<part>.<count>` | Part `part` of `count` of every item one device held when it had written segment `seq`. |
| Content | `<space>.c.<h("content", envelope id)>` | `{"v": 1, "content": letter-content}` of one letter. |

`space = h("space", empty)`, `tag = h("device", device id)`, `seq` is 16 lowercase hex digits, `part` and `count` 4 each. The space keeps one identity's files apart from another identity's on the same cloud account.

**File format.** `"DPC1" || nonce (12 random bytes) || AES-256-GCM(S, nonce, cbor(object), aad = "DPC1" || UTF-8 file name)`, so a file cannot be passed off under another name.

Segments and snapshot parts are signed by the writing device:

```
file    = { "body": bstr, "sig": hybrid-signature }
body    = cbor({ "v": 1, "items": [* item] })
sig     = sign_D("DearPost-cloud-v1 file" || 0x00 || UTF-8 file name || 0x00 || sha(body))
```

The file name says which device wrote the file and which segment or part it is, and both the encryption and the signature cover the name.

**Duplicate names.** Google Drive allows several files with one name. A writer lists a name before it creates a file and does not create one that exists; a reader applies every file with a name it reads.

**Writing.** A device writes only its own segments and snapshots, so devices never overwrite each other and the copy needs no locking.
- A device keeps `seq` (its last segment) and `written` (the highest store version it has put in a segment), both persisted.
- A device never reuses a segment `seq`: it persists the new `seq` before it uploads the segment, and if a file with that name exists already, it takes the next `seq`.
- After changes, and when the app goes to the background, it uploads the content file of every letter it is about to write and that is not in the copy yet, then writes segment `seq + 1` with its items of version above `written`, at most 4 MiB of items per segment, and then advances `written`. A segment never refers to content that is not uploaded.
- A device that lost its state continues after the highest `seq` of its own tag it finds in the copy.

**Reading.** For every own device in its current address record other than itself, a device computes the tag, lists that tag's files, and keeps a cursor: the highest `seq` it has applied.
- If that device's newest complete snapshot (all `count` parts present) has a `seq` above the cursor, the reader applies the snapshot, then every segment above the snapshot's `seq`, in order; otherwise every segment above the cursor.
- It applies a file only if the signature verifies with the device key of that tag's certificate in the reader's current record, and the device is active and not revoked. A gap in `seq` that no snapshot covers stops the reader at the gap until the missing file appears.
- Items are joined as in a session (section 4.5: an item that does not decode is skipped) and held as in section 7.1. The content of every letter the device holds without content is fetched from its content file and checked against the head's `content`; a content file that is not there yet is tried again at every read.

**Revoking a device.** Before a device revokes another own device ([PROTOCOL.md section 6.6](PROTOCOL.md#66-revoking-a-device)), it applies every file of that device it can read and writes a segment of its own. After the revocation every device ignores the revoked device's files, so the revoking device's files then carry what only the revoked device had, such as letters it alone fetched.

**Compaction.** When a device has written more than 256 segments since its newest snapshot, it writes a snapshot of its whole store at its current `seq`, in parts of at most 4 MiB, and once every part is up deletes its older snapshots and every segment up to that `seq`. A reader that was behind reads the snapshot and loses nothing. When a letter is deleted, a device that applies the deletion deletes its content file.

**What the storage provider sees.** File names (keyed hashes and counters), sizes, and the times files are written and deleted. It does not see addresses, names, which letter a change concerns, or any content. The key never leaves the keychain.

## 5. Clocks and registers

### 5.1. Hybrid logical clock

Each device keeps a persisted clock value `h`.
- To write a fact it takes the stamp `h = min(max(h + 1, now_ms), MaxStamp)`. `now_ms` = min(the device's clock corrected by its offset to its post office's time, the device's own clock + 24 hours). Every response of the post office carries its time ([PROTOCOL.md section 9.2](PROTOCOL.md#92-authentication)), and it rejects requests more than 5 minutes off, so the stamps of the owner's devices are within minutes of each other. The 24 hours keep a post office whose time is wrong, for example after 2100, from pushing the stamps to `MaxStamp`: there a later decision would tie with an earlier one and could no longer change it, and one synchronisation would carry that to every device.
- After joining a state it sets `h = max(h, the largest stamp in that state)`.
- `MaxStamp` is 4,102,444,800,000 (2100-01-01T00:00:00Z). A stamp above it is malformed.

A decision made after seeing another decision therefore always has the later stamp, however wrong the device clocks are: a device whose clock ran ahead cannot make its decisions win for good, because the owner's next decision on any device that has seen them is later still. Concurrent decisions (made without seeing each other) are ordered by their stamps.

A letter's `written` is in seconds, set by its sender: it is not a stamp and does not move the clock.

### 5.2. Last-writer-wins register

`lww = [stamp, value]`. Of two registers the one with the later stamp wins; on equal stamps the one whose value has the larger deterministic encoding.

### 5.3. Decisions

The owner's decision about a relation or a key is `decision = [stamp, tstr]`. Of two decisions the later stamp wins. On equal stamps the safer value wins: for a relation `declined` over `contact`, for a verdict about a key `refuse` over `retire` over `accept`. Any other value is malformed (section 8.1).

### 5.4. Other joins

| Kind of field | Join |
|---|---|
| First time (`look`, `created`, `received`) | minimum |
| Latest time (`person`, `overruled`, `invite`, `blocked`, `unblocked`) | maximum |
| First letter (`mail`) | minimum by stamp, then by envelope id |
| Mark (`opened`, `revoked_device`, `earlier_copy`, `may_have_arrived`) | or |
| Deletion of a letter | absorbing: a deleted letter is a tombstone with nothing else, for good |
| Letter head | the one with the smaller encoding (all copies are normally equal) |
| First answer to an invitation (`claim`) | minimum by stamp, then the encoding of the address (length first), then key and envelope id |
| Invitation `old_email` | the smaller encoding (written once) |
| Extension fields, fields of unknown kinds | last-writer-wins (section 8.2) |

## 6. Data model and operations

### 6.1. Letters

```
letter-item = { "kind": "letter", "id": envelope-id, "value": letter }
letter = { "deleted": true }
       / { ? "head": letter-head, ? "received": stamp,
           ? "opened": true, ? "revoked_device": true, ? "earlier_copy": true, ? "may_have_arrived": true, * ext }

letter-head = {
  "type": tstr,                  ; "letter", "old-email", "returned"; other types are kept and not shown
  "content": bstr .size 32,      ; sha(cbor(letter-content))
  "size": uint,                  ; length of cbor(letter-content)
  "from": tstr,                  ; the sender: "letter": the normalised address of its sender certificate; "returned": the owner
  "to": tstr,                    ; the recipient ("returned": the person it was for)
  "written": uint,               ; Unix seconds, as the sender wrote it
  ? "sender": fingerprint,       ; "letter": the identity fingerprint that signed it
  ? "token": bstr .size 16,      ; "letter": the invitation token it carried (PROTOCOL.md 7.5)
  ? "reason": tstr,              ; "returned": why it came back
  * tstr => any                  ; fields of later versions, kept as they are
}

letter-content = {
  "id": envelope-id,
  "body": tstr,
  ? "subject": tstr,             ; old email
  ? "raw": bstr,                 ; old email: the original message
  "photos": [* photo],           ; PROTOCOL.md 7.1
  ? "unreadable_photos": uint    ; photos left out on arrival because they were not valid images
}
```

- The head holds what never changes about a letter. It is written by the device that first stores the letter, with `received`, the stamp at which it did. `head` and `received` come together.
- A letter of type `letter` whose `from` is not the address of its sender certificate is discarded on opening ([PROTOCOL.md section 7.3](PROTOCOL.md#73-opening)), so `from` of such a head is always a normalised address; a decoder rejects any other.
- The content travels apart from the item (section 4.5, section 4.7) and is taken only if it matches the head's `content`.
- `revoked_device`: the device that opened the envelope found the signing device revoked in the sender's record. `earlier_copy`: a returned letter of which an earlier copy may have reached a key the owner replaced. `may_have_arrived`: a returned letter whose upload got no answer, so it may have reached the person after all.
- The envelope's `seen_heads` ([PROTOCOL.md section 16.10](PROTOCOL.md#1610-gossip-in-letters)) are not synchronised. Only the device that opened the envelope processes them, and only once the letter may show on it (after its delivery hour), never for a letter hidden because its sender is blocked (section 7.3), and only after verifying each head's signature with that post office's domain key, before any comparison or alarm.

### 6.2. Contacts

```
contact-item = { "kind": "contact", "id": address, "value": contact }
contact = {
  ? "name": lww<tstr>,
  ? "relation": decision,              ; "contact" or "declined"
  ? "blocked": stamp,                  ; the latest block
  ? "unblocked": stamp,                ; the latest block the owner lifted, which they saw; never later than "blocked"
  ? "keys": { + fingerprint => key-entry },
  ? "answer_token": lww<bstr .size (0..64)>,
  * ext
}
```

- `id` is the address in normalised form ([PROTOCOL.md section 4.1](PROTOCOL.md#41-syntax)).
- `relation` is the owner's decision: `contact` (accepted) or `declined`.
- **Blocks.** Blocking writes `blocked = t`. An address is **blocked** while it has `blocked` and either no `unblocked` or `blocked` later than `unblocked`. Accepting or declining a blocked address, which is how the owner unblocks it, also writes `unblocked` = the `blocked` the device holds: the block the owner saw. A block therefore holds against every decision that did not see it, whatever the clocks say, and a later block is a new block. Unblocking writes `declined`, so letters go to Requests until the owner accepts the person again.
- When an address becomes blocked or stops being blocked on a device, that device brings the post office's block list in line ([PROTOCOL.md section 9.8](PROTOCOL.md#98-block-and-report)); the calls are idempotent.
- `answer_token` is the token of the person's own invitation, sent with the owner's first letter to them; an empty value means it was used.

### 6.3. Key entries

Each identity key seen for an address has an entry, by its fingerprint. No key bytes are synchronised: a device that needs a key fetches the person's address record and checks it against the fingerprint.

```
key-entry = {
  ? "mail": [stamp, envelope-id],  ; the first letter signed with this key: when it was stored, and which
  ? "look": stamp,                 ; the first lookup of the address that the owner started and that returned it
  ? "person": stamp,               ; the latest in-person comparison of it (QR code, safety code)
  ? "overruled": stamp,            ; the latest in-person comparison the owner overruled after seeing it
  ? "invite": stamp,               ; the latest invitation link the owner opened that names it
  ? "verdict": decision,           ; the owner's decision: "accept", "retire", "refuse"
  * ext
}
```

Every entry has `mail`, `look` or `verdict`. `person` and `invite` come only with a verdict. `overruled` comes only with `person` and is never later than it. The joins of section 5.4 keep these properties.

Only a lookup the owner started (writing to the address, adding it as a contact) writes `look`. A fetch of the sender's record to open or check a letter writes nothing: it would show the letter's key on the other devices before their delivery hour (section 7.1).

### 6.4. Recording keys

A device records a key that has no entry yet from a letter or a lookup only while the contact has fewer than 8 entries without a verdict, `person` or `invite`. A stranger who signs letters with ever new keys therefore cannot grow a contact; decisions of the owner add entries only one at a time.

### 6.5. Invitations

```
invitation-item = { "kind": "invitation", "id": bstr .size 16, "value": invitation }   ; id: the token
invitation = {
  ? "created": stamp,                  ; when the owner made the link
  ? "old_email": tstr,                 ; the old email address the link was sent to from Old Email
  ? "claim": [stamp, address, fingerprint, envelope-id],   ; the first answer: when, who, with which key, in which letter
  * ext
}
```

- A letter that carries the token of one of the owner's invitations **answers** it if the invitation's `created` is known and the letter is stored no later than 180 days after it. The device writes the claim with the letter's stamp and envelope id. The earliest claim wins on every device: by stamp, then the encoding of the address (length first, as in section 8.1, not a text sort), then key and envelope id.
- A device that receives an invitation it did not have, and already holds a letter carrying its token, writes the claim then (`claim_held`), with the current stamp and the window checked against it.

### 6.6. Operations

Every operation takes one stamp `t` (section 5.1) and joins the facts below into the device's state. "Visible" means in the device's view (section 7).

| Operation | Writes |
|---|---|
| Letter fetched from the post office | the letter's `head` and `received = t`; for type `letter` with a sender: the key's `mail = [t, id]` (section 6.4), and a claim if it answers an invitation (section 6.5) |
| A lookup the owner started returns a key | `look = t` (sections 6.3, 6.4) |
| Owner trusts key K | K: `verdict = accept@t`; every other visible key: if current, `retire@t`, if pending, `refuse@t`, each with *against* (below) |
| Owner keeps the current key | the same, for the current key |
| Owner refuses key K | K: `refuse@t` with *against* |
| Owner compares key K in person | as trusting K, and K: `person = t` |
| Owner opens an invitation link naming key K | K: `invite = t`, and `accept@t` if K has no verdict or its verdict is `accept`; `answer_token = [t, token]` |
| Owner's first letter to the person leaves | `answer_token = [t, empty]` |
| Owner accepts, declines or unblocks | `relation`: `contact@t`, `declined@t`, `declined@t`; if the device shows the address blocked, also `unblocked` = its `blocked` |
| Owner blocks | `blocked = t` |
| Owner renames a contact or a device | `name = [t, text]` |
| Owner makes an invitation | `created = t`, `old_email` if sent to an old email address |
| Owner opens or deletes a letter | `opened`, or the deletion |
| Owner chooses the delivery hour | `schedule = [t, {"every": 1 / 6 / 24, "at": minute of the day}]` |

*Against* a key: a decision against key K (retire or refuse) also writes `person = p` and `overruled = p`, where `p` is the latest in-person comparison of K the device holds, if any. The owner saw that comparison when deciding against K, so the decision overrules it; a comparison the device had not seen stays in force (section 7.2).

### 6.7. Devices and settings

```
device-item   = { "kind": "device", "id": device-id, "value": { ? "name": lww<tstr>, * ext } }
settings-item = { "kind": "settings", "id": "", "value": { ? "schedule": lww<schedule>, * ext } }
schedule      = { "every": 1 / 6 / 24, "at": 0..1439 }    ; hours between deliveries; minute of the day of the first
```

The delivery hour is the person's choice, so every device follows it; it never reaches a post office.

Each address of a person synchronises on its own, with keys from its own recovery root. An app that holds several addresses has one schedule for all of them: the one with the newest stamp among their settings. When the owner changes it, or an address brings a newer one, the app writes it, with its stamp, to the settings of every address it holds.

## 7. View

A device derives everything it shows from its state, with what its held letters caused left out (section 7.1). The reference implementation is `devicesync.ViewOf`.

### 7.1. Delivery hour

Each device keeps a local set of **held** envelope ids. It is never synchronised.

- A letter a device fetches from its post office is held until that device's next delivery hour.
- When a device joins items from another own device, every envelope id in them that it does not show yet is held: the id of every letter item, the `mail` envelope of every key entry, and the envelope of every claim. A device shows a letter when it holds its head (or its deletion) and the letter is not held.
- At the delivery hour the device stops holding everything and shows it, with one notification for the batch. A letter shown once is never shown or announced again.
- While a letter is held, the view leaves out: the letter; a `mail` observation whose letter is held, unless a letter the device shows from the same address is signed by that key; and a claim whose letter is held.
- The owner's own decisions, names, lookups, in-person comparisons and invitation links are never held: an action on one device shows on every device at once.

The held ids are envelope ids that travel inside the end-to-end encrypted sync, so a receiving device derives what to hold without telling anything to a post office.

### 7.2. Contact view

For address `A`, after leaving out what held letters caused:

1. **Answers.** The valid claims for `A` are the claims naming `A` of invitations whose `created` is known, where the claim's stamp is at most `created` + 180 days. They are ordered as in section 6.5, then by token.
2. **Relation.** `blocked` while the address is blocked (section 6.2). Otherwise each valid claim joins `contact@created` into the owner's relation: an answer makes the address a contact as of the invitation, so a later decision of the owner wins. The relation shown is the result, or `none`. An answer never lifts a block, which is not part of the relation.
3. **Facts per key** `K` (every key entry, and every key a valid claim names):
   - the verdict is the entry's verdict joined with `accept@created` of each valid claim naming `K`;
   - `K` is **vouched** if its in-person comparison counts (below), it has `invite`, or a valid claim names it; **invited** if it has `invite` or a valid claim;
   - its **first sight** is the earliest of `mail`, `look` and the stamps of valid claims naming it;
   - its **activity** is the latest of `mail`, `look`, `person`, `invite`, its verdict's stamp, and the stamps and `created` of valid claims naming it.
   - Its in-person comparison **counts** when it has `person` and either no `overruled` or `person` > `overruled`.
4. **The latest comparison.** `T_scan` is the largest `person` of any key, counted or overruled (0 if none).
5. **Status of each key:**
   1. a key whose activity is earlier than `T_scan` is **settled** (step 6); a compared key's activity is never earlier than its comparison;
   2. else a key whose comparison counts is **positive**: an in-person comparison is kept against every decision that did not see it;
   3. else, by its verdict: `accept` → positive; `retire` → **retired** (since the verdict's stamp); `refuse` → **refused**;
   4. else a key with a first sight is **unvetted**; any other key has no status.
6. **Rule S, the comparison settles what came before it.** Of the settled keys: one with verdict `retire` stays retired (since the verdict's stamp); one with verdict `accept` is retired (since `T_scan`); every other one is refused. So once the owner compares a key in person, every key that came before it is decided as the devices showed it then, and nothing from before warns again.
7. **First use.** Of a list of keys, the one first seen earliest (ties: the smaller fingerprint).
8. **Current key.** If there are positive keys, the current key is one whose comparison counts before any other, then a vouched one before an unvouched one, then the one with the later verdict stamp, then the larger fingerprint. Otherwise the current key is the first use among the unvetted keys.
9. **Pending** are the other positive keys and the unvetted keys other than the current one. A **warning** shows exactly while a key is pending.
10. The view also shows: **awaiting** (the current key has no first sight yet: known only from a QR code or a link), **verified** (the current key's comparison counts), **invitation matched** (the current key is invited), and the old email address of the first valid claim (step 1) that has one.

A contact shows when it has a key with a status, a relation, a name or an answer token.

### 7.3. Letters

A letter is shown when the device holds its head and content, it is not deleted, and it is not held. Its section:

| Type | Section |
|---|---|
| `old-email` | Old Email |
| `returned` | Returned, with photos and its `earlier_copy` and `may_have_arrived` marks |
| `letter`, sender's address blocked | not shown |
| `letter`, trusted, sender is a contact | Mailbox, with photos |
| `letter`, otherwise | Requests, text only, with a warning unless trusted |
| any other type | not shown |

A letter is **trusted** when it has a sender, it is not `revoked_device`, and its sender key is the current key of its address, or a retired key and the letter's `received` is not later than the time the key was retired (step 5 and 6 of section 7.2). A letter that a key the owner moved away from signs afterwards therefore never reaches the Mailbox.

### 7.4. Safety invariants

Every state, merged or not, with any set of held letters, keeps these. `devicesync.CheckInvariants` checks them; the simulation in `sim_test.go` checks them after every step of random runs on three to six devices with skewed clocks.

1. A positive key whose comparison counts never waits while a key whose comparison does not count is current, and a vouched positive key never waits while a key nobody vouched for is current.
2. If nothing happened after the latest in-person comparison and it counts, its key is current and verified, and nothing waits.
3. A key whose comparison counts is never refused or retired, unless a later comparison of another key settled it.
4. A block holds until a decision that saw it lifts it; an invitation answer never lifts it.
5. A warning shows exactly while a key is pending; the current key is never pending.
6. Only a letter of a contact, signed by a key the owner trusted when it arrived, from a device not revoked, reaches the Mailbox.

## 8. Encoding

### 8.1. State and items

```
state = { "v": 1, "items": [* item] }         ; items sorted by the encoding of [kind, id], each kind and id once
item  = letter-item / contact-item / invitation-item / device-item / settings-item / other-item
other-item = { "kind": tstr, "id": scalar, "value": { * tstr => lww<any> } }   ; a kind this version does not know

stamp  = 1..4102444800000
lww<T> = [stamp, T]
ext    = tstr => lww<any>
envelope-id = bstr .size 16
device-id   = bstr .size 16
fingerprint = bstr .size 32
address     = tstr                  ; normalised
```

Everything is deterministic CBOR (RFC 8949, section 4.2.1): shortest integers, map keys sorted by their encoding (length first, so `"letter"` sorts before `"contact"`), definite lengths. A decoder MUST reject: any other encoding, duplicate map keys, tags, floating-point numbers, invalid UTF-8, nesting deeper than 32, a field of the wrong type or size, a map key that is not text (except fingerprints in `keys`), a stamp of 0, an address that is not normalised, a relation other than `contact` or `declined`, a verdict other than `accept`, `retire` or `refuse`, an `unblocked` without `blocked` or later than it, and a decision, key entry, claim or letter not in the form above. After decoding, encoding the result MUST give the input byte for byte; a state with the same item twice fails this.

A decoder does not bound how many entries a map has: the join of two valid items must stay valid. A device bounds what it writes (section 10), and an item is at most 1 MiB.

Items travel one by one in sessions and cloud files; each MUST also decode alone. An item that does not decode is skipped (section 4.5).

### 8.2. Fields of later versions

- A field of a known item that this version does not know MUST be a last-writer-wins register `[stamp, value]` with a text name of at most 64 bytes, each value at most 4096 bytes encoded and nested at most 8 deep. A device writes at most 32 such fields per map. A device keeps it, joins it as a register, and passes it on unchanged.
- An item of an unknown kind (its id a single value, its value a map of such registers) is kept and passed on the same way.
- A letter head keeps unknown fields as they are.
- So a newer version adds a field by giving it a register, and older devices carry it without understanding it. A field that needs another join needs a new state version (section 9.1).

## 9. Versions and compatibility

### 9.1. Versions

| What | Version | Changes when |
|---|---|---|
| State and items | `"v": 1` in a state, cloud bodies and pointer | a field needs a join other than a register, or a meaning changes |
| Handshake | `"v": 3` in `m1` | the handshake changes |
| Cloud files | `"DPC1"` and the labels `DearPost-cloud-v1` | the file format changes |

New session messages and new fields do not need a new version. A device that receives a state version it does not know stops synchronising with that device and asks the owner to update.

### 9.2. Earlier formats

Before this document the two clients kept a contact as a row with the current key and marks, and synchronised it with `lan-v1` (Apple) and `lan-v2` (Android). Neither format shipped, so there is no migration: data and devices of the older formats are not carried over.

## 10. Bounds

Counts of map entries are bounded where a device writes them, not when it decodes (section 8.1).

| What | Bound |
|---|---|
| Stamp | 4,102,444,800,000 (2100-01-01) |
| A stamp ahead of the device's own clock | 24 hours (section 5.1) |
| Items in a state | 1,048,576; one encoded item: 1 MiB |
| Keys recorded without a decision, per contact and device | 8 (section 6.4) |
| Extension fields a device writes per map; value; nesting; name | 32; 4,096 bytes; 8; 64 bytes |
| Address, old email address | 320 bytes |
| Contact or device name | 1,024 bytes |
| Letter type, return reason | 64 bytes |
| Letter head | 8 KiB |
| Letter content | 32 MiB |
| Answer token | 64 bytes |
| Invitation answer window | 180 days after `created` |
| CBOR nesting | 32 |
| Handshake frame; later frame plaintext | 64 KiB; 33 MiB |
| Batch | 500 items and 4 MiB |
| Ids per `want` | 16 |
| Handshake; idle; session | 10 seconds; 120 seconds; 1 hour |
| Sessions after the handshake | 3 at once |
| Unauthenticated connections | 8 at once, 2 per remote address |
| Incoming connections | 20 per minute, 5 per minute per remote address |
| Cloud segment, snapshot part | 4 MiB of items |
| Cloud segments before compaction | 256 |

## 11. Conformance vectors

[testvectors/sync](testvectors/sync) is written by the reference implementation (in `go/`: `go run ./cmd/dearpost-sync-vectors gen`). Every case carries hand-written expectations (`must`) that the generator checks, so the recorded outputs are checked by people, not only by the reference implementation.

| File | An implementation must |
|---|---|
| `merge.json` | decode `a` and `b`, join them, encode the result to exactly `merged`, and derive `view` with the `hidden` letters held. |
| `scenarios.json` | replay the steps on fresh devices (operations of section 6.6, `sync` = join another device's state and hold, only the items of `kinds` when given, `deliver` = the delivery hour; a step with `office` runs at `now_ms` = min(`office`, `now` + 24 hours)); at every `expect` step the device's encoded state and view must equal the recorded ones. In cases marked `converge`, every device ends with the same state. |
| `decoding.json` | accept exactly the inputs marked valid, as a whole state or as one item. |
| `transport.json` | derive every output from the inputs above it: the keys of section 4.1, the service name, the cloud copy's names, and one handshake with fixed randomness. `sig2` and `sig3` are given, because hybrid signatures are randomized: verify them, then use them. |

The cases cover every join, every rule of section 7, every disagreement between the earlier Apple and Android designs, the failing scenarios their reviews found, and the failing seeds of Android's `ContactSyncFuzzTest` (`android-fuzz-*`). A view is compared as JSON: fingerprints and ids in lowercase hex, keys as `{fingerprint: status}`.

To check another implementation, write its outputs as `results.json` (format in `go/cmd/dearpost-sync-vectors/main.go`) and run, in `go/`, `go run ./cmd/dearpost-sync-vectors check results.json`. The file is read strictly: an unknown or missing field fails the check. A client checks `transport.json` in its own tests. `go run ./cmd/dearpost-sync-vectors self` checks the reference implementation against the files.

## 12. Rationale

**Facts and a derived view.** Both earlier designs synchronised a contact as a row with the current key, a pending key, refusals and marks, and merged two rows with rules. Each rule was right for the cases it was written for; together they could keep a mark that nothing caused any more, or bring back a key one device had settled, depending on which device merged first. Here the devices exchange only facts that hold on their own (this key was seen at that time; the owner refused it then), every fact has a lattice join, and the current key and warnings are recomputed from all facts. Convergence then follows from the joins, and the safety invariants are properties of one function of the state.

**Milliseconds and one clock.** Both clients used seconds and kept a decision time per field. One hybrid logical clock per device in milliseconds orders every decision, also names and device names, with fewer ties.

**Every decision has a stamp.** Both clients also carried decisions without a time, from rows made before decision times, and merged them with special rules. No client has shipped, so there are no such rows to carry: every decision is one stamp and one value.

**In-person comparison.** The earlier Android merge let a scan win with exceptions about who decided later and what moved on; the earlier Apple merge kept "confirmed" keys and lists of keys moved away from. Randomised tests of the Android merge still found runs that lost the scanned key when another device, unaware of the scan, refused it, often with skewed clocks. Here a decision against a key records the comparison it overrules (`overruled`), so only a decision that saw the comparison can undo it. That is a fact, not a time comparison, so clock skew cannot change the outcome. A compared key is also current before any key vouched only by an invitation link or an answer: anyone who can send as the address can forge those, nobody can forge what the owner saw on the person's phone.

**Rule S.** A comparison is the strongest evidence the owner can give, and it is given after looking at the person's phone, so everything before it is decided as the devices showed it at that moment: keys the owner trusted retire with their letters, other earlier keys are refused, and no warning about them returns from a device that synchronises later.

**Refusals are never dropped.** Android kept the 8 latest refusals and Apple one refused key plus a list. A dropped refusal lets the refused key come back on the next merge. Here every refusal is a verdict in its key entry, and section 6.4 bounds how many keys a stranger can add.

**Blocks.** A block is kept apart from the relation, as the latest block and the latest block the owner lifted after seeing it. A block therefore holds against every decision that did not see it, also one stamped later by a device whose clock ran ahead, and an invitation answer, which never sees anything, cannot lift it.

**Retired keys and new letters.** A retired key's letters from before stay trusted, but a letter it signs after the owner moved away from it goes to Requests with a warning: an earlier key may be a lost or stolen phone.

**Sections are derived.** Both clients stored a letter's section. A stored section can disagree with the contact after a merge (a letter in the Mailbox from a key since refused). Here the section is recomputed.

**Delivery hour across devices.** A letter fetched by one device must not show on another before that device's own delivery hour, and neither may what it caused (a new key's warning, an invitation answer). The facts carry the envelope id that caused them, so the receiving device holds them without any extra field and without telling anything to a post office. The owner's own actions are not letters and show at once.

**Store versions.** Android first stamped item versions with the device clock; a clock fixed after running ahead could hide later changes from a peer's cursor, or resend everything every session. A persisted high-water mark and new versions only for changed values fix both.

**The owner's record is not synchronised.** Every device fetches the owner's address record from the post office, which it needs anyway to send letters, so revocations and new devices need no second path.

**Cloud copy.** Apple wrote one CloudKit record per item and resolved concurrent saves with the provider's change tags; Android wrote per-device signed segments and snapshots in Google Drive. Per-device files need no locking on any provider, show the provider less (not which item changed when, so not when a given letter was opened), and the signatures keep a revoked device from changing anything although it still knows the key. Both platforms use the same format, so one implementation serves both.

**Local network.** The handshake is Android's `lan-v2` with new labels, without nonces (the ephemeral key and the encapsulation are fresh in every session), and with `P2` and `P3` sent as the bytes that are signed: Apple's `lan-v1` hashed raw concatenations and used day-based service names. Only Wi-Fi: a wired Ethernet interface on a computer is also a local network and may be added later without a format change.

**Bad items are skipped.** A batch that ended the session at a malformed item would stop synchronisation with that device for good, because the next session sends the same item again. Skipping it loses only that item, and the local report makes the bug visible.

**Schedule.** Android did not synchronise settings. The delivery hour is the person's choice, not a device's; with different hours on two devices a letter would show at different times on each.

**A comparison and the key trusted on first use.** Comparing a key in person decides about every key the comparing device shows (section 6.6): the current key, also one trusted on first use, is retired, so its earlier letters stay in the Mailbox and only what it signs afterwards goes to Requests; a waiting key is refused. A key that only another device showed has no decision when the comparison reaches it, so Rule S refuses it, and its earlier letters move from the Mailbox to Requests with a warning. In the first case a forged key trusted on first use keeps its earlier letters in the Mailbox; key transparency ([PROTOCOL.md section 16](PROTOCOL.md#16-key-transparency)) closes the first-letter gap that makes this possible.

**Invitation window on the clock.** The 180 days are measured on stamps, which follow the post office's time within minutes (section 5.1).

## 13. Open items and future work

- Moves ([PROTOCOL.md section 6.8](PROTOCOL.md#68-moving-to-another-post-office)): how a contact's facts follow the person to a new address on every device.
- Wired Ethernet on computers (section 4.3).
- Integer map keys to save space, together with PROTOCOL.md.
- Future: pad cloud files to fixed sizes, so the storage provider does not see letter sizes.
- Future: delete the cloud files of revoked devices.
- Future: a shorter interval to devices already found after a local change.
- Future: compaction by size as well as by count.
- Future: limits for strangers that do not depend on the remote address.
- Future: a tag in `m1` keyed with `L`, so that a responder drops strangers before the key encapsulation and they cannot use up its connection slots.
- Future: stamps reach `MaxStamp` in 2100; a later state version must widen them before then.
- Future: a key's first sight counted from when its letter first showed, not from when it was fetched.
- Future: the delivery hour's `at` is a minute of local time, so devices in different time zones deliver at different moments.
- Future: a restored device announces at its first delivery hour only the letters the owner has not opened.
- Future: Android before API 34 cannot tie a DNS-SD registration to the Wi-Fi network; there the system chooses where to advertise, and the filter of section 4.3 still applies.
- Future: synchronise before an in-person comparison where possible, so that a key only another device showed is retired like on that device, not refused, and an honest person's earlier letters stay in the Mailbox.
