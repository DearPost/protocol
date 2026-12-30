# DearPost Device Sync

**Version:** 0.1 (draft), companion to [PROTOCOL.md](PROTOCOL.md) v0.1
**Status:** Work in progress. Breaking changes are expected until 1.0.

A person's devices pass letters, contacts and decisions to each other without the post office. This document specifies what they share, how two versions of it merge, how a device derives what it shows, and the two ways the devices talk: directly on the local network, and through an end-to-end encrypted copy in the person's own cloud storage.

It is written for implementers of DearPost clients. Every client follows it, so an iPhone and an Android tablet of one person synchronise directly, and every device of a person reaches the same state whatever the order in which changes arrive.

- Reference implementation of the state, the merge and the view: [go/devicesync](go/devicesync) (no I/O).
- Conformance vectors: [testvectors/sync](testvectors/sync), checked with `go run ./cmd/dearpost-sync-vectors` (section 11).

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

## Contents

1. [Scope](#1-scope)
2. [Terms](#2-terms)
3. [Overview](#3-overview)
4. [Transport](#4-transport)
   - 4.1. [Keys](#41-keys)
   - 4.2. [Discovery on the local network](#42-discovery-on-the-local-network)
   - 4.3. [Where and when a device listens](#43-where-and-when-a-device-listens)
   - 4.4. [Handshake](#44-handshake)
   - 4.5. [Session](#45-session)
   - 4.6. [Store versions and cursors](#46-store-versions-and-cursors)
   - 4.7. [Cloud copy](#47-cloud-copy)
   - 4.8. [Adding a computer](#48-adding-a-computer)
5. [Clocks and registers](#5-clocks-and-registers)
   - 5.1. [Hybrid logical clock](#51-hybrid-logical-clock)
   - 5.2. [Last-writer-wins register](#52-last-writer-wins-register)
   - 5.3. [Decisions](#53-decisions)
   - 5.4. [Other joins](#54-other-joins)
6. [Data model and operations](#6-data-model-and-operations)
   - 6.1. [Letters](#61-letters)
   - 6.2. [Contacts](#62-contacts)
   - 6.3. [Key entries](#63-key-entries)
   - 6.4. [Recording keys](#64-recording-keys)
   - 6.5. [Invitations](#65-invitations)
   - 6.6. [Operations](#66-operations)
   - 6.7. [Devices and settings](#67-devices-and-settings)
   - 6.8. [A contact who changes the address](#68-a-contact-who-changes-the-address)
   - 6.9. [The owner changes the address](#69-the-owner-changes-the-address)
7. [View](#7-view)
   - 7.1. [Delivery hour](#71-delivery-hour)
   - 7.2. [Contact view](#72-contact-view)
   - 7.3. [Letters](#73-letters)
   - 7.4. [Safety invariants](#74-safety-invariants)
8. [Encoding](#8-encoding)
   - 8.1. [State and items](#81-state-and-items)
   - 8.2. [Fields of later versions](#82-fields-of-later-versions)
9. [Versions and compatibility](#9-versions-and-compatibility)
10. [Bounds](#10-bounds)
11. [Conformance vectors](#11-conformance-vectors)
12. [Rationale](#12-rationale)
13. [Open items and future work](#13-open-items-and-future-work)

## 1. Scope

Synchronised between the owner's devices:

- **Letters** the owner received, letters of the owner that came back (Returned), old email, and the owner's marks on them: opened, deleted.
- **Contacts**: the owner's relation to each address (contact, declined, blocked), the name the owner gave or the contact took from a letter, every identity key seen for the address and the owner's decision about it, when the person was last found there, and the token for the owner's first letter to a person who invited them.
- **The owner's invitations** and the first answer to each.
- **Device names**, the **delivery hour** and the **owner's own name** for the address, which the owner's letters carry ([PROTOCOL.md section 7.1.1](PROTOCOL.md#711-the-writers-name)).
- **The owner's own addresses**, once the owner changed the address.

Not synchronised:

- Drafts.
- Letters in transit (the sender's copy "in transit" stays on the device that sent it).
- Prekeys and their private parts.
- Device keys.
- The identity key and the recovery root (they travel through the platform keychain, [PROTOCOL.md section 6.1](PROTOCOL.md#61-identity-key), or reach a computer once, as section 4.8 says).
- Push tokens.
- Anything a device can fetch again from a post office (address records, the owner's own included, and lookup results).

The order in which a post office hands out prekeys ([PROTOCOL.md section 9.4](PROTOCOL.md#94-claim-prekeys)) is a matter between a device and its post office and is not part of synchronisation.

A post office takes no part in anything this document specifies and never stores anything for it ([PROTOCOL.md section 8.5](PROTOCOL.md#85-between-the-owners-devices)).

## 2. Terms

| Term | Meaning |
|---|---|
| Own device | A device in the owner's address record that is active (`active_from` has passed) and not revoked. |
| State | Everything one device synchronises: a set of items. |
| Item | One letter, contact, invitation, device, address of the owner, or the settings: `kind`, `id` and `value`. |
| Stamp | A time on the devices' hybrid logical clock, in milliseconds since 1970-01-01T00:00:00Z (section 5.1). |
| Join | The merge of two states. It is commutative, associative and idempotent. |
| Contact | One person: all addresses that belong together by section 6.8. A contact item holds the facts of one address. |
| View | What a device shows and acts on, derived from its state (section 7). Never stored, never synchronised. |
| Delivery hour | When letters show: on the hour through the day, twice a day, or once a day, at times the owner chose (section 6.7). Letters are fetched at once and quietly, and shown only then. |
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
4. That device holds whatever a letter caused until its own delivery hour, or until another own device shows the letter (section 7.1), and derives its view.

## 4. Transport

### 4.1. Keys

Each person's devices share a 32-byte **recovery root** ([PROTOCOL.md section 6.1](PROTOCOL.md#61-identity-key)), kept in the platform's end-to-end encrypted keychain next to the identity key (iCloud Keychain, Block Store). A device on a platform without such a keychain (Windows, Linux) keeps it sealed by a key of the computer's TPM or by the data protection of the operating system, and gets it from another device of the person (section 4.8) or from the recovery code. From it:

```
L = HKDF-SHA256(ikm = recovery root, salt = "DearPost-v0.1:recovery-root", info = "local-network", 32 bytes)
C = HKDF-SHA256(ikm = recovery root, salt = "DearPost-v0.1:recovery-root", info = "cloud-copy", 32 bytes)
```

`L` is the local network key, `C` the cloud key. They do not change when a device is revoked: changing them means a new recovery root, which is a new identity. A revoked device that kept them can still read the cloud copy and open handshake boxes. It cannot take part: section 4.4 stops its handshakes and section 4.7 ignores its files, because both check its certificate against the owner's current address record.

Notation in this section:

- `||` concatenates byte strings.
- `sha(x)` is SHA-256.
- `HKDF(ikm, salt, info)` is HKDF-SHA256 with 32 bytes of output and the ASCII bytes of `info`.
- `AEAD(k, n, aad, p)` is AES-256-GCM with the 12-byte nonce `nonce(n)` = 4 zero bytes followed by `n` as a 64-bit big-endian integer.
- `sign_D(m)` is the hybrid signature of the raw message `m` by the sending device's device key ([PROTOCOL.md section 3.1](PROTOCOL.md#31-algorithms)).
- `cbor(x)` is deterministic CBOR.

### 4.2. Discovery on the local network

- DNS-SD on the local link, service type `_dearpost._tcp`, no TXT record.
- `D = HKDF(ikm = L, salt = empty, info = "DearPost-sync-v3 discovery")`.
- **Service name:** `"dp" || hex(r) || hex(t)`. `r` is 6 random bytes, chosen anew every time the app comes to the foreground, and again whenever the name is taken on the network (a device never keeps a name the system renamed). `t` is the first 6 bytes of `HMAC-SHA256(D, "DearPost-sync-v3 service" || r)`. Hex is lowercase; a name has 26 characters.
  - To anyone without `L` a name is random and does not link a device across runs. A device recognises the names of its other devices by checking the tag in constant time, and ignores every other name and its own.
  - The SRV record names the host by the name the operating system gives the device on the local network (on Apple devices often the device's name); an app cannot change it.
- **Who connects.** Of two own devices, the one whose own service name sorts first in byte order connects at once. The other connects after 15 seconds unless an own device has connected to it meanwhile, so a lost announcement does not stop synchronisation. A device does not connect to the same name again within 120 seconds.
- **Who takes part.** A device takes part only while it has an address, its own certificate is active, and its own address record does not revoke it. The platform's local network permission is required where the platform has one (iOS, macOS, Android 17 and later).

### 4.3. Where and when a device listens

- A device advertises and accepts connections **only while its address record lists another own device** (or to add a computer, section 4.8), and **only on its Wi-Fi and wired Ethernet interfaces**: the listener is bound to those interfaces, never to every interface. Without either it neither advertises nor listens. A device on both at once uses one service name on both.
- **Never** on a VPN or another tunnel, on mobile data, or on a virtual interface or bridge of a virtual machine or container, as far as the platform can tell them from Ethernet. Those often have private addresses, so the address filter below does not catch them.
- **Port.** A random TCP port, chosen anew with every `r`, so on a public network (a café) the name and the port change each time the app comes to the foreground. A device whose firewall rule has to name its ports (an app package on Windows) chooses at random from **61440 to 61503** instead, also anew with every `r`. If the port is taken it tries the others in random order; if all are, it does not listen and only connects.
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
- **Certificate acceptance.** A device accepts the other side's certificate only if:
  - the very same certificate (byte-equal encoding) is listed in its own address record;
  - that device is not revoked there;
  - the certificate verifies under the record's identity key and is active;
  - it is not the receiving device's own.

  If the certificate is unknown, the device MAY first fetch its own address record from its post office, at most once every 5 minutes. After the owner changed the address, two devices can hold records of different addresses: section 6.9 says which certificate is accepted then.
- **What this proves.** The keys derive from `ss` and `L`, so both sides hold `L`. The signatures cover the transcript, which binds the fresh key exchange, so both hold a device key of the same address record. A stolen certificate without `L` does not connect, nor does `L` without a device key. Nothing that identifies the person or the device travels in clear.
- **Replay.** The initiator's ephemeral key and the responder's encapsulation are fresh in every session and both are in the signed transcript, so a recorded `m2` or `m3` fails against a new `m1`, and a recorded `m1` yields keys the attacker cannot use. After the handshake, the frame counters of section 4.5 reject a replayed, reordered, changed or dropped frame.
- Both sides wipe `ss` and `k_hs` after the handshake.
- **Versions.** The handshake has version 3; there is no version 1 or 2 to support. A device rejects any other `v` and never falls back to an older version. A later version that changes the handshake raises `v`.

**Strangers on the network.** A connection is unauthenticated until it completes the handshake. A responder:

- holds at most 8 unauthenticated connections at once (2 per remote address);
- requires each to complete the handshake within 10 seconds;
- takes at most 20 connections a minute (5 per remote address).

Authenticated sessions are counted apart (3 at once), so strangers never take their place.

The per-address limits count each remote address on its own. A device with several addresses (IPv4 and IPv6, or IPv6 privacy addresses) therefore gets a budget for each, and a stranger who cycles addresses can use up the 20 a minute. That only delays the owner's devices, which try again (section 4.2).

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

The cloud copy is a flat set of named files in the person's own cloud storage:

- on Apple platforms, a custom zone of the app's CloudKit private database, one record per file with the file name as record name and the file's bytes in one field;
- on Android, Windows and Linux, Google Drive's hidden `appDataFolder`.

Google keeps one `appDataFolder` per Google Cloud project and account, so the Android and desktop clients of one project, signed in to the same Google account, share the copy. A client MUST NOT revoke its Google token when the person turns the copy off or removes the address: the revocation can take the consent of the project's other clients with it. It forgets the token instead.

Devices that keep their copies in different clouds, such as an iPhone and an Android phone, do not share one; they synchronise directly (section 4.2).

- With one device the copy is optional. With several devices it is always on, because the devices pass letters to each other through it. If the person's cloud storage is off, the app says that letters between devices will only pass directly, when the devices are near each other.
- When the person turns the copy off on their only device, the device deletes every file of the copy.

#### Keys and names

```
S = HKDF(ikm = C, salt = empty, info = "DearPost-cloud-v1 seal")
N = HKDF(ikm = C, salt = empty, info = "DearPost-cloud-v1 names")
h(label, data) = first 16 bytes of HMAC-SHA256(N, label || 0x00 || data), in lowercase hex
```

| File | Name | Holds |
|---|---|---|
| Pointer | `<space>.p` | `{"v": 1, "address": tstr, "changed": uint}`: the owner's address, so a device that has only the recovery code finds it, and when the owner took it (section 6.9). |
| Segment | `<space>.s.<tag>.<seq>` | Items one device wrote, after its previous segment. |
| Snapshot part | `<space>.n.<tag>.<seq>.<part>.<count>` | Part `part` of `count` of every item one device held when it had written segment `seq`. |
| Content | `<space>.c.<h("content", envelope id)>` | `{"v": 1, "content": letter-content}` of one letter. |

`space = h("space", empty)`, `tag = h("device", device id)`, `seq` is 16 lowercase hex digits, `part` and `count` 4 each. The space keeps one identity's files apart from another identity's on the same cloud account.

#### File format

`"DPC1" || nonce (12 random bytes) || AES-256-GCM(S, nonce, cbor(object), aad = "DPC1" || UTF-8 file name)`, so a file cannot be passed off under another name.

Segments and snapshot parts are signed by the writing device:

```
file    = { "body": bstr, "sig": hybrid-signature }
body    = cbor({ "v": 1, "items": [* item] })
sig     = sign_D("DearPost-cloud-v1 file" || 0x00 || UTF-8 file name || 0x00 || sha(body))
```

The file name says which device wrote the file and which segment or part it is, and both the encryption and the signature cover the name.

#### Duplicate names

Google Drive allows several files with one name. A writer lists a name before it creates a file and does not create one that exists; a reader applies every file with a name it reads.

#### Writing

A device writes only its own segments and snapshots, so devices never overwrite each other and the copy needs no locking.

- A device keeps `seq` (its last segment) and `written` (the highest store version it has put in a segment), both persisted.
- A device never reuses a segment `seq` whose file exists: it persists the new `seq` before it uploads the segment, and if a file with that name exists already, it takes the next `seq`. If the upload did not finish (an error, or the app was stopped), no file has that name, and the device writes its next segment under the same `seq`: a `seq` it skipped would stop every reader (below).
- After changes, and when the app goes to the background, it uploads the content file of every letter it is about to write and that is not in the copy yet, then writes segment `seq + 1` with its items of version above `written`, at most 4 MiB of items per segment, and then advances `written`. A segment never refers to content that is not uploaded.
- A device that lost its state continues after the highest `seq` of its own tag it finds in the copy.

#### Reading

For every own device in its current address record other than itself, a device computes the tag, lists that tag's files, and keeps a cursor: the highest `seq` it has applied.

- If that device's newest complete snapshot (all `count` parts present) has a `seq` above the cursor, the reader applies the snapshot, then every segment above the snapshot's `seq`, in order; otherwise every segment above the cursor.
- It applies a file only if the signature verifies with the device key of that tag's certificate in the reader's current record, and the device is active and not revoked. A gap in `seq` that no snapshot covers stops the reader at the gap until the missing file appears.
- Items are joined as in a session (section 4.5: an item that does not decode is skipped) and held as in section 7.1. The content of every letter the device holds without content is fetched from its content file and checked against the head's `content`; a content file that is not there yet is tried again at every read.

#### Revoking a device

Before a device revokes another own device ([PROTOCOL.md section 6.6](PROTOCOL.md#66-revoking-a-device)), it applies every file of that device it can read and writes a segment of its own. After the revocation every device ignores the revoked device's files, so the revoking device's files then carry what only the revoked device had, such as letters it alone fetched.

#### Compaction

When a device has written more than 256 segments since its newest snapshot, it writes a snapshot of its whole store at its current `seq`, in parts of at most 4 MiB, and once every part is up deletes its older snapshots and every segment up to that `seq`. A reader that was behind reads the snapshot and loses nothing. When a letter is deleted, a device that applies the deletion deletes its content file.

#### What the storage provider sees

File names (keyed hashes and counters), sizes, and the times files are written and deleted. It does not see addresses, names, which letter a change concerns, or any content. The key never leaves the keychain.

### 4.8. Adding a computer

A person adds a computer to their address with a phone: the computer shows a QR code, the phone scans it, and the two talk on the local network. "The phone" is any device of the person that is active and not revoked in its own address record and can scan a code; "the computer" is the device being added. [PROTOCOL.md section 6.5](PROTOCOL.md#65-adding-a-device) says what the event means for the address. One code adds one address.

#### The code

The computer makes a device key `K` (a hybrid signing key) and a one-time secret `S` of 32 random bytes, and shows a QR code of

```
https://dearpost.app/computer#<base64url(cbor(computer-code))>

computer-code = {
  "v": 1,
  "key": bstr .size 32,        ; SHA-256(cbor(public key of K))
  "secret": bstr .size 32      ; S
}
```

- Any camera opens the link in the app. The part after `#` never reaches a web server.
- A reader takes the link only with the scheme `https`, the host `dearpost.app` and the path `/computer`, with or without a slash at the end; it ignores a query. It refuses base64url that is padded or not canonical, an encoding that is not deterministic, a fragment longer than 1024 characters, and a missing or wrong field. It ignores fields it does not know, and asks the person to update the app when `v` is higher. An invitation ([PROTOCOL.md section 7.5](PROTOCOL.md#75-invitations)) has another path and other fields, so neither reader takes the other's link.
- A code is valid for 10 minutes and for one phone. It is used once a phone has proved that it knows `S` (step 2 below); a connection that fails before that does not use it up. A session that began in time goes on after the 10 minutes. A code that is used without a setup, or too old, is replaced by a new one with a new `K` and a new `S`.
- `S` is never stored. `K` is stored only with a setup (step 6).
- An app never opens such a link from a letter, and the page at `https://dearpost.app/computer` never asks for or shows what it holds.

#### Finding each other

- `D_a = HKDF(ikm = S, salt = empty, info = "DearPost-add-v1 discovery")`.
- After the scan the phone advertises `_dearpost._tcp` without a TXT record, under the **service name** `"dc" || hex(r) || hex(t)`: `r` is 6 random bytes, chosen anew each time it advertises, and `t` the first 6 bytes of `HMAC-SHA256(D_a, "DearPost-add-v1 service" || r)`. Like a name of section 4.2 it has 26 characters and says nothing to anyone without `S`; the prefix keeps the two apart.
- The computer browses while it shows the code, checks the tag in constant time, and **connects to the phone**. It never listens for this. If several names match, it tries them one after another.
- The phone listens as section 4.3 says, on a random port, also when its record lists no other device, with the limits for strangers of section 4.4. It listens until a computer has completed the handshake, and at most 2 minutes. A connection that fails does not end that.

#### Handshake

Frames, notation and time limits are those of section 4.4; the computer is the initiator.

```
m1 = { "add": 1, "eph": bstr .size 1216 }                  ; computer -> phone, in clear

k_hs = HKDF(ikm = ss || S, salt = sha(m1), info = "DearPost-add-v1 handshake")
P2   = cbor({})
th   = sha(m1 || enc || P2)
m2   = { "enc": bstr .size 1120,
         "box": AEAD(k_hs, 1, aad = sha(m1 || enc), cbor({ "p": P2 })) }

P3   = cbor({ "key": hybrid-public-key, "name": tstr, "platform": tstr })
th3  = sha(th || P3)
m3   = { "box": AEAD(k_hs, 2, aad = th, cbor({ "p": P3, "sig": sign_K("DearPost-add-v1:computer" || th3) })) }

k_c2p = HKDF(ikm = ss || S, salt = th3, info = "DearPost-add-v1 c2p")
k_p2c = HKDF(ikm = ss || S, salt = th3, info = "DearPost-add-v1 p2c")
```

- `add` is the version of this handshake. A phone refuses any other, and a message without `add`, such as an `m1` of section 4.4.
- A box of `m2` that opens shows the computer that the phone saw the code. The phone says nothing about the person yet: `P2` is an empty map, whose fields a reader ignores.
- `key` is the public key of `K`. The phone accepts the computer only if `SHA-256(cbor(key))` is the `key` of the code **and** the signature verifies with it. Otherwise it closes the connection and goes on listening.
- `name` is what the computer calls itself and `platform` is `"windows"`, `"linux"` or `"macos"`. Both are the computer's own claim. A name that breaks the rules of [PROTOCOL.md section 7.1.1](PROTOCOL.md#711-the-writers-name) counts as none, and another platform as unknown.

#### Setup

After the handshake every frame is sealed as in section 4.5, with the key of its direction and a counter from 0. A message with an unknown `t` and unknown fields are ignored.

```
setup  = { "t": "setup",                       ; phone -> computer
           "address": tstr,
           "recovery_root": bstr .size 32,
           "certificate": device-certificate,
           "record": address-record }
stored = { "t": "stored" }                     ; computer -> phone
added  = { "t": "added" }                      ; phone -> computer
```

1. The computer connects and sends `m1`.
2. The phone answers with `m2`, the computer with `m3`. The computer asks the person to go on at the phone.
3. **The phone asks the person**: it names the computer, by its name and platform, and the address that is open, says that the computer will read and write letters as that address, and that this is right only for a computer in front of them that shows the code. Then it asks for the device lock (face, fingerprint or PIN), as before it shows the recovery code. Without both it sends nothing and closes the connection.
4. The phone looks its own address up. It goes on only if it is itself active and not revoked and no rebind is on hold. It makes the **certificate** of the computer: a random `device_id` that never stood for a device of the address, the device key `key`, and `created` and `active_from` both the present time of the post office. It stores the certificate as pending, durably, and sends `setup` with the record it just looked up.
5. The computer checks the setup. All of this holds, or it closes the connection and keeps nothing:
   - `address` is in normal form, and is that of the record and of the certificate; the computer does not have it already.
   - The identity key derived from `recovery_root` ([PROTOCOL.md section 6.1](PROTOCOL.md#61-identity-key)) is the `identity_key` of the record and of the certificate.
   - The certificate has `"v": "0.1"`, the public key of `K` as `device_key`, an `active_from` equal to its `created`, and a signature that verifies.
   - The record verifies ([PROTOCOL.md section 6.4](PROTOCOL.md#64-address-record)), has no rebind that is still on hold at `created`, and holds the `device_id` neither in `devices` or `revoked` nor in a record that a rebind in it replaced.
6. The computer stores the setup and `K` in one durable step, the root and `K` sealed as [PROTOCOL.md section 6.1](PROTOCOL.md#61-identity-key) says, and answers `stored`. It shows the address it is being added to.
7. **Only after `stored`** the phone uploads the next version of the record with the certificate in it, and when the post office has taken it sends `added`. Both close the connection.
8. The computer is added when its **own lookup** shows its certificate in the record, with a valid proof; `added` only tells it to look at once. Then it uploads its prekeys and starts to synchronise.

The phone gives up on a connection without a `stored` 30 seconds after `setup`. The computer gives up 3 minutes after `m3` without a `setup`, and 2 minutes after `stored` without an `added`.

#### When something breaks off

A device that holds the recovery root is either in the address record or on its way into it, or it deletes the root. So the person always sees it.

**The computer**, once it has stored a setup, looks the address up with a request signed by the identity key ([PROTOCOL.md section 9.3](PROTOCOL.md#93-look-up-an-address)): when it gets `added` or the connection ends, after 5 and 15 seconds, after a minute, then every 2 minutes, after a quarter of an hour every 15 minutes, and after a restart. Until it is listed it shows the address with "waiting for your phone", does nothing else for the address, and lets the person start over, which deletes the setup. By what the record shows:

| The record | The computer |
|---|---|
| has a rebind on hold | keeps looking; it changes nothing |
| lists its certificate, `active_from` no later than the setup's | is added |
| lists its `device_id` with its key and `created` and a later `active_from` | waits as a device that added itself |
| does not list it, and 15 minutes have passed since it stored the setup | **adds itself**: the steps of "Coming back with the recovery code" ([PROTOCOL.md section 6.5](PROTOCOL.md#65-adding-a-device)), with the same `device_id`, `device_key` and `created` as in the setup and an `active_from` at least 24 hours ahead |
| revokes its `device_id` | deletes the setup and never adds itself again |
| has another identity key with no rebind on hold, or gives its `device_id` to another device; or the address has moved or is closed | deletes the setup and shows a new code |

A lookup that fails, or whose proof is not valid, changes nothing.

**The phone** keeps the pending certificate for 24 hours from its `created`, also over a restart. A certificate does not name a version of the record, so it stays good when the record has changed:

- After `stored`, the phone uploads as soon as it can. When the post office answers `409 conflict`, it looks its address up again and puts **the same certificate** into the version it finds, with every other certificate and `revoked` as they are there. It never makes a second certificate for one setup.
- If the record lists the computer with a later `active_from`, because it added itself, the phone puts the certificate in place of that one, `stored` or not. The person has confirmed this very key, and this is the confirmation of [PROTOCOL.md section 6.5](PROTOCOL.md#65-adding-a-device), step 2.
- Without `stored` the phone uploads nothing else. It says that the computer did not answer and that a computer that did get the address will appear among the devices.
- While a rebind is on hold it uploads nothing.
- It drops the certificate when the record lists or revokes the computer or has another identity key with no rebind on hold, or when the address has moved or the phone itself is no longer active, and tells the person when the computer was not added.

| It breaks off | What is left | How it ends |
|---|---|---|
| before `setup` | nothing | the person scans a new code |
| `setup` lost, or refused by the computer | a pending certificate on the phone | the phone drops it after 24 hours; no device was added |
| after the computer stored, before the phone gets `stored` | the setup on the computer | the computer adds itself after 15 minutes, the phone confirms it at its next lookup |
| after `stored`, before the upload | the setup on the computer, the certificate on the phone | the phone uploads when it can; otherwise as above |
| after the upload, before `added` | everything | the computer finds its certificate |
| the phone and the computer upload at once | one upload gets `409 conflict` | whoever gets it looks again and follows the rules above |

## 5. Clocks and registers

### 5.1. Hybrid logical clock

Each device keeps a persisted clock value `h`.
- To write a fact it takes the stamp `h = min(max(h + 1, now_ms), MaxStamp)`. `now_ms` = min(the device's clock corrected by its offset to its post office's time, the device's own clock + 24 hours).
  - Every response of the post office carries its time ([PROTOCOL.md section 9.2](PROTOCOL.md#92-authentication)), and it rejects requests more than 5 minutes off, so the stamps of the owner's devices are within minutes of each other.
  - The 24 hours keep a post office whose time is wrong, for example after 2100, from pushing the stamps to `MaxStamp`: there a later decision would tie with an earlier one and could no longer change it, and one synchronisation would carry that to every device.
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
| Latest time (`found`, `person`, `overruled`, `invite`, `blocked`, `unblocked`, `taken`; `contradicted` by its stamp, section 6.3) | maximum |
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
           ? "opened": true, ? "shown": true, ? "revoked_device": true, ? "earlier_copy": true, ? "may_have_arrived": true, * ext }

letter-head = {
  "type": tstr,                  ; "letter", "old-email", "returned"; other types are kept and not shown
  "content": bstr .size 32,      ; sha(cbor(letter-content))
  "size": uint,                  ; length of cbor(letter-content)
  "from": tstr,                  ; the sender: "letter": the normalised address of its sender certificate; "returned": the owner
  "to": tstr,                    ; the recipient ("returned": the person it was for)
  "written": uint,               ; Unix seconds, as the sender wrote it
  ? "sender": fingerprint,       ; "letter": the identity fingerprint that signed it; absent if the letter is forged
  ? "name": tstr,                ; "letter": the writer's name it carried, if valid (PROTOCOL.md 7.1.1)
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
  ? "unreadable_photos": uint,   ; photos left out on arrival because they were not valid images
  ? "format": bstr               ; the letter's "format", its encoding byte for byte as the letter carries it (PROTOCOL.md 7.1.2)
}
```

- The head holds what never changes about a letter. It is written by the device that first stores the letter, with `received`, the stamp at which it did. `head` and `received` come together.
- A letter of type `letter` whose `from` is not the address of its sender certificate is discarded on opening ([PROTOCOL.md section 7.3](PROTOCOL.md#73-opening)), so `from` of such a head is always a normalised address; a decoder rejects any other.
- The content travels apart from the item (section 4.5, section 4.7) and is taken only if it matches the head's `content`. A device that serves a content it rebuilt from its own storage must produce the same bytes, so `cbor(letter-content)` has one form: deterministic CBOR (PROTOCOL.md section 3.2); `subject` and `raw` only when the letter has them, `unreadable_photos` only when it is above 0, `format` only when the letter has it, and each photo with exactly `media_type` and `data`. A device that cannot rebuild the bytes of the head does not serve the content.
- `format` holds the encoding of the item `format` of the letter ([PROTOCOL.md section 7.1.2](PROTOCOL.md#712-formatting)), byte for byte as the letter's bytes carry it, whatever it holds: spans a reader ignores, and a value that is not an array, stay in it. So every device that opens the envelope writes the same content, and each device derives the spans it shows from it as PROTOCOL.md section 7.1.2 says, like the device that opened the envelope; a `format` whose bytes are not a CBOR item shows no formatting. It is a byte string, so that nothing a writer put there keeps a device from taking the content. A returned letter carries the `format` its sender sealed.
- `name` is the writer's name of a letter of type `letter` ([PROTOCOL.md section 7.1.1](PROTOCOL.md#711-the-writers-name)). The device that stores the letter writes it only if it is valid, so every device writes the same head. It shows next to the address of a writer who is not a contact, and a contact may take it (section 6.2). A device of an earlier version writes the head without it; where the two heads meet, the one without the name is the smaller and holds (section 5.4), and the letter shows without the name.
- **Forged letters.** A device that opens a letter of type `letter` and finds it forged ([PROTOCOL.md section 13.2](PROTOCOL.md#132-first-letters): the post offices' acceptances name another sender than the one who signed it, and the signer did not change the address; or, from a sender of whom it trusts no key, the letter is signed by an identity key that the sender's verified record does not name, neither as its key nor, during a rebind hold, as the previous one) writes its head without `sender`, and otherwise as for any letter. A forged letter vouches for nobody and is tied to no key: it writes no `mail` and no claim (section 6.6), and causes no check of where a contact is (section 6.8). Every device shows a head of type `letter` without `sender` as forged: in Requests, with the warning, without photos and without the writer's name, and the app offers only Delete for it (section 7.3). Should two devices disagree, the head without `sender` has one entry less, so its encoding is the smaller and holds (section 5.4): the letter is forged on every device. The device that opened it may still file it with the contact of its address and follow that contact when they change the address (section 6.8); the head stays as written.
- `shown`: a device of the owner showed the letter, at its delivery hour or at once by section 6.7 step 7, so every other one shows it at once (section 7.1). A device of an earlier version does not know it, and it is not a register, so that device cannot read it (section 8.2): it does not decode a letter item that carries it and skips the whole item (section 4.5). Every later version of the item carries the mark, so that device gets neither the letter nor any later change to it through sync. If it fetched the envelope itself, it shows the letter at its own delivery hour and does not learn that the letter was opened or deleted elsewhere. Updated, it does not get the skipped item again until the item changes on another device or that device writes a snapshot (section 4.7).
- `revoked_device`: the device that opened the envelope found the signing device revoked in the sender's record. `earlier_copy`: a returned letter of which an earlier copy may have reached a key the owner replaced. `may_have_arrived`: a returned letter whose upload got no answer, so it may have reached the person after all.
- **The same letter in two envelopes.** A letter that its writer sealed anew names the envelopes left behind in `earlier` ([PROTOCOL.md section 7.1.3](PROTOCOL.md#713-earlier-envelopes)), and two devices of the owner may have opened different ones. Only the first is to stay:
  - A device checks against the envelopes it has seen only a letter it opens from the post office, never one that comes from an own device. A letter from an own device is taken as this section says, whatever it names.
  - "Seen" includes every letter the device has, or had and deleted, wherever it came from.
  - A device that opens the second from the post office while it has, or had and deleted, the first discards the second and writes the item of the second as `{ "deleted": true }`. A device that already shows the second deletes it by that, and keeps the first, which it gets like any letter.
  - No device ever writes the first as deleted because of a second. Two devices that each did so for the other's letter would lose both.
  - Until the devices have synchronised, one of them may show both.
- The envelope's `seen_heads` ([PROTOCOL.md section 16.10](PROTOCOL.md#1610-gossip-in-letters)) are not synchronised. Only the device that opened the envelope processes them, and only once the letter may show on it (after its delivery hour), never for a letter a block keeps from showing (section 7.3), and only after verifying each head's signature with that post office's domain key, before any comparison or alarm.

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

- `id` is the address in normalised form ([PROTOCOL.md section 4.1](PROTOCOL.md#41-syntax)). The item holds the facts of this address alone, also when the person has others: the view puts the addresses of one person together (section 6.8).
- `relation` is the owner's decision: `contact` (accepted) or `declined`.
- `name` is the name the contact shows: the one the owner gave, or the writer's name of a letter of theirs, which the contact takes once, while it shows no name (section 6.6, [PROTOCOL.md section 7.1.1](PROTOCOL.md#711-the-writers-name)). After that only the owner changes it: a later letter with another name changes nothing.
- **Blocks.**
  - Blocking writes `blocked = t` at each address of the person that is not blocked yet, so blocking again never moves a block later. An address is **blocked** while it has `blocked` and either no `unblocked` or `blocked` later than `unblocked`.
  - Unblocking, and accepting a blocked person, write `unblocked` = the `blocked` the device holds: the block the owner saw. A block therefore holds against every decision that did not see it, whatever the clocks say, and a later block is a new block. Declining does not unblock.
  - A block is about what comes after it. The person's letters received before the block stay where they were, in the Mailbox or in Old Email; the block deletes their letters in Requests, and nothing received later shows (sections 6.6 and 7.3). The owner can also block a person and delete all their letters.
  - Unblocking lifts the block and nothing else. `relation` stays as it was: a contact is a contact again, a declined person is still declined, and what came during the block shows by the usual rules.
- When an address becomes blocked or stops being blocked on a device, that device brings the post office's block list in line ([PROTOCOL.md section 9.8](PROTOCOL.md#98-block-and-report)); the calls are idempotent.
- `answer_token` is the token of the person's own invitation, sent with the owner's first letter to them; an empty value means it was used.

### 6.3. Key entries

Each identity key seen for an address has an entry, by its fingerprint. No key bytes are synchronised: a device that needs a key fetches the person's address record and checks it against the fingerprint.

```
key-entry = {
  ? "mail": [stamp, envelope-id],  ; the first letter signed with this key: when it was stored, and which
  ? "look": stamp,                 ; the first lookup of the address that the owner started and that returned it
  ? "found": stamp,                ; the latest time a check found the person at this address under it (section 6.8)
  ? "person": stamp,               ; the latest comparison of it by the code (the QR code, the safety code)
  ? "overruled": stamp,            ; the latest comparison by the code that the owner overruled after seeing it
  ? "invite": stamp,               ; the latest invitation link the owner opened that names it
  ? "contradicted": lww<true>,     ; the latest code or link the owner opened that named another key for this address while a lookup returned this one
  ? "verdict": decision,           ; the owner's decision: "accept", "retire", "refuse"
  * ext
}
```

A key entry has these properties, and the joins of section 5.4 keep them:

- Every entry has `mail`, `look` or `verdict`.
- `found` and `contradicted` come only with `look` and are never earlier than it.
- `person` and `invite` come only with a verdict.
- `overruled` comes only with `person` and is never later than it.

Only a lookup the owner started (writing to the address, adding it as a contact) writes `look`. A fetch of the sender's record to open or check a letter writes nothing: it would show the letter's key on the other devices before their delivery hour (section 7.1). The check that finds where a contact is now writes `look` and `found`, at the time section 6.8 says.

`contradicted` is written with the lookup that a code or a link starts, when the lookup returns another key than the one they name (section 6.6); while it is later than the owner's decisions about the key, the key is doubted (section 7.2). Devices of earlier versions do not know it, so it is a register, as section 8.2 requires: `[stamp, true]`, never written with another value. Its stamp is its time, and the register's join, the later stamp wins, keeps the latest. Such a device keeps it as a field it does not know and passes it on, and it does not doubt the key until it is updated.

### 6.4. Recording keys

A device records a key that has no entry yet from a letter or a lookup only while the contact has fewer than 8 entries without a verdict, `person` or `invite`. A stranger who signs letters with ever new keys therefore cannot grow a contact; decisions of the owner add entries only one at a time. Nor does a device record one key from letters and lookups at more than 32 addresses: someone who writes from ever new addresses does not grow a contact either. A letter from one address more goes to Requests with a warning, or is hidden if the person is blocked.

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

A contact can have several addresses (section 6.8). The second column of the table says at which of them the facts are written:

- **own**: the address the letter, lookup, code or link names;
- **every**: every address the contact has in the device's view;
- **home**: the first one of section 6.8.

With one address all of these are the same.

| Operation | Address | Writes |
|---|---|---|
| Letter fetched from the post office | own | the letter's `head` and `received = t`; for type `letter` with a sender: the key's `mail = [t, id]` (section 6.4), and a claim if it answers an invitation (section 6.5) |
| A lookup the owner started returns a key | own | `look = t` (sections 6.3, 6.4) |
| The lookup that a code or a link starts returns another key K than they name (below) | own | K: `look = t`, `contradicted = [t, true]` (section 6.4 bounds it like a lookup) |
| A check finds a contact at an address | own | the current key: `look = t`, `found = t` (section 6.8) |
| Owner trusts key K | every | K: `verdict = accept@t`; every other visible key: if current, `retire@t`, if pending, `refuse@t`, each with *against* (below) |
| Owner keeps the current key | every | the same, for the current key |
| Owner refuses key K | every | K: `refuse@t` with *against* |
| Owner compares key K by the code: opens an invitation link with the QR mark, or compares the safety code (below) | every | as trusting K; and only at the own address K: `person = t`; for a link, also `answer_token = [t, token]` there. Then, unless the contact is blocked or already a contact, the app also makes them one, as "Owner accepts" |
| Owner opens an invitation link without the QR mark naming key K (below) | own | K: `invite = t`, and `accept@t` if K has no verdict at any address of the contact or the verdict is `accept`; `answer_token = [t, token]`. Then, unless the contact is blocked or already a contact, the app also makes them one, as "Owner accepts" |
| Owner's first letter to the person leaves | home | `answer_token = [t, empty]`. For this and every later letter, unless the contact is blocked or already a contact, the app also makes them one, as "Owner accepts": a person one writes to is a contact, so the answer comes to the Mailbox |
| Owner accepts a person | home | `relation = contact@t`; and lifts the person's blocks (below) |
| Owner declines a request | home | `relation = declined@t`; and deletes the person's letters in Requests (below). It lifts no block |
| Owner blocks a person | every | `blocked = t` at each address the device does not hold as blocked; and deletes the person's letters in Requests (below) |
| Owner blocks a person and deletes their letters | every | as "Owner blocks", and deletes every letter of the person (below) |
| Owner unblocks a person | | lifts the person's blocks (below); `relation` stays as it is |
| Owner says an address is not the contact's | own, every | at that address: every key seen there or with a status at the contact, `refuse@t` with *against*; if it has a name or a relation, `name = [t, ""]` and `declined@t`. At every other address of the contact: the current key's `accept` as the contact has it, or `accept@t` if it has none, so they stay one contact; at the first of them, the name and the relation the contact shows, at `t` (section 6.8) |
| Owner renames a contact or a device | home | `name = [t, text]` |
| A contact takes the writer's name | home | `name = [t, text]` from the `name` of a letter's head, only while the contact shows no name, and only from a letter the device shows in the Mailbox (section 7.3). The device does it when such a letter shows (section 7.1), and when the owner accepts a person, with the latest letter of theirs that carries a name |
| Owner sets their own name | | `name = [t, text]` in the settings, prepared as [PROTOCOL.md section 7.1.1](PROTOCOL.md#711-the-writers-name) says, or `[t, ""]` for none (section 6.7) |
| Owner makes an invitation | | `created = t`, `old_email` if sent to an old email address |
| Owner opens or deletes a letter | | `opened`, or the deletion; deleting a letter decides nothing about its sender or its key |
| A delivery hour shows letters the device held | | `shown` on each of them (section 7.1) |
| Owner chooses the delivery hour | | `schedule = [t, schedule]` (section 6.7) |
| The owner's address changed from A to B, on this device or as its post office says | | the address items of A, empty, and of B, `taken = t` (section 6.9) |

*Against* a key: a decision against key K (retire or refuse) also writes `person = p` and `overruled = p`, where `p` is the latest comparison of K by the code the device holds, if any. The owner saw that comparison when deciding against K, so the decision overrules it; a comparison the device had not seen stays in force (section 7.2).

*A code or a link.* A safety code and an invitation link name an address and a key, and anyone can make one that names their own address with another person's key. So the device first looks the address up. Only if the lookup returns the key named does it write the comparison or the link, after the lookup's `look`. If it returns another key K, the device writes that lookup with `contradicted = [t, true]` on K, and nothing of the code or link: no comparison, no `invite`, no `answer_token`, and the app does not make the person a contact. K is then doubted (section 7.2): unless the owner already refused or retired it, K is pending, and every device that shows the contact shows the warning and asks whether to trust K. No letter is sealed for K while it is doubted: until the owner trusts or refuses K, keeps another key, or compares a key by the code; a matching link later also settles it. Nothing of the code or link is written because nothing confirms it: anyone can make one that names an address with another key, for example their own address with the key of a person the owner trusts. Making such an address a contact would undo the owner's decline of it, and the link's token, sent with the owner's first letter, would reach whoever holds K, who could answer the person's invitation with it. Once the owner trusts K, their first letter makes the person a contact, as any first letter does. Offline, the device keeps the code or link until it can look the address up, and then writes the lookup, and the comparison, the link or `contradicted`, at that time.

*The QR mark.* What opening an invitation link does depends only on the link, not on how it reached the app: the app's camera, the phone's camera, a picture and text all open the same link. A link with the QR mark ([PROTOCOL.md section 7.5](PROTOCOL.md#75-invitations)) is the one the person's app shows as a QR code on its screen, and opening it compares the key by the code. A link without it, sent with Invite, only invites: it vouches for the key (`invite`), and if the contact has another key the owner trusts, one of the two waits with the warning until the owner chooses (section 7.2).

*The person's blocks.* Lifting them writes `unblocked` = its `blocked` at every address the device holds as blocked: each address of the contact, also one that only a held letter connects with it, and each address of a contact whose block blocks this one by its keys (section 6.8).

*The person's letters.* The device places every letter it holds, held ones included, as section 7.3 does, with nothing left out for held letters (section 7.1), and writes a deletion (section 6.1) of each letter of the person (section 7.3), counting as theirs every address of the contact that the device shows and the address the decision names:
- declining deletes the letters of type `letter` from one of these addresses that are in Requests, as they were placed before the decision: a declined contact's letters that move from the Mailbox to Requests stay;
- blocking deletes the person's letters whose section apart from blocks is Requests;
- blocking and deleting deletes all the person's letters, in any section.

A device deletes only what it holds: a letter that another own device stored without knowing of the decision is placed by section 7.3 like any other.

### 6.7. Devices and settings

```
device-item   = { "kind": "device", "id": device-id, "value": { ? "name": lww<tstr>, * ext } }
settings-item = { "kind": "settings", "id": "", "value": { ? "schedule": lww<schedule>, ? "name": lww<tstr>, * ext } }
schedule      = ["hourly", hour, hour]        ; from the first hour to the last, on the hour; first < last
              / ["twice", minute, minute]     ; the second at least 60 after the first
              / ["daily", minute]
hour          = 6..22                         ; hour of the local day
minute        = 360..1320                     ; minute of the local day: 6:00 to 22:00
```

The delivery hour is the person's choice, so every device follows it; it never reaches a post office. The format says exactly what the owner can choose, and nothing else: letters come in the daytime, at most once an hour.

#### Invalid schedules

A schedule of another kind, with a time out of range, with equal, reversed or too close times, or with more or fewer times is malformed (section 8.1): the settings item is skipped like any item that does not decode (section 4.5), and the device keeps the schedule it has. Nothing is corrected, so all devices keep the same one. A device never writes such a schedule; the app does not let the owner confirm one. A device puts two times the owner picked in the wrong order into order itself.

#### No schedule

While the settings have none, a device uses `["twice", 480, 1140]`, 8:00 and 19:00, and does not write it: only a choice of the owner is written.

#### Merge

A schedule is one register: of two, the one with the later stamp holds as a whole, of the same stamp the larger encoding. Two schedules are never mixed, and a schedule chosen after seeing another one always wins over it.

#### Several addresses

Each address of a person synchronises on its own, with keys from its own recovery root. An app that holds several addresses has one schedule for all of them: of the schedules in their settings the one that wins by the rule of any register. Whenever this changes, or an address is added, the app writes the winner, with its stamp, to the settings of every address it holds. When the owner chooses a schedule, its stamp is later than the clock (section 5.1) of every address the app holds, and each address's clock moves past it. So the app's addresses always agree, and a choice made on another device that holds only one of them reaches the others.

#### The owner's name

`name` is the name the owner's letters from this address carry ([PROTOCOL.md section 7.1.1](PROTOCOL.md#711-the-writers-name)). A device writes only a valid name, prepared as that section says, or `""` when the owner removes it. It puts the name in letters only if it is valid, so a name a faulty device wrote counts as none. Like the schedule it is one register and never reaches a post office.

Unlike the schedule, the name belongs to one address. Each address synchronises its own, and an app that holds several addresses never copies the name of one to another, so that the name does not link them.

A device of an earlier version of this document keeps `name` as a field it does not know (section 8.2) and passes it on. It joins as a register either way, so the field needs no new state version.

#### When a delivery hour comes

Each device computes its delivery hours itself, from the schedule and its own clock and time zone, and keeps three local values: the schedule it follows, the moment it took that schedule (`since`), and the time of the schedule of the last delivery hour it carried out (`last`): 9:00 for the delivery hour of 9:00, whether the device carried it out at 9:00 or at 9:20. An app that holds several addresses keeps them once for all. A new device sets `since` when it is set up.

1. The times are local times where the device is now. A local time that a change of the clocks skips does not come that day, and one that comes twice comes the first time; clocks change at night, so this hardly ever matters.
2. A time of the schedule is a delivery hour if it is later than `since` and later than `last`. It comes at that time, or 60 minutes after `last` if that is later. So a delivery hour never comes less than an hour after the time of the one before it, whether the owner travels or changes the schedule. The hour is measured between times of the schedule, not between the moments the device carried them out, so a device that runs late shifts none of its later delivery hours. A time less than an hour after `last`, which a trip across time zones or a change of the schedule can bring, waits until an hour after `last` instead of being skipped. It is still the delivery hour of its own time: it shows what reached the owner before that time, and the next one comes at its own time of the schedule again.
3. Whenever the app runs (it starts, wakes, or the clock or the time zone changes), the device looks for the latest delivery hour that has come and that it has not carried out. If there is one, it first fetches from its post office and synchronises with its other devices, for at most about 30 seconds and not at all while offline, then carries it out (section 7.1) and sets `last` to its time of the schedule. The delivery hour of time T shows the letters that reached the owner before T, by when the post office accepted them (section 7.1); a letter that reached the owner at T or later waits for the next delivery hour, also when the device carries out T later. So with hourly delivery a phone that slept through 8:00 and runs at 8:05 shows at 8:05 the letters that reached the post office before 8:00; its next delivery hour is 9:00, as on the owner's other devices, and a letter that reached the post office at 8:02 shows then. An app that did not run for days carries out one delivery hour, not one for each it missed.
4. After a trip the same rules apply with the new local times. A time that has already passed today in the new place came as usual: the device carries it out at once, or an hour after `last` if that is later, and shows what reached the owner before that time.
5. When the device takes a new schedule, chosen on it or received, it first carries out what was due by the old one at the moment the owner chose the new one, and nothing of the old one after that moment. Then it sets `since` to the moment the owner chose it, the stamp of its register: now for a schedule chosen on this device. A device that receives a schedule late, for example a Mac opened hours after the owner changed the schedule on the phone, so carries out by the old schedule only what the phone did, counts the new times as the phone does, and carries out at once a time that came since. `since` never moves back before the moment the device took the schedule it follows (so a new device does not count from a choice made before it was set up), nor past now. Letters it still holds wait for the first time of the new schedule that comes after `since`. A new schedule never shows letters at once because one of its times had already passed today before the owner chose it, or every change of the schedule would be a "fetch now" button. A schedule equal to the one it follows changes nothing.
6. A `since` or `last` up to 60 minutes later than now comes from a clock that was set back a little after writing it, and holds, so a delivery hour does not come twice. One later still was written by a clock that ran ahead: it counts as not set.
7. A letter that reached the owner before `last`, or before a time of the schedule that came after the owner chose the schedule (the stamp of its register; any time if the owner never chose one) but not after `since`, shows at once, not at the device's next delivery hour, and the device marks it `shown` and announces it (section 7.1). Before `last` means that the device got the letter only after it had carried out the delivery hour that shows it: that hour showed the letter on the owner's other devices, and it shows here as soon as the device has it. The other time is one the device was not set up for, or followed another schedule at, so it delivered nothing then while the owner's other devices did: `since` keeps a new device from carrying out a delivery hour, with its notification, as soon as it is set up, but what that hour showed elsewhere shows on it too. A letter that reached the owner at `last` or later waits for the device's next delivery hour, however late the device carried out `last`, so a device that runs late never shows a letter sooner than one that runs on time. What another device showed sooner, in another time zone or by an earlier version of this document, shows by its mark (section 7.1).

   **A letter that waited a day.** A letter that the device takes from its post office now, and that the post office accepted 24 hours ago or longer, shows at once too, whatever the schedule says: as soon as the device has stored it, or right after a delivery hour that is due at that moment. The device marks it `shown`, so the owner's other devices show it as well. How long ago that was the post office's clock says, never the device's: the time of the answer that brought the letter (`DearPost-Time`, [PROTOCOL.md section 9.2](PROTOCOL.md#92-authentication); on a stream the time of the answer that opened it plus the time passed since) minus the item's `accepted`. Such a letter waited while the owner opened no device, and the post office may have told them so with a visible push ([PROTOCOL.md section 11.7](PROTOCOL.md#117-platform-delivery)): whoever opens the app then finds the letters it spoke of, not a time later in the day. The hours alone do not give that, although every schedule has one a day: in the night the clocks go back 25 hours can lie between two of them, and after a change of the schedule up to two days. The rule is for the moment a letter is fetched. For old email the `received` that the post office signed in it stands for `accepted` (section 7.1). A letter the device already holds keeps waiting for its delivery hour, also past 24 hours, and any other item without `accepted` waits as if it came now.

So the owner's devices in one time zone carry out the same delivery hours and show the same letters at each, however late each of them runs: a device that runs late shows them later, never other ones. Devices in different time zones deliver at different moments, each at the local time the owner chose. The reference is `devicesync.Clock` with `Replica.Deliver`; `schedule.json` (section 11) has cases with time zones, changes of the clocks, trips, new schedules, late runs and letters that waited a day, and the letters each delivery hour shows.

A device of an earlier version of this document kept as `last` the moment it carried out a delivery hour, counted the next one from that moment, and showed at a delivery hour every letter it held. Such a device still drifts: every late run moves its later delivery hours, and it shows at them letters that reached the owner after their time. Those letters reach the owner's other devices by its `shown` mark, so while one of the owner's devices runs an earlier version, letters can still show more often than once an hour, and only once every device is updated do they all show the same letters at the same delivery hours. Nothing on the wire changes: `last` is local, and `shown` means what it meant, so the state version stays (section 9.1). An updated device keeps the `last` it has. If that is a moment rather than a time of the schedule, a time of the schedule less than an hour after it waits until an hour after it, by step 2, once; from then on the device's delivery hours are the schedule's.

### 6.8. A contact who changes the address

A person is their identity key, and the address only says where letters go ([PROTOCOL.md section 6.8](PROTOCOL.md#68-changing-the-address)). Facts are stored for the address they were learned at, and nothing is ever moved from one address to another. The view puts the addresses of one person together, from the facts alone.

#### One contact

A key was **trusted at an address** if one of these holds:
- The owner decided about it there: its verdict there, joined with `accept@created` of every valid claim (section 7.2) that names it there, is `accept` or `retire`. A key that an invitation link or a comparison by the code names at an address, and that was never seen there (`mail`, `look` or a valid claim), was not trusted there, whatever the owner decided about it: anyone can make a link or show a code that names their own address together with the key of another person (section 6.6).
- The owner did not decide about it there, and it was the first key seen there (ties: the smaller fingerprint). Keys the owner refused or retired there do not count as earlier ones. A key is **barred** at an address if the owner had refused or retired it at another address where it was seen, before it was first seen here; a barred key is never trusted by this rule and does not count as an earlier one either.

Two addresses belong to one contact if the same key was trusted at both, and it was not first seen at either of them after the owner's `refuse` or `retire` at the other. This is transitive: A and C belong together if both belong with B.

So the same person is one contact wherever the key was seen. A key that only waits at an address, behind another that came first, joins nothing: a post office that shows a false key at one address cannot attach a contact of the owner to it, nor attach itself to a contact, and a key of a lost phone that the owner has replaced brings no new address with it. When the owner settles the waiting key, the addresses join or stay apart by that decision, on every device.

#### The contact's facts

The contact's facts are the joins of the facts of its addresses, and its claims are those of all of them, so section 7.2 derives the contact as if everything had happened at one address. Two things are not joined:
- the contact is blocked if any of its addresses is blocked (section 6.2) by that address's own facts;
- if a key was first seen at this contact later than the owner refused or retired it at an address of another contact where it was seen, that verdict joins the key's verdict here.

#### Home

**Home** is the address of the contact where any key was first seen earliest (ties: the smaller encoding). The name and the relation are written there, so they stay with the person the owner gave them to if the addresses ever come apart.

#### Present address

Letters go to the address that is first by these, in this order:

1. the latest `found` of the current key;
2. the earliest first sight of the current key;
3. the latest `person` or `invite` of the current key;
4. the latest `found` of any key not refused;
5. the earliest first sight of any such key.

Ties: the larger encoding. Without any of these, it is the home.

So the contact moves only when a check finds the person elsewhere: a letter from another address, whatever it says, moves nothing by itself. The contact's other addresses are its **former addresses**. Drafts, letters in transit and letters the owner writes again name the contact, so the address is chosen when the letter is sealed.

#### Finding the person

A device checks where a contact is now:

- when a lookup the owner started, a prekey claim or an upload for the present address is answered `410`;
- when a letter or a move notice signed by the contact's current key comes from an address where the device had not seen that key before. The device checks only once the letter may show on it (section 7.1), so the contact does not move before the letter arrives; a letter that does not show (section 7.3) causes no check. A move notice is held until the delivery hour like a letter; it is not synchronised.

The check:
1. If it began with a letter or a notice, look up the present address. Only if it answers `410` (`address-moved` or `address-closed`) go on: someone who holds the person's key but not their address cannot move the contact, and a person who really moves leaves an address that answers `410`. Otherwise the contact stays, and the letter shows as written from another address of the contact; if the present address is live with the current key, write `look` and `found` for the key there, unless a check found it there before.
2. Look up the address that the pointer, the letter or the notice names, and follow pointers as PROTOCOL.md says, at most 4, to an address `L` that is live and whose verified record carries the current key.
3. Write `look` and `found` for the key at `L`, unless `L` is the present address and a check found the key there before.

If the present address gives neither a record nor a pointer (`address-closed`, `not-found`), or leads to another key, the device tries the contact's former addresses in the same way, the latest first sight first, and takes the first that leads to the current key. A post office that cannot be reached is not an answer: the letter waits in transit, and a check waits until the post office answers.

A check that came too late, or met a post office that does not know better, can name an address the person has left. That costs a detour, never a letter: the next lookup there is answered with a pointer, and the check it causes has a later stamp.

#### A stolen key

Whoever holds the person's identity key is the person for every contact, until the person replaces it. If a thief writes from another address with it while the owner still trusts it, that address joins the contact, but letters still go to the person: their own address still serves the key.

When the person tells the owner, the owner says that the address is not theirs (section 6.6): every key seen or decided there is refused there, so nothing links it to the contact any more, and the current key is accepted at each other address, so they stay together even if the thief's address was their only link. The app then blocks it, and the owner trusts the person's new key.

A key the owner refused or retired brings no address it is seen at later: it is barred there. Refusing replaces what was decided at the thief's address: if only that decision barred the key at another address the thief wrote from while the owner still trusted the key, that address joins the contact in its turn, and the owner separates it the same way.

#### Another key at the end

If no address of the contact leads to the current key, but one leads to a live address `L` with another identity key, no letter is sealed for it. The device writes `look` for that key both at the present address and at `L`, so it waits at the contact like any key the owner has not decided about, with the warning. Trusting it makes `L` an address of the contact; refusing it leaves the contact as it was. In the same way the owner can say that two contacts are one person, for example after comparing the code of someone who lost everything and came back under another address: the app writes the owner's trust in the key of one at the other.

#### Blocks

The **blocked keys** are the keys of blocked contacts:

- each key that signed a letter from one of their addresses, whatever the owner decided about it later;
- each current or retired key that a lookup or an answer showed. A key that only a lookup showed and that the contact does not trust is not one.

A letter signed by a blocked key does not show, whatever address it comes from, unless the contact it comes from trusts it (section 7.3). A contact that has no current key, and whose letters were all signed by blocked keys, is blocked too: refusing the key of a blocked person splits the addresses, but does not unblock any of them. Unblocking such a contact lifts the blocks that block it (section 6.6).

A block keeps the letters received before it (section 7.3), also those signed by a blocked key. A device puts every address of a blocked contact on the block list of the owner's post office, and takes them off when the contact is no longer blocked.

#### Why the devices agree

The only new fact, `found`, joins by the maximum, so states converge as before. The grouping, the home and the present address are a function of the joined state that does not depend on any order, so devices that hold the same facts show the same contact with the same addresses, however late each learned of the change and through which path. Two devices that found the person at different addresses agree on the later check, and a check made after seeing another always has the later stamp (section 5.1).

### 6.9. The owner changes the address

```
address-item = { "kind": "address", "id": address, "value": { ? "taken": stamp, * ext } }
```

Changing the owner's address ([PROTOCOL.md section 6.8](PROTOCOL.md#68-changing-the-address)) changes nothing that holds the devices together. The identity key, the recovery root and everything derived from it (`L`, `C`, `D`, `S`, `N`, `space`, the tags), the device ids and the device keys stay. The state, every store and cursor, and every file of the cloud copy stay valid and are not written again, except the pointer.

- **How a device learns of it.** From its post office (the inbox item of kind `address`, or a pointer instead of its own record), and after that from the address items. It looks the new address up and takes it only if the verified record there carries the owner's identity key and lists the device. An own device never takes an address from a handshake, a cloud file or an address item alone.
- **Address items.** Every device that learns of a change, because it made it or from its post office, writes an empty item for the address left and `taken` for the new one. An owner who never changed the address has none. The post office's answer says which address is the present one; the items say which addresses are the owner's, also at post offices the owner left, which nobody else remembers. A device needs them to accept letters sealed for an earlier address ([PROTOCOL.md section 7.3](PROTOCOL.md#73-opening)), to send new pointers for the addresses left, and to check their key history ([PROTOCOL.md section 16.8](PROTOCOL.md#168-monitoring-by-the-owner)). The view lists them with the latest `taken` first (ties: the larger encoding); the first address, never taken, comes last.
- **Handshake.** Until every device has heard of the change, two of them can hold records of different addresses. A device therefore also accepts a certificate (section 4.4) for another address if it verifies under the identity key of the device's own record, and the record lists a certificate that is the same in every field except `address` and `sig`. Every other condition of section 4.4 stays: the listed device is active, not revoked, and not the receiving device. The address in such a certificate tells the device to ask its post office.
- **Cloud copy.** The tag and the device key of each device stay, so the files stay readable by the record of either address. The device that changes the address writes the pointer again, with `changed` = `issued` of the move pointer it signed; before any change `changed` is 0. A device that knows of a later change than the pointer in the copy writes it again. A reader that finds several pointers takes the one with the largest `changed` (ties: the larger encoding of the address) and follows the post office from there, so an old pointer still leads to the owner.
- **Another post office.** The block list does not move with the owner to another post office: the device uploads it there, from the contacts (section 6.8). Invitations and their answers stay valid: a token does not name an address.

## 7. View

A device derives everything it shows from its state, with what its held letters caused left out (section 7.1). The reference implementation is `devicesync.ViewOf`.

### 7.1. Delivery hour

Each device keeps a local set of **held** envelope ids. It is never synchronised. The owner's devices share one schedule and carry out the same delivery hours (section 6.7), and a letter shows on all of them at once: at the first delivery hour whose time is later than when it reached the owner, on the device that carries that hour out first, and on every other device as soon as it has the letter.

- A letter **reached the owner** when the post office accepted it (`accepted`, [PROTOCOL.md section 9.6](PROTOCOL.md#96-receive-envelopes)). The device that fetched it measures how long ago that was by the post office's clock, not its own, and counts back from its own now: its clock may be off. A letter known only from another own device, or from an item without `accepted`, reached the owner at its `received`.
- **Old email** reached the owner at the `received` that the post office signed in it ([PROTOCOL.md section 12.5](PROTOCOL.md#125-sealing)), because its items carry no `accepted`. The device that fetched it counts back in the same way and never takes a time later than now. So an email that came at 3:00 to a phone that first runs at 9:00 shows then, as a letter does, and every own device that fetches its copy comes to the same delivery hour. `received` is a whole minute, rounded down, like the times of the schedule: rounding moves no email to another delivery hour.
- A letter a device fetches from its post office is held until a delivery hour shows it (section 6.7).
- When a device joins items from another own device, every envelope id in them that it does not show yet is held: the id of every letter item, the `mail` envelope of every key entry, and the envelope of every claim. A device shows a letter when it holds its head (or its deletion) and the letter is not held.
- At a delivery hour of time T, the device stops holding every letter that reached the owner before T and shows it, with one notification for the batch, and marks every letter it shows `shown`. A letter that reached the owner at T or later stays held for the next delivery hour, however late the device carries out T. An envelope id the device holds without a head of its letter (a deletion, or what a letter caused before the letter itself arrived) has no time it reached the owner, and the delivery hour stops holding it too. A letter shown once is never shown or announced again.
- **When a letter came.** An app that lists letters by when they came dates each one by the delivery hour that shows it: the first time of the schedule after the letter reached the owner, or, if that time is still ahead (the letter showed on another own device by an earlier schedule), the moment it reached the owner. It does not date a letter by when this device showed it. A device that was off for a week, or was added today, would otherwise say of every earlier letter that it came today, and the owner's devices would list one letter with different days.
- A device stops holding a letter at once, and shows and announces it, when:
  - the letter is marked `shown` or `opened`: another own device shows it. A device that fetches its own copy of such a letter, or learns of it from another device, does not hold it at all;
  - the letter reached the owner before `last`, the time of the last delivery hour this device carried out, or before a time of the schedule that came after the owner chose it and before this device took it or was set up (section 6.7, step 7): the device got the letter only after the delivery hour that shows it, or delivered nothing at that time;
  - the device takes the letter from its post office now, and the post office accepted it 24 hours ago or longer, by its own clock (section 6.7, step 7). This is checked only then, and the device marks the letter `shown`.

  The device checks the second when it stores a letter, when it joins items from another own device, and whenever the app runs. There it marks the letter `shown`, as a delivery hour does: a device that has the letter only from another own device dates it by `received`, a little later than the device that fetched it, and would otherwise hold it until its own next delivery hour.
- Each device **announces** the letters it shows, with one quiet notification for each batch it shows together: what a delivery hour shows, and what it shows at once because another own device shows it or by section 6.7 step 7. The person may be at any of their devices, and which device showed a letter a moment sooner tells nothing, so every device that shows a letter announces it, also when another device announced it just before. A device announces a letter once. It does not announce a letter the owner has opened (marked `opened`), nor a letter it shows at once that reached the owner before the address was set up on this device: a new or restored device shows the owner's earlier letters without announcing them. A letter that no own device has shown yet is new to the owner, and the delivery hour that shows it announces it, whenever it reached the owner. This is not `since`, which also moves when the owner changes the schedule, and is one for all the addresses of an app. Letters shown at once that reached the owner before the same time of the schedule join the notification of that delivery hour, which then counts them too, rather than each causing a notification of its own. A device withdraws a notification once every letter it announced is opened or deleted, on any own device, so that an old notification never passes for a new one. A visible push of the post office ([PROTOCOL.md section 11.7](PROTOCOL.md#117-platform-delivery)) is not an announcement: the app withdraws it once it runs and has fetched, and what it fetches while it is on the screen, because the owner opened it after such a push, it shows without another notification.
- While a letter is held, the view leaves out: the letter; a `mail` observation whose letter is held, unless a letter the device shows from the same address is signed by that key; and a claim whose letter is held. A deleted letter is not held in this sense: it shows nothing, and what it caused is not left out, so that deleting letters, also by a decline or a block (section 6.6), never makes a key the owner saw unseen or splits a contact.
- A letter that a block keeps from showing (section 7.3) is not announced when a delivery hour stops holding it.
- The owner's own decisions, names, lookups, comparisons and invitation links are never held: an action on one device shows on every device at once.

The held ids are envelope ids that travel inside the end-to-end encrypted sync, so a receiving device derives what to hold without telling anything to a post office.

### 7.2. Contact view

For a contact, with the joined facts of its addresses (section 6.8), after leaving out what held letters caused:

1. **Answers.** The valid claims are the claims naming an address of the contact of invitations whose `created` is known, where the claim's stamp is at most `created` + 180 days. They are ordered as in section 6.5, then by token.
2. **Relation.** Each valid claim joins `contact@created` into the owner's relation: an answer makes the address a contact as of the invitation, so a later decision of the owner wins. The result, or `none`, is the relation **apart from blocks**, which places the letters (section 7.3). The relation shown is `blocked` while any address of the contact is blocked (section 6.2), or while blocked keys block the contact (section 6.8), and otherwise the relation apart from blocks. An answer never lifts a block, which is not part of the relation. The **time of the block** of a blocked contact is the earliest `blocked` of its blocked addresses; of a contact that blocked keys block, the earliest time of the blocks of the contacts whose keys block it.
3. **Facts per key** `K` (every key entry, and every key a valid claim names):
   - the verdict is the entry's verdict joined with `accept@created` of each valid claim naming `K`, and with the verdicts at other contacts that section 6.8 adds;
   - `K` is **vouched** if its comparison counts (below), it has `invite`, or a valid claim names it; **invited** if it has `invite` or a valid claim;
   - its **first sight** is the earliest of `mail`, `look` and the stamps of valid claims naming it;
   - its **activity** is the latest of `mail`, `look`, `person`, `invite`, its verdict's stamp if the verdict is `accept`, and the stamps and `created` of valid claims naming it. A refusal or a retirement says nothing new about the key, so it does not lift a key out of an earlier comparison's reach.
   - `K` is **doubted** while its `contradicted` is later than its verdict's stamp, if it has a verdict, and later than its `person`, if it has one: a code or a link named another key for the address after the owner's last decision about `K` and its last comparison by the code. `contradicted` is not activity, so a later comparison of another key settles `K` by rule S as before.
   - Its comparison **counts** when it has `person` and either no `overruled` or `person` > `overruled`.
4. **The latest comparison.** `T_scan` is the largest `person` of any key, counted or overruled (0 if none).
5. **Status of each key:**
   1. a key whose activity is earlier than `T_scan` is **settled** (step 6); a compared key's activity is never earlier than its comparison;
   2. else a key whose comparison counts is **positive**: a comparison by the code is kept against every decision that did not see it;
   3. else, by its verdict: `accept` → positive; `retire` → **retired** (since the verdict's stamp); `refuse` → **refused**;
   4. else a key with a first sight is **unvetted**; any other key has no status;
   5. a key that is positive or unvetted by 2 to 4 and doubted is **doubted** instead. A doubt only takes trust away: a key the owner refused or retired, or that rule S settled, stays so.
6. **Rule S, the comparison settles what came before it.** Of the settled keys: one with verdict `retire` stays retired (since the verdict's stamp); one with verdict `accept` is retired (since `T_scan`); every other one is refused. So once the owner compares a key by the code, every key that came before it is decided as the devices showed it then, and nothing from before warns again.
7. **First use.** Of a list of keys, the one first seen earliest (ties: the smaller fingerprint).
8. **Current key.** A doubted key is never current. If there are positive keys, the current key is one whose comparison counts before any other, then a vouched one before an unvouched one, then the one with the later verdict stamp, then the larger fingerprint. The **current key apart from doubts** is the key this order picks, or without positive keys the first use among the unvetted keys, when every doubted key counts as the positive or unvetted key it is by 2 to 4 of step 5; with no doubted key, it is the current key. Like the section apart from blocks, it follows from the joined facts alone, so every device finds the same one. Without positive keys, the current key is the current key apart from doubts, unless that key is doubted; then no key is current. So a key first seen after a doubted key is never current on first use while that key is in doubt.
9. **Pending** are the other positive keys, the unvetted keys other than the current one, and the doubted keys. A **warning** shows exactly while a key is pending.
10. The view also shows: **awaiting** (the current key has no first sight yet: known only from a code or a link), **verified** (the current key's comparison counts), **invitation matched** (the current key is invited), and the old email address of the first valid claim (step 1) that has one.

A contact with no current key and a pending key is **awaiting a decision**: keys wait without a current key only while the current key apart from doubts is doubted, and then every unvetted key waits too, so a contact whose only key is doubted has no current key and that one pending key. This is not awaiting in the sense of step 10, where the current key is known only from a code or a link. A client MUST NOT seal a letter for a doubted key; it shows the warning and asks the owner whether to trust the key (section 6.6), and the owner's letter waits until they decide.

A contact shows when it has a key with a status, a relation, a name or an answer token. It shows once, at its present address, with its former addresses. While letters are held, a device may know a contact's name from another device but not yet the key that connects two addresses; what it shows then comes together at its delivery hour.

### 7.3. Letters

A letter is shown when the device holds its head and content, it is not deleted, it is not held, and no block keeps it from showing (below). Its section **apart from blocks**:

| Type | Section |
|---|---|
| `old-email` | Old Email |
| `returned` | Returned, with photos and its `earlier_copy` and `may_have_arrived` marks |
| `letter` without `sender` | Requests, text only, with a warning, as forged (section 6.1) |
| `letter`, trusted, sender is a contact | Mailbox, with photos |
| `letter`, otherwise | Requests, text only, with a warning unless trusted |
| any other type | not shown |

The sender is a contact when the contact of the letter's address has the relation `contact` apart from blocks (section 7.2).

A letter is **trusted** when it has a sender, it is not `revoked_device`, and its sender key is the current key of the contact that its address belongs to, or a retired key and the letter's `received` is not later than the time the key was retired (step 5 and 6 of section 7.2), or a doubted key that is the current key apart from doubts (section 7.2, step 8) and the letter's `received` is not later than its `contradicted`. A letter that a key the owner moved away from signs afterwards therefore never reaches the Mailbox, and a letter signed by a doubted key after the doubt, or by a doubted key that is not the current key apart from doubts, is in Requests with the warning, also from a contact, until the owner decides about the key.

**Blocks.** The **letters of a person** are the letters of type `letter` and `old-email` from one of their addresses and, while they are blocked, the letters of type `letter` that are not trusted and are signed by one of their blocked keys (section 6.8). A returned letter is no one's. A letter of a blocked person shows only if its section apart from blocks is the Mailbox or Old Email and its `received` is earlier than the time of the block (section 7.2); otherwise it is not shown. So a block keeps where they were the letters that came before it, old email too, which the post office's block list does not cover, and nothing that comes later shows. The rule uses two facts, so every device places every letter the same, in any order of merges and with any clocks: every letter the device held when the owner blocked, shown or held, has the earlier stamp, and every letter a device stores after it has the block has the later one (section 5.1). A letter that another own device stored concurrently, without knowing of the block, is placed by its stamp.

**Doubtful letters of a contact.** A letter from a contact that is in Requests with the warning (signed by a key the owner does not trust, a key the owner moved away from, or a device the sender revoked) or as forged is about that letter, not about the person: the key or phone may be someone else's. The owner can delete it alone, which changes nothing else (section 6.6), and, unless it is forged, decide about its key as section 6.6 says. A client MUST NOT offer to decline or block the contact as the action on such a letter.

**Forged letters.** For a forged letter the app offers only Delete: no acceptance, decline or block of its sender, and no decision about a key.

### 7.4. Safety invariants

Every state, merged or not, with any set of held letters, keeps these. `devicesync.CheckInvariants` checks them; the simulations in `sim_test.go` and `move_test.go` check them after every step of random runs on two to six devices with skewed clocks.

1. A positive key whose comparison counts never waits while a key whose comparison does not count is current, and a vouched positive key never waits while a key nobody vouched for is current.
2. If nothing happened after the latest comparison by the code, not even a code or a link that named another key for its key's address, and it counts, its key is current and verified, and nothing waits.
3. A key whose comparison counts is never refused or retired, unless a later comparison of another key settled it.
4. A block holds until a decision that saw it, accepting or unblocking the person, lifts it; an invitation answer or a decline never lifts it.
5. A warning shows exactly while a key is pending; the current key is never pending.
6. Only a letter of a contact (apart from blocks), signed by a key the owner trusted when it arrived, from a device not revoked, reaches the Mailbox.
7. Every address is in exactly one contact, and an address joins others only through a key trusted at both. A contact is shown at an address where its current key was seen, if there is one. A key the owner refused or retired at an address where it was seen is not current at another contact where it was first seen later, unless the owner decided for it there.
8. A letter of a blocked person shows only in the Mailbox or Old Email, and only if it was received before the block. A letter signed by a blocked key never shows with a warning: it shows only as a letter that a contact trusts.
9. A letter of type `letter` without `sender` shows only in Requests, as forged, with the warning and without photos.
10. A doubted key is never current. It is pending, with the warning, unless the owner refused or retired it, or a later comparison of another key settled it. While it is pending, a key the owner neither trusted nor compared by the code is current only as the current key apart from doubts, first seen no later than the doubted key. Of the doubted key's letters, only those received no later than its `contradicted` reach the Mailbox, and only while it is the current key apart from doubts.

## 8. Encoding

### 8.1. State and items

```
state = { "v": 1, "items": [* item] }         ; items sorted by the encoding of [kind, id], each kind and id once
item  = letter-item / contact-item / invitation-item / device-item / address-item / settings-item / other-item
other-item = { "kind": tstr, "id": scalar, "value": { * tstr => lww<any> } }   ; a kind this version does not know

stamp  = 1..4102444800000
lww<T> = [stamp, T]
ext    = tstr => lww<any>
envelope-id = bstr .size 16
device-id   = bstr .size 16
fingerprint = bstr .size 32
address     = tstr                  ; normalised
```

Everything is deterministic CBOR (RFC 8949, section 4.2.1): shortest integers, map keys sorted by their encoding (length first, so `"letter"` sorts before `"contact"`), definite lengths.

A decoder MUST reject:

- any other encoding;
- duplicate map keys;
- tags;
- floating-point numbers;
- invalid UTF-8;
- nesting deeper than 32;
- a field of the wrong type or size;
- a map key that is not text (except fingerprints in `keys`);
- a stamp of 0;
- an address that is not normalised;
- a relation other than `contact` or `declined`;
- a verdict other than `accept`, `retire` or `refuse`;
- a schedule not in one of the three forms of section 6.7;
- an `unblocked` without `blocked` or later than it;
- a `found` or a `contradicted` without `look` or earlier than it;
- a decision, key entry, claim or letter not in the form above.

After decoding, encoding the result MUST give the input byte for byte; a state with the same item twice fails this.

A decoder does not bound how many entries a map has: the join of two valid items must stay valid. A device bounds what it writes (section 10), and an item is at most 1 MiB.

Items travel one by one in sessions and cloud files; each MUST also decode alone. An item that does not decode is skipped (section 4.5).

### 8.2. Fields of later versions

- A field of a known item that this version does not know MUST be a last-writer-wins register `[stamp, value]` with a text name of at most 64 bytes, each value at most 4096 bytes encoded and nested at most 8 deep. A device writes at most 32 such fields per map. A device keeps it, joins it as a register, and passes it on unchanged.
- An item of an unknown kind (its id a single value, its value a map of such registers) is kept and passed on the same way.
- A letter head keeps unknown fields as they are.
- A letter content may carry fields of later versions. A device takes it when its hash over the bytes as received is the head's `content`, ignores the fields it does not know, and never refuses a content for them. Unless it keeps those bytes, it cannot rebuild them and does not serve the content (section 6.1); the devices that hold them serve it. A device of an earlier version takes a letter's `format` this way and shows the letter without formatting; `format` is in neither the item nor its head, so no device skips an item for it. A head that earlier device writes itself names a content without `format`, so its `size` is the smaller: where the two heads meet, it holds (section 5.4), and the devices that take the letter through sync show it without formatting, as with `name`.
- So a newer version adds a field to an item only as a register, and older devices carry it without understanding it. This holds for marks too: a field that is not a register, such as a bare `true`, makes an earlier device skip the whole item (section 4.5), as `shown` does (section 6.1). A mark that only turns on is added as a register `[stamp, true]` that is never written with another value: its join, the later stamp wins, turns it on just the same. A field that needs another join needs a new state version (section 9.1).

## 9. Versions and compatibility

### 9.1. Versions

| What | Version | Changes when |
|---|---|---|
| State and items | `"v": 1` in a state, cloud bodies and pointer | a field needs a join other than a register, or a meaning changes |
| Handshake | `"v": 3` in `m1` | the handshake changes |
| Adding a computer | `"v": 1` in the code, `"add": 1` in `m1` | the code, the handshake or the setup changes |
| Cloud files | `"DPC1"` and the labels `DearPost-cloud-v1` | the file format changes |

New session messages, new fields of an item written as registers, and new fields of a letter content (section 8.2) do not need a new version. A device that receives a state version it does not know stops synchronising with that device and asks the owner to update.

## 10. Bounds

Counts of map entries are bounded where a device writes them, not when it decodes (section 8.1).

| What | Bound |
|---|---|
| Stamp | 4,102,444,800,000 (2100-01-01) |
| A stamp ahead of the device's own clock | 24 hours (section 5.1) |
| Items in a state | 1,048,576; one encoded item: 1 MiB |
| Keys recorded without a decision, per contact and device | 8 (section 6.4) |
| Addresses at which a device records one key from letters and lookups | 32 (section 6.4) |
| Extension fields a device writes per map; value; nesting; name | 32; 4,096 bytes; 8; 64 bytes |
| Address, old email address | 320 bytes |
| Contact, device or own name; the name in a letter head | 1,024 bytes |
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
| Ports for a firewall rule | 61440 to 61503 |
| Code of a computer | 10 minutes, one phone; fragment: 1024 characters |
| Adding a computer: the phone listens; the computer waits for `setup`, for `added`; the phone waits for `stored` | 2 minutes; 3 minutes, 2 minutes; 30 seconds |
| `setup` frame; other frames of section 4.8 | 1 MiB; 64 KiB |
| A computer that is not listed adds itself; the phone keeps the certificate | after 15 minutes; 24 hours |
| Cloud segment, snapshot part | 4 MiB of items |
| Cloud segments before compaction | 256 |

## 11. Conformance vectors

[testvectors/sync](testvectors/sync) is written by the reference implementation (in `go/`: `go run ./cmd/dearpost-sync-vectors gen`). Every case carries hand-written expectations (`must`) that the generator checks, so the recorded outputs are checked by people, not only by the reference implementation.

| File | An implementation must |
|---|---|
| `merge.json` | decode `a` and `b`, join them, encode the result to exactly `merged`, and derive `view` with the `hidden` letters held. |
| `scenarios.json` | replay the steps on fresh devices (below); at every `expect` step the device's encoded state and view must equal the recorded ones. In cases marked `converge`, every device ends with the same state. |
| `decoding.json` | accept exactly the inputs marked valid, as a whole state or as one item. |
| `schedule.json` | `clock`: give `due`, `next`, `shows_before` (section 6.7, step 7), `delivered` and `shown` at every step, for a device that starts with `schedule` chosen and taken at `since`, and with `last` if the case has it (as a device of an earlier version kept it), otherwise none. At a step the device first fetches the letters of `fetch`, each of which reached the owner at `accepted` (section 7.1), and holds each that step 7 does not show at once; then it runs: it carries out the delivery hour that came, if any, and then takes the schedule of `take`, if the step has it, chosen at `chosen` on another device if the step has that, otherwise now. At a step that takes another schedule, the delivery hour carried out is one that came by the old schedule by the moment the owner chose the new one (section 6.7, step 5); a time of the new one that came since is carried out at the next step. Last, a letter fetched at this very step that the post office accepted 24 hours ago or longer shows at once, unless the delivery hour of the step showed it already (section 6.7, step 7); one fetched at an earlier step keeps waiting. A letter with `office` came to a device whose clock is wrong: `office` holds the item's `accepted` and the `DearPost-Time` of the answer, in Unix seconds, from which the `accepted` next to it follows. `due` is the time of the schedule of the delivery hour carried out, which becomes `last`, and 0 for none; `delivered` the letters that hour shows and marks `shown`; `shown` every letter fetched so far that shows after the step, also those shown at once by step 7; both sorted by `id`. `newest`: choose `schedule` for an app whose addresses have the `states`. |
| `transport.json` | derive every output from the inputs above it: the keys of section 4.1, the service name, the cloud copy's names, and one handshake with fixed randomness. `sig2` and `sig3` are given, because hybrid signatures are randomized: verify them, then use them. |
| `add-computer.json` | section 4.8, for both sides. Read every link of `links` with its `result` (`ok`, `later`: made by a later version, `no`) and write `link` from `key_hash` and `secret`; take exactly the service `names` marked `ok`. Derive every output of `handshake` from the inputs above it; `sig3` is given: verify it, then use it. As the phone that sent `m2`, refuse every `m1_refused` and take exactly the `m3` marked `ok`, showing `name` and `platform` (empty: none). As the computer that sent `m1`, refuse every `m2_refused`. `setup`: derive the identity seed from the root, encode the messages and open and seal the frames, of which the phone sends `later_frame`, `frame` and `added_frame`, in this order. As the computer, take exactly the `setups` marked `ok`. `places`: tell what each record says about the certificate of the setup at `now`; `next_signed` is what the signature of the phone's next version covers, empty where it uploads none. `self_added`: the certificate with which the computer adds itself at `now`, with 10 minutes for clocks. |
| `content.json` | `contents`: encode the fields of each case to exactly `cbor` (section 6.1), whose `sha256` and `size` the head names, and show the spans of `shown` (PROTOCOL.md section 7.1.2); where `letter` is given, `format` is the encoding of its item `format`, byte for byte. `decoding`: take exactly the contents marked valid; `rebuilt` is the encoding of what this version takes of one, and a device that keeps only that serves the content only where `rebuilt` is `cbor`. |

The steps of `scenarios.json` are:

- the operations of section 6.6: `relation` accepts (`contact`), declines (`declined`) or blocks (`blocked`) a person, `block_and_delete` and `unblock` are the other decisions about a person, and `open_invitation` opens an invitation link, with the QR mark when the step has `qr`;
- `scan` (the safety code) and `open_invitation` with `lookup`: the code or link starts a lookup of the address, which returns the key `lookup`. If it is not `key`, the device writes the mismatch of section 6.6 (`look` and `contradicted` on that key) and nothing of the code or link; if it is `key`, it writes the lookup and then the code or link. Without `lookup` the step writes the code or link alone;
- `found`: a check finds a contact at `address`;
- `take_address`: the owner changes the address from `left` to `address`;
- `separate`: the owner says `address` is not the contact's;
- `sync`: join another device's state and hold, only the items of `kinds` when given;
- `deliver`: a delivery hour whose time is later than when every letter the device holds reached the owner, so it shows them all and marks them `shown`.

A step with `office` runs at `now_ms` = min(`office`, `now` + 24 hours).

The cases cover every join, every rule of section 7, the places where a design that merges whole contacts goes wrong, and runs a random search found to break such a design (`random-*`). A view is compared as JSON: fingerprints and ids in lowercase hex, keys as `{fingerprint: status}`, and a letter's `forged` only when it is true.

To check another implementation, write its outputs as `results.json` (format in `go/cmd/dearpost-sync-vectors/main.go`) and run, in `go/`, `go run ./cmd/dearpost-sync-vectors check results.json`. The file is read strictly: an unknown or missing field fails the check. A client checks `transport.json`, `add-computer.json` and `content.json` in its own tests. `go run ./cmd/dearpost-sync-vectors self` checks the reference implementation against the files.

## 12. Rationale

**Facts and a derived view.** The obvious design synchronises a contact as a row with the current key, a pending key, refusals and marks, and merges two rows with rules. Each such rule is right for the case it is written for; together they can keep a mark that nothing causes any more, or bring back a key one device has settled, depending on which device merges first. Here the devices exchange only facts that hold on their own (this key was seen at that time; the owner refused it then), every fact has a lattice join, and the current key and warnings are recomputed from all facts. Convergence then follows from the joins, and the safety invariants are properties of one function of the state.

**Milliseconds and one clock.** One hybrid logical clock per device in milliseconds orders every decision, also names and device names, with fewer ties than seconds would give. Every decision is one stamp and one value; there are no decisions without a time, which would need rules of their own.

**Comparison by the code.** A merge that lets a scan win by its time, with exceptions about who decided later, loses the scanned key when another device, unaware of the scan, refuses it, above all with skewed clocks. Here a decision against a key records the comparison it overrules (`overruled`), so only a decision that saw the comparison can undo it. That is a fact, not a time comparison, so clock skew cannot change the outcome. A compared key is also current before any key vouched only by an invitation link without the QR mark or an answer: anyone who can send as the address can forge those, while a comparison rests on the code the person showed the owner.

**The QR mark.** The QR code on a person's screen and the link they send with Invite name the same address and key, and people open both the same ways: with the phone's camera, the app's camera, a picture or a tap. So what a link does depends only on the link: the one in the QR code carries the mark and compares the key, the one sent with Invite does not and only invites, and a camera is not needed to compare. The mark is not secret and is not signed: anyone can write it into a link that names their own address with their own key, and the lookup of section 6.6 still keeps a link from naming another person's address. A person who passes on a picture of their own QR code vouches for it as if they showed it, and an owner who opens a marked link someone sent trusts that sender like a person in front of them: a comparison overrides the owner's earlier refusal of the key (Rule S).

**A code or a link that does not match.** When a code or a link names one key for an address and the lookup returns another, either the code or link is wrong or the post office substitutes the key, and the device cannot tell which. Writing only the lookup would leave the post office's key current, trusted on first use without a warning: its letters would count as trusted and the owner's first letter would go to it, so a post office that substitutes the key would undo what the link promises the first letter ([PROTOCOL.md section 7.5](PROTOCOL.md#75-invitations)). Writing the named key would trust what nothing confirms. So the device trusts neither, and the owner decides. The doubt is a fact like the others, the latest time a code or a link contradicted the key, so a decision of the owner after it, on any device, settles it, and so does a later comparison of another key, by rule S. It never brings back a key the owner refused or retired. While a key is doubted and the owner trusts no other key, no key seen after it is trusted on first use: otherwise a post office that substitutes the key would just sign with a fresh one. A doubt governs only from then on. If the doubted key was the key the contact had, its current key apart from doubts, the letters it signed before the doubt stay where they were, as a retired key's do: they were already shown, so pulling them out would protect nothing, and a link, which anyone can make, cannot take earlier correspondence out of the Mailbox. The warning on the contact and the question whether to trust the key stay, and the owner's decision governs what follows. If the owner refuses the key, its letters leave the Mailbox, as any refused key's do. So they do if the owner chooses another key while it is in doubt: that refuses it, as it refuses every key that waits (section 6.6), because the owner chose against it.

**Rule S.** A comparison is the strongest evidence the owner can give, and it is given after looking at the person's phone, so everything before it is decided as the devices showed it at that moment: keys the owner trusted retire with their letters, other earlier keys are refused, and no warning about them returns from a device that synchronises later.

**Refusals are never dropped.** A dropped refusal lets the refused key come back on the next merge. Here every refusal is a verdict in its key entry, and section 6.4 bounds how many keys a stranger can add.

**Blocks.** A block is kept apart from the relation, as the latest block and the latest block the owner lifted after seeing it. A block therefore holds against every decision that did not see it, also one stamped later by a device whose clock ran ahead, and an invitation answer, which never sees anything, cannot lift it.

**A block keeps what came before it.** A block answers what someone writes from now on, so it takes away nothing the owner already has from them: their earlier letters stay in the Mailbox and in Old Email, and the owner can delete them with the block if they want. Which letters came before is decided by one fact on each side, the letter's `received` and the block's `blocked`, never by a device's clock or by when a device learned of the block, so all devices agree after any order of merges. A block and a decline delete the person's requests, because those are what the owner turns down. Unblocking only lifts the block: a person blocked for a while is the contact they were, and unblocking no longer declines them. One doubtful letter of a contact is no reason to decline or block them: a stolen key or phone is not the person, so the app deletes that letter alone.

**Names from letters.** A contact takes the writer's name into the same register as a name the owner types, so every device shows the same name, a later letter cannot change it, and the owner renames the contact as before. The device that shows the letter writes it; like any name, it reaches the other devices at once (section 7.1), at about the time they show the letter themselves, since they share the delivery hour. A stranger never gets a name this way: a name would make the address show as a contact (section 7.2), so a stranger's name stays in the heads of their letters.

**Retired keys and new letters.** A retired key's letters from before stay trusted, but a letter it signs after the owner moved away from it goes to Requests with a warning: an earlier key may be a lost or stolen phone.

**Sections are derived.** A stored section can disagree with the contact after a merge (a letter in the Mailbox from a key since refused). Here the section is recomputed.

**Delivery hour across devices.** A letter must not show on any device before its delivery hour, and neither may what it caused (a new key's warning, an invitation answer). The facts carry the envelope id that caused them, so the receiving device holds them without any extra field and without telling anything to a post office. The owner's own actions are not letters and show at once.

Once a letter shows on one device, it shows on all of them as soon as they have it: a person who has read a letter on the phone expects it on the Mac they open next, not at the Mac's next delivery hour. Four things make this so. The owner's devices carry out the same delivery hours, named by their times of the schedule, and each shows what reached the owner before its time, so a device that runs late shows at its late run what the others showed at the hour, and nothing more. The device that shows a letter at its delivery hour marks it `shown`, which covers a device that runs late, and delivery hours that come at different moments in different time zones. A schedule received late counts from the moment the owner chose it, so a Mac opened hours after the owner changed the schedule on the phone carries out the hours the phone did. And a device that gets a letter after the delivery hour that shows it, or that was set up after that hour, shows it at once by itself, from the letter's arrival and the shared schedule, and marks it `shown` too: this covers a phone that showed the letter at the hour without running, so without marking it, and a device that knows the letter only through sync and dates it a little later.

**Delivery hours at the times of the schedule.** An earlier version counted each delivery hour from the moment a device carried out the one before. A phone shows most delivery hours through a notification scheduled in advance and runs only when the owner opens it, so almost every run was late, and each late run moved that device's later hours for good: one device came at 19:45, another at 20:29. Since a letter shown on one device shows on all, the person then saw letters more often than once an hour. Here a delivery hour is named by its time of the schedule, and `last` is that time, so the hours depend only on the schedule and the time zone, not on when each device happened to run. A delivery hour shows what reached the post office before its time, by the post office's time of acceptance, which a device that fetches the letter knows however late it runs; so a late device shows exactly what an early one showed at the hour, and a letter that came after the hour waits for the next one on every device. The hour between two delivery hours is measured from the time of the last one, so after a trip or a change of the schedule a delivery hour still never comes less than an hour after the time of the one before it, and a time that has to wait shifts none of the hours after it. The price is that the delivery hour that waited and the next one come less than an hour apart, once: after a flight from Vienna to Kolkata just after 10:00, 14:00 there waits until 14:30, and 15:00 comes at 15:00.

**Store versions.** If items were versioned with the device clock, a clock fixed after running ahead could hide later changes from a peer's cursor, or resend everything every session. A persisted high-water mark and new versions only for changed values prevent both.

**The owner's record is not synchronised.** Every device fetches the owner's address record from the post office, which it needs anyway to send letters, so revocations and new devices need no second path.

**Cloud copy.** One record per item would leave concurrent saves to the provider's change tags, which providers do differently. Per-device files need no locking on any provider, show the provider less (not which item changed when, so not when a given letter was opened), and the signatures keep a revoked device from changing anything although it still knows the key. Both platforms use the same format, so one implementation serves both.

**Local network.** The handshake has no nonces, since the ephemeral key and the encapsulation are fresh in every session, and sends `P2` and `P3` as the very bytes that are signed, so nothing is re-encoded to check a signature. Wi-Fi and wired Ethernet are the networks a person is on; a computer at a desk often has only the cable, and reaches the phone on Wi-Fi through the same router. A VPN, a tunnel or the bridge of a virtual machine leads elsewhere, often under private addresses, so it is left out by its kind and not by its address.

**Ports from a range.** The firewall of Windows lets an app package accept connections only by a rule that names ports, so a random port would never be reachable. The range is in the part that is never assigned to a service (49152 to 65535), above the ports Linux gives to outgoing connections by default (up to 60999), so that a clash comes only from Windows and macOS, which give out ports from all of that part. There a few of 64 ports may be taken, or on Windows a whole block reserved for virtual machines; a device that finds no free one still connects to the others (section 4.2). A stranger who sees one of 64 ports learns only what the service type says already.

**Adding a computer.** The public key is too large for a QR code that reads well from a screen, so the code carries its hash, and the key follows on the local network.

- *Who may photograph the code.* The phone gives the recovery root only to the holder of the key whose hash it scanned, so `S` alone does not get it. Someone who has `S` can pose as the phone and give the computer an address of their own; the computer shows which address it was added to, and nothing of the person was on it before.
- *The phone does not sign, and does not say who it is.* A signature of the identity key in `m2` would tell anyone who photographed the code whose phone it is, before the computer has proved itself, and the computer could compare it with nothing: it learns the address only now. The setup binds the address to the session by itself. The recovery root is the private identity key, sent under keys that only this session has, and the computer checks that the record and its own certificate are signed by that very key. A signature over the transcript would prove less. The certificate names `K`, which was made for this code, so a setup recorded or made for another computer does not pass.
- *The confirmation comes after the handshake.* Only then does the phone know the computer's name, and that it is the computer that showed the code. Nothing about the person has left the phone by then.
- *A code from someone else.* A person can be talked into opening the code of a stranger's computer. The stranger has to be on the same local network within the 10 minutes, the link does nothing without the confirmation and the device lock, and the app takes none from a letter. What remains is what the confirmation asks: whether the computer is in front of the person.
- *Everything the recovery code holds.* The computer gets the recovery root, as every device of the person has it. Revoking the computer stops it as section 4.1 says, but does not take back the root.
- *`stored` before the upload.* The other way round, a computer that lost the connection would be listed for ever without a key, and letters would wait for it. This way it can only be the computer that has the key and is not listed yet, and that ends by itself: with the same `device_id`, key and `created`, the phone's upload and the computer's own are two versions of one entry, whichever comes first.
- *24 hours only as a fallback.* A computer that adds itself waits like any device without a confirmation, since the post office cannot tell it from a thief who has the root. The phone that holds the pending certificate ends the wait.
- *No clock of the computer.* The clock of a computer can be hours off, so the setup is checked without it.

**Bad items are skipped.** A batch that ended the session at a malformed item would stop synchronisation with that device for good, because the next session sends the same item again. Skipping it loses only that item, and the local report makes the bug visible.

**Schedule.** The delivery hour is the person's choice, not a device's; with different hours on two devices a letter would show at different times on each. The format names the three forms the owner can choose from. An interval with a start would be as short, but it can say things the product does not allow (deliveries at night), and every implementation would have to correct them in the same way. With three closed forms a value is either a choice the owner could make or malformed.

**People who move.** A contact could have been moved as a row: copy the facts to the new address and leave a forwarding note. Two devices that do this at different times, or for different addresses, then have to merge copies, and a fact written at the old address by a device that has not heard of the change stays behind. Here nothing moves. The same key at two addresses is what proves that they are one person's, and the devices already synchronise which keys they saw where, so the change needs one new fact: where the person was last found. A device that only ever saw a letter from each address comes to the same contact without any notice of the change.

**A comparison and the key trusted on first use.** Comparing a key by the code decides about every key the comparing device shows (section 6.6): the current key, also one trusted on first use, is retired, so its earlier letters stay in the Mailbox and only what it signs afterwards goes to Requests; a waiting key is refused. A key that only another device showed has no decision when the comparison reaches it, so Rule S refuses it, and its earlier letters move from the Mailbox to Requests with a warning. In the first case a forged key trusted on first use keeps its earlier letters in the Mailbox; key transparency ([PROTOCOL.md section 16](PROTOCOL.md#16-key-transparency)) closes the first-letter gap that makes this possible.

**Invitation window on the clock.** The 180 days are measured on stamps, which follow the post office's time within minutes (section 5.1).

## 13. Open items and future work

Open items:

- Integer map keys to save space, together with PROTOCOL.md.

Future work:

- Pad cloud files to fixed sizes, so the storage provider does not see letter sizes.
- Delete the cloud files of revoked devices.
- A shorter interval to devices already found after a local change.
- Compaction by size as well as by count.
- Limits for strangers that do not depend on the remote address.
- A tag in `m1` keyed with `L`, so that a responder drops strangers before the key encapsulation and they cannot use up its connection slots.
- Stamps reach `MaxStamp` in 2100; a later state version must widen them before then.
- A key's first sight counted from when its letter first showed, not from when it was fetched.
- A restored device announces at its first delivery hour only the letters the owner has not opened.
- Android before API 34 cannot tie a DNS-SD registration to the Wi-Fi network; there the system chooses where to advertise, and the filter of section 4.3 still applies.
- Synchronise before a comparison by the code where possible, so that a key only another device showed is retired like on that device, not refused, and an honest person's earlier letters stay in the Mailbox.
