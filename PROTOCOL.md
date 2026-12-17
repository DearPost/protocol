# DearPost Protocol

**Version:** 0.1 (draft)
**Status:** Work in progress. Breaking changes are expected until 1.0.

DearPost is an open protocol for calm, end-to-end encrypted letters between people. Anyone can run a post office on their own domain. Post offices exchange sealed envelopes over HTTPS. Only the recipient's devices can open them.

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

## Contents

1. [Design principles](#1-design-principles)
2. [Terminology](#2-terminology)
3. [Cryptography and encoding](#3-cryptography-and-encoding)
4. [Addresses](#4-addresses)
5. [Discovery](#5-discovery)
6. [Keys and devices](#6-keys-and-devices)
7. [Envelopes and letters](#7-envelopes-and-letters)
8. [Delivery](#8-delivery)
9. [Client API](#9-client-api)
10. [Federation API](#10-federation-api)
11. [Push gateway](#11-push-gateway)
12. [Old email](#12-old-email)
13. [Abuse resistance](#13-abuse-resistance)
14. [What a post office sees and stores](#14-what-a-post-office-sees-and-stores)
15. [Post office directory](#15-post-office-directory)
16. [Key transparency](#16-key-transparency)
17. [Versioning and conformance](#17-versioning-and-conformance)
18. [Open items](#18-open-items)

## 1. Design principles

The protocol exists to connect people who are far from each other through real letters. Every rule below follows from that.

1. **Letters, not chat.** A letter is a whole message from one person to one person. It cannot be edited after sending. There is no thread of quick replies.
2. **No signals about the recipient.** The protocol has no read receipts, no delivery receipts, no presence and no typing indicators. A sender learns only that a letter came back undelivered after 7 days.
3. **The server forgets.** A post office relays sealed envelopes and deletes them as soon as they are picked up. It keeps no archive, no sent mail, no contacts and no IP logs.
4. **The server cannot read.** Letters are end-to-end encrypted with post-quantum hybrid cryptography. A fully compromised post office cannot read letters. It cannot silently impersonate a user either, with one gap until key transparency ([section 16](#16-key-transparency)) is in place: for the first letter to a new contact, the sender's client trusts the identity key that the recipient's post office hands out, unless the fingerprint came from an invitation link, a QR code or a compared safety code. From the second letter on, a changed key raises a warning ([section 7.3](#73-opening)).
5. **Forward secrecy.** Every letter is sealed to a one-time prekey that the recipient deletes after opening it.
6. **The user owns their identity.** An identity is a key on the user's devices. An address only says where to deliver. A user can move to another post office and keep their contacts.
7. **Bounded servers.** A post office has a fixed amount of storage. It never grows with the number of users or undelivered letters.
8. **Federation without permission.** Anyone can run a post office. Any post office can exchange letters with any other.

## 2. Terminology

| Term | Meaning |
|---|---|
| Post office | A server that hosts addresses on one or more domains and relays envelopes. |
| Address | `local@domain`, in the same form as an email address. |
| Identity key | A long-term signing key pair that represents a person. The private part never leaves the user's devices and their platform keychain. |
| Device | One installation of a client on one phone or computer. Each device has its own keys. |
| Device certificate | A device's public keys signed by the identity key. |
| Prekey | A KEM public key published in advance by a device, used to seal one letter. |
| One-time prekey | A prekey that the post office hands out once and then deletes. |
| Last-resort prekey | A signed prekey used only when the device has no one-time prekeys left. Rotated at least weekly. |
| Letter | The plaintext a person writes: body text and optional photos. |
| Envelope | A sealed letter plus the routing data a post office needs. |
| Cache | The fixed-size storage where a post office holds envelopes that could not be passed to a device directly. |
| Return | A notice to the sender that an envelope was not picked up within 7 days. |
| Old email | Ordinary SMTP email. In the user interface this is called "Old Email". |

## 3. Cryptography and encoding

### 3.1. Algorithms

Only standard, published algorithms are used. Implementations MUST NOT substitute their own constructions.

| Purpose | Algorithm |
|---|---|
| Key encapsulation | X-Wing hybrid KEM: X25519 + ML-KEM-768 ([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)) |
| Public-key encryption | HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)), base mode, KEM X-Wing, KDF HKDF-SHA256, AEAD AES-256-GCM |
| Signatures | Hybrid: Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) and ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). Both signatures are computed over the same message. A hybrid signature is valid only if both parts are valid. |
| Content encryption | AES-256-GCM with a random 256-bit key and a random 96-bit nonce |
| Hashing | SHA-256 |
| Transport | TLS 1.3. Implementations SHOULD offer the X25519MLKEM768 hybrid key exchange. |

A hybrid public signing key is the pair `(ed25519_pub, mldsa65_pub)`. A hybrid signature is the pair `(ed25519_sig, mldsa65_sig)`. Both are encoded as CBOR maps:

```
hybrid-public-key = { "ed25519": bstr .size 32, "mldsa65": bstr .size 1952 }
hybrid-signature  = { "ed25519": bstr .size 64, "mldsa65": bstr .size 3309 }
```

ML-DSA-65 is used in its pure form with an empty context string. A hybrid private signing key is stored as a 64-byte seed: 32 bytes for Ed25519 followed by the 32-byte ML-DSA-65 seed (FIPS 204 `KeyGen_internal`).

X-Wing private keys are stored as their 32-byte seed. The HPKE KEM identifier for X-Wing is `0x647a`, as assigned in the X-Wing draft and used by CryptoKit and CIRCL.

### 3.2. Encoding

All protocol objects are encoded as deterministic CBOR ([RFC 8949, section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1)). Signatures are computed over the deterministic encoding of the object with its `sig` field removed, prefixed with a domain separation string:

```
signed_bytes = "DearPost-v0.1:" || object_type || 0x00 || cbor(object without "sig")
```

`object_type` is the ASCII name of the object, for example `device-certificate` or `envelope-header`. CBOR is chosen over JSON because post-quantum keys and signatures are large and must be signed byte for byte.

Objects in this document are shown in CDDL-like notation. Field names are encoded as text strings in v0.1. Integer keys MAY replace them in a later version to save space.

## 4. Addresses

### 4.1. Syntax

```
address = local "@" domain
local   = 3 to 32 characters of [a-z0-9._-]
```

- The local part starts and ends with a letter or digit and has no two dots in a row.
- Addresses are case-insensitive. Clients and post offices MUST lowercase them before comparing, signing or hashing.
- Only ASCII is allowed in the local part, so visually identical addresses cannot exist.
- The domain is an ordinary DNS name. Internationalised domains are used in their A-label (`xn--`) form.

### 4.2. Reserved names

A post office MUST reserve on every domain it hosts:

- the names required for mail operations by RFC 2142 and RFC 5321: `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `noc`;
- any names it uses for its own service.

`postmaster` and `abuse` MUST reach a human who operates the post office.

### 4.3. No reuse

An address that has ever been issued MUST NOT be issued to another identity, even after it is deleted. A post office keeps a permanent set of `SHA-256(address)` values for this purpose. Rebinding an address to a new identity key of the same owner follows [section 6.7](#67-losing-everything-and-rebinding-an-address).

## 5. Discovery

### 5.1. Finding a post office

To find the post office for `domain`, a client or post office:

1. Looks up the DNS SRV record `_dearpost._tcp.<domain>`. If it exists, the post office is at `https://<target>:<port>`.
2. Otherwise fetches `https://<domain>/.well-known/dearpost`.

The request carries the domain as a query parameter, `/.well-known/dearpost?domain=<domain>`, because one post office can serve many domains from one host. The answer MUST have `Content-Type: application/cbor`. An HTTP 404, a refused connection, a missing DNS name or any other non-5xx answer of another type means there is no post office. A timeout or any 5xx answer, whatever its type, means the post office exists but is down, never that there is none.

The result is a signed **office descriptor**:

```
office-descriptor = {
  "v": "0.1",
  "domain": tstr,                 ; the domain being served
  "api": tstr,                    ; base URL of the post office API
  "domain_key": hybrid-public-key,; signs federation requests (10.1)
  "push_gateway": tstr,           ; optional, see section 11
  "vrf_key": bstr,                ; key transparency VRF public key, see section 16
  "kt": bool,                     ; true once key transparency is enabled
  "valid_until": uint,            ; Unix time
  "sig": hybrid-signature         ; by domain_key
}
```

When the SRV target belongs to another organisation (a domain hosted by someone else's post office), the domain owner proves ownership with a DNS TXT record `_dearpost-owner.<domain>` containing the hosting post office's domain key fingerprint.

The domain key is remembered on first contact (trust on first use). A change of domain key is a security event: letters from that domain are treated as coming from strangers ([section 13.2](#132-first-letters)) until the change is confirmed by the post office directory or by key transparency.

### 5.2. Is this address secure?

After finding a post office, the client asks it about the specific address ([section 9.3](#93-look-up-an-address)). A domain can host DearPost addresses and ordinary email addresses side by side:

| Result | Meaning | User interface |
|---|---|---|
| Post office found, address exists | Send a sealed envelope. | Green closed lock, "Send" |
| Post office found, address does not exist | The address is ordinary email. | Red open lock, "Open in Mail" |
| No post office, MX record exists | Ordinary email. | Red open lock, "Open in Mail" |
| Post office found but not responding | Network error. MUST NOT be treated as ordinary email. | Wait and retry |

A client MUST remember addresses and identity keys it has seen as secure. It MUST NOT offer to send a letter to a known secure address or contact as ordinary email without an explicit warning.

## 6. Keys and devices

### 6.1. Identity key

Each person has one identity key: a hybrid signing key pair. The private part is created on the first device and synchronised to the user's other devices through the platform's end-to-end encrypted keychain (iCloud Keychain on Apple platforms, Block Store on Android). It is never sent to a post office.

An **identity fingerprint** is `SHA-256(cbor(identity_public_key))`, shown to people as a QR code and as 12 groups of 5 digits.

### 6.2. Device certificate

```
device-certificate = {
  "v": "0.1",
  "address": tstr,
  "device_id": bstr .size 16,        ; random
  "device_key": hybrid-public-key,   ; signs envelopes and requests from this device
  "created": uint,
  "active_from": uint,               ; see 6.5
  "identity_key": hybrid-public-key,
  "sig": hybrid-signature            ; by identity_key
}
```

### 6.3. Prekeys

Each device publishes prekeys to its post office:

```
prekey = {
  "device_id": bstr .size 16,
  "prekey_id": uint,
  "kind": "one-time" / "last-resort",
  "public": bstr,                    ; X-Wing public key
  "expires": uint,                   ; last-resort only
  "sig": hybrid-signature            ; by the device key
}
```

- A device SHOULD keep about 100 one-time prekeys at its post office and refill them whenever it connects.
- A device MUST keep exactly one valid last-resort prekey and replace it at least every 7 days.
- A post office MUST hand out each one-time prekey at most once and delete it immediately.
- When a device has no one-time prekeys left, the post office hands out the last-resort prekey.
- After opening an envelope, the device MUST delete the private part of the one-time prekey it used. After that, nothing can open that envelope again.

### 6.4. Address record

A post office publishes for each address:

```
address-record = {
  "address": tstr,
  "version": uint,                   ; starts at 1, +1 on every change (section 16)
  "identity_key": hybrid-public-key,
  "devices": [* device-certificate],
  "revoked": [* bstr .size 16],      ; revoked device_ids
  "sig": hybrid-signature            ; by identity_key, over the whole record
}
```

The record is signed by the identity key, so a post office cannot add a device, remove a revocation or change the identity key without the owner's key. Clients MUST verify the signature and every device certificate. A post office MUST reject a new record whose `version` is not exactly one higher than the current one.

### 6.5. Adding a device

Adding a device is a loud event:

1. The new device creates its device key. An existing device of the same person signs the new device certificate with the identity key and uploads the updated address record.
2. If the user confirms the new device on an existing device (one tap), `active_from` is the current time.
3. Otherwise `active_from` is 24 hours later. Senders MUST NOT seal letters to a device before its `active_from`.
4. All existing devices show "A new device was added" with the device type and time.

This prevents someone with a few minutes of access to an unlocked phone from silently adding a device.

### 6.6. Revoking a device

Any device of the same person can revoke another by adding its `device_id` to `revoked` and re-signing the address record. A revoked device receives no further letters.

### 6.7. Losing everything and rebinding an address

Normally a lost phone does not change the identity: the identity key comes back from the platform keychain or from the optional recovery code. Rebinding an address to a **new** identity key is needed only when all of these are lost, and it is protected against takeover:

1. The owner proves control of the registration account (section 9.1) to the post office.
2. The post office creates a pending rebind and publishes it in the address record. The new identity key becomes active **7 days** later.
3. During those 7 days the old keys stay active. Letters are sealed to the old keys only, so the new key never receives a letter written for the old one.
4. Every remaining device of the old identity is notified at once and can cancel the rebind with a request signed by the old identity key.
5. The rebind is recorded in key transparency ([section 16](#16-key-transparency)). Contacts' clients MUST show a prominent warning that the key has changed.

### 6.8. Moving to another post office

A person can move to an address on another domain. The client sends each contact a **move notice**, a letter of type `move` signed by the unchanged identity key, containing the new address. Receiving clients update the contact automatically because the identity key matches.

## 7. Envelopes and letters

### 7.1. Letter (plaintext)

```
letter = {
  "v": "0.1",
  "type": "letter" / "move" / "old-email",
  "from": tstr,                      ; sender address
  "to": tstr,                        ; exactly one recipient address
  "written": uint,                   ; Unix time, rounded to the minute
  "body": tstr,                      ; UTF-8 plain text
  "photos": [* photo],
  "invite_token": bstr,              ; optional, see 7.5
  "move_to": tstr                    ; type "move" only
}

photo = {
  "media_type": "image/jpeg" / "image/heic",
  "data": bstr
}
```

- A letter has exactly one recipient and no subject.
- Clients MUST remove EXIF and all other metadata from photos before sealing.
- A letter of type `old-email` is created by a post office from incoming SMTP mail ([section 12](#12-old-email)). It additionally carries `subject` and the original headers needed for display.

### 7.2. Sealing

The sender's device:

1. Fetches the recipient's address record and verifies it ([section 6.4](#64-address-record)).
2. Claims one prekey for every active, non-revoked recipient device ([section 9.4](#94-claim-prekeys)) and verifies each prekey signature.
3. Builds the signed letter:
   ```
   signed-letter = {
     "letter": letter,
     "sender_cert": device-certificate,
     "envelope_id": bstr .size 16,
     "seen_heads": seen-heads,         ; section 16.8, empty until key transparency is enabled
     "sig": hybrid-signature           ; by the sender device key
   }
   ```
4. Generates a random content key `K` and nonce `N`, and encrypts `cbor(signed-letter)` with AES-256-GCM: `ciphertext = AES-256-GCM(K, N, plaintext, aad = envelope_id)`.
5. For every recipient device, seals `K` with HPKE to that device's prekey:
   ```
   info = "DearPost-v0.1:seal" || envelope_id || recipient_address || device_id
   (enc, sealed_key) = HPKE.Seal(prekey.public, info, aad = envelope_id, pt = K)
   ```
6. Builds the envelope:
   ```
   envelope = {
     "v": "0.1",
     "envelope_id": bstr .size 16,
     "to": tstr,
     "keys": [* { "device_id": bstr, "prekey_id": uint, "enc": bstr, "sealed_key": bstr }],
     "nonce": bstr .size 12,
     "ciphertext": bstr
   }
   ```

The content is encrypted once. Each additional device adds only one sealed key of about 1.2 KB.

The sender's address, certificate and signature are inside the ciphertext. The outer envelope carries only the recipient and the envelope id. The sending post office vouches for the sender in the federation request ([section 10.2](#102-deliver-an-envelope)).

### 7.3. Opening

The recipient's device:

1. Finds its entry in `keys`, opens `K` with the private part of the named prekey, and deletes that private part.
2. Decrypts the ciphertext and verifies the sender certificate against the sender's identity key and the letter signature against the sender device key.
3. Checks that `letter.to` is its own address and that `envelope_id` has not been seen before. Duplicates are discarded silently.
4. Applies trust on first use: if the sender's identity key differs from the one remembered for that address, the client MUST show a prominent warning.

### 7.4. Maximum size

An envelope MUST NOT exceed 32 MiB. Clients compress photos so that normal letters stay far below this limit. The limit exists so that a single envelope cannot fill a post office's cache.

### 7.5. Invitations

An invitation link has the form:

```
https://dearpost.app/invite#<base64url(cbor(invitation))>

invitation = {
  "address": tstr,
  "identity_fingerprint": bstr .size 32,
  "token": bstr .size 16               ; random, one-time
}
```

The part after `#` is never sent to a web server. When the invited person installs a client, the inviter is added to their contacts and the fingerprint protects the first letter against key substitution. The first letter carries `invite_token` inside the ciphertext, so the inviter's client recognises the invited person and places the letter in the Mailbox instead of Requests. Post offices are not involved.

## 8. Delivery

### 8.1. Path of an envelope

```
sender device -> sender's post office -> recipient's post office -> recipient devices
```

Clients talk only to their own post office. A sender's post office makes all requests to other post offices on the client's behalf (address lookup, prekey claims, delivery), so other post offices never see a client's IP address.

### 8.2. Direct pass and cache

When an envelope arrives at the recipient's post office:

1. The post office writes the envelope to the cache before it answers the sender, so every accepted envelope survives a restart and the answer does not reveal whether a device is connected.
2. If any recipient device holds an open connection ([section 9.6](#96-receive-envelopes)), the post office passes the envelope to it at once. Otherwise it wakes the devices with an empty push signal ([section 11](#11-push-gateway)).
3. The envelope is deleted when every active device has acknowledged it, or 7 days after arrival, whichever comes first.
4. If at least one device acknowledged it, the remaining devices get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)). If no device acknowledged it within 7 days, the post office sends a return ([section 8.4](#84-returns)).

### 8.3. Bounded cache and backpressure

A post office allocates a fixed amount of storage for the cache. It MUST NOT exceed it. When the cache is full, it answers a delivery with HTTP 503 and a `Retry-After` header. The sending device keeps the letter and retries automatically. Nothing is lost, because the sender's device holds the letter until delivery or return.

The cache is shared fairly ([section 13.4](#134-cache-fairness)), so one sender cannot take it all.

### 8.4. Returns

```
return-notice = {
  "envelope_id": bstr .size 16,
  "reason": "expired" / "rejected"
}
```

A return carries no content. The sender's post office passes it to the sender's devices. The sending device moves its own copy of the letter to Returned. A sender's device keeps a hidden copy of each sent letter for 7 days and deletes it if no return arrives.

There are no delivery receipts. No return within 7 days means the letter was picked up.

Letters from a sender the recipient has blocked are discarded silently and do not produce a return.

### 8.5. Between the owner's devices

An envelope does not always reach every device of the recipient. The post office deletes it once one device has acknowledged it and the others have not picked it up in time ([section 8.2](#82-direct-pass-and-cache)), and a sender leaves out devices that have no prekey ([section 9.4](#94-claim-prekeys)). The owner's devices therefore pass letters to each other.

- Synchronisation between the owner's devices is not part of the post office protocol. A post office MUST NOT take part in it and never stores letters for it.
- A client SHOULD synchronise directly over the local network when the devices are near each other.
- A client SHOULD also synchronise through an end-to-end encrypted copy in the user's own cloud storage (for example iCloud or Google Drive) when the user has more than one device. The key for this copy is kept in the platform's end-to-end encrypted keychain, next to the identity key ([section 6.1](#61-identity-key)). The storage provider sees only sizes and times.
- A letter that arrives by synchronisation is shown at the device's next delivery hour, like any other letter.
- The format of the encrypted copy is client-specific. Interoperability between clients of different vendors on one user's devices is out of scope for v0.1.

## 9. Client API

All client requests go to the client's own post office over HTTPS. Request and response bodies are CBOR (`application/cbor`).

### 9.1. Registration

A post office decides how to protect registration. The DearPost post office requires:

- Sign in with Apple or Google. The post office stores only a keyed hash (HMAC, with a secret key that stays on the server) of the account's stable identifier (`sub`) and allows at most 3 addresses per account.
- Platform attestation that the request comes from the genuine DearPost app on a real device (App Attest on iOS, Play Integrity on Android).

Registration creates the address, the first device certificate, the signed address record and the first batch of prekeys:

`POST /v0/register` (not signed by a device, since the device is not known yet)

```
register-request = {
  "record": address-record,          ; version 1, exactly one device, active now
  "prekeys": [* prekey],             ; of that device, with one last-resort prekey
  "attestation": {
    "kind": "app-attest" / "play-integrity" / "none",
    "token": bstr,                   ; platform attestation
    "sign_in": "apple" / "google",
    "id_token": bstr                 ; from Sign in with Apple or Google
  }
}
```

The answer is `201` with a `lookup-response`, `409` with `name-taken` or `name-reserved`, or `403` when the post office does not accept registrations. Post offices with open registration (for tests and private use) accept `"kind": "none"`.

### 9.2. Authentication

Every request is signed by the device key:

```
DearPost-Device: <base64url(device_id)>
DearPost-Time: <Unix time, decimal>
DearPost-Nonce: <base64url(16 random bytes)>
DearPost-Signature: <base64url(cbor(hybrid-signature))>
```

base64url is unpadded. The signature is made as in [section 3.2](#32-encoding) with object type `request` over:

```
request = {
  "method": tstr,                    ; e.g. "POST"
  "path": tstr,                      ; escaped path without the query
  "time": uint,                      ; as in DearPost-Time
  "nonce": bstr .size 16,
  "body_sha256": bstr .size 32,      ; SHA-256 of the body, of the empty string if none
  "signer": tstr                     ; the DearPost-Device (or DearPost-Office) header value
}
```

The post office rejects a time more than 5 minutes away from its own and a nonce it has seen from the same signer within 10 minutes.

Errors are answered with a CBOR body:

```
error-response = { "error": tstr, "message": tstr }
```

| `error` | Meaning |
|---|---|
| `no-such-address` | The post office exists and has no such address: ordinary email. |
| `no-post-office` | The domain has no post office: ordinary email. |
| `office-down` | The post office exists but does not answer. Never fall back to ordinary email. |
| `cache-full` | 503 with `Retry-After`. |
| `rate-limited` | 429 with `Retry-After`. |
| `no-prekeys` | No recipient device has a prekey right now. 503 with `Retry-After`. |
| `unauthorized`, `forbidden`, `conflict`, `bad-request`, `name-taken`, `name-reserved` | As named. |

### 9.3. Look up an address

`GET /v0/address/{address}` returns `lookup-response = { "record": address-record, "kt_proof": bstr }` with the `kt-proof` ([section 16.5](#165-proofs-for-senders)), or 404 if the address does not exist at that post office. A post office whose descriptor has `"kt": false` omits the proof. Once a client has seen `"kt": true` for a post office, it MUST NOT accept records from that post office without a valid proof. For addresses on other domains, the post office performs discovery and the lookup itself.

Lookups count toward the first-contact budget ([section 13.2](#132-first-letters)).

### 9.4. Claim prekeys

`POST /v0/address/{address}/prekeys` returns one prekey for each active device of the address. One-time prekeys are deleted on hand-out.

```
prekey-bundle = { "record": address-record, "prekeys": [* prekey] }
```

A device that has no prekey at the moment is left out. The sender seals for the devices that are in the bundle; the others get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)).

### 9.5. Send an envelope

`POST /v0/envelopes` with the envelope as the body. Responses:

| Status | Meaning |
|---|---|
| 202 | Accepted by the sender's post office. |
| 503 + `Retry-After` | Cache full on the way. Retry later. |
| 429 + `Retry-After` | First-contact budget exhausted. Retry later. |
| 4xx | Malformed or rejected. |

### 9.6. Receive envelopes

A device opens a WebSocket at `GET /v0/stream`. The post office sends cached envelopes and then streams new ones as they arrive. The device acknowledges each envelope by id after storing it, and the post office deletes it once all active devices have acknowledged it.

Each WebSocket message is one binary CBOR frame:

```
stream-message = {
  "t": "item" / "prekeys-low" / "ack",
  "item": inbox-item,                ; "item", office to device
  "count": uint,                     ; "prekeys-low": one-time prekeys left
  "ack": ack                         ; "ack", device to office
}
inbox-item = {
  "kind": "envelope" / "return",
  "envelope": envelope,              ; kind "envelope"
  "return": return-notice            ; kind "return"
}
ack = { "kind": "envelope" / "return", "id": bstr .size 16 }
```

A device that cannot hold a connection open (for example, an app woken briefly by a push signal) uses `GET /v0/inbox`, which returns `{ "items": [* inbox-item] }`, and `POST /v0/inbox/ack` with `{ "acks": [* ack] }`.

### 9.7. Device management

- `PUT /v0/address-record` uploads a new signed address record (add or revoke a device). With key transparency enabled, the response is a `pending-binding` ([section 16.4](#164-pending-bindings)).
- `GET /v0/kt/history` returns all versions of the device owner's address record from the last 30 days, with proofs ([section 16.6](#166-monitoring-by-the-owner)).
- `POST /v0/prekeys` uploads `{ "prekeys": [* prekey] }` (one-time prekeys or a new last-resort prekey) and answers `{ "one_time_left": uint }`.
- A new device that has the identity key but no confirmation from an existing device may upload a record that adds only itself, with `active_from` at least 24 hours ahead ([section 6.5](#65-adding-a-device)).
- `POST /v0/push` registers `{ "handle": bstr }`, the device's opaque push gateway handle ([section 11](#11-push-gateway)).
- `POST /v0/rebind` and `POST /v0/rebind/cancel` implement [section 6.7](#67-losing-everything-and-rebinding-an-address).

### 9.8. Block and report

- `POST /v0/blocks` with `{ "address": tstr }` adds a sender address to the device owner's block list. The post office stores `SHA-256(sender_address)` and discards matching envelopes. `POST /v0/blocks/remove` takes it off.
- `POST /v0/reports` reports a sender as abusive. The report contains the sender address and envelope id, never the letter. The post office forwards it to the sender's post office ([section 13.3](#133-reports)).

## 10. Federation API

### 10.1. Request signing

Every request between post offices is signed by the sending post office's domain key:

```
DearPost-Office: <sender domain>
DearPost-Signature: <base64url(hybrid-signature)>
```

The signature covers the same fields as in [section 9.2](#92-authentication), with `DearPost-Office` as the signer, and uses the same `DearPost-Time` and `DearPost-Nonce` headers. The receiving post office verifies it against the office descriptor of the named domain. For a delivery, the domain MUST be the domain of the `from` address.

### 10.2. Deliver an envelope

`POST /v0/federation/envelopes`

```
delivery = {
  "envelope": envelope,
  "from": tstr     ; sender address, vouched for by the sending post office
}
```

The receiving post office uses `from` for budgets, blocks and reports. The recipient's client verifies the real sender from the signed letter inside the envelope.

### 10.3. Look up and claim prekeys

`GET /v0/federation/address/{address}` and `POST /v0/federation/address/{address}/prekeys` behave like their client counterparts and are rate-limited per requesting domain.

### 10.4. Returns and reports

`POST /v0/federation/returns` carries `{ "return": return-notice, "to": tstr }`, where `to` is the sender address. `POST /v0/federation/reports` carries abuse reports.

## 11. Push gateway

Only the publisher of a mobile app can send pushes to it. The DearPost push gateway therefore relays empty "check your mail" signals from any post office to Apple and Google push services.

- A device registers its push token with the gateway and receives an **opaque handle**: the token encrypted to the gateway and bound to the device's post office domain.
- The device gives the handle to its own post office only. Other post offices never see it.
- The gateway accepts a signal for a handle only from the post office it is bound to, verified by the domain key. It collapses frequent signals into one.
- A signal carries no content, sender or envelope id. The app wakes, connects to its post office and fetches envelopes silently. Letters are shown at the user's delivery hour, which never leaves the device.

## 12. Old email

This section is informative for post offices that accept ordinary email.

- A post office MAY accept SMTP mail for its addresses, either with its own SMTP listener or behind an existing mail server through LMTP.
- At the SMTP `RCPT` stage, the mail server asks the post office whether the address exists and whether its owner accepts old email. If not, the mail is rejected with a short message that invites the sender to DearPost.
- Bulk mail is rejected at receipt by technical markers, without reading content: `List-Unsubscribe`, `Precedence: bulk`, and known bulk-sending services.
- Accepted mail is spam-filtered, sealed immediately into an envelope of type `old-email` to the recipient's devices exactly like a letter, and the plaintext is discarded.
- A post office MUST NOT send ordinary email on behalf of users. Clients hand replies to ordinary email addresses to the user's own mail app.
- Domains that host only DearPost addresses SHOULD publish `v=spf1 -all` and a DMARC policy of `reject`, so that ordinary email claiming to come from them is rejected everywhere.

## 13. Abuse resistance

Defences react to behaviour that people do not show, such as writing to thousands of strangers. Honest users should never notice them. Exact thresholds are left to each post office.

### 13.1. Registration

Covered in [section 9.1](#91-registration).

### 13.2. First letters

A letter to someone who has not accepted the sender, and an address lookup, spend the sender's **first-contact budget**. The budget is generous for a person, grows as recipients accept the sender, and shrinks when they decline or report. Letters to existing contacts never spend it.

The recipient's post office keeps a separate budget per sending domain. A domain it has never seen starts with a small budget that grows with age and acceptance.

Letters from strangers are shown in Requests as text only. Photos from a sender are shown only after the recipient accepts them.

### 13.3. Reports

A report is a signed signal "this address sends unwanted letters", without content. The sender's post office reduces the budget of that address and of other addresses registered with the same account.

### 13.4. Cache fairness

- Envelopes from senders in the recipient's contacts have priority.
- Each sender address and each sending domain may occupy at most a fair share of the cache. Above it, that sender gets 503 while others continue.

### 13.5. Prekey claims

Prekeys are handed out only to authenticated devices and post offices. A requester that claims prekeys without delivering an envelope gets increasing delays. When a device's stock runs low, its post office wakes it to refill.

## 14. What a post office sees and stores

| Data | Seen | Stored |
|---|---|---|
| Letter content, photos, subject | Never | Never |
| Sender address of an envelope | Yes | Until the envelope is delivered or expires |
| Recipient address, envelope size, time | Yes | Until the envelope is delivered or expires |
| Public keys and address records | Yes | Yes |
| One-time prekeys | Yes | Until handed out |
| Hash of the registration account `sub` | Yes | Yes |
| Hashes of all issued addresses | Yes | Permanently, to prevent reuse |
| Hashes of blocked senders | Yes | Until the user unblocks |
| Opaque push handles | Yes | Yes |
| Key transparency tree and roots | Yes | Yes, bounded ([section 16.10](#1610-storage)) |
| Previous versions of address records | Yes | 30 days |
| IP addresses | While connected | Never logged |
| Read status, delivery time, presence | Not part of the protocol | Never |
| Sent letters, contacts, delivery schedule | Never | Never |

Post offices MUST NOT include the cache in backups.

## 15. Post office directory

Clients show a list of approved post offices at registration. The directory is a CBOR document:

```
directory = {
  "v": "0.1",
  "issued": uint,
  "valid_until": uint,             ; at most 30 days after issued
  "offices": [* {
    "domain": tstr,
    "domain_key_fingerprint": bstr,
    "country": tstr,               ; ISO 3166-1 alpha-2
    "operator": tstr,
    "privacy_policy": tstr,        ; URL
    "abuse_contact": tstr,
    "registration_limits": tstr    ; URL
  }],
  "sigs": [* hybrid-signature]     ; at least 2 of the 3 directory keys
}
```

The directory keys are kept offline. Clients ship with their public keys. Approval for registration does not affect federation: any post office can exchange letters with any other.

## 16. Key transparency

Key transparency makes it impossible for a post office to show a false identity key or address record without being caught. It closes the one gap that end-to-end encryption alone leaves open: substitution of a key at first contact.

Implementation is planned right after MVP. The data structures it needs (versioned address records, pending bindings, seen heads in letters) are part of v0.1, so that MVP post offices and clients can switch it on without breaking compatibility.

### 16.1. Guarantees

- **No silent substitution.** A sender's client accepts an address record only with a proof that the same record is published to everyone.
- **No split view.** A post office cannot show one tree to one client and another tree to another client without producing signed evidence of the lie.
- **The owner sees every change.** Each change of an address record is visible to the owner's own devices.
- **No address enumeration.** The published tree does not reveal which addresses exist.
- **Bounded storage.** Storage grows with the number of addresses, not with time.

### 16.2. Tree

Each post office maintains one **verifiable map**: a sparse Merkle tree of depth 256 over SHA-256.

- **Index.** The leaf position of an address is `VRF(office_vrf_key, lowercase(address))`, using ECVRF-EDWARDS25519-SHA512-TAI ([RFC 9381](https://www.rfc-editor.org/rfc/rfc9381)). Only the post office can compute it, and it proves the result with a VRF proof, so nobody can walk the tree to list addresses.
- **Leaf value.**
  ```
  leaf = SHA-256("DearPost-v0.1:kt-leaf" || uint64(version) || SHA-256(cbor(address-record)))
  ```
  `version` is the address record's version ([section 6.4](#64-address-record)). It starts at 1 and increases by one on every change. A deleted address keeps its leaf as a tombstone record with a higher version, because addresses are never reused.
- **Inner node.** `SHA-256(0x01 || left || right)`. Empty subtrees use fixed default hashes, so the tree stores only nodes on paths to existing leaves.

### 16.3. Epochs and signed heads

Every hour the post office applies all record changes of that hour and publishes a **signed tree head**:

```
tree-head = {
  "domain": tstr,
  "epoch": uint,                      ; increases by one every epoch
  "time": uint,
  "root": bstr .size 32,
  "chain": bstr .size 32,             ; SHA-256(previous chain || epoch || root)
  "witness_sigs": [* witness-signature],
  "sig": hybrid-signature             ; by the domain key
}
```

The `chain` field links every epoch to all previous ones. The post office signs only the latest head. For older epochs it keeps only the 32-byte root, which is enough to recompute the chain: about 280 KB per year.

### 16.4. Pending bindings

A changed record enters the tree at the next epoch, up to one hour later. So that users never wait, the post office immediately returns a **pending binding** for a record that is not yet in the tree:

```
pending-binding = {
  "address": tstr,
  "version": uint,
  "record_hash": bstr .size 32,
  "epoch": uint,                      ; the epoch that will include it
  "sig": hybrid-signature             ; by the domain key
}
```

A client may use the record at once and MUST check in the background that the promised epoch contains it. If it does not, the signed pending binding is proof that the post office misbehaved, and the client raises an alarm ([section 16.9](#169-alarms)).

### 16.5. Proofs for senders

An address lookup ([section 9.3](#93-look-up-an-address)) returns, together with the record:

```
kt-proof = {
  "head": tree-head,
  "vrf_output": bstr,
  "vrf_proof": bstr,
  "version": uint,
  "siblings_bitmap": bstr .size 32,   ; which of the 256 siblings are not default
  "siblings": [* bstr .size 32],      ; non-default siblings only
  ? "pending": pending-binding
}
```

The sender's client verifies:

1. the VRF proof for the address;
2. that the leaf computed from `version` and the received record matches the path to `root`, or that a valid pending binding covers the record;
3. the head signature, its witness signatures ([section 16.7](#167-witnesses)) and that the head is no older than 2 epochs;
4. that the head's epoch is not lower than any head of this post office the client has seen before.

A sender's client also proves to itself that nothing changed since the last letter: if the record version for a known contact went up, the new record MUST be signed by the same identity key, or the client shows the key-change warning.

### 16.6. Monitoring by the owner

Each device checks its own address at least once a day when it is online:

- It fetches the proof for its own address and every record version published since its last check. The post office keeps record history for 30 days.
- Every version MUST be signed by the owner's identity key and MUST describe devices the owner knows. A version the owner did not make (for example a rebind by someone else or an unknown device) raises an alarm on all of the owner's devices.
- If a device has been offline for longer than 30 days, it checks the current version and the device list, and the owner is told that older history could not be checked.

### 16.7. Witnesses

A **witness** is an independent server, for example another post office or a volunteer, that checks heads and co-signs them:

```
witness-signature = {
  "witness": tstr,                    ; witness domain
  "epoch": uint,
  "chain": bstr .size 32,
  "sig": hybrid-signature             ; by the witness key
}
```

A witness co-signs a head only if its `chain` extends the last chain the witness co-signed for that post office. So a post office cannot rewrite history or fork the tree without every witness seeing it.

Witnesses may also audit the tree: the post office publishes for each epoch the list of changed leaves (`vrf_output`, old leaf, new leaf), kept for 30 days. An auditor checks that the root changes exactly by those leaves and that versions only grow.

The post office directory ([section 15](#15-post-office-directory)) lists approved witnesses. Clients require signatures from at least 2 of them for heads of directory-listed post offices. For other post offices, witness signatures are optional in v0.1.

### 16.8. Gossip in letters

To catch a post office that shows different heads to different people, every signed letter carries the latest heads its sender has seen:

```
seen-heads = [* {
  "domain": tstr,
  "epoch": uint,
  "chain": bstr .size 32,
  "sig": hybrid-signature             ; the post office's own signature on that head
}]
```

The sender includes the heads of its own post office and of the recipient's post office. The recipient compares them with the heads it has seen. Two validly signed heads of the same post office with the same epoch and different `chain` values are cryptographic proof of a split view.

Because heads travel inside encrypted letters, post offices cannot see or filter this exchange.

### 16.9. Alarms

When a client detects misbehaviour (a broken pending binding, two conflicting signed heads, a record version not made by the owner), it:

- shows a clear warning to the person affected;
- keeps the signed evidence;
- offers to send the evidence to the post office directory maintainers.

Evidence consists only of signed heads, pending bindings and record hashes. It contains no letters.

### 16.10. Storage

| What | Size |
|---|---|
| Tree | About 100 bytes per address |
| Roots of past epochs | 32 bytes per hour, about 280 KB per year |
| Record history | 30 days |
| Per-epoch change lists for auditors | 30 days |

Nothing grows with time beyond the 32-byte roots.

### 16.11. Post-quantum note

Integrity rests on SHA-256 and on hybrid signatures and remains secure against quantum attacks. The VRF is classical. A future quantum attacker could reverse VRF outputs and list addresses, which affects privacy of the address list only, not the security of letters. A post-quantum VRF will replace it when one is standardised.

## 17. Versioning and conformance

- Every object carries `"v"`. The API path carries the major version (`/v0/`).
- Before 1.0 any version may break compatibility.
- The protocol repository includes test vectors for every cryptographic operation and every object, and a conformance suite that a post office or client must pass to be listed in the directory.

## 18. Open items

- Complete CDDL schemas and published test vectors. Field names are the CBOR text keys shown in this document.
- Confirm the HPKE KEM identifier for X-Wing (`0x647a`) when the draft is final.
- Format of the recovery code.
- Exact first-contact budget defaults for the reference post office.
- Federation endpoints for witnesses and auditors.
- Post-quantum VRF once standardised.
