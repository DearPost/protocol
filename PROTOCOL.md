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
| Cache | The fixed-size storage where a post office holds every envelope it accepted until the recipient's devices pick it up or it expires. |
| Return | A notice to the sender that an envelope was not picked up within 7 days. |
| Old email | Ordinary SMTP email. In the user interface this is called "Old Email". |
| Push gateway | A server run by the publisher of an app that wakes the app's devices through Apple and Google push services on behalf of any post office. |
| Push handle | An opaque string, issued by a push gateway, that lets one post office wake one device without knowing its push token. |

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

A post office MUST reserve on every domain it serves the names required for mail operations by RFC 2142 and RFC 5321: `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `noc`. `postmaster` and `abuse` MUST reach a human who operates the post office.

On its own domains a post office SHOULD also reserve:

- names it uses for its own service, such as `admin`, `support`, `noreply` and `mailer-daemon`;
- its own name and the names of its project, together with names that contain them or are made to look like them (`dear-p0st`, `anna.dearpost`, `deaarpost`, `dearpots`, `clearpost`): after folding (below), one doubled letter, one swap of two adjacent letters, or `vv` and `cl` read as `w` and `d`, anywhere in the name. Other one-letter changes make ordinary words (`fruit`, `nearpost`, `wroteme`) and are not reserved;
- addresses that already exist as ordinary mailboxes on a mail server in front of it ([section 12](#12-old-email));
- a short list of slurs.

On a domain hosted for its owner ([section 5.3](#53-domains-hosted-for-their-owners)) service names belong to the owner; mail operation names and slurs stay reserved.

Reserved names are compared after folding look-alike characters: `.`, `-` and `_` are ignored, and `0`, `1`, `i`, `3`, `4`, `5`, `7` and `rn` count as `o`, `l`, `l`, `e`, `a`, `s`, `t` and `m`. So `p0stmaster` and `no_reply` are reserved too.

Mail operation, service and project names and slurs are public rules: anyone can read them in a post office's code, and a name they reserve is answered with `409 name-reserved` at any step of a registration. Other names a post office keeps, such as the mailboxes on a mail server in front of it or names its operator holds for people, are private. A post office answers them only to a request that is signed in and attested, exactly as it answers an issued name (`409 name-taken`: the same status, body and headers, after the same work). The answer does not tell a kept name from an issued one, but a lookup does ([section 9.3](#93-look-up-an-address)): an issued address is found, a kept name is not. So whoever has the genuine app and an account can learn of one name at a time whether it is kept. What protects the list of kept names is the cost of each such answer: a request attested by the app on a real device, an Apple or Google account, and the few refused names each account gets a day ([section 9.1](#91-registration)). The operator lets the person a name is kept for register it with a one-time grant ([section 9.1](#91-registration)).

### 4.3. No reuse

An address that has ever been issued MUST NOT be issued to another identity, even after it is deleted. A post office keeps a permanent set of `SHA-256(address)` values for this purpose. Rebinding an address to a new identity key of the same owner follows [section 6.7](#67-losing-everything-and-rebinding-an-address).

Names that look alike MUST NOT belong to different people either. The **skeleton** of a local part drops `.`, `-` and `_` and replaces `0` with `o`, `1` with `l` and `rn` with `m`. A post office issues at most one name per skeleton on a domain and keeps a permanent set of `SHA-256(skeleton "@" domain)` values. A name whose skeleton is taken is answered with `409 name-taken`, so `anna.k`, `anna_k` and `annak` cannot belong to different people.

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
  "push_gateway": tstr,           ; optional, informative: a push gateway this office signals through (section 11)
  "vrf_key": bstr,                ; key transparency VRF public key, see section 16
  "kt": bool,                     ; true once key transparency is enabled
  "valid_until": uint,            ; Unix time
  "sig": hybrid-signature         ; by domain_key
}
```

When the SRV target belongs to another organisation (a domain hosted by someone else's post office), the domain owner proves ownership to that post office with a DNS TXT record `_dearpost-owner.<domain>` ([section 5.3](#53-domains-hosted-for-their-owners)).

The domain key is remembered on first contact (trust on first use). A change of domain key is a security event: letters from that domain are treated as coming from strangers ([section 13.2](#132-first-letters)) until the change is confirmed by the post office directory or by key transparency.

### 5.2. Is this address secure?

After finding a post office, the client asks it about the specific address ([section 9.3](#93-look-up-an-address)). A domain can host DearPost addresses and ordinary email addresses side by side:

| Result | Meaning | User interface |
|---|---|---|
| Post office found, address exists | Send a sealed envelope. | Green closed lock, "Send" |
| Post office found, address does not exist | The address is ordinary email. | Red open lock, "Open in Mail" |
| No post office, MX record exists | Ordinary email. | Red open lock, "Open in Mail" |
| Post office found but not responding | Network error. MUST NOT be treated as ordinary email. | Wait and retry |
| Post office found, address closed (`410 address-closed`, [section 5.3](#53-domains-hosted-for-their-owners)) | The address is closed. MUST NOT be treated as ordinary email. Not final: the client asks again at the next send. | Contact shown as closed; "Open in Mail" only behind the warning below; a verified move pointer ([section 6.8](#68-moving-to-another-post-office)) leads to the new address |

A client MUST remember addresses and identity keys it has seen as secure. It MUST NOT offer to send a letter to a known secure address or contact as ordinary email without an explicit warning.

### 5.3. Domains hosted for their owners

The owner of a domain can have it served by an existing post office, without a server or a web server of their own. The owner is a person with an address at that post office; every request below is signed by one of their devices ([section 9.2](#92-authentication)):

- `POST /v0/domains` with `{ "domain": tstr }` claims the domain and answers `domain-status`. Claiming it again answers the same claim.
- `GET /v0/domains` answers `{ "domains": [* domain-status] }`, the owner's claims.
- `GET /v0/domains/{domain}` answers `domain-status`, or `404 no-such-domain` if the owner has no such claim.
- `POST /v0/domains/{domain}/verify` checks the DNS records now and answers `domain-status`. While another owner's claim of the domain is active or suspended, it makes no check and only answers the status (see "A new owner" below). A check asked for MUST NOT put off the next check the post office scheduled.
- `POST /v0/domains/{domain}/grants` with `{ "address": tstr }` answers `grant = { "address": tstr, "grant": bstr, "expires": uint }`.
- `POST /v0/domains/{domain}/remove` gives the claim up. A served domain that has addresses cannot be removed (`409 conflict`).

```
domain-status = {
  "domain": tstr,
  "state": "pending" / "active" / "suspended",
  "txt_name": tstr,                  ; "_dearpost-owner." domain
  "txt_value": tstr,                 ; the TXT record to publish
  "srv_name": tstr,                  ; "_dearpost._tcp." domain
  "srv_target": tstr,                ; host of the post office API
  "srv_port": uint,
  "last_verified": uint,             ; optional, time of the last successful check of an
                                     ; active or suspended claim; never shown while pending
  "problem": tstr,                   ; optional, why the last check failed
  "other_claims": [* tstr],          ; optional, for an active or suspended domain:
                                     ; TXT records of other claims found at txt_name
  "takeover_since": uint             ; optional, for a suspended domain: when another
                                     ; owner's records began to check out (see below)
}
```

The owner publishes two records:

```
_dearpost-owner.<domain>  TXT  "v=dearpost1; office=<base64url(fingerprint)>; token=<base64url(token)>"
_dearpost._tcp.<domain>   SRV  0 0 <srv_port> <srv_target>
```

`fingerprint` is `SHA-256(cbor(domain_key))` of the hosting post office and `token` is random, issued for this owner's claim. Several TXT records may coexist; the post office accepts only one that names its own fingerprint and the claimant's token. It shows the owner of an active or suspended domain every other DearPost owner record it finds there (`other_claims`, at most 8), for this or another post office: someone else's claim, which the owner removes unless they published it.

- A post office MUST NOT let anyone claim its own domains, their subdomains or the host of its API.
- A claim belongs to one owner. While one owner's claim is active, no other claim of the domain becomes active. A pending claim expires 7 days after it was made or its records last checked out while no other owner's claim of the domain was active. So a claim planted next to a served domain expires; one waiting for a suspended domain stays while its records are published. The DearPost post office allows 3 claims per owner, at most 2 of them not yet verified (`403 forbidden` until one is verified or removed), and each registration account adds at most 10 claims a day, or as many as an owner may host if the operator allows more (`429 rate-limited` with `Retry-After` beyond); adding a claim the owner already has adds nothing.
- The post office checks a claim when asked (above). It checks an unverified claim again after a quarter of its age, at least 15 minutes and at most 6 hours apart, so about 40 times in its 7 days, rechecks active domains about once a day and suspended ones about every 6 hours. These rechecks fall at a random time within a quarter of the interval either way, so whoever sees one of them arrive at their name servers cannot tell when the next falls. Checks run a bounded number at a time within a time budget per round, each check in a bounded time, both lookups and the walks below included. The checks that may count (below) go first, with workers of their own, so the lookups that anyone with an address can cause never delay them. Among them, an owner's check that may bring a suspended domain back while another owner's claim is in a run toward a takeover goes first, so a takeover never beats the owner's restore; then the checks of such runs; then the claims waiting for a suspended domain to start one; then the checks of the other served and suspended domains, so many held domains on zones that never answer cannot keep a run from its time. Within each kind the checks due are shared out between the accounts the claims' owners registered with, those whose last check started longest ago first, so the claims of some accounts, however slow their zones, cannot delay another account's check by more than one turn of each account. Lookups that count for nothing get a shorter time, and an account adds at most 10 claims a day at the DearPost post office (`429 rate-limited` beyond), so the many accounts it takes to make those lookups wait cannot keep their claims young by removing and adding them again. Every SRV record of the domain MUST point at the post office. A missing record is a failed check. A DNS timeout or a server failure is not, and neither is a signed zone that does not validate, which a validating resolver answers with SERVFAIL: such a check counts toward nothing and is made again soon, later each time while such checks go on (below). `_dearpost-owner.<domain>` MUST NOT be a CNAME, nor be reached through a DNAME: a check whose TXT answer went through one fails, since it would let whoever runs the zone it sits in choose when a resolver fetches the name it points to.
- **Answers that count.** A check counts toward suspending the owner or toward passing the domain to another owner (both below) only if every answer it used is **fresh** and validated, and toward bringing a suspended domain back only if every answer is fresh. An answer is fresh if it is, record for record, what the zone's authoritative name servers serve at the moment of the check, which the post office chose:
  - The post office makes these checks through a **counting resolver** that validates DNSSEC and keeps nothing in a cache, positive or negative, which it reaches over a trusted path: on the same host, or over TLS to a resolver its operator runs, never a public one. The resolver MUST recurse from the root itself: no forwarders, no forward or static-stub zones, and never the resolver of the host. A validated answer carries the AD bit, so toward a suspension or a takeover the zone MUST be signed.
  - Every record the answer used has a TTL of 0: each CNAME, the records found and, for a negative answer, the SOA record in it (its own TTL, whatever its MINIMUM field says). A negative answer without an SOA record, or that went through more than 8 CNAMEs, does not count. An answer from a cache has a TTL above 0.
  - The post office asks the zone's authoritative name servers itself and compares: it finds them by a walk of its own from the root servers, iterative and without a cache, over TCP (or over UDP with DNS cookies and a fallback to TCP), with a bounded number of referrals and queries and a timeout on each, following only referrals that lead down toward the name and taking only authoritative answers. The answer counts only if the resolver's answer and the walk's are the same: the same chain of CNAMEs and the same set of records. Two answers that both find no records are the same, NXDOMAIN and NODATA alike: a zone signed with compact denial of existence answers a validating resolver, which sets the DO bit, NODATA where it answers a walk without it NXDOMAIN. The resolver still does the DNSSEC validation.
  - The post office shows at run time that the resolver works so: it answers the SOA record of the root zone with the AD bit and a TTL of 0 (that record has a TTL of a day, so a resolver with a cache shows itself); it answers a random name under the root with NXDOMAIN, the AD bit and an SOA record whose TTL is 0 (so a resolver with a negative cache shows itself); and it answers SERVFAIL for a name whose signatures are deliberately broken. The post office's own walk must also reach the root servers. The post office probes at start and again at least every hour while the probe passes, and keeps the last result when a probe gets no answer or its walk fails, but after 3 probes in a row whose walk failed no check counts until a walk succeeds again. Until a probe passes, no check counts.

  A cache would let anyone who can make the resolver look up a name choose when it fetches the record, and so have it hold a record of theirs for a check: for example by pointing a name of their own at the owner's through a chain of CNAMEs and asking for a check of it, or by answering so slowly that the post office gives up while the resolver goes on. Without a cache no lookup leaves anything that a check is answered from. A cache the post office cannot see, such as that of a resolver the counting resolver forwards to, shows a TTL of 0 too; freshness catches it: an answer kept in any cache on the resolver's path counts only while it is still what the zone serves, so a record someone kept in the zone for a minute while they had a cache fetch it counts for nothing once it is gone. Still, every lookup that someone with an address at the post office can cause goes to another resolver, whose answers never count: the checks they ask for, and the scheduled checks of claims on a domain that nobody holds or that another owner holds. A check that went wrong on the post office's side changes nothing, not the claim's state, its failures, its `problem` or a run toward a takeover, and is made again soon (a check in a run toward a takeover, within its slot); the post office counts such checks. When it is the zone's servers that keep a claim's checks from deciding (their answer differs from the resolver's, they do not answer the walk, or a lookup times out), the claim's checks back off: 15 minutes, doubling up to the claim's usual interval (for an unverified claim, up to 6 hours however young it is), and a check in a run is made again within its slot at most 3 times in a row. A check that decides ends this. So a zone whose servers never answer the walk costs the post office one check of bounded time, ever less often, and never counts; many such zones cost a worker each for that time, which is why the checks that may count have workers of their own. A check goes wrong on its side when the resolver is not shown to work so, when the resolver does not answer at all (it refuses the connection, or a lookup fails and so does a query for the SOA record of the root zone), and when an answer is not shown fresh: it has a TTL above 0, or differs from what the zone's servers serve, or they do not answer. Such a check never suspends anyone and never moves a claim toward a takeover. A check of a zone that is not signed is not a failed check: it never suspends anyone and starts a new owner's 72 hours again. So a domain whose zone is not signed, and every domain of a post office without a counting resolver, is never suspended by its checks and never passes to another owner. The first activation of a domain nobody holds needs none of this.
- After 3 failed checks in a row that count and 72 hours without a successful one, the domain is **suspended**: the post office stops serving it (its descriptor answers 404, its addresses cannot send or be reached) and keeps checking every few hours. When the records come back, the domain and its addresses work again as before; the post office's check that brings it back needs fresh answers but not validated ones, as bringing the owner back takes the domain from no one. A check the owner asks for that finds her records serves the domain again at once, unless someone else claims it; the post office's own check follows within about 20 minutes and decides, and suspends the domain again if her records are not there. While someone else claims the domain, her check only brings the post office's own check forward, so an answer that does not count never drops anyone's claim.
- **A new owner.** A domain whose claim is suspended passes to another owner only after the post office has found that owner's records in place throughout 72 hours. It counts the 72 hours in 6-hour slots and checks once in each slot, at a random time it picks and does not reveal (never in the last hour of a slot, so a check that runs a little late still falls in it). The slots start at a random time the post office picks when the claim starts waiting for the suspended domain and shows to no one, so neither the claimant nor the previous owner can tell where a slot begins. The domain passes at the first passing check at least 72 hours after the first of the run: 13 checks in all, or 14 if the 13th falls earlier in its slot than the first did. A failed check, a timeout of the zone's servers, a check of a zone that is not signed or a slot without a check starts the 72 hours again; a check that went wrong on the post office's side (above) is made again within the slot, at most 3 times in a row when the zone's servers are the cause. The previous claim MUST stay suspended throughout. Only checks the post office scheduled count; it makes none when the claimant asks, so the claimant cannot choose when the records are seen. So only a domain whose zone is signed passes to another owner. Until then the new claim stays `pending` and its `problem` says what it waits for, including that the zone must be signed. Its status shows nothing that changes from one passing check to the next: no `last_verified`, the same `problem` from the moment the claim is made, or from the moment the domain is suspended for a claim made while it was served (every such claim shows the change at once, with the suspension), and after a check that went wrong on the post office's side (a timeout, an answer not shown fresh). A failed check shows its `problem` at once, but the check that passes after it, the first of a run, does not: the failure's `problem` gives way to the waiting one at a random time within the following 6 hours, unless a check fails meanwhile, so the claimant does not learn when the run began. The first check that counts also falls at a random time; the 7-day lifetime of the claim runs from a time the post office keeps but does not show. If the previous owner's records come back first, their claim is active again, the other claims are dropped and nothing changes for their addresses. A removed claim passes nothing: a claim with addresses cannot be removed.
- **The owner hears at once.** The devices of the owner's address receive an inbox item of kind `domain` at once, not at the delivery hour ([section 9.6](#96-receive-envelopes)), when the domain is suspended, when another owner's records begin to check out for it (at most once a day for each claim), and when it passes to another owner. The app shows it as loudly as a rebind alert. While another owner's records check out, the status of the suspended domain carries `takeover_since`; the domain passes no earlier than 72 hours later, unless the owner's records come back first. The alert is stored with the change it tells about, in the part of the cache kept for alerts ([section 8.3](#83-bounded-cache-and-backpressure)); without room for it the change waits.

  ```
  domain-alert = {
    "id": bstr .size 16,             ; acknowledged like an envelope id
    "domain": tstr,
    "event": "suspended" / "takeover" / "passed",
    "at": uint
  }
  ```
- **Closed addresses.** When a domain passes to another owner, the addresses the previous owner gave out on it are **closed**: they are never served under the new owner, do not count against the new owner's addresses and do not keep the new owner from removing the domain. Lookups, prekey claims and envelopes for them are answered `410 address-closed`, never `no-such-address`, so senders do not fall back to ordinary email; envelopes waiting for them go back to their senders with reason `closed` ([section 8.4](#84-returns)). Their devices are answered `410 address-closed` once their request verifies, and so is a rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)), except that for 30 days they may leave a move pointer ([section 6.8](#68-moving-to-another-post-office)), which the closed address then answers with until 90 days after the closure. Their names are never issued again ([section 4.3](#43-no-reuse)), and grants of the previous owner become void. If the domain passes back to that owner later, their closed addresses are served again as before. A domain that is only suspended closes nothing.
- A sender's client that gets `address-closed` keeps the identity key it pinned for the contact, shows the contact as closed and offers "Open in Mail" only behind the downgrade warning of [section 5.2](#52-is-this-address-secure). It MUST NOT take the closure as final: the domain may pass back, so the client looks the address up again at the next letter to it, and if the address is served again with the identity key it pinned, the contact is shown as before.
- Addresses on a hosted domain are created only with a **grant** from the owner: single-use, for one address, valid 7 days, at most 50 open per domain. The registration request carries it ([section 9.1](#91-registration)). The post office stores only `SHA-256(grant)`. The DearPost post office allows 1000 addresses per hosted domain.
- Senders find a hosted domain like any other ([section 5.1](#51-finding-a-post-office)): the SRV record leads to the hosting post office, which serves the descriptor for that domain. The TXT record is only for the hosting post office.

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
  "prekey_id": uint,                 ; strictly increasing per device, see below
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

A post office never tells a device which of its prekeys were claimed, only how many one-time prekeys it still holds. The rules below let the device tell which, so that it can delete the private parts of claimed prekeys that no letter it received used, and they bound how long any private part lives.

**Numbering.** A device numbers its prekeys, one-time and last-resort alike, with strictly increasing `prekey_id`s across all its requests (registration, uploads and stock replaces) and never uses an id twice, also after a restore from a backup. Ids are below 2^53. For each device the post office keeps `next_prekey_id`: one more than the highest `prekey_id` it ever accepted from that device, 0 before the first. It never lowers it, even when those prekeys are gone. A request that carries a prekey below `next_prekey_id` is refused whole with `409 conflict`, and one that carries two prekeys with the same id or an id of 2^53 or more with `400 bad-request`; neither stores anything.

**Hand-out order.** A post office MUST hand out a device's one-time prekeys in ascending `prekey_id` order: every one-time prekey it hands out ([sections 9.4](#94-claim-prekeys) and [10.3](#103-look-up-and-claim-prekeys)) is the lowest it holds for that device. It removes a device's one-time prekeys only by handing them out, by a stock replace, which removes all of them ([section 9.9](#99-replace-the-prekey-stock)), and when the device leaves the address record. It never drops single ones otherwise: an upload that would take the device's stock over the post office's limit (at least 200 one-time prekeys) is refused whole, with `400 bad-request` if the request alone carries more one-time prekeys than the limit, otherwise with `409 conflict`. With the numbering, the one-time prekeys a post office holds are always the highest of those it accepted since the last stock replace. A post office whose database is restored from a backup MUST delete all one-time prekeys before it serves again, or it would hand out a second time those it handed out after the backup was made; its devices then see an unexpected status and replace their stocks.

**Status.** Uploads and stock replaces are answered with:

```
prekeys-status = {
  "one_time_left": uint,             ; one-time prekeys of the device that the post office holds
  "next_prekey_id": uint             ; see Numbering
}
```

Both values are read in the same transaction as the change. An upload with no prekeys changes nothing and answers the current status.

**What a device may infer.** A device sends its prekey requests one at a time. It keeps the set A of one-time prekey ids that its post office accepted (answered 2xx) since its last stock replace or its registration, and the highest prekey id the post office accepted. When a `prekeys-status` answers one of its own requests and its `next_prekey_id` is one more than that highest id, then at the moment of the answer:

- the post office held exactly the `one_time_left` highest ids of A;
- every lower id of A had been claimed by a sender, and stays claimed.

Nothing else supports an inference: not the `count` of a `prekeys-low` message ([section 9.6](#96-receive-envelopes)), which may have been counted before an upload and only asks the device to refill; not which envelopes arrive; not a status received while another prekey request of the device has no answer. A device has **lost track** of its stock when an upload got no answer (its prekeys may or may not be stored) or was refused with `409 conflict`, when `next_prekey_id` is not the value it expects, or when `one_time_left` is larger than A. It then replaces its stock ([section 9.9](#99-replace-the-prekey-stock)) and infers nothing until the replace is answered.

**Deleting private parts.** A device deletes the private part of a one-time prekey at once when it has opened an envelope sealed to it ([section 7.3](#73-opening)); it opens an envelope when it receives it, not at the delivery hour. Otherwise it deletes the private part of a prekey 16 days after it learned that the post office no longer hands that prekey out: not earlier, since a letter sealed to it may still come, and not later. It deletes by its clock only after a signed request to its post office succeeded since it started, which shows that its clock is within 5 minutes of the post office's ([section 9.2](#92-authentication)): a clock far ahead would delete private parts that letters still need. A post office no longer hands out:

- a one-time prekey that was claimed, as inferred above;
- a one-time prekey accepted before a stock replace, once the replace is answered: the device cannot tell which of them were claimed just before the replace, so it treats them all alike;
- a prekey of a request that was refused with a 4xx answer and that the device does not send again: it was never stored;
- a last-resort prekey after its `expires`, or once the post office accepted a newer last-resort prekey of the device that expires no earlier.

16 days is the longest a letter sealed to a claimed prekey can take to reach the device. A sender MUST NOT send an envelope more than 7 days after it claimed the prekeys it is sealed to: a letter not accepted by then goes to Returned ([section 8.4](#84-returns)). A post office holds an envelope for at most 7 days ([section 8.2](#82-storing-an-envelope)), and 2 days cover clocks and sweeps. Deleting earlier could make a letter unopenable. Keeping longer weakens forward secrecy for letters the device never received, such as those only the owner's other devices picked up.

**Hard bound.** A device replaces its whole one-time stock at least every 7 days, together with its last-resort prekey ([section 9.9](#99-replace-the-prekey-stock)). A device that checks its stock daily starts the rotation once the stock is 6 days old, so one missed check still rotates in time, and makes each last-resort prekey valid for 8 days, so the rotation that brings the next one comes before it expires and the post office always has a valid one. Every one-time prekey then leaves the post office at most 7 days after it was uploaded, and its private part is deleted at most 23 days after it was uploaded, whatever the post office reports and in whatever order it hands prekeys out. A last-resort prekey's private part is deleted at most 23 days after it was made, or 24 if no rotation replaced it before it expired. A device that could not reach its post office for longer replaces its stock as soon as it can, and the bound runs from that replace. A post office that breaks the hand-out order or reports wrong counts can make letters unopenable, as it could by dropping them, but it cannot make a device keep the private part of a claimed prekey any longer.

### 6.4. Address record

A post office publishes for each address:

```
address-record = {
  "address": tstr,
  "version": uint,                   ; starts at 1, +1 on every change (section 16)
  "identity_key": hybrid-public-key,
  "devices": [* device-certificate],
  "revoked": [* bstr .size 16],      ; revoked device_ids
  "rebind": rebind,                  ; optional, section 6.7
  "sig": hybrid-signature            ; by identity_key, over the whole record
}
```

The record is signed by the identity key, so a post office cannot add a device, remove a revocation or change the identity key without the owner's key. Clients MUST verify the signature and every device certificate. A post office MUST reject a new record whose `version` is not exactly one higher than the current one.

The active devices of a record are those that are not revoked and whose `active_from` has passed. While a rebind is on hold, they are the active devices of `rebind.previous` instead ([section 6.7](#67-losing-everything-and-rebinding-an-address)).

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

Normally a lost phone does not change the identity: the identity key comes back from the platform keychain or from the optional recovery code. Rebinding an address to a **new** identity key is needed only when all of these are lost. Only the registration account proves the owner here ([section 9.1](#91-registration)), so the rebind is slow, loud and can be cancelled by the old identity.

```
rebind = {
  "active_from": uint,               ; when the new identity becomes active
  "previous": address-record         ; the last record of the old identity, unchanged
}
```

1. The client fetches a challenge and sends `POST /v0/rebind` (not signed by a device):

   ```
   rebind-request = {
     "address": tstr,
     "identity_key": hybrid-public-key,  ; the new identity key
     "challenge": bstr,
     "attestation": attestation          ; section 9.1, object type "rebind-request"
   }
   ```

   The sign-in MUST be the account the address was registered with. A post office that cannot check the sign-in and the app (no Sign in with Apple or Google, or neither App Attest nor Play Integrity) answers `403 forbidden` to every rebind. Closing registration does not stop rebinds: a closed post office still serves challenges for them, so owners who lost everything are not locked out during a spam wave. The post office checks in this order, so a rebind tells nothing about an address to anyone but its account, and a refused rebind costs no call to Apple or Google:
   1. The challenge (`403 challenge-expired`) and the sign-in token (`403 attestation-failed`), which it checks against the provider's published keys.
   2. The account. An address that does not exist, was registered without an account or with another account MUST get the same answer, `403 forbidden`, so rebinds cannot be used to find out which addresses exist.
   3. Only for the account of the address: a closed address ([section 5.3](#53-domains-hosted-for-their-owners)) gives `410 address-closed`, a rebind to the identity key already bound or while another rebind is on hold gives `409 conflict`, and for 7 days after a cancelled rebind the answer is `429 rate-limited` with `Retry-After`.
   4. Last, the attestation of the app ([section 9.1](#91-registration)).
2. The post office answers `rebind-ticket = { "record": address-record, "active_from": uint, "ticket": bstr }`: the current record, an `active_from` at least 7 days ahead, and an opaque ticket valid for 10 minutes that binds the address, the new identity key, the current version and `active_from`.
3. The client builds the new record: the next version, signed by the new identity key, with exactly one device whose `active_from` is not before the rebind's, no revocations, and `"rebind": { "active_from", "previous": <the record from the ticket> }`. It sends `POST /v0/rebind/commit` with `rebind-commit = { "ticket": bstr, "record": address-record, "prekeys": [* prekey] }` (at most 10 one-time prekeys and one last-resort prekey, as in [section 9.1](#91-registration)) and gets a `lookup-response`. Repeating the same commit gives the same answer, even after the ticket expired: the post office compares the record with the one it holds before it checks the ticket.
4. During the 7 days:
   - The old devices stay active and letters are sealed to the old keys only ([section 6.4](#64-address-record)), so the new key never receives a letter written for the old one.
   - The new device may upload prekeys and its push handle, read its own address record and its inbox, which stays empty. Every other request is answered with `403 forbidden`.
   - Every non-revoked device of the old identity receives at once, not at the delivery hour, an inbox item of kind `rebind` ([section 9.6](#96-receive-envelopes)):

     ```
     rebind-alert = {
       "id": bstr .size 16,               ; acknowledged like an envelope id
       "address": tstr,
       "identity_fingerprint": bstr,      ; of the new identity key
       "version": uint,                   ; of the record that carries the rebind
       "requested": uint,
       "active_from": uint
     }
     ```

   - The record cannot change except by a cancel.
5. **Cancel.** A device of the old identity sends `POST /v0/rebind/cancel`, signed by its device key, with the record that restores the old identity: `rebind.previous` with the next version, the same devices and revocations, signed by the old identity key. The new device is removed at once.
6. **End of the hold.** From `active_from` on, the new identity's devices are the active ones. The post office removes the old devices; letters that were still waiting for them are returned to their senders ([section 8.4](#84-returns)). An envelope sealed for the old devices that arrives later is refused with `409 stale-record` ([section 9.5](#95-send-an-envelope)). The sender's app claims prekeys again and finds another identity key, so it does not seal the letter to it: it shows the key change (step 7) and asks the person. Only if they send it again to the new key does the new identity receive it; otherwise the letter goes to Returned. The new key never receives a letter written for the old one without the sender's decision. The client then uploads the same record without `rebind`, with the next version (`PUT /v0/address-record`). A record carries at most 2 rebinds nested inside each other.
7. Every step is a new version of the address record and is recorded in key transparency ([section 16](#16-key-transparency)). Contacts' clients MUST show a prominent warning that the key has changed.

### 6.8. Moving to another post office

A person can move to an address on another domain. The client sends each contact a **move notice**, a letter of type `move` signed by the unchanged identity key, containing the new address. Receiving clients update the contact automatically because the identity key matches.

When an address is closed ([section 5.3](#53-domains-hosted-for-their-owners)), contacts who missed the notice learn of the move from a **move pointer** that the post office keeps for the closed address:

```
move-pointer = {
  "address": tstr,                   ; the closed address
  "to": tstr,                        ; the new address
  "issued": uint,
  "sig": hybrid-signature            ; by the identity key of the address, object type "move-pointer"
}
```

- A device of the closed address uploads it with `POST /v0/move`, the pointer as the body, signed as in [section 9.2](#92-authentication), within 30 days of the closure. The post office checks it against the identity key of the address's record and keeps the latest. An address that is not closed gets `403 forbidden`; after the 30 days the answer is `410 address-closed`.
- Lookups, prekey claims and envelopes for the closed address are answered `410 address-closed` with the pointer in `move` ([section 9.2](#92-authentication)). The sender's client verifies it with the identity key it pinned for the contact and ignores it otherwise. It then looks the new address up and updates the contact automatically only if the identity key there is the same.
- The pointer is deleted when the address is served again, or 90 days after the closure; after that the closed address is answered `410 address-closed` without `move`.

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

`envelope_id` is random and new for every envelope, including a letter sent again after a `lost` return ([section 8.4](#84-returns)). A retry sends the same envelope again, byte for byte ([section 8.2](#82-storing-an-envelope)); a letter sealed anew is a new envelope with a new `envelope_id`. A post office names an envelope by its recipient and its id, and the recipient's devices discard an id they have seen ([section 7.3](#73-opening)).

The sender's address, certificate and signature are inside the ciphertext. The outer envelope carries only the recipient and the envelope id. The sending post office vouches for the sender in the federation request ([section 10.2](#102-deliver-an-envelope)).

### 7.3. Opening

The recipient's device:

1. Finds its entry in `keys`, opens `K` with the private part of the named prekey, and deletes that private part.
2. Decrypts the ciphertext and verifies the sender certificate against the sender's identity key and the letter signature against the sender device key.
3. Checks that `letter.to` is its own address and that `envelope_id` has not been seen before. Duplicates are discarded silently.
4. Applies trust on first use: if the sender's identity key differs from the one remembered for that address, the client MUST show a prominent warning.

### 7.4. Maximum size

An envelope MUST NOT exceed 32 MiB (33,554,432 bytes) in its deterministic CBOR encoding. Clients compress photos so that normal letters stay far below this limit. The limit exists so that a single envelope cannot fill a post office's cache. A post office answers a larger envelope with 413 `too-large`, from a device or from another post office.

A post office reads an envelope as a stream, without holding it in memory, and accepts only its deterministic encoding ([section 3.2](#32-encoding)), that is with its fields in the order `v`, `to`, `keys`, `nonce`, `ciphertext`, `envelope_id`. Anything else is answered 400 `bad-request`.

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

### 8.2. Storing an envelope

When an envelope arrives at the recipient's post office:

1. The post office stores every envelope in the cache and answers only then, the same way for every sender, whether or not a device of the recipient is connected and whether or not the recipient blocks the sender: it checks the envelope against the shares of its sender and the sender's domain ([section 13.4](#134-cache-fairness)), writes it to stable storage, charges it to those shares for its 7 days and answers 202. An accepted envelope survives a crash or a power loss. Neither the status of the answer nor its timing depends on the recipient's devices, so they never show whether the recipient is online.
2. Once the envelope is stored, the post office offers it at once to devices that hold an open stream ([section 9.6](#96-receive-envelopes)) and wakes the others with an empty push signal ([section 11.8](#118-post-office-behaviour)). The sender's answer does not wait for this: it waits for its step (below).
3. An envelope from a sender the recipient blocks ([section 9.8](#98-block-and-report)) takes the same steps up to the answer, and is then deleted without a return.
4. A sender that did not get the answer sends the same envelope again, byte for byte. The post office remembers every envelope it accepted, and every envelope of its own senders that another post office accepted, until the envelope's charges end ([section 13.4](#134-cache-fairness)), by a keyed hash of the sender and the SHA-256 of the envelope's encoding alone. Every request that carries an envelope names that hash before the envelope: `DearPost-Body-SHA256` of `POST /v0/envelopes`, whose body is the envelope; the `sha256` of a resumable upload ([section 9.5](#95-send-an-envelope)); the `sha256` of a delivery ([section 10.2](#102-deliver-an-envelope)), checked against the envelope when it has arrived. Nothing a post office wraps around an envelope, and nothing that differs from one request to the next (time, nonce, how the sender is written), is part of the name. A request whose sender and envelope hash the post office remembers is a repeat: it is answered 202 before the envelope is read, one step after its headers (below); it is not checked against or charged to any share, and it is not stored again. This holds whether the first copy was picked up, dropped for a block, is still waiting or was lost, so the answer tells the sender nothing it did not know, and a sender whose share is full does not wait for a letter that was delivered. Only the sender can send a matching request, since the sender comes from the request's authentication. Requests with the same sender and envelope hash that arrive while one of them is being stored wait for it and are then answered as repeats when it is answered, so copies sent at once are not refused for the room the first one takes, and their answers show no more than its answer does. A retry of an envelope that was never accepted (its upload broke off or was refused) is handled as a new envelope.
5. The post office names an envelope by its recipient address and its envelope id. Another envelope under the recipient and id of one the post office holds (from another sender, or with other bytes) is accepted, charged like a new envelope and dropped; one that arrives after the first has left is stored, and the recipient's devices discard it as a duplicate ([section 7.3](#73-opening)). The answer and the charge are the same in both cases. The same id for another recipient names another envelope.
6. The envelope waits for the devices that were active when it arrived. It is deleted, and its storage freed at once, when each of them has acknowledged it, or 7 days after arrival, whichever comes first.
7. If at least one device acknowledged it, the remaining devices get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)). If no device acknowledged it within 7 days, the post office sends a return ([section 8.4](#84-returns)).
8. When a device is revoked ([section 6.6](#66-revoking-a-device)), envelopes stop waiting for it. An envelope that no other device waits for and that no device has acknowledged is deleted, and the sender gets a return with reason `lost`. This holds as well for an envelope whose devices were all revoked while it was being stored.

Nothing a sender is told (the status of an answer, its `Retry-After`, its timing) depends on whether or when an envelope was picked up, dropped for a block or deleted. This is why the shares of [section 13.4](#134-cache-fairness) are rolling charges: an accepted envelope counts toward the shares of its sender and of its sender's domain from acceptance until its own expiry 7 days later, whatever becomes of it. If a pickup gave the share back, a sender could fill its share exactly with one letter to someone and learn from its next answer when that person's device came online, or that the person blocks it. The storage itself is freed as soon as the envelope leaves. For the same reason a retry is recognised by what its sender sent, not by what the post office still holds.

Nor may a post office's other work show in what a sender is told. Memory for senders' requests and memory for devices picking up their envelopes are kept apart, so that a sender waiting for memory never waits behind a device ([section 8.3](#83-bounded-cache-and-backpressure)). The writes to the post office's storage cannot be kept apart: a device's acknowledgement is written as an envelope is. So:

- Nothing a post office does with a request before the request's body has been read waits for another request's writes. The room for an envelope is checked against the shares and reserved in memory, and written to storage together with the envelope; a request writes only after its body has been read. When a sender's body is read tells it nothing.
- Every request that writes to the post office's storage, from a device or another post office, is answered on a step: envelopes, uploads and their parts, deliveries, return notices, acknowledgements, prekeys and prekey claims, blocks, address records, push handles and registrations. The step counts from the request's anchor: the end of the last phase of the request whose length the requester can choose. That is the last byte of its body read, or, when its body is not read, the moment its headers have been checked, and later the end of any other such phase: fetching the descriptor of the requester's post office to check its signature; the answer of another post office the request is passed on to, which the requester may run (a delivery or a prekey claim for its recipient); a copy of the same envelope that the request waits for; and work that takes as long as the size of what the requester sent (checking a resumable upload when its last part has arrived, writing an envelope to stable storage, checking signatures of records and prekeys). After its anchor a request gets only work whose length nothing the requester chose decides, and its answer, whatever it is, waits for the end of the first whole step after that work is done. A requester can end its phases where it likes, but not where the step falls after them, so a wait for other writes that is shorter than the step, a recipient's acknowledgement included, never moves its answer.
- An envelope is checked as it streams in (its encoding, its shape and its hash), so no work in proportion to its size follows its last byte. A repeat (item 4) is answered one step after its headers have been checked; a copy that waited for another (item 4) is answered when that one is.
- The step is longer than the post office's writes take, and the same for every request. A post office measures how long a write takes, from the moment it asks for the storage, its wait behind other writes included, to its commit, and how long other work holds the storage (the reference post office: truncating its write-ahead log). It keeps the step above that: the reference post office takes 100 ms, or twice the 99.9th percentile of the last hour's times if that is longer and the hour had at least 1,000 of them; the step rises at most once an hour, falls only after a day of lower times and then by at most a quarter a day, is kept across restarts, and is at most 5 s (storage slower than that is reported to the operator, at most once an hour, as the step no longer hides its writes). The step then shows the load of the whole post office, never one recipient's.
- A device's acknowledgements are written in batches with other devices', so a device that is online does not take the writer once per envelope.
- The only answer off the step is the refusal of a request because too many of the requester's own requests are in flight at once (429 `rate-limited`, [section 9.2](#92-authentication)): it is given when the headers have been checked, before the step starts, and it counts only requests of the same device and address, of the same post office, or for requests that cannot be authenticated from their headers, of the same network. It shows nothing of a recipient.

### 8.3. Bounded cache and backpressure

The operator of a post office sets the size of the cache. The post office reserves that storage when it starts, so other data cannot take it later, and MUST NOT store more envelopes than fit in it, however many addresses it serves and however many envelopes wait. The rest of its storage (addresses, keys, prekeys) grows with the number of addresses, not with traffic. The cache holds only envelopes; it is a temporary store, not an archive. Return notices are small and kept apart from it, within bounds of their own ([section 8.4](#84-returns)).

- Expiry runs continuously in small steps, so an expired envelope leaves the cache soon after it expires and its return goes out within minutes.
- When a delivery would not fit in the cache, or in the share of the cache its sender may use ([section 13.4](#134-cache-fairness)), the post office answers HTTP 503 with error `cache-full` and a `Retry-After` header. Others keep sending while one sender waits.
- `Retry-After` says when the sender can succeed, from nothing that depends on the recipients' devices. For a full share it is when enough of the share's charges end: up to 7 days and an hour ([section 13.4](#134-cache-fairness)). For a full cache, or a full part for other post offices, it is the next full hour, when the space that envelopes left during the hour before counts as free again; every refusal in that hour names the same moment. It is at least 10 seconds, and the post office adds up to 20% at random (the reference post office: at most 12 minutes) so that refused senders do not all return at once.
- A post office never holds memory for bytes a client has not sent. It authenticates a request from its headers ([section 9.2](#92-authentication)), answers a retry it remembers before reading its body ([section 8.2](#82-storing-an-envelope)), reserves room in the cache for the declared size, charged to the sender's share at once, and then streams the body into the cache in chunks, with one small buffer per upload (the reference post office: about 144 KiB). Only bodies of at most 1 MiB that cannot be authenticated before they are read are held in memory, within a pool of their own and a cap per client network.
- A post office bounds the uploads in flight: per sender address and per other post office (by registrable domain), and, for uploads whose request it cannot authenticate from its headers, per client network by count and by declared bytes (the reference post office: 4 per address, 64 per other post office, 16 per IPv4 address or IPv6 /64 and 64 per IPv4 /24 or IPv6 /48, and per network at most 1/8 of the cache, 1/4 per wider network). Uploads authenticated from their headers count only against their sender or their post office, so users behind one carrier's NAT address do not crowd each other out, and a post office on one address has all of its own. Above them it answers 429 `rate-limited` with `Retry-After`. A post office that is short of memory answers 503 `cache-full` with a short `Retry-After`. Senders, devices picking up their envelopes and the post office's own calls that deliver returns have memory budgets of their own that never lend to each other, and none waits behind another's queue (the reference post office: 1 MiB for the return calls; of the memory left after them and the pool for bodies it cannot authenticate first, a quarter for pickups and for devices managing their address, the rest for senders and other post offices).
- What a post office keeps to count shares and recognise repeats is bounded by what may send, not by traffic. The reference post office keeps one charge row per party and full hour in which charges end ([section 13.4](#134-cache-fairness)): one per own address, one per own domain, one for the total, and per other post office one for its domain, one for its return notices and one for each of 64 buckets of its senders. The parties of other post offices are bounded per class by the size of the cache, however many post offices send (per 4 KiB block of the cache, 1/256 bucket and 1/4096 domain or post office with return notices, at least 1,024 and 256); a party past its bound is charged in one of 64 overflow groups of its class and shares the group's share until a place frees. So the charges take at most (own addresses + own domains + 1 + buckets + 64 + 2 × (domains + 64)) × 169 rows of about 88 bytes: about 1/60 of the cache, plus about 15 KiB per own address. Repeat tags are bounded per party by what its share lets it send in 7 days, so a party within its share never loses one, and per class (own senders, other post offices, their return notices) by the size of the cache (the reference post office: one tag per two 4 KiB blocks of the cache, per block and per four blocks, each at least 65,536; about 190 bytes each, at most about 8% of the cache). Above a bound the party's own oldest tags go first, or, for a class, those of the party of the class that holds the most, so a flood pushes out only the flooder's tags.
- An envelope that can never fit, because it is larger than the cache or than the share of its sender, is answered 413 `too-large`. The sending device does not retry; it moves the letter to Returned.
- A post office that cannot write its cache (a failed disk) answers 503 `office-down` with `Retry-After` until its operator repairs it.
- The sending device keeps the letter and retries automatically, not before `Retry-After`. The sender's post office passes the recipient's `Retry-After` through. Nothing is lost, because the sender's device holds the letter until delivery or return.
- If a post office loses envelopes it accepted (a failed disk, a database restored from a backup without the cache), it sends a return with reason `lost` for each one that no device acknowledged.

A post office SHOULD keep a small part of the cache that envelopes never use: returns may use part of it and alerts all of it (rebind alerts, [section 6.7](#67-losing-everything-and-rebinding-an-address), and domain alerts, [section 5.3](#53-domains-hosted-for-their-owners)), so a cache full of envelopes never holds back the alert that lets an owner stop a stolen address or domain. A rebind commit that still finds no room is answered `503 cache-full` with a `Retry-After` well within the ticket's 10 minutes.

### 8.4. Returns

```
return-notice = {
  "envelope_id": bstr .size 16,
  "reason": "expired" / "rejected" / "lost" / "closed"
}
```

| `reason` | Meaning | The sending device |
|---|---|---|
| `expired` | No device picked the envelope up within 7 days. | Moves its copy of the letter to Returned. |
| `rejected` | The recipient's post office refused the envelope. | Moves its copy to Returned. |
| `lost` | The recipient's post office could not keep the envelope ([sections 8.2](#82-storing-an-envelope) and [8.3](#83-bounded-cache-and-backpressure)). | Sends the letter again automatically, sealed anew for the recipient's current devices, in an envelope with a new `envelope_id` ([section 7.2](#72-sealing)). If that does not succeed within 7 days of the first sending, it moves the copy to Returned. |
| `closed` | The address was closed while the envelope waited ([section 5.3](#53-domains-hosted-for-their-owners)). | Moves its copy to Returned, like any return, and shows the contact as closed. |

The sender's app shows a returned letter at its next delivery hour. A return carries no content. The sender's post office passes it to the sender's devices. A sender's device keeps a hidden copy of each sent letter for 7 days and deletes it if no return arrives.

Because no return means the letter was picked up, a lost return loses a letter silently. Therefore:

- The recipient's post office records the return in the same step that removes the envelope, so a crash or a restart between the two cannot lose it.
- It sends the return to the sender's post office ([section 10.4](#104-returns-and-reports)) and retries for 7 days, counted from when the return fell due, with growing delays, honouring `Retry-After`. It gives up only on the answers 400, 403, 404, 409, 410 and 413; anything else (a network error, 401, 429, 5xx) is retried. A post office that answers 400 to the reason `lost` (one that does not know it yet) gets the return again as `expired`.
- It keeps one queue of returns per sender domain and works on the queues side by side, each for a bounded time per round. A post office that does not answer, or answers 429 or 5xx, stops its own queue until the next round (or `Retry-After`); it never holds up the returns for other domains, and returns waiting behind it do not age faster. The reference post office reports the returns it gave up on and the age of the oldest waiting one in its metrics, so the operator sees a stuck queue before its returns are lost.
- The sender's post office does not count return notices against its envelope cache, so a full cache never refuses them. It MAY cap the return notices it holds from one other post office and answer 503 `cache-full` with `Retry-After` above the cap; the reference post office keeps them within a reservation of 1/32 of its cache (at least 16 MiB) and allows one other post office its domain share of that reservation. The cap counts the notices one post office left over their 7 days, picked up or not, like a share ([section 13.4](#134-cache-fairness)), and the reservation is credited hourly like the cache. A notice it took before that comes again from the same post office (the answer was lost) is answered 202 again, outside the cap, like a repeated envelope ([section 8.2](#82-storing-an-envelope)).

There are no delivery receipts. No return within 7 days means the letter was picked up.

Letters from a sender the recipient has blocked are discarded silently and do not produce a return.

### 8.5. Between the owner's devices

An envelope does not always reach every device of the recipient. The post office deletes it once one device has acknowledged it and the others have not picked it up in time ([section 8.2](#82-storing-an-envelope)), and a sender leaves out devices that have no prekey ([section 9.4](#94-claim-prekeys)). The owner's devices therefore pass letters to each other.

- Synchronisation between the owner's devices is not part of the post office protocol. A post office MUST NOT take part in it and never stores letters for it.
- A client SHOULD synchronise directly over the local network when the devices are near each other.
- A client SHOULD also synchronise through an end-to-end encrypted copy in the user's own cloud storage (for example iCloud or Google Drive) when the user has more than one device. The key for this copy is kept in the platform's end-to-end encrypted keychain, next to the identity key ([section 6.1](#61-identity-key)). The storage provider sees only sizes and times.
- A letter that arrives by synchronisation is shown at the device's next delivery hour, like any other letter.
- The format of the encrypted copy is client-specific. Interoperability between clients of different vendors on one user's devices is out of scope for v0.1.

## 9. Client API

All client requests go to the client's own post office over HTTPS. Request and response bodies are CBOR (`application/cbor`).

### 9.1. Registration

A post office runs registration in one of three modes:

- **attested**: only the post office's own app on a real device, signed in with Apple or Google. Public post offices use this mode; the DearPost post office does.
- **closed**: no new addresses (`403 forbidden`). Rebinds ([section 6.7](#67-losing-everything-and-rebinding-an-address)) still work, and the challenge endpoint serves them.
- **open**: anyone may register with `"kind": "none"`. Only for tests and private post offices.

Registration creates the address, the first device certificate, the signed address record and the first batch of prekeys. Neither request is signed by a device, since the device is not known yet.

1. `POST /v0/register/challenge` with an empty body answers `{ "challenge": bstr, "expires": uint }`. The challenge is opaque, valid for exactly 10 minutes from when the post office issued it, and serves one request.
2. `POST /v0/register`:

```
register-request = {
  "record": address-record,          ; version 1, exactly one device, active from the post office's now, nothing revoked
  "prekeys": [* prekey],             ; of that device: at most 10 one-time prekeys and one last-resort prekey
  "challenge": bstr,                 ; attested mode
  "grant": bstr,                     ; for a hosted domain (section 5.3), or the code of the operator's grant of a kept name (below)
  "attestation": attestation
}
attestation = {
  "kind": "app-attest" / "app-attest-assertion" / "play-integrity" / "none",
  "key_id": bstr,                    ; App Attest key identifier
  "token": bstr,                     ; attestation object, assertion or integrity token
  "device_token": bstr,              ; optional DeviceCheck token (iOS)
  "sign_in": "apple" / "google",
  "id_token": bstr                   ; OpenID Connect ID token
}
```

**Binding.** The attestation and the sign-in token are bound to the request. The **binding** is SHA-256 of the signed-bytes form ([section 3.2](#32-encoding)) of the request without `"attestation"`, with object type `register-request` (`rebind-request` for [section 6.7](#67-losing-everything-and-rebinding-an-address)). The **binding nonce** is its unpadded base64url form.

- **Sign in with Apple or Google.** The app asks for an ID token with `nonce` set to the binding nonce. The post office verifies it with the provider's published keys (RS256) and checks `iss`, that every `aud` is one of its own client ids, `exp`, an `iat` at most 1 hour old (2 minutes of clock skew either way) and the `nonce`.
- **App Attest** (iOS and macOS). The first request of a key carries `"kind": "app-attest"` and the attestation object for `clientDataHash` = SHA-256(binding || SHA-256(`device_token`)), where `device_token` is the DeviceCheck token of the attestation, empty if it carries none. The attested app thereby vouches for the token, so a token made on another device cannot be swapped in. The post office verifies it as Apple documents: the certificate chain to the Apple App Attest root CA, the nonce, the key id, the RP ID hash of `<team id>.<bundle id>`, a counter of 0 and the production or development environment. On macOS the RP ID uses the signing identifier of the Mac app in place of the bundle identifier.
  - **Macs.** The post office judges a key by what Apple signed into its credential certificate, never by the identifier the app named: the key policy extension (OID 1.2.840.113635.100.8.6, a single octet string) and, as a second sign, the OS name in the extension 1.2.840.113635.100.8.7, which Apple does not document. The key policy of a Mac with System Integrity Protection and full security is exactly `MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB` (base64), the value Apple documents; it passes under either identifier. Under the Mac app's identifier nothing else passes. Under the iPhone app's identifier the post office also accepts the policy shape of iPhone keys (as in Apple's sample attestation: every operation allowed without a condition) and no policy at all (older systems), and MUST refuse any other policy and any key whose OS name is macOS without the Mac value. Otherwise a Mac without System Integrity Protection could register as the iPhone or iPad app: an iPad app on a Mac, a Mac Catalyst build or a decrypted copy of the app all attest under the iPhone app's identifier.
  - The iPhone app is not offered on Macs with Apple silicon (the App Store Connect setting "iPhone and iPad Apps on Apple Silicon Macs" is off), so Mac users install the Mac app and its keys pass the Mac check.
  - These shapes come from Apple's samples, not from a specification. A post office checks the rule against real attestations of iPhone, iPad, the iPad app on a Mac, the Mac app and a Catalyst build before launch, counts the policies it does not recognise in aggregate, and MAY switch the rule for the iPhone app's identifier off if real devices fall outside it.

  The post office keeps the key's public key and counter from then on, whatever happens to the rest of the request. Later requests carry `"kind": "app-attest-assertion"` with an assertion for the same `clientDataHash`, and the counter MUST grow. A post office may forget a key unused for a long time; an assertion with an unknown key is answered `attestation-failed`, and the app attests a new key.
- **Play Integrity** (Android). The app makes a standard integrity request with `requestHash` = binding nonce. The post office decodes the token with Google's API and checks the package name, the request hash, a verdict at most 10 minutes old, that Google Play recognises the app and every signing certificate, and `MEETS_DEVICE_INTEGRITY` (`MEETS_STRONG_INTEGRITY` alone is not enough: on Android 12 and lower it does not include device integrity). A verdict whose `recentDeviceActivity` is `LEVEL_4` (more than 50 integrity requests by the app on that device in the last hour) is refused: the app asks for a token only to register or rebind an address, so that many requests come from automation, not from a person.

**Accounts.** The post office stores only HMAC-SHA-256 of the provider and the stable account identifier (`sub`) under a secret key of its own, never the identifier, the e-mail or the name. It counts the addresses ever issued to an account; a deleted address does not give its place back. The DearPost post office issues at most 3 addresses per account.

**Devices.** A post office MAY limit registrations per device without learning who the person is: two DeviceCheck bits on iOS and the three device recall bits of Play Integrity on Android count the device's registrations within a year, across reinstalls and accounts.

- The new count is written only after the address is created, so a refused or failed request never uses up the device's allowance. Writing it is best effort: if Apple or Google do not answer, the address stays.
- Device recall is open only to eligible apps ([Google's documentation](https://developer.android.com/google/play/integrity/device-recall)) and is evaluated only for devices Play can identify, with a Play-licensed account. A verdict without recall, or with recall not evaluated (`"values": {}`), is not limited per device; such a token cannot be used to write recall, and the post office counts these registrations only in aggregate. On Android, protection against device farms thus rests on the account limit, device integrity and recent device activity.
- The count is read before the address is created. On iOS the bits are read again just before the new count is written, and the post office writes one more than the highest count it saw; Play recall comes only inside the token and cannot be read again. A post office allows at most 2 registrations in flight per network (an IPv4 address or an IPv6 /64; beyond that `429 rate-limited`). A request takes its place only once its body has arrived, and the body must arrive within 30 seconds plus its length at 4 KB per second, at most 10 minutes (`408` otherwise), so requests that stall their bodies cannot block registration for everyone behind the same address while a slow line still gets through. To keep the first request small, a registration or a rebind commit carries at most 10 one-time prekeys (`400` otherwise); the device uploads the rest with `POST /v0/prekeys` once it is active. Registrations that race each other can still read the same count, so one device gets at most the device limit times the number of registrations it has in flight at once: with a limit of 3, at most 6 addresses for a device registering from one network, 12 from two networks at once, and every 3 of them need their own Apple or Google account. The account limit is exact.

**Order of checks.** The post office checks the public name rules ([section 4.2](#42-reserved-names)), on a hosted domain the grant and the room left ([section 5.3](#53-domains-hosted-for-their-owners)), and whether the challenge was used, before it contacts Apple or Google, so refused requests cost nothing outside. Whether a name is issued, looks like an issued name ([section 4.3](#43-no-reuse)) or is kept privately ([section 4.2](#42-reserved-names)) is checked only after the sign-in, the attestation and the device limit, and all three get one answer, `409 name-taken`. Until then, requests for any name the public rules allow get the same answers, so nobody can test names without the app and an account, and a device over its limit learns nothing about names. A post office limits how many names it refuses one account: past the limit, every name the account asks for is answered `429 rate-limited` with `Retry-After` (the DearPost post office: 20 names a day). It takes one of the account's refusals before it checks the name, in one step with the check of the limit, and gives it back if the name is free, so requests of one account that arrive together learn no more names than the limit. The first prekeys are stored with the address.

**Kept names.** The person a name is kept for registers it with the operator's **grant**: a one-time code of 16 random bytes for exactly one address, valid for a time the operator sets (the DearPost post office: 10 minutes unless the operator gives another, at most 7 days), so the operator makes it when the person is ready to register. The request carries the code in `"grant"`; a request for that address without it, or with another code, is answered as before (`409 name-taken`), and the registration uses the grant up. The public name rules and every limit still apply, and a new grant of a name voids the code before it. The post office keeps only keyed hashes of the address and of the code. The operator gives the person a link that opens the app: `https://dearpost.app/register#name=<address>&grant=<code>`, the address percent-encoded and the code in unpadded base64url, both in the fragment, which a browser never sends to a web server, so neither appears in a server's log.

**Retries.** The app keeps the exact bytes of a register request until the post office answers it, with the address or a refusal, and after a lost answer sends those bytes again, never a request built anew: ML-DSA signatures are randomized, so a request built again is other bytes. The same bytes create nothing new, add no prekeys and are answered `201` again, however late and even while registration is closed: the post office compares the record with the one it holds before any check that depends on the time (the expiry of the prekeys, `active_from`, the challenge) or on its settings, so an app never reads a refusal for an address that exists and drops its keys. An app that lost the bytes, say in a crash, builds the request again from the same device certificate. On an attested or open post office, a validly signed request for an existing address whose record says what the stored record says, apart from its signatures and those of its device certificate, under the same identity key, is answered `201` with the stored record and changes nothing ("already yours"). Only the holder of the identity key can sign it, so it tells no one else that the address exists. A closed post office answers only the same bytes.

**Age of a request.** The app takes the device's `active_from` from the post office's clock, never its own, which may be off by hours: in attested mode the challenge's `expires` minus 10 minutes, in open mode the `Date` of the post office's answer to `GET /.well-known/dearpost?domain=<domain>` at its API base. The post office refuses a request whose `active_from` is more than 5 minutes ahead of its clock (`400 bad-request`) or more than 15 minutes old, the 10 minutes a challenge lives plus 5 minutes of clock skew (`403 request-expired`), on open post offices too, and checks the age again just before it stores the address. At that check the request must have at least 1 minute left before it is too old. In its last minute a copy of it that passed the check a little earlier may still be storing the address, so the request is answered `503 unavailable`, with `Retry-After` until it is too old, and `403 request-expired` only from then on. The post office must store the address within 30 seconds of the check; if it cannot, it stores nothing and answers `503 unavailable`. So a request held up on the way never creates an address after the app has given up on it and dropped its keys, which would take the name forever and use up one of the account's places, nor after a copy of it was told `request-expired`.

The app builds a request from a device certificate at most 5 minutes old, so it has time to attest the request and sign in. A certificate kept from an earlier request that is older than that is first sent once more as it is, without an attestation: "already yours" if a request with it created the address, a refusal otherwise (on an attested post office `challenge-expired`, as the request has no challenge); then the app takes a new `active_from`. The refusal says only that no request with that certificate had created the address yet: one may still be on its way. An app that kept the bytes of a request sends them again after `503`; if the post office answers `attestation-failed` because the request attested a new App Attest key, which the post office keeps, the app builds the request again with an assertion. An app answered `409 name-taken`, `403 account-limit`, `403 device-limit` or `403 forbidden` for a request of its own looks its address up, signed by its device ([section 9.3](#93-look-up-an-address)): an earlier request of it with another `active_from` may have created the address, using up the name, the account's or the device's last place, or the grant of a hosted domain. If the post office holds the address under the app's identity key with this device, the address is the app's, and the device takes the certificate the post office holds.

`request-expired` means that the request did not create the address and that no copy of it ever will. Its error body carries the post office's time as `"time"`: the app builds a new request with `active_from` from it, and in attested mode with a new challenge. The app keeps a device certificate at most 5 minutes old for a new request (above), so a request built again after a crash says what the first said. An app that gets no answer at all keeps the bytes, sends them again later, and treats the address as unknown, never dropping its keys, until the post office answers.

| Status | `error` | Meaning |
|---|---|---|
| 201 | | Created. The body is a `lookup-response`. |
| 403 | `forbidden` | Registration is closed, or a hosted domain without a valid grant. |
| 403 | `challenge-expired` | The challenge is missing, expired or used. Fetch a new one. |
| 403 | `request-expired` | The device's `active_from` is more than 15 minutes old. The request created nothing, and no copy of it ever will. Build the request again with `active_from` from `time`, the post office's time. |
| 403 | `attestation-failed` | The attestation or the sign-in token is not valid. |
| 403 | `account-limit` | The account has used up its addresses. |
| 403 | `device-limit` | The device has used up its registrations. |
| 409 | `name-taken`, `name-reserved` | Choose another name. |
| 429 | `rate-limited` | Too many requests from the network, or too many names refused to the account. `Retry-After` says when to retry. |
| 503 | `unavailable` | Apple or Google did not answer, the post office is starting, it could not store the address in time, or the request is in its last minute (above). Send the same bytes again after `Retry-After`. |

### 9.2. Authentication

Every request is signed by the device key:

```
DearPost-Device: <base64url(device_id)>
DearPost-Time: <Unix time, decimal>
DearPost-Nonce: <base64url(16 random bytes)>
DearPost-Signature: <base64url(cbor(hybrid-signature))>
DearPost-Body-SHA256: <base64url(SHA-256 of the body)>
```

base64url is unpadded. `DearPost-Body-SHA256` repeats the `body_sha256` the signature covers, so a post office can check the signature before it reads the body, and the body against the hash after reading it. Clients and post offices MUST send it. A post office MAY accept a request without it if its body is at most 1 MiB, within tighter limits on bodies it cannot authenticate before reading them ([section 8.3](#83-bounded-cache-and-backpressure)), and answers a larger one without it with 400 `bad-request`. The only request whose signature a post office cannot check from the headers is one by a device that is not yet in the address record it uploads ([section 9.7](#97-device-management)). The signature is made as in [section 3.2](#32-encoding) with object type `request` over:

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

A request body larger than 1 MiB MUST declare its length with `Content-Length` (otherwise 411), and SHOULD be sent with `Expect: 100-continue`, so that a refusal comes before the body. A body must keep arriving: a post office MAY cut off one that stalls or that arrives far slower than any real link. The reference post office allows 30 seconds without a byte, and expects on average 1 KiB/s from devices and 16 KiB/s from post offices after the first 30 seconds, the same for its answers to them; a 64 kbit/s link is eight times faster than the floor for devices. A letter that is large for its link goes up in a resumable upload ([section 9.5](#95-send-an-envelope)) and comes down in ranges ([section 9.6](#96-receive-envelopes)), so a broken connection costs only the bytes in flight.

A post office that cuts off a body because it stalled or came below the floor answers 408 `slow-upload`. Nothing was wrong with the request: the client treats the answer as a lost one and sends the same bytes again after a delay that grows with each try, with random jitter, as after a broken connection. If the bytes were stored after all, the retry is a repeat ([section 8.2](#82-storing-an-envelope)): it is answered before its body is read, one step after its headers, and charged nothing. A client that goes away in the middle of a body gets no answer: the post office drops the connection and sends no other answer in place of one. Only a request that arrived whole and is malformed is answered 400 `bad-request`, and is not sent again as it is.

A post office answers as soon as it has decided, even before a body has arrived, and does not read a body it did not need afterwards: it closes the connection instead. It bounds the requests in flight and answers 429 `rate-limited` with `Retry-After` above a bound. A request it authenticates from its headers counts against its device and the device's address, or against the registrable domain of the post office that signed it; only a request it cannot authenticate before reading its body counts against the client's network, and so do connections. Clients behind one shared address (a carrier's NAT) are then not crowded out by one of them (the reference post office: 32 requests per device, 64 per address, and per network 256 per IPv4 address or IPv6 /64 and 1,024 per /24 or /48).

Errors are answered with a CBOR body:

```
error-response = {
  "error": tstr,
  "message": tstr,                   ; optional
  "move": move-pointer,              ; optional, with address-closed (section 6.8)
  "time": uint                       ; optional, with request-expired: the post office's time (section 9.1)
}
```

| `error` | Meaning |
|---|---|
| `no-such-address` | The post office exists and has no such address: ordinary email. |
| `no-post-office` | The domain has no post office: ordinary email. |
| `office-down` | The post office exists but does not answer. Never fall back to ordinary email. |
| `cache-full` | 503 with `Retry-After`: the recipient's cache, or the sender's share of it, is full ([section 8.3](#83-bounded-cache-and-backpressure)). |
| `too-large` | 413: the envelope is over the limit ([section 7.4](#74-maximum-size)) or can never fit into the recipient's cache. Do not retry. |
| `rate-limited` | 429 with `Retry-After`. |
| `slow-upload` | 408: the body stalled or came below the floor. Send the same bytes again with backoff, as after a lost answer. |
| `no-prekeys` | No recipient device has a prekey right now. 503 with `Retry-After`. |
| `stale-record` | 409: the envelope is sealed only for devices that are no longer active, for example the devices a rebind retired. Fetch the record and prekeys again and seal again at once. |
| `unavailable` | A service the post office relies on (Apple, Google) does not answer, or it could not store a registration in time ([section 9.1](#91-registration)). 503 with `Retry-After`. Never fall back to ordinary email. |
| `address-closed` | 410: the address was closed when its domain passed to another owner; it is served again if the domain passes back, so clients ask again at the next send ([section 5.3](#53-domains-hosted-for-their-owners)). Never fall back to ordinary email on your own: the letter goes to Returned with reason `closed`, and `move` may lead to the owner's new address ([section 6.8](#68-moving-to-another-post-office)). |
| `challenge-expired`, `request-expired`, `attestation-failed`, `account-limit`, `device-limit` | Registration and rebind ([section 9.1](#91-registration)). |
| `no-such-domain` | The device's owner hosts no such domain here ([section 5.3](#53-domains-hosted-for-their-owners)). |
| `push-unavailable` | The post office cannot reach the push gateway right now ([section 9.7](#97-device-management)). 503 with `Retry-After`. |
| `not-found` | 404: the upload or item does not exist, or no longer ([sections 9.5](#95-send-an-envelope) and [9.6](#96-receive-envelopes)). |
| `conflict` | 409: an upload part at another offset than the one the post office holds, or while another request writes the upload (then with `Retry-After`). Also a record version that does not follow the current one. An envelope is never answered 409 `conflict`: a reused envelope id is a retry or another recipient's envelope ([section 8.2](#82-storing-an-envelope)). |
| `bad-request` | 400: the request arrived and is malformed. Do not send it again as it is. |
| `unauthorized`, `forbidden`, `name-taken`, `name-reserved` | As named. |

### 9.3. Look up an address

`GET /v0/address/{address}` returns `lookup-response = { "record": address-record, "kt_proof": bstr }` with the `kt-proof` ([section 16.5](#165-proofs-for-senders)), `404 no-such-address` if the address does not exist at that post office, or `410 address-closed` if it was closed ([section 5.3](#53-domains-hosted-for-their-owners)). A post office whose descriptor has `"kt": false` omits the proof. Once a client has seen `"kt": true` for a post office, it MUST NOT accept records from that post office without a valid proof. For addresses on other domains, the post office performs discovery and the lookup itself.

Lookups count toward the first-contact budget ([section 13.2](#132-first-letters)).

### 9.4. Claim prekeys

`POST /v0/address/{address}/prekeys` returns one prekey for each active device of the address. One-time prekeys are deleted on hand-out, lowest `prekey_id` first ([section 6.3](#63-prekeys)).

```
prekey-bundle = { "record": address-record, "prekeys": [* prekey] }
```

A closed address is answered `410 address-closed`. A device that has no prekey at the moment is left out. The sender seals for the devices that are in the bundle; the others get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)).

### 9.5. Send an envelope

`POST /v0/envelopes` with the envelope as the body. Responses:

| Status | Meaning |
|---|---|
| 202 | Accepted by the sender's post office. Also the answer to a retry of an envelope already accepted, before the body is read and one step after the headers, whatever the shares ([section 8.2](#82-storing-an-envelope)). |
| 503 + `Retry-After` | `cache-full`: the recipient's cache, or this sender's share of it, is full. Retry after the given time ([section 8.3](#83-bounded-cache-and-backpressure)). |
| 503 + `Retry-After` | `office-down`: the post office cannot take envelopes right now. Retry after the given time. |
| 413 | `too-large`: the envelope can never be taken. The letter goes to Returned. |
| 429 + `Retry-After` | First-contact budget exhausted, or too many requests or uploads at once from this address or the client's network. Retry later. |
| 409 `stale-record` | The envelope has no key for any active device of the recipient. The app claims prekeys again. If the identity key is the one the letter was sealed for, it seals the letter again at once for the current devices and replaces the copy in transit. If the identity key changed ([section 6.7](#67-losing-everything-and-rebinding-an-address)), it MUST NOT seal the letter to the new key on its own: it shows the change and asks the person, and the letter goes to Returned unless they send it again. A second 409 for the same letter is handled like 503: the app keeps the letter in transit, retries later and returns it 7 days after it was written. |
| 410 `address-closed` | The address is closed ([section 5.3](#53-domains-hosted-for-their-owners)), until its domain passes back, if ever. The letter goes to Returned with reason `closed`; it is never sent as ordinary email without the downgrade warning. |
| 4xx | Malformed or rejected. |

The recipient's post office accepts an envelope only if at least one of its keys is for a device that is active now. An address that has no active device at the moment (for example, its only device becomes active tomorrow) answers `503 no-prekeys` with `Retry-After`: there is nothing to seal for yet. `409 stale-record` is only for an envelope sealed for devices that are no longer active while others are. Devices left out of an envelope get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)).

**Resumable uploads.** A device SHOULD send an envelope over 1 MiB, or any envelope over a poor link, as a resumable upload, so that a broken connection costs only the bytes in flight:

```
POST /v0/uploads                     ; body: upload-request
upload-request = {
  "size": uint,                      ; length of the encoded envelope
  "sha256": bstr .size 32,           ; SHA-256 of the encoded envelope
  "envelope_id": bstr .size 16,
  "to": tstr
}
upload-status = {
  "upload_id": bstr .size 16,
  "offset": uint,                    ; bytes the post office holds: send from here; 0 once done
  "expires": uint,                   ; Unix time; an unfinished upload is dropped then, a done one forgotten
  "done": bool                       ; the envelope was accepted; omitted when false
}
```

- `POST /v0/uploads` reserves room in the cache for `size` bytes, charged to the sender's share at once, and answers 201 with an `upload-status`. It answers like `POST /v0/envelopes` when the room is not there (503 `cache-full`, 413 `too-large`), 404 `no-such-address` for an unknown local recipient, and 429 when the address has too many unfinished uploads (the reference post office: 16, kept for 24 hours). For a retry of an envelope already accepted ([section 8.2](#82-storing-an-envelope)), named by `sha256`, it answers 201 with `done` set, on the step like any write, and reserves nothing: there is nothing left to send. A later `GET` of that `upload_id` says `done` as well, and any part sent to it is answered 202.
- `PUT /v0/uploads/{upload_id}/{offset}` sends the next bytes, from `offset` on, signed with `DearPost-Body-SHA256` (required here). It answers 200 with the new `upload-status` while bytes are missing, and like `POST /v0/envelopes` once the last byte is in: the post office then checks the whole envelope against `size`, `sha256`, `envelope_id` and `to`, and stores or forwards it. A part at another offset is answered 409 `conflict`, and so is any part while another request writes the upload, with `Retry-After`.
- After a broken part, or one answered 408 `slow-upload`, the post office keeps the whole chunks of 64 KiB that arrived. `GET /v0/uploads/{upload_id}` answers the `upload-status`: the device continues from `offset`. It says `done` when the envelope was accepted and only the answer was lost; any part sent to the upload is then answered 202, without its body.
- `DELETE /v0/uploads/{upload_id}` drops an unfinished upload and frees its room. An upload that does not exist, belongs to another address or expired is answered 404 `not-found`.
- `{upload_id}` is base64url. An upload is held only for the address that opened it. Parts may have any length; the reference client sends 1 MiB.

### 9.6. Receive envelopes

A device opens a WebSocket at `GET /v0/stream`. The post office sends cached envelopes in the order it accepted them, and then streams new ones as they arrive. The device acknowledges each envelope by id after storing it, and the post office deletes it once all the devices it waits for have acknowledged it. Acknowledging an item twice, or an item the post office no longer has, is not an error.

Each WebSocket message is binary and holds one CBOR map:

```
stream-message = {
  "t": "item" / "prekeys-low" / "ack",
  "item": inbox-item,                ; "item", office to device
  "count": uint,                     ; "prekeys-low": one-time prekeys left
  "ack": ack                         ; "ack", device to office
}
inbox-item = {
  "kind": "envelope" / "return" / "rebind" / "domain",
  "envelope": envelope,              ; kind "envelope", when at most 64 KiB
  "id": bstr .size 16,               ; kind "envelope": its envelope id
  "size": uint,                      ; kind "envelope": length of its encoding
  "return": return-notice,           ; kind "return"
  "rebind": rebind-alert,            ; kind "rebind", section 6.7
  "domain": domain-alert             ; kind "domain", section 5.3
}
ack = { "kind": "envelope" / "return" / "rebind" / "domain", "id": bstr .size 16 }
```

Clients MUST skip items of a kind they do not know.

An envelope larger than 64 KiB is listed by its `id` and `size` without the envelope. The device fetches it with `GET /v0/items/envelope/{id}` (`{id}` in base64url), which answers 200 with the encoded envelope. A broken download resumes with `Range: bytes=N-`, answered 206 with `Content-Range` (416 for a range past the end). Only a device the envelope waits for may fetch it; for others, and once it is gone, the answer is 404 `not-found`.

A device may offer the WebSocket subprotocol `dearpost.1` (`Sec-WebSocket-Protocol: dearpost.1`). A post office that selects it may send any message in fragments ([RFC 6455, section 5.4](https://www.rfc-editor.org/rfc/rfc6455#section-5.4)): a binary frame without FIN, then continuation frames, the last with FIN. A device that offers it reassembles each message from its frames and takes the message's type from the first; control frames may arrive between fragments. To a device that does not offer it, the post office sends every message in a single frame. The device sends its own messages in single frames. The reference post office sends fragments of 2 KiB, so that on a link at the minimum rate of [section 9.2](#92-authentication) a pong waits about two seconds behind a message. Without fragments a pong waits behind the whole message and may be dropped, so a device counts its stream alive, while a ping goes unanswered, as long as the message on its way arrives at the minimum rate.

A device holds at most two streams at once: a third closes the one that has been quiet longest with WebSocket status 1008 (policy violation) and the reason `replaced`, and the device does not reopen a stream closed that way. A device must take each message at the minimum rate of [section 9.2](#92-authentication), or the post office closes the stream.

When a post office shuts down it closes open streams with WebSocket status 1001 (going away), and while it shuts down it answers new stream requests with 503 `office-down` and `Retry-After`. The device reconnects after a delay with random jitter.

A device that cannot hold a connection open (for example, an app woken briefly by a push signal) uses `GET /v0/inbox` and `POST /v0/inbox/ack` with `{ "acks": [* ack] }`. The inbox answers one page:

```
inbox-response = {
  "items": [* inbox-item],    ; in the order the post office accepted them
  "more": bool                ; omitted when false
}
```

A page holds at least one item if any is waiting; the post office bounds its length and its total size (the reference post office: 100 items or 1 MiB, with envelopes over 64 KiB listed as on the stream). `"more": true` says further items wait: the device acknowledges this page and asks again. A device may have at most two inbox requests and two item downloads in flight; more are answered 429 `rate-limited`.

An acknowledgement counts only from a device the item waits for. Acknowledging an item that another device holds, or an envelope id for which the device holds nothing, changes nothing.

### 9.7. Device management

- `PUT /v0/address-record` uploads a new signed address record (add or revoke a device). With key transparency enabled, the response is a `pending-binding` ([section 16.4](#164-pending-bindings)).
- `GET /v0/kt/history` returns all versions of the device owner's address record from the last 30 days, with proofs ([section 16.6](#166-monitoring-by-the-owner)).
- `POST /v0/prekeys` uploads `{ "prekeys": [* prekey] }` (one-time prekeys or a new last-resort prekey) and answers a `prekeys-status` ([section 6.3](#63-prekeys)). An upload with an id below `next_prekey_id`, or one that would take the stock over the limit, is refused whole with `409 conflict`.
- `POST /v0/prekeys/replace` replaces the whole one-time stock ([section 9.9](#99-replace-the-prekey-stock)).
- A new device that has the identity key but no confirmation from an existing device may upload a record that adds only itself, with `active_from` at least 24 hours ahead ([section 6.5](#65-adding-a-device)).
- `GET /v0/push/gateways` returns `{ "gateways": [* push-gateway-descriptor] }`, the push gateways this post office signals through ([section 11.3](#113-gateway-descriptor)). It answers 503 `push-unavailable` when it uses gateways but holds no valid descriptor of any of them, and an empty list when it uses none.
- `POST /v0/push` registers the device for push signals with `{ "gateway": tstr, "sealed": sealed-push-token }` ([section 11.4](#114-sealed-token-and-handle)). `gateway` is the `url` of one of the gateways above. The post office forwards the sealed token to that gateway, keeps the handle it returns for the device in place of any earlier one, and answers `{ "expires": uint }`. A 400 or 403 from the gateway is passed on to the device; any other failure is 503 `push-unavailable`. A device registering many times an hour gets 429.
- `POST /v0/push/remove` forgets the device's handle: no more push signals.
- `POST /v0/rebind`, `POST /v0/rebind/commit` and `POST /v0/rebind/cancel` implement [section 6.7](#67-losing-everything-and-rebinding-an-address).
- `/v0/domains` manages domains hosted for their owners ([section 5.3](#53-domains-hosted-for-their-owners)).
- `POST /v0/move` leaves a move pointer for a closed address ([section 6.8](#68-moving-to-another-post-office)). It is the only request the devices of a closed address may still make.

### 9.8. Block and report

- `POST /v0/blocks` with `{ "address": tstr }` adds a sender address to the device owner's block list. The post office stores `SHA-256(sender_address)` and discards matching envelopes. `POST /v0/blocks/remove` takes it off.
- `POST /v0/reports` reports a sender as abusive. The report contains the sender address and envelope id, never the letter. The post office forwards it to the sender's post office ([section 13.3](#133-reports)).

### 9.9. Replace the prekey stock

`POST /v0/prekeys/replace` swaps the whole one-time stock of a device in one transaction: the post office deletes every one-time prekey it holds for the device and stores the new ones, or it changes nothing.

```
prekey-replace = {
  "address": tstr,                   ; the device's own address
  "prekeys": [+ prekey]              ; the new one-time stock, plus at most one last-resort prekey
}
```

- The request is authenticated like every device request ([section 9.2](#92-authentication)): its signature covers a fresh time and nonce, the path, the signing device and the SHA-256 of the body. The body names the device's address, so a replace made for one post office is refused by any other.
- Every prekey belongs to the signing device and is signed by its device key. There are 1 to 200 one-time prekeys, never more than the post office's stock limit, and at most one last-resort prekey, which is taken as in an upload. All ids are distinct and not below the device's `next_prekey_id` ([section 6.3](#63-prekeys)). The body is at most 1 MiB.
- The answer is `200` with a `prekeys-status` ([section 6.3](#63-prekeys)). The post office then holds the request's one-time prekeys, less any claimed since, and `next_prekey_id` is one more than the request's highest id.
- A device sends a replace after a restore from a backup, whose private parts may not match the prekeys at its post office; when it has lost track of its stock ([section 6.3](#63-prekeys)); and at least every 7 days as rotation, with its new last-resort prekey in the same request.

**Rotation.** Rotation gives every private part a hard upper life ([section 6.3](#63-prekeys)) at a cost in traffic, not in storage. The old stock leaves in the same transaction in which the new one arrives, so a device never has more than the stock limit and two last-resort prekeys at its post office, however often it rotates: about 470 KB at the usual 100 one-time prekeys of about 4.7 KB each, at most about 1 MB. A post office's storage for prekeys grows with the number of devices only ([section 1](#1-design-principles), bounded servers). A weekly rotation sends about 470 KB a week from each device and costs its post office about 100 signature checks.

**Retries.** A device writes the private parts and the exact bytes of a replace to its storage before it sends it, and keeps them until it gets an answer. After a lost answer, a 5xx or a 429 it sends the same bytes again, with new headers, and no other prekey request in between. A post office keeps for each device the SHA-256 of the body of the last replace it applied. A request with that body is answered `200` with the current status and changes nothing. The post office checks this before its limits and before the signatures of the prekeys, so a retry is cheap and a replace takes effect at most once. An older replace sent again is refused by its ids.

**Limits.** A post office limits replaces per device (the reference post office: 12 at once, then one an hour) and answers `429 rate-limited` with `Retry-After` above the limit. Retries of the last applied replace do not count.

**Answers.**

| Status | `error` | Meaning | The device |
|---|---|---|---|
| 200 | | Applied, now or before. | Treats every one-time prekey accepted before the replace as no longer handed out ([section 6.3](#63-prekeys)), holds the new ones as its stock and checks the status. |
| 400, 413 | `bad-request` | Malformed or over 1 MiB: another address, a prekey of another device or with a bad signature, too few or too many prekeys, a repeated id or one of 2^53 or more, an expired last-resort prekey. Nothing changed. | Does not send these bytes again. Builds a new replace with new prekeys. Repeated 400s are a bug to report. |
| 401 | `unauthorized` | Bad signature, time or nonce, or the device is not active in the address record. Nothing changed. | Checks its clock and sends the same bytes again with new headers. A revoked device stops. |
| 409 | `conflict` | An id is below `next_prekey_id`: the post office accepted higher ids than the device knows of, for example from before a restore from a backup. Nothing changed. | Asks for the status (an upload with no prekeys), numbers its prekeys from `next_prekey_id` on and sends a new replace. |
| 429 | `rate-limited` | Too many replaces. | Sends the same bytes again after `Retry-After`. |
| 5xx, none | | Unknown whether it was applied. | Keeps everything and sends the same bytes again, with growing delays. |

The prekeys of a refused request were never stored; the device deletes their private parts as section 6.3 says. The last-resort rules of section 6.3 hold as they are: a replace without a last-resort prekey leaves the current one in place.

**What the post office learns.** Nothing new. As with uploads, it sees that the device is active and how many prekeys it holds; a replace outside the weekly rotation may hint that a device was restored or lost an answer, without saying which. It keeps no more than before: the prekeys themselves, and per device `next_prekey_id` and the hash of the last replace ([section 14](#14-what-a-post-office-sees-and-stores)).

## 10. Federation API

### 10.1. Request signing

Every request between post offices is signed by the sending post office's domain key:

```
DearPost-Office: <sender domain>
DearPost-Signature: <base64url(hybrid-signature)>
```

The signature covers the same fields as in [section 9.2](#92-authentication), with `DearPost-Office` as the signer, and uses the same `DearPost-Time`, `DearPost-Nonce` and `DearPost-Body-SHA256` headers. The receiving post office verifies it against the office descriptor of the named domain, and applies its rate limit for the requesting registrable domain (its public suffix and one label more, as in [section 13.4](#134-cache-fairness)) before it reads the body. For a delivery, the domain MUST be the domain of the `from` address.

A post office bounds its own calls to other post offices: the calls in flight to one registrable domain and in all (the reference post office: 16 and 256), and the answers it reads (1 MiB for a lookup or prekey claim, 64 KiB for an office descriptor and any other answer), counted in its memory budget as the bytes arrive. A device whose call finds no free slot gets 503 `office-down` with `Retry-After`.

### 10.2. Deliver an envelope

`POST /v0/federation/envelopes`

```
delivery = {
  "envelope": envelope,
  "from": tstr,                   ; sender address, vouched for by the sending post office
  ? "meta": bstr .size (1..4096), ; deterministic CBOR the sending post office adds
  "sha256": bstr .size 32         ; SHA-256 of the encoded envelope
}
```

The receiving post office uses `from` for budgets, blocks, reports and cache shares. The recipient's client verifies the real sender from the signed letter inside the envelope.

`meta`, when present, holds one item of deterministic CBOR, at most 4 KiB, that the sending post office says about the envelope besides its sender. It travels outside the envelope, so the envelope arrives byte for byte as the device sealed it, and it is not part of the envelope's name. A delivery with an empty `meta`, a larger one or one that is not a single CBOR item is answered 400 `bad-request`. A post office sends `meta` only when it has something to say.

In the deterministic encoding `from`, `meta` and `sha256` come before `envelope`, so a post office reads the sender, the meta and the envelope's hash first and streams the envelope into its cache ([section 8.3](#83-bounded-cache-and-backpressure)). `sha256` names the envelope for repeats ([section 8.2](#82-storing-an-envelope)); a delivery whose envelope does not match it is answered 400 `bad-request` and nothing of it is kept. A delivery body is at most 8 KiB larger than its envelope, and one over 1 MiB MUST carry `DearPost-Body-SHA256`.

The answers are those of [section 9.5](#95-send-an-envelope): 202 once the envelope is on stable storage ([section 8.2](#82-storing-an-envelope)), and, before the envelope is read and one step after the headers, for a retry of an envelope already accepted, whatever the shares; 503 `cache-full` with `Retry-After` when it does not fit ([section 8.3](#83-bounded-cache-and-backpressure)), 413 `too-large` when it never will; 408 `slow-upload` when the delivery came too slowly, which the sending post office treats as a lost answer; `409 stale-record` and `410 address-closed`, which the sender's post office passes on to the sending device unchanged, with its `Retry-After` and `move`. A post office that delivers an envelope again after a lost answer sends the same envelope; it is a repeat by its `sha256`, however the delivery around it differs.

### 10.3. Look up and claim prekeys

`GET /v0/federation/address/{address}` and `POST /v0/federation/address/{address}/prekeys` behave like their client counterparts, including `410 address-closed` with `move`, and are rate-limited per requesting registrable domain. The client's post office passes such answers on unchanged.

### 10.4. Returns and reports

`POST /v0/federation/returns` carries `{ "return": return-notice, "to": tstr }`, where `to` is the sender address, with any reason of [section 8.4](#84-returns). `POST /v0/federation/reports` carries abuse reports.

## 11. Push gateway

Only the publisher of a mobile app can send pushes to it: Apple accepts pushes only with the publisher's APNs key, and Google only with its Firebase service account. Post offices are run by anyone, so they cannot wake the app themselves. A **push gateway**, run by the publisher of an app, relays empty "check your mail" signals from any post office to Apple Push Notification service (APNs) and Firebase Cloud Messaging (FCM).

### 11.1. Overview

1. The app ships with the public signing key of its gateway. It fetches the gateway descriptor through its post office, checks it against that key, and seals its platform push token to the gateway ([section 11.4](#114-sealed-token-and-handle)).
2. The post office forwards the sealed token to the gateway, signed with its domain key. The gateway answers with an opaque **handle**. The post office keeps the handle; the token never reaches it.
3. When the post office stores an item for a device that has a handle, it sends a **signal** for the handle ([section 11.8](#118-post-office-behaviour)). The gateway wakes the device with an empty push ([section 11.7](#117-platform-delivery)).
4. The app connects to its post office and fetches its items silently. Letters are shown at the user's delivery hour, which never leaves the device.

A signal carries no content, sender, recipient or envelope id, and is the same for every item.

### 11.2. Who sees what

- A post office sees only handles: opaque strings of one fixed length. It learns neither the push token nor the platform or the app.
- The gateway sees the token, platform and app of a device, and the domain of the post office that signals it, at the moment of a signal. It never sees addresses, senders, envelope ids or content.
- Handles of one device issued to different post offices, or at different times, cannot be linked by anyone but the gateway. A handle works only for the post office it was issued to.
- No post office can learn from the gateway's answers whether another post office woke a device: the push window is kept per post office ([section 11.5](#115-gateway-api)).
- Apple and Google see that the app is woken and when, as for any app.

### 11.3. Gateway descriptor

```
push-gateway-descriptor = {
  "v": "0.1",
  "url": tstr,                        ; origin of the gateway API
  "sign_key": hybrid-public-key,      ; the gateway's key, pinned by its apps
  "kem_key": bstr .size 1216,         ; X-Wing public key for sealing push tokens
  "kem_key_id": uint,                 ; names kem_key
  "valid_until": uint,                ; Unix time
  "sig": hybrid-signature             ; by sign_key
}
```

The object type is `push-gateway-descriptor`. `url` is an origin, `https://host[:port]` in lowercase, without path, query, fragment or user info, because requests are signed over their path ([section 9.2](#92-authentication)). Plain `http` is allowed only for loopback hosts, for tests.

The gateway serves its descriptor at `GET <url>/v0/descriptor` with `Content-Type: application/cbor`. A post office fetches the descriptors of the gateways it uses, checks the signature, the validity and that `url` is the configured URL, and fetches them again after at most an hour, in the background: devices are served the last valid descriptor at once. After a failed fetch the next one waits a growing time (in the reference post office from 5 seconds, doubling up to 5 minutes, with jitter); the last descriptor is served while it is still valid. A device accepts a descriptor only if `sign_key` is the key its app pins: otherwise its own post office could put in its own key and read the token.

### 11.4. Sealed token and handle

The device seals its platform push token:

```
push-token = {
  "platform": "apns" / "fcm",
  "token": bstr,                      ; see below
  "app": tstr,                        ; APNs topic (bundle id) or Android package name
  "sandbox": bool,                    ; APNs development environment; false for FCM
  "time": uint                        ; when the device sealed it, Unix time
}
sealed-push-token = {
  "kem_key_id": uint,                 ; from the descriptor
  "enc": bstr .size 1120,             ; HPKE encapsulated key
  "ciphertext": bstr                  ; at most 1024 bytes
}
```

- An APNs `token` is the raw device token, at most 100 bytes. An FCM `token` is the registration token as UTF-8, at most 256 bytes, of letters, digits and `-`, `_`, `:`, `.`.
- `app` is at most 128 bytes of letters, digits and `-`, `_`, `.`.
- Sealing is HPKE base mode ([section 3.1](#31-algorithms)) to `kem_key` with an empty `aad`, the plaintext `cbor(push-token)` and

  ```
  info = "DearPost-v0.1:push-token" || 0x00 || domain
  ```

  where `domain` is the domain of the device's address in lowercase. The gateway opens the token with the authenticated domain of the post office that forwards it, so a sealed token taken by one post office cannot be registered through another.
- The gateway refuses a `time` more than 10 minutes away from its clock, so a post office cannot renew a handle long after the device gave it a sealed token.

The gateway answers with a handle of at most 1024 bytes and its expiry, at most 30 days ahead. Its format is the gateway's own; to everyone else it is opaque. A handle MUST:

- work only for the post office domain it was issued to;
- have one length for all platforms, tokens and apps, and fresh randomness, so handles cannot be linked;
- be verifiable by the gateway, including its expiry, without a table of tokens.

The reference gateway encrypts the token to itself:

```
handle  = 0x01 || master_id (4) || epoch (4 bytes, big endian) || salt (16) || nonce (12) || AES-256-GCM(key, nonce, padded, aad)
master_id = the first 4 bytes of HKDF-SHA256(master, empty salt, "DearPost-v0.1:push-master-id")
key     = HKDF-SHA256(master, salt, "DearPost-v0.1:push-handle-key" || epoch)
aad     = "DearPost-v0.1:push-handle" || 0x00 || domain || 0x00 || the first 37 bytes of the handle
padded  = length (2 bytes, big endian) || cbor(handle-content) || zero bytes, 476 bytes in all
handle-content = { "platform", "token", "app", "sandbox" as in push-token, "issued": uint, "expires": uint }
```

Every handle is 529 bytes. `master_id` names the master secret, so the gateway can tell a handle that another of its master secrets made (an instance started with the wrong secret, [section 11.6](#116-key-schedule)) from a forged or dead one. The device registers again when its push token changes, when the app is reinstalled, and at least once a week while the app runs, so its handle never runs out.

### 11.5. Gateway API

Every request except the descriptor is signed by a post office as in [section 10.1](#101-request-signing), with its domain in `DearPost-Office`. The gateway finds the post office ([section 5.1](#51-finding-a-post-office)) and checks the signature with its domain key. Bodies are CBOR and errors are `error-response` ([section 9.2](#92-authentication)).

- `POST /v0/register` with `{ "sealed": sealed-push-token }` answers `{ "handle": bstr, "expires": uint }`. 400 `bad-request`: the token is malformed, sealed to a key the gateway does not accept ([section 11.6](#116-key-schedule)), does not open for this post office, or is too old or too new. 403 `forbidden`: the gateway does not serve this platform or app.
- `POST /v0/signal` with `{ "handles": [1*100 bstr] }` answers `{ "results": [* signal-result] }`, one result per handle, in order:

  ```
  signal-result = {
    "status": "sent" / "gone" / "later",
    ? "retry_after": uint             ; seconds, with "later"
  }
  ```

  | `status` | Meaning | The post office |
  |---|---|---|
  | `sent` | The push service accepted a push for the device. | Is done with the signal. |
  | `gone` | The handle is dead: not issued to this post office, malformed, expired, or the push service no longer knows the token. | Forgets the handle. |
  | `later` | Nothing was sent: the device was woken by this post office within the window, the push service asked to wait or is failing, the gateway is busy, the post office is over its limit of pushes to tokens no push was accepted for yet, or the gateway is misconfigured at the moment (not set up for the device's platform or app, or running with another master secret than the one that made the handle). | Signals again after `retry_after`. |

For any request: 401 `unauthorized` for a bad or replayed signature or a domain without a post office (a post office signs every attempt anew, with a new nonce: a gateway may record the nonce of a request whose signature verified even when it answers it `busy` or `rate-limited`), 403 `forbidden` for a refused post office, 413 `bad-request` for a body larger than the gateway takes (the reference gateway: 4 KiB for `register`, 100 handles of the largest size for `signal`), 429 `rate-limited`, and 503 `busy`, the gateway is at capacity, with `Retry-After`. The post office then retries the whole request later. Devices never see `busy`.

**Push window.** The gateway sends at most one push to a device per post office per window (20 minutes in the reference gateway, so at most three an hour, the most Apple recommends for background pushes). Many letters become one wake-up. The window is kept per post office and device, not per device, so the answers do not tell one post office what another one did. A push that was not sent does not count.

**Dead tokens.** When APNs answers 410, `BadDeviceToken` or `DeviceTokenNotForTopic`, or FCM answers `UNREGISTERED`, `SENDER_ID_MISMATCH` or `INVALID_ARGUMENT` about the registration token, the gateway answers `gone` and remembers the token as dead, so that the other handles of that token issued before are answered `gone` without asking the push service again. A handle issued later, after the app registered the same token anew, works. Other errors (quota, server errors, configuration) are answered `later`. A gateway answers `gone` only for a handle it cannot open or a token the push service reports as dead. A handle of a platform or app the gateway is not configured for, or one whose `master_id` names another master secret, is a configuration mistake, not a dead device: it is answered `later` with a long `retry_after` (15 minutes in the reference gateway), so that fixing the configuration loses no device.

**Outages.** When a push service fails for every device of an app (network errors, server errors, refused credentials), the gateway stops calling it for a growing time and answers `later` until then, then lets one probe through. In the reference gateway that happens after 10 such failures in a row, for 30 seconds doubling up to 15 minutes, with jitter on every `later` it answers, so that the post offices it told to wait do not come back together. A temporary failure without `Retry-After` is answered `later` with at least 30 seconds. Errors that may depend on the token never count: whoever sends signals chooses the tokens, and must not be able to stop pushes for everyone else.

**Limits.** A gateway limits per registrable domain of the post office (its public suffix and one more label, so that the subdomains anyone can make with wildcard DNS count as one; names under a suffix of the private section of the Public Suffix List, which services give out to anyone, such as `github.io` or `duckdns.org`, count as that suffix, and each name there gets a part of the suffix's limits, a quarter in the reference gateway, so that one name cannot take what the others need) the handles signalled and the tokens registered per hour, the signature checks per hour and at once, the signal requests and, separately, the registrations at once, the request nonces it holds, its share of the sends at once to each push service, and the pushes to tokens that no push service has accepted a push for yet; per connecting address (per /64 for IPv6) the requests per hour and at once before authentication, the time to send the body, and the post office lookups at once; and per network the post office lookups its requests cause. IPv6 limits also apply to the wider prefixes a single provider or customer holds (in the reference gateway per /48 at four times and per /32 at sixteen times the allowance of a /64), so that addresses taken across a large block cannot multiply them. A request whose nonce the gateway holds, or that a request it is checking carries, is refused before anything else is spent on it, and the nonce of a request is recorded as soon as its signature verified, so that copies of a request, also sent at once, cost no further check. A request answered busy spends no rate, and the check of its signature is given back (in the reference gateway at most as many again as the domain's check budget, so that its checks stay bounded); a request rate-limited after its signature verified spends that check, but none of the rate that refused it. The signature checks of a registrable domain are counted only when they verify, so that requests others forge in its name cannot spend them; forgeries spend the budget of the network they come from, or of the domain of the ticket they carry. A gateway that refuses a domain refuses its subdomains too.

**Pushes to new tokens.** Anyone can make handles of made-up tokens, and pushes to invalid tokens count against the gateway at the push services. The reference gateway lets a registrable domain that is not established (see below) make 10 pushes an hour to tokens no push was accepted for yet, counting only the ones the push service refuses as invalid, so the first pushes to the real devices of a new post office pass; a domain, established or not, whose pushes to such tokens were invalid more than a fifth of the time, of at least 20 within the current and the previous hour, gets one an hour until the share drops. Tokens a push was accepted for are never held up.

**Fair shares.** The requests a gateway handles at once and its sends at once to each push service are not handed out first come, first served. When none is free, callers wait (2 seconds in the reference gateway) in a queue per registrable domain, and each freed slot goes to the next waiting domain in turn, however many requests or sends each has waiting: a busy post office gets no fewer turns than a quiet one, and many domains made for the purpose get one turn each, like everyone else. Registrable domains that are not established hold at most a part of the slots before the established ones (a quarter in the reference gateway). In the reference gateway a registrable domain is established once the gateway has known post offices under it for 7 days and the push services accepted its pushes for at least three devices on at least three days; it stores only these counts per domain, never which devices. Past that part, freed slots go to established domains first, so a post office the gateway has long served is never held up by more than one freed slot, however many new domains appear. While no established domain waits, new ones use every slot, so a new gateway, where every post office is new, runs at full capacity. The reference gateway also bounds who may wait for a request slot: per registrable domain 8 signal requests and 8 registrations, in all as many as there are slots, and of new domains a quarter of that; and for a send slot as many sends per registrable domain as its signal requests under way carry, and at least as many as it may hold, so that its own sends are never turned away for waiting, a send past that being answered `later` at once; the names under a private suffix together hold and have waiting at most a quarter of the slots plus the most a registrable domain may have waiting (192 of 256 by default), and may run all of them at once, where a registrable domain runs a quarter, so theirs are never turned away only within that bound; once the most a domain may have waiting reaches three quarters of the slots, they can take every slot. A full waiting room is shared max-min fairly: a newcomer takes the place of the newest waiter of the domain of the same standing with the most waiters, if it has at least two more than the newcomer's, and an established newcomer first that of a new domain with more waiters than its own. Signature checks are shared the same way (in the reference gateway twice as many at once as there are CPUs). Per registrable domain, the checks of requests with a valid ticket (see below) and of those without, which anyone can send in the domain's name, take separate slots and wait for the gateway's check slots apart, so that forgeries cannot take the post office's slots or its places in the queue: in the reference gateway 12 at once with a ticket, and 4 without, which wait for each other in turn per registrable domain.

**Connections.** A gateway that accepts connections itself, without a reverse proxy, bounds them before any request: the connections and TLS handshakes at once in all and per connecting network (in the reference gateway 8,192 connections and as many handshakes, so that a stalled handshake holds only its own connection and one of its network's handshake slots; per IPv4 address or IPv6 /64 64 connections and 8 handshakes, four times that per /48, sixteen times the connections per /32). Handshakes are handed out in turn per network. The work of handshakes is bounded apart, since each costs the gateway a key exchange and a signature before the client proves anything: in the reference gateway at most half as many handshakes compute at once as there are CPUs, at least one, and a handshake holds that place only while it computes, never while it waits for the client. These places go first to handshakes resuming after the certificate lookup, once each, then to the networks (IPv4 addresses or IPv6 /48s) holding connections of established post offices kept until they hold half of the places, rounded down, but at least one (so with a single place they take it whenever they wait), then to handshakes alone of their network, first come, first served, and then to the other networks in turn, so that a post office's handshake waits for a few others, not for a flood from networks that keep several going, nor for clients that send their hello a byte at a time. Connections that carried a known post office's authenticated request are kept, within a bound: in the reference gateway at most half of all connections, of which an established registrable domain may hold an equal part among the established domains holding some, from 4 to 32, and one that is not established 2, and domains that are not established a quarter in all. Under a private suffix a name that is established holds its own, and the new names of the suffix share one part. When that bound is reached, the domain holding the most gives its least recently used connection back to its network's bound, if it holds at least two more than the domain asking. The other connections, authenticated ones over that bound included, are not kept. When a network is full, its oldest connection not kept makes room; when the gateway is full, that of the network (IPv4 address or IPv6 /48) holding the most connections not kept, of those holding as many the first to hold that many, and in an IPv6 /48 that of its /64 holding the most, so that connections opened from a few networks, or from another /64 of a post office's /48, close their own, not a post office's new one; and when no network holds more than two, as when a botnet opens one connection per address, the oldest connection not kept of all, so that a new connection lasts until as many have come after it as the gateway holds connections not kept (half of all connections once the kept ones reach their bound). A new connection is never refused. Someone behind the same IPv4 address as a post office (a carrier-grade NAT, say), or in the same IPv6 /48 with a few connections spread over other /64s, can still have a new connection of the post office closed at once, before its first request is through, while others fill the gateway; the post office's kept connections survive.

**Checking before reading.** A post office signs its gateway requests with `DearPost-Body-SHA256` ([section 10.1](#101-request-signing)), so that a gateway can check the signature of a post office it knows from the headers, before it reads the body, and then reads the body within that post office's own limits. A gateway may answer an authenticated request with a ticket in `DearPost-Ticket`: an opaque value of at most 256 bytes that the post office keeps per gateway, sends back with its next requests to that gateway, and replaces whenever an answer brings a new one. A ticket tells the gateway that requests of this domain verified recently, so that it checks them before any limit of the connecting address or network: someone else on the post office's network, or behind the same address, cannot spend what the post office needs. A ticket is not a credential. Every request is still signed, and requests with a ticket whose signatures do not verify, and the lookups they cause, count against the ticket's domain; past a few of them (10, then one every minute, in the reference gateway) its tickets no longer get past the network's limits. The reference gateway makes a ticket valid for 7 days, as an HMAC of the domain and the expiry under a key derived from its master secret, so that a restart or another instance with the same secret takes it, and sends a ticket only with answers to requests that carried no valid one or one that expires within a day. A request without a ticket is checked within its network's limits, and a request of a post office the gateway does not know, or without `DearPost-Body-SHA256`, within those of its connecting address as well; its body is read before it takes any slot of its address.

**Post office keys.** Before a request is authenticated anyone can name any domain, so the lookups it needs must not stand between a gateway and the post offices it serves. A post office whose request verified is known: the gateway keeps its domain key (the reference gateway on disk, so a restart needs no lookups), checks its requests without a lookup while its descriptor is valid, and looks the descriptor up again in the background. A key used recently (30 days in the reference gateway) is never evicted to make room for a new one, and the subdomains of one registrable domain may hold only a share of the known keys (64 in the reference gateway); a post office whose key cannot be kept still works, with a lookup an hour. First-time lookups, background lookups of known post offices, and lookups after a bad signature run in separate pools, so that none of them can hold up another, and each pool takes one lookup at a time per registrable domain and per connecting address. The lookups that the requests from one network cause are limited before any global limit: in the reference gateway 60 an hour (burst 5) per IPv4 /24 and IPv6 /64, four times that per IPv6 /48 and sixteen times per /32, a lookup that finds no post office counting as 4. First-time lookups are also limited per registrable domain, whoever causes them (60 an hour, burst 10, in the reference gateway), so that a wildcard domain publishing a post office under every name cannot spend the global limit, and within all that they are limited globally. Lookups that find no post office draw on a global allowance of their own first, so that naming domains without a post office does not spend what new post offices need. Background lookups are limited in lookup time per registrable domain. Concurrent lookups of one domain share one result, a domain whose lookup failed is not looked up again for a minute, and an address whose lookups under one registrable domain keep failing gets no more lookups there for that minute.

**Key changes.** A lookup never makes the gateway forget the key it has. After a bad signature from a known post office the gateway looks its domain up again, at most once every 10 minutes and not within 10 minutes of any other lookup of it. A new key that the domain publishes is accepted besides the known one for an hour, and replaces it, and is stored, only once a request verifies with it. The replaced key stays accepted for 7 days, so that whoever controls the domain's DNS or web server for a while cannot lock the post office out. A known domain may change its key at most twice within 7 days: a further new key is refused, not accepted besides the known one, until 7 days after the first of those changes. So a gateway accepts at most two replaced keys, and a takeover soon after a real change of key cannot push out the key the post office changed to; the price is that a post office that changes its key a third time within a week waits for the new key to be accepted, while its replaced keys keep working. When one has to go all the same, it is the replaced key that verified a request least recently. A request that verifies with a replaced key makes the gateway look the domain up again, and once the domain publishes that key again, the next such request makes it current again, which is no change and always allowed, and drops at once the keys that were current after it and their changes: changes undone so do not count. That takes in a key the post office moved to after a takeover: should whoever holds the domain bring back a key of its own from before that move, the post office's new key is refused at once, while its key from before the takeover stays accepted for its 7 days. A post office that takes its own key back after a takeover may change its key again at once. So whoever holds the domain may change its key without limit as long as each change is undone; that is acceptable, since whoever holds the domain controls it anyway. The other side of that overlap: a key a post office replaced because it leaked stays accepted for up to 7 days, and whoever holds it can act as that post office at the gateway, which spends only its own limits and wakes only its own devices. A change of a known domain key is a security event ([section 5.1](#51-finding-a-post-office)): the gateway logs every one, at most once a minute per registrable domain.

The reference gateway answers a signal at once and keeps no queue: the post office holds every signal until it is answered, so a restart of the gateway loses nothing.

### 11.6. Key schedule

The reference gateway keeps two secrets on disk: the 64-byte seed of its signing key and a 32-byte master secret. Every other key is derived from the master secret, so keys rotate by themselves and all instances of a gateway that share the two files agree without coordination:

- epoch `e = floor(unix_time / 604800)`, one week;
- KEM seed of epoch `e` = `HKDF-SHA256(master, empty salt, "DearPost-v0.1:push-kem-seed" || be32(e))`, 32 bytes, with `kem_key_id = e`;
- key of a handle = `HKDF-SHA256(master, salt of the handle, "DearPost-v0.1:push-handle-key" || be32(e))`, 32 bytes.

The gateway accepts tokens sealed to the previous, current and next epoch's key, and handles made with the next epoch's key as well as older ones, so instances whose clocks differ a little around the weekly change agree. A descriptor is valid until one hour before the epoch after next begins. A new master secret makes all earlier handles useless: the gateway answers them `later`, because it cannot tell a new secret from a wrongly configured one, until the devices register again (within a week). A new signing key no longer matches the key the apps pin. A gateway therefore creates its secrets once, in an explicit step, and refuses to start when either of them is missing instead of creating a new one.

### 11.7. Platform delivery

**Apple (iOS, macOS): background notifications.**

- HTTP/2 to APNs with token authentication: an ES256 JWT with the team id as `iss` and the key id as `kid`, reused for 50 minutes (Apple refuses tokens older than an hour and tokens renewed too often).
- Headers `apns-push-type: background`, `apns-priority: 5`, `apns-topic: <app>`, `apns-expiration` seven days ahead; payload `{"aps":{"content-available":1}}`.
- Not alert notifications. An alert is shown at once, which breaks the delivery hour. Hiding it needs a notification service extension with Apple's filtering entitlement, which is granted rarely and fails open: if the extension does not finish in time, the alert is shown. An empty alert such as "you have mail" is exactly the instant notification DearPost does not send.
- The cost: iOS rations background notifications, holds them in Low Power Mode and does not deliver them to an app the user swiped away. The app therefore also fetches with Background App Refresh and whenever it is opened, and its items wait in the post office for up to 7 days.

**Android: FCM data messages.**

- FCM HTTP v1 with an OAuth 2.0 access token obtained with the service account (an RS256 JWT for the scope `https://www.googleapis.com/auth/firebase.messaging`), reused until five minutes before it expires.
- A data-only message `{"dearpost": "check"}` with `android.priority` `NORMAL`, `ttl` seven days, `collapse_key` `dearpost` and `restricted_package_name` set to the app.
- Normal, not high priority. High priority is meant for messages that show something to the user at once; Android lowers the priority of apps that use it without showing a notification. A normal message arrives at once when the device is awake and in the next maintenance window when it dozes, in time for a delivery hour. The collapse key keeps one waiting wake-up per device.

### 11.8. Post office behaviour

- A post office signals a device when it stores an item for it ([section 8.2](#82-storing-an-envelope)) and the device has a handle. Every accepted item is stored first, including one passed at once to a connected device.
- It also signals a device whose stock of one-time prekeys runs low ([section 13.5](#135-prekey-claims)).
- A device that holds an open stream gets the item through it. If the item is still not acknowledged a minute later, the connection is probably dead (a phone that fell asleep with its socket open), and the device is signalled.
- Just before signalling, the post office checks that the device still has items it has not acknowledged, or still needs prekeys. A device that fetched meanwhile is not woken.
- Waiting signals are kept in a durable outbox with at most one entry per device, written in the same transaction that stores the item, so a crash loses none. An item that arrives while a signal is in flight keeps the entry, and the device is signalled again once the window allows.
- Signals are sent in requests of at most 100 handles, grouped by gateway and by the domain that signs. `later` moves the entry to the time given. Once an entry has had three unsuccessful attempts in a row (`later` answers, failed requests, 429 or 503), every further `later` waits at least as long as a failure would, growing in the same way, so that a push service outage does not keep a post office signalling every few seconds. A failed request, 429 or 503 is retried with exponential backoff and jitter, from 15 seconds up to 30 minutes. An entry not sent within 24 hours is dropped; the items stay in the cache, and the device gets them at its next fetch.
- A post office forgets a handle when it expires, when the gateway answers `gone`, when the device registers another one or removes it, and when the device leaves the address record.
- A post office signals only through gateways its operator configured, and registers tokens only with them.

### 11.9. What a gateway sees and stores

| Data | Seen | Stored |
|---|---|---|
| Push token, platform and app of a device | At registration and at each signal | Only inside handles, which post offices hold |
| Domain of the post office that signals | Yes | Time of the last push per post office and device, under a keyed hash, in memory for one to two windows; the domain key of each post office whose request verified, and after a change of key up to two previous ones for 7 days, with the descriptor's expiry, the times of its first verified request, of its last request, of the last use of each key and of its key changes within 7 days, and per registrable domain (per name under a private suffix) how many devices and days, up to three, its pushes were accepted for, with the last day counted, bounded, on disk in the reference gateway, dropped after 90 days without a request |
| Tokens the push service no longer knows, or accepted a push for | Yes | Keyed hash and time, in memory, bounded; keyed hashes of the up to three devices that count for a registrable domain's standing, each counting for one domain only while that domain is known, in memory |
| Pushes per registrable domain to tokens no push was accepted for | Yes | How many, and how many were invalid, in the current and the previous hour, in memory, bounded |
| Addresses, senders, envelope ids, letter content | Never | Never |
| IP addresses | While connected | Never logged; connection counts and rate limits per address and network (IPv4 address and /24, IPv6 /64, /48 and /32), in memory only |
| Gateway secrets | | Signing key seed and master secret, on disk |

The keyed hashes use a random key per process that is never written down. A restart forgets everything in memory, which costs at most one extra push per device; the post office keys on disk are public keys that anyone can look up, so a gateway that cannot read them starts without them.

**Shared resources.** Anyone can connect and name any domain, and anyone with a domain can run a post office. Every resource a gateway shares therefore has a bound per consumer (connecting address or network, registrable domain) in front of any global bound, and a global bound delays only parties that are new or over their share, never post offices within their limits. Tables are capped in memory; a full table drops entries rather than refusing requests. Under a private suffix, each name gets a quarter of what the table gives a registrable domain, and all names together no more than one registrable domain: its budgets, and as many slots held and waiting together as one domain may hold and have waiting. So four names made for the purpose can take all of a suffix's limits; a post office on a domain of its own is not affected, which is why a home post office does better with one. Lookups at once are the exception: one per name, four for the suffix. The reference gateway:

| Resource | Used by | Per consumer | Global | When full |
|---|---|---|---|---|
| Connections and TLS handshakes, without a reverse proxy | Any address | 64 connections and 8 handshakes at once per address or IPv6 /64, four times that per /48, sixteen times the connections per /32; handshakes in turn per network, 10 s each | 8,192 connections and as many handshakes; half as many handshakes computing at once as CPUs, at least one, fairly per network | The oldest connection not kept goes, of the network if it is full, else of the network (IPv4 address or IPv6 /48, and in a /48 its /64) holding the most, or of all when none holds more than two; a new connection is never refused. A stalled handshake holds only its own connection and one of its network's handshake slots |
| Kept connections of post offices | Post offices whose request verified | An established registrable domain an equal part among the established domains holding some, 4 to 32; one that is not established 2 | Half of the connections; a quarter of that for domains that are not established | The domain holding the most gives back its least recently used one |
| Requests before authentication | Requests of unknown post offices, or without `DearPost-Body-SHA256` | 360,000 an hour (burst 2,000) and 16 at once per address or IPv6 /64, four and sixteen times that per /48 and /32; 5 s for the body, read before a slot is taken | 262,144 per tier tracked | That network waits; post offices with a ticket are checked first |
| Signature checks | Any address naming a domain, with a nonce the gateway does not hold | With a ticket: 10 failures, then 60 an hour, per registrable domain of the ticket; without one, the network's lookup budget, 1 per failure, paid before the check and given back when it verifies. In every case 720,000 checks an hour (burst 24,000) per registrable domain, spent only by checks that verify, and at once 12 with a ticket and, apart from them, 4 without | Twice the CPUs at once, in turn per registrable domain, established ones first; 100,000 domains tracked | `rate-limited` for that network, or `busy` for that domain |
| First-time lookups | Any address naming any domain | 1 at once per address and per registrable domain; 60 an hour (burst 5) per IPv4 /24 or IPv6 /64, 240 per /48, 960 per /32, failures count 4; 60 an hour (burst 10) per registrable domain | 24 at once; 3,600 an hour (burst 60), failures first from an allowance of their own of the same size | New post offices wait; known ones use other pools |
| Lookups after a bad signature | Any address naming a known domain | 1 at once per address and per registrable domain; the network budget; once per known domain every 10 minutes | 8 at once | A post office whose key changed waits; its old key still works |
| Background lookups of known post offices | Known post offices, started by the gateway | 1 at once and 60 s of lookup time an hour per registrable domain | 64 at once; 1,024 waiting up to 30 s | Refreshes wait; requests use the key the gateway has |
| Looked-up keys no request verified yet | Any address naming a domain with a descriptor | The network budget | 4,096, an hour each | The oldest goes; that post office is looked up once more |
| Known keys | Post offices whose request verified | 64 per registrable domain | 20,000; a key used within 30 days is never evicted | A new post office is looked up once an hour |
| Bodies of known post offices | Post offices whose signature verified from the headers | Within the checks at once per registrable domain (12 with a ticket, 4 without), 5 s each | — | `busy` for that post office |
| Request slots | Post offices | 8 signal and 4 registration requests at once per registrable domain, up to 8 of each waiting | 512, in turn per registrable domain; past 128 held by domains that are not established, established ones first; 512 waiting, 128 of them new, shared max-min fairly; 2 s wait | `busy`, retried |
| Signals and registrations | Post offices | 1,000,000 handles and 200,000 registrations an hour per registrable domain | 100,000 domains tracked | That domain waits |
| Replay nonces | Post offices | A quota per registrable domain from its rate limits, at most a quarter of the cache | 1,048,576 over two 20-minute generations | The older generation goes early; the clock window still applies |
| Sends to a push service | Post offices | A quarter of the slots per registrable domain; waiting, as many as its requests under way carry, at least a quarter | 256, in turn per registrable domain; past 64 held by domains that are not established, established ones first; 2 s wait | `later` |
| Pushes to tokens never accepted | Post offices, with handles of any token | 10 invalid ones an hour per registrable domain that is not established; one an hour for any domain with more than a fifth invalid | 1,048,576 accepted tokens remembered; 100,000 domains counted | `later`; tokens a push was accepted for are not affected |
| Push service quotas | Post offices, through the sends | One push per device and post office per window; the signal rate and send share | The sends at once: about 100,000 to 300,000 calls a minute at usual latencies, below FCM's default project quota | `later` with the push service's wait; never an outage, since it may be about one device |
| Push windows, dead tokens | Post offices | One window per post office and device | 1,048,576 each | One extra push, or one more call to the push service |
| Circuit breaker per app | Failures of the push service that hold for every device | — | — | `later` for that app until a probe succeeds |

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

[Section 9.1](#91-registration) makes every new address cost a real device with the genuine app and an Apple or Google account, and caps addresses per account and, optionally, per device. On top of that:

- Challenge, registration and rebind requests are limited per network: IPv4 per address, IPv6 per /64, since one person easily holds a whole /64. Registration and rebinds are also limited per IPv4 /24 and IPv6 /48, and a /48 from which many /64s ask at once counts as one network, so a site cannot spread its requests over its /64s. Nothing is grouped wider than a /24 or a /48, so an attacker cannot lock out a whole provider. Rebinds have a budget of their own, so a flood of registrations from the same /24 or /48 cannot keep someone who lost everything from their address. Challenges are limited per address or /64 only. A post office behind a reverse proxy believes `X-Forwarded-For` only from proxies it trusts. The limit applies before anything else.
- Before a request is attested, registration tells only whether a public rule refuses the name (`name-reserved`). Whether a name is issued or kept privately is told only to an attested request, in one answer for both, and each account is refused only a few names a day ([section 9.1](#91-registration)). So registration is no way to list addresses, nor the names a post office keeps for people. A post office whose registration needs no account has nothing to count those refusals by, so it MUST NOT keep names for people privately (the DearPost post office refuses to start with them).
- The networks are kept in memory, in bounded tables. A full table never turns a new network away: the new one takes the place of an idle one.
- The post office checks the public name rules, grants and used challenges before it calls Apple or Google, so refused requests cost nothing outside. Device counts are written only for created addresses.
- A rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)) needs the registration account, waits 7 days, alerts the old devices at once and cannot be asked again for 7 days after a cancel.

### 13.2. First letters

A letter to someone who has not accepted the sender, and an address lookup, spend the sender's **first-contact budget**. The budget is generous for a person, grows as recipients accept the sender, and shrinks when they decline or report. Letters to existing contacts never spend it.

The recipient's post office keeps a separate budget per sending domain. A domain it has never seen starts with a small budget that grows with age and acceptance.

Letters from strangers are shown in Requests as text only. Photos from a sender are shown only after the recipient accepts them.

### 13.3. Reports

A report is a signed signal "this address sends unwanted letters", without content. The sender's post office reduces the budget of that address and of other addresses registered with the same account.

### 13.4. Cache fairness

- Each sender address may occupy at most a fair share of the cache, and so may each other post office's domain together. Above its share, that sender gets 503 `cache-full` while others continue ([section 8.3](#83-bounded-cache-and-backpressure)).
- The shares are set by each post office. The reference post office allows one sender address 1/20 of the cache and one other domain 1/4, but never less than one envelope of the maximum size ([section 7.4](#74-maximum-size)), so a single letter always fits into an empty share. Senders on the post office's own domains have only the per-address share.
- The share of another post office is that of its registrable domain: its public suffix and one label more (`mail.example.com` and `example.com` share one). Subdomains, which cost nothing, do not multiply it.
- All other post offices together may hold at most a part of the cache (the reference post office: 3/4), so the post office's own senders always have room.
- A share is a rolling 7-day charge. An upload counts toward it from the moment it reserves its room. An accepted envelope counts from acceptance until its own expiry 7 days later, whether it is picked up, dropped because the recipient blocks the sender, or still waiting; a retry of it counts nothing more ([section 8.2](#82-storing-an-envelope)). So no answer shows whether or when a recipient picked a letter up or blocks the sender ([section 8.2](#82-storing-an-envelope)). A share bounds what one sender or one domain may send in any 7 days, not only what it has waiting. The reference post office sums the charges per party and per hour in which they end, under a keyed hash of the sender address or domain, never with an envelope id or a recipient; a charge ends at the first full hour at or after its envelope's expiry. It charges a sender of another post office to one of 64 buckets of that post office's registrable domain, chosen by a keyed hash of the sender address, and gives each bucket the share of one sender, so a post office that names a new sender for every envelope does not add rows. The cost: senders of one post office in one bucket share one sender's share, and a sender that fills it holds back the others in its bucket (about 1/64 of that post office's senders) until its charges end, within the share of their domain. So that many new domains do not add rows either, it charges the buckets, domains and return notices of other post offices under their own names only up to a bound per class set by the size of the cache, from a party's first charge until its last one ends; a party past the bound is charged to one of 64 overflow groups of its class, chosen by a keyed hash of its name, and shares that group's share until a place frees ([section 8.3](#83-bounded-cache-and-backpressure)).
- The limits for the whole cache and for all other post offices together count what the cache holds, so the cache never needs room for a week of traffic. Space that envelopes leave counts as free again only at the next full hour of the post office's clock, and while such a limit is full, every refusal names that hour ([section 8.3](#83-bounded-cache-and-backpressure)). Between two full hours these limits change only with what arrives.
- What remains: several senders together (several addresses or domains) can keep the whole cache, or the part for other post offices, exactly full. On a post office with little other traffic they then see at each full hour whether anything left during the hour before, and if they know that only one recipient had letters waiting, they learn to the hour when that recipient picked up, or that it blocks them. One sender or one domain alone cannot do this, since its share is smaller than these limits; a larger cache makes it costlier ([section 14](#14-what-a-post-office-sees-and-stores)).
- A post office does not know the recipient's contacts ([section 14](#14-what-a-post-office-sees-and-stores)), so it cannot give them priority. Shares per sender keep a flood from one sender or one domain from crowding out everyone else.

### 13.5. Prekey claims

Prekeys are handed out only to authenticated devices and post offices. A requester that claims prekeys without delivering an envelope gets increasing delays. When a device's stock runs low, its post office wakes it to refill: through its stream if it is connected, otherwise with a push signal ([section 11.8](#118-post-office-behaviour)).

## 14. What a post office sees and stores

| Data | Seen | Stored |
|---|---|---|
| Letter content, photos, subject | Never | Never |
| Sender address of an envelope | Yes | Until the envelope is delivered or expires |
| Charges of the shares: per own sender address, per bucket of another post office's senders, per sender domain or other post office, under a keyed hash, the bytes accepted, summed per hour | Yes | Until the envelopes' 7 days have passed (to the full hour), whether they were picked up or not. Never with an envelope id or a recipient ([section 13.4](#134-cache-fairness)) |
| Repeat tags: per envelope accepted or passed on, a keyed hash of its sender and the SHA-256 of the envelope; per return notice taken from another post office, a keyed hash of that post office's domain and the notice; each with the party it counts against (a keyed hash of the sender or domain) and the hour its charges end; per party, the number of its tags | Yes | Until the charges end, whether the envelope or notice was picked up or not; nothing else, never an address or an envelope id ([section 8.2](#82-storing-an-envelope)). Bounded per party and per class ([section 8.3](#83-bounded-cache-and-backpressure)); above a bound the flooding party's oldest go first |
| Finished uploads: a keyed hash of the sender and the `upload_id`, and when it is forgotten | Yes | 24 hours after the upload was opened, so a device that lost the answer learns its upload is done ([section 9.5](#95-send-an-envelope)) |
| The key of these keyed hashes | No | In a file of its own next to the database, never in it, left out of backups. Losing it only empties the shares and forgets repeats and finished uploads |
| Recipient address, envelope size, time | Yes | Until the envelope is delivered or expires |
| Envelopes (already end-to-end encrypted) | Yes | In the cache until delivered or expired ([section 8.3](#83-bounded-cache-and-backpressure)) |
| Return notices (envelope id, reason, sender address) | Yes | Until the sender's devices take them, or for 7 days while they are sent to the sender's post office |
| Aggregate counters for operations (envelopes accepted and refused, cache use) | Yes | As the operator keeps metrics; never per address or per IP |
| Public keys and address records | Yes | Yes |
| One-time prekeys | Yes | Until handed out or replaced |
| Per device: `next_prekey_id` and the SHA-256 of its last stock replace | Yes | While the device is in the address record |
| Keyed hash of the registration account and the number of addresses issued to it | Yes | Yes |
| Which address was registered with which account hash | Yes | Yes, for rebinding ([section 6.7](#67-losing-everything-and-rebinding-an-address)) |
| App Attest public keys and counters | Yes | Until unused for 2 years |
| Registration challenges | Yes | Until they expire |
| Hashes of all issued addresses and their skeletons | Yes | Permanently, to prevent reuse |
| Hosted domains, their owners and DNS check results | Yes | While hosted |
| Hashes of grants for hosted domains | Yes | Until used or expired |
| Keyed hashes of the operator's grants of kept names: the address and the code | Yes | Until used or expired |
| Number of names refused to each account hash | Yes | For a day |
| Closed addresses on hosted domains | Yes | While closed |
| Move pointers of closed addresses | Yes | While closed, at most 90 days after the closure |
| Hashes of blocked senders | Yes | Until the user unblocks |
| Opaque push handles, with their gateway and expiry | Yes | Until replaced, removed, reported `gone` or expired (at most 30 days) |
| Waiting push signals (device, due time, attempts) | Yes | Until sent, at most 24 hours |
| Key transparency tree and roots | Yes | Yes, bounded ([section 16.10](#1610-storage)) |
| Previous versions of address records | Yes | 30 days |
| IP addresses | While connected | Never logged or written to disk. In memory only: while requests run, the post office counts the requests it cannot authenticate before their body, the connections, uploads and unauthenticated bytes in flight per network (an IPv4 address or /24, an IPv6 /64 or /48) and forgets the network when they end. For registration it counts recent registrations per network (an IPv4 address and /24, an IPv6 /64 and /48) and forgets a network once its allowance is full again (the reference post office: within 30 minutes) |
| Read status, delivery time, presence | Not part of the protocol | Never |
| Sent letters, contacts, delivery schedule | Never | Never |

A post office's answers to senders show nothing about recipients' devices, with two residual signals. First, several senders together that keep the whole cache, or the part for other post offices, exactly full on a post office with little other traffic can learn at each full hour whether envelopes left during the hour before, and so, to the hour, when a recipient they alone wrote to picked up, or that it blocks them ([section 13.4](#134-cache-fairness)). A post office MUST NOT make this signal finer than a full hour. A large cache makes it costly: the group must fill it, with at least three registrable domains for the part for other post offices. Second, a requester that claims a device's one-time prekeys faster than they last gets the device's signed fallback prekey once they are spent, and one-time prekeys again once the device has connected and refilled them ([section 13.5](#135-prekey-claims)), so it learns when the device was online last. Claims are limited per requester, which bounds how often it can look; the signal is the price of forward secrecy with one-time prekeys.

Post offices MUST NOT include the cache in backups. The reference post office seals each cached envelope once more with a random key of its own, kept in its database and deleted with the envelope. The database overwrites deleted rows, and its write-ahead log, which holds recent changes, is emptied about once a minute. So once an envelope has left, the post office's files no longer hold its key, and the storage it took cannot be read back; a copy of the cache file without the database cannot be read either. Flash drives may keep old copies of rewritten blocks out of reach of the file system; full-disk encryption covers those.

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
  `version` is the address record's version ([section 6.4](#64-address-record)). It starts at 1 and increases by one on every change. A deleted address keeps its leaf as a tombstone record with a higher version, because addresses are never reused. The closure of an address on a hosted domain ([section 5.3](#53-domains-hosted-for-their-owners)), and its reopening, MUST be recorded in the log as a change of its leaf, so the owner's devices and its contacts can see it.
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
