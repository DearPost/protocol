# DearPost Protocol

**Version:** 0.1 (draft)
**Status:** Work in progress. Breaking changes are expected until 1.0.

DearPost is an open protocol for calm, end-to-end encrypted letters between people. Anyone can run a post office on their own domain. Post offices exchange sealed envelopes over HTTPS. Only the recipient's devices can open them.

Synchronisation between a person's own devices, in which post offices take no part, is specified in [SYNC.md](SYNC.md).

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
2. **No signals about the recipient.** The protocol has no read receipts, no delivery receipts, no presence and no typing indicators. A sender learns only that a letter came back undelivered, usually after 7 days.
3. **The server forgets.** A post office relays sealed envelopes and deletes them as soon as they are picked up. It keeps no archive, no sent mail, no contacts and no IP logs.
4. **The server cannot read.** Letters are end-to-end encrypted with post-quantum hybrid cryptography. A fully compromised post office cannot read letters. It cannot silently impersonate a user either: every key it hands out is in a public log that the owner's own devices check every day ([section 16](#16-key-transparency)), and from the second letter on a changed key raises a warning ([section 7.3](#73-opening)). An invitation link, a QR code or a compared safety code proves the key before the first letter.
5. **Forward secrecy.** A letter is sealed to a one-time prekey of each device of the recipient, which the device deletes after opening it: a device key stolen later opens no old letter. When these have run out, or the limits of [section 13.5](#135-prekey-claims) keep those left for others, a letter is sealed to the device's last-resort prekey. The device replaces that prekey every week and deletes its private part 16 days after that ([section 6.3](#63-prekeys)): until then whoever gets the private part can open the letter.
6. **The user owns their identity.** An identity is a key on the user's devices. An address only says where to deliver. A user can change the address, also to another post office, and keep their contacts.
7. **Bounded servers.** Letters never pile up at a post office: its envelope cache has a fixed size that does not grow with the number of users or undelivered letters, and what it keeps for each address and device is small and bounded.
8. **Federation without permission.** Anyone can run a post office. Any post office can exchange letters with any other.

## 2. Terminology

| Term | Meaning |
|---|---|
| Post office | A server that hosts addresses on one or more domains and relays envelopes. |
| Address | `local@domain`, in the same form as an email address. |
| Identity key | A long-term signing key pair that represents a person. The private part never leaves the user's devices and their platform keychain. |
| Device | One installation of a client on one phone or computer. Each device has its own keys. |
| Device certificate | A device's public keys signed by the identity key. |
| Prekey | A KEM public key published in advance by a device, used to seal letters to it. |
| One-time prekey | A prekey that the post office hands out once and then deletes. |
| Last-resort prekey | A prekey that the post office hands out, as often as needed, when it has no one-time prekey for a claim: none is left, or the limits of [section 13.5](#135-prekey-claims) keep those left for others. Old email always uses it. Replaced at least weekly. |
| Letter | The plaintext a person writes: body text and optional photos. |
| Envelope | A sealed letter plus the routing data a post office needs. |
| Cache | The fixed-size storage where a post office holds every envelope it accepted until the recipient's devices pick it up or it expires. |
| Return | A notice to the sender that an envelope was not picked up within 7 days. |
| Acceptance | A post office's statement that one address wrote to another, issued with every letter and checked only by the post office that issued it. |
| First letter | An envelope without a valid acceptance stating that its recipient wrote to its sender: the start of a conversation the recipient has not accepted. |
| Report tag | An opaque tag on a delivered letter that lets the recipient report it to their post office. |
| Old email | Ordinary SMTP email. In the user interface this is called "Old Email". |
| Push gateway | A server run by the publisher of an app that wakes the app's devices through Apple and Google push services on behalf of any post office. |
| Push handle | An opaque string, issued by a push gateway, that lets one post office wake one device without knowing its push token. |
| Front mail server | An ordinary mail server that receives SMTP for a domain and passes old email for DearPost addresses to the post office. |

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

All protocol objects are encoded as deterministic CBOR ([RFC 8949, section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1)): every head in its shortest form, every length definite, text strings in UTF-8, and the keys of a map in the bytewise order of their encodings, each once. Objects use only unsigned and negative integers, byte strings, text strings, arrays, maps, `false`, `true` and `null`: no tags, no floating-point numbers and no other simple values, in fields of later versions too.

**Limits.** Decoding costs a reader little, whatever comes in, because an object keeps within these limits, in fields the reader does not know too. A reader refuses one over a limit as malformed, before it builds anything from it. A writer never makes one: except for rebinds, nothing this version can say comes near a limit.

| Counted | At most | Largest in this version |
|---|---|---|
| Elements of one array | 65,536 | 16,384: `changes` of a `kt-update` |
| Pairs of one map | 4,096 | 15: the office descriptor |
| Arrays and maps inside each other, the outermost counted | 32 | 11: a history with a record of 2 rebinds |
| Records inside a record, through `rebind.previous` | 2 | 2 ([section 6.7](#67-losing-everything-and-rebinding-an-address)) |
| Elements of a list of device certificates or prekeys | 1 for each full 1,024 bytes of the encoded elements | 1 for about 4,700 bytes: each holds a public key |
| Elements of `heads` in the heads of a log ([section 16.10](#1610-gossip-in-letters)) | 1 for each full 96 bytes of the encoded elements | 1 for 166 bytes: each holds three hashes |

- The last two rows bound no list by its length. They refuse one whose elements cannot be what they claim to be: a list of one-byte elements would otherwise cost a reader thousands of times its size.
- All together, decoding takes memory and time in proportion to the size of the object. The reference library allocates at most 192 bytes for each byte of it, over all passes, and 64 KiB; a reader that builds a tree of all items first counts them against such a budget while it reads, or stops at 100,000 items of a letter or an old email: the largest letter that a person can write has about half as many.
- A refusal is final: the same bytes are refused every time. A post office answers a request that breaks a limit with `400 bad-request`, and `502 office-down` when the answer of another post office breaks one; the reference post office counts both, so that its operator learns of a limit that became too small.
- A later version that needs more raises the limit in readers first: older ones refuse such an object, whatever its `v` says.
- The objects that a person's own devices exchange have limits of their own ([SYNC.md section 8.1](SYNC.md#81-state-and-items)): a map there may have more pairs.

Signatures are computed over the encoding of the object with its `sig` field removed, prefixed with a domain separation string:

```
signed_bytes = "DearPost-v0.1:" || object_type || 0x00 || cbor(object without "sig")
```

`object_type` is the ASCII name of the object, for example `device-certificate` or `signed-letter`. CBOR is chosen over JSON because post-quantum keys and signatures are large and must be signed byte for byte.

A map key names a field exactly as written in this document, case included: a key that differs from a field name only in case is a field the reader does not know.

A writer leaves out an optional field that has no value. A reader takes an optional field that is present with an empty string, an empty array, 0 or `false` as absent, except where this document says otherwise, as for `format` and `earlier` in a letter ([section 7.1](#71-letter-plaintext)) and for the meta of an envelope.

**Fields a reader does not know.** A later version may add optional fields to any object, at any depth; what a reader must understand to act safely comes with a new `"v"` or, in a letter, a new `type` instead ([section 17](#17-versioning-and-conformance)). So a reader of a signed object, or of one whose hash something signs (the record hash of [section 16.3](#163-leaves-and-history), the chain of [section 16.5](#165-epochs-and-heads)):

- refuses it if its bytes break the rules of encoding above anywhere, fields it does not know included, before it reads anything from it;
- verifies the signature, and computes the hash, over the object **as received**: `cbor(object without "sig")` is the received bytes with the entry `sig` taken out and the count of the map one less, every other entry byte for byte as it came. A reader never verifies or hashes an encoding of what it decoded: that encoding would leave out the fields it does not know, and the signature would fail, or a hash differ from everyone else's;
- keeps the object as received wherever it keeps it, passes it on or encodes it inside another object, so that the next reader can verify it too;
- otherwise ignores the fields it does not know: it neither shows them nor acts on them.

A signer signs the encoding of what it knows. Whoever changes an object signs it again and with it drops the fields it does not know; nobody but the signer can change a signed object anyway. Section 17 lists, object by object, who keeps what as received.

Objects in this document are shown in CDDL-like notation. A field marked `?`, or whose comment says that it is optional or when it is present, is optional. Field names are encoded as text strings in v0.1. Integer keys MAY replace them in a later version to save space.

## 4. Addresses

### 4.1. Syntax

```
address = local "@" domain
local   = 3 to 32 characters of [a-z0-9._-]
```

- The local part starts and ends with a letter or digit and has no two dots in a row.
- Addresses are case-insensitive. Clients and post offices MUST lowercase them before comparing, signing or hashing. This **normal form** changes only the ASCII letters A to Z: a character of another script whose lower case is an ASCII letter, such as the Kelvin sign U+212A, makes the address invalid. An address inside a signed object or an envelope is in its normal form already, and a reader refuses any other.
- Only ASCII is allowed in the local part, so visually identical addresses cannot exist.
- The domain is an ordinary DNS name. Internationalised domains are used in their A-label (`xn--`) form. Its last label is not a number, so an IP address is no domain.

### 4.2. Reserved names

A post office MUST reserve on every domain it serves the names required for mail operations by RFC 2142 and RFC 5321: `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `noc`. `postmaster` and `abuse` MUST reach a human who operates the post office.

On its own domains a post office SHOULD also reserve:

- names it uses for its own service, such as `admin`, `support`, `noreply` and `mailer-daemon`, and every service name if it states a `service_address` ([section 5.4](#54-service-addresses));
- names people type in tests and examples, such as `test`, `demo`, `example` and `user`, with digits around them too (`test1`, `demo-2024`): letters sent to such an address would go to whoever held it;
- its own name and the names of its project, together with names that contain them or are made to look like them (`dear-p0st`, `anna.dearpost`, `deaarpost`, `dearpots`, `clearpost`): after folding (below), one doubled letter, one swap of two adjacent letters, or `vv` and `cl` read as `w` and `d`, anywhere in the name. Other one-letter changes make ordinary words (`fruit`, `nearpost`, `wroteme`) and are not reserved;
- addresses that already exist as ordinary mailboxes on a mail server in front of it ([section 12](#12-old-email));
- a short list of slurs.

On a domain hosted for its owner ([section 5.3](#53-domains-hosted-for-their-owners)) service names belong to the owner; mail operation names and slurs stay reserved.

Reserved names are compared after folding look-alike characters: `.`, `-` and `_` are ignored, and `0`, `1`, `i`, `3`, `4`, `5`, `7` and `rn` count as `o`, `l`, `l`, `e`, `a`, `s`, `t` and `m`. So `p0stmaster` and `no_reply` are reserved too.

Mail operation, service, test and project names and slurs are public rules: anyone can read them in a post office's code, and a name they reserve is answered with `409 name-reserved` at any step of a registration.

Other names a post office keeps, such as the mailboxes on a mail server in front of it or names its operator holds for people, are private. A post office answers them only to a request that is signed in and attested, exactly as it answers an issued name (`409 name-taken`: the same status, body and headers, after the same work).

The answer does not tell a kept name from an issued one, but a lookup does ([section 9.3](#93-look-up-an-address)): an issued address is found, a kept name is not. So whoever has the genuine app and an account can learn of one name at a time whether it is kept. What protects the list of kept names is the cost of each such answer: a request attested by the app on a real device, an Apple or Google account, and the few refused names each account gets a day ([section 9.1](#91-registration)). The operator lets the person a name is kept for register it with a one-time grant ([section 9.1](#91-registration)).

### 4.3. No reuse

An address that has ever been issued MUST NOT be issued to another identity, even after it is deleted. A post office keeps a permanent set of `SHA-256(address)` values for this purpose. Rebinding an address to a new identity key of the same owner follows [section 6.7](#67-losing-everything-and-rebinding-an-address).

Names that look alike MUST NOT belong to different people either. The **skeleton** of a local part drops `.`, `-` and `_` and replaces `0` with `o`, `1` with `l` and `rn` with `m`. A post office issues at most one name per skeleton on a domain and keeps a permanent set of `SHA-256(skeleton "@" domain)` values. A name whose skeleton is taken is answered with `409 name-taken`, so `anna.k`, `anna_k` and `annak` cannot belong to different people.

## 5. Discovery

### 5.1. Finding a post office

To find the post office for `domain`, a client or post office:

1. Looks up the DNS SRV record `_dearpost._tcp.<domain>.`, a rooted name, so that no search domain of the resolver is tried. If it exists, the post office is at `https://<target>:<port>`; a record whose target is `.` means there is no post office ([RFC 2782](https://www.rfc-editor.org/rfc/rfc2782)).
2. If the DNS answers that there is no such record (NXDOMAIN, or an answer without SRV records), fetches `https://<domain>/.well-known/dearpost`.
3. Any other failure of the SRV lookup (SERVFAIL, a refusal, no answer in time) is no answer of the domain: the post office cannot be found now, as when it is down. The client or post office MUST NOT fetch `https://<domain>` in its place, which may be an ordinary web site, and MUST NOT conclude that there is no post office.

The request carries the domain as a query parameter, `/.well-known/dearpost?domain=<domain>`, because one post office can serve many domains from one host. The answer MUST have `Content-Type: application/cbor`.

At the domain's own host (step 2), an HTTP 404 or 410, a name that does not resolve (NXDOMAIN, or no address), a refused connection, another 4xx status, a redirect or a page of another type means there is no post office. The descriptor is served at the URL itself: a post office and a push gateway do not follow redirects. At the target of an SRV record, which says the domain has a post office, any failure means the post office is down. A timeout, a 5xx answer or a failed DNS lookup other than a missing name means the post office exists but is down; a client MUST NOT then treat the address as ordinary email ([section 5.2](#52-is-this-address-secure)).

The result is a signed **office descriptor**:

```
office-descriptor = {
  "v": "0.1",
  "domain": tstr,                 ; the domain being served
  "api": tstr,                    ; where the post office API is: https://host[:port], the host in ASCII (xn--...)
  "domain_key": hybrid-public-key,; signs federation requests (10.1)
  "push_gateway": tstr,           ; optional, informative: a push gateway this office signals through (section 11)
  "kt": true,                     ; every post office runs key transparency (section 16)
  "kt_log": tstr,                 ; the log holding this domain's addresses (16.2)
  ? "kt_generation": uint,        ; the log's current generation, absent for 0 (16.12)
  ? "kt_start": uint,             ; Unix time of the head of epoch 0 of that generation; required above generation 0
  ? "registration": "attested" / "open" / "closed", ; how the post office registers new addresses (section 9.1)
  ? "service_address": tstr,      ; the address that answers for the post office's service addresses (5.4)
  ? "key_change": key-change,     ; after a change of the domain key: the previous key vouches for this one
  "vrf_key": bstr .size 32,       ; the log's VRF public key (16.2)
  "valid_until": uint,            ; Unix time
  "sig": hybrid-signature         ; by domain_key
}

key-change = {
  "previous": hybrid-public-key,  ; the domain key before this one
  "sig": hybrid-signature         ; object type "domain-key-change", by the previous key, over { "domain_key": the new key }
}
```

`api` is an origin, `https://host[:port]`, without path, query, fragment or user info, because requests are signed over their path ([section 9.2](#92-authentication)) and because a descriptor chooses only a host, never what others ask of it. A post office does not use a descriptor whose `api` is anything else, whatever its signature. Plain `http` is only for tests on one computer and for test networks whose operators name each other's post offices in their configuration.

**Only public addresses.** Any domain can name any host in its DNS and in its descriptor, so a post office or push gateway connects for discovery and to the API of another post office only at public unicast addresses, checked on the address it connects to, after the name was resolved: never at loopback, private, link-local, shared, reserved or multicast addresses. At the domain's own host such an address counts as a refused connection, at the target of an SRV record as a post office that is down. Post offices that the operator names in the configuration, for a private network, are exempt.

`registration` tells an app how the post office registers new addresses ([section 9.1](#91-registration)), so that the app asks for Sign in with Apple or Google only where registration needs it: `attested` needs it, `open` does not, and `closed` registers a new address only with the operator's grant of it. A post office MUST state it. An app treats a descriptor without it, or with a value it does not know, as `attested`. Whether the registration endpoints answer tells nothing: an open post office serves challenges too, and a closed one serves them for rebinds.

Every post office runs key transparency ([section 16](#16-key-transparency)), and its descriptors carry `"kt": true` with its log. A client treats a descriptor without it, or with `"kt": false`, as a post office it does not support: answers about its addresses fail the checks of [section 16.7](#167-proofs-for-senders), so letters to them wait and are never sent, and the addresses are never taken for ordinary email.

Later versions may add fields to the descriptor, optional and covered by the signature. A client verifies the signature over the descriptor as it received it, fields it does not know included, and otherwise ignores those fields ([section 3.2](#32-encoding)), so a post office can add one without breaking older clients.

When the SRV target belongs to another organisation (a domain hosted by someone else's post office), the domain owner proves ownership to that post office with a DNS TXT record `_dearpost-owner.<domain>` ([section 5.3](#53-domains-hosted-for-their-owners)).

**The domain key is remembered.** Clients, post offices and witnesses remember the domain key of a domain on first contact (trust on first use), by its fingerprint `SHA-256(cbor(domain_key))`. A descriptor with another key is a change of domain key, which a post office makes when its key may have leaked or was lost, and which whoever takes over the domain's DNS or web server can try to make. The new key counts **at once** if

- the remembered key signed it: `key_change.previous` is the remembered key and its signature over the new key verifies. An operator who still has the old key changes it without anyone noticing. `key_change` names no domain, so one statement serves every domain of the post office. It carries one change; whoever missed an earlier one waits as below. The post office keeps it in its descriptors for at least a year;
- or the [directory](#15-post-office-directory) lists its fingerprint: the newest directory the client verified, also when it no longer counts as the newest ([section 15.3](#153-serving-fetching-and-keeping)). For a domain in the directory nothing else but a signature of the listed key counts for a client, however long the domain shows another one. Post offices and witnesses do not go by the directory: for them a listed domain is like any other (below);
- or, at a post office, its operator accepts it.

Otherwise the new key **waits**: it counts once the domain has shown the same new key for 72 hours. Every look at the descriptor in that time MUST find that key, and no two looks in a row may be more than 48 hours apart. A look that finds the remembered key ends the wait, and one that finds a third key starts it again. So whoever holds the domain's DNS for a day changes nothing, and a post office that lost its key is back after three days without work for anyone else.

While a key waits, nothing is lost and nothing is sent back. A post office:

- answers requests signed with the waiting key with 503 `office-down` and `Retry-After`, so the letters and returns behind them wait where they are and are sent again ([section 8.3](#83-bounded-cache-and-backpressure)); it hands nothing to that domain either, and answers its own devices 502 `office-down`, as for any failure of the other post office ([section 9.2](#92-authentication));
- still relays its devices' lookups and prekey claims there: a client sees the new key in the answer, whose proof it checks by its own memory, so that its 72 hours run at the same time. Such a request starts the post office's own 72 hours too, so that a letter the client sends after its own is not held for another three days;
- looks at the descriptor again by itself at least every 24 hours, about every 6 hours at the reference post office, whether or not anyone writes;
- bounds the domains whose keys wait, in all and per registrable domain (at the reference post office 4096 and 16), and forgets a wait that has not been looked at for 48 hours.

**Why post offices and witnesses do not follow the directory.** A listed post office that lost its key would be cut off from every other one until each of them had a newer directory, and letters to it would come back after 7 days. With the 72 hours it is back without anyone's work. Little is lost by it, because clients hold a listed post office to the listed key themselves. Whoever holds the domain's DNS for 72 hours can then exchange requests with other post offices in its name, but no client seals a letter to a key they show: its proof fails under the listed key. Nor does a witness that cosigns heads under the new key help them, since the head itself must carry the signature of the listed one. An operator who wants to be sure sooner, or to ask first, compares the fingerprint with the other operator. A post office that confirms the directory ([section 15.6](#156-confirmations)) holds it only for that.

A client treats such a post office like one that is down and looks again at the next attempt. A request signed with the remembered key while the domain shows another one is refused like any request whose key the descriptor does not carry ([section 10.1](#101-request-signing)).

A change of the domain key says nothing about the people behind the addresses. Their records are signed with their own identity keys, which clients remember apart from it, and what a change means for the log of key transparency is in [section 16.12](#1612-generations-endpoints-and-errors). Push gateways have a rule of their own ([section 11.5](#115-gateway-api)), because a signal lost for three days is gone while a letter is not.

### 5.2. Is this address secure?

After finding a post office, the client asks it about the specific address ([section 9.3](#93-look-up-an-address)). A domain can host DearPost addresses and ordinary email addresses side by side:

| Result | Meaning | User interface |
|---|---|---|
| Post office found, address exists | Send a sealed envelope. | Green closed lock, "Send" |
| Post office found, address does not exist, but it is a service address of that post office ([section 5.4](#54-service-addresses)) | Send a sealed envelope to the address that answers for it. | Green closed lock, "Send", with a note that the letter goes to the operator of the post office |
| Post office found, address does not exist | The address is ordinary email. | Red open lock, "Open in Mail" |
| No post office, MX record exists | Ordinary email. | Red open lock, "Open in Mail" |
| No post office, and the DNS says that the domain has no MX record or takes no mail ([RFC 7505](https://www.rfc-editor.org/rfc/rfc7505)) | Most likely a typo: nothing arrives there. | Says so; nothing can be sent |
| No post office, and the lookup of the MX record failed | Unknown. | Wait and retry |
| Post office found but not responding, or the SRV lookup failed ([section 5.1](#51-finding-a-post-office)) | Network error. MUST NOT be treated as ordinary email. | Wait and retry |
| Post office found, but its answer lacks a valid key transparency proof ([section 16.7](#167-proofs-for-senders)) | Not trusted, neither as a record nor as an address that does not exist. MUST NOT be treated as ordinary email. | Wait and retry |
| Post office found, the person moved (`410 address-moved`, [section 6.8](#68-changing-the-address)) | Follow the pointer and check the new address. | The new address, with its own lock; a contact is updated |
| Post office found, address closed (`410 address-closed`: [section 5.3](#53-domains-hosted-for-their-owners), or left or deleted, sections [6.8](#68-changing-the-address) and [6.9](#69-deleting-the-address)) | The address is closed. MUST NOT be treated as ordinary email. Not final: the client asks again at the next send. | Contact shown as closed; "Open in Mail" only behind the warning below; a verified move pointer ([section 6.8](#68-changing-the-address)) leads to the new address |

A client that knows a domain to have a post office, because it verified an answer from it ([section 16.7](#167-proofs-for-senders)) or the directory lists it ([section 15](#15-post-office-directory)), MUST treat the answer `no-post-office` about it like a post office that does not respond, for every address of the domain and for a letter on its way: it waits and tries again later, and either offers "Open in Mail" only behind the warning below or does not offer ordinary email for that domain at all; a client MAY do either. Nothing proves such an answer, so it never makes an address ordinary email, and never shows that an address is gone. Only for a domain the client knows nothing of does `no-post-office` mean ordinary email.

A client MUST remember addresses and identity keys it has seen as secure. It MUST NOT offer to send a letter to a known secure address or contact as ordinary email without an explicit warning.

### 5.3. Domains hosted for their owners

The owner of a domain can have it served by an existing post office, without a server or a web server of their own. The owner is a person with an address at that post office; every request below is signed by one of their devices ([section 9.2](#92-authentication)):

- `POST /v0/domains` with `{ "domain": tstr }` claims the domain and answers `domain-status`. Claiming it again answers the same claim.
- `GET /v0/domains` answers `{ "domains": [* domain-status] }`, the owner's claims.
- `GET /v0/domains/{domain}` answers `domain-status`, or `404 no-such-domain` if the owner has no such claim.
- `POST /v0/domains/{domain}/verify` checks the DNS records now and answers `domain-status`. While another owner's claim of the domain is active or suspended, it makes no check and only answers the status (see [A new owner](#a-new-owner) below). A check asked for MUST NOT put off the next check the post office scheduled.
- `POST /v0/domains/{domain}/grants` with `{ "address": tstr }` answers `grant = { "address": tstr, "grant": bstr, "expires": uint }`.
- `POST /v0/domains/{domain}/hand-over` with `{ "to": tstr }` gives an active or suspended domain to the person of another address on it and answers `204` (see [Handing a domain over](#handing-a-domain-over) below).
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
  "takeover_since": uint,            ; optional, for a suspended domain: when another
                                     ; owner's records began to check out (see below)
  "others": bool,                    ; true for an active or suspended domain while somebody else
                                     ; has an address in use on it; absent otherwise
  "ownerless": bool                  ; true for a pending claim while the domain has no owner and
                                     ; may pass to the claimant without closing an address (see
                                     ; "A domain without an owner"); absent otherwise
}
```

The owner publishes two records:

```
_dearpost-owner.<domain>  TXT  "v=dearpost1; office=<base64url(fingerprint)>; token=<base64url(token)>"
_dearpost._tcp.<domain>   SRV  0 0 <srv_port> <srv_target>
```

`fingerprint` is `SHA-256(cbor(domain_key))` of the hosting post office and `token` is random, issued for this owner's claim. Several TXT records may coexist; the post office accepts only one that names its own fingerprint and the claimant's token. While its descriptors carry `key_change` ([section 5.1](#51-finding-a-post-office)), the fingerprint of the previous key is its own too, so that owners need not change their records at once; a post office that lost its key asks them for new ones.

The post office shows the owner of an active or suspended domain every other DearPost owner record it finds there (`other_claims`, at most 8), for this or another post office: someone else's claim, which the owner removes unless they published it.

`others` tells the owner that addresses on the domain besides their own are in use: neither left, deleted nor closed. It is no count and names nobody. A client reads it before the owner deletes their address, and if it is true offers to hand the domain over first (see [Handing a domain over](#handing-a-domain-over) below). The post office does not say whether one of these addresses belongs to the same registration account as the owner's: every address but the owner's counts. It is never in the status of a pending claim, whose claimant has not proved the domain.

#### Claims

- A post office MUST NOT let anyone claim its own domains, their subdomains or the host of its API.
- A claim belongs to one owner. While one owner's claim is active, no other claim of the domain becomes active.
- A pending claim expires 7 days after it was made or its records last checked out while no other owner's claim of the domain was active. So a claim planted next to a served domain expires; one waiting for a suspended domain stays while its records are published.
- The DearPost post office allows 3 claims per owner, at most 2 of them not yet verified (`403 forbidden` until one is verified or removed), and each registration account adds at most 10 claims a day, or as many as an owner may host if the operator allows more (`429 rate-limited` with `Retry-After` beyond); adding a claim the owner already has adds nothing.

#### Checks

The post office checks a claim when asked (above). It checks an unverified claim again after a quarter of its age, at least 15 minutes and at most 6 hours apart, so about 40 times in its 7 days, rechecks active domains about once a day and suspended ones about every 6 hours. These rechecks fall at a random time within a quarter of the interval either way, so whoever sees one of them arrive at their name servers cannot tell when the next falls.

Checks run a bounded number at a time within a time budget per round, each check in a bounded time, both lookups and the walks below included. The checks that may count (below) go first, with workers of their own, so the lookups that anyone with an address can cause never delay them. Among them, in this order:

1. an owner's check that may bring a suspended domain back while another owner's claim is in a run toward a takeover, so a takeover never beats the owner's restore;
2. the checks of such runs;
3. the claims waiting for a suspended domain to start one;
4. the checks of the other served and suspended domains, so many held domains on zones that never answer cannot keep a run from its time.

Within each kind the checks due are shared out between the accounts the claims' owners registered with, those whose last check started longest ago first, so the claims of some accounts, however slow their zones, cannot delay another account's check by more than one turn of each account. Lookups that count for nothing get a shorter time, and an account adds at most 10 claims a day at the DearPost post office (`429 rate-limited` beyond), so the many accounts it takes to make those lookups wait cannot keep their claims young by removing and adding them again.

Every SRV record of the domain MUST point at the post office. A missing record is a failed check. A DNS timeout or a server failure is not, and neither is a signed zone that does not validate, which a validating resolver answers with SERVFAIL: such a check counts toward nothing and is made again soon, later each time while such checks go on (below). `_dearpost-owner.<domain>` MUST NOT be a CNAME, nor be reached through a DNAME: a check whose TXT answer went through one fails, since it would let whoever runs the zone it sits in choose when a resolver fetches the name it points to.

#### Answers that count

A check counts toward suspending the owner or toward passing the domain to another owner (both below) only if every answer it used is **fresh** and validated, and toward bringing a suspended domain back only if every answer is fresh. An answer is fresh if it is, record for record, what the zone's authoritative name servers serve at the moment of the check, which the post office chose:

- The post office makes these checks through a **counting resolver** that validates DNSSEC and keeps nothing in a cache, positive or negative, which it reaches over a trusted path: on the same host, or over TLS to a resolver its operator runs, never a public one. The resolver MUST recurse from the root itself: no forwarders, no forward or static-stub zones, and never the resolver of the host. A validated answer carries the AD bit, so toward a suspension or a takeover the zone MUST be signed.
- Every record the answer used has a TTL of 0: each CNAME, the records found and, for a negative answer, the SOA record in it (its own TTL, whatever its MINIMUM field says). A negative answer without an SOA record, or that went through more than 8 CNAMEs, does not count. An answer from a cache has a TTL above 0.
- The post office asks the zone's authoritative name servers itself and compares: it finds them by a walk of its own from the root servers, iterative and without a cache, over TCP (or over UDP with DNS cookies and a fallback to TCP), with a bounded number of referrals and queries and a timeout on each, following only referrals that lead down toward the name and taking only authoritative answers. The answer counts only if the resolver's answer and the walk's are the same: the same chain of CNAMEs and the same set of records. Two answers that both find no records are the same, NXDOMAIN and NODATA alike: a zone signed with compact denial of existence answers a validating resolver, which sets the DO bit, NODATA where it answers a walk without it NXDOMAIN. The resolver still does the DNSSEC validation.
- The post office shows at run time that the resolver works so. It answers:
  - the DNSKEY records of the root zone with the AD bit and a TTL of 0 (they have a TTL of two days, so a resolver with a cache shows itself; the root zone's SOA record does not serve, as some resolvers keep the one that comes with a validated negative answer for its full TTL whatever their cache limits);
  - a random name under the root with NXDOMAIN, the AD bit and an SOA record whose TTL is 0 (so a resolver with a negative cache shows itself);
  - SERVFAIL for a name whose signatures are deliberately broken.

  The post office's own walk must also reach the root servers. The post office probes at start, again every second while the resolver does not answer at all (it may be starting at the same time), and again at least every hour while the probe passes, and keeps the last result when a probe gets no answer or its walk fails, but after 3 probes in a row whose walk failed no check counts until a walk succeeds again. Until a probe passes, no check counts.

A cache would let anyone who can make the resolver look up a name choose when it fetches the record, and so have it hold a record of theirs for a check: for example by pointing a name of their own at the owner's through a chain of CNAMEs and asking for a check of it, or by answering so slowly that the post office gives up while the resolver goes on. Without a cache no lookup leaves anything that a check is answered from. A cache the post office cannot see, such as that of a resolver the counting resolver forwards to, shows a TTL of 0 too; freshness catches it: an answer kept in any cache on the resolver's path counts only while it is still what the zone serves, so a record someone kept in the zone for a minute while they had a cache fetch it counts for nothing once it is gone.

Still, every lookup that someone with an address at the post office can cause goes to another resolver, whose answers never count: the checks they ask for, and the scheduled checks of claims on a domain that nobody holds or that another owner holds.

**Checks that go wrong on the post office's side.** A check goes wrong on its side when the resolver is not shown to work so, when the resolver does not answer at all (it refuses the connection, or a lookup fails and so does a query for the SOA record of the root zone), and when an answer is not shown fresh: it has a TTL above 0, or differs from what the zone's servers serve, or they do not answer. Such a check never suspends anyone and never moves a claim toward a takeover. It changes nothing, not the claim's state, its failures, its `problem` or a run toward a takeover, and is made again soon (a check in a run toward a takeover, within its slot); the post office counts such checks.

When it is the zone's servers that keep a claim's checks from deciding (their answer differs from the resolver's, they do not answer the walk, or a lookup times out), the claim's checks back off: 15 minutes, doubling up to the claim's usual interval (for an unverified claim, up to 6 hours however young it is), and a check in a run is made again within its slot at most 3 times in a row. A check that decides ends this. So a zone whose servers never answer the walk costs the post office one check of bounded time, ever less often, and never counts; many such zones cost a worker each for that time, which is why the checks that may count have workers of their own.

A check of a zone that is not signed is not a failed check: it never suspends anyone and starts a new owner's 72 hours again. So a domain whose zone is not signed, and every domain of a post office without a counting resolver, is never suspended by its checks and never passes to another owner. The first activation of a domain nobody holds needs none of this.

#### Suspension

After 3 failed checks in a row that count and 72 hours without a successful one, the domain is **suspended**: the post office stops serving it (its descriptor answers 404, its addresses cannot send or be reached) and keeps checking every few hours. When the records come back, the domain and its addresses work again as before; the post office's check that brings it back needs fresh answers but not validated ones, as bringing the owner back takes the domain from no one.

A post office that suspended a domain and has no counting resolver any more cannot show an answer fresh. Its own check then brings the domain back on the answers of the other resolver, also while someone else claims it. No domain can pass to anyone there, so that claim loses nothing by it, while waiting for fresh answers would leave the owner's domain suspended for good.

A check the owner asks for that finds their records serves the domain again at once, unless someone else claims it; the post office's own check follows within about 20 minutes and decides, and suspends the domain again if the owner's records are not there. While someone else claims the domain, the owner's check only brings the post office's own check forward, so an answer that does not count never drops anyone's claim.

The people with an address on a suspended domain keep it, and their devices go on taking what waits for them. Two requests about their own address are answered as on a served domain, both for its devices and for its identity key:

- the lookup of the own address ([section 9.3](#93-look-up-an-address)): `200` with the record and its proof. The proof carries the descriptor of the domain, which `/.well-known/dearpost` does not give out now. Nobody else's lookup is answered;
- the cancel of a rebind on hold ([section 6.7](#67-losing-everything-and-rebinding-an-address)). The hold goes on while the domain is suspended, so its owner must be able to see it and to stop it. A new rebind does not start (`400 bad-request`).

#### A new owner

A domain whose claim is suspended passes to another owner only after the post office has found that owner's records in place throughout 72 hours. It counts the 72 hours in 6-hour slots and checks once in each slot, at a random time it picks and does not reveal (never in the last hour of a slot, so a check that runs a little late still falls in it). The slots start at a random time the post office picks when the claim starts waiting for the suspended domain and shows to no one, so neither the claimant nor the previous owner can tell where a slot begins.

The domain passes at the first passing check at least 72 hours after the first of the run: 13 checks in all, or 14 if the 13th falls earlier in its slot than the first did. A failed check, a timeout of the zone's servers, a check of a zone that is not signed or a slot without a check starts the 72 hours again; a check that went wrong on the post office's side (above) is made again within the slot, at most 3 times in a row when the zone's servers are the cause. The previous claim MUST stay suspended throughout. Only checks the post office scheduled count; it makes none when the claimant asks, so the claimant cannot choose when the records are seen. So only a domain whose zone is signed passes to another owner.

Until then the new claim stays `pending` and its `problem` says what it waits for, including that the zone must be signed. Its status shows nothing that changes from one passing check to the next: no `last_verified`, the same `problem` from the moment the claim is made, or from the moment the domain is suspended for a claim made while it was served (every such claim shows the change at once, with the suspension), and after a check that went wrong on the post office's side (a timeout, an answer not shown fresh). A failed check shows its `problem` at once, but the check that passes after it, the first of a run, does not: the failure's `problem` gives way to the waiting one at a random time within the following 6 hours, unless a check fails meanwhile, so the claimant does not learn when the run began. The first check that counts also falls at a random time; the 7-day lifetime of the claim runs from a time the post office keeps but does not show.

If the previous owner's records come back first, their claim is active again, the other claims are dropped and nothing changes for their addresses. A removed claim passes nothing: a claim with addresses cannot be removed.

#### A domain without an owner

An owner who deletes their address ([section 6.9](#69-deleting-the-address)) leaves a domain that has addresses without an owner. The post office serves it on and checks its records as before, but nobody gives out new addresses on it.

- A person with an address in use on that domain may claim it, with a TXT record of their own. The domain passes to them after the same 72 hours of checks as from a suspended claim (above), also while the claim without an owner is active, and with one difference: the answers must be fresh, but the zone need not be signed. Until then their claim is `pending`, like any other that waits.
- The status of such a claim carries `"ownerless": true`, so that the client can tell the claimant that nobody loses an address, unlike with a suspended domain that has an owner. Only a person with an address in use on the domain is told, and for as long as they have one. To anybody else the claim looks like one of a domain that has an owner, also when their records are in place, so that nobody can ask by a claim whether the owner of a domain is gone. The post office shows it from its first answer on, before it has seen any records of the claimant: a field that appeared once they are right would tell when a check found them, which the status must not (above).
- The TXT record of the last owner may stay beside the new one. The client SHOULD tell the claimant to keep it until the domain has passed: without it the domain may be suspended for some hours before it passes, which does not break the run.
- When the domain passes in this way, no address on it is closed. All of them, those the last owner gave out included, stay as they are, and count as the new owner's.
- For everybody else the domain is in use, as it was. Once it is suspended, it passes to them by the rule above, which needs a signed zone and closes its addresses.
- A claim without an owner ends when nobody has an address on the domain any more. The domain is then free to claim.

**Why fresh answers are enough.** Suppose somebody controls what the zone answers for moments. They need an address in use on the domain, which the last owner gave them, and their record in place at 13 random times over three days, each compared with what the zone's own servers serve then. They would gain the right to give out names on the domain that nobody ever had. Whoever answers for the zone that well can already do this, by pointing the domain at a post office of their own. They close no address, change no key and read no letter, since an address belongs to its identity key. And they take the domain from nobody, since it has no owner.

#### Handing a domain over

The owner of an active or suspended domain can give it to a person who has an address in use on that domain, with `POST /v0/domains/{domain}/hand-over` and that address in `to`. The claim passes at once as it is: with its token, so the DNS records stay valid and need no change, with its state, and with the open grants the owner made. No address is closed, and no check is made. The new owner's limit of claims does not refuse it. If the domain was theirs before, the addresses they gave out then, which were closed when it passed on, are served again (**Closed addresses** below).

- The answer is `204`. Afterwards the domain is no longer among the claims of the device that asked, so the request sent again gets `404 no-such-domain`. A client that lost the answer reads `GET /v0/domains/{domain}`: `404 no-such-domain` means it was done. Without an answer to that either, it waits for the item below.
- `400` says that `to` is not an address on this domain; `404 no-such-domain`, that the person has no such claim; `409 conflict`, that the claim was never verified, that `to` is not the address of another person in use there, that the new owner asked to delete it, or that a rebind of either address is on hold ([section 6.7](#67-losing-everything-and-rebinding-an-address)): the devices the rebind is meant to stop could otherwise give the domain away.
- The device that asks must be active. The client asks for the device's lock (face, fingerprint or code) first, as before a change of address, and names the person who gets the domain: only that person can give it back.
- All devices of the owner and of the new one get an inbox item of kind `domain` with event `handed-over` at once. The device that asked gets it too: when the connection broke before the answer came, the question after it fails as well, and the item is what tells the person that the domain was given away.

#### Alerts to the owner

- The devices of the owner's address receive an inbox item of kind `domain` at once, not at the delivery hour ([section 9.6](#96-receive-envelopes)), when the domain is suspended, when another owner's records begin to check out for it (at most once a day for each claim), and when it passes to another owner. The app shows it as loudly as a rebind alert. An owner whose own address is on that domain gets no `passed` alert: the address is closed with the domain, and its devices learn it from the answer `address-closed` (**Closed addresses** below).
- A client that gets `address-closed` with a `record` for its own address tells the person why: the domain has a new owner, letters no longer come to this address, and they can choose a new one. This holds for everyone with an address on the domain.
- `handed-over` goes to every device of the owner and of the new owner, whose own address is the one in `to`. The device that asked MAY acknowledge it without showing it if it already told the person that this domain passed to `to`. A client skips an event it does not know.
- While another owner's records check out, the status of the suspended domain carries `takeover_since`; the domain passes no earlier than 72 hours later, unless the owner's records come back first.
- The alert is stored with the change it tells about, in the part of the cache kept for alerts ([section 8.3](#83-bounded-cache-and-backpressure)); without room for it the change waits.

  ```
  domain-alert = {
    "id": bstr .size 16,             ; acknowledged like an envelope id
    "domain": tstr,
    "event": "suspended" / "takeover" / "passed" / "handed-over",
    "to": tstr,                      ; only with "handed-over": the address of the new owner
    "at": uint
  }
  ```

#### Closed addresses

When a domain passes to another owner, the addresses the previous owner gave out on it are **closed**:

- They are never served under the new owner, do not count against the new owner's addresses and do not keep the new owner from removing the domain.
- Lookups, prekey claims and envelopes of others for them are answered `410 address-closed`, never `no-such-address`, so senders do not fall back to ordinary email; envelopes waiting for them go back to their senders with reason `closed` ([section 8.4](#84-returns)).
- Their devices are answered `410 address-closed` once their request verifies, with the last record of the address in `record` and its proof in `kt_proof`, and so is a rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)), without either. The exceptions:
  - For 30 days they may leave a move pointer ([section 6.8](#68-changing-the-address)), which the closed address then answers with until 90 days after the closure.
  - They may change to a new address at this post office, or leave for another one, at any time, like the devices of an address in use ([section 6.8](#68-changing-the-address)). The change starts from the last record. So a lookup of the closed address signed by its identity key ([section 9.3](#93-look-up-an-address)) is answered like one by its devices, `410 address-closed` with that record and its proof. Nobody else gets either.
  - They may cancel a rebind that was on hold ([section 6.7](#67-losing-everything-and-rebinding-an-address)).
  - They may delete the address and cancel the deletion ([section 6.9](#69-deleting-the-address)), and the other devices get the item that says so. For that `GET /v0/inbox` answers as usual while an item waits for the device, and `POST /v0/inbox/ack` takes its acknowledgement. With nothing waiting the inbox answers `address-closed` like everything else, and `GET /v0/stream` always does. The post office signals these devices as before for as long as their push handles last; they register no new ones. A client of a closed address reads the inbox whenever it looks that address up.
  - They, and the identity key, may cancel a rebind on hold, which gives the usual `lookup-response` ([section 6.7](#67-losing-everything-and-rebinding-an-address)). A closure does not end the hold, and whoever has the address after it can change it for another one here. The alert of the rebind may have gone with what waited for the address, so a client that gets `address-closed` for its own address checks the record for a rebind on hold and warns of it as loudly as of the alert. A rebind that was asked for before the closure cannot be committed after it.
- Their names are never issued again ([section 4.3](#43-no-reuse)), and grants of the previous owner become void.

If the domain comes back to that owner later, by a claim or by a hand-over, their closed addresses are served again as before. A domain that is only suspended closes nothing.

A sender's client that gets `address-closed` keeps the identity key it pinned for the contact, shows the contact as closed and offers "Open in Mail" only behind the downgrade warning of [section 5.2](#52-is-this-address-secure). It MUST NOT take the closure as final: the domain may pass back, so the client looks the address up again at the next letter to it, and if the address is served again with the identity key it pinned, the contact is shown as before.

#### Addresses on a hosted domain

Addresses on a hosted domain are created only with a **grant** from the owner: single-use, for one address, valid 7 days, at most 50 open per domain. The registration request carries it ([section 9.1](#91-registration)). The post office stores only `SHA-256(grant)`. The DearPost post office allows 1000 addresses per hosted domain.

An address on a domain whose owner registered with the same account as the person registering it does not count against the account's other addresses nor against the device: names there are the owner's own, and nobody else could take them. Such addresses have a limit of their own ([section 9.1](#91-registration)).

Senders find a hosted domain like any other ([section 5.1](#51-finding-a-post-office)): the SRV record leads to the hosting post office, which serves the descriptor for that domain. The TXT record is only for the hosting post office.

### 5.4. Service addresses

People write to a post office itself: to report abuse, to ask about privacy, to get help. No person holds those addresses, so without more a sender's app would show them as ordinary email. Instead, a post office names one of the DearPost addresses of its operator, and apps seal such letters to it.

The **service names** are `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `noc`, `privacy`, `support`, `help`, `info` and `contact`. A **service address** is one of them, exactly as written here, at a domain whose descriptor carries `service_address`, the address that answers for all of them.

- A post office states `service_address` only in the descriptors of its own domains, not in those it hosts for their owners ([section 5.3](#53-domains-hosted-for-their-owners)), and MUST then reserve every service name there ([section 4.2](#42-reserved-names)). The address may be at any post office. Its own local part MUST NOT be a service name.
- A client looks a service address up like any other ([section 9.3](#93-look-up-an-address)). Only if the answer is `no-such-address`, with its valid proof ([section 16.7](#167-proofs-for-senders)), does it read `service_address` from the descriptor in that proof. It then looks that address up and seals the letter to it. It follows `service_address` once, and the pointer of an `address-moved` answer for it as for any address ([section 6.8](#68-changing-the-address)): if that address does not exist either, the service address is ordinary email, under the rules of [section 5.2](#52-is-this-address-secure).
- When the person at `service_address` changes it at the same post office and shows the change, the post office names their new address.
- A client MUST NOT use `service_address` for any other name. Otherwise a post office could lead a letter meant for a person to someone else.
- In the letter, `to` is the address that receives it, and `written_to` the service address the writer chose ([section 7.1](#71-letter-plaintext)). Both are sealed, so the post offices on the way see a letter to a person, not which service address it was for.
- The client shows that the letter goes to the operator of the post office, and to which address. A contact it remembers, with its key, is that address, not the service address: the operator may name another one at any time.
- The recipient's client may show a letter's `written_to` if it is a service name at a domain, and otherwise ignores it. It is only a label that the writer chose: it changes neither where the letter is shown nor whom it is from. A first letter to a service address waits in Requests like any other ([section 13.2](#132-first-letters)).

The operator's address is public, as anyone can read the descriptor.

Ordinary email for the role addresses of a domain whose post office takes old email reaches the same address: that post office seals it and, if the address is at another post office, forwards it there ([section 12.10](#1210-role-mail-for-another-post-office)).

## 6. Keys and devices

### 6.1. Identity key

Each address a person registers has one identity key, a hybrid signing key pair, and keeps it through every change of that address ([section 6.8](#68-changing-the-address)). So one identity is one address with the addresses it had before, and "a person" in this document is the holder of one identity key. Only a rebind gives an address another identity key ([section 6.7](#67-losing-everything-and-rebinding-an-address)). The private part is created on the first device and synchronised to the user's other devices through the platform's end-to-end encrypted keychain (iCloud Keychain on Apple platforms, Block Store on Android). It is never sent to a post office.

Somebody may have several addresses side by side. Each is an identity of its own, with its own identity key, recovery root and device keys, also when one app on one device holds them all, so contacts cannot tell from the keys that two addresses belong to one person. A post office that limits addresses per account ([section 9.1](#91-registration)) knows which of its addresses one account registered. Only a change of the address ([section 6.8](#68-changing-the-address)) takes an identity key to another address.

An **identity fingerprint** is `SHA-256(cbor(identity_public_key))`, shown to people inside the QR code of their invitation link ([section 7.5](#75-invitations)) and as the safety code, 12 groups of 5 digits.

Each identity also has a **recovery root**: 32 random bytes made on the first device together with the identity key. It is kept and travels like the identity key: in the platform keychain, in the recovery code (section 6.7), and to a new device from the device that confirms it (section 6.5). It is never sent to a post office. Device synchronisation derives its keys from it ([SYNC.md section 4.1](SYNC.md#41-keys)), and so is the identity key, so whoever has the root has both:

```
identity signing seed = HKDF-SHA256(ikm = recovery root, salt = "DearPost-v0.1:recovery-root", info = "identity", 64 bytes)
```

**Devices without a platform keychain that synchronises** (Windows, Linux) get the recovery root from another device of the person ([section 6.5](#65-adding-a-device)) or from the recovery code, never from the platform. Such a device keeps the root and its device key sealed by a key of the computer's TPM that cannot be exported or, without a TPM, by the data protection the operating system gives the person's account (DPAPI on Windows, the Secret Service on Linux), never in plain files. Both protect a copied disk, not against a program that runs as the same person. An app on such a device MUST NOT register an address or rebind one ([sections 9.1](#91-registration) and [6.7](#67-losing-everything-and-rebinding-an-address)): it could not prove that it is the app on a real device, and an identity made there would be lost with the computer.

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

- A device SHOULD keep about 10 one-time prekeys at its post office, as many as it registers with, and fill them up again when the post office says that they run low ([section 13.5](#135-prekey-claims)). A person gets few letters between two connections of a device, and each one-time prekey, with its post-quantum key and signature, takes about 4.7 KB at the post office.
- A reader refuses a prekey, whoever signed it, whose `device_id` or `public` has another size, whose `prekey_id` is above 2^53 - 1, or whose `kind` it does not know, a one-time prekey with `expires` and a last-resort prekey without it.
- A device MUST keep one valid last-resort prekey at its post office and replace it at least every 7 days. The one before it stays valid until it expires, and a post office holds no more than these two; it hands out the newest. The device keeps the private part of each for as long as a letter sealed for it may still arrive (below).
- A post office MUST hand out each one-time prekey at most once and delete it immediately.
- When the post office has no one-time prekey of a device for a claim, it hands out the last-resort prekey: none is left, or the limits of [section 13.5](#135-prekey-claims) keep those left for others. Many letters may be sealed to one last-resort prekey.
- After opening an envelope sealed to a one-time prekey, the device MUST delete the private part of that prekey. After that, nothing can open that envelope again. It MUST NOT delete the private part of a last-resort prekey for having opened an envelope: other letters sealed to the same prekey may still be on their way. That one goes 16 days after the prekey was replaced or expired (below).

A post office never tells a device which of its prekeys were claimed, only how many one-time prekeys it still holds. The rules below let the device tell which, so that it can delete the private parts of claimed prekeys that no letter it received used, and they bound how long any private part lives.

**Numbering.** A device numbers its prekeys, one-time and last-resort alike, with strictly increasing `prekey_id`s across all its requests (registration, uploads and stock replaces) and never uses an id twice, also after a restore from a backup. Ids are below 2^53. For each device the post office keeps `next_prekey_id`: one more than the highest `prekey_id` it ever accepted from that device, 0 before the first. It never lowers it, even when those prekeys are gone. A request that carries a prekey below `next_prekey_id` is refused whole with `409 conflict`, and one that carries two prekeys with the same id or an id of 2^53 or more with `400 bad-request`; neither stores anything.

**Hand-out order.** A post office MUST hand out a device's one-time prekeys in ascending `prekey_id` order: every one-time prekey it hands out ([sections 9.4](#94-claim-prekeys) and [10.3](#103-look-up-and-claim-prekeys)) is the lowest it holds for that device. It removes a device's one-time prekeys only by handing them out, by a stock replace, which removes all of them ([section 9.10](#910-replace-the-prekey-stock)), and when the device leaves the address record. It never drops single ones otherwise: an upload that would take the device's stock over the post office's limit (at least 200 one-time prekeys) is refused whole, with `400 bad-request` if the request alone carries more one-time prekeys than the limit, otherwise with `409 conflict`. With the numbering, the one-time prekeys a post office holds are always the highest of those it accepted since the last stock replace.

A post office whose database is restored from a backup MUST delete all one-time prekeys before it serves again, or it would hand out a second time those it handed out after the backup was made; its devices then see an unexpected status and replace their stocks.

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

Nothing else supports an inference: not the `count` of a `prekeys-low` message ([section 9.6](#96-receive-envelopes)), which may have been counted before an upload and only asks the device to refill; not which envelopes arrive; not a status received while another prekey request of the device has no answer.

A device has **lost track** of its stock when an upload got no answer (its prekeys may or may not be stored) or was refused with `409 conflict`, when `next_prekey_id` is not the value it expects, or when `one_time_left` is larger than A. It then replaces its stock ([section 9.10](#910-replace-the-prekey-stock)) and infers nothing until the replace is answered.

**Deleting private parts.** A device deletes the private part of a one-time prekey at once when it has opened an envelope sealed to it ([section 7.3](#73-opening)); it opens an envelope when it receives it, not at the delivery hour. Otherwise it deletes the private part of a prekey 16 days after it learned that the post office no longer hands that prekey out: not earlier, since a letter sealed to it may still come, and not later. It deletes by its clock only after a signed request to its post office succeeded since it started, which shows that its clock is within 5 minutes of the post office's ([section 9.2](#92-authentication)): a clock far ahead would delete private parts that letters still need. A post office no longer hands out:

- a one-time prekey that was claimed, as inferred above;
- a one-time prekey accepted before a stock replace, once the replace is answered: the device cannot tell which of them were claimed just before the replace, so it treats them all alike;
- a prekey of a request that was refused with a 4xx answer and that the device does not send again: it was never stored;
- a last-resort prekey after its `expires`, or once the post office accepted a newer last-resort prekey of the device that expires no earlier, whichever comes first.

16 days is the longest a letter sealed to a claimed prekey can take to reach the device. A sender MUST NOT send an envelope more than 7 days after it claimed the prekeys it is sealed to: a letter not accepted by then is sealed anew, with new prekeys, and does not come back for that ([section 8.4](#84-returns)). A post office holds an envelope for at most 7 days ([section 8.2](#82-storing-an-envelope)), and 2 days cover clocks and sweeps. Deleting earlier could make a letter unopenable. Keeping longer weakens forward secrecy for letters the device never received, such as those only the owner's other devices picked up.

**Hard bound.** A device replaces its whole one-time stock at least every 7 days, together with its last-resort prekey ([section 9.10](#910-replace-the-prekey-stock)). A device that checks its stock daily starts the rotation once the stock is 6 days old, so one missed check still rotates in time, and makes each last-resort prekey valid for 8 days, so the rotation that brings the next one comes before it expires and the post office always has a valid one.

Every one-time prekey then leaves the post office at most 7 days after it was uploaded, and its private part is deleted at most 23 days after it was uploaded, whatever the post office reports and in whatever order it hands prekeys out. A last-resort prekey's private part is deleted at most 23 days after it was made, or 24 if no rotation replaced it before it expired. A device that could not reach its post office for longer replaces its stock as soon as it can, and the bound runs from that replace. A post office that breaks the hand-out order or reports wrong counts can make letters unopenable, as it could by dropping them, but it cannot make a device keep the private part of a claimed prekey any longer.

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

**A record has a maximum**, far above what a person with many devices reaches: everybody who writes to the address fetches it, and its post office keeps every version for 30 days.

| Part | At most |
|---|---|
| Devices that are not revoked | 32 |
| Certificates in `devices`, those of revoked devices included | 64 |
| Device ids: those in `devices` and those in `revoked`, each counted once | 1000 |
| One encoded certificate | 10 KiB |
| Everything else in the record, without `rebind.previous` | 16 KiB |

- Every id in `revoked` has exactly 16 bytes. The record in `rebind.previous` has the same maxima for itself.
- A record over a maximum does not verify, wherever it comes from. A post office answers an upload of one with `400 bad-request`, and one that another post office serves with `502 office-down`.
- Every number in a record is below 2^53. A post office answers an upload with a larger one with `400 bad-request`, and does not pass on one from another post office ([section 10.3](#103-look-up-and-claim-prekeys)). An app MUST NOT end or lose anything because of such a number: it treats the record as one that does not verify.
- A revocation never takes a record over a maximum: it moves an id from one list to the other, or marks a listed one. So the owner can always revoke every device.
- Where the previous version is over a maximum already, because it was stored before there were any, the next one may hold as much of that part as it did: its owner goes on revoking and confirming devices, and adds none until the record is below.
- An app that uploads a record SHOULD leave out the certificates of revoked devices. A revoked device may read the history of the address for 30 days without one ([section 16.8](#168-monitoring-by-the-owner)).

A record without a rebind takes at most 0.69 MB, so an answer that carries one fits into 1 MiB with its proof and a prekey for each device. With the certificates of today, about 7.5 KB each, a person with three devices has a record of 28 KB, one with ten of 81 KB.

**A device id stands for one device for ever.** Whoever holds the identity key can sign any record, also a thief, so the next version of a record under the same identity key is bound to the one before:

- A certificate listed under a `device_id` of the previous version MUST have the same `device_key`, `created` and `v`, and an `active_from` that is not later. Only an active device moves `active_from` to an earlier time, when the person confirms a waiting device ([section 6.5](#65-adding-a-device)).
- A device that is no longer listed in `devices` MUST be in `revoked`, and every id in `revoked` stays there. A revoked device MAY lose its certificate, which is never listed again.
- A `device_id` that is new in the record MUST NOT have stood for a device of the address before, under the identity that a rebind replaced included ([section 6.7](#67-losing-everything-and-rebinding-an-address)), or of another address of the post office, except a device that comes along from the person's address in a change ([section 6.8](#68-changing-the-address)).

A post office MUST refuse a record that breaks these rules, whoever uploads it ([section 9.7](#97-device-management)). Otherwise a device that still waits for its 24 hours could give the id of the owner's phone to its own key, and act as the phone. A client that remembers a version of the record compares every later one with it ([section 16.7](#167-proofs-for-senders)): no device of the owner makes a record that breaks the rules, so it treats one like a change of the identity key, with a prominent warning, and does not seal a letter by it before the person confirms.

The active devices of a record are those that are not revoked and whose `active_from` has passed. While a rebind is on hold, they are the active devices of `rebind.previous` instead ([section 6.7](#67-losing-everything-and-rebinding-an-address)).

### 6.5. Adding a device

Adding a device is a loud event:

1. The new device creates its device key. An existing device of the same person signs the new device certificate with the identity key and uploads the updated address record.
2. If the user confirms the new device on an existing device (one tap), `active_from` is the current time.
3. Otherwise `active_from` is 24 hours later. Senders MUST NOT seal letters to a device before its `active_from`, and the device sends none before it (below).
4. All existing devices show "A new device was added" with the time. The post office tells them with an inbox item (below). The record says nothing else about the device; its name comes with the synchronisation between the person's devices ([SYNC.md](SYNC.md)).
5. The device that confirmed the new device, or without a confirmation the device that signed its certificate once `active_from` has passed, sends it the recovery root (section 6.1): a letter of type `device-setup` from and to the own address, sealed only to the new device, with an empty body, no photos and the `recovery_root`. The new device accepts it only from an active, not revoked device of its own address record, keeps the root in its keychain, and never shows, stores or synchronises the letter. A device that already has the root from the platform keychain (two Apple devices on one account) ignores it. So a second Android device, and the devices of a person who has an iPhone and an Android phone, get the root. A computer added from the phone (below) has the root already and needs no such letter: the phone sends none, and the computer ignores one from another device that confirms it.

This prevents someone with a few minutes of access to an unlocked phone from silently adding a device.

**The alert.** When a new version of the record adds a device whose `active_from` is still ahead, the post office stores an inbox item of kind `device` ([section 9.6](#96-receive-envelopes)) for every device that was active before, not for the added one, so that an app that is closed learns of it too ([section 11.8](#118-post-office-behaviour)):

```
device-alert = {
  "id": bstr .size 16,               ; the device_id of the added device; acknowledged like an envelope id
  "version": uint                    ; of the record that added it
}
```

- The item is a hint, not proof. The app looks its own address up and warns by the record it verified: of a device that is there, is not revoked and still waits for its `active_from`, or became active without anyone's confirmation. If the record says otherwise, the app acknowledges the item and shows nothing.
- The post office drops the item when a device confirms the added one or revokes it, and stores none for a device that is confirmed when it is added: the person did that themselves.
- An app that does not know the kind skips it, and learns of the device from the `record` message or its next check of the address ([section 16.8](#168-monitoring-by-the-owner)).

A device that adds itself, without an existing device, MUST NOT change anything else: the post office refuses its record with `403 forbidden` unless every certificate of the previous version is in it byte for byte, `revoked` is the same, and the only new certificate is its own, with an `active_from` at least 24 hours ahead. A device that was revoked does not add itself again under its old `device_id`.

At most 4 devices of a record wait for their `active_from` at a time. The post office refuses a record that adds one more with `rate-limited` and a `Retry-After` until the first of them becomes active; it passes sooner once an active device confirms or revokes one. So whoever has only the identity key adds few devices in the 24 hours the owner has to revoke them.

**The owner always gets through.** Whatever others who have the identity key upload, the post office takes a revocation or a confirmation from an active device at once, or in the next epoch of the log: other changes leave it a place among the versions that wait for the tree ([section 16.6](#166-pending-bindings)), and no limit on how often a record changes holds for it ([section 9.7](#97-device-management)).

**A device that is not active yet** acts for the address only from its `active_from`, or once another device confirms it by signing its certificate again with the current time (step 2). Until then, with 5 minutes for clocks, the post office lets it only prepare itself:

- upload and replace its prekeys (sections [6.3](#63-prekeys) and [9.10](#910-replace-the-prekey-stock));
- register and remove its push handle and read the push gateways ([section 9.7](#97-device-management));
- read its inbox, items and stream and acknowledge items ([section 9.6](#96-receive-envelopes));
- look up its own address ([section 9.3](#93-look-up-an-address));
- read key transparency ([section 16.12](#1612-generations-endpoints-and-errors)).

Every other request from it is answered with `403 device-waiting`, whose `active_from` is the device's in the record the post office holds ([section 9.2](#92-authentication)). That covers:

- sending an envelope, in one request or by upload ([section 9.5](#95-send-an-envelope));
- claiming prekeys of any other address or looking it up (sections [9.3](#93-look-up-an-address) and [9.4](#94-claim-prekeys));
- blocks and reports ([section 9.8](#98-block-and-report));
- reading or changing the address settings ([section 9.9](#99-address-settings));
- hosted domains and their grants ([section 5.3](#53-domains-hosted-for-their-owners));
- uploading the address record ([section 9.7](#97-device-management));
- changing, deleting or moving the address (sections [6.8](#68-changing-the-address) and [6.9](#69-deleting-the-address));
- cancelling a rebind with its device key ([section 6.7](#67-losing-everything-and-rebinding-an-address)).

The post office decides from the headers, before it reads a body. So a device that added itself cannot write to anyone in the person's name, make itself active at once, revoke the owner's devices or change the address before the owner sees it. The device of a new identity on a rebind hold is refused the same requests, with `403 forbidden` ([section 6.7](#67-losing-everything-and-rebinding-an-address)).

The person may still write on such a device. The app keeps the letters on it and shows that letters from this device start to leave at `active_from`, unless another device confirms it sooner. From then it sends them by itself: it claims prekeys and seals each letter at that time, with the certificate the record holds then, so a confirmation that moved `active_from` earlier is the one the letter carries.

A device never seals a letter with a certificate that is not active by the post office's clock, with the 5 minutes allowed for clocks ([section 9.2](#92-authentication)): while the certificate it holds is not, it first looks up its own address and takes its certificate from the record. If the lookup fails, or the record shows the device still waiting, the letter stays on the device, and the device looks again later, at the latest 15 minutes on. Otherwise a letter written just after a confirmation could carry the certificate from before it: the post office would take it, and the recipient would discard it without anyone knowing. A device revoked meanwhile never sends them.

A letter that leaves such a device all the same, through a post office that does not refuse it, is discarded by its recipient if its certificate shows that the device was not active yet ([section 7.3](#73-opening)). That covers honest apps only. The device holds the identity key ([section 6.1](#61-identity-key)) and can sign itself a certificate that is active at once, and a post office that does not refuse it gets such a letter read. Against a device that does so, and against a post office that lets a waiting device act, the person is protected where the new device shows: at once on their other devices (step 4) and in key transparency ([section 16.8](#168-monitoring-by-the-owner)), so that they can revoke it ([section 6.6](#66-revoking-a-device)). The recipient does not catch it.

**Adding a computer from the phone.** The computer shows a QR code with the hash of its device key and a one-time secret; the person scans it with an active device of theirs, the phone, and confirms there with the device lock. Phone and computer then talk on the local network, as [SYNC.md section 4.8](SYNC.md#48-adding-a-computer) specifies, without a post office:

1. The phone checks that the computer holds the key the code names, and signs its certificate with `active_from` = now: the scan and the confirmation on the phone are the confirmation of step 2 above.
2. It gives the computer the address, the recovery root, the certificate and the current address record. Once the computer has checked and stored them, the phone uploads the next version of the record.
3. The event is as loud as any other: every device shows "A new device was added", and the version is in key transparency.
4. A computer that has the root but does not find itself in the record adds itself, under the same `device_id`, as a device that comes back with the recovery code does (below), and waits its 24 hours unless a device confirms it.

A phone whose own certificate is not active yet cannot add a computer. Without a common local network the person uses the recovery code on the computer.

**Coming back with the recovery code.** A person who lost every device has the address and the recovery code, which carries the identity key and the recovery root (section 6.1). On a new device:

1. The device derives the identity key from the code and looks the address up with a request signed by that key ([section 9.3](#93-look-up-an-address)). It checks the record and its proof as for any lookup, and that the record's `identity_key` is the key from the code; `401 unauthorized` means the code is not the one of this address, or the address does not exist there. If the record carries a rebind on hold whose `previous` has the key from the code, someone is taking the address over with the registration account: the device cancels the rebind with the same key first ([section 6.7](#67-losing-everything-and-rebinding-an-address), step 5), then joins the record that restores the old identity.
2. It creates its device key and joins as a device that adds itself ([section 9.7](#97-device-management)): the next version of the record, with its own certificate added, `active_from` at least 24 hours ahead, and nothing else changed, signed by the identity key, uploaded with `PUT /v0/address-record` signed by its own device key. The owner's other devices, if any is left, get the alert above and show "A new device was added".
3. While it waits, it uploads its prekeys and its push handle. Letters written in these 24 hours are sealed for the lost devices only and come back to their senders when those devices are revoked or after 7 days ([section 8.4](#84-returns)).
4. Once active, it receives letters and revokes the lost devices ([section 6.6](#66-revoking-a-device)).

### 6.6. Revoking a device

Any active device of the same person can revoke another by adding its `device_id` to `revoked` and re-signing the address record. A revoked device receives no further letters. Its certificate may leave `devices`; its id stays in `revoked` ([section 6.4](#64-address-record)).

### 6.7. Losing everything and rebinding an address

Normally a lost phone does not change the identity: the identity key comes back from the platform keychain or from the optional recovery code, which carries the identity key and the recovery root (section 6.1), and the new device joins the address as in [section 6.5](#65-adding-a-device). Rebinding an address to a **new** identity key is needed only when all of these are lost. Only the registration account proves the owner here ([section 9.1](#91-registration)), so the rebind is slow, loud and can be cancelled by the old identity.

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
3. The client builds the new record: the next version, signed by the new identity key, with exactly one device whose `active_from` is not before the rebind's and whose `device_id` is in neither `devices` nor `revoked` of the previous record, no revocations, and `"rebind": { "active_from", "previous": <the record from the ticket> }`. It sends `POST /v0/rebind/commit` with `rebind-commit = { "ticket": bstr, "record": address-record, "prekeys": [* prekey] }` (at most 10 one-time prekeys and one last-resort prekey, as in [section 9.1](#91-registration)) and gets a `lookup-response`. If the address was closed with its domain meanwhile ([section 5.3](#53-domains-hosted-for-their-owners)), the answer is `410 address-closed`. Repeating the same commit gives the same answer, even after the ticket expired: the post office compares the record with the one it holds before it checks the ticket.
4. During the 7 days:
   - The old devices stay active and letters are sealed to the old keys only ([section 6.4](#64-address-record)), so the new key never receives a letter written for the old one.
   - The new device is not active yet: it may prepare itself as a device that waits for its `active_from` does ([section 6.5](#65-adding-a-device)), and every other request from it is answered with `403 forbidden`. Its inbox stays empty.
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
5. **Cancel.** A device of the old identity sends `POST /v0/rebind/cancel`, signed by its device key, with the record that restores the old identity: `rebind.previous` with the next version, its `devices` and `revoked` unchanged byte for byte, signed by the old identity key, and gets a `lookup-response`. The post office refuses any other record with `400 bad-request`, so nobody becomes active by a cancel. The new device is removed at once. The restored record lists only the old devices; the owner's new device then joins it as in [section 6.5](#65-adding-a-device).

   The cancel works also while the address's hosted domain is suspended and after it passed to another owner, for the devices and for the identity key ([section 5.3](#53-domains-hosted-for-their-owners)). An address that is closed stays closed.

   A device of the old identity that still waits for its `active_from` may not sign a cancel with its device key ([section 6.5](#65-adding-a-device)); it holds the old identity key, as every device of the person does, and signs the cancel with that key as described next.

   An owner who lost every device but kept the old identity key, in the recovery code, sends the same request signed by that key instead ([section 9.2](#92-authentication)), with `DearPost-Identity` and `DearPost-Body-SHA256`; they learn the rebind and the record to restore from an own lookup signed by the same key ([section 9.3](#93-look-up-an-address)). Such a request that does not prove the old identity key (another key, the new identity's included, an address that does not exist, no `DearPost-Body-SHA256`) is answered exactly as a cancel without a signature, `401 unauthorized`, within the limit of such failures per network of section 9.3. Sending the same cancel again gives the same answer, as for a device.
6. **End of the hold.** From `active_from` on, the new identity's devices are the active ones. The post office removes the old devices; letters that were still waiting for them are returned to their senders ([section 8.4](#84-returns)). An envelope sealed for the old devices that arrives later is refused with `409 stale-record` ([section 9.5](#95-send-an-envelope)). The sender's app claims prekeys again and finds another identity key, so it does not seal the letter to it: it shows the key change (step 7) and asks the person. Only if they send it again to the new key does the new identity receive it; otherwise the letter comes back ([section 8.4](#84-returns)). The new key never receives a letter written for the old one without the sender's decision. The client then uploads the same record without `rebind`, with the next version (`PUT /v0/address-record`). A record carries at most 2 rebinds nested inside each other.
7. Every step is a new version of the address record and is recorded in key transparency ([section 16](#16-key-transparency)). Contacts' clients MUST show a prominent warning that the key has changed.

### 6.8. Changing the address

A person is their identity key; the address only says where letters go. A person can take another address and keep everything else: the identity key, the recovery root and code, the devices with their keys and prekeys, the letters, the contacts and the blocks. Contacts' clients follow by themselves, because the key stays the same.

```
move-pointer = {
  "address": tstr,                   ; the address left
  "to": tstr,                        ; the new address
  "issued": uint,
  "sig": hybrid-signature            ; by the identity key, object type "move-pointer"
}
address-change = {
  "move": move-pointer,
  "show": bool,                      ; tell whoever asks for the address left where the person went
  "record": address-record,          ; of the new address, when it is at the same post office
  "settings": address-settings,      ; optional: version 1 for the new address (section 12.2)
  "grant": bstr                      ; as in a registration (section 9.1)
}
```

**At the same post office**, on any of its domains, a device of the address sends `POST /v0/address/change` with an `address-change`, signed as in [section 9.2](#92-authentication).

- `record` is version 1 of the new address under the same identity key; for an address the person takes back (below) it is the version after its last one, because versions only grow ([section 16.3](#163-leaves-and-history)). It lists the devices of the current record that are not revoked, each with the same `device_id`, `device_key`, `created` and `active_from` in a certificate for the new address, and the same `revoked`. The record of an address taken back also follows its last record by the rules of [section 6.4](#64-address-record) for device ids, which the post office checks with `403 forbidden`. Prekeys name only their device ([section 6.3](#63-prekeys)), so they stay valid.
- The device that asks must be active, so a device added a moment ago cannot do it ([section 6.5](#65-adding-a-device)). The address must not have a rebind on hold or a deletion waiting ([section 6.9](#69-deleting-the-address)); either gives `409 conflict`. The client asks for the device's lock (face, fingerprint or code) first.
- The name rules, the grants of kept names and of hosted domains, and the limit on refused names are those of a registration ([section 9.1](#91-registration)). No sign-in and no attestation are needed: the address already had them. A `closed` post office refuses changes too.
- In one transaction the post office stores the new record, gives the devices, their prekeys, the waiting items, the block list, the account and everything it counts for or against the address to the new address, and retires the old one. Changing the address therefore sheds no block, report or limit. Everyone else's blocks of any address of the person at this post office hold for all of them.
- The answer is `201` with a `lookup-response`, or `204` for a change to another post office (below). The same bytes sent again get the same answer, also after the post office restarted.
- Letters that were accepted keep the address they were sent from. One the post office has not accepted by then is sealed again under the new certificate, because the post office now vouches for the new address, and so is an unfinished upload, which it drops. Its `from` is then the new address, whatever address it was written at; the rest of the letter, `written` included, stays. Recipients refuse a letter whose `from` is not the address in the sender's certificate ([section 7.3](#73-opening)), so a client MUST NOT seal one. The outcome of a letter whose answer was lost is asked for before the change, by sending the same bytes again. A device that has not heard of the change yet may still send a letter sealed under the old certificate: the recipient's client finds out that both addresses are one person's ([section 13.2](#132-first-letters), forged senders).
- A push handle works only for the domain it was issued to ([section 11.4](#114-sealed-token-and-handle)), so after a change to another domain each device registers for push again. Until it does, the post office wakes it under the domain its handle was issued for.
- The owner's other devices get an inbox item of kind `address` with the new record at once, not at the delivery hour ([section 9.6](#96-receive-envelopes)). Each verifies it under its identity key, takes the new address and says so prominently.

**How often.** Names are never issued twice ([section 4.3](#43-no-reuse)), so every change to a new name uses one up for good. A post office MAY limit these changes per account, but SHOULD NOT refuse them for good. The DearPost post office allows 3 at once. 3 more come 7 days after the last of them, 3 more 30 days after the last of those, and any further 3 after 365 days. Only the changes of the last 365 days count toward these steps. The next set comes only after the last change of the one before; until then the person has what is left of that one.

These count for nothing:

- taking back an address the person left (below), which uses up no name, so the person can always undo a change, also one made by someone who got past the lock of their device;
- leaving for another post office, which uses up no name here and is always possible;
- the change of an address that was closed with a domain somebody else hosted (**Closed addresses** below), which the person did not choose.

A change does not count as one of the account's addresses. An address registered without an account counts for itself.

**On the person's own domains.** A change to a new name on a domain the person hosts at this post office ([section 5.3](#53-domains-hosted-for-their-owners)), one they claimed here that is served, with a grant of their own, uses up a name of their own domain, not one of the names that everyone at the post office shares. A post office MAY count such changes apart from the others, in the same way (per account, or for the address registered without one) and with a limit of their own; the DearPost post office does, and allows 10 at once, with 10 more by the same steps. That limit stays finite: every address left is the person's for good, with its pointer and its leaf in the key transparency log, and the limit on a hosted domain's addresses counts only those in use, so without it one person could grow what the post office keeps without bound. Nothing more is needed against abuse: a change sheds no block, report or limit (above). A change to a new name on the post office's own domains or on a domain another owner hosts counts with the others.

`GET /v0/settings` says how many changes are left: `changes_left`, and `own_domain_changes_left` for the person's own domains ([section 9.9](#99-address-settings)). A post office that sends `changes_left` without `own_domain_changes_left` counts the changes on the person's own domains with the others, so one that counts them apart and limits the others limits them too. The client shows the number that applies to the domain picked before the person picks a name and again before they confirm. While none is left, `changes_next` and `own_domain_changes_next` say when the next ones come. Above either limit the post office answers `403 change-limit`, with that time in `until` ([section 9.2](#92-authentication)), and the client names the day.

**The address left** belongs to the person for good: nobody else ever gets it. The person may take it back, which is a change like any other but for the limit above; only the person's own names are free to them in this way, and only under the identity key they left it with: after a rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)) an address left before is answered `409 conflict`, and its pointer can no longer be changed, only deleted with the rest. Its last record still carries the identity key the rebind replaced, which acts for nobody any more: the post office answers `POST /v0/move` and the requests of [section 6.9](#69-deleting-the-address) signed by it as requests without a signature ([section 9.2](#92-authentication)), and a new pointer for such an address with `409 conflict`.

- With `"show": true`, which is the default, lookups, prekey claims and envelopes for it are answered `410 address-moved`. The error body carries the last record of the address, its proof ([section 16.7](#167-proofs-for-senders)) and the pointer. A client verifies the record as in any lookup and the pointer with the identity key of that record, which must also be the key it pinned if the address is a contact's. It then looks the new address up and goes on only if the identity key there is the same. It follows at most 4 pointers from one address and none to an address it came from. A letter already sealed for the old address is sealed again for the new one; the writer does nothing. Ordinary email to the old address is delivered to the new one.
- With `"show": false` they are answered `410 address-closed` without a pointer, and ordinary email is refused with `550 5.1.1`. Only people the person tells learn the new address. The person's own devices, and a lookup signed by the identity key ([section 9.3](#93-look-up-an-address)), still get the `address-moved` answer, and so does `PUT /v0/address-record` for the address left, from a device that has not heard of the change yet ([section 9.7](#97-device-management)).
- Ordinary email that a mail server in front of the post office took before the change ([section 12.7](#127-behind-a-mail-server)) and hands over later is delivered to the person, shown or not.
- The owner turns `show` on or off later with `POST /v0/move` and a body `{ "move": move-pointer, "show": bool }`, for any address they left. While the person is at this post office, the pointer MUST name their address (`409 conflict` otherwise: another device changed it again). An active device sends it.
- A chain of changes is answered with a pointer to the current address, never to one in between: after a change, the client signs a new pointer for every earlier address that still shows one, and sends it the same way.
- The pointer never depends on who asks, also when the person blocked them, so that nobody learns that they are blocked. Both addresses carry the same identity key, so whoever knows both can tell that they belong to one person. A client MUST say this before the change and offer a separate new address ([section 6.1](#61-identity-key)) to someone who wants no such link.

**How contacts follow.** A client gives a contact a new address when the verified record of the new address carries the identity key it pinned for the contact, and one of these names the new address:

1. a pointer, when it looks the old address up;
2. a letter signed under that identity key, which comes from the new address;
3. a **move notice**: a letter of type `move` from the new address, with the old one in `moved_from`, an empty body and no photos. The client of a person who changed the address sends one to each contact, unless the person leaves some out. It shows no letter, only that the contact now writes from the new address. `moved_from` only helps to find the contact; the identity key decides. A notice from someone who is no contact is dropped.

The contact keeps its letters, its name, the result of a compared safety code, and the acceptances exchanged under either address ([section 13.2](#132-first-letters)). A different identity key changes nothing: the old contact stays as it is, and the letter is treated as a stranger's. A block holds for the person, not only for the address: a client treats letters signed under the identity key of a blocked contact as blocked, whatever address they come from, and blocks the new address at its post office too. A block covers what comes after it: on the devices of the person who blocks, letters received before it stay where they were ([SYNC.md section 7.3](SYNC.md#73-letters)).

**To another post office.** The client registers the new address there with the same identity key ([section 9.1](#91-registration)), adds the owner's other devices to the record, and then sends `POST /v0/address/change` without `record` to the post office it leaves. That post office keeps the last record and the pointer, tells the other devices with an item of kind `address` that carries the pointer, hands out the items that still wait for at most 7 days, and then forgets the devices.

Until then the devices may only take and acknowledge items, read the key history, repeat the change if its answer was lost, and send `POST /v0/move` and the requests of [section 6.9](#69-deleting-the-address). Anything else they ask for is answered `410 address-moved` with the last record of the address they left, whatever address the request is about, and a device that gets it takes the notice from its inbox first. `POST /v0/move` and those requests may also be signed by the identity key ([section 9.2](#92-authentication)), so the person can still change or delete what is left there when the devices are forgotten. The new post office counts the address like any other registration, and the one left gives its place back to the account by the steps of a deletion ([section 9.1](#91-registration)).

**Coming back from another post office.** A person who has no address at a post office any more can take back one they left there. They register that very address ([section 9.1](#91-registration)) under the identity key they left it with. If they still have an address there, they take the other one back with a change (above), and a registration of it is answered `409 name-taken`. So is one with a record of version 1, as for a new address.

1. The client looks the address up at that post office, signed by the identity key ([section 9.3](#93-look-up-an-address)). `410 address-moved` with a `record` under its own identity key says that the address is the person's to take back, and carries its last record. After a rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)) an address left before it carries the replaced key and cannot be taken back.
2. It sends `POST /v0/register` with a `record` that follows that last record by the rules of [section 6.4](#64-address-record): the next `version`, and every device of the last record, with the certificate it had there or, if it is no longer the person's, in `revoked`. The device that registers comes first. It is the only one that may be new, and the prekeys are its own.
3. It adds the owner's other devices, leaves the post office it comes from, and signs new pointers for the addresses that show one, as in any move.

- The post office asks for the sign-in and the attestation of a registration. The account may be another one than before. The address takes one of its places and counts for the device ([section 9.1](#91-registration)). If the account is the same and the place given up is still held for the address, it takes that one.
- It does not ask about the name, which nobody but the holder of that key can have. An address on a hosted domain needs no new grant, but the domain must be served and have room; one closed with its domain is not the person's to come back to (`403 forbidden`). A `closed` post office still asks for the operator's grant, which the operator can make for an address that its person left. A grant beyond the limits ([section 9.1](#91-registration)) lets them back in without a place and without counting for the device; a place that is still held comes back when it would have. To anybody without the identity key such a grant is worth nothing: the name stays issued.
- The versions and the key transparency history of the address go on ([section 16.3](#163-leaves-and-history)). Blocks, reports and limits kept under the person count on. The address settings start anew.
- `409 conflict` says that the last record changed meanwhile, or that a deletion waits, which the person cancels first.
- A new device is active at once, unlike one added to an address in use ([section 6.5](#65-adding-a-device)). Whoever holds the identity key can already point an address left to any address of that key, so this gives a stolen key nothing new.
- The post office knows the devices of an address left for 7 days. Until then it registers none of them for any other address (`409 conflict`): the person takes the address they left back, and changes it there if they want another.

**Closed addresses.** An address closed because its domain passed to another owner ([section 5.3](#53-domains-hosted-for-their-owners)) is still the person's identity here, with its account, blocks and limits. At any time its devices may change to a new address at this post office with `POST /v0/address/change`, or leave for another one, as above.

- The change starts from the last record of the closed address. The person's own lookup of it gets that record with `410 address-closed` ([section 9.3](#93-look-up-an-address)).
- It uses up none of the changes and takes no other place: the address keeps the one it had. This holds for an address that somebody else's domain gave the person. One that held a place for the own domains of its account ([section 9.1](#91-registration)) counts as a change like any other, since otherwise passing a domain between two accounts would make names of the post office's own domains out of it. For the same reason it holds once for each closed address: if the domain comes back, the person takes the address back, and it is closed again, the next change counts.
- If the person leaves for another post office, their other devices are answered as those of any address left that way (above), no longer `address-closed`.
- The closed address answers with the pointer of the change, as below, until 90 days after the closure.

Its devices can also leave a pointer alone, to an address somewhere else, with `POST /v0/move` within 30 days of the closure; after that the answer is `410 address-closed`. The post office checks it against the identity key of the address's record and keeps the latest. The pointer of a change takes the place of one left alone before it. In both cases it answers as for an address left with `"show": true`, except that the status stays `410 address-closed`, with the pointer in `move`, and without a record to anybody else. The person's own lookup gets the last record and its proof next to the pointer ([section 9.3](#93-look-up-an-address)). `"show": false` takes the pointer away. The pointer is deleted when the address is served again, or 90 days after the closure.

### 6.9. Deleting the address

A person can delete the address at any time, without giving a reason and without asking anyone.

1. An active device sends `POST /v0/address/delete` with an `address-deletion` signed by the identity key. The client asks for the device's lock first.

   ```
   address-deletion = {
     "address": tstr,
     "issued": uint,                  ; within 5 minutes of the post office's clock
     "sig": hybrid-signature          ; by the identity key, object type "address-deletion"
   }
   ```

2. The address stays in use for 7 more days. The post office answers `202` with a `deletion-response`, which names the time of the deletion, and sends the owner's other devices an inbox item of kind `address` with `"deletes_at"` at once, not at the delivery hour. They show it as prominently as a rebind alert, and a device that does not fetch it gets a notice ([section 11.8](#118-post-office-behaviour)). Someone with a few minutes of access to an unlocked phone can therefore not destroy an address. Any active device cancels the deletion with `POST /v0/address/delete/cancel` (`204`, also when none waits); the other devices then get an item with `"kept": true`. A request while a deletion waits answers its times again and moves nothing. While a rebind is on hold ([section 6.7](#67-losing-everything-and-rebinding-an-address)) a deletion can be cancelled but not asked for (`409 conflict`), and one that waits does not happen; a rebind that takes effect ends it.

   ```
   deletion-response = {
     "at": uint,                      ; when the address is deleted
     "place_at": uint                 ; optional, never before "at": when its place comes back to the
                                      ; account (section 9.1); absent if it holds none
   }
   ```

   The client shows `place_at` when it is later than `at`, so that nobody deletes an address in the belief that they can take another one the week after. A report that arrives while the deletion waits still moves an earlier time to 30 days after the request.
3. After 7 days the post office deletes the address record and its versions, the devices and prekeys, the settings, the blocks, the push handles, the link between address and account, the addresses the person left with their pointers, and everything it counts under these addresses. Domains the person hosts ([section 5.3](#53-domains-hosted-for-their-owners)) lose their owner: one with addresses of other people is served as before, and one of them may claim it (section 5.3), any other claim is dropped. Envelopes that still wait go back to their senders with reason `closed` ([section 8.4](#84-returns)). Envelopes the person sent that still wait for their recipients keep their sender address and their share of the cache until they are picked up or expire, at most 7 days; one that expires goes back to nobody.
4. What stays are hashes without which the name could go to someone else: those of the address and its skeleton ([section 4.3](#43-no-reuse)) and those in the key transparency tree. For the limits, the hash of the account keeps the times of its changes and of this deletion with the time its place comes back, each for at most 365 days, and none of them with an address. Without them, deleting and registering again would get around the limits. For an address registered without an account the times of its changes go with it.

The address is never issued again. Lookups, prekey claims and envelopes for it, and for every address the person left, are answered `410 address-closed`: the post office finds the hash of an issued name without an address. They are never answered `no-such-address`, so no letter goes out as ordinary email instead.

## 7. Envelopes and letters

### 7.1. Letter (plaintext)

```
letter = {
  "v": "0.1",
  "type": "letter" / "move" / "device-setup",
  "from": tstr,                      ; sender address
  ? "name": tstr,                    ; the writer's name, for display only; type "letter" only (section 7.1.1)
  "to": tstr,                        ; exactly one recipient address
  "written": uint,                   ; Unix time, rounded to the minute: when the person wrote it, however long ago
  "body": tstr,                      ; UTF-8 plain text
  "photos": [* photo],
  ? "format": [+ span],              ; type "letter" only: bold, italic, lists (section 7.1.2)
  ? "earlier": [1*8 bstr .size 16],  ; type "letter" only: earlier envelopes of this letter (section 7.1.3)
  ? "invite_token": bstr,            ; type "letter" only: in the first letter after an invitation that has a token (section 7.5)
  ? "written_to": tstr,              ; the service address the writer chose (section 5.4)
  ? "moved_from": tstr,              ; type "move", and only there: the address left (section 6.8)
  ? "recovery_root": bstr .size 32   ; type "device-setup", and only there: always present (section 6.5)
}

photo = {
  "media_type": "image/jpeg" / "image/heic",
  "data": bstr
}
```

- A letter has exactly one recipient and no subject.
- Clients MUST remove EXIF and all other metadata from photos before sealing.
- A letter says nothing about whether it is a reply: the post offices decide that from acceptances they issue themselves ([section 13.2](#132-first-letters)), which travel next to the envelope, not in it.
- `written` may lie far before `accepted` ([section 9.6](#96-receive-envelopes)): a letter leaves when it can ([section 8.4](#84-returns)). A reader never refuses or hides a letter for it.
- A letter of type `move` has an empty `body`, no `photos` and none of the other optional fields. Clients discard one that breaks this rule, and any other letter that has `moved_from`.
- A letter of type `device-setup` that breaks a rule of [section 6.5](#65-adding-a-device), such as one from another address, is discarded.
- A writer uses no `type` it does not know. A reader discards a letter of such a type: it shows nothing and acknowledges it. Neither person learns of it, which a later version that adds a `type` has to take into account.
- A writer puts `recovery_root` in no other type than `device-setup`, and a reader ignores it there. A reader leaves out a photo of another `media_type`, or whose `data` is something else than its `media_type` says, and shows the rest of the letter.
- Old email is not a letter. A post office seals it as a separate object ([section 12.5](#125-sealing)).
- A client keeps a letter as the sender signed it, the bytes of `signed-letter`, fields it does not know included ([section 3.2](#32-encoding)), and shows what it knows of it. A later version adds to letters only what a reader may leave out without missing what the writer wrote, such as a hint for display; anything else comes with a new `type`.

#### 7.1.1. The writer's name

As in ordinary email, a person may show a name with their address: one name, in any script, if they want one. It travels only inside the sealed letter. A post office never sees or stores it, and it goes into no address record, no key transparency log and no other object a post office keeps or serves. Nobody verifies it: it is what the writer chose to be called.

**Writing.** A writer MAY put `name` in a letter of type `letter`, and in no other type. Each address of a person has a name of its own, which the person sets for that address: clients never carry it from one address to another, so that it does not link them. Before sealing, the writer's client normalises the name to NFC ([UAX #15](https://www.unicode.org/reports/tr15/)), removes white space (the characters with the Unicode property `White_Space`) at both ends, and leaves `name` out if nothing is left. A name is **valid** when it then:

- is in NFC, not empty, and neither starts nor ends with white space;
- has at most 64 Unicode scalar values;
- contains no character of general category Cc, Zl or Zp;
- contains none of the bidirectional formatting characters U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069.

Other format characters (general category Cf) are allowed: names in Persian, in the Indic scripts and in emoji need the zero width non-joiner and joiner (U+200C, U+200D). A writer MUST NOT send a name that is not valid.

**Reading.** A reader treats a text `name` that is not valid as absent and shows the letter as usual, so a name the writer's client got wrong never costs the letter. A `name` that is not a text string at all makes the letter malformed, like any other field of a wrong type, and it is discarded. A letter of type `move` or `device-setup` that carries `name` is discarded, like a move notice with any other optional field.

**Showing.** The name is the writer's claim, so clients SHOULD show it this way:

- **Strangers.** For a writer who is not among the owner's contacts, the name of each letter shows next to the address, never in place of it.
- **Contacts.** The name the owner gave a contact comes first. A contact who has no name yet takes one from their letters, once: from a letter the client shows that is signed by the key it trusts for them ([section 7.3](#73-opening)), or, when the owner accepts a stranger as a contact, from the latest letter of theirs that carries one. After that only the owner changes it: a later letter with another name does not rename the contact, whether the owner typed the name or it came from an earlier letter, as messengers keep a contact under the name the owner saved.
- **Direction.** Clients isolate the name for display (bidirectional isolation, [UAX #9](https://www.unicode.org/reports/tr9/)), and the address next to it too, so that a right-to-left name cannot reorder the address or anything else shown with it.

The person's own devices keep the name of each address in step, end-to-end encrypted ([SYNC.md, section 6.7](SYNC.md#67-devices-and-settings)).

#### 7.1.2. Formatting

As in ordinary mail, a writer may set words in bold, italic, underline or strikethrough, and make lists. Formatting is a hint for display: the body is the letter. A reader that leaves `format` out, or does not know a style, shows the body as it is and misses nothing the writer wrote.

```
span = [
  start: uint,                       ; the first Unicode scalar value of the body the span covers
  end: uint,                         ; one past the last
  style: tstr                        ; "bold" / "italic" / "underline" / "strike" / "bullet" / "number"
]
```

**Positions.** `start` and `end` count Unicode scalar values from the start of `body`, so that every platform counts alike, and 0 <= `start` < `end` <= the number of Unicode scalar values in `body`.

**Text styles.** `bold`, `italic`, `underline` and `strike` apply to the text they cover. Spans of different styles may cover the same text. A writer joins spans of one style that overlap or touch into one.

**Lists.** `bullet` and `number` cover whole lines: `start` is 0 or follows a line feed (U+000A), and `end` is the number of Unicode scalar values in `body` or falls on a line feed, which ends the span's last line and is not in the span. Each line in the span is one item. The body carries each item's marker as text at the start of its line, as the writer's client marks or numbers it (for example "• " or "1. "), so that the letter reads the same without formatting. A reader shows the lines as a list, with the marker hanging in front of the item's text. List spans neither overlap nor touch one another, whatever their styles: two that touch would both hold the empty line where they meet.

**Writing.** A writer MAY put `format` in a letter of type `letter`, and in no other type, with at most 4096 spans. A writer MUST NOT send a span that breaks these rules. Old email ([section 12](#12-old-email)) has no formatting.

**Reading.** A reader ignores each span that breaks a rule or names a style it does not know, and shows the letter with the rest, so a span the writer's client got wrong never costs the letter. A span that is not an array of exactly two unsigned integers and a text string breaks a rule too, and a `format` that is not an array is read as no formatting. Of list spans that break no other rule and overlap or touch, a reader keeps the one that starts first, and of those that start at the same position the one that comes first in `format`: it takes them in that order and ignores each that overlaps or touches one it has kept, so that every reader shows the same lists. Spans of one text style that overlap or touch break no rule a reader checks: it shows each of them. A letter with more than 4096 spans, those a reader ignores included, is shown without formatting. A letter of type `move` or `device-setup` that carries `format`, whatever its value, is discarded, like one that carries `name`. Later versions may add styles; readers ignore those they do not know.

#### 7.1.3. Earlier envelopes

A letter that waits for long is sealed anew ([section 8.4](#84-returns)). The envelope left behind may have been accepted all the same, if the device sent it and got no answer. The new letter then names it, so that the recipient reads the letter once.

**Writing.** `earlier` holds the `envelope_id`s of envelopes of this same letter that the writer left behind and that may have been accepted, the newest last, at most 8: of more, the newest. A writer MAY put it in a letter of type `letter`, and in no other type. It MUST NOT name an envelope of another letter, and leaves the field out when there is nothing to name.

**Reading.** A reader remembers as **seen** the pair of the identity key that signed a letter and its `envelope_id`, for each envelope that passed every check of [section 7.3](#73-opening).

- A letter that names in `earlier` an envelope seen from the same identity key is a duplicate. The reader discards it silently and acknowledges it, like any duplicate.
- A reader that keeps the letter remembers the envelopes in `earlier` as seen from that identity key. So if the first envelope comes after the second, the first is the duplicate.
- An id named in `earlier` counts only together with the identity key that signed the letter naming it. Otherwise anyone who learned the id of an envelope could name it and make the reader drop somebody else's letter.

Any other `earlier` than an array of 1 to 8 byte strings of 16 bytes is read as absent. A letter of type `move` or `device-setup` that carries `earlier`, whatever its value, is discarded, like one that carries `name`. A reader that does not know the field shows the letter twice and misses nothing.

What the owner's other devices do with the second letter is in [SYNC.md, section 6.1](SYNC.md#61-letters).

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
     "seen_heads": seen-heads,         ; section 16.10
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
     "kind": "old-email",            ; absent for letters; section 12.5
     "envelope_id": bstr .size 16,
     "to": tstr,
     "keys": [1*64 { "device_id": bstr .size 16, "prekey_id": uint,
                     "enc": bstr .size 1120, "sealed_key": bstr .size 48 }],
     "nonce": bstr .size 12,
     "ciphertext": bstr
   }
   ```

The content is encrypted once. Each additional device adds only one sealed key of about 1.2 KB. An envelope has at most 64 of them, one for each device of its one recipient, and a person has far fewer devices; a post office answers one with more, or with a field of another size, with 400 `bad-request`.

`envelope_id` is random and new for every envelope, including one of a letter sealed anew, after a `lost` return or because its envelope grew too old ([section 8.4](#84-returns)). A retry sends the same envelope again, byte for byte ([section 8.2](#82-storing-an-envelope)); a letter sealed anew is a new envelope with a new `envelope_id`. A post office names an envelope by its recipient and its id, so an id used again for someone else never touches what it holds for this recipient ([section 13.3](#133-reports)), and the recipient's devices discard an id they have seen ([section 7.3](#73-opening)).

The sender's address, certificate and signature are inside the ciphertext. The outer envelope carries only the recipient and the envelope id. Nobody changes an envelope on its way: the recipient's devices get the bytes the sender's device posted, so their SHA-256 names the envelope at every post office. What else travels with it goes next to it: the acceptances of a reply ([section 9.5](#95-send-an-envelope)) and what the sending post office says about it ([section 10.2](#102-deliver-an-envelope)), where it also vouches for the sender.

### 7.3. Opening

The recipient's device opens an envelope of kind `old-email` as described in [section 12.5](#125-sealing). For a letter it:

1. Finds its entry in `keys` and opens `K`, which is 32 bytes, with the private part of the named prekey. Once `K` opened, it deletes the private part of a one-time prekey, also when a later step fails; that of a last-resort prekey stays for as long as [section 6.3](#63-prekeys) says.
2. Decrypts the ciphertext and verifies the sender certificate against the sender's identity key and the letter signature against the sender device key.
3. Checks that:
   - `letter.to` is its own address, or one it left ([section 6.8](#68-changing-the-address)) for a letter sealed before the change;
   - `letter.from` is exactly the `address` of the sender certificate (both normalised, [section 4.1](#41-syntax));
   - it has not seen the `envelope_id` before, whoever signed that envelope: ids are random, so a device knows a repeat by its id alone and need not open it;
   - it is no duplicate by `earlier` ([section 7.1.3](#713-earlier-envelopes)), where an id counts only together with the identity key;
   - the sender's device was active when the letter arrived: the `active_from` of the sender certificate is at most 10 minutes after the `accepted` of the item ([section 9.6](#96-receive-envelopes)), or, in an item without `accepted`, after the time the device received it.

   A letter that fails any of these, a duplicate included, is discarded silently. Only a letter that passes all of them counts as seen.
4. Applies trust on first use: if the sender's identity key differs from the one remembered for that address, the client MUST show a prominent warning. If the client holds a verified record of the sender, it treats a certificate whose `device_id` is revoked in it, or stands for another device there ([section 6.4](#64-address-record)), the same way.

The time that counts for the sender's device is the one of the recipient's post office, which stamps `accepted` when it stores the letter: the sender's post office could date a letter as it liked. The 10 minutes are the 5 minutes the sender's post office allows for the device's clock and the 5 minutes by which the two post offices' clocks may differ ([section 9.2](#92-authentication)). This check covers the letters of honest apps, which carry the certificate the post office holds ([section 6.5](#65-adding-a-device)). It does not prove when a device became active: the certificate is signed by the identity key, which a waiting device holds too, so such a device can sign itself one that is active at once, and a sender's post office that takes its letters gets them read. Against that, the owner is protected where the new device shows, on their other devices and in key transparency, until they revoke it ([section 6.5](#65-adding-a-device)).

The item a letter comes in carries no record of the sender and no proof, and the recipient's device does not look the sender's address up when it picks the letter up or when the person reads it: the lookup would reach the sender's post office and tell it when that happened. Until the client has verified a record of the sender, it has only the letter's word for the identity key, so the letter is one from a stranger ([section 13.2](#132-first-letters)). When the person writes to the sender, the client claims prekeys as for any letter, with the checks of [section 16.7](#167-proofs-for-senders), and before it seals anything MUST compare the identity key of the record with the one that signed each letter from that address it has not checked this way yet, not only the letter the person answers: a person writes to an address, not in reply to one letter. If one differs, it shows the warning above.

### 7.4. Maximum size

An envelope MUST NOT exceed 32 MiB (33,554,432 bytes) in its deterministic CBOR encoding. Clients compress photos so that normal letters stay far below this limit. The limit exists so that a single envelope cannot fill a post office's cache. A post office answers a larger envelope with 413 `too-large`, from a device or from another post office.

A post office reads an envelope as a stream, without holding it in memory, and accepts only its deterministic encoding ([section 3.2](#32-encoding)), that is with its fields in the order `v`, `to`, `keys`, `kind` (only in old email, [section 12.5](#125-sealing)), `nonce`, `ciphertext`, `envelope_id`. Anything else is answered 400 `bad-request`.

### 7.5. Invitations

An invitation link has the form:

```
https://dearpost.app/invite#<base64url(cbor(invitation))>

invitation = {
  "address": tstr,
  "identity_fingerprint": bstr .size 32,
  ? "token": bstr .size 16,            ; random, one-time; absent in refusals of old email (section 12.3)
  ? "qr": true                         ; the QR mark: only in the link the app shows as a QR code
}
```

The part after `#` is never sent to a web server. The link in a refusal of old email also names, before the `#`, the language the address's owner chose: `https://dearpost.app/invite?lang=<tag>#<...>` ([section 12.3](#123-recipients)). The page it opens shows the invitation in that language; the language is all that a web server learns from the link. Clients ignore the query.

When the invited person installs a client, the inviter is added to their contacts and the fingerprint protects the first letter against key substitution. If the lookup of the address returns another key, the client adds no contact and keeps no token, neither trusts that key nor seals a letter for it, and asks whether to trust it ([SYNC.md section 6.6](SYNC.md#66-operations)). The first letter carries `invite_token` inside the ciphertext, so the inviter's client recognises the invited person and places the letter in the Mailbox instead of Requests. Post offices are not involved.

A link without a token still adds the inviter to the invited person's contacts and protects the first letter, but the inviter's client cannot recognise who answered.

**The QR mark.** The app shows a person's invitation link as a QR code on their screen with `"qr": true`; the link sent with Invite and the link of a refusal never carry it. A client that opens a link with the mark compares the identity key by the code, as with the safety code: the contact shows as verified ([SYNC.md section 6.6](SYNC.md#66-operations)). A link without the mark adds the contact and protects the first letter, but compares nothing: if the client already trusts another key for the address, the owner chooses which to trust. What a link does depends only on the link, not on how it reached the client: the phone's camera, the app's camera, a picture and a tap all open the same link, so the person can scan a code with any camera. A reader refuses a link whose encoding is not deterministic ([section 3.2](#32-encoding)) or whose `qr` is anything but `true`.

The mark is after the `#`, so no web server sees it. It is not secret and not signed: a person who passes on a picture of their QR code vouches for it as if they showed it, and the lookup that precedes every link and code still keeps it from naming another person's address ([SYNC.md section 6.6](SYNC.md#66-operations)). The page at `https://dearpost.app/invite` reads `address`, `identity_fingerprint` and `token`, and ignores `qr` and every field it does not know, like any reader ([section 3.2](#32-encoding)).

## 8. Delivery

### 8.1. Path of an envelope

```
sender device -> sender's post office -> recipient's post office -> recipient devices
```

For everything about letters clients talk only to their own post office. It makes all requests to other post offices on the client's behalf (address lookup, prekey claims, delivery), so the post offices of the people someone writes to never see that person's IP address. There is one exception: while a device cannot check its own address at its post office, it asks the witnesses of that post office about the log, without signing the request or naming an address ([section 16.8](#168-monitoring-by-the-owner)).

### 8.2. Storing an envelope

When an envelope arrives at the recipient's post office:

1. The post office stores every envelope in the cache and answers only then, the same way for every sender, whether or not a device of the recipient is connected and whether or not the recipient blocks the sender: it checks the envelope against the shares of its sender and the sender's domain ([section 13.4](#134-cache-fairness)), writes it to stable storage, charges it to those shares for its 7 days and answers 202. An accepted envelope survives a crash or a power loss. Neither the status of the answer nor its timing depends on the recipient's devices, so they never show whether the recipient is online.
2. Once the envelope is stored, the post office offers it at once to devices that hold an open stream ([section 9.6](#96-receive-envelopes)) and wakes the others with an empty push signal ([section 11.8](#118-post-office-behaviour)). The sender's answer does not wait for this: it waits for its step (below). When no device has acknowledged the envelope for 24 hours, the devices get one notice that the person sees ([section 11.8](#118-post-office-behaviour)), of which the sender learns nothing.
3. An envelope from a sender the recipient blocks ([section 9.8](#98-block-and-report)) takes the same steps up to the answer, and is then deleted without a return.
4. A sender that did not get the answer sends the same envelope again, byte for byte. The post office remembers every envelope it accepted, and every envelope of its own senders that another post office accepted, until the envelope's charges end ([section 13.4](#134-cache-fairness)), by a keyed hash of the sender and the SHA-256 of the envelope's encoding alone.

   Every request that carries an envelope names that hash before the envelope:
   - `DearPost-Body-SHA256` of `POST /v0/envelopes`, whose body is the envelope;
   - the `sha256` of a resumable upload ([section 9.5](#95-send-an-envelope));
   - the `sha256` of a delivery ([section 10.2](#102-deliver-an-envelope)), checked against the envelope when it has arrived.

   Nothing a post office wraps around an envelope, and nothing that differs from one request to the next (time, nonce, how the sender is written), is part of the name.

   A request whose sender and envelope hash the post office remembers is a repeat: it is answered 202 before the envelope is read, one step after its headers (below); it is not checked against or charged to any share, and it is not stored again. This holds whether the first copy was picked up, dropped for a block, is still waiting or was lost, so the answer tells the sender nothing it did not know, and a sender whose share is full does not wait for a letter that was delivered. Only the sender can send a matching request, since the sender comes from the request's authentication. Requests with the same sender and envelope hash that arrive while one of them is being stored wait for it and are then answered as repeats when it is answered, so copies sent at once are not refused for the room the first one takes, and their answers show no more than its answer does. A retry of an envelope that was never accepted (its upload broke off or was refused) is handled as a new envelope.
5. The post office names an envelope by its recipient address and its envelope id. Another envelope under the recipient and id of one the post office holds (from another sender, or with other bytes) is accepted, charged like a new envelope and dropped; one that arrives after the first has left is stored, and the recipient's devices discard it as a duplicate ([section 7.3](#73-opening)). The answer and the charge are the same in both cases. The same id for another recipient names another envelope.
6. The envelope waits for the devices that were active when it arrived. It is deleted, and its storage freed at once, when each of them has acknowledged it, or 7 days after arrival, whichever comes first.
7. If at least one device acknowledged it, the remaining devices get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)). If no device acknowledged it within 7 days, the post office sends a return ([section 8.4](#84-returns)).
8. When a device is revoked ([section 6.6](#66-revoking-a-device)), envelopes stop waiting for it. An envelope that no other device waits for and that no device has acknowledged is deleted, and the sender gets a return with reason `lost`. This holds as well for an envelope whose devices were all revoked while it was being stored.

Nothing a sender is told (the status of an answer, its `Retry-After`, its timing) depends on whether or when an envelope was picked up, dropped for a block or deleted. This is why the shares of [section 13.4](#134-cache-fairness) are rolling charges: an accepted envelope counts toward the shares of its sender and of its sender's domain from acceptance until its own expiry 7 days later, whatever becomes of it. If a pickup gave the share back, a sender could fill its share exactly with one letter to someone and learn from its next answer when that person's device came online, or that the person blocks it. The storage itself is freed as soon as the envelope leaves. For the same reason a retry is recognised by what its sender sent, not by what the post office still holds.

Nor may a post office's other work show in what a sender is told. Memory for senders' requests and memory for devices picking up their envelopes are kept apart, so that a sender waiting for memory never waits behind a device ([section 8.3](#83-bounded-cache-and-backpressure)). The writes to the post office's storage cannot be kept apart: a device's acknowledgement is written as an envelope is. So:

- Nothing a post office does with a request before the request's body has been read waits for another request's writes. The room for an envelope is checked against the shares and reserved in memory, and written to storage together with the envelope; a request writes only after its body has been read. When a sender's body is read tells it nothing.
- Every request that writes to the post office's storage, from a device or another post office, is answered on a step: envelopes, uploads and their parts, deliveries, return notices, acknowledgements, prekeys and prekey claims, blocks, address records, push handles, settings, reports from devices and from other post offices, cosignatures and registrations.

  The step counts from the request's anchor: the end of the last phase of the request whose length the requester can choose. That is the last byte of its body read, or, when its body is not read, the moment its headers have been checked, and later the end of any other such phase:
  - fetching the descriptor of the requester's post office to check its signature;
  - the answer of another post office the request is passed on to, which the requester may run (a delivery or a prekey claim for its recipient);
  - a copy of the same envelope that the request waits for;
  - work that takes as long as the size of what the requester sent (checking a resumable upload when its last part has arrived, writing an envelope to stable storage, checking signatures of records and prekeys).

  After its anchor a request gets only work whose length nothing the requester chose decides, and its answer, whatever it is, waits for the end of the first whole step after that work is done. A requester can end its phases where it likes, but not where the step falls after them, so a wait for other writes that is shorter than the step, a recipient's acknowledgement included, never moves its answer.
- An envelope is checked as it streams in (its encoding, its shape and its hash), so no work in proportion to its size follows its last byte. A repeat (item 4) is answered one step after its headers have been checked; a copy that waited for another (item 4) is answered when that one is.
- The step is longer than the post office's writes take, and the same for every request. A post office measures how long a write takes, from the moment it asks for the storage, its wait behind other writes included, to its commit, and how long other work holds the storage (the reference post office: truncating its write-ahead log). It keeps the step above that: the reference post office takes 100 ms, or twice the 99.9th percentile of the last hour's times if that is longer and the hour had at least 1,000 of them; the step changes at most once an hour, falls only to what the busiest hour of the last 24 needed, is kept across restarts, and is at most 5 s (storage slower than that is reported to the operator, at most once an hour, as the step no longer hides its writes). The step then shows the load of the whole post office, never one recipient's.
- A device's acknowledgements are written in batches with other devices', so a device that is online does not take the writer once per envelope.
- The only answer off the step is the refusal of a request because too many of the requester's own requests are in flight at once (429 `rate-limited`, [section 9.2](#92-authentication)): it is given when the headers have been checked, before the step starts, and it counts only requests of the same device and address, of the same post office, or for requests that cannot be authenticated from their headers, of the same network. It shows nothing of a recipient.

### 8.3. Bounded cache and backpressure

The operator of a post office sets the size of the cache. The post office reserves that storage when it starts, so other data cannot take it later, and MUST NOT store more envelopes than fit in it, however many addresses it serves and however many envelopes wait. The rest of its storage (addresses, keys, prekeys) grows with the number of addresses, not with traffic. The cache holds only envelopes; it is a temporary store, not an archive. Return notices are small and kept apart from it, within bounds of their own ([section 8.4](#84-returns)).

- Expiry runs continuously in small steps, so an expired envelope leaves the cache soon after it expires and its return goes out within minutes.
- When a delivery would not fit in the cache, or in the share of the cache its sender may use ([section 13.4](#134-cache-fairness)), the post office answers HTTP 503 with error `cache-full` and a `Retry-After` header. Others keep sending while one sender waits.
- `Retry-After` says when the sender can succeed, from nothing that depends on the recipients' devices. For a full share it is when enough of the share's charges end: up to 7 days and an hour ([section 13.4](#134-cache-fairness)). For a full cache, or a full part for other post offices, it is the next full hour, when the space that envelopes left during the hour before counts as free again; every refusal in that hour names the same moment. It is at least 10 seconds, and the post office adds up to 20% at random (the reference post office: at most 12 minutes) so that refused senders do not all return at once.
- A post office never holds memory for bytes a client has not sent. It authenticates a request from its headers ([section 9.2](#92-authentication)), answers a retry it remembers before reading its body ([section 8.2](#82-storing-an-envelope)), reserves room in the cache for the declared size of the body (of a resumable upload: of each part, [section 9.5](#95-send-an-envelope)), charged to the sender's share at once, and then streams the body into the cache in chunks, with one small buffer per upload (the reference post office: about 144 KiB). Only bodies of at most 1 MiB that cannot be authenticated before they are read are held in memory, within a pool of their own and a cap per client network.

  Everybody can send such bodies, and registrations are among them, so a few networks must not hold the pool. The reference post office gives it a sixteenth of its memory, at least 16 MiB. Bodies of up to 256 KiB, which every registration is, take at most 512 KiB per IPv4 address or IPv6 /64 and 1 MiB per /24 or /48; larger ones, up to 1 MiB, are counted apart, at most 1 MiB and 2 MiB, and together take at most a quarter of the pool. While more than half of the pool is taken, such a body must arrive at 4 KiB/s on average after the first 30 seconds instead of 1 KiB/s ([section 9.2](#92-authentication)).
- A post office bounds the uploads in flight: per sender address and per other post office (by registrable domain, [section 13.4](#134-cache-fairness)), and, for uploads whose request it cannot authenticate from its headers, per client network by count and by declared bytes (the reference post office: 4 per address, 64 per other post office, 16 per IPv4 address or IPv6 /64 and 64 per IPv4 /24 or IPv6 /48, and per network at most 1/8 of the cache, 1/4 per wider network). Uploads authenticated from their headers count only against their sender or their post office, so users behind one carrier's NAT address do not crowd each other out, and a post office on one address has all of its own. Above them it answers 429 `rate-limited` with `Retry-After`.
- A post office that is short of memory answers 503 `cache-full` with a short `Retry-After`. Senders, devices picking up their envelopes and the post office's own calls that deliver returns have memory budgets of their own that never lend to each other, and none waits behind another's queue (the reference post office: 1 MiB for the return calls; of the memory left after them and the pool for bodies it cannot authenticate first, a quarter for pickups and for devices managing their address, the rest for senders and other post offices).
- What an upload sets aside in such a budget is more than the buffer it reads into: the reference post office counts 160 KiB for each, two chunks of 64 KiB and 32 KiB for checking the envelope, so a budget has room for as many uploads at once as it holds 160 KiB. A body held in memory is counted as it arrives: 4 KiB first, then twice as much each time that is full, up to the declared size.
- What a post office keeps to count shares and recognise repeats is bounded by what may send, not by traffic. The reference post office keeps one charge row per party and full hour in which charges end ([section 13.4](#134-cache-fairness)): one per own address, one per own domain, one for the total, and per other post office one for its domain, one for its return notices and one for each of 64 buckets of its senders. The parties of other post offices are bounded per class by the size of the cache, however many post offices send (per 4 KiB block of the cache, 1/256 bucket and 1/4096 domain or post office with return notices, at least 1,024 and 256); a party past its bound is charged in one of 64 overflow groups of its class and shares the group's share until a place frees. So the charges take at most (own addresses + own domains + 1 + buckets + 64 + 2 × (domains + 64)) × 169 rows of about 88 bytes: about 1/60 of the cache, plus about 15 KiB per own address.

  Repeat tags are bounded per party by what its share lets it send in 7 days, so a party within its share never loses one, and per class (own senders, other post offices, their return notices) by the size of the cache (the reference post office: one tag per two 4 KiB blocks of the cache, per block and per four blocks, each at least 65,536; about 190 bytes each, at most about 8% of the cache). Above a bound the party's own oldest tags go first, or, for a class, those of the party of the class that holds the most, so a flood pushes out only the flooder's tags.
- An envelope that can never fit, because it is larger than the cache or than the share of its sender, is answered 413 `too-large`. The sending device does not retry; it moves the letter to Returned.
- A post office that cannot write its cache (a failed disk) answers 503 `office-down` with `Retry-After` until its operator repairs it.
- The sending device keeps the letter and retries automatically, not before `Retry-After`. The sender's post office passes the recipient's `Retry-After` through. Nothing is lost, because the sender's device holds the letter until delivery or return.
- If a post office loses envelopes it accepted (a failed disk, a database that came back without its cache), it sends a return with reason `lost` for each one it still knows and no device acknowledged. Envelopes it does not know any more, after a restore from a backup, are lost without a word.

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
| `lost` | The recipient's post office could not keep the envelope ([sections 8.2](#82-storing-an-envelope) and [8.3](#83-bounded-cache-and-backpressure)). | Sends the letter again automatically, sealed anew for the recipient's current devices, in an envelope with a new `envelope_id` ([section 7.2](#72-sealing)). It goes on trying for 7 days from the first time an envelope of the letter was accepted, and then moves the copy to Returned. |
| `closed` | The address was closed while the envelope waited ([section 5.3](#53-domains-hosted-for-their-owners)). | Moves its copy to Returned, like any return, and shows the contact as closed. |

The sender's app shows a returned letter at its next delivery hour. A return carries no content. The sender's post office passes it to the sender's devices.

**A letter not accepted yet.** The 7 days run from the moment the post office accepts the envelope, never from when the letter was written. A letter that no post office has accepted, because the app was closed or there was no connection, waits on the device without a time limit and leaves when it can, also a month later.

- **An envelope that grew too old.** The device keeps the time at which it claimed the prekeys. It sends an envelope for at most 6 days from then, which leaves a day to the bound of [section 6.3](#63-prekeys). After that it leaves the envelope behind and seals the letter anew, with new prekeys and a new `envelope_id`. `written` stays.
- **It may have arrived.** An envelope was not accepted if every try of it was answered with a 4xx other than 408 or with a 503, and a code of the protocol other than `office-down`. After any other outcome (no answer, 408, `office-down`, another 5xx, an answer without the protocol's error body, a 2xx other than 202) it may have been.
  - Before the device seals such a letter anew, it reads its inbox to the end, in the same run of the app. A return for the envelope left behind shows that the letter was accepted and settles it by the table above.
  - The new letter names the envelope in `earlier` ([section 7.1.3](#713-earlier-envelopes)).
  - Once the new envelope is sealed, a return for one left behind says nothing about the letter any more.
- **It comes back** without having been accepted in two cases only:
  - on an answer that settles it: `no-such-address` with its proof, `no-post-office` for a domain the client knows nothing of ([section 5.2](#52-is-this-address-secure)), `address-closed`, `too-large`, or the person's refusal of a changed key;
  - after 7 counted days on which the reason lay with the recipient (below). Otherwise the person would never learn that the letter cannot arrive.
- If an envelope that may have arrived can no longer be sent and the device's own post office does not come back, the client SHOULD let the person take the letter back to Drafts, and say that it may have arrived.

**Counted days.** A client SHOULD keep a count and the time of the last counted try, and nothing else. A try counts if at least 24 hours have passed since the last one that counted, the device's own post office answered it, and the reason lies with the recipient. The seventh brings the letter back. The count starts at 0 again when the letter goes a new way: the person accepted another key, or the recipient moved.

| Counts | Does not count |
|---|---|
| `office-down` with status 502: the other post office ([section 9.2](#92-authentication)) | `office-down` with status 503: the device's own |
| `no-prekeys`, and a claim without a usable prekey for any device | no connection, or no answer |
| `stale-record` for the letter just sealed anew | an answer without the protocol's error body, whatever its status: it comes from something in front of the device's own post office |
| a record, a proof or a prekey that does not verify | a proof that fails because the device's own clock is wrong ([section 16.8](#168-monitoring-by-the-owner)) |
| an identity key the letter must not follow, while the person has not decided | the key of a QR code that is still being checked against the address |
| `no-post-office` for a domain known to have one | `cache-full`, `rate-limited`, `first-letter-limit`, `slow-upload`, and any other 5xx but `no-prekeys` |
| `bad-request` for the envelope, and any other 4xx with a code of the protocol, codes the client does not know included | `unauthorized`, `device-waiting`, and `forbidden` while the client knows that the domain of its own address is not served |

A day on which the app was closed has no try, so it does not count.

**The hidden copy.** The device that sent a letter keeps a hidden copy of it. It MUST keep the copy for at least 16 days after its post office answered that the letter was accepted, and MUST NOT delete it before a later fetch of its inbox to the end. Such a fetch:

- began after those 16 days: it counts from when it began, not from when it ended, since only a fetch that began after them is sure to hold every return that came within them;
- went on to the last page (no `more`, [section 9.6](#96-receive-envelopes));
- and the device took every return notice on its pages and acted on it.

Envelopes on those pages that the device leaves for later, or to the owner's other devices, do not hold the copy: only the returns count. A letter sent again in a new envelope starts the 16 days again.

The 16 days are the longest a return can be on its way: 7 days that the envelope waits, 7 more in which the recipient's post office tries to deliver the return, and 2 for a post office that was down when the envelope expired, and for clocks. The person sees nothing of this; a letter in transit is not shown as waiting or as delivered.

Because no return means the letter was picked up, a lost return loses a letter silently. Therefore:

- The recipient's post office records the return in the same step that removes the envelope, so a crash or a restart between the two cannot lose it.
- It sends the return to the sender's post office ([section 10.4](#104-returns)) and retries with growing delays, honouring `Retry-After`, until 7 days after the envelope expired, and for at least 2 days: a post office that was down when the envelope expired makes the return as soon as it is back. It gives up only on the answers 400, 403, 404, 409, 410 and 413; anything else (a network error, 401, 429, 5xx) is retried. A post office that answers 400 to the reason `lost` (one that does not know it yet) gets the return again as `expired`.
- It keeps one queue of returns per sender domain and works on the queues side by side, each for a bounded time per round. A post office that does not answer, or answers 429 or 5xx, stops its own queue until the next round (or `Retry-After`); it never holds up the returns for other domains, and returns waiting behind it do not age faster. The reference post office reports the returns it gave up on and the age of the oldest waiting one in its metrics, so the operator sees a stuck queue before its returns are lost.
- The sender's post office does not count return notices against its envelope cache, so a full cache never refuses them. It MAY cap the return notices it holds from one other post office and answer 503 `cache-full` with `Retry-After` above the cap; the reference post office keeps them within a reservation of 1/32 of its cache (at least 16 MiB) and allows one other post office its domain share of that reservation. The cap counts the notices one post office left over their 30 days, picked up or not, like a share ([section 13.4](#134-cache-fairness)), and the reservation is credited hourly like the cache. A notice it took before that comes again from the same post office (the answer was lost) is answered 202 again, outside the cap, like a repeated envelope ([section 8.2](#82-storing-an-envelope)).
- It MAY also cap the notices one other post office leaves for one address, far above what comes back to a person who writes letters. It answers 202 to those above that cap and drops them: a refusal would stop the queue in which the returns for its other people wait. The reference post office takes 1000 at once, and 1000 more over 30 days.
- The sender's post office keeps a notice until each of the sender's devices has acknowledged it, and for 30 days if one does not come, so a sender who was away for a few weeks still learns of it.

There are no delivery receipts. No return within 7 days usually means that the letter was picked up; it can still come within the 16 days above. Only if the recipient's post office was down for more than a week after the envelope expired, or could not reach the sender's for all that time, or no device of the sender came for 30 days, does a letter get lost without a word.

Letters from a sender the recipient has blocked are discarded silently and do not produce a return ([section 14](#14-what-a-post-office-sees-and-stores) says what that can show).

### 8.5. Between the owner's devices

An envelope does not always reach every device of the recipient. The post office deletes it once one device has acknowledged it and the others have not picked it up in time ([section 8.2](#82-storing-an-envelope)), and a sender leaves out devices that have no prekey ([section 9.4](#94-claim-prekeys)). The owner's devices therefore pass letters to each other.

- Synchronisation between the owner's devices is not part of the post office protocol. A post office MUST NOT take part in it and never stores letters for it.
- A client SHOULD synchronise directly over the local network when the devices are near each other.
- A client SHOULD also synchronise through an end-to-end encrypted copy in the user's own cloud storage (for example iCloud or Google Drive) when the user has more than one device. The key for this copy is kept in the platform's end-to-end encrypted keychain, next to the identity key ([section 6.1](#61-identity-key)). The storage provider sees only encrypted files under names that reveal nothing (keyed hashes and counters), their sizes and when they are written and deleted ([SYNC.md, section 4.7](SYNC.md#47-cloud-copy)).
- A letter shows on all of the owner's devices once it shows on one of them. The devices carry out the same delivery hours, at the times of the owner's schedule, and each shows the letters that reached the post office before its time, also on a device that carries it out late. A letter that another own device has shown, or that reached the post office before a delivery hour this device already carried out or was not set up for, shows at once; any other waits for the device's next delivery hour, like any other letter ([SYNC.md, sections 6.7](SYNC.md#67-devices-and-settings) and [7.1](SYNC.md#71-delivery-hour)).
- What the devices share, how they merge it, the local network protocol and the format of the encrypted copy are specified in [SYNC.md](SYNC.md). Clients MUST follow it, so devices of different platforms and vendors of one person synchronise with each other.

## 9. Client API

All client requests go to the client's own post office over HTTPS. Request and response bodies are CBOR (`application/cbor`).

### 9.1. Registration

A post office runs registration in one of three modes:

- **attested**: only an app the post office names, on a real device, signed in with Apple or Google. Public post offices use this mode; the DearPost post office does. Any post office can check an iPhone or Mac app this way, since App Attest and Sign in with Apple verify with public keys; the answers of Play Integrity can be read only with the credentials of the app's developer.
- **closed**: a new address only with the operator's grant of exactly that address (**Kept names** below), which lets one person in: the operator vouches for them, so the request needs no challenge, sign-in or attestation (`"kind": "none"`). Every request without a valid grant is answered `403 forbidden`, whatever its address, before any check of its signatures. Rebinds ([section 6.7](#67-losing-everything-and-rebinding-an-address)) still work, and the challenge endpoint serves them.
- **open**: anyone may register with `"kind": "none"`. Only for tests and private post offices.

The descriptor states the mode ([section 5.1](#51-finding-a-post-office)): an app asks for a sign-in only at an `attested` post office, and at a `closed` one registers only from a link with a grant.

Registration creates the address, the first device certificate, the signed address record and the first batch of prekeys. Neither request is signed by a device, since the device is not known yet.

1. `POST /v0/register/challenge` with an empty body answers `{ "challenge": bstr, "expires": uint }`. The challenge is opaque, valid for exactly 10 minutes from when the post office issued it, and serves one request.
2. `POST /v0/register`:

```
register-request = {
  "record": address-record,          ; version 1, exactly one device, active from the post office's now, nothing revoked;
                                     ; for an address the person takes back, the one after its last (section 6.8)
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

**Accounts.** The post office stores only HMAC-SHA-256 of the provider and the stable account identifier (`sub`) under a secret key of its own, never the identifier, the e-mail or the name. It counts the addresses an account holds. A post office MAY limit them, but SHOULD NOT refuse an account for good. At the DearPost post office an account has 3 **places**:

- An address in use holds a place, also while its deletion waits.
- A deleted address holds its place for a while longer, because its name is used up for good. The place comes back 7 days after the request for the first 3 deletions, which is when the address is deleted, 30 days after it for the next 3, and 365 days after it for any further one, counting the deletions of the last 365 days. If reports about the person still count ([section 13.3](#133-reports)), it comes back 30 days after the request at the earliest. The answer to the deletion says when ([section 6.9](#69-deleting-the-address)).
- An address left for another post office gives its place back by the same steps, counted from the day the person left.
- Addresses on a domain hosted for a person who registered with the same account ([section 5.3](#53-domains-hosted-for-their-owners)) have 10 places of their own, with the same steps. They hold none of the others and do not count for the device. An address keeps the kind of place it was registered with when it changes.
- A change of an address ([section 6.8](#68-changing-the-address)) takes no place and has limits of its own.

Without a free place the answer is `403 account-limit`. Its `until` is when the next place comes back. Without `until`, addresses in use hold every place: the person deletes one or registers at another post office, and the client says so.

**Devices.** A post office MAY limit registrations per device without learning who the person is: two DeviceCheck bits on iOS and the three device recall bits of Play Integrity on Android count the device's registrations within a window, across reinstalls and accounts.

- Apple and Google tell only the month (UTC) in which a count was written last. The post office reads it as the first day of that month. The count is over when the window has passed since then, but not before that month ends: otherwise a device could register without limit on the last days of a long month. The DearPost post office uses 30 days, so a device waits until its month is over, for a count written in February until 2 or 3 March, and at most 31 days, after a registration on the first of a month of 31 days. `403 device-limit` names the time in `until`.
- The new count is written only after the address is created, so a refused or failed request never uses up the device's allowance. Writing it is best effort: if Apple or Google do not answer, the address stays.
- Device recall is open only to eligible apps ([Google's documentation](https://developer.android.com/google/play/integrity/device-recall)) and is evaluated only for devices Play can identify, with a Play-licensed account. A verdict without recall, or with recall not evaluated (`"values": {}`), is not limited per device; such a token cannot be used to write recall, and the post office counts these registrations only in aggregate. On Android, protection against device farms thus rests on the account limit, device integrity and recent device activity.
- The count is read before the address is created. On iOS the bits are read again just before the new count is written, and the post office writes one more than the highest count it saw; Play recall comes only inside the token and cannot be read again.
- A post office allows at most 2 registrations in flight per network (an IPv4 address or an IPv6 /64; beyond that `429 rate-limited`). A request takes its place only once its body has arrived, so requests that stall their bodies cannot block registration for everyone behind the same address. The body has no time limit of its own: it is read by the rules of [section 9.2](#92-authentication), as any body of a device, so one that stalls or comes too slowly is answered 408 `slow-upload` and a slow line still gets through.
- Registrations that race each other can still read the same count, so one device gets at most the device limit times the number of registrations it has in flight at once: with a limit of 3, at most 6 addresses for a device registering from one network, 12 from two networks at once, and every 3 of them need their own Apple or Google account. The account limit is exact.
- To keep the first request small, a registration or a rebind commit carries at most 10 one-time prekeys (`400` otherwise); a device that keeps more uploads the rest with `POST /v0/prekeys` once it is active.

**Order of checks.** The post office checks the public name rules ([section 4.2](#42-reserved-names)), on a hosted domain the grant and the room left ([section 5.3](#53-domains-hosted-for-their-owners)), and whether the challenge was used, before it contacts Apple or Google, so refused requests cost nothing outside. Whether a name is issued, looks like an issued name ([section 4.3](#43-no-reuse)) or is kept privately ([section 4.2](#42-reserved-names)) is checked only after the sign-in, the attestation and the device limit, and all three get one answer, `409 name-taken`. Until then, requests for any name the public rules allow get the same answers, so nobody can test names without the app and an account, and a device over its limit learns nothing about names.

A post office limits how many names it refuses one account: past the limit, every name the account asks for is answered `429 rate-limited` with `Retry-After` (the DearPost post office: 20 names a day). It takes one of the account's refusals before it checks the name, in one step with the check of the limit, and gives it back if the name is free, so requests of one account that arrive together learn no more names than the limit. The first prekeys are stored with the address.

**Kept names.** The person a name is kept for registers it with the operator's **grant**: a one-time code of 16 random bytes for exactly one address on one of the post office's own domains, valid for a time the operator sets (the DearPost post office: 10 minutes unless the operator gives another, at most 7 days), so the operator makes it when the person is ready to register. The request carries the code in `"grant"`; a request for that address without it, or with another code, is answered as before (`409 name-taken`; at a `closed` post office `403 forbidden`), and the registration uses the grant up, whether or not the name was kept.

At a `closed` post office the operator may grant any name, kept or not, and the grant is the only way in (above); the name must still be free, or be of an address whose person left for another post office and comes back to it ([section 6.8](#68-changing-the-address)). The public name rules and every limit still apply, except that the operator may grant a name reserved only for the post office's own service, such as `postoffice`, to have an address that answers its service addresses ([section 5.4](#54-service-addresses)); a request for such a name with a grant is checked like one for a kept name. A name of mail operations, a service name of section 5.4, a test or example name, the project's name or a slur is never granted. A new grant of a name voids the code before it.

**Beyond the limits.** The operator may make a grant that also passes the limits of the account and the device, for a person whose case the limits did not foresee. The registration with it checks and uses neither the places of the account nor the count of the device, and its address holds no place. Everything else stays: the sign-in, the attestation, the name rules and the limit on refused names. Nothing on the wire tells such a grant from another.

The post office keeps only keyed hashes of the address and of the code, and whether the grant passes the limits. The operator gives the person a link that opens the app: `https://dearpost.app/register#name=<address>&grant=<code>`, the address percent-encoded and the code in unpadded base64url, both in the fragment, which a browser never sends to a web server, so neither appears in a server's log. A post office with an app of its own uses that app's link.

**Retries.** The app keeps the exact bytes of a register request until the post office answers it, with the address or a refusal, and after a lost answer sends those bytes again, never a request built anew: ML-DSA signatures are randomized, so a request built again is other bytes. The same bytes create nothing new, add no prekeys and are answered `201` again, however late and even while registration is closed: the post office compares the record with the one it holds before any check that depends on the time (the expiry of the prekeys, `active_from`, the challenge) or on its settings, so an app never reads a refusal for an address that exists and drops its keys.

An app that lost the bytes, say in a crash, builds the request again from the same device certificate. On an attested or open post office, a validly signed request for an existing address whose record says what the stored record says, apart from its signatures and those of its device certificate, under the same identity key, is answered `201` with the stored record and changes nothing ("already yours"). Only the holder of the identity key can sign it, so it tells no one else that the address exists. A closed post office answers only the same bytes.

**Age of a request.** The app takes the device's `active_from` from the post office's clock, never its own, which may be off by hours: in attested mode the challenge's `expires` minus 10 minutes, in open mode and with a grant at a closed post office the `Date` of the post office's answer to `GET /.well-known/dearpost?domain=<domain>` at its API base. The post office refuses a request whose `active_from` is more than 5 minutes ahead of its clock (`400 bad-request`) or more than 15 minutes old, the 10 minutes a challenge lives plus 5 minutes of clock skew (`403 request-expired`), on open post offices too, and checks the age again just before it stores the address.

At that check the request must have at least 1 minute left before it is too old. In its last minute a copy of it that passed the check a little earlier may still be storing the address, so the request is answered `503 unavailable`, with `Retry-After` until it is too old, and `403 request-expired` only from then on. The post office must store the address within 30 seconds of the check; if it cannot, it stores nothing and answers `503 unavailable`. So a request held up on the way never creates an address after the app has given up on it and dropped its keys, which would take the name forever and use up one of the account's places, nor after a copy of it was told `request-expired`.

The app builds a request from a device certificate at most 5 minutes old, so it has time to attest the request and sign in. A certificate kept from an earlier request that is older than that is first sent once more as it is, without an attestation: "already yours" if a request with it created the address, a refusal otherwise (on an attested post office `challenge-expired`, as the request has no challenge); then the app takes a new `active_from`. The refusal says only that no request with that certificate had created the address yet: one may still be on its way.

An app that kept the bytes of a request sends them again after `503`; if the post office answers `attestation-failed` because the request attested a new App Attest key, which the post office keeps, the app builds the request again with an assertion.

An app answered `409 name-taken`, `403 account-limit`, `403 device-limit` or `403 forbidden` for a request of its own looks its address up, signed by its device ([section 9.3](#93-look-up-an-address)): an earlier request of it with another `active_from` may have created the address, using up the name, the account's or the device's last place, or the grant (of a hosted domain, or of the operator). If the post office holds the address under the app's identity key with this device, the address is the app's, and the device takes the certificate the post office holds.

`request-expired` means that the request did not create the address and that no copy of it ever will. Its error body carries the post office's time as `"time"`: the app builds a new request with `active_from` from it, and in attested mode with a new challenge. The app keeps a device certificate at most 5 minutes old for a new request (above), so a request built again after a crash says what the first said. An app that gets no answer at all keeps the bytes, sends them again later, and treats the address as unknown, never dropping its keys, until the post office answers.

| Status | `error` | Meaning |
|---|---|---|
| 201 | | Created. The body is a `lookup-response`. |
| 403 | `forbidden` | Registration is closed and the request carries no valid grant of its address, or a hosted domain without a valid grant. |
| 403 | `challenge-expired` | The challenge is missing, expired or used. Fetch a new one. |
| 403 | `request-expired` | The device's `active_from` is more than 15 minutes old. The request created nothing, and no copy of it ever will. Build the request again with `active_from` from `time`, the post office's time. |
| 403 | `attestation-failed` | The attestation or the sign-in token is not valid. |
| 403 | `account-limit` | The account has no free place. `until` says when one comes back; without it, addresses in use hold them all. |
| 403 | `device-limit` | The device has used up its registrations. `until` says when it may register again. |
| 409 | `name-taken`, `name-reserved` | Choose another name. |
| 409 | `conflict` | The device still belongs to an address the person left here in the last 7 days, or the last record of the address taken back changed ([section 6.8](#68-changing-the-address)). |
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

base64url is unpadded.

`DearPost-Body-SHA256` repeats the `body_sha256` the signature covers, so a post office can check the signature before it reads the body, and the body against the hash after reading it. Clients and post offices MUST send it. A post office MAY accept a request without it if its body is at most 1 MiB, within tighter limits on bodies it cannot authenticate before reading them ([section 8.3](#83-bounded-cache-and-backpressure)), and answers a larger one without it with 400 `bad-request`. The only request whose signature a post office cannot check from the headers is one by a device that is not yet in the address record it uploads ([section 9.7](#97-device-management)).

The signature is made as in [section 3.2](#32-encoding) with object type `request` over:

```
request = {
  "host": tstr,                      ; the post office the request is made for (below)
  "method": tstr,                    ; e.g. "POST"
  "path": tstr,                      ; escaped path without the query
  "time": uint,                      ; as in DearPost-Time
  "nonce": bstr .size 16,
  "body_sha256": bstr .size 32,      ; SHA-256 of the body, of the empty string if none
  "signer": tstr                     ; the DearPost-Device (or DearPost-Office, DearPost-Identity) header value
}
```

**The host.** `host` names the post office a request is made for, so that no other one can use it. A person who moves takes their device and identity keys along ([section 6.8](#68-changing-the-address)): without `host`, the post office they left, or the one that hosted their domain before, could pass a request on to the new one within its 5 minutes and read the person's inbox there.

- It is the host of the URL the request goes to, which is the `api` of the descriptor followed by the path: ASCII in lower case, without a dot at the end, and followed by `:` and the port in decimal unless the port is 443. `https://Post.Example.org/` gives `post.example.org`, `https://post.example.org:8443` gives `post.example.org:8443`. An IPv6 address keeps its brackets.
- A client signs for the URL it sends the request to, and MUST NOT sign it again for the target of a redirect: a post office could point there at the one the person moved to.
- A post office verifies the signature with the host of its own `api`, and with earlier ones for as long as devices may still use them. It takes them from its configuration, never from the request: whoever passes a request on writes its `Host` header and those of proxies as they like. A request signed for another host is answered 401 `unauthorized`.
- Until the public release of the apps a post office may also accept a request signed without `host`, as test versions of the apps made them; a client MUST NOT make one, not even when a request with `host` is refused.

**The query is not signed.** It only says how much of an answer the client wants (`kt_since`, `since`, `from`, `to`), and the client checks the answer against what it asked for ([section 16](#16-key-transparency)). Anything that changes what a request does belongs into the path or the body.

**Signed by the identity key.** A person who lost every device still has the identity key, from the recovery code, but no device key. These requests may be signed by the identity key of an address instead of a device key:

- `GET /v0/address/{address}` of that same address ([section 9.3](#93-look-up-an-address));
- `POST /v0/rebind/cancel` with the record of that address, by the identity key a rebind on hold replaces ([section 6.7](#67-losing-everything-and-rebinding-an-address));
- for an address left for another post office, `POST /v0/move`, `POST /v0/address/delete` and `POST /v0/address/delete/cancel` (sections [6.8](#68-changing-the-address) and [6.9](#69-deleting-the-address)), by the identity key of the address the person left last: one left before a rebind keeps the replaced key, which signs none of them.

While a rebind of the address is on hold, the identity key of the address is, for the first two requests, the one the rebind replaces, never the new one. Such a request carries `DearPost-Identity: <address>`, the address lowercased ([section 4.1](#41-syntax)), in place of `DearPost-Device`, and the other headers as above; `signer` is that address, and the identity key signs. A request that carries `DearPost-Device` is a device's, whatever else it carries. No other request may be signed this way.

The post office rejects a time more than 5 minutes away from its own and a nonce it has seen from the same signer within 10 minutes. It never forgets a nonce earlier to save memory: when it has no room for another one, it answers 429 `rate-limited` with `Retry-After`, first to the signers that take the most (the reference post office keeps 1,048,576 of them, for 10 to 20 minutes; while three quarters are taken, a signer with 500 of its own waits).

It also bounds the requests of each signer, whatever they ask for, far above what an app needs in its busiest hour (the reference post office: 12,000 an hour and 3,000 at once per device, and per address for requests signed by the identity key). Only a request whose signature verified counts, so nobody can use up the allowance of somebody else. Above it the answer is 429 `rate-limited` with `Retry-After`, and MAY come before the signature is checked.

Every answer, an error included, carries the post office's time from the clock it checks request times and signs tree heads with, twice: in the HTTP `Date` header and, as a Unix time, in a `DearPost-Time` header. A device compares it with its own clock to tell a wrong device clock from a refusal ([section 16.8](#168-monitoring-by-the-owner)). A client keeps the offset between it and its own clock and uses the corrected time for its requests. For the stamps of device synchronisation it never goes more than 24 hours ahead of its own clock, so a post office with a wrong time cannot freeze them ([SYNC.md section 5.1](SYNC.md#51-hybrid-logical-clock)).

Limits that apply before a request is authenticated count network sources: the address of the client, or, behind reverse proxies the post office trusts, the right-most address in `X-Forwarded-For` that is not one of them. IPv4 clients are counted per address, IPv6 clients per /64. Sources are kept in memory only, never stored or logged. A limit that would lock a device out of something it is entitled to (its own history, [section 16.8](#168-monitoring-by-the-owner)) counts only requests that fail authentication, never those that pass it.

A request body larger than 1 MiB MUST declare its length with `Content-Length` (otherwise 411), and SHOULD be sent with `Expect: 100-continue`, so that a refusal comes before the body. A body must keep arriving: a post office MAY cut off one that stalls or that arrives far slower than any real link. The reference post office allows 30 seconds without a byte, and expects on average 1 KiB/s from devices and 16 KiB/s from post offices after the first 30 seconds, the same for its answers to them (more for bodies it cannot authenticate first, while room for them is short, [section 8.3](#83-bounded-cache-and-backpressure)); a 64 kbit/s link is eight times faster than the floor for devices. A letter that is large for its link goes up in a resumable upload ([section 9.5](#95-send-an-envelope)) and comes down in ranges ([section 9.6](#96-receive-envelopes)), so a broken connection costs only the bytes in flight.

A post office may need the length of a smaller body too, since it sets the room for a body aside before it reads it: the reference post office answers 411 `bad-request` to every body whose length is not declared, as with `Transfer-Encoding: chunked`. So clients and post offices SHOULD declare the length of every body, and work it out before they send one they make on the way. A request to cosign MUST declare it whatever its size, and is answered 400 without it ([section 16.9](#169-witnesses)).

A post office that cuts off a body because it stalled or came below the floor answers 408 `slow-upload`. Nothing was wrong with the request: the client treats the answer as a lost one and sends the same bytes again after a delay that grows with each try, with random jitter, as after a broken connection. If the bytes were stored after all, the retry is a repeat ([section 8.2](#82-storing-an-envelope)): it is answered before its body is read, one step after its headers, and charged nothing. A client that goes away in the middle of a body gets no answer: the post office drops the connection and sends no other answer in place of one. Only a request that arrived whole and is malformed is answered 400 `bad-request`, and is not sent again as it is.

A post office answers as soon as it has decided, even before a body has arrived, and does not read a body it did not need afterwards: it closes the connection instead. It bounds the requests in flight and answers 429 `rate-limited` with `Retry-After` above a bound. A request it authenticates from its headers counts against its device and the device's address, or against the registrable domain of the post office that signed it; only a request it cannot authenticate before reading its body counts against the client's network, and so do connections. Clients behind one shared address (a carrier's NAT) are then not crowded out by one of them (the reference post office: 32 requests per device, 64 per address, and per network 256 per IPv4 address or IPv6 /64 and 1,024 per /24 or /48).

Errors are answered with a CBOR body:

```
error-response = {
  "error": tstr,
  "message": tstr,                   ; optional
  "move": move-pointer,              ; with address-moved; optional with address-closed (section 6.8)
  "record": address-record,          ; with address-moved: the last record of the address left; with
                                     ; address-closed only for the person's own requests (sections 5.3 and 9.3)
  "time": uint,                      ; optional, with request-expired: the post office's time (section 9.1)
  "until": uint,                     ; optional, with account-limit, device-limit and change-limit:
                                     ; from when the same request passes
  "kt_proof": kt-proof,              ; with no-such-address and address-moved, and beside record (section 16.7)
  "active_from": uint                ; with device-waiting: the device's active_from in the record (section 6.5)
}
```

`kt_proof` is present with `no-such-address` in answer to a lookup or a prekey claim, where it proves that there is no such address, with `address-moved`, where it proves `record`, and with `address-closed` where that carries `record`, and only there ([section 16.7](#167-proofs-for-senders)). The answer `no-such-address` to an envelope or an upload carries no proof and so proves nothing: the client looks the address up once and goes by that answer. Until one with a proof says the same, the letter waits, and the day counts ([section 8.4](#84-returns)).

`until` is a Unix time. A limit is never a dead end: the client shows the day, and without `until` the way on that is open now ([section 9.1](#91-registration)). A client that does not know the field ignores it ([section 3.2](#32-encoding)) and shows the refusal alone.

| `error` | Meaning |
|---|---|
| `no-such-address` | The post office exists and has no such address: with a valid proof, ordinary email. |
| `no-post-office` | The domain has no post office: ordinary email, unless the client knows the domain to have one ([section 5.2](#52-is-this-address-secure)). |
| `office-down` | The post office exists but does not answer. 502: the other post office. 503: the device's own (below). Never fall back to ordinary email. |
| `cache-full` | 503 with `Retry-After`: the recipient's cache, or the sender's share of it, is full ([section 8.3](#83-bounded-cache-and-backpressure)). |
| `too-large` | 413: the envelope is over the limit ([section 7.4](#74-maximum-size)) or can never fit into the recipient's cache. Do not retry. |
| `rate-limited` | 429 with `Retry-After`. |
| `slow-upload` | 408: the body stalled or came below the floor. Send the same bytes again with backoff, as after a lost answer. |
| `first-letter-limit` | 429 with `Retry-After`: the sender wrote to many new people today ([section 13.2](#132-first-letters)). The client keeps the letter in transit and sends it again later. |
| `no-prekeys` | No recipient device has a prekey right now. 503 with `Retry-After`. |
| `stale-record` | 409: the envelope is sealed only for devices that are no longer active, for example the devices a rebind retired. Fetch the record and prekeys again and seal again at once. |
| `unavailable` | A service the post office relies on (Apple, Google) does not answer, or it could not store a registration in time ([section 9.1](#91-registration)), or it has no memory for a history now ([section 16.8](#168-monitoring-by-the-owner)). 503 with `Retry-After`. Never fall back to ordinary email. |
| `address-moved` | 410: the person has another address now; `move` names it ([section 6.8](#68-changing-the-address)). The client checks it, and sends the letter there. |
| `change-limit` | 403: the account has used up its changes of address to a new name, or those on the person's own domains, which count apart ([section 6.8](#68-changing-the-address)). `until` says when the next ones come. |
| `device-waiting` | 403: the device is not active yet and may not act for the address ([section 6.5](#65-adding-a-device)). `active_from` says from when it may, unless another device confirms it sooner. A letter stays on the device and leaves then. |
| `address-closed` | 410: the address was closed when its domain passed to another owner, and is served again if the domain passes back ([section 5.3](#53-domains-hosted-for-their-owners)); or the person left it without a pointer, or deleted it (sections [6.8](#68-changing-the-address) and [6.9](#69-deleting-the-address)). The answer does not say which. Clients ask again at the next send. Never fall back to ordinary email on your own: the letter goes to Returned with reason `closed`, and `move` may lead to the owner's new address ([section 6.8](#68-changing-the-address)). |
| `challenge-expired`, `request-expired`, `attestation-failed`, `account-limit`, `device-limit` | Registration and rebind ([section 9.1](#91-registration)). |
| `no-such-domain` | The device's owner hosts no such domain here ([section 5.3](#53-domains-hosted-for-their-owners)). |
| `push-unavailable` | The post office cannot reach the push gateway right now ([section 9.7](#97-device-management)). 503 with `Retry-After`. |
| `not-found` | 404: the upload or item does not exist, or no longer ([sections 9.5](#95-send-an-envelope) and [9.6](#96-receive-envelopes)), or the post office holds no directory ([section 15.6](#156-confirmations)). |
| `conflict` | 409: an upload part at another offset than the one the post office holds, or while another request writes the upload (then with `Retry-After`). Also a record version that does not follow the current one. An envelope is never answered 409 `conflict`: a reused envelope id is a retry or another recipient's envelope ([section 8.2](#82-storing-an-envelope)). |
| `bad-request` | 400: the request arrived and is malformed. Do not send it again as it is, except a letter, whose tries are counted ([section 8.4](#84-returns)). |
| `internal` | 500: the post office failed at something of its own. The request may have been carried out: send the same bytes again with backoff. |
| `unauthorized`, `forbidden`, `name-taken`, `name-reserved` | As named. |
| `kt-unavailable`, `kt-behind`, `kt-fork`, `kt-rejected` | Key transparency, [section 16.12](#1612-generations-endpoints-and-errors). |

**Whose trouble it is.** A client counts days against the recipient only when the recipient's side is at fault ([section 8.4](#84-returns)), so a post office that passes a request on tells the two apart:

- Every failure of the other post office is `502 office-down`: no connection, no answer in time, no valid descriptor, a domain key that waits ([section 5.1](#51-finding-a-post-office)), an answer that is too large, does not verify or lacks the protocol's error body, a 5xx with `internal`, and a 503 with `office-down` of its own. `Retry-After` is passed on if the other post office sent one.
- Its own trouble is `503 office-down` with `Retry-After`, never 502: its database or disk, too many calls under way ([section 10.1](#101-request-signing)), a restart.
- What the other post office refuses with any other code, such as `no-prekeys`, `cache-full` or `rate-limited`, is passed on with its status and `Retry-After`.

Clients otherwise go by the code, not by the status.

Registration and record updates may also be refused by the key transparency log with `rate-limited` or `office-down`, both with `Retry-After` ([section 16.6](#166-pending-bindings)); nothing is stored then.

### 9.3. Look up an address

`GET /v0/address/{address}` returns

```
lookup-response = { "record": address-record, "kt_proof": kt-proof }
```

or 404 with `no-such-address` if the address does not exist at that post office, or `410 address-moved` with `record` and `move` if the person has another address ([section 6.8](#68-changing-the-address)), or `410 address-closed` if it is closed ([section 9.2](#92-authentication)). The record, `no-such-address` and `address-moved` all carry the proof of [section 16.7](#167-proofs-for-senders), and the post office accepts the query parameter `kt_since`. A client accepts none of them without a valid proof, from its first contact with the domain on. For addresses on other domains, the post office performs discovery and the lookup itself, naming the person who asks ([section 10.3](#103-look-up-and-claim-prekeys)), and passes the proof through unchanged. The other post office thus learns who asks before any letter is sent ([section 14](#14-what-a-post-office-sees-and-stores)).

A client that holds acceptances from the address ([section 13.2](#132-first-letters)) sends them along: `POST /v0/address/{address}` with the body `lookup-request = { "acceptances": [* acceptance] }` (at most 2) answers the same way, and takes `kt_since` too. A lookup with a valid acceptance from the address is answered even while the budget for addresses that do not exist is spent ([section 13.5](#135-prekey-claims)).

Lookups and prekey claims count the distinct addresses a person asks for ([section 13.5](#135-prekey-claims)).

**Own lookup with the identity key.** A person who lost every device, or a computer that is not in the record yet ([SYNC.md section 4.8](SYNC.md#48-adding-a-computer)), looks the address up with `GET /v0/address/{address}` signed by its identity key ([section 9.2](#92-authentication)), and takes `kt_since` as above. The post office checks the signature with the `identity_key` of the address's current record, or, while a rebind is on hold, with the `identity_key` of its `rebind.previous`, and answers as to a lookup by one of its devices: the `lookup-response` with its proof, `410 address-moved` for an address the person left, shown or not ([section 6.8](#68-changing-the-address)), or `410 address-closed` for a closed address ([section 5.3](#53-domains-hosted-for-their-owners)), with `move` if it has a pointer, and with its last record in `record` and the proof of it in `kt_proof`: the change to another address starts from it ([section 6.8](#68-changing-the-address)). Its own devices get the same, and nobody else the record. All of this holds also while the hosted domain of the address is suspended, for the devices of the address and for its identity key ([section 5.3](#53-domains-hosted-for-their-owners)).

Any other such request (a signature that does not verify, an address that does not exist at the post office, a `DearPost-Identity` other than the address of the path, a time out of range or a nonce seen before) is answered exactly as a lookup without a signature: `401 unauthorized`, with the same body and headers. Every address costs one read of a record and one signature check, whether it exists or not. So the request tells nobody but the holder of the identity key whether an address exists.

During a rebind hold the answer is the current record, which carries the rebind, so that the owner of the old identity sees it and can cancel it ([section 6.7](#67-losing-everything-and-rebinding-an-address)); the new identity's device reads the record as a device.

The post office limits requests signed by an identity key in memory: those that fail, own lookups and cancels together, per network ([section 9.2](#92-authentication)), and own lookups that pass per address, under a keyed hash (the reference post office: 120 failures an hour with a burst of 30 per network, and 30 lookups an hour with a burst of 10 per address). Beyond a limit it answers `429 rate-limited` with `Retry-After`, for a network that failed too often whatever the address. A lookup that passes never counts against its network, so nobody can lock an owner out by failing in their name or from their network.

### 9.4. Claim prekeys

`POST /v0/address/{address}/prekeys` returns one prekey for each active device of the address. One-time prekeys are deleted on hand-out, lowest `prekey_id` first ([section 6.3](#63-prekeys)).

```
prekey-bundle = { "record": address-record, "prekeys": [* prekey], "kt_proof": kt-proof }
```

An address the person left or that is closed is answered as in [section 9.3](#93-look-up-an-address). The bundle carries the same proof as a lookup, and the sender verifies it before sealing ([section 16.7](#167-proofs-for-senders)).

A device that has no prekey for this claim at the moment ([section 13.5](#135-prekey-claims)) is left out. The sender seals for the devices that are in the bundle; the others get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)).

The body is empty or `claim-request = { "acceptances": [* acceptance] }` (at most 2) with the acceptances the client holds from the address. A claim with a valid one comes from someone the owner wrote to: it gets one-time prekeys from a reserve kept for such claims ([section 13.5](#135-prekey-claims)).

Repeated claims for the same recipient without a letter wait longer each time ([section 13.5](#135-prekey-claims)). For an address at another post office, the sender's post office names the writer in the claim and passes the acceptances on ([section 10.3](#103-look-up-and-claim-prekeys)). It answers for that post office's failures as [section 9.2](#92-authentication) says.

### 9.5. Send an envelope

`POST /v0/envelopes` with the envelope as the body. Responses:

| Status | Meaning |
|---|---|
| 202 | Accepted by the sender's post office. Also the answer to a retry of an envelope already accepted, before the body is read and one step after the headers, whatever the shares ([section 8.2](#82-storing-an-envelope)). |
| 503 + `Retry-After` | `cache-full`: the recipient's cache, or this sender's share of it, is full. Retry after the given time ([section 8.3](#83-bounded-cache-and-backpressure)). |
| 503 + `Retry-After` | `office-down`: the device's own post office cannot take envelopes right now. Retry after the given time. |
| 502 | `office-down`: the recipient's post office does not answer or cannot take envelopes ([section 9.2](#92-authentication)). Retry later, not before `Retry-After` if there is one. |
| 503 + `Retry-After` | `no-prekeys`: no device of the recipient is active at the moment (below). Retry after the given time. |
| 413 | `too-large`: the envelope can never be taken. The letter goes to Returned. |
| 429 + `Retry-After` | `first-letter-limit`: the sender wrote to many new people today ([section 13.2](#132-first-letters)); or `rate-limited`: too many requests or uploads at once from this address or the client's network. Retry later. |
| 409 `stale-record` | The envelope has no key for any active device of the recipient. The app claims prekeys again. If the identity key is the one the letter was sealed for, it seals the letter again at once for the current devices and replaces the copy in transit. If the identity key changed ([section 6.7](#67-losing-everything-and-rebinding-an-address)), it MUST NOT seal the letter to the new key on its own: it shows the change and asks the person. The letter waits for their decision and comes back if they refuse the key, or after its counted days ([section 8.4](#84-returns)). A second 409 for the letter just sealed anew is a counted try: the app keeps the letter in transit and tries again later. |
| 410 `address-moved` | The person has another address ([section 6.8](#68-changing-the-address)). The app looks the old address up with its `kt_since`, checks the pointer, seals the letter again for the new address and sends it there. |
| 410 `address-closed` | The address is closed ([section 9.2](#92-authentication)), perhaps not for good. The letter goes to Returned with reason `closed`; it is never sent as ordinary email without the downgrade warning. |
| Other 4xx | Malformed or rejected. The letter stays in transit, is tried again later and comes back after its counted days ([section 8.4](#84-returns)). |

The recipient's post office accepts an envelope only if at least one of its keys is for a device that is active now. An address that has no active device at the moment (for example, its only device becomes active tomorrow) answers `503 no-prekeys` with `Retry-After`: there is nothing to seal for yet. So does a claim that gets no prekey of any device ([section 13.5](#135-prekey-claims)): the app keeps the letter and claims again. `409 stale-record` is only for an envelope sealed for devices that are no longer active while others are. Devices left out of an envelope get the letter from the owner's other devices ([section 8.5](#85-between-the-owners-devices)).

The envelope MUST be a letter: a post office rejects `"kind": "old-email"` with 400. The body MUST be the deterministic encoding of the envelope ([section 3.2](#32-encoding)), with the fields of [section 7.2](#72-sealing) only: these bytes are what the recipient's devices get, and a post office answers other bytes with 400. For a reply the client sends the acceptances it holds from the recipient in a header:

```
DearPost-Meta: <base64url(post-meta)>
post-meta = {
  ? "acceptances": [1*2 acceptance]  ; those the sender holds from the recipient, section 13.2
}
```

`post-meta` is deterministic CBOR of at most 4096 bytes; fields a post office does not know are ignored, and fields added later come here, never into the envelope. A request without acceptances has no such header. A resumable upload (below) carries the header on `POST /v0/uploads`: the post office keeps it with the upload and reads it when the envelope is complete.

Keys name fields exactly as written, case included: `Acceptances` is a field this version does not know. The post office answers 400 to a request with more than one such header, or with one that:

- is empty or malformed;
- is not the deterministic encoding of a map (every field, known or not, in its shortest form and with the keys in the bytewise order of their encodings, [RFC 8949, section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1));
- is a map with no field at all;
- has a field of this version without a value.

A meta that holds only fields the post office does not know is read as one without acceptances.

The header is not covered by the request signature ([section 9.2](#92-authentication)): an acceptance proves itself to the post office that issued it, by its tag, and names the writer and the recipient, so a changed or added one can only make the letter a first letter; a field added later MUST prove itself the same way. The envelope is a reply if one of the acceptances is a valid acceptance that the sender's post office issued, otherwise a first letter ([section 13.2](#132-first-letters)); nothing else the client sends changes that.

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

- `POST /v0/uploads` begins an upload and answers 201 with an `upload-status`. It answers like `POST /v0/envelopes` when there is no room for `size` bytes at that moment (503 `cache-full`, 413 `too-large`), 404 `no-such-address` for an unknown local recipient, and 429 when the address has too many unfinished uploads (the reference post office: 16, kept for 24 hours). The body is at most 4096 bytes; the post office answers a larger one with 413. The post office keeps no room for what has not been sent: it reserves the room for each part when the part comes, and charges it to the sender's share then. For a retry of an envelope already accepted ([section 8.2](#82-storing-an-envelope)), named by `sha256`, it answers 201 with `done` set, on the step like any write, and reserves nothing: there is nothing left to send. A later `GET` of that `upload_id` says `done` as well, and any part sent to it is answered 202.
- `PUT /v0/uploads/{upload_id}/{offset}` sends the next bytes, from `offset` on, signed with `DearPost-Body-SHA256` (required here). It answers 200 with the new `upload-status` while bytes are missing, and like `POST /v0/envelopes` once the last byte is in: the post office then checks the whole envelope against `size`, `sha256`, `envelope_id` and `to`, and stores or forwards it. A part at another offset is answered 409 `conflict`, and so is any part while another request writes the upload, with `Retry-After`. A part for which there is no room is answered 503 `cache-full` with `Retry-After`. What arrived before stays until the upload expires, so the device sends the same part again after the wait, and begins a new upload if this one is gone by then.
- After a broken part, or one answered 408 `slow-upload`, the post office keeps the whole chunks of 64 KiB that arrived. `GET /v0/uploads/{upload_id}` answers the `upload-status`: the device continues from `offset`. It says `done` when the envelope was accepted and only the answer was lost; any part sent to the upload is then answered 202, without its body.
- `DELETE /v0/uploads/{upload_id}` drops an unfinished upload and frees its room. An upload that does not exist, belongs to another address or expired is answered 404 `not-found`.
- `{upload_id}` is base64url. An upload is held only for the address that opened it. Parts may have any length; the reference client sends 1 MiB.

### 9.6. Receive envelopes

A device opens a WebSocket at `GET /v0/stream`, a request without a body: a post office may refuse one that announces a body (400 `bad-request`). The post office sends cached envelopes in the order it accepted them, and then streams new ones as they arrive. The device acknowledges each envelope by id after storing it, and the post office deletes it once all the devices it waits for have acknowledged it. Acknowledging an item twice, or an item the post office no longer has, is not an error.

Each WebSocket message is binary and holds one CBOR map:

```
stream-message = {
  "t": "item" / "prekeys-low" / "inbox-sent" / "record" / "ack",
  "item": inbox-item,                ; "item", office to device
  "count": uint,                     ; "prekeys-low": one-time prekeys left
  "version": uint,                   ; "record": the version of the address record now
  "ack": ack                         ; "ack", device to office
}
inbox-item = {
  "kind": "envelope" / "return" / "rebind" / "device" / "domain" / "address",
  "envelope": envelope,              ; kind "envelope", when at most 64 KiB, as the sender's device posted it
  "id": bstr .size 16,               ; kind "envelope": its envelope id
  "size": uint,                      ; kind "envelope": length of its encoding
  "return": return-notice,           ; kind "return"
  "rebind": rebind-alert,            ; kind "rebind", section 6.7
  "device": device-alert,            ; kind "device", section 6.5
  "domain": domain-alert,            ; kind "domain", section 5.3
  "address": address-notice,         ; kind "address", sections 6.8 and 6.9
  "report_tag": bstr,                ; kind "envelope", on first letters only, section 13.3
  "acceptances": [* acceptance],     ; kind "envelope", letters only, at most 2: section 13.2
  "accepted": uint                   ; kind "envelope", letters only: when this post office stored it, by its clock (section 7.3)
}
address-notice = {
  "id": bstr .size 16,               ; acknowledged like an envelope id
  "changed": lookup-response,        ; the owner changed the address (section 6.8): the current record, as of now
  "away": move-pointer,              ; the owner moved to another post office (section 6.8)
  "deletes_at": uint,                ; the address will be deleted then (section 6.9)
  "kept": bool                       ; the deletion was cancelled
}                                    ; exactly one of the last four
ack = { "kind": "envelope" / "return" / "rebind" / "device" / "domain" / "address", "id": bstr .size 16 }
```

Clients MUST skip items of a kind they do not know, and read on: the items behind one, and the end of the inbox, count as if it were not there. An item nobody acknowledges leaves when it expires.

A client can tell how long an item has waited by the post office's clock alone: `accepted` against the `DearPost-Time` of the answer ([section 9.2](#92-authentication)). A letter that waited 24 hours shows at once ([SYNC.md, section 6.7](SYNC.md#67-devices-and-settings)).

After the items that waited when the stream opened, the post office sends `inbox-sent`, once on each stream: everything it had stored for the device up to then has gone out on this stream, an envelope over 64 KiB by its `id` and `size`. A `prekeys-low` due at that moment and the `record` below come before it. What is stored meanwhile or later follows as it arrives. The message is a hint: a device that got it need not ask `GET /v0/inbox` as well while that stream is open, and a device that connected only to fetch its letters may close the stream. It says what was sent, not what the device keeps: an envelope the device has not fetched and an item it has not acknowledged come again on the next stream and in the inbox. A post office may not send it (older ones do not), so a device does not wait for it without a limit but asks the inbox instead.

When the record of the address changes ([section 6.4](#64-address-record)), for example when a device is added, confirmed or revoked, the post office sends a `record` message with the new `version` on every open stream of the address. The message is a hint and is not kept, so the post office SHOULD also send it once on each new stream, before `inbox-sent`, with the version the record has then: a device that was not connected learns that the record changed, for which there may be no item. A device that has another version than the message names looks the address up ([section 9.3](#93-look-up-an-address)) and checks the answer as it checks any lookup. It also looks the address up when a new stream names no version before `inbox-sent`, or does not send that either, as older post offices do. So a new device learns at once that another device confirmed it, and the other devices learn at once of a new device. Clients MUST skip messages of a type they do not know.

The post office reads the record and proof of `changed` when it hands the item out, so a device that was away gets a proof that is still fresh, and after several changes the last address. Such a message is larger than others, with about 7.5 KB per device of the person: a device takes messages up to 1 MiB.

An envelope larger than 64 KiB is listed by its `id` and `size` without the envelope. The device fetches it with `GET /v0/items/envelope/{id}` (`{id}` in base64url), which answers 200 with the encoded envelope. A broken download resumes with `Range: bytes=N-`, answered 206 with `Content-Range` (416 for a range past the end). Only a device the envelope waits for may fetch it; for others, and once it is gone, the answer is 404 `not-found`.

A device may offer the WebSocket subprotocol `dearpost.1` (`Sec-WebSocket-Protocol: dearpost.1`). A post office that selects it may send any message in fragments ([RFC 6455, section 5.4](https://www.rfc-editor.org/rfc/rfc6455#section-5.4)): a binary frame without FIN, then continuation frames, the last with FIN. A device that offers it reassembles each message from its frames and takes the message's type from the first; control frames may arrive between fragments. To a device that does not offer it, the post office sends every message in a single frame. The device sends its own messages in single frames. The reference post office sends fragments of 2 KiB, so that on a link at the minimum rate of [section 9.2](#92-authentication) a pong waits about two seconds behind a message. Without fragments a pong waits behind the whole message and may be dropped, so a device counts its stream alive, while a ping goes unanswered, as long as the message on its way arrives at the minimum rate.

A device holds at most two streams at once: a third closes the one that has been quiet longest with WebSocket status 1008 (policy violation) and the reason `replaced`, and the device does not reopen a stream closed that way. A stream that is to end, replaced or for another reason, ends after the message on its way, without `inbox-sent` if items are left; they come on the next stream. A post office may bound how often a device opens a stream (the reference post office: 300 an hour, 60 at once) and answers more with 429 `rate-limited` and `Retry-After`; the device waits as after a stream that broke. A device must take each message at the minimum rate of [section 9.2](#92-authentication), or the post office closes the stream.

When a post office shuts down it closes open streams with WebSocket status 1001 (going away), and while it shuts down it answers new stream requests with 503 `office-down` and `Retry-After`. The device reconnects after a delay with random jitter.

A device that cannot hold a connection open (for example, an app woken briefly by a push signal) uses `GET /v0/inbox` and `POST /v0/inbox/ack` with `{ "acks": [* ack] }`. The inbox answers one page:

```
inbox-response = {
  "items": [* inbox-item],    ; in the order the post office accepted them
  "more": bool                ; omitted when false
}
```

A page holds at least one item if any is waiting; the post office bounds its length and its total size (the reference post office: 100 items or 1 MiB, with envelopes over 64 KiB listed as on the stream). `"more": true` says further items wait: the device acknowledges this page and asks again. There is no cursor: a page always starts at the oldest item that waits, so an item the device leaves (of a kind it does not know, or an envelope it could not download or store) comes first again. A device that acknowledged nothing of a page with `"more": true` stops there and has not read its inbox to the end ([section 8.4](#84-returns)): what is behind comes over the stream, or once those items expired. A device may have at most two inbox requests and two item downloads in flight; more are answered 429 `rate-limited`.

A request may carry at most 1,000 acknowledgements; one with more is answered 400 `bad-request`. An acknowledgement counts only from a device the item waits for. Acknowledging an item that another device holds, or an envelope id for which the device holds nothing, changes nothing, and neither does an `ack` of a kind the post office does not know or with an id of another length. A device sends its acknowledgements one request after the other; it may have at most two such requests in flight, and more are answered 429 `rate-limited`. When the answer is lost, or the request refused, the device acknowledges the items again when they come again.

A client keeps the `report_tag` of a letter while the letter is in Requests, so that the person can report it ([section 9.8](#98-block-and-report)). Replies carry no tag: only first letters can be reported.

The `acceptances` of a letter are the post offices' statements that its sender wrote to this address. The client keeps, per correspondent, the longest-running current one from each post office, and sends them with its lookups, claims and letters to that correspondent ([section 13.2](#132-first-letters)). It cannot check their tags: only the post office that issued one can. It MUST check that each names the sender who signed the letter as `from` and its own address, or one it left, as `to`, and show a letter for which one does not as forged ([section 13.2](#132-first-letters)). The tag and the acceptances are stored with the cached item they belong to, so they reach only the devices of its recipient.

### 9.7. Device management

- `PUT /v0/address-record?kt_since=<version>` uploads a new signed address record (add or revoke a device) and answers with a `lookup-response`. Its proof carries the pending binding of the new version ([section 16.6](#166-pending-bindings)), with the steps from `kt_since`, the last version the device has verified (the previous version if absent). It answers `rate-limited` with `Retry-After` when too many versions of the address wait for the tree ([section 16.6](#166-pending-bindings)), when too many devices of the record wait for their `active_from` ([section 6.5](#65-adding-a-device)), and when the earlier versions of the person's records that it keeps have no room for another ([section 16.8](#168-monitoring-by-the-owner)); requests from devices that no address knows are limited per network too. The post office MUST refuse with `403 forbidden` every record that breaks the rules of [section 6.4](#64-address-record) for device ids, whoever uploads it, and with `409 conflict` one that lists a `device_id` of another address.
- `GET /v0/kt/history/{address}?since=<version>` returns the versions of the device owner's address record from the last 30 days, with proofs ([section 16.8](#168-monitoring-by-the-owner)).
- `POST /v0/prekeys` uploads `{ "prekeys": [* prekey] }` (one-time prekeys or a new last-resort prekey) and answers a `prekeys-status` ([section 6.3](#63-prekeys)). An upload with an id below `next_prekey_id`, or one that would take the stock over the limit, is refused whole, with `409 conflict` or, for a request that is wrong by itself, `400 bad-request` ([section 6.3](#63-prekeys)).
- `POST /v0/prekeys/replace` replaces the whole one-time stock ([section 9.10](#910-replace-the-prekey-stock)).
- A new device that has the identity key but no confirmation from an existing device may upload a record that adds only itself, with `active_from` at least 24 hours ahead, every other certificate unchanged byte for byte and the same `revoked` ([section 6.5](#65-adding-a-device)). The post office MUST refuse any other record from it with `403 forbidden`. Once in the record, until its `active_from` has passed, any record it uploads is refused with `403 device-waiting`.
- `GET /v0/push/gateways` returns `{ "gateways": [* push-gateway-descriptor] }`, the push gateways this post office signals through ([section 11.3](#113-gateway-descriptor)). It answers 503 `push-unavailable` when it uses gateways but holds no valid descriptor of any of them, and an empty list when it uses none.
- `POST /v0/push` registers the device for push signals with `{ "gateway": tstr, "sealed": sealed-push-token }` ([section 11.4](#114-sealed-token-and-handle)). `gateway` is the `url` of one of the gateways above. The post office forwards the sealed token to that gateway, keeps the handle it returns for the device in place of any earlier one, and answers `{ "expires": uint }`. A 400 or 403 from the gateway is passed on to the device; any other failure is 503 `push-unavailable`. A device registering many times an hour gets 429, and so does one whose tokens the push service called invalid (`gone`, [section 11.5](#115-gateway-api)) several times within a day, with a `Retry-After` of at most a day and a half; in the reference post office after 3 for a device and 4 for all devices of a person. Until then it fetches without pushes.
- `POST /v0/push/remove` forgets the device's handle: no more push signals.
- `POST /v0/rebind`, `POST /v0/rebind/commit` and `POST /v0/rebind/cancel` implement [section 6.7](#67-losing-everything-and-rebinding-an-address).
- `/v0/domains` manages domains hosted for their owners ([section 5.3](#53-domains-hosted-for-their-owners)).
- `POST /v0/address/delete` and `POST /v0/address/delete/cancel` ask for the deletion of the address and cancel it ([section 6.9](#69-deleting-the-address)).
- `POST /v0/address/change` changes the address and `POST /v0/move` says what the addresses left answer ([section 6.8](#68-changing-the-address)). What the devices of a closed address may still ask is in [section 5.3](#53-domains-hosted-for-their-owners). A device is limited to 30 of these requests and those of the line above an hour.

### 9.8. Block and report

- `POST /v0/blocks` with `{ "address": tstr }` adds a sender address to the device owner's block list. The post office stores `SHA-256(sender_address)` and discards matching envelopes that arrive from then on; letters the devices already fetched stay with them ([SYNC.md section 6.2](SYNC.md#62-contacts)). `POST /v0/blocks/remove` takes it off. A post office MAY limit how many addresses a person blocks (the reference post office: 10,000). It then refuses a new one with `rate-limited` and `Retry-After`, and never one that is blocked already, which another device of the person may send again; unblocking an address makes room. The devices drop letters from a blocked sender themselves, so the block holds either way.
- `POST /v0/reports` reports a letter from Requests:

  ```
  report = {
    "sender": tstr,
    "envelope_id": bstr .size 16,
    "reason": "unwanted" / "abuse",
    "report_tag": bstr                 ; from the inbox item, at most 64 bytes
  }
  ```

  The report never contains the letter. The post office answers 204, also for a report it has counted before, 400 without a tag, 403 with `forbidden` if the tag does not match, and 429 above the daily number of reports. It passes reports about senders at other post offices on to them later ([section 13.3](#133-reports)).

### 9.9. Address settings

- `GET /v0/settings` returns the settings of the device's address ([section 12.2](#122-address-settings)):

  ```
  settings-response = {
    "settings": address-settings,    ; absent while the owner has stored none: the defaults apply
    "old_email_here": bool,          ; this post office receives old email for the address
    "changes_left": uint,            ; changes to a new name still allowed (section 6.8); absent without a limit
    "changes_next": uint,            ; optional, only while changes_left is 0: when the next ones come
    "own_domain_changes_left": uint, ; of those on a domain the person hosts here, counted apart (section 6.8);
                                     ; absent without a limit
    "own_domain_changes_next": uint, ; optional, the same for own_domain_changes_left
    "addresses_left": uint,          ; addresses the person's account may register now (section 9.1); absent
                                     ; for a person registered without an account
    "addresses_next": uint,          ; optional, while a place is held by a deleted address, by one left or by
                                     ; one that waits for its deletion: when the next of them comes back
    "own_domain_addresses_left": uint, ; the same for addresses on domains hosted here for a person of
    "own_domain_addresses_next": uint, ; the same account (section 5.3)
    "left": [+ left-address],        ; addresses the person left, newest first; absent if none
    "deletes_at": uint               ; when the address will be deleted; absent if nobody asked (section 6.9)
  }
  left-address = { "address": tstr, "show": bool }   ; show as the owner set it last (section 6.8)
  ```

  The client verifies the settings against the address record before it shows them.
- `PUT /v0/settings` stores new settings signed by the requesting device. The post office answers 403 if they are for another address or signed by another device, 400 if they do not verify, 409 with `conflict` unless `version` is exactly one above the stored version (1 for the first settings), and 204 on success or when the same settings are sent again. It tells the owner's other connected devices.

### 9.10. Replace the prekey stock

`POST /v0/prekeys/replace` swaps the whole one-time stock of a device in one transaction: the post office deletes every one-time prekey it holds for the device and stores the new ones, or it changes nothing.

```
prekey-replace = {
  "address": tstr,                   ; the device's own address
  "prekeys": [+ prekey]              ; the new one-time stock, plus at most one last-resort prekey
}
```

- The request is authenticated like every device request ([section 9.2](#92-authentication)): its signature covers the post office, a fresh time and nonce, the path, the signing device and the SHA-256 of the body, so a replace made for one post office is refused by any other.
- Every prekey belongs to the signing device and is signed by its device key. There are 1 to 200 one-time prekeys, never more than the post office's stock limit, and at most one last-resort prekey, which is taken as in an upload. All ids are distinct and not below the device's `next_prekey_id` ([section 6.3](#63-prekeys)). The body is at most 1 MiB.
- The answer is `200` with a `prekeys-status` ([section 6.3](#63-prekeys)). The post office then holds the request's one-time prekeys, less any claimed since, and `next_prekey_id` is one more than the request's highest id.
- A device sends a replace after a restore from a backup, whose private parts may not match the prekeys at its post office; when it has lost track of its stock ([section 6.3](#63-prekeys)); and at least every 7 days as rotation, with its new last-resort prekey in the same request.

**Rotation.** Rotation gives every private part a hard upper life ([section 6.3](#63-prekeys)) at a cost in traffic, not in storage. The old stock leaves in the same transaction in which the new one arrives, so a device never has more than the stock limit and two last-resort prekeys at its post office, however often it rotates: about 50 KB at the usual 10 one-time prekeys of about 4.7 KB each, at most about 1 MB. A post office's storage for prekeys grows with the number of devices only ([section 1](#1-design-principles), bounded servers). A weekly rotation sends about 50 KB a week from each device and costs its post office about 10 signature checks.

**Retries.** A device writes the private parts and the exact bytes of a replace to its storage before it sends it, and keeps them until it gets an answer. After a lost answer, a 5xx or a 429 it sends the same bytes again, with new headers, and no other prekey request in between. A post office keeps for each device the SHA-256 of the body of the last replace it applied. A request with that body is answered `200` with the current status and changes nothing. The post office checks this before its limits and before the signatures of the prekeys, so a retry is cheap and a replace takes effect at most once. An older replace sent again is refused by its ids.

**Limits.** A post office limits replaces per device (the reference post office: 12 at once, then one an hour) and answers `429 rate-limited` with `Retry-After` above the limit. Retries of the last applied replace do not count.

**Answers.**

| Status | `error` | Meaning | The device |
|---|---|---|---|
| 200 | | Applied, now or before. | Treats every one-time prekey accepted before the replace as no longer handed out ([section 6.3](#63-prekeys)), holds the new ones as its stock and checks the status. |
| 400, 413 | `bad-request`, `too-large` | Malformed, or (413) over 1 MiB: another address, a prekey of another device or with a bad signature, too few or too many prekeys, a repeated id or one of 2^53 or more, an expired last-resort prekey. Nothing changed. | Does not send these bytes again. Builds a new replace with new prekeys. Repeated 400s are a bug to report. |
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
DearPost-Signature: <base64url(cbor(hybrid-signature))>
```

The signature covers the same fields as in [section 9.2](#92-authentication) but `host`, with `DearPost-Office` as the signer, and uses the same `DearPost-Time`, `DearPost-Nonce` and `DearPost-Body-SHA256` headers. The receiving post office verifies it against the office descriptor of the named domain, and applies its rate limit for the requesting registrable domain (as in [section 13.4](#134-cache-fairness)) before it reads the body. Only a request whose signature verified counts, so nobody can spend the limit of a domain that is not theirs (the reference post office: 20,000 an hour, 2,000 at once). For a delivery, the domain MUST be the domain of the `from` address.

A post office bounds its own calls to other post offices: the calls in flight to one registrable domain and in all (the reference post office: 16 and 256), and the answers it reads, counted in its memory budget as the bytes arrive. The reference post office reads at most:

| Answer | Bytes |
|---|---|
| To a lookup, a prekey claim or a delivery, each of which may be an address record with its proof | 1 MiB |
| Heads of a log for a device, a cosignature, the head a witness accepted ([section 16](#16-key-transparency)) | 1 MiB |
| An update, or the heads across a gap, that a witness fetches ([section 16.9](#169-witnesses)) | 24 MiB |
| An office descriptor and any other answer | 64 KiB |

A device whose call finds no free slot gets 503 `office-down` with `Retry-After`: the trouble is this post office's own, whichever one the call was for ([section 9.2](#92-authentication)).

A post office keeps a descriptor it fetched of another domain, and fetches it again when it is older than the post office caches it, or, after a signature fails under its key, at most once a minute. While fetches fail (no answer, 5xx, an invalid descriptor), the descriptor held serves for at most 24 hours after it was last fetched, and never past its `valid_until`; after that the domain's requests are refused (`unauthorized`) until a fetch succeeds. A post office need not sign its descriptor for every fetch: it may send the same signed one again while nothing in it changed (the reference post office: for 5 minutes).

The descriptor held is dropped at once only when the domain says, through the DNS, that it has no post office ([section 5.1](#51-finding-a-post-office)): its SRV record has the target `.`, or it has no SRV record and its name does not resolve (NXDOMAIN, or no address) or `https://<domain>/.well-known/dearpost` answers 404 or 410. Anything else is a failed fetch: a failed SRV lookup, a refused connection, a page that is not a descriptor, and any failure at the target of an SRV record. A fetched descriptor that verifies replaces it, so a request signed with a key the new one does not carry is refused from then on.

Whoever sends a request can name any domain, and a descriptor is fetched before the signature can be checked. A post office therefore bounds the fetches that requests of others cause apart from those of its own calls, so that they cannot hold up its people's letters: at once in all, per network and per registrable domain, each counted until the fetch ends, also when the client has gone. In the reference post office these are 64 at once, 8 per IPv4 address or IPv6 /64 (16 per IPv4 /24 or IPv6 /48) and 8 per registrable domain, beside the 256 of its own; a network whose requests fail their check has 600 such fetches an hour, and one whose requests verify any number. It also holds at most 64 descriptors per registrable domain, the oldest of the same domain going first. A request that finds no room is answered 503 `cache-full` with `Retry-After`: the sending post office keeps the letter and sends it again. A descriptor held serves without a fetch.

A post office remembers the key of every domain it heard ([section 5.1](#51-finding-a-post-office)), so it MAY bound how many domains it has not heard before it takes per registrable domain, with the same answer: the reference post office takes 256 at once and then 256 a day.

A domain key that leaked thus stops working at other post offices at most 24 hours after its operator takes the office down, and at their next fetch after the operator replaces the key, or removes the SRV record and answers 404. Whether the new key counts then is in [section 5.1](#51-finding-a-post-office). Whoever can make a fetch fail for a while, by cutting the domain off or by sending requests whose signature fails at the right moment, cannot take the descriptor held away sooner.

### 10.2. Deliver an envelope

`POST /v0/federation/envelopes`

```
delivery = {
  "from": tstr,                   ; sender address, vouched for by the sending post office
  ? "meta": bstr .size (1..4096) .cbor delivery-meta,
  "sha256": bstr .size 32,        ; SHA-256 of the encoded envelope
  "envelope": envelope            ; as the sender's device posted it
}
delivery-meta = {
  ? "acceptance": acceptance,          ; the sending post office's statement that "from" wrote to the recipient, section 13.2
  ? "acceptances": [1*2 acceptance],   ; those of the sender's post-meta that the sending post office did not issue
  ? "report_tag": bstr                 ; first letters only: the sending post office's delivery tag, 1 to 44 bytes, section 13.3
}
```

The envelope is the bytes the sender's device posted, unchanged. Everything else the sending post office says about it is in `meta`, deterministic CBOR wrapped in a byte string, outside the envelope, so the envelope arrives byte for byte as the device sealed it, and `meta` is not part of the envelope's name. Fields a post office does not know in `meta` are ignored, and fields added later come into `meta`, never next to it. A delivery without anything to say has no `meta`.

Keys name fields exactly as written, case included. A delivery is answered 400 if its `meta`:

- is malformed or over 4096 bytes;
- is not the deterministic encoding of a map (every field, known or not, in its shortest form and with the keys in the bytewise order of their encodings);
- is a map with no field at all;
- or has a field of this version without a value.

So is one that is not exactly the deterministic encoding of `from`, `meta`, `sha256` and `envelope`, in that order. A `meta` that holds only fields the receiving post office does not know says nothing to it.

In that order `envelope`, the longest key, is always the last field, so a post office reads the sender, the meta and the envelope's hash first and streams the envelope into its cache ([section 8.3](#83-bounded-cache-and-backpressure)). `sha256` names the envelope for repeats ([section 8.2](#82-storing-an-envelope)); a delivery whose envelope does not match it is answered 400 `bad-request` and nothing of it is kept. A delivery body is at most 8 KiB larger than its envelope, and one over 1 MiB MUST carry `DearPost-Body-SHA256`.

The receiving post office uses `from` for budgets, blocks, reports and cache shares, and `acceptances` to tell a reply from a first letter by its own acceptance ([section 13.2](#132-first-letters)). For a first letter it keeps `report_tag` with the cached envelope, so that a report can be passed back ([section 10.5](#105-reports)); it ignores the tag of a reply and a tag longer than 44 bytes. It passes `acceptance` on to the recipient's devices, unchecked, if it names `from`, the recipient and the sender's domain, together with an acceptance of its own ([section 13.2](#132-first-letters)).

It refuses envelopes of kind `old-email` with 403 `forbidden`, except role mail for the service address of the sending domain ([section 12.10](#1210-role-mail-for-another-post-office)), and applies its own budgets of first letters, answering 429 with `first-letter-limit`. An envelope for an address that does not exist gets 404 `no-such-address`, so a delivery tells whether an address exists just as a lookup does: it takes from the same budgets of missing addresses as lookups and claims, before the answer, and gets 429 while they are spent ([section 13.5](#135-prekey-claims)). The recipient's client verifies the real sender from the signed letter inside the envelope, and checks that the acceptances name the same sender ([section 13.2](#132-first-letters)).

The answers are otherwise those of [section 9.5](#95-send-an-envelope):

- 202 once the envelope is on stable storage ([section 8.2](#82-storing-an-envelope)), and, before the envelope is read and one step after the headers, for a retry of an envelope already accepted, whatever the shares;
- 503 `cache-full` with `Retry-After` when it does not fit ([section 8.3](#83-bounded-cache-and-backpressure)), 413 `too-large` when it never will;
- 408 `slow-upload` when the delivery came too slowly, which the sending post office treats as a lost answer;
- `409 stale-record`, `410 address-moved` and `410 address-closed`, which the sender's post office passes on to the sending device unchanged, body and `Retry-After` included;
- a failure of the receiving post office, `office-down` and `internal` included, which the sending post office passes on as `502 office-down` ([section 9.2](#92-authentication)).

A post office that delivers an envelope again after a lost answer sends the same envelope; it is a repeat by its `sha256`, however the delivery around it differs, a new day in the `report_tag` of its `meta` included.

### 10.3. Look up and claim prekeys

`POST /v0/federation/address/{address}` (look up) and `POST /v0/federation/address/{address}/prekeys` (claim) behave like their client counterparts, including `kt_since` and the key transparency proof, `410 address-moved` and `410 address-closed` with what they carry, and are rate-limited per requesting registrable domain. The client's post office passes such answers on unchanged, byte for byte.

It passes on only what follows the rules of this document, so that no app has to deal with what another post office may make up, and answers `502 office-down` in place of the rest, for these requests, deliveries and the heads of other logs alike:

- a record that does not verify ([section 6.4](#64-address-record)) or is for another address than the request;
- `410 address-moved` without a record, a proof or a pointer, or with a pointer that the identity key of the record did not sign;
- any other error with a record; one with a pointer but `address-closed`, or with a proof but `no-such-address`;
- a number of 2^53 or more in a field it knows, at any depth: versions, times, epochs and sizes stay far below;
- an error without a proof that is larger than 8 KiB.

Fields it does not know do not matter: they are passed on as they came ([section 3.2](#32-encoding)).

Both name the writer in the body, which the request signature covers:

```
lookup-request = {
  "from": tstr,                  ; the address that asks; on the signing domain, else 403
  "acceptances": [* acceptance]  ; optional, at most 2: those the writer holds from the address
}
claim-request = {
  "from": tstr,                  ; the address that will write; on the signing domain, else 403
  "acceptances": [* acceptance], ; optional, at most 2
  ? "old_email": true            ; role mail for the service address, section 12.10; then no acceptances
}
```

In v0.1 the body is required for both: a request without it gets 400 with `bad-request` and a message that the writer is missing. The sender's post office passes on the acceptances its client sent ([sections 9.3](#93-look-up-an-address) and [9.4](#94-claim-prekeys)), except those it issued itself: they mean nothing to the other post office. A client request never names `from`. So the other post office learns the writer's address with the first lookup, before a letter is sent and also if none follows ([section 14](#14-what-a-post-office-sees-and-stores)).

Both are limited per writer and recipient, per recipient device and requesting domain, and, for addresses that do not exist, per writer and per requesting domain ([section 13.5](#135-prekey-claims)). A request with a valid acceptance from the address passes the limits for addresses that do not exist and may take one-time prekeys from the reserve.

### 10.4. Returns

`POST /v0/federation/returns` carries `{ "return": return-notice, "to": tstr }`, where `to` is the sender address, with any reason of [section 8.4](#84-returns). A notice for an address that does not exist, or has no device any more, is answered, counted against the domain's share and remembered like any other, and then dropped, so that neither the answer nor what is left of the share tells whether the address exists ([section 13.5](#135-prekey-claims)).

### 10.5. Reports

`POST /v0/federation/reports`, signed by the domain of the person who reported, passes a report to the sender's post office ([section 13.3](#133-reports)):

```
federated-report = {
  "sender": tstr,
  "envelope_id": bstr .size 16,
  "reason": "unwanted" / "abuse",
  "report_tag": bstr                   ; the delivery tag the sender's post office issued
}
```

The reporter's address is not included. The sender's post office answers 202, also for a report it has counted before or no longer counts ([section 13.3](#133-reports)), 400 if the tag is empty or longer than 44 bytes, 403 with `forbidden` if the delivery tag is not its own for this first letter, sender and reporting domain, 404 if the sender is not its address, and 429 above its limit.

### 10.6. Key transparency

Post offices fetch heads of each other's logs for their clients, and witnesses fetch updates and receive heads to cosign. The endpoints are listed in [section 16.12](#1612-generations-endpoints-and-errors).

## 11. Push gateway

Only the publisher of a mobile app can send pushes to it: Apple accepts pushes only with the publisher's APNs key, and Google only with its Firebase service account. Post offices are run by anyone, so they cannot wake the app themselves. A **push gateway**, run by the publisher of an app, relays "check your mail" signals from any post office to Apple Push Notification service (APNs) and Firebase Cloud Messaging (FCM). The pushes are empty, except for two fixed notices that a person sees when an app has fetched nothing for long ([section 11.7](#117-platform-delivery)), and that only the post offices of the directory can ask for ([section 11.5](#115-gateway-api)).

### 11.1. Overview

1. The app ships with the public signing key of its gateway. It fetches the gateway descriptor through its post office, checks it against that key, and seals its platform push token to the gateway ([section 11.4](#114-sealed-token-and-handle)).
2. The post office forwards the sealed token to the gateway, signed with its domain key. The gateway answers with an opaque **handle**. The post office keeps the handle; the token never reaches it.
3. When the post office stores an item for a device that has a handle, it sends a **signal** for the handle ([section 11.8](#118-post-office-behaviour)). The gateway wakes the device with an empty push ([section 11.7](#117-platform-delivery)).
4. The app connects to its post office and fetches its items silently. Letters are shown at the user's delivery hour, which never leaves the device.

A signal carries no content, sender, recipient or envelope id, and is the same for every item. It may ask for one of the two notices, whose text the app carries: no post office can make an app show words of its own, and one outside the directory can make it show nothing.

### 11.2. Who sees what

- A post office sees only handles: opaque strings of one fixed length. It learns neither the push token nor the platform or the app.
- The gateway sees the token, platform and app of a device, the domain of the post office that signals it, and whether the signal asks for a notice and which, at the moment of a signal. It never sees addresses, senders, envelope ids or content.
- Handles of one device issued to different post offices, or at different times, cannot be linked by anyone but the gateway. A handle works only for the post office it was issued to.
- No post office can learn from the gateway's answers whether another post office woke a device: the push window and the bounds on notices are kept per post office ([section 11.5](#115-gateway-api)).
- Apple and Google see that the app is woken and when, as for any app. With a notice Apple also sees which of the two it is: that letters have waited for a day, or that there is a security warning. Google sees only that a push is urgent.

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
  "time": uint,                       ; when the device sealed it, Unix time
  ? "notice": true                    ; this version of the app has the texts of the notices (section 11.7)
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
- An app that has the texts of the notices in its languages says so with `notice`. The gateway keeps it in the handle and shows no notice through a handle without it: iOS would show the bare keys instead of the texts. An app that gets the texts with an update therefore registers again at its first start. Any value but `true` is read as absent.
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
handle-content = { "platform", "token", "app", "sandbox" and ? "notice" as in push-token, "issued": uint, "expires": uint }
```

Every handle is 529 bytes. `master_id` names the master secret, so the gateway can tell a handle that another of its master secrets made (an instance started with the wrong secret, [section 11.6](#116-key-schedule)) from a forged or dead one. The device registers again when its push token changes, when the app is reinstalled, and at least once a week while the app runs, so its handle never runs out.

### 11.5. Gateway API

Every request except the descriptor is signed by a post office as in [section 10.1](#101-request-signing), with its domain in `DearPost-Office`. The gateway finds the post office ([section 5.1](#51-finding-a-post-office)) and checks the signature with its domain key. Bodies are CBOR and errors are `error-response` ([section 9.2](#92-authentication)).

- `POST /v0/register` with `{ "sealed": sealed-push-token }` answers `{ "handle": bstr, "expires": uint }`. 400 `bad-request`: the token is malformed, sealed to a key the gateway does not accept ([section 11.6](#116-key-schedule)), does not open for this post office, or is too old or too new. 403 `forbidden`: the gateway does not serve this platform or app.
- `POST /v0/signal` with a `signal-request` answers `{ "results": [* signal-result] }`, one result per handle, in order:

  ```
  signal-request = {
    "handles": [1*100 bstr],
    ? "notice": "letters" / "security"  ; for all handles of the request; any other value: as if absent
  }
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

For any request: 401 `unauthorized` for a bad or replayed signature or a domain without a post office (a post office signs every attempt anew, with a new nonce: a gateway may record the nonce of a request whose signature verified even when it answers it `busy` or `rate-limited`), 403 `forbidden` for a refused post office, 413 `bad-request` for a body larger than the gateway takes (the reference gateway: 4 KiB for `register`, 100 handles of the largest size for `signal`), 429 `rate-limited`, and 503 `busy` when the gateway is at capacity, both with `Retry-After`. The post office then retries the whole request later. Devices never see `busy`.

The reference gateway answers a signal at once and keeps no queue: the post office holds every signal until it is answered, so a restart of the gateway loses nothing.

#### Push window

The gateway sends at most one push to a device per post office per window (20 minutes in the reference gateway, so at most three an hour, the most Apple recommends for background pushes). Many letters become one wake-up. The window is kept per post office and device, not per device, so the answers do not tell one post office what another one did. A push that was not sent does not count. A signal that asks for a notice falls under the window like any other.

#### Notices

Any post office, listed in the post office directory ([section 15](#15-post-office-directory)) or not, may wake its own people's apps: it registers their devices and sends ordinary signals. Only a listed one may ask for a notice, a push that the person sees ([section 11.7](#117-platform-delivery)).

A notice appears in the name of the app, so the gateway, which the publisher of the app runs, decides what a person gets to see:

- **Who.** It shows a notice only if the domain key that verified the request has the `domain_key_fingerprint` of a post office in the directory. The key counts, not the name: a domain hosted for its owner ([section 5.3](#53-domains-hosted-for-their-owners)) is signed for with the domain key of the post office that hosts it, and has that one's notices; whoever takes over a listed domain without its key has none. A post office that changes its domain key has notices under the new key once the directory lists it.
- **What.** The words are the app's own, and there are only the two notices.
- **How many.** Per post office and device, at most one `letters` notice in 24 hours and three `security` notices in 24 hours. A notice whose push was not sent does not count.

In every other case, of a post office outside the directory, above the bounds, or for an app without the texts, the signal is an ordinary empty push. The answer to the post office does not say which it was.

The gateway goes by the newest directory it accepted under the rules of [section 15.3](#153-serving-fetching-and-keeping), with the directory keys its operator gave it. It asks for a newer one more often than an app does, about once an hour in the reference gateway, so that a post office taken off the list soon loses its notices. A directory counts until a newer one replaces it, also when nobody confirmed it lately and while it cannot be fetched: nobody may miss the warning that someone takes their address because a signature is late. A gateway without a directory shows no notices.

A gateway or a post office of an earlier version ignores the field, and the push is an ordinary one.

#### Dead tokens

When APNs answers 410, `BadDeviceToken` or `DeviceTokenNotForTopic`, or FCM answers `UNREGISTERED`, `SENDER_ID_MISMATCH` or `INVALID_ARGUMENT` about the registration token, the gateway answers `gone` and remembers the token as dead, so that the other handles of that token issued before are answered `gone` without asking the push service again. A handle issued later, after the app registered the same token anew, works. Other errors (quota, server errors, configuration) are answered `later`.

A gateway answers `gone` only for a handle it cannot open or a token the push service reports as dead. A handle of a platform or app the gateway is not configured for, or one whose `master_id` names another master secret, is a configuration mistake, not a dead device: it is answered `later` with a long `retry_after` (15 minutes in the reference gateway), so that fixing the configuration loses no device.

#### Outages

When a push service fails for every device of an app (network errors, server errors, refused credentials), the gateway stops calling it for a growing time and answers `later` until then, then lets one probe through. In the reference gateway that happens after 10 such failures in a row, for 30 seconds doubling up to 15 minutes, with jitter on every `later` it answers, so that the post offices it told to wait do not come back together. A temporary failure without `Retry-After` is answered `later` with at least 30 seconds. Errors that may depend on the token never count: whoever sends signals chooses the tokens, and must not be able to stop pushes for everyone else.

#### Limits

The registrable domain of a post office, for a gateway's limits, is its public suffix and one more label, so that the subdomains anyone can make with wildcard DNS count as one. Names under a suffix of the private section of the Public Suffix List, which services give out to anyone, such as `github.io` or `duckdns.org`, count as that suffix, and each name there gets a part of the suffix's limits, a quarter in the reference gateway, so that one name cannot take what the others need.

A gateway limits per registrable domain of the post office:

- the handles signalled and the tokens registered per hour;
- the signature checks per hour and at once;
- the signal requests and, separately, the registrations at once;
- the request nonces it holds;
- its share of the sends at once to each push service;
- the pushes to tokens that no push service has accepted a push for yet.

It limits per connecting address (per /64 for IPv6) the requests per hour and at once before authentication, the time to send the body, and the post office lookups at once; and per network the post office lookups its requests cause. IPv6 limits also apply to the wider prefixes a single provider or customer holds (in the reference gateway per /48 at four times and per /32 at sixteen times the allowance of a /64), so that addresses taken across a large block cannot multiply them.

A request whose nonce the gateway holds, or that a request it is checking carries, is refused before anything else is spent on it, and the nonce of a request is recorded as soon as its signature verified, so that copies of a request, also sent at once, cost no further check. A request answered busy spends no rate, and the check of its signature is given back (in the reference gateway at most as many again as the domain's check budget, so that its checks stay bounded); a request rate-limited after its signature verified spends that check, but none of the rate that refused it.

The signature checks of a registrable domain are counted only when they verify, so that requests others forge in its name cannot spend them; forgeries spend the budget of the network they come from, or of the domain of the ticket they carry. A gateway that refuses a domain refuses its subdomains too.

#### Pushes to new tokens

Anyone can make handles of made-up tokens, and pushes to invalid tokens count against the gateway at the push services. The reference gateway lets a registrable domain that is not established ([Fair shares](#fair-shares)) make 10 pushes an hour to tokens no push was accepted for yet, counting only the ones the push service refuses as invalid, so the first pushes to the real devices of a new post office pass; a domain, established or not, whose pushes to such tokens were invalid more than a fifth of the time, of at least 20 within the current and the previous hour, gets one an hour until the share drops. Tokens a push was accepted for are never held up.

Which tokens those are is in memory only and lost with a restart. So a handle issued before the gateway started, or within a day after, is held up only once more than 100 pushes of its domain within these two hours were invalid. A `security` notice of a post office of the directory is not held up by the share at all while fewer than 20 notices of its domain an hour go to invalid tokens: it warns a person who has no part in them.

#### Fair shares

The requests a gateway handles at once and its sends at once to each push service are not handed out first come, first served. When none is free, callers wait (2 seconds in the reference gateway) in a queue per registrable domain, and each freed slot goes to the next waiting domain in turn, however many requests or sends each has waiting: a busy post office gets no fewer turns than a quiet one, and many domains made for the purpose get one turn each, like everyone else.

Registrable domains that are not established hold at most a part of the slots before the established ones (a quarter in the reference gateway). In the reference gateway a registrable domain is established once the gateway has known post offices under it for 7 days and the push services accepted its pushes for at least three devices on at least three days; it stores only these counts per domain, never which devices. Past that part, freed slots go to established domains first, so a post office the gateway has long served is never held up by more than one freed slot, however many new domains appear. While no established domain waits, new ones use every slot, so a new gateway, where every post office is new, runs at full capacity.

The reference gateway also bounds who may wait:

- for a request slot: per registrable domain 8 signal requests and 8 registrations, in all as many as there are slots, and of new domains a quarter of that;
- for a send slot: as many sends per registrable domain as its signal requests under way carry, and at least as many as it may hold, so that its own sends are never turned away for waiting, a send past that being answered `later` at once;
- under a private suffix: the names together hold and have waiting at most a quarter of the slots plus the most a registrable domain may have waiting (192 of 256 by default), and may run all of them at once, where a registrable domain runs a quarter, so theirs are never turned away only within that bound; once the most a domain may have waiting reaches three quarters of the slots, they can take every slot.

A full waiting room is shared max-min fairly: a newcomer takes the place of the newest waiter of the domain of the same standing with the most waiters, if it has at least two more than the newcomer's, and an established newcomer first that of a new domain with more waiters than its own.

Signature checks are shared the same way (in the reference gateway twice as many at once as there are CPUs). Per registrable domain, the checks of requests with a valid ticket ([Checking before reading](#checking-before-reading)) and of those without, which anyone can send in the domain's name, take separate slots and wait for the gateway's check slots apart, so that forgeries cannot take the post office's slots or its places in the queue: in the reference gateway 12 at once with a ticket, and 4 without, which wait for each other in turn per registrable domain.

#### Connections

A gateway that accepts connections itself, without a reverse proxy, bounds them before any request: the connections and TLS handshakes at once in all and per connecting network (in the reference gateway 8,192 connections and as many handshakes, so that a stalled handshake holds only its own connection and one of its network's handshake slots; per IPv4 address or IPv6 /64 64 connections and 8 handshakes, four times that per /48, sixteen times the connections per /32). Handshakes are handed out in turn per network.

The work of handshakes is bounded apart, since each costs the gateway a key exchange and a signature before the client proves anything: in the reference gateway at most half as many handshakes compute at once as there are CPUs, at least one, and a handshake holds that place only while it computes, never while it waits for the client. These places go:

1. first to handshakes resuming after the certificate lookup, once each;
2. then to the networks (IPv4 addresses or IPv6 /48s) holding connections of established post offices kept until they hold half of the places, rounded down, but at least one (so with a single place they take it whenever they wait);
3. then to handshakes alone of their network, first come, first served;
4. and then to the other networks in turn.

So a post office's handshake waits for a few others, not for a flood from networks that keep several going, nor for clients that send their hello a byte at a time.

Connections that carried a known post office's authenticated request are kept, within a bound: in the reference gateway at most half of all connections, of which an established registrable domain may hold an equal part among the established domains holding some, from 4 to 32, and one that is not established 2, and domains that are not established a quarter in all. Under a private suffix a name that is established holds its own, and the new names of the suffix share one part. When that bound is reached, the domain holding the most gives its least recently used connection back to its network's bound, if it holds at least two more than the domain asking. The other connections, authenticated ones over that bound included, are not kept.

When a network is full, its oldest connection not kept makes room. When the gateway is full, the oldest connection not kept makes room:

- of the network (IPv4 address or IPv6 /48) holding the most connections not kept, of those holding as many the first to hold that many, and in an IPv6 /48 that of its /64 holding the most, so that connections opened from a few networks, or from another /64 of a post office's /48, close their own, not a post office's new one;
- when no network holds more than two, as when a botnet opens one connection per address, of all, so that a new connection lasts until as many have come after it as the gateway holds connections not kept (half of all connections once the kept ones reach their bound).

A new connection is never refused. Someone behind the same IPv4 address as a post office (a carrier-grade NAT, say), or in the same IPv6 /48 with a few connections spread over other /64s, can still have a new connection of the post office closed at once, before its first request is through, while others fill the gateway; the post office's kept connections survive.

#### Checking before reading

A post office signs its gateway requests with `DearPost-Body-SHA256` ([section 10.1](#101-request-signing)), so that a gateway can check the signature of a post office it knows from the headers, before it reads the body, and then reads the body within that post office's own limits.

A gateway may answer an authenticated request with a ticket in `DearPost-Ticket`: an opaque value of at most 256 bytes that the post office keeps per gateway, sends back with its next requests to that gateway, and replaces whenever an answer brings a new one. A ticket tells the gateway that requests of this domain verified recently, so that it checks them before any limit of the connecting address or network: someone else on the post office's network, or behind the same address, cannot spend what the post office needs.

A ticket is not a credential. Every request is still signed, and requests with a ticket whose signatures do not verify, and the lookups they cause, count against the ticket's domain; past a few of them (10, then one every minute, in the reference gateway) its tickets no longer get past the network's limits. The reference gateway makes a ticket valid for 7 days, as an HMAC of the domain and the expiry under a key derived from its master secret, so that a restart or another instance with the same secret takes it, and sends a ticket only with answers to requests that carried no valid one or one that expires within a day.

A request without a ticket is checked within its network's limits, and a request of a post office the gateway does not know, or without `DearPost-Body-SHA256`, within those of its connecting address as well; its body is read before it takes any slot of its address.

#### Post office keys

Before a request is authenticated anyone can name any domain, so the lookups it needs must not stand between a gateway and the post offices it serves. A post office whose request verified is known: the gateway keeps its domain key (the reference gateway on disk, so a restart needs no lookups), checks its requests without a lookup while its descriptor is valid, and looks the descriptor up again in the background. A key used recently (30 days in the reference gateway) is never evicted to make room for a new one, and the subdomains of one registrable domain may hold only a share of the known keys (64 in the reference gateway); a post office whose key cannot be kept still works, with a lookup an hour.

First-time lookups, background lookups of known post offices, and lookups after a bad signature run in separate pools, so that none of them can hold up another, and each pool takes one lookup at a time per registrable domain and per connecting address.

The lookups that the requests from one network cause are limited before any global limit: in the reference gateway 60 an hour (burst 5) per IPv4 /24 and IPv6 /64, four times that per IPv6 /48 and sixteen times per /32, a lookup that finds no post office counting as 4. First-time lookups are also limited per registrable domain, whoever causes them (60 an hour, burst 10, in the reference gateway), so that a wildcard domain publishing a post office under every name cannot spend the global limit, and within all that they are limited globally. Lookups that find no post office draw on a global allowance of their own first, so that naming domains without a post office does not spend what new post offices need. Background lookups are limited in lookup time per registrable domain.

Concurrent lookups of one domain share one result, a domain whose lookup failed is not looked up again for a minute, and an address whose lookups under one registrable domain keep failing gets no more lookups there for that minute.

#### Key changes

A lookup never makes the gateway forget the key it has. After a bad signature from a known post office the gateway looks its domain up again, at most once every 10 minutes and not within 10 minutes of any other lookup of it. A new key that the domain publishes is accepted besides the known one for an hour, and replaces it, and is stored, only once a request verifies with it. The replaced key stays accepted for 7 days, so that whoever controls the domain's DNS or web server for a while cannot lock the post office out.

A known domain may change its key at most twice within 7 days: a further new key is refused, not accepted besides the known one, until 7 days after the first of those changes. So a gateway accepts at most two replaced keys, and a takeover soon after a real change of key cannot push out the key the post office changed to; the price is that a post office that changes its key a third time within a week waits for the new key to be accepted, while its replaced keys keep working. When one has to go all the same, it is the replaced key that verified a request least recently.

A request that verifies with a replaced key makes the gateway look the domain up again, and once the domain publishes that key again, the next such request makes it current again, which is no change and always allowed, and drops at once the keys that were current after it and their changes: changes undone so do not count. That takes in a key the post office moved to after a takeover: should whoever holds the domain bring back a key of its own from before that move, the post office's new key is refused at once, while its key from before the takeover stays accepted for its 7 days. A post office that takes its own key back after a takeover may change its key again at once. So whoever holds the domain may change its key without limit as long as each change is undone; that is acceptable, since whoever holds the domain controls it anyway.

The other side of that overlap: a key a post office replaced because it leaked stays accepted for up to 7 days, and whoever holds it can act as that post office at the gateway, which spends only its own limits and wakes only its own devices.

A change of a known domain key is a security event ([section 5.1](#51-finding-a-post-office)): the gateway logs every one, at most once a minute per registrable domain.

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
- Not alert notifications, except for the two notices below. An alert is shown at once, which breaks the delivery hour. Hiding it needs a notification service extension with Apple's filtering entitlement, which is granted rarely and fails open: if the extension does not finish in time, the alert is shown. An alert such as "you have mail" for each letter is exactly the instant notification DearPost does not send.
- The cost: iOS rations background notifications, holds them in Low Power Mode and does not deliver them to an app the user swiped away. The app therefore also fetches with Background App Refresh and whenever it is opened, and its items wait in the post office for up to 7 days.

**Apple: the two notices.** Someone who swipes the app away would never learn of a letter, nor of an attempt to take their address. For these two cases, and only for them, the gateway sends an alert, if the post office may ask for one ([section 11.5](#115-gateway-api)):

| Notice | `letters` | `security` |
|---|---|---|
| When | A letter waited 24 hours and no device fetched it | A security warning waited 25 minutes on this device |
| `apns-push-type` | `alert` | `alert` |
| `apns-priority` | 5 | 10 |
| `apns-collapse-id` | `waiting` | `security` |
| `interruption-level` | `passive` | `active` |
| `sound` | none | `default` |
| `title-loc-key`, `loc-key` | `push.waiting.title`, `push.waiting.body` | `push.security.title`, `push.security.body` |

- `apns-topic` is as above, and `apns-expiration` at most six days ahead: the letter goes back on the seventh. The payload is `{"aps":{"alert":{"title-loc-key":...,"loc-key":...},"interruption-level":...,"content-available":1}}`, with `"sound"` for `security`, and nothing else: no address, no number, no badge.
- The `letters` notice does not break the delivery hour. After 24 hours every delivery hour of a schedule has passed (but for a night in which the clocks go back, or a trip), so nobody learns of a letter before they asked to. What came is shown at once when the app is opened after it ([SYNC.md, section 6.7](SYNC.md#67-devices-and-settings)): the notice must not promise letters that are not there.
- Security warnings are not letters and never wait for a delivery hour ([section 6.7](#67-losing-everything-and-rebinding-an-address)).
- An app that is running does not show a notice: it fetches and shows what it finds. It removes a delivered notice, by its collapse id, once it has shown the letters or its own warning. If nothing it can show has come, it says so.

**Android: FCM data messages.**

- FCM HTTP v1 with an OAuth 2.0 access token obtained with the service account (an RS256 JWT for the scope `https://www.googleapis.com/auth/firebase.messaging`), reused until five minutes before it expires.
- A data-only message `{"dearpost": "check"}` with `android.priority` `NORMAL`, `ttl` seven days, `collapse_key` `dearpost` and `restricted_package_name` set to the app.
- Normal, not high priority. High priority is meant for messages that show something to the user at once; Android lowers the priority of apps that use it without showing a notification. The one exception is a signal with the notice `security` from a post office of the directory ([section 11.5](#115-gateway-api)): the same message with priority `HIGH`, at which the app fetches the warning and shows it at once. The notice `letters` is an ordinary message, since Android wakes an app that was swiped away. A normal message arrives at once when the device is awake and in the next maintenance window when it dozes, in time for a delivery hour. The collapse key keeps one waiting wake-up per device.

### 11.8. Post office behaviour

- A post office signals a device when it stores an item for it ([section 8.2](#82-storing-an-envelope)) and the device has a handle. Every accepted item is stored first, including one passed at once to a connected device.
- It also signals a device whose stock of one-time prekeys runs low ([section 13.5](#135-prekey-claims)).
- A device that holds an open stream gets the item through it. If the item is still not acknowledged a minute later, the connection is probably dead (a phone that fell asleep with its socket open), and the device is signalled.
- Just before signalling, the post office checks that the device still has items it has not acknowledged, or still needs prekeys. A device that fetched meanwhile is not woken.
- Waiting signals are kept in a durable outbox with at most one entry per device, written in the same transaction that stores the item, so a crash loses none. An item that arrives while a signal is in flight keeps the entry, and the device is signalled again once the window allows.
- Signals are sent in requests of at most 100 handles, grouped by gateway and by the domain that signs. `later` moves the entry to the time given. Once an entry has had three unsuccessful attempts in a row (`later` answers, failed requests, 429 or 503), every further `later` waits at least as long as a failure would, growing in the same way, so that a push service outage does not keep a post office signalling every few seconds. A failed request, 429 or 503 is retried with exponential backoff and jitter, from 15 seconds up to 30 minutes. An entry not sent within 24 hours is dropped, and one with a notice after 7 days; the items stay in the cache, and the device gets them at its next fetch.
- A post office forgets a handle when it expires, when the gateway answers `gone`, when the device registers another one or removes it, and when the device leaves the address record.
- A post office signals only through gateways its operator configured, and registers tokens only with them. The reference post office uses `https://push.dearpost.app`, the gateway of the DearPost apps, unless its operator names others or none.

**Notices.** The gateway shows a notice only for a post office of the directory ([section 11.5](#115-gateway-api)). Any other may ask as well: its signal then wakes the app once more, as an ordinary one. A post office asks for a notice in two cases:

- **`letters`**: an envelope, of a letter or old email, has waited 24 hours and no device of the address has acknowledged it. The active devices it waits for are signalled with the notice.
  - One notice per absence: none while another envelope of the address that was already announced is still not acknowledged. An envelope that comes due meanwhile takes the mark over, so the absence stays announced when older ones expire.
  - When a device acknowledges an envelope, the older ones that wait for the same device give no notice any more: the device was there and left them, because it cannot open them or fetches them later.
  - An envelope of a sender the person blocks gives none.
- **`security`**: a device has not acknowledged a warning 25 minutes after it was stored. The rule: there is a notice only for what the person still has days to stop.
  - So the warnings are a rebind asked for ([section 6.7](#67-losing-everything-and-rebinding-an-address)), a device added that waits its 24 hours ([section 6.5](#65-adding-a-device)), another owner's claim to the person's domain ([section 5.3](#53-domains-hosted-for-their-owners), event `takeover`) and a deletion of the address asked for ([section 6.9](#69-deleting-the-address), `deletes_at`), also of a closed address.
  - What has happened gives none: a domain that was suspended, passed on or handed over, an address that was changed or moved, a deletion taken back. Those items are signalled like any other.
  - The ordinary signal goes at once as for any item. The notice follows once per item, to each device that has not acknowledged it. When the matter is settled first, by a cancel, a confirmation or a revocation, there is none.

The time a notice is due, and the mark that it was given, are kept on the waiting item and leave with it. A post office MUST NOT keep when a person or a device was last there. The mark is on stable storage before the signal goes, so a restart neither loses a notice nor repeats it, and just before every attempt the post office checks that the notice is still true. The work per round is bounded, however many are due at once.

Nothing a sender can observe changes with a notice: not the answers, nor the returns, nor their times ([section 8.2](#82-storing-an-envelope)).

### 11.9. What a gateway sees and stores

| Data | Seen | Stored |
|---|---|---|
| Push token, platform and app of a device, and whether the app has the texts of the notices | At registration and at each signal | Only inside handles, which post offices hold |
| Notices a post office asks for, per device | Yes | Which notice and when, per post office and device, under a keyed hash, in memory for one to two days, bounded |
| Domain of the post office that signals | Yes | Time of the last push per post office and device, under a keyed hash, in memory for one to two windows; the domain key of each post office whose request verified, and after a change of key up to two previous ones for 7 days, with the descriptor's expiry, the times of its first verified request, of its last request, of the last use of each key and of its key changes within 7 days, and per registrable domain (per name under a private suffix) how many devices and days, up to three, its pushes were accepted for, with the last day counted, bounded, on disk in the reference gateway, dropped after 90 days without a request |
| Tokens the push service no longer knows, or accepted a push for | Yes | Keyed hash and time, in memory, bounded; keyed hashes of the up to three devices that count for a registrable domain's standing, each counting for one domain only while that domain is known, in memory |
| Pushes per registrable domain to tokens no push was accepted for | Yes | How many, and how many were invalid, in the current and the previous hour, in memory, bounded |
| The post office directory, which is public | About once an hour, from its URL | The newest one accepted, on disk |
| Addresses, senders, envelope ids, letter content | Never | Never |
| IP addresses | While connected | Never logged; connection counts and rate limits per address and network (IPv4 address and /24, IPv6 /64, /48 and /32), in memory only |
| Gateway secrets | | Signing key seed and master secret, on disk |

The keyed hashes use a random key per process that is never written down. A restart forgets everything in memory, which costs at most one extra push per device, and lets a post office show notices up to the bound anew; the post office keys on disk are public keys that anyone can look up, so a gateway that cannot read them starts without them.

**Shared resources.** Anyone can connect and name any domain, and anyone with a domain can run a post office. Every resource a gateway shares therefore has a bound per consumer (connecting address or network, registrable domain) in front of any global bound, and a global bound delays only parties that are new or over their share, never post offices within their limits. Tables are capped in memory; a full table drops entries rather than refusing requests.

Under a private suffix, each name gets a quarter of what the table gives a registrable domain, and all names together no more than one registrable domain: its budgets, and as many slots held and waiting together as one domain may hold and have waiting. So four names made for the purpose can take all of a suffix's limits; a post office on a domain of its own is not affected, which is why a home post office does better with one. Lookups at once are the exception: one per name, four for the suffix.

The reference gateway:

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
| Pushes to tokens never accepted | Post offices, with handles of any token | 10 invalid ones an hour per registrable domain that is not established; one an hour for any domain with more than a fifth invalid, except `security` notices of the directory's post offices, and only past 100 invalid ones for handles issued before the gateway started or within a day after | 1,048,576 accepted tokens remembered; 100,000 domains counted | `later`; tokens a push was accepted for are not affected |
| Push service quotas | Post offices, through the sends | One push per device and post office per window; the signal rate and send share | The sends at once: about 100,000 to 300,000 calls a minute at usual latencies, below FCM's default project quota | `later` with the push service's wait; never an outage, since it may be about one device |
| Notices | Post offices of the directory | One `letters` and three `security` in 24 hours per post office and device | 1,048,576 | An ordinary empty push instead |
| Push windows, dead tokens | Post offices | One window per post office and device | 1,048,576 each | One extra push, or one more call to the push service |
| Circuit breaker per app | Failures of the push service that hold for every device | — | — | `later` for that app until a probe succeeds |

## 12. Old email

Old email is ordinary SMTP email. DearPost does not exist to receive it. A post office accepts it only so that people who still write by ordinary email reach a DearPost address while they move, and every rule below helps them leave it: mass mail never enters, the owner can turn old email off, and a refusal invites the sender to DearPost. A post office MAY receive old email. If it does, this section is normative.

### 12.1. Channels

An address has two independent channels: envelopes, found through discovery ([section 5](#5-discovery)), and old email, found through the MX records of its domain. The domain owner decides where each one leads:

- **DearPost only.** MX leads to the post office, directly or through a front mail server ([section 12.7](#127-behind-a-mail-server)), or there is no MX. Old email for DearPost addresses is received as described here.
- **Mixed domain.** MX leads to another provider. Old email stays with that provider, this section does not apply, and the address settings ([section 12.2](#122-address-settings)) have no effect. The post office tells the owner's clients with `"old_email_here": false` ([section 9.9](#99-address-settings)).
- **An ordinary mailbox on a DearPost domain.** Behind a front mail server ([section 12.7](#127-behind-a-mail-server)) a single address can keep its ordinary mailbox there and be a DearPost address too: envelopes reach the post office, old email stays with the front server, as on a mixed domain. The operator names such addresses in the configuration. The post office answers the front server that the address is not its own and tells the owner's clients `"old_email_here": false`.
- **Old email only.** The domain has no post office. Its addresses are ordinary email.

A post office knows from its configuration the domains whose MX leads to it, its **old email domains**.

### 12.2. Address settings

```
address-settings = {
  "v": "0.1",
  "address": tstr,
  "version": uint,                   ; 1 for the first settings, +1 on every change
  "old_email": bool,                 ; accept old email
  "language": tstr,                  ; BCP 47 tag of the refusal page (section 12.3)
  "device_id": bstr .size 16,        ; the signing device
  "sig": hybrid-signature            ; object type "address-settings", by that device's key
}
```

- Settings are a separate object, not part of the address record. They concern only the owner's own post office, are never shown to other people and change without touching key transparency.
- A device listed in the address record signs them, so the post office cannot invent them and every device of the owner can check what the post office applies. Settings signed by a device that was revoked later still verify: they stay in force until the owner changes them. Once the record does not list that device any more, because the certificate of a revoked device was dropped ([section 6.6](#66-revoking-a-device)) or the address got a new identity ([section 6.7](#67-losing-everything-and-rebinding-an-address)), nobody can check the signature: a client takes such settings as what the post office applies, and any active device can replace them. It refuses settings whose signer is listed and whose signature does not verify.
- An address without settings uses the defaults: old email accepted, refusals in English (`"en"`). Clients recommend this default at registration and explain it: a friend's letter from an ordinary address arrives and the friend can be invited from it, while a refused friend gets a notice of non-delivery that people rarely read. They store the language of the device's interface with the first settings and let the person choose another.
- The settings of a person's address also apply to old email for the addresses the person left and still shows ([section 6.8](#68-changing-the-address)). A change replaces the settings by those it brings, or by the defaults.
- `language` is lower case, `language[-subtag]...`, with a primary subtag of 2 or 3 letters and at most 35 characters ([RFC 5646](https://www.rfc-editor.org/rfc/rfc5646)).

### 12.3. Recipients

A post office decides on every recipient at the SMTP `RCPT` stage, or when a front mail server asks ([section 12.7](#127-behind-a-mail-server)). Everything that can be decided before the message arrives is decided there, temporary limits and the cache room an accepted recipient needs included ([section 12.6](#126-delivery)). Refused mail therefore never enters, and the notice of non-delivery comes from the sender's own mail server. The post office sends no mail of its own ([section 12.9](#129-sending)). The rules apply in this order:

1. **Other domains.** A recipient outside the old email domains is not a DearPost address here. The built-in receiver refuses it with `550 5.7.1` (no relaying). A front mail server decides on it itself.
2. **Role addresses.** `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security` and `noc` ([RFC 2142](https://www.rfc-editor.org/rfc/rfc2142)) and the bare `<Postmaster>` lead to the operator. Either a front mail server keeps them or the post office delivers them to a DearPost address named in its configuration. That address may be at another post office only if it is the service address of the post office's own domains ([section 5.4](#54-service-addresses)); the mail is then forwarded there ([section 12.10](#1210-role-mail-for-another-post-office)). A built-in receiver MUST take mail for postmaster ([RFC 5321, section 4.5.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.1)). Rules 4 and 5 and [section 12.4](#124-mass-mail) do not apply to role addresses: complaint reports are automatic mail. Rule 6 does, with an hourly number of their own, so that a flood waits at its sender's server, and a flood of ordinary mail to the operator's own address does not hold up complaints.
3. **Unknown addresses.** An address the person left and shows stands for the person's address here ([section 6.8](#68-changing-the-address)): the rules below apply to that one. An address that does not exist, or that is left and not shown, closed or deleted, is refused with `550 5.1.1`, unless it is a reserved name ([section 4.2](#42-reserved-names)) kept by a front mail server, which then decides. Unknown recipients are counted per client network (IPv4 /32, IPv6 /64), and first per envelope sender within it, so that one sender who guesses does not close a big provider's network to everybody who writes from there. A sender or a network that tries too many gets `450 4.7.1` for every recipient for a while, so that the answers do not reveal which addresses exist (reference: 10 a day per sender; 200 a day per network, and one more for every 5 distinct existing addresses it wrote to recently, counted with a half-life of a day, up to 5000 more).
4. **Senders.** The null reverse-path `<>` and an envelope sender at a bulk sending service ([section 12.4](#124-mass-mail)) are refused with `550 5.7.1`. So is an envelope sender on one of the post office's old email domains, unless that domain also sends ordinary email from mailboxes of a front mail server: these domains send no ordinary email ([section 12.9](#129-sending)), so the sender is forged. A domain the post office serves only for envelopes (a mixed domain) sends ordinary email from its own provider, and its senders are not forged.
5. **Old email turned off.** If the settings say `"old_email": false`, the recipient is refused with `550 5.7.1` and a refusal text in English that names the address and ends with an invitation link ([section 7.5](#75-invitations)) without a token. The link carries the address and the fingerprint of its identity key, and the owner's `language` as `lang`. For example:

   ```
   550 5.7.1 anna@example.org receives letters only through DearPost, calm mail for the people you care about, where only the recipient can read a letter. You can write to this address for free in DearPost: https://dearpost.app/invite?lang=de#o2dhZGRyZXNz...
   ```

   SMTP replies are US-ASCII ([RFC 5321, section 4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2); [RFC 6531, section 3.7.4.2](https://www.rfc-editor.org/rfc/rfc6531#section-3.7.4.2)), which no language but English can be written in without changing its letters. So the reply stays a short English sentence, and the page the link opens holds the full text in the owner's language (the exact tag, then its primary subtag, then English), with English beside it. A post office that serves its own page names it in place of `https://dearpost.app/invite`. A text that would not fit on one reply line with the whole link gives way to a shorter one, and at last to the link alone: the link is never cut.
6. **Size and limits.** A declared size ([RFC 1870](https://www.rfc-editor.org/rfc/rfc1870)) above the largest old email the post office takes is refused with `552 5.3.4`. Temporary limits ([section 12.6](#126-delivery)) are answered with temporary replies:
   - the hourly number for the address, or the part of it that one client network may use: `451 4.7.1`;
   - the address's share of old email, or no device to seal to: `452 4.2.2`. Both MUST get the same answer, so that a sender is not told that the person's devices have been away;
   - the share of all old email: `452 4.3.1`;
   - the client network's share of old email, or the part of the address's share that one network may use: `451 4.7.1`.
7. **Accepted.** Otherwise the recipient is accepted with `250 2.1.5`.

Over SMTP a message has one reply after `DATA`, so a role address, which takes automatic mail, and a DearPost address, which does not, cannot share one message: the second kind in a transaction gets `452 4.5.3` and the sender's server sends it separately ([RFC 5321, section 4.5.3.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.10)).

The post office decides again when the message arrives, so that settings changed in between apply.

### 12.4. Mass mail

Mailing lists, newsletters, receipts, notifications, confirmation codes and other automatic mail are refused when they arrive. They are recognised by technical signs only, never by reading the text:

- the null reverse-path `<>`. DearPost addresses send no ordinary email, so a bounce or receipt addressed to them answers forged mail;
- mailing list header fields: `List-Id`, `List-Unsubscribe`, `List-Unsubscribe-Post`, `List-Subscribe`, `List-Post`, `List-Help`, `List-Owner`, `List-Archive` ([RFC 2369](https://www.rfc-editor.org/rfc/rfc2369), [RFC 2919](https://www.rfc-editor.org/rfc/rfc2919), [RFC 8058](https://www.rfc-editor.org/rfc/rfc8058));
- `Precedence: bulk`, `list` or `junk`;
- `Auto-Submitted` with any value other than `no` ([RFC 3834](https://www.rfc-editor.org/rfc/rfc3834));
- `Content-Type: multipart/report`: delivery and read notifications ([RFC 6522](https://www.rfc-editor.org/rfc/rfc6522));
- feedback-loop and sending-service fields such as `Feedback-ID`, `X-SES-Outgoing`, `X-Mailgun-Sid`, `X-SG-EID`, `X-Mandrill-User` and `X-PM-Message-Id`;
- envelope senders at the domains of bulk sending services.

The null reverse-path and sender domains are refused at `RCPT`. Header signs are known only after `DATA`: the built-in receiver refuses such mail with `550 5.7.1` and a short explanation that the address takes letters from people only; behind a front mail server the milter refuses it in the session, and over LMTP the post office drops it instead ([section 12.7](#127-behind-a-mail-server)). Operators MAY add signs. A front mail server that serves only DearPost domains MAY also apply the header signs itself (for example with Postfix `header_checks`).

**The `From` field** is what the recipient sees, and it is checked with the header signs. A message without exactly one `From` field, or whose field does not hold exactly one address, is refused with `550 5.6.0`: the filters before the post office and the client could each take another address for its sender. An address there on one of the post office's old email domains is refused with `550 5.7.1`, like an envelope sender there and with the same exception ([section 12.3](#123-recipients), rule 4). An unquoted comma in the name before an address in angle brackets, a common mistake of honest mail, does not make a second address.

### 12.5. Sealing

Accepted mail is sealed at once, before anything reaches a disk:

```
old-email = {
  "v": "0.1",
  "to": tstr,                        ; the DearPost address it was delivered to: the person's address, also for mail to one they left (section 6.8)
  "envelope_id": bstr .size 16,      ; equal to the envelope's
  "received": uint,                  ; Unix time of receipt, rounded down to the minute
  "mail_from": tstr,                 ; SMTP reverse-path without brackets, "" for <>; in a notice, a domain or "", section 12.7
  "from": tstr,                      ; body of the From header field, unfolded; for display, not verified; empty in a notice
  "message": bstr,                   ; the RFC 5322 message with the trace fields the post office added; empty in a notice
  ? "undelivered": true,             ; a notice that a message could not be delivered, section 12.7
  ? "written_to": tstr,              ; forwarded role mail only: the role address it was sent to, section 12.10
  "office": tstr,                    ; the domain of "to", or of "written_to" when present
  "sig": hybrid-signature            ; object type "old-email", by the domain key of that post office
}
```

- `mail_from` and `from` are valid UTF-8 of at most 2048 bytes: invalid bytes become U+FFFD, and C0 and C1 control characters other than tab and the bidirectional controls U+202A to U+202E and U+2066 to U+2069 are removed, so a display name cannot reorder what the client shows next to it. The marks U+061C, U+200E and U+200F stay: mail programs put them into Arabic and Hebrew names, and they reorder nothing beyond their neighbours. A client does not check that the post office cleaned the text. It cleans whatever it shows of the message in the same way, and after decoding: encoded words ([RFC 2047](https://www.rfc-editor.org/rfc/rfc2047)) can hold any character. `message` is at most 30 MiB, and empty exactly when `undelivered` is present. A notice has an empty `from`, and its `mail_from` is the domain of the reverse-path, what follows its last `@`, only if SPF authenticated it ([section 12.7](#127-behind-a-mail-server)); otherwise it is empty. A notice never names a sender address: a client MUST reject one whose `mail_from` holds an `@`.
- The header section of `message` ends at the first line that is neither a header field nor the continuation of one, as Postfix reads it, so that the post office, the filters of a front mail server and clients agree on the fields of a message. A field starts with a name of printable US-ASCII characters other than colon, then optional spaces or tabs and a colon; a continuation starts with a space or a tab and follows a field or a continuation. Any other line ends the header section, an empty line included; a line that is not empty is then the first line of the body. A line with any other byte before its colon, such as a bare CR, is not a field. A post office refuses a message whose header section has a line longer than 998 characters ([RFC 5322, section 2.1.1](https://www.rfc-editor.org/rfc/rfc5322#section-2.1.1)), or ends at a line of exactly 998 characters that is not empty, which is how a mail server that folds long lines leaves a longer one ([section 12.7](#127-behind-a-mail-server)): it and the filters before it would not agree on the fields of such a message.
- The post office adds `Return-Path` and one `Received` field ([RFC 5321, section 4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4)) with the client's greeting name, its own host name, the protocol (`SMTP`, `ESMTP`, `ESMTPS`, `LMTP`, with the `UTF8` prefix for SMTPUTF8; [RFC 3848](https://www.rfc-editor.org/rfc/rfc3848), [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531)) and the time. It MUST NOT add the client's IP address.
- The post office takes the last-resort prekey ([section 6.3](#63-prekeys)) of every active device of the address, encrypts `cbor(old-email)` and seals the content key exactly as in [section 7.2](#72-sealing), steps 4 to 6, and builds an envelope with `"kind": "old-email"`. It MUST NOT use one-time prekeys: anyone can send old email without an account, and the post office saw the plaintext anyway, so one-time prekeys would add no secrecy and could be drained. Devices keep the last-resort prekey after opening old email.
- The envelope id is `HMAC-SHA-256(k, to, mail_from, SHA-256(message as received))`, cut to 16 bytes, where `k` is a key only this post office knows and every input is prefixed with its 4-byte length. A message retried after a lost reply gets the same id. The post office remembers a keyed hash of the ids it delivered for 24 hours and answers a retry with `250` without sealing it again; clients discard any duplicate that still arrives ([section 7.3](#73-opening)).
- Only the post office that received the message makes old email: the recipient's, or for role mail the one that forwards it ([section 12.10](#1210-role-mail-for-another-post-office)). A post office MUST reject envelopes of kind `old-email` from clients ([section 9.5](#95-send-an-envelope)), and from other post offices except such role mail ([section 10.2](#102-deliver-an-envelope)).
- Buffers that hold the message are bounded and wiped after sealing. Sealing has a memory bound of its own, apart from messages being received, taken only once a sealer is free, so that messages waiting to be sealed hold none of it and messages being received never starve sealing. Together the bounds hold at least one message of the largest size being received and sealed, about five times that size. The plaintext is never written to disk.

A device opens such an envelope as in [section 7.3](#73-opening), step 1, decodes `old-email`, checks that `to` is its own address or one it left, that `envelope_id` equals the envelope's and that `office` is the domain of `to`, and verifies `sig` with the domain key from the verified descriptor of its own post office ([section 5.1](#51-finding-a-post-office)). Forwarded role mail, with `written_to`, is checked as [section 12.10](#1210-role-mail-for-another-post-office) says. Old email sealed before the post office changed that key waits in the cache for up to 3 days, so for 3 days after it saw a change the device also accepts the key before it, the one `key_change` names or the one it remembers.

Old email has no sender identity: there is no trust on first use, no acceptance and no report tag. Clients show it in Old Email, never among letters.

A notice is neither a letter nor old email to read: it never causes a notification of its own, and from the next delivery hour on the client shows it as one quiet line in Old Email: "An ordinary email to you from `<domain>` could not be delivered.", where `<domain>` is `mail_from`, or "An ordinary email to you from an unknown sender could not be delivered." when `mail_from` is empty. The client never shows text from the message, which nobody authenticated.

### 12.6. Delivery

- Old email is cached like an envelope, a connected device gets it at once ([section 8.2](#82-storing-an-envelope)), and it is deleted after acknowledgement or after 3 days. Old email matters less than letters, and a short life keeps one sender from holding the cache for a week.
- There are no returns. Old email that nobody picked up is deleted silently: a return would go to an address that may be forged. The recipient gets a notice only for a message a front mail server could not hand over for 3 days ([section 12.7](#127-behind-a-mail-server)).
- All old email together takes at most a quarter of the cache, so it never crowds out letters. When that share or the cache is full, the post office answers `452 4.3.1` and the sender's mail server retries later, as ordinary email always does.

  At `RCPT` a post office only checks the limits below; it reserves nothing there, so a client that names recipients and never sends the message holds no room and spends no limit. The limits are counted, and the room taken, only for a message that has arrived whole: by the built-in receiver when it stores the message, and behind a front mail server when the policy check at the end of data admits it ([section 12.7](#127-behind-a-mail-server)). A message refused or deferred at a later step spends nothing.

  Picking a message up MUST NOT free room in the share of its address: the message counts until it would expire (to the next full hour), so that a refusal does not tell when the person's devices were there. It counts as long toward the share of the client network, once for each recipient, and toward that of all old email. The reference post office keeps the counts per address and per network in memory, so after a restart it is more lenient for a while; the share of all old email it keeps in its database.

  Reference limits, all checked at `RCPT` and again on arrival:
  - one address may hold half of what is free of the share of old email, and always 2 messages of the largest size (`452 4.2.2`);
  - one client network (for bytes an IPv4 /32 or an IPv6 /48) may send as much (`451 4.7.1`). So either one alone gets at most a third of the share, and several leave room to others, while a fixed number would refuse mail with most of the share empty;
  - of what one address may hold, one network may send a third, and always one message (`451 4.7.1`), so that it cannot keep the address closed to everybody else for 3 days;
  - each address receives at most 60 old emails an hour, and at most 20 of them from one client network (IPv4 /32, IPv6 /64) (`451 4.7.1`). The role addresses together have an hourly number of their own, of the same size.

  What remains: several networks together can use up the hourly number or the share of one address. Its old email then waits at the servers of its senders; letters are not affected.
- Over LMTP the post office gives one reply per recipient. Over SMTP, which has one reply per message, any temporary failure makes the reply temporary, and a mix of delivered and refused recipients is answered `451 4.3.0`, so the sender retries. The remembered envelope ids keep the retry from delivering twice and from sealing again.

### 12.7. Behind a mail server

A post office can stand behind an existing mail server, for example Postfix, that keeps its own mailboxes on the same domains. The post office offers the mail server four services, described below: LMTP, policy delegation, milter and socketmap. These services accept only trusted networks or local unix sockets.

#### LMTP

**LMTP** ([RFC 2033](https://www.rfc-editor.org/rfc/rfc2033)) carries messages for DearPost addresses from the mail server to the post office, with one reply per recipient after `DATA`. The mail server has accepted the message by then, so any permanent refusal, at `MAIL`, `RCPT` or `DATA`, would make it send a notice of non-delivery to a sender that may be forged. The post office therefore never refuses permanently over LMTP on its own. It:

- accepts every sender the mail server accepted, reading the reverse-path as an opaque string whose domain follows its last `@` (Postfix accepts senders that [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321) does not);
- ignores `MAIL` parameters it did not offer;
- accepts every recipient at `RCPT`;
- decides at `DATA` as in [section 12.3](#123-recipients), and answers what it refuses, a declared or real size over the limit included, with `250 2.0.0 Not delivered: <reason>` and drops it.

Mail for an address that was a DearPost address once and is gone is dropped like other refused mail, whether or not its sender is authenticated: a notice of non-delivery could go to a forged sender. A recipient that was never a DearPost address, which the mail server routed to it by mistake, gets `451 4.3.0`, however long the message has waited, so that the mail stays in the mail server's queue, where its operator sees it, until the route is fixed or the mail server's queue lifetime ends, when the mail server returns it to its sender.

A bare CR is read as Postfix reads it before it passes a message on (measured with Postfix 3.7): CRs right before the LF of a line are dropped, however many, and every other CR becomes a space; where the header section ends follows from the text as changed ([section 12.5](#125-sealing)), so a Postfix in front, which never passes a bare CR on, and any other mail server in front are read alike. A bare LF, which Postfix never sends, drops the message. Postfix folds lines longer than 998 characters when it passes a message on over LMTP, and cuts a field name that long into a line without a colon; the mail server SHOULD pass lines on unfolded (Postfix `lmtp_line_length_limit = 0`), and the post office refuses such a message either way ([section 12.5](#125-sealing)).

A recipient that the policy check admitted at the end of data (below) is not held to the hourly and network limits again: only the room of the cache and of old email can still defer it.

A message that the policy check was not asked about at the end of data counts here, for the client in the topmost `Received` field that names one other than the mail server itself. The hourly numbers can still defer it. The share of the client network cannot: the message is in the mail server's queue already, so its bytes are only counted, and the network waits at its next `RCPT`.

**After 3 days.** Temporary replies stay temporary, so the mail server retries, until the message has waited 3 days: once the date of the topmost `Received` field, which the mail server added when it accepted the message, is more than 72 hours old, a temporary failure ends the message. This includes a message too large for the receiving memory of the post office, which reads only its first 64 KiB to decide. Then:

- The recipient gets a notice ([section 12.5](#125-sealing)), at most 20 in any 24 hours per address, sealed like old email but outside the share of old email, with the domain of the reverse-path in `mail_from` only if SPF authenticated it as below and an empty `mail_from` otherwise.
- The sender gets a notice only if it is authenticated: the post office answers `554 5.x.x Not delivered within 3 days: <reason>`, so that the mail server writes a notice to the sender, if the mail server's own `Authentication-Results` field ([RFC 8601](https://www.rfc-editor.org/rfc/rfc8601)), recognised by an authserv-id configured at the post office and present exactly once, shows `spf=pass` with an `smtp.mailfrom` in the domain of the reverse-path; otherwise it answers `250 2.0.0 Not delivered: <reason>`.

A notice goes to the reverse-path, which only SPF authenticates: `dmarc=pass` or `dkim=pass` alone never counts, since they vouch for the `From` field, and a signed message can be sent again with any reverse-path. A post office without a configured authserv-id never makes the mail server write a notice. The mail server MUST keep messages longer than 3 days (Postfix `maximal_queue_lifetime`, 5 days by default), MUST add the `Authentication-Results` field itself, and MUST remove fields that claim its authserv-id from incoming mail. Limits on LMTP sessions for errors and refused recipients do not apply to the trusted mail server.

#### Policy delegation

With **policy delegation** ([Postfix SMTPD_POLICY_README](https://www.postfix.org/SMTPD_POLICY_README.html)) the mail server asks at `RCPT`, with the declared `size`, and again at `END-OF-MESSAGE` with the real size.

At `RCPT` the post office applies [section 12.3](#123-recipients), reserving and counting nothing, and answers `DUNNO` for accepted recipients and for addresses that are not DearPost addresses, so the mail server's other restrictions still apply, and an access reply such as `550 5.1.1 ...`, `550 5.7.1 <refusal>`, `552 5.3.4 ...` or `450 4.7.1 ...` otherwise. While a sender or a client network waits after too many unknown recipients, every address in the old email domains that could be a DearPost address gets `450 4.7.1`, existing or not, so the answers do not tell which exist; addresses in other domains and reserved names, which only the mail server can keep, still get `DUNNO`.

At `END-OF-MESSAGE`, with the real size and the queue id, it admits the message:

- it checks the size, the share of the client network and, for each DearPost recipient, role addresses included, the hourly numbers and the room;
- it reserves that room, in memory, for at most 10 minutes, until the mail server hands the message over by LMTP;
- it counts the message in the hourly numbers and its bytes for the client network;
- it remembers the admitted recipients under a keyed hash of the queue id for 4 days, as long as the mail server may retry.

A client network over its share gets `451 4.7.1` for the whole message, whatever its recipients. For any other reason the post office refuses the message only when all its recipients are DearPost addresses, with the first refusal: the mail server's own mailboxes are not the post office's to refuse for. A message with other recipients goes on, admitted for the DearPost recipients that pass. A message that is refused or aborted later (by the milter, or by the mail server) gets back what was reserved and counted for it.

The mail server SHOULD use unique queue ids (Postfix `enable_long_queue_ids`), by which LMTP knows an admitted message from the topmost `Received` field. The client address in the request is used in memory only, for the limits of sections [12.3](#123-recipients) and [12.6](#126-delivery). A loopback address is the mail server itself, for example its web mail, and belongs to no client network. A refusal text is at most 480 characters and never cuts the invitation link: a long text gives way to a shorter one, then to the link alone.

The post office follows a message by the `instance` attribute from its first `RCPT` request to `END-OF-MESSAGE`: its DearPost recipients and whether it has one that is not. Postfix must reach the policy check for every recipient: it comes after `reject_unauth_destination` and before any `permit` that mail from the internet could match. It SHOULD also come before the mail server's own check for unlisted recipients (Postfix `reject_unlisted_recipient`), which refuses unknown addresses without asking the post office, so they would not be counted; that check stays behind it, for the time when the post office does not answer. The mail server MUST skip the check when the post office does not answer (Postfix `default_action=DUNNO`), so that its own mailboxes never wait for the post office.

#### Milter

With a **milter** ([Postfix MILTER_README](https://www.postfix.org/MILTER_README.html), protocol version 6), at the end of the message, before the mail server queues it, the post office decides as it would over LMTP: the header signs of mass mail and the `From` field ([section 12.4](#124-mass-mail)), a header section too large, a header line too long ([section 12.5](#125-sealing)), the real size, and each recipient again with the room reserved for this message counted as its own.

When every recipient is a DearPost address it refuses the message in the SMTP session if any recipient gets a temporary failure (with that reply) or if every recipient is refused (with the first refusal), so that the sending server, not the front one, writes any notice. Otherwise the message goes on: a message that also has recipients of the mail server's own mailboxes is never refused here, and one reply cannot refuse a message for some DearPost recipients and deliver it to others; LMTP then drops it for those it refuses. It knows the message by the queue id (macro `i`), so that a refusal, or an abort of the message before its end, gives back only what the policy check reserved for this message.

The milter asks for no reply to the intermediate steps, changes nothing in the message, counts the body only by its length, holds the packets it reads within its memory bound, and lets through, undecided, a message it cannot judge, such as one whose header section exceeds its memory. The mail server SHOULD let mail through when the milter does not answer (Postfix `default_action=accept`): LMTP still decides.

#### Socketmap

With a **socketmap** ([socketmap_table(5)](https://www.postfix.org/socketmap_table.5.html)), the map `recipient` answers `OK dearpost` for DearPost addresses in the old email domains, and for the role addresses there when the post office delivers them to an address of its configuration ([section 12.3](#123-recipients)), and `NOTFOUND` otherwise (for `virtual_mailbox_maps`, after the mail server's own maps, so that role addresses the mail server keeps as its own mailboxes stay with it). While the post office accepts connections but does not answer, Postfix waits for its fixed socketmap time limit of 100 seconds before it gives a DearPost address a temporary error, and a message for a DearPost address and the mail server's own mailboxes together waits as long, about 105 seconds in all, before the mail server takes it for its own mailboxes (measured with Postfix 3.7).

The map `transport` answers `OK <next hop>` with the LMTP next hop for the same addresses, and for every address of the old email domains that was ever issued, closed, left or deleted since: a message the mail server took for it earlier then reaches the post office, which delivers or drops it ([section 6.8](#68-changing-the-address)), instead of a notice of the mail server to a sender that may be forged. A mail server with mailboxes of its own SHOULD NOT use it: Postfix asks every map in `transport_maps` for the full address of every recipient and defers the message when one cannot answer, so the mail of its own mailboxes would wait while the post office is down. It routes the old email domains to LMTP with a static map instead, with its own mailboxes there kept on their usual transport.

#### Plaintext at the mail server

The mail server's spam filter checks old email before it reaches the post office. The post office never stores its plaintext. The mail server writes every message to its queue on disk before it delivers it (Postfix always does), and keeps a message it could not hand over there, in plaintext, until it is delivered or ends: while the post office is down or defers it, for up to 3 days, and for up to the mail server's queue lifetime if the post office is down longer. The operator SHOULD watch that the post office is up: a message that outlives the queue lifetime makes the mail server write a notice to its sender, who may be forged.

### 12.8. Built-in receiver

A post office MAY be the MX of its domains itself. Its SMTP receiver ([RFC 5321](https://www.rfc-editor.org/rfc/rfc5321)):

- offers STARTTLS ([RFC 3207](https://www.rfc-editor.org/rfc/rfc3207)) with a certificate for its host name, SIZE ([RFC 1870](https://www.rfc-editor.org/rfc/rfc1870)), 8BITMIME ([RFC 6152](https://www.rfc-editor.org/rfc/rfc6152)), SMTPUTF8 ([RFC 6531](https://www.rfc-editor.org/rfc/rfc6531)), PIPELINING ([RFC 2920](https://www.rfc-editor.org/rfc/rfc2920)) and ENHANCEDSTATUSCODES ([RFC 2034](https://www.rfc-editor.org/rfc/rfc2034));
- discards input that a client pipelined after `STARTTLS`;
- recognises the end of data only as `CRLF . CRLF` and refuses a message with a bare CR or LF with `550 5.5.2`, which rules out SMTP smuggling;
- bounds open connections in total, per client network (IPv4 /32, IPv6 /64) and per IPv6 /48, messages per connection, recipients per message (at least 100), protocol errors, refused recipients, commands that carry no mail (`NOOP`, `RSET`, `VRFY`, `HELP`, repeated greetings) and the memory of messages in transit, reserving memory as data arrives rather than by the declared size; refuses ESMTP parameters after a plain `HELO` and replaces any `Return-Path` field the message brings ([RFC 5321, section 4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4)); keeps the timeouts of [RFC 5321, section 4.5.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2), shortened under load; and cuts off clients that send data slower than a minimum rate;
- logs no IP addresses.

### 12.9. Sending

A post office MUST NOT send ordinary email: no submission for users, no automatic replies, no notices of non-delivery of its own. Clients hand messages for ordinary email addresses to the user's own mail app. Domains that host only DearPost addresses SHOULD publish SPF `v=spf1 -all` and a DMARC policy of `reject`, so that ordinary email claiming to come from them is refused everywhere. A domain that also has ordinary mailboxes on a front mail server publishes SPF for that server only, and DMARC `reject`.

### 12.10. Role mail for another post office

The operator's service address ([section 5.4](#54-service-addresses)) may be at another post office. Role mail that a post office's configuration leads there ([section 12.3](#123-recipients), rule 2) is sealed by the post office that received it, the **forwarder**, and delivered over federation to the post office of the service address, the **holder**. Neither keeps the message in plain text, and the sender and the role address written to travel inside the seal.

1. **Claim.** The forwarder claims prekeys of the service address ([section 10.3](#103-look-up-and-claim-prekeys)) with `"old_email": true`, signed for the domain of the role address, with that role address as `from`. The holder takes role mail only where its operator chose to: for its own service address, the `service_address` of its own descriptors, and from the domains its operator lists, the operator's other post offices that name the same address.

   It answers 403 `forbidden` before anything else, and so before it tells whether the address exists, unless the signing domain is in that list and the claimed address is that service address. It also answers 403 unless `from` is a service name, the verified descriptor of the signing domain names the same address as its `service_address`, and that address takes old email at the holder: it is on one of the holder's old email domains, not kept by a front mail server ([section 12.1](#121-channels)), and its settings have old email on ([section 12.2](#122-address-settings)).

   Otherwise it answers as for any claim, with the key transparency proof, but hands out the last-resort prekey of every active device, never a one-time prekey, and counts the claim in none of the limits of [section 13.5](#135-prekey-claims): it tells only the operator's own post offices about the operator's own address, and old email never takes one-time prekeys. The forwarder checks the record and its proof as a sender's client does ([section 16.7](#167-proofs-for-senders)).
2. **Seal.** The forwarder seals the message as in [section 12.5](#125-sealing), with `to` the service address, `written_to` the role address the message was sent to (for the bare `<Postmaster>`, `postmaster` at the first of its old email domains), `office` the domain of `written_to`, and its own domain key. The envelope id is that of section 12.5 with the service address as `to`, so a message for two role addresses is delivered once, and a retry is answered `250` without sealing it again.
3. **Deliver.** It delivers the envelope as in [section 10.2](#102-deliver-an-envelope), from the role address and without `meta`. The holder checks the conditions of step 1 again and answers 403 when they do not hold. It stores the envelope as old email ([section 12.6](#126-delivery)): without acceptance, report tag or first-letter budget, deleted after acknowledgement or after 3 days and never returned, counted in an hourly number of its own for each forwarding domain (429 `rate-limited`), apart from that of old email for the address, and charged to the share of the sending domain like its letters ([section 13.4](#134-cache-fairness)). Its other answers are those of section 10.2.
4. **Limits at the forwarder.** The forwarder holds role mail to the limits of [section 12.6](#126-delivery), the hourly number of role mail and the share of the client network, but not to cache room: it keeps nothing. While the holder does not take the message, for any reason but its size, the forwarder answers `451 4.4.0`, so that the sender's mail server tries again while the operator puts right what is wrong; a message the holder refuses as too large gets `552 5.3.4`.
5. **Open.** The device opens the envelope as in section 12.5, except that `written_to` must be a service name at `office`, and `sig` must verify with the domain key of the descriptor of `office` that key transparency verified ([section 16.7](#167-proofs-for-senders)), or with the key before it that the descriptor's `key_change` names: the descriptor of the newest proof from that domain that the client accepted, whose `service_address` for `written_to` must be the device's own address. A client without such a descriptor, or whose descriptor does not verify the message, looks `written_to` up once, which answers `no-such-address` with a fresh proof ([section 5.4](#54-service-addresses)), and tries again. Clients show the message in Old Email like any other, with the role address it was written to.

## 13. Abuse resistance

Defences react to behaviour that people do not show, such as writing to thousands of strangers. Honest users should never notice them. Exact values are left to each post office; the values given here are those of the reference post office.

### 13.1. Registration

[Section 9.1](#91-registration) makes every new address cost a real device with the genuine app and an Apple or Google account, and caps addresses per account and, optionally, per device. What the caps take comes back by steps, so that no honest person is locked out, and the steps grow, so that using them up does not pay:

- **Taking names.** A deleted or changed name is never issued again, so each costs a place or a change. At the DearPost post office an account that never pauses gets 3 names at once, 3 more after a week and 3 more a month later, and 9 more by changes, then nothing for a year. The device it uses registers 3 in a month.
- **Shedding reports.** A change sheds none. Deleting a reported address keeps its place for 30 days, by when a report of an unwanted letter has faded by itself, and the next address starts with the smallest budget of first letters ([section 13.2](#132-first-letters)).
- **Many accounts on one device.** The count of the device is the same for all of them. It only slows such a person down. What stops them is that every 3 addresses need another Apple or Google account.
- **An own domain.** Its names are of no use to anyone else, and 10 of its addresses at a time are free of the caps for its owner's account, however many grants the owner makes. Addresses of other accounts there use their own places and count for their devices.

On top of that:

- Challenge, registration and rebind requests are limited per network: IPv4 per address, IPv6 per /64, since one person easily holds a whole /64. Registration and rebinds are also limited per IPv4 /24 and IPv6 /48, and a /48 from which many /64s ask at once counts as one network, so a site cannot spread its requests over its /64s. Nothing is grouped wider than a /24 or a /48, so an attacker cannot lock out a whole provider. Rebinds have a budget of their own, so a flood of registrations from the same /24 or /48 cannot keep someone who lost everything from their address. Challenges are limited per address or /64 only. A post office behind a reverse proxy believes `X-Forwarded-For` only from proxies it trusts. The limit applies before anything else.
- Before a request is attested, registration tells only whether a public rule refuses the name (`name-reserved`). Whether a name is issued or kept privately is told only to an attested request, in one answer for both, and each account is refused only a few names a day ([section 9.1](#91-registration)). So registration is no way to list addresses, nor the names a post office keeps for people. An `open` post office has no account to count those refusals by, so it MUST NOT keep names for people privately (the DearPost post office refuses to start with them). A `closed` one may: it answers only requests that carry the operator's grant of exactly their address.
- The networks are kept in memory, in bounded tables. A full table never turns a new network away: the new one takes the place of an idle one.
- The post office checks the public name rules, grants and used challenges before it calls Apple or Google, so refused requests cost nothing outside. Device counts are written only for created addresses.
- A rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)) needs the registration account, waits 7 days, alerts the old devices at once and cannot be asked again for 7 days after a cancel.

### 13.2. First letters

Writing to someone accepts them. The post offices of a letter state this themselves, so that whether a letter is a reply never depends on the other person's client:

```
acceptance = {
  "v": "0.1",
  "from": tstr,                      ; the address that wrote
  "to": tstr,                        ; the address it wrote to
  "office": tstr,                    ; the domain it is issued under: that of "from" or of "to"
  "expires": uint,                   ; Unix time, a multiple of 86400
  "tag": bstr                        ; 1 to 32 bytes, opaque, checked only by the post office that issued it
}
```

Each post office that handles a letter issues one: the writer's post office when it takes the letter (`office` is the domain of `from`), sent along with the delivery ([section 10.2](#102-deliver-an-envelope)), and the recipient's post office when it delivers the letter (`office` is the domain of `to`). A post office that serves both people issues one. The recipient's devices get them with the letter ([section 9.6](#96-receive-envelopes)), outside the ciphertext; both post offices see who writes to whom anyway, so they reveal nothing new. A client keeps, per correspondent, the longest-running current acceptance from each post office, at most 2, and sends them with its lookups, claims and letters to that correspondent: with a letter in its `DearPost-Meta` header ([section 9.5](#95-send-an-envelope)), never in the envelope.

An envelope is a **reply** if it comes with a current acceptance, issued by the post office that checks it, stating that the envelope's recipient wrote to its sender. Any other envelope is a **first letter**: it starts a conversation the recipient has not accepted. A post office checks only acceptances it issued itself, from the tag alone, at the current time: it keeps no records and asks nobody. An acceptance is current until `expires`, 400 days after the end of the key epoch it was issued in (below), and one that expires later than a post office would issue now is not current, so it cannot be dated ahead. Acceptances are created by writing, never by reading, so the rule needs no read receipts and tells nobody when a letter was opened. Clients cannot check acceptances and need not: one that does not verify only makes the letter a first letter.

An acceptance names the two addresses of its time. When a person changes the address ([section 6.8](#68-changing-the-address)), the post office where they did it takes their addresses there for one another, so acceptances that name the address left go on making their letters, and letters to them, replies. The client keeps and sends them as before. Another post office knows nothing of the change: there the first letter from the new address is a first letter again, until the contact writes to it.

The reference tag, compared in constant time, is

```
tag = epoch || HMAC-SHA-256(k_epoch, "acceptance", from, to, office, expires)[0..16]
```

where `epoch` is the 4-byte big-endian number of the key epoch, 90 days long, counted from 1970, `k_epoch` is a random key of that epoch that only that post office knows, `expires` is 8 bytes big-endian and equals the end of the epoch plus 400 days, and every MAC input is prefixed with its 4-byte length. A post office makes a new key for each epoch and keeps it until the last acceptance made with it has expired, so a leaked key exposes at most one epoch, and the expiry of an acceptance tells only the epoch of the letter, not its day. It accepts a tag only if `expires` is that of the epoch the tag names.

**Forged senders.** The post offices name the sender they were told: the writer's post office its authenticated client, the recipient's post office the `from` of the delivery. Only the client sees who signed the letter. A client MUST check that every acceptance of a letter names the signer of the letter as `from` and its own address, or one it left, as `to`. If they name another sender, the client first looks that address up: when its verified record, or the last one of an address left, carries the identity key that signed the letter, the person changed the address after the letter was sealed ([section 6.8](#68-changing-the-address)). The letter is then theirs from the address the post offices name, which is also the one a report names. Otherwise a post office vouched for someone who did not write the letter: the client shows the letter as forged, keeps none of its acceptances and never sends them to the signer.

Neither the writer nor the writer's post office can make an honest reply a first letter at the replying person's own post office: that post office decides from its own acceptance, and a reply carries no delivery tag, so it cannot be reported there ([section 13.3](#133-reports)). A hostile post office can treat any letter as a first letter towards its own people, and refuse anything; it cannot do so for another post office.

**At the sender's post office.** An envelope is a reply if it comes with a current acceptance of this post office that the recipient wrote to the sender. The post office passes the acceptances it did not issue on in the delivery's `meta`, and the envelope unchanged.

Each sender has a daily budget of **new recipients**: distinct addresses written first letters to in the last 24 hours. Writing again to the same person within the day costs nothing. A recipient counts from the moment a first letter to it is admitted; a letter that is not taken after all gives it back only if no other letter to the same recipient is still in flight and none was taken, so letters sent at once cannot reach more people than the budget. When the budget is spent, the post office answers 429 with `first-letter-limit` and `Retry-After`. The client keeps the letter in transit and sends it again later; nothing is lost. Reference values:

- 20 new recipients a day for a new address;
- 1 more for every 5 replies the sender sent, up to 60;
- 3 fewer for every report about the sender ([section 13.3](#133-reports)), at least 1. Reports count per reporter, not per letter, and weigh 1 (abuse) or 1/2 (unwanted);
- none while the sender has reports of weight 5 or more and fewer than 8 replies per report.

**At the recipient's post office.** Another post office may not enforce budgets, so the recipient's post office keeps its own, and only its own acceptance makes a letter a reply. A reply counts for the sending domain. The devices get the envelope as it came, with the acceptances of section 9.6 next to it. For first letters it applies, as reference values:

- at most 60 new recipients a day per remote sender, counted as at the sender's post office;
- no first letters from a remote sender with reports of weight 3 or more from people at this post office and fewer than 8 replies here per report;
- per sending domain, by registrable domain ([section 13.4](#134-cache-fairness)), on average at most `50 + 50 × min(30, age in days) + min(1000, replies / 2) − 10 × reports` first letters a day and at least 5, where age counts from the first verified request of any name under that domain, and replies and reports are those of all of them, each reporter here counting once; none while the domain has reports of weight 50 or more and fewer than 4 replies per report. A name under a private suffix ([section 13.4](#134-cache-fairness)) has its own age, replies and reports, and all names under the suffix together at most 1,550 a day.

**Counting replies.** A reply raises its sender's standing once per pair of people in 30 days, and its domain's standing once per person here and sending domain in 30 days, as reports count ([section 13.3](#133-reports)): accounts that write to each other daily count once a month. Replies to the people of one other registrable domain ([Public Suffix List](https://publicsuffix.org/)) add at most 10 to a sender's standing in 30 days, however many people and domains its post office has: it issues the acceptances its people hold, and it can invent people and subdomains. Replies to the people of all other post offices together add at most 30.

A person's address and those they left here always count as one, for everything this section, [13.3](#133-reports), [13.4](#134-cache-fairness) and [13.5](#135-prekey-claims) count ([section 6.8](#68-changing-the-address)). Until a post office knows which addresses share a registration account ([section 13.1](#131-registration)), a person here is an address; once it knows, the addresses of one account count as one person, for replies and reports alike. Counts of replies and reports fade with a half-life of 30 days, so standing follows recent behaviour.

The post office learns no content: it sees who writes to whom, which it sees anyway, keeps keyed hashes in memory for a day to count new recipients, keeps keyed hashes of the pairs it counted for 30 days, and stores standing under a keyed hash of the sender address, updated to the day ([section 14](#14-what-a-post-office-sees-and-stores)).

Letters from strangers are shown in Requests as text only. Photos from a sender are shown only after the recipient accepts them.

### 13.3. Reports

A person reports a letter from Requests as unwanted or abusive. A report names the sender and the envelope, never the letter.

**Report tags.** The recipient's post office puts a report tag on every first letter ([section 13.2](#132-first-letters)) that it gives to a device ([section 9.6](#96-receive-envelopes)). Replies carry none, so nobody can report the answers to a conversation they started. A tag proves to that post office that it delivered this first letter from this sender to this recipient, without any record of deliveries. Tags are opaque to clients, at most 64 bytes, and checked only by the post office that issued them. The reference form is:

```
report_tag   = day || HMAC-SHA-256(k,  "first letter", day, envelope_id, sender, recipient, delivery_tag)[0..16] || delivery_tag
delivery_tag = day || HMAC-SHA-256(k', "first letter", day, envelope_id, sender, recipient_domain)[0..16]
```

where `day` is the 4-byte big-endian number of days since 1970, `k` and `k'` are keys only that post office knows, every MAC input is prefixed with its 4-byte length, and `delivery_tag` is the tag the sender's post office put on the delivery of a first letter ([section 10.2](#102-deliver-an-envelope)); it is empty for letters from the same post office. A delivery tag is 1 to 44 bytes. The constant names the kind of letter, so a tag can never stand for a reply.

A post office stores the report tag and the acceptances inside the cached item, in the same write as the envelope, so they belong to that item's recipient and a device never takes a first letter without its tag. An envelope id names one envelope for one recipient: a post office keys cached items, their acknowledgements and the keyed hashes that make an envelope count once by recipient and id. A sender that reuses the id of a letter to an accomplice for its victim makes a second item, with the victim's own tag, that the accomplice's acknowledgement or report cannot touch.

**Repeats.** A repeat of an envelope the post office already accepted, and a different envelope that reuses the recipient and id of one it holds, are answered as [section 8.2](#82-storing-an-envelope) says, before any budget, block, share or cache: a repeat checked or charged again would tell the sender whether the recipient blocked it, or whether the letter was picked up. The name of a repeat covers the envelope alone, never the request, its meta or the delivery around it: a delivery that another post office sends again after midnight carries a new day in the `report_tag` of its `meta` ([section 10.2](#102-deliver-an-envelope)) and is still a repeat.

**From a device.** `POST /v0/reports` ([section 9.8](#98-block-and-report)). The post office checks the tag in constant time and accepts it on the day in it and the 29 days after. Then, in one transaction:

- each envelope counts once for its recipient;
- each reporter counts at most once per sender and once per sending domain in 30 days, however many letters they report. The post office keeps keyed hashes of the envelope, of reporter and sender and of reporter and domain for 30 days. A reporter is an address until the post office knows which addresses share a registration account, and then the account ([section 13.2](#132-first-letters));
- an abuse report weighs 1, an unwanted one 1/2.

Each person may report a bounded number of letters a day. A report that counted against a sender at another post office also counts against the sending domain and is passed on to the sender's post office with the delivery tag ([section 10.5](#105-reports)). It leaves after a random delay of 6 to 48 hours, in bounded batches per post office, and is retried with growing delays for up to 7 days. The reporter's address is never passed on.

**At the sender's post office.** A report from another post office counts only with a valid delivery tag of its own, accepted for 40 days, so a post office can report only first letters it really received from the sender. Each envelope counts once per reporting post office: the delivery tag names that post office's domain. One reporting post office adds at most 2 reports about one sender in 30 days, however many people it serves: it may vouch for its people, and it may also lie. A post office that knows which addresses share one registration account MAY count reports against all of them.

Reports lower the sender's budget of first letters ([section 13.2](#132-first-letters)); they never block replies, so a person can always answer people who wrote to them. With the reference values:

- a person who reports replies they asked for achieves nothing: replies carry no tag;
- one reporter counts once against a sender; silencing a sender at its own post office takes reports of weight 5, so at least 5 addresses there, or addresses at 3 or more other post offices to which the sender wrote first letters; silencing it at one other post office takes 3 addresses there. While reporters are counted by address, one person with several addresses counts several times: at the reference post office one registration account holds up to 3 addresses;
- one reporter cannot throttle a whole domain with letters from accounts of their own: they count once against that domain, and a domain is silenced only by reporters with reports of weight 50 and few replies;
- a hostile post office adds at most 2 reports about one sender a month, and only about senders who wrote first letters to its domain.

**What a report reveals.** The reporter's post office learns that the person reported the letter, and when. The sender's post office learns that a first letter it delivered was reported and from which domain. It never receives the reporter's address, but every envelope has one recipient, and the sender's post office knows to whom it delivered that envelope: a report is not anonymous towards the sender's post office. The random delay hides when the letter was read, within two days. Clients say this before a person reports.

### 13.4. Cache fairness

- Each sender address may occupy at most a fair share of the cache, and so may each other post office's domain together. Above its share, that sender gets 503 `cache-full` while others continue ([section 8.3](#83-bounded-cache-and-backpressure)).
- The shares are set by each post office. The reference post office allows one sender address 1/20 of the cache and one other domain 1/4, but never less than one envelope of the maximum size ([section 7.4](#74-maximum-size)), so a single letter always fits into an empty share. Senders on the post office's own domains have only the per-address share.
- The share of another post office is that of its registrable domain: its public suffix and one label more (`mail.example.com` and `example.com` share one). Subdomains, which cost nothing, do not multiply it.

  Names under a suffix of the private section of the Public Suffix List, which services give out to anyone, such as `github.io` or `duckdns.org`, cost nothing either. They count together as that suffix, as at a push gateway ([section 11](#limits)), and each name gets a part of the suffix's share, so that one name cannot take what the others need. In the reference post office a name gets a quarter while the others use nothing, and less with the square of what they leave: names that take all they can leave a quiet one its part, however many they are.

  This is what "registrable domain" and "requesting domain" mean for every limit on other post offices: the share of the cache, uploads, requests, first letters ([section 13.2](#132-first-letters)), reports, missing addresses and prekeys ([section 13.5](#135-prekey-claims)). A post office on a domain of its own does not depend on what others do under a suffix.
- All other post offices together may hold at most a part of the cache (the reference post office: 3/4), so the post office's own senders always have room.
- A share is a rolling 7-day charge. An upload counts toward it from the moment it reserves its room, a resumable one part by part. An accepted envelope counts from acceptance until its own expiry 7 days later, whether it is picked up, dropped because the recipient blocks the sender, or still waiting; a retry of it counts nothing more ([section 8.2](#82-storing-an-envelope)). So no answer shows whether or when a recipient picked a letter up or blocks the sender ([section 8.2](#82-storing-an-envelope)). A share bounds what one sender or one domain may send in any 7 days, not only what it has waiting.

  The reference post office sums the charges per party and per hour in which they end, under a keyed hash of the sender address or domain, never with an envelope id or a recipient; a charge ends at the first full hour at or after its envelope's expiry. It charges a sender of another post office to one of 64 buckets of that post office's registrable domain, chosen by a keyed hash of the sender address, and gives each bucket the share of one sender, so a post office that names a new sender for every envelope does not add rows. The cost: senders of one post office in one bucket share one sender's share, and a sender that fills it holds back the others in its bucket (about 1/64 of that post office's senders) until its charges end, within the share of their domain.

  So that many new domains do not add rows either, it charges the buckets, domains and return notices of other post offices under their own names only up to a bound per class set by the size of the cache, from a party's first charge until its last one ends; a party past the bound is charged to one of 64 overflow groups of its class, chosen by a keyed hash of its name, and shares that group's share until a place frees ([section 8.3](#83-bounded-cache-and-backpressure)).
- The limits for the whole cache and for all other post offices together count what the cache holds, so the cache never needs room for a week of traffic. Space that envelopes leave counts as free again only at the next full hour of the post office's clock, and while such a limit is full, every refusal names that hour ([section 8.3](#83-bounded-cache-and-backpressure)). Between two full hours these limits change only with what arrives.
- What remains: several senders together (several addresses or domains) can keep the whole cache, or the part for other post offices, exactly full. On a post office with little other traffic they then see at each full hour whether anything left during the hour before, and if they know that only one recipient had letters waiting, they learn to the hour when that recipient picked up, or that it blocks them. One sender or one domain alone cannot do this, since its share is smaller than these limits; a larger cache makes it costlier ([section 14](#14-what-a-post-office-sees-and-stores)).
- A post office does not know the recipient's contacts ([section 14](#14-what-a-post-office-sees-and-stores)), so it cannot give them priority. Shares per sender keep a flood from one sender or one domain from crowding out everyone else.

### 13.5. Prekey claims

Prekeys are handed out only to authenticated devices and post offices. Reference values:

- **Claims without a letter.** Each pair of writer and recipient may claim prekeys 3 times. After that every claim waits twice as long as the one before, starting with 1 minute and up to 24 hours, until a letter from the writer to the recipient arrives that is sealed to a prekey handed to that writer, which resets the pair. Any other envelope leaves the count as it is. The writer is the authenticated address for a local client and the `from` of the claim request for another post office ([section 10.3](#103-look-up-and-claim-prekeys)). The post office settles the claims before it checks blocks ([section 9.8](#98-block-and-report)), so a blocked sender meets the same waits and answers as any other.
- **Per device.** A claim with a valid acceptance from the address ([section 13.2](#132-first-letters)) comes from someone the owner wrote to: it gets a one-time prekey while the device has any, up to 10 an hour and 20 at once. All other claims together get at most 3 one-time prekeys of a device an hour and 12 at once, never the last 5, which are kept for people the owner wrote to; of these, each requesting post office gets at most 1 an hour and 4 at once, so none can take alone all 5 that a full stock of 10 has for strangers, and each local writer 1 an hour and 2 at once. Above that, claims get the device's last-resort prekey: letters still go out, and nobody can empty the stock.
- **A device without a valid last-resort prekey.** A device that has not connected for weeks has only one-time prekeys left. Only a letter that waits for it can bring it back: a silent push signal does not open an app that was closed ([section 11.8](#118-post-office-behaviour)). So claims without an acceptance, such as that of a friend who answers an invitation, may then take its one-time prekeys below the last 5 too, within the same limits, but never the last 2, which are kept for people the owner wrote to. A claim past these limits leaves the device out ([section 9.4](#94-claim-prekeys)). If no device is left, the answer is 503 `no-prekeys` with `Retry-After` (an hour), and the letter waits at the sender. Handing out more would let anyone cut the device off from everybody.

  What remains: several hostile post offices together, or many local accounts, can take the strangers' part as fast as they are allowed, so that first letters from strangers to that device are sealed to its last-resort prekey. Such a letter has no forward secrecy until the device deletes the private part of that prekey: it replaces the prekey within a week, which ends its use for new letters, and deletes the private part 16 days after that ([section 6.3](#63-prekeys)). If the device has no valid last-resort prekey, they can hold up first letters from strangers until it connects. Letters from people the owner wrote to keep one-time prekeys. Old email never takes one-time prekeys ([section 12.5](#125-sealing)).
- **Many addresses.** A person may look up or claim at most 200 distinct addresses a day; letters to addresses at their own post office count too, since the answer tells whether the address exists.
- **Missing addresses.** Lookups, claims and deliveries ([section 10.2](#102-deliver-an-envelope)) all tell whether an address exists, so they share these budgets, and each takes from them before it is answered and gets back what it took when the address exists: concurrent requests cannot go past a budget.

  Each writer at another post office may look up, claim or deliver to addresses that do not exist at most 5 times at once, regaining 10 a day, so that a few abusive writers cannot spend their post office's budget quickly, and each requesting post office 200 times a day, plus one for every 5 distinct existing addresses it looked up recently (counted with a half-life of a day), up to 5000 more. While either budget is spent, every lookup and claim of that writer or post office gets 429, for existing addresses too, so the answers do not reveal which addresses exist.

  While the budget of a post office is spent, each of its writers that has missed fewer than 2 addresses that day is still served, from a second budget of the same size, so that a few abusive accounts cannot shut out its honest people; a post office that invents writers gets at most twice its budget. Lookups, claims and deliveries with a valid acceptance from the address are always answered: the writer got a letter from it, so the answer tells nothing new.
- **Missing addresses at home.** A sending post office MUST hold each of its people to a limit on lookups, claims and letters to addresses that do not exist at each other post office, no looser than the per-writer limit above (reference: 5, regaining 10 a day, and at most 10 in any 24 hours): the other post office's budget is shared by all its people. Only an answer `no-such-address` counts, when it comes, so letters to people who exist never wait for each other.

  A person's requests in flight are bounded instead: to one other post office at most as many at once as misses are left there and at most 5, since that post office takes one in advance from the same budget for each request; and at most 8 at once to all of them. With no miss left a request is answered 429 at once. Further ones wait for their turn, at most 32 per person, beyond which the post office answers 429; a request takes its place among the 8 only with its turn, so requests waiting for a slow post office never keep a person from the others. Each count "a day" in these limits is over any 24 hours, not a calendar day.
- **One post office, many domains.** A post office counts a writer across all the domains it serves, so the limits at home count per other post office, not per domain: a person writing to people at several domains of one post office has one budget there and one turn. Domains are one post office when discovery ([section 5.1](#51-finding-a-post-office)) finds them at the same host and port, or when their descriptors carry the same domain key. Both come from that post office's own answers, a descriptor served at that host for the domain and signed by that key, so nobody else can join a domain to a post office or part one from it. A domain whose discovery fails counts as its registrable domain ([Public Suffix List](https://publicsuffix.org/)). A post office that serves several domains SHOULD sign all their descriptors with one domain key, so that other post offices hold their people to its limits as one.
- **Refill.** When a device has fewer than 8 one-time prekeys, its post office tells it through its stream if it is connected and otherwise wakes it with a push signal ([section 11.8](#118-post-office-behaviour)), at most once an hour. The device fills its stock up to 10 again. So a full stock is not refilled after each letter but after three, and claims that stop at the last 5 still lead to a refill. The signal says nothing of prekeys: a device that is woken and opens no stream learns their number from an upload with no prekeys ([section 6.3](#63-prekeys)). Without one-time prekeys senders use the last-resort prekey.

## 14. What a post office sees and stores

This table is complete for the reference post office: everything its database and its memory hold about people, devices, networks and other post offices.

| Data | Seen | Stored |
|---|---|---|
| Letter content, photos, subject, the writer's name ([section 7.1.1](#711-the-writers-name)), formatting ([section 7.1.2](#712-formatting)) | Never | Never |
| Old email in plain text ([section 12](#12-old-email)) | In memory while it is sealed | Never |
| Sender address of an envelope | Yes | Until the envelope is delivered or expires |
| Charges of the shares: per own sender address, per bucket of another post office's senders, per sender domain or other post office, under a keyed hash, the bytes accepted, summed per hour | Yes | Until the envelopes' 7 days have passed (to the full hour), whether they were picked up or not. Never with an envelope id or a recipient ([section 13.4](#134-cache-fairness)) |
| Repeat tags: per envelope accepted or passed on, a keyed hash of its sender and the SHA-256 of the envelope; per return notice taken from another post office, a keyed hash of that post office's domain and the notice; each with the party it counts against (a keyed hash of the sender or domain) and the hour its charges end; per party, the number of its tags | Yes | Until the charges end, whether the envelope or notice was picked up or not; nothing else, never an address or an envelope id ([section 8.2](#82-storing-an-envelope)). Bounded per party and per class ([section 8.3](#83-bounded-cache-and-backpressure)); above a bound the flooding party's oldest go first |
| Finished uploads: a keyed hash of the sender and the `upload_id`, and when it is forgotten | Yes | 24 hours after the upload was opened, so a device that lost the answer learns its upload is done ([section 9.5](#95-send-an-envelope)) |
| The key of these keyed hashes | No | In a file of its own next to the database, never in it, left out of backups. Losing it only empties the shares and forgets repeats and finished uploads |
| Recipient address, envelope size, time | Yes | Until the envelope is delivered or expires |
| Who looks up an address or claims its prekeys, and which address: for its own people, and for people of other post offices, whom their post office names ([section 10.3](#103-look-up-and-claim-prekeys)) | Yes, before a letter is sent and also if none follows | Never; only the counts under keyed hashes below, in memory, up to 1 day |
| Envelopes (already end-to-end encrypted) | Yes | In the cache until delivered or expired ([section 8.3](#83-bounded-cache-and-backpressure)) |
| Unfinished uploads: the sender, the size and the parts received ([section 9.5](#95-send-an-envelope)) | Yes | Until finished, at most 24 hours |
| Return notices (envelope id, reason, sender address) | Yes | At the recipient's post office until the sender's post office took them, at most until 7 days after the envelope expired (2 days after the notice was made, if that is later), with the time and the failures of the last attempts per sender domain; at the sender's post office until the sender's devices took them, at most 30 days ([section 8.4](#84-returns)) |
| Alerts for the owner of an address or a domain, a device added to the address included, and notices to a person's other devices of a change or deletion of the address (sections [5.3](#53-domains-hosted-for-their-owners), [6.5](#65-adding-a-device), [6.7](#67-losing-everything-and-rebinding-an-address), [6.8](#68-changing-the-address) and [6.9](#69-deleting-the-address)) | Yes | Until the owner's devices took them, at most 7 days |
| The post office directory with its confirmations, which is public ([section 15.6](#156-confirmations)) | Yes | The newest one, until a newer one takes its place |
| Aggregate counters for operations (envelopes accepted and refused, cache use) | Yes | As the operator keeps metrics; never per address or per IP |
| Public keys and address records, with the time the address was created | Yes | Until the address is deleted ([section 6.9](#69-deleting-the-address)) |
| Prekeys | Yes | One-time prekeys until handed out or replaced, last-resort prekeys until replaced or expired; all of them until the address is deleted |
| Per device: `next_prekey_id` and the SHA-256 of its last stock replace | Yes | While the device is in the address record |
| Places given back, under the keyed hash of the registration account: when the address was deleted or left and when its place comes back or came back, and whether it was one for own domains; never which address ([section 9.1](#91-registration)) | Yes | 365 days |
| Which address was registered with which keyed hash of an account, and which of its limits it counts against | Yes | Until the address is deleted, for rebinding ([section 6.7](#67-losing-everything-and-rebinding-an-address)) and for the places |
| Rebinds: the address, when one was asked for, its record's version, when it takes effect or was cancelled ([section 6.7](#67-losing-everything-and-rebinding-an-address)) | Yes | Until 30 days after the end of the hold or the cancellation |
| App Attest public keys and counters | Yes | Until unused for 2 years |
| Registration challenges | Yes | Until they expire |
| Hashes of all issued addresses and their skeletons | Yes | Permanently, to prevent reuse |
| Hosted domains and claims of domains, their owners and DNS check results | Yes | While hosted or claimed; a claim whose records never check out 7 days |
| Number of domain claims an account hash, or an address without one, added | Yes | For a day |
| Hashes of grants for hosted domains | Yes | Until used or expired |
| Keyed hashes of the operator's grants of kept names: the address and the code, and whether the grant passes the limits | Yes | Until used or expired |
| Number of names refused to each account hash | Yes | For a day |
| Which owner gave out an address on a hosted domain | Yes | Until the address is deleted; the owner's address goes with their own deletion, and a random name takes its place |
| Closed addresses on hosted domains | Yes | While closed |
| That a change of a closed address did not count ([section 6.8](#68-changing-the-address)) | Yes | Until the address is deleted |
| Addresses a person left: the last record, the pointer, whether it is shown, when it was left, and the first address the person had here, which ties them together and under which everything the person is counted for is kept | Yes | Until the person deletes the address |
| Changes of address to a new name: when, whether on the person's own domain, and when the next ones come, per account hash, or under the first address for someone registered without an account; never the names | Yes | 365 days; without an account at most until the address is deleted |
| SHA-256 of a person's last change of address, so that a retry gets the same answer | Yes | Until the next change or the deletion |
| Waiting deletions: the address, when it was asked for, when it happens and when the place comes back | Yes | Until the deletion, or until it is cancelled |
| Person who left for another post office: the devices, with what waits for them ([section 6.8](#68-changing-the-address)) | Yes | 7 days |
| Move pointers of closed addresses | Yes | While closed, at most 90 days after the closure |
| Hashes of blocked senders | Yes | Until the user unblocks |
| Address settings | Yes | Until changed |
| Counts of replies and reports per sender, under a keyed hash of the address, and per sending domain, updated to the day | Yes | Until they fade, 180 days without activity |
| Keyed hashes of reported envelopes, of reporter and sender, of reporter and sending domain, of reporting post office and sender, of the two people of a counted reply, of a person here and the sending domain of a reply, of another post office and a sender for replies | Yes | 30 days |
| Reports waiting for another post office (sender, envelope id, delivery tag) | Yes | Until sent: 6 to 48 hours of delay, then at most 7 days |
| Report tags of cached first letters, with the delivery tag from other domains, and the acceptances of cached letters | Yes | Inside the cached item, while it is cached |
| Acceptances it issues ([section 13.2](#132-first-letters)) | Yes | Never: each is checked from its tag alone |
| Keys of acceptance tags, one per 90-day epoch, encrypted with a key of the post office | Yes | Until the last acceptance made with one expires, at most 490 days |
| Keyed hashes of delivered old email | Yes | 24 hours, at most 1,000,000 |
| Counts of new recipients, lookups, missing addresses, prekey claims and prekeys handed out per device and per requesting domain or writer, of push signals for a low stock of prekeys per device, of old email received an hour per address, for the role addresses and per client network and address, and of notices of undelivered old email and own lookups ([section 9.3](#93-look-up-an-address)) per address | Yes | In memory only, keyed hashes, up to 1 day |
| Cache room held for old email a front mail server has queued, per message and recipient | Yes | In memory only, until delivered, at most 10 minutes |
| Recipients of old email admitted at the end of data, under a keyed hash of the front mail server's queue id, with the size and a keyed hash of the client network | Yes | In memory only, at most 4 days |
| Opaque push handles, with their gateway and expiry | Yes | Until replaced, removed, reported `gone` or expired (at most 30 days) |
| Waiting push signals (device, due time, attempts, the notice asked for) | Yes | Until sent, at most 24 hours, with a notice 7 days |
| When a waiting letter or security warning is due for a notice, or that the notice was given ([section 11.8](#118-post-office-behaviour)) | Yes | On the waiting item, and gone with it. Never when a person or a device was last there |
| Tickets of push gateways, per gateway and own domain ([section 11.5](#115-gateway-api)) | Yes | Until replaced, or 90 days unused |
| Domain keys of other post offices: the domain, the fingerprint of its key and the day of first contact ([section 5.1](#51-finding-a-post-office)) | Yes | Yes: forgetting a key would let another one take its place. The day sets how many first letters the domain may send ([section 13.2](#132-first-letters)) |
| New domain keys that wait: the domain, the fingerprint, the first and the last look ([section 5.1](#51-finding-a-post-office)) | Yes | Until the key counts or the wait ends, at most 48 hours after the last look |
| Descriptors of other post offices | Yes | In memory only, at most 24 hours after the last fetch |
| Key transparency tree and heads | Yes | Yes, bounded ([section 16.13](#1613-storage)) |
| Previous versions of address records | Yes | 30 days |
| Pending bindings and updates for witnesses | Yes | Until in the tree; updates 8 days |
| Devices removed from an address | Yes | 30 days, to let them read its history ([section 16.8](#168-monitoring-by-the-owner)) |
| As a witness: the newest head of each log it audits, the chains and signatures of the epochs before, restarts, stalls and evidence of misbehaviour ([section 16.9](#169-witnesses)) | Yes | Yes, bounded; all of it is public |
| Which devices hold a stream open ([section 9.6](#96-receive-envelopes)) | Yes | In memory only, while it is open |
| Requests counted for the rate limits: per device (all its signed requests, and of these lookups, streams opened, parts of uploads, stock replaces, history checks, refill signals, changes and deletions of the address and moves), per person under the first address they had here ([section 6.8](#68-changing-the-address)): envelopes sent, reports, changes of domains, and moves and deletions signed by the identity key ([section 9.2](#92-authentication)), per other post office (all its requests) | Yes | In memory only, until the allowance is full again: minutes, at most 12 hours |
| Nonces of signed requests ([section 10.1](#101-request-signing)), with the device, address or post office that signed: a keyed hash of both, and how many each signer has | Yes | In memory only, at most 20 minutes |
| Old email on its way: per message a front mail server is receiving, its DearPost recipients | Yes | In memory only, an hour |
| Bytes of old email per address, per client network, and per client network and address, under keyed hashes, summed per hour | Yes | In memory only, until the messages' 3 days have passed (to the full hour), whether they were picked up or not ([section 12.6](#126-delivery)) |
| Recipients of old email tried that do not exist, per client network and per envelope sender within it, and which existing addresses a client network wrote to, under keyed hashes | Yes | In memory only, up to 1 day ([section 12.3](#123-recipients)) |
| IP addresses | While connected | Never logged or written to disk. In memory only: while requests run, the post office counts the requests it cannot authenticate before their body, the connections, uploads and unauthenticated bytes in flight per network (an IPv4 address or /24, an IPv6 /64 or /48) and forgets the network when they end. For registration it counts recent registrations per network (an IPv4 address and /24, an IPv6 /64 and /48), and of requests signed by an identity key those that failed per network ([section 9.3](#93-look-up-an-address)), and forgets a network once its allowance is full again (the reference post office: within 30 minutes) |
| A witness: that an IP address checks a log | When a device asks it while the device's checks fail ([section 16.8](#168-monitoring-by-the-owner)): a witness that answered the device, with a report or an error such as 404, at most once a day, and once more 2 hours 10 minutes after the run of failures reached 48 hours if the witness's head was just short of that point; a witness the device reached that gave no answer (none in time, or 429 or 5xx) at most once every 5 hours. A witness the device could not reach saw no request | Never logged |
| Read status, delivery time, presence | Not part of the protocol | Never |
| Sent letters, contacts, delivery schedule | Never | Never |

A post office's answers to senders show nothing about recipients' devices, with four residual signals:

1. Several senders together that keep the whole cache, or the part for other post offices, exactly full on a post office with little other traffic can learn at each full hour whether envelopes left during the hour before, and so, to the hour, when a recipient they alone wrote to picked up, or that it blocks them ([section 13.4](#134-cache-fairness)). A post office MUST NOT make this signal finer than a full hour. A large cache makes it costly: the group must fill it, with at least three registrable domains for the part for other post offices.
2. A requester that claims a device's one-time prekeys faster than they last gets the device's last-resort prekey once they are spent, and one-time prekeys again once the device has connected and refilled them ([section 13.5](#135-prekey-claims)), so it learns when the device was online last. Claims are limited per requester, which bounds how often it can look: with a stock of 10 and the limits of the reference post office, a requesting post office on average once in 5 hours, several of them together once in about 2 hours. The signal is the price of forward secrecy with one-time prekeys.
3. Ordinary email to an address whose devices have all been away until their last-resort prekeys expired, about a week, is answered as if the address's share of old email were full ([section 12.3](#123-recipients), rule 6). A sender who is sure that the share is not full can conclude that nobody was there. The answer is temporary because the message would otherwise be lost, or kept in plain text until a device returns.
4. A letter of a blocked sender never comes back, while others come back when no device of the recipient connected for 7 days ([section 8.4](#84-returns)). So somebody who has a second address, or knows another writer, can learn of a block from a person who was away with all their devices for a whole week after the letters were sent. A person who opens the app once in that week shows nothing. A post office MAY close this by keeping the id and the sender of such a letter, without its body, and returning it as if it had waited.

Post offices MUST NOT include in backups what this table keeps only until delivery, or anything else that says who wrote to whom: not the cache, waiting items, returns, reports, uploads, push signals or the charges of the shares. The one exception is the hashes of blocked senders: without them a restore would let everybody write again whom people have blocked. Such a hash is the SHA-256 of an address, kept with the address that blocks it, so whoever has the backup can test whether somebody they can name is blocked there. Post offices SHOULD encrypt their backups. A backup still holds what was deleted after it was taken, addresses that their people deleted included ([section 6.9](#69-deleting-the-address)), and a restore brings them back, so post offices SHOULD keep backups for days, not for years.

The reference post office writes such a backup itself (`postoffice backup`). It seals each cached envelope once more with a random key of its own, kept in its database and deleted with the envelope. The database overwrites deleted rows, and its write-ahead log, which holds recent changes, is emptied about once a minute. So once an envelope has left, the post office's files no longer hold its key, and the storage it took cannot be read back; a copy of the cache file without the database cannot be read either.

**What another post office learns.** The recipient's post office learns the writer's address before a letter is sent. The app checks an address as soon as the person has entered it ([section 5.2](#52-is-this-address-secure)), and claims prekeys before it seals; for an address at another post office, the person's own post office asks there and names both addresses, the person's and the one asked about ([section 10.3](#103-look-up-and-claim-prekeys)). The other post office needs the writer's address for its limits per writer ([section 13.5](#135-prekey-claims)). So its operator can tell that the two may know each other, also when the person changes their mind and sends nothing.

It does not see the IP address of the person's device, only that of the person's post office, and the person asked about is told nothing. The table says what the reference post office keeps of such a request. What the operator of another post office keeps, nobody can check from outside.

## 15. Post office directory

The directory lists the post offices that apps offer when someone registers an address, and what key transparency requires of each of them ([section 16](#16-key-transparency)). Being listed is approval for two things: for registration in the apps, and for the two notices that the push gateway shows a person in the name of the app ([section 11.5](#115-gateway-api)). Any post office, listed or not, exchanges letters with any other and wakes its own people's apps. Post offices apply to be listed by a pull request to the protocol repository, whose `directory/` folder holds the source of the directory and the conditions (section 15.5).

### 15.1. Document

```
directory = {
  "v": "0.1",
  "issued": uint,                     ; Unix time
  "valid_until": uint,                ; Unix time, after issued and at most 400 days after it
  "offices": [+ directory-office],    ; at most 512
  "witnesses": [+ directory-witness], ; at most 256
  "confirmed_by": [+ tstr],           ; domains from "witnesses" whose post offices confirm the directory (15.6); at most 8
  "sigs": [+ directory-signature]     ; at most 8, section 15.2
}

directory-office = {
  "domains": [+ tstr],                ; the domains apps offer at registration, in the order shown; at most 32
  "domain_key_fingerprint": bstr .size 32, ; SHA-256(cbor(domain_key)) of its descriptors (5.1)
  "country": tstr,                    ; ISO 3166-1 alpha-2, in capitals
  "operator": tstr,                   ; an organisation or a role, never a person's name
  "privacy_policy": tstr,             ; https URL
  "limits": tstr,                     ; https URL of its published limits on registration and sending
  "abuse_contacts": [+ tstr],         ; addresses, at least abuse@ of each of its domains (4.2); at most 64
  "witnesses": [+ tstr]               ; domains from "witnesses" below; at most 32
}

directory-witness = {
  "domain": tstr,                     ; the name the witness cosigns under (16.9)
  "operator": tstr,
  "key": hybrid-public-key            ; the domain key of the witness's descriptor
}
```

A client refuses a directory that breaks any of these rules:

- It is deterministic CBOR ([section 3.2](#32-encoding)) without tags, of at most 1 MiB.
- Domains are lowercase, in A-label form. No domain belongs to two offices, no two offices have the same `domain_key_fingerprint`, and no two witnesses have the same domain or the same key.
- `country` is two capital letters A to Z. `operator` is 1 to 128 bytes, without control characters or space around it. `privacy_policy` and `limits` are `https` URLs of at most 512 bytes. Every abuse contact is an address in its normal form ([section 4](#4-addresses)), and the office lists `abuse@` of each of its domains.
- An office lists each of its witnesses once, and each is in `witnesses`. So is each domain in `confirmed_by`, which names it once.
- **No office witnesses itself.** A witness of an office is never the office: its domain is none of the office's domains, and the fingerprint of its key is not the office's `domain_key_fingerprint`. A witness that is a listed post office, by domain or by key, is listed under one of that office's domains, with its domain key and its operator.

Fields this version does not know, at any level, are covered by the signatures and otherwise ignored.

The maintainers list the offices in the order of their first domain, so that none comes first by its place in the list. An app shows them in that order, or puts first the post office its own publisher runs and selects it, and always lets the person enter another domain.

### 15.2. Signatures

```
directory-signature = {
  "key": bstr .size 32,               ; SHA-256(cbor(directory key))
  "sig": hybrid-signature             ; object type "directory"
}

signed_bytes = "DearPost-v0.1:directory" || 0x00 || directory without "sigs"
```

There are three directory keys, hybrid signing keys ([section 3.1](#31-algorithms)) kept offline, each apart from the others, so that a directory needs two of them and the loss of one stops nothing. They sign when the list changes, and at least once a year. That a signed list is still the newest, the post offices say that confirm it (section 15.6): they can neither add a post office to it nor change one. Apps ship their public keys. Each key adds one signature to a directory; signatures do not cover each other, so they are added in any order.

The directory without `"sigs"` is the document as received with its `"sigs"` entry taken out and the count of its map one less: a client takes the other entries byte for byte as they came, never an encoding of its own, so that fields it does not know are covered. A directory counts if the signatures of at least 2 different keys the app ships verify. Signatures of other keys, another signature of a key that signed already, and signatures that do not verify are ignored.

A directory key is replaced through app updates: the maintainers sign with a new key once the apps in use ship it, and keep signing with at least 2 keys that every app in use ships.

### 15.3. Serving, fetching and keeping

`GET https://dearpost.org/v0/directory`, with no signature, answers with the newest signed directory and its confirmations, with `Content-Type: application/cbor` and an `ETag`:

```
confirmed-directory = {
  "directory": bstr,                  ; the directory, as it was signed
  "confirmations": [* any]            ; each a directory-confirmation (15.6); at most 16
}
```

The answer is deterministic CBOR like the directory. Its authenticity comes only from the signatures in it, so any mirror may serve it too. The maintainers sign a new directory after any change of the list, and a new one before the old one has 60 days left.

Apps ship the latest directory with its confirmations, in the same form, and the 3 public directory keys. They fetch the directory at most once a day, with a conditional GET (`If-None-Match`, `If-Modified-Since`), and before they show the registration list if they last checked it more than a day ago. A fetch that failed is tried again later (the reference client: an hour later in the background, a minute later before the registration list). A client that has no list to offer fetches the directory whenever somebody opens the registration list or tries again, no matter when it last asked. A push gateway goes by the same rules, but asks about once an hour ([section 11.5](#115-gateway-api)). A client accepts a directory only if:

1. it is a document of [section 15.1](#151-document) of a version it knows (`"v": "0.1"`);
2. the signatures of at least 2 different directory keys it ships verify (section 15.2);
3. `issued` is not more than 5 minutes after the client's clock;
4. `valid_until` is later than the client's clock;
5. it is newer than what the client holds: `issued` is later than that of the directory it holds, or it is the same directory, with the same `signed_bytes`, and its confirmations make it fresh for longer (below). A client never goes back to an older directory.

Otherwise it keeps what it holds. The copy shipped in the app is checked for 1 and 2 only, and the client keeps the newer of it and the one it stored. A newer directory replaces an older one also when nobody has confirmed it.

**Freshness.** A directory counts as the newest until

```
fresh_until = min(valid_until, max(issued, confirmed) + 30 days)
```

where `confirmed` is the time by which a strict majority of its confirmers, `floor(n / 2) + 1` of the `n` in `confirmed_by`, had confirmed it: of the newest valid confirmation of each of them, in order from the newest, the time of the one that makes the majority. With fewer, only `issued` counts. So a directory that was just signed needs no confirmation for 30 days, and one of two confirmers may be away for more than three weeks before anybody notices.

An app offers the registration list only from a directory whose `fresh_until` is later than its clock. Without one, and without network, it says calmly that the list could not be loaded, and still lets the person enter another domain. Offering a post office that a newer directory dropped to someone new is the one harm this prevents.

**Requirements never relax.** What key transparency requires of a listed post office, its domain key fingerprint and the quorum of its witnesses, comes from the newest directory the client verified, and keeps applying after `fresh_until` and `valid_until`, until a newer verified directory replaces it. It is never relaxed because nobody confirmed a directory or a fetch failed. A post office that a newer directory no longer lists falls back to the rules for other post offices ([section 5.1](#51-finding-a-post-office)), with the domain key the client already remembers; one that a newer directory lists is held to its entry from then on.

### 15.4. Witnesses

On heads of a listed post office, clients require valid cosignatures from a strict majority of the witnesses the directory lists for it: `floor(n / 2) + 1` of `n` ([section 16.9](#169-witnesses)). Cosignatures of other witnesses, listed for other offices or not at all, do not count.

A listed post office SHOULD use at least 3 witnesses, each on a server of its own. With fewer, one witness that is away leaves its new heads without a quorum: clients accept the last head that has one for at most 2 hours 10 minutes ([section 16.7](#167-proofs-for-senders)), and then refuse the office's lookups until the witness is back.

Witnesses guard against a break-in: whoever steals a post office's domain key cannot get its heads accepted without cosignatures from servers they do not hold. This holds only while the servers share no credentials, such as one hosting account, one SSH key or one administrator's computer; they SHOULD have separate ones. Against a post office that lies, its signed heads, the gossip in letters and its users' own checks are the guard ([sections 16.1](#161-guarantees), [16.8](#168-monitoring-by-the-owner) and [16.10](#1610-gossip-in-letters)); they need no third party.

### 15.5. Approval and delisting

A post office can be listed if it passes the protocol conformance suite `dearpost-conformance` ([section 17](#17-versioning-and-conformance)), publishes a privacy policy, names its country and operator, lists abuse contacts that reach a human ([section 4.2](#42-reserved-names)), publishes its limits on registration and sending, runs key transparency with witnesses as in section 15.4, signals through a push gateway its descriptor names ([section 11.3](#113-gateway-descriptor)), registers new addresses, keeps to the [design principles](#1-design-principles), and has domains and an operator nobody could take for DearPost itself. The maintainers decide whom to list. Without a push gateway the people of a post office learn of a letter only when they open the app. The maintainers check the source of an application with `dearpost-directory check -online`, which anybody can run.

The maintainers read the reports of the witnesses of every listed post office (`GET /v0/kt/witness/{log}`, [section 16.9](#169-witnesses)). A post office whose log withholds updates, restarts while stalled or leaves evidence of misbehaviour is delisted. They act only on evidence that verifies by itself, or on a stall, or a restart during one, reported by a strict majority of the witnesses the directory lists for the office: one witness alone cannot have a post office delisted. A post office that stops meeting the conditions above is delisted too.

Apps no longer offer a delisted post office at registration, and the push gateway no longer shows its notices. Its people keep their addresses, their letters go on as before, and their apps are still woken.

### 15.6. Confirmations

The directory keys are offline, so they cannot say every week that a directory is still the newest. The post offices it names in `"confirmed_by"` do, with their domain keys:

```
directory-confirmation = {
  "v": "0.1",
  "directory": bstr .size 32,         ; SHA-256(signed_bytes) of the directory (15.2)
  "time": uint,                       ; Unix time
  "key": bstr .size 32,               ; fingerprint of the domain key that signed
  "sig": hybrid-signature             ; object type "directory-confirmation"
}
```

A confirmation says that the post office knows of no newer directory. A client counts it if it is of the directory it came with, `key` is the fingerprint of the key that directory lists for one of its confirmers, its signature verifies under that key, and `time` is not more than 5 minutes after the client's clock. Of those of one confirmer only the newest counts that meets all this, so one signed while a clock was wrong does not hide the others. The client ignores everything else in the list, also what it cannot read, as if it were missing.

A post office that confirms the directory:

- gets each new directory from the maintainers, or from another confirmer, and checks it by the rules of section 15.3 with the public directory keys its operator gave it. It never goes back to an older one, also not after a restart;
- confirms the newest directory it holds if that names it in `"confirmed_by"`, with its current domain key, and until `valid_until`. It signs a new confirmation at the beginning of every period of 7 days since the Unix epoch, and at once when a new directory names it. So the confirmers sign at about the same time, and an app that asks in between is answered that nothing changed;
- asks the other confirmers about once an hour for their `GET /v0/directory`, keeps the newest confirmation of each that a client would count now, and takes over a newer directory it finds there;
- answers `GET /v0/directory` with its directory and the confirmations it has. A post office without a directory answers 404 `not-found`.

A confirmer that changes its domain key counts again once a new directory lists the new key.

**What this guards against.** Whoever breaks into a confirmer, or into dearpost.org, can add no post office and change none: every list carries two signatures of keys that are on no server. They can hold a newer list back. New people are then offered the older one for as long as a majority of its confirmers confirms it, so to hide that a post office was taken off the list takes the keys of a majority. Without them the older list is no longer offered after at most 30 days. Two confirmers are the least a directory SHOULD name, on servers of their own.

## 16. Key transparency

Key transparency makes it impossible for a post office to show a false identity key or address record without being caught. It closes the one gap that end-to-end encryption alone leaves open: substitution of a key at first contact.

The section has four parts:

- the log: its index, leaves, tree, epochs and pending bindings ([16.2](#162-log-vrf-and-index) to [16.6](#166-pending-bindings));
- what clients check: proofs for senders ([16.7](#167-proofs-for-senders)) and monitoring by the owner ([16.8](#168-monitoring-by-the-owner));
- how a log that lies is caught: witnesses ([16.9](#169-witnesses)), gossip in letters ([16.10](#1610-gossip-in-letters)), evidence and alarms ([16.11](#1611-evidence-and-alarms));
- operation: generations, endpoints and errors ([16.12](#1612-generations-endpoints-and-errors)), storage ([16.13](#1613-storage)) and the post-quantum note ([16.14](#1614-post-quantum-note)).

### 16.1. Guarantees

- **No silent substitution.** A sender's client accepts an address record only with a proof that the same record is published to everyone, or with a signed promise to publish it within a few hours.
- **No split view.** A post office cannot show one tree to one client and another tree to another client without producing signed evidence of the lie, whether the two trees are of one generation of its log or of two generations run at once (section 16.12).
- **The owner sees every change.** Each version of an address record is visible to the owner's own devices, and the post office cannot hide a version or take one back.
- **No address enumeration.** The published tree does not reveal which addresses exist.
- **Bounded storage.** Storage grows with the number of addresses and the rate of changes, not with time.

**The limit: which key is the post office's.** Key transparency proves what a log published under a domain key. Which domain key belongs to a domain comes from first contact and the rule for changes of the key ([section 5.1](#51-finding-a-post-office)), or, for post offices in the directory, from the `domain_key_fingerprint` of the newest directory the client verified ([section 15.3](#153-serving-fetching-and-keeping)).

A client whose first contact with a domain outside the directory goes through an attacker, such as its own post office, which relays the lookup, can be shown a whole false post office, with a log of its own that only this client ever asks, and key transparency cannot tell. Leaving the proof out does not work, since no record counts without one (section 16.7): the attacker has to make up and sign a whole post office.

For directory-listed post offices clients MUST check the descriptor's domain key against the directory fingerprint and MUST require the witness quorum of section 16.9; for other post offices the guarantees above hold from first contact on, as long as the domain key does not change without a signature of the old one. After such a change, which takes whoever controls the domain 72 hours in the open, clients treat the log like a new generation (section 16.12), and the person confirms the records of their contacts again.

### 16.2. Log, VRF and index

Each post office runs one **log** for all the domains it serves. The log is named after the post office's primary domain and signed with its domain key ([section 5.1](#51-finding-a-post-office)). The office descriptor of every served domain carries `"kt": true`, `"kt_log"` (the log name), `"vrf_key"`, and the current **generation** of the log, `"kt_generation"` and `"kt_start"` (section 16.12).

The name in a descriptor is only that post office's word: nothing stops one from naming the log of another. So clients and witnesses keep everything they know of a log (heads, histories, promises) under its name **and** the domain key that signed it, never under the name alone; otherwise a post office that claims another one's log could make a client refuse that one's answers. Where only a name is given, as in a seen head (section 16.10), the log is the one whose key verifies the signature, and the post office of the domain that bears the name comes first.

The position of an address in the tree is its **index**:

```
alpha = "DearPost-v0.1:kt-vrf" || 0x00 || address        ; address in lowercase ASCII
beta  = ECVRF_proof_to_hash(ECVRF_prove(vrf_secret_key, alpha))
index = beta[0..32]                                       ; the first 32 bytes
```

The VRF is ECVRF-EDWARDS25519-SHA512-TAI ([RFC 9381, section 5](https://www.rfc-editor.org/rfc/rfc9381#section-5), suite `0x03`). The public key is a 32-byte encoded point, a proof is 80 bytes. Verifiers use `validate_key = TRUE` and reject non-canonical point encodings. Implementations normalise the address ([section 4](#4-addresses)) before they build `alpha`.

- Only the post office can compute an index, and it proves each one with a VRF proof, so the tree does not reveal which addresses exist.
- The try-and-increment encoding is chosen over Elligator 2 (ELL2) because it needs only point decoding and SHA-512, which every Ed25519 library already exposes. Its running time depends only on the public key and the address, which the requester already knows, so it leaks nothing secret.
- The VRF key is part of every tree head and never changes within a generation of the log. A post office that must replace it starts a new generation of the same log, still named after its primary domain (section 16.12): every address gets a new index, and owners' devices are told of the gap (`generation-gap`, section 16.8).

### 16.3. Leaves and history

Every address has exactly one leaf. The leaf commits to the **history** of the address: a hash chain over all versions of its address record ([section 6.4](#64-address-record)) together with the epoch in which each version entered the tree.

```
record_hash = SHA-256("DearPost-v0.1:kt-record" || 0x00 || cbor(address-record))   ; the whole record, with "sig"
history     = SHA-256("DearPost-v0.1:kt-history" || 0x00 || uint64(version) || uint64(epoch) || record_hash || prev)
leaf_hash   = SHA-256("DearPost-v0.1:kt-leaf" || 0x00 || index || history)

kt-leaf = {
  "version": uint,                    ; address record version
  "epoch": uint,                      ; the epoch in which this version entered the tree
  "record_hash": bstr .size 32,
  "prev": bstr .size 32               ; history of the previous version, 32 zero bytes for the first one
}

kt-step = {                           ; one version of a record, without the leaf around it
  "epoch": uint,
  "record_hash": bstr .size 32
}
```

`uint64(x)` is 8 bytes, big-endian.

**Exact bytes.** `cbor(address-record)` is the record exactly as served, fields the client does not know included ([section 3.2](#32-encoding)). A client MUST reject a record whose bytes are not deterministic CBOR, and MUST NOT hash or verify an encoding of the record it decoded. A post office stores a record as its owner's device sent it, and one that relays the answer of another post office passes on its bytes unchanged.

- **One version per epoch.** Each version of an address enters the tree in its own epoch. When a record changes again before its previous version is in the tree, the new version waits for the following epoch.
- **Versions only grow.** After its first leaf, every change of an address is its next version (`version + 1`) with `prev` equal to the history of the previous leaf.
- **Coming back.** An address taken back, by a change or by a registration ([section 6.8](#68-changing-the-address)), has its leaf already. Its new record is the next version, and its history goes on.
- **First leaf.** A new address enters the tree with version 1 and `prev` of 32 zero bytes. Only the tree of epoch 0 of a generation holds first leaves of higher versions: the addresses that existed when the generation started, each at its current version (section 16.12).
- **No removal.** A leaf is never removed, because addresses are never reused ([section 4.3](#43-no-reuse)). An address a person left keeps the leaf of its last record ([section 6.8](#68-changing-the-address)). So does a deleted one, although the post office no longer has the record ([section 6.9](#69-deleting-the-address)): the leaf holds only hashes, and lookups get no proof of it, like those of a closed address. A new generation has no leaf for deleted addresses.
- **Closure.** The closure of an address on a hosted domain ([section 5.3](#53-domains-hosted-for-their-owners)) and its reopening change no record, so they change no leaf: the log shows the keys an address had, and a closure adds none. The owner's devices learn of a closure from the alerts of the hosted domain and from `410 address-closed`. A domain that passes on without closing addresses changes nothing here either.

Folding a version onto a history means computing the next `history` from it. A history therefore commits to every version and to the epoch in which each became public.

### 16.4. Tree

The leaves form a sparse Merkle tree of depth 256 over SHA-256.

- **Bits.** Bit `d` of an index, for `d` from 0 (the root) to 255, is `(index[d / 8] >> (7 - d % 8)) & 1`. Bit 0 goes left, bit 1 goes right.
- **Empty subtrees** have the value of 32 zero bytes at every depth.
- **Inner node.** `node(left, right)` is 32 zero bytes if both children are empty, and `SHA-256(0x01 || left || right)` otherwise.
- **Leaf value.** The value of a position at depth 256 is the `leaf_hash` of its leaf, or 32 zero bytes if no address sits there.

A **path** proves the values of one or more positions against a root:

```
kt-path = {
  "bitmap": bstr,                     ; one bit per off-path child, in traversal order
  "siblings": bstr                    ; the non-empty off-path children, 32 bytes each, in traversal order
}
```

For a sorted set of distinct indexes, the traversal visits the union of their root-to-leaf paths in pre-order, starting at the root at depth 0. At a node of depth `d < 256` whose indexes all have the same bit `d`, the child not on a path is **off-path**: the traversal consumes its bit (bits are taken from the bitmap most significant bit first), and if the bit is 1 also its value from `siblings`, and then visits the child on the path. If the indexes differ in bit `d`, the traversal visits the left child and then the right child. At depth 256 it takes the value of the position.

- For a single index the bitmap has exactly 256 bits (32 bytes). Bit `d` describes the sibling of the path at depth `d + 1`.
- The bitmap is exactly as long as its bits rounded up to whole bytes, and its padding bits are 0. Every sibling is used, and no sibling is 32 zero bytes. A path that breaks any of these rules is invalid.

### 16.5. Epochs and heads

The log advances in **epochs** of one hour. Epoch 0 of a generation holds the addresses that exist when the generation starts, and nothing for a new post office (section 16.12). At the end of every hour the post office closes the open epoch: it applies the record versions assigned to it, publishes the new head and opens the next epoch. It closes an epoch every hour, even with no changes, so that heads stay fresh.

```
tree-head = {
  "v": "0.1",
  "log": tstr,                        ; log name
  "gen": uint,                        ; generation, section 16.12
  "epoch": uint,
  "time": uint,                       ; Unix time when the epoch was closed
  "size": uint,                       ; number of leaves
  "root": bstr .size 32,
  "vrf_key": bstr .size 32,
  "prev": bstr .size 32               ; chain of the previous head, 32 zero bytes at epoch 0
}

chain = SHA-256("DearPost-v0.1:kt-chain" || 0x00 || cbor(tree-head))   ; the head as received (section 3.2)

checkpoint = { "log": tstr, "gen": uint, "epoch": uint, "time": uint, "chain": bstr .size 32 }   ; "time" is the head's

signed-head = {
  "head": tree-head,
  "sig": hybrid-signature,            ; by the domain key, object type "kt-checkpoint", over the checkpoint of the head
  "cosigs": [* cosignature]           ; section 16.9
}
```

The `chain` links every head to all previous ones of its generation. A head of epoch `e > 0` has `prev` equal to the chain of head `e - 1`, the same `log`, `gen` and `vrf_key`, a `time` not earlier than that of head `e - 1` and a `size` not smaller. Two heads with the same log, generation and epoch and different chains are proof of a split view (section 16.11). The checkpoint repeats the head's `time` so that a signed checkpoint alone shows when its generation was running; a checkpoint whose `time` differs from that of the head its `chain` names is a second head of the epoch.

Epochs are at most 2^63 − 1, so that clients with signed 64-bit integers hold every one. A post office never publishes a later epoch, and a client refuses a head, checkpoint or pending binding ([section 16.6](#166-pending-bindings)) of a later one as one whose signature does not verify. In a letter such a seen head is ignored ([section 16.10](#1610-gossip-in-letters)); the letter itself is kept.

The post office keeps the content of every head of the current generation, which is enough to recompute the chain: about 80 bytes of content per hour, 700 KB per year ([section 16.13](#1613-storage) gives the size measured in a database, with indexes). It keeps head signatures and cosignatures for 30 days.

### 16.6. Pending bindings

A record version enters the tree when the epoch it is assigned to is published. That is normally the open epoch, within the hour. Each further version of the same address that waits for the tree takes the epoch after the one before it, so the last of the at most 6 that may wait enters within 6 epochs, and an epoch without room for a change (below) passes it on to the next. No version is assigned more than 6 epochs after the latest published one (`assign_ahead`, below): every stored version enters the tree within 6 epochs. While the log publishes on time, a version enters the tree within the hour, and under 6 hours when several changes of one address come in a row or a surge of changes fills epochs.

So that nobody waits, the post office signs a **pending binding**, a promise to include the version, as soon as the record changes:

```
pending-binding = {
  "log": tstr,
  "gen": uint,
  "index": bstr .size 32,
  "version": uint,
  "history": bstr .size 32,           ; history of this version, computed with "epoch"
  "epoch": uint,                      ; the epoch whose tree holds exactly this version
  "sig": hybrid-signature             ; by the domain key, object type "kt-pending"
}
```

The promise means: the tree of epoch `epoch` of generation `gen` holds at `index` a leaf with exactly this `version` and this `history`. A promise for a later version supersedes nothing: every promised version must appear in the tree in its promised epoch.

A post office assigns each new record version to an epoch in the same transaction that stores the record: either both happen or neither does.

- It assigns the version to the open epoch, or to the epoch after the previous version of the same address, whichever is later.
- An epoch holds at most 16384 changes, of which at most 8192 are new addresses, so that changes of existing addresses always find room; a post office may admit fewer new addresses per epoch (the reference post office: `-kt-new-per-epoch`). An epoch has no room for a new address once it has admitted as many new addresses as the post office admits per epoch, and none for any change once it holds 16384 changes; the post office then assigns the following one.
- It never assigns an epoch more than 6 epochs after its latest published one (`assign_ahead`: the open epoch and one for each further waiting version of one address; the epochs a shorter queue leaves are for full epochs). If no epoch up to there has room, the change is refused with `office-down` (503 with `Retry-After` until the next epoch closes) and nothing is stored: a registration does not take the name.
- At most 6 versions of one address may wait for the tree. Further changes are refused with `rate-limited` (429) and `Retry-After` until the next epoch closes. The last places are kept for securing the address, so that nobody who also has the identity key, or a stolen device, can take them all: a device that adds itself is refused the same way once 4 wait, and a change by an active device that neither revokes a device nor confirms a waiting one, or that adds one, once 5 wait. Revocations, confirmations, rebinds and their cancels use all 6. A registration and two devices that add themselves and are confirmed fit into one epoch.
- A version that does not continue its address in the log (a version other than the next one, or a new address at another version than 1) is refused with `office-down` and not stored. The post office alerts its operator, who repairs the log by starting a new generation (section 16.12).
- Registration ([section 9.1](#91-registration)), record updates ([section 9.7](#97-device-management)) and the commit and cancel of a rebind ([section 6.7](#67-losing-everything-and-rebinding-an-address)) answer with a `lookup-response` whose proof carries the pending binding, so the uploading device can check it like any sender.

A client MUST reject a promise for an epoch more than 8 epochs (`max_promise_ahead`: `assign_ahead` plus the 2 epochs by which an accepted head may lag the latest one) after the head it comes with. A client may use a record covered by a pending binding at once. Once the promised epoch should be published (the epoch length after the client's newest head of the log, times the epochs between, plus 10 minutes), the client looks up the address again with `kt_since` (section 16.7), whether or not it writes to it again, and checks that the promise was kept. It keeps the promises it holds across restarts. A broken promise is evidence of misbehaviour (section 16.11).

### 16.7. Proofs for senders

`GET /v0/address/{address}` and `POST /v0/address/{address}/prekeys` ([sections 9.3](#93-look-up-an-address) and [9.4](#94-claim-prekeys)) take an optional query parameter `kt_since=<version>`: the last version of this address the client has verified. The post office answers with a proof:

```
kt-proof = {
  "descriptor": office-descriptor,    ; of the address's domain, for the own address also of a suspended one (section 5.3)
  "head": signed-head,
  "vrf_proof": bstr .size 80,
  ? "leaf": kt-leaf,                  ; the leaf at the index in this head; absent if there is none
  "path": kt-path,                    ; for the single index
  ? "back": kt-steps,                 ; versions kt_since+1 .. leaf.version-1
  ? "ahead": [* kt-step],             ; versions leaf.version+1 .. record.version-1, waiting for the tree
  ? "pending": pending-binding        ; for record.version, present if and only if it is not in the tree yet
}

kt-steps = {
  "log": tstr,
  "gen": uint,
  "index": bstr .size 32,
  "epoch": uint,                      ; of the head whose leaf the steps lead to
  "version": uint,                    ; kt_since
  "base": bstr .size 32,              ; history of version "version"
  "steps": [+ kt-step],               ; versions version+1 .. leaf.version-1, at most 720
  "sig": hybrid-signature             ; by the domain key, object type "kt-steps"
}
```

An `address-moved` answer ([section 6.8](#68-changing-the-address)), and an `address-closed` answer that carries a `record` ([section 9.3](#93-look-up-an-address)), carry the proof of that record, which is checked in the same way before the pointer. `head` is the latest published head, or, while it lacks the cosignatures required by section 16.9, the head before it if that one has them and the tree of the latest epoch is not being built on yet. `back` is present if and only if the client sent `kt_since` lower than `leaf.version - 1`, in the same generation, and the post office still keeps those versions (30 days). The post office signs `back`, so steps that do not lead to the leaf are evidence against it. `ahead` steps carry the epochs the post office assigned to them.

When the address does not exist, the `no-such-address` error carries a `kt_proof` without `leaf` and `pending`, proving that the index is empty. A prekey claim is answered only after its proof is built, so a claim that cannot be proven uses up no one-time prekey.

The client verifies, in this order, and rejects the answer if any check fails:

1. **Descriptor.** It is valid, signed by its domain key, names the address's domain, has `"kt": true`, and its domain key and `kt_log` match what the client remembers for that domain, or the domain key is a new one that counts, by the directory's fingerprint for a listed post office ([section 5.1](#51-finding-a-post-office)). While a new key waits, the answer is neither accepted nor an alarm: the client records the look, its time and the key, and tries again later. What changes with the key is in section 16.12. Its generation is not lower than the one the client remembers; a higher generation follows section 16.12.
2. **Head.** `head.log` equals `kt_log`, `head.gen` equals the descriptor's `kt_generation`, `head.vrf_key` equals the descriptor's `vrf_key`, the signature verifies under the domain key, `head.time` is at most 5 minutes in the future and at most 2 hours 10 minutes in the past, and the epoch is not lower than any head of this generation of the log the client has seen. If the client has seen another head of the same generation and epoch with a different chain, it raises a split-view alarm.
3. **Witnesses.** The head carries enough valid cosignatures (section 16.9).
4. **Index.** The VRF proof verifies for the address under the head's `vrf_key`; the index is the first 32 bytes of its output.
5. **Leaf.** The path proves `leaf` (or an empty position) at the index against `head.root`, `leaf.epoch` is not later than `head.epoch`, and a leaf with `prev` of 32 zero bytes and a version above 1 has epoch 0.
6. **What the log signed.** The client takes what the log has signed about this index in the answer (the head with its path and leaf, the `back` steps, and the promise with the `ahead` steps) together with what it signed in the answer the client verified last for this address, in the same generation. Each fixes histories of versions and the version in the tree of an epoch. If two of these disagree, the answer is not rejected quietly: the client raises an alarm with the statements as evidence, `broken-promise` if the client held a promise, `rewritten-history` otherwise (section 16.11). In particular a promise for version `v` and an epoch not later than `head.epoch` is broken unless `v <= l` and the history of `v` folded from the leaf or the steps equals the promised one. This check needs only steps 1 to 5, so a contradiction is caught whatever the rest of the answer says.
7. **Record.** Let `l` be `leaf.version` (0 without a leaf, with history of 32 zero bytes) and `r` the record version. If `r = l`, `record_hash` of the record MUST equal `leaf.record_hash`, and `ahead` and `pending` MUST be absent. If `r > l`, `ahead` MUST hold the versions between, `r - l - 1` steps, with strictly increasing epochs, all later than `head.epoch` and earlier than `pending.epoch`; without a leaf the first of them (or the record) is version 1. Folding them onto the leaf's history (32 zero bytes without a leaf) and then the record with `pending.epoch` MUST give `pending.history`; `pending` MUST be signed by the domain key, name this log, generation, index and version, and promise an epoch later than `head.epoch` and at most `head.epoch + 8`. `r < l` is invalid.
8. **Continuity.** If the client knew version `v` of this address in the same generation: `v > r` is invalid (the post office went back), and the history of `v` MUST follow from the answer, through the leaf, the signed steps back or the versions ahead; a different one was already raised as an alarm in step 6. If `back` is missing for a version known for less than 30 days, the answer is invalid; for an older one there is nothing left to check. In a newer generation, see section 16.12. A client that learned `v` from another answer while this request was on its way, after it sent this one with an older `kt_since`, treats an answer that went back from `v` as out of date rather than invalid: it takes nothing from it and asks once more, and that answer must reach `v`.

If the answer verifies, the client remembers the version, its history and the epoch, the promise if there is one, and the signed head, path and leaf of the answer, so that a later answer can be checked against them in step 6. It keeps nothing from an answer that fails. A version that went up for a known contact MUST still be signed by the same identity key, or the client shows the key-change warning.

**Devices.** With the version, the client remembers the devices of the record that letters are sealed by (while a rebind is on hold, `rebind.previous`): the fingerprint of its identity key and, for every `device_id`, whether it is revoked and, if the certificate is listed, SHA-256 of the deterministic CBOR of `{ "device_key", "created" }`. Once an answer has verified and is signed by the same identity key, the client compares its record with them ([section 6.4](#64-address-record)). These device ids are **changed**:

- one that now has a certificate with another `device_key` or `created`;
- and, in the same generation of the log:
  - one that is in neither `devices` nor `revoked`;
  - one that was revoked and no longer is;
  - one that was revoked without a certificate and now has one.

The client remembers the new version as above, since the log did publish it, but if any device id changed it MUST NOT use the record before the person confirms it, with the same warning as for a change of the identity key. Since the next answer no longer differs from what it remembers, the client keeps with the address that it waits for the person, across restarts and later versions, and does the same for the confirmations of [section 16.12](#1612-generations-endpoints-and-errors). After a new generation only the first case counts, as the record may be an older one; section 16.12 covers the rest.

The record in a prekey bundle is checked exactly like a looked-up record, before any prekey is used. Step 8 forbids going back: a post office cannot answer a claim with an older record, for example one from before a device was revoked, once the client has verified a newer one. Each prekey MUST belong to a device that is active in that record.

Every post office keeps a log, so a client MUST NOT accept a record, from a lookup, a prekey claim or any other answer that carries one, without a valid proof, and MUST NOT treat a `no-such-address` answer without a valid empty-index proof as ordinary email. This holds from the first contact with a domain on, whether or not the client has met it before or the directory lists it: otherwise the client's own post office, which relays the lookup, could make up a record for anybody on a domain the client has not met yet, by leaving the proof out.

A missing proof counts as an invalid one: the client rejects the answer, keeps nothing from it, and waits and retries as for `office-down`; it never sends the letter on such an answer and never offers it as ordinary email. The same holds for `no-post-office` about a domain the client knows to keep a log, because it verified an answer from it or the directory lists it: the client waits and tries again, and offers ordinary email only behind the downgrade warning, never on its own, or does not offer it for that domain at all: both are allowed ([section 5.2](#52-is-this-address-secure)).

### 16.8. Monitoring by the owner

Each device checks its own address, and every address the person left ([section 6.8](#68-changing-the-address)), at least once a day when it is online, and after every change it uploads:

`GET /v0/kt/history/{address}?since=<version>` returns:

```
kt-history-response = {
  "lookup": lookup-response,          ; the current record with its kt-proof
  "from": uint,                       ; the versions below start after this one
  "base": bstr .size 32,              ; history of version "from"
  "versions": [* kt-version]          ; every version from+1 .. lookup.record.version, oldest first
}
kt-version = { "epoch": uint, "record": address-record }
```

The request is signed by a device listed in the current record, revoked or not, by a device that a version of the last 30 days removed from the record, or, for an address the person left, by a device of the person's address; otherwise the answer is 401 `unauthorized`. A device that was removed from the record without the owner's consent can still see how.

The post office authenticates first, which costs one indexed read and one signature verification like any signed request, and then limits: requests that fail authentication per network source (section 9.2), answered `rate-limited` beyond their budget, and requests that pass it per device, by number, by the size of what they ask for and by how many are answered at once. A post office without memory for an answer refuses it with `unavailable` (503) and `Retry-After`. Nobody can use up a device's budget, from its network or from behind the same reverse proxy, without its key. A request for an address that does not exist fails authentication like any other: no device can sign for it. Records are public through lookups, so the history reveals nothing beyond what lookups over 30 days would.

The post office keeps every version of an address for 30 days after the version that replaced it entered the tree (by the `time` of the head of its epoch), and the current version always. It MAY limit the size of the replaced versions it keeps of one person's records, and then refuses a change that would go beyond with `rate-limited` and a `Retry-After` until enough of them are 30 days old. The limit MUST leave room for revoking and confirming every device of the record, which it never refuses, nor a rebind or its cancel, and the whole history MUST stay below 32 MiB, since a client MAY refuse an answer above that. The reference post office keeps 24 MiB: about 900 changes in 30 days with three devices, 310 with ten. `from` is `since`, or the version before the oldest later version the post office still keeps if that is higher; if `since` is not below the current version, `from` is the current version and `versions` is empty. In a new generation of the log (section 16.12) the versions start at the one the generation started with, whose history begins at 32 zero bytes: `from` is the version before it and `base` is 32 zero bytes.

**The checkpoint.** Each device keeps, per own address, a monitoring checkpoint: the generation of the log, the version its last successful history check ended at, that version's history and record, and when that check found the version current. Only a successful history check moves the checkpoint. Lookups of the device's own address (section 16.7, for example to check a promise that falls due or to build its next record) move the device's anchor for lookups, never the checkpoint: a version the device accepted in a lookup is still checked by the history. `since` is the checkpoint's version; it is 0 for the first check and for the first check after the log started a newer generation than the checkpoint's.

The device verifies the lookup as in section 16.7, with `since` as the version the client knows, and then folds every version onto `base`: each `record.version` MUST be the next number, the folded history at `leaf.version` MUST equal the leaf's history, and for versions waiting for the tree it MUST end at the pending binding. The post office keeps the current version always, so an answer to a `since` below the current version that holds no version is rejected as skipped. `versions` may be empty in any answer a post office gives, honest or not: a device never takes a version from it without looking whether it is there.

`since` is the version of the checkpoint, so the lookup may leave open a later version `v` that the device knows from another lookup of its address, for example when it asks since 0 for its first check. Continuity (step 8 of section 16.7) then holds as well if the versions of the answer show `v`: folded onto `base`, they pass through `v` with the history the device knows and end at the history the lookup proved for the current version. A different history of `v` makes the answer invalid.

Then:

- Same generation as the checkpoint: `from` MUST NOT be below `since`. If `from` equals `since`, `base` MUST equal the checkpoint's history. If `from` is higher and the checkpoint's version was found current less than 29 days ago (30 days less a day for clocks and pruning), the post office still keeps every version after it: the history is rejected as skipped.

  A device that was away longer accepts the higher `from` only if the post office could drop version `from`: version `from + 1`, which replaced it, MUST have entered the tree at least 29 days ago, judged by the `time` of the head of the epoch it entered (its `kt-version` `epoch`), not by epoch numbers. The device fetches the heads from that epoch to the answer's head (`GET /v0/kt/log/{log}/heads`, at most 4096 heads, back from the answer's head until one at or after that epoch is old enough), checks that they link to the answer's head and follow the rules of section 16.5, and rejects the history as skipped if the head is younger or the heads cannot be had. The owner is told that versions up to `from` could not be checked.
- Newer generation than the checkpoint: the answer MUST start at the generation's first version of the address (`base` of 32 zero bytes). If the device asked with a `since` other than 0, since it did not know of the new generation, an answer that does not is rejected, however old the checkpoint, and the device asks again with `since=0`: a version number of the older generation says nothing in this one, and if the address did not change since, the answer holds no version at all. An answer to `since=0` that does not is rejected while the checkpoint is younger than 29 days; from an older checkpoint, one that starts later is accepted under the rule for the same generation.

  Versions the old generation published after the checkpoint are gone with it, and the device cannot know them: on every change of generation it tells the owner that versions published between the time the checkpoint was found current and the start of the new generation (`kt_start`) could not be checked (`generation-gap`), whatever the new generation holds, even the checkpoint's own version. If the new generation holds the checkpoint's version with the same record, versions up to it are checked for the identity key only.

  If it holds an older version than the checkpoint's, or the checkpoint's version with another record, the log restored the address to an older version: the device shows "Your address was restored to an older version; upload your record again" and keeps its checkpoint's record until a device of the owner uploads it again, with the next version number, signed by the identity key; the restored versions are checked like any other, so a key the owner never made in them still raises an alarm. A restored address whose current record already binds the checkpoint's identity key, devices and revoked devices was uploaded again by a sibling: nothing is shown. Once any version above the restored one signed by the owner's identity key appears, a sibling has uploaded the record: the device drops the restore, and the versions are checked like any other. A device uploads its kept record again only while the current version is still the restored one; otherwise it checks the history first, so that an old copy cannot undo a later change such as a revocation.
- No checkpoint yet: a device's first check starts at the version that added it: earlier versions are its siblings' to check. That is the first version listing the device after one that does not, or version 1. An answer that starts later (`from` above 0) does not show which version added the device, even when the device is in its first version: the owner is told that versions up to `from` could not be checked. An answer that starts later is accepted under the age rule above, unless it starts at the address's first version in the generation (`base` of 32 zero bytes).

A history that is rejected is retried. Whatever rejects it once its lookup verified (a skipped history, a `base` that does not match, a `from` below `since`, versions that do not fold), the device checks the current record of the verified lookup against the checkpoint's record as below, reports what it finds and counts the answer for the alarm below; only the checkpoint stays. A malformed history does not hide a rebind.

For every version, the first one compared with the checkpoint's record, the device checks:

- the record verifies and is signed by the owner's identity key. A version signed by another identity key (a rebind, [section 6.7](#67-losing-everything-and-rebinding-an-address)) raises an alarm on every device of the owner unless this device asked for it;
- devices added or revoked since the previous version. Every added device is shown as "A new device was added". A device the owner's devices do not know is kept as unconfirmed; if they still do not know it 12 hours after this device first saw it, it raises an alarm. The 12 hours give the owner's devices time to learn a device one of them certified ([section 8.5](#85-between-the-owners-devices)); a device keeps at most a few unconfirmed devices, and any beyond them raise the alarm at once;
- device ids that stand for another device than in the previous version, or were lost: those that section 16.7 calls changed, where for a version of a newer generation compared with the checkpoint's record only another `device_key` or `created` counts. No device of the owner makes such a record, so each raises the alarm of an unknown device at once, also when the owner's devices know the id, and one that the version lists is shown as "A new device was added" as well. If the version cancels a rebind, the previous version is the record that the rebind had replaced. A confirmation, which only moves `active_from` to an earlier time, and a revoked device that loses its certificate are no such changes and are not reported.

Every alarm carries `published-version` evidence (section 16.11): the versions from `base`, or for the current record of a rejected history, the current record from its leaf's `prev` or from the versions ahead of the leaf. For a version that waits for the tree, the evidence carries the promise and, as `ahead`, every version after the leaf up to the promised one: the proof's `ahead` steps and the current record. `versions` alone does not do, since it lacks the waiting versions that the device had already checked. The device then moves its checkpoint to the current version.

**Checks that keep failing.** Every check MUST have a deadline: the end of the time the system gives the app to run, less a few seconds to save what the check learnt. A device MUST NOT rely on being told that its time is up, since a system that suspends an app tells it nothing. A client library whose caller gives a check no deadline applies one of its own (the reference client: twice `request_timeout`). A check fails when its answer is rejected, when the post office answers with an error, or when a request of the check has no answer, headers and body, within its timeout: 30 seconds (`request_timeout`), and for the requests to the post office together at most half of the time left before the deadline, so that the witnesses (below) have the other half. A device gives up on every request of a check, and on every request to a witness, after its timeout, whatever else it waits for. A failed check is retried, at least every 6 hours while the device runs.

A failed check counts toward the alarm below only if the device reached a host in it: the post office or a witness answered, or a connection to one of them completed in the check (the TLS handshake; for a host reached over plain HTTP, the TCP connection). A device opens the connections of a check anew: one kept from before shows nothing of its network now. A check in which the device reached nobody (it has no network, or one that lets nothing through) does not count. Neither does a check the device stopped before its requests timed out, whether the app was closed or the deadline came first. If the deadline comes while the device asks the witnesses, it stops asking: the check counts only if a host was reached before that ask, so a witness reached in the ask the deadline cut does not count. After a check stopped before the witnesses, the device asks none. When the post office could not be reached, the device asks the witnesses (below) whether it has a network at all: if it reaches one of them, the check counts.

The device keeps, per own address, the time of its last counted check, passed or failed, the time of the first failed check of the current run of failures (`fail_since`), and the length of the run. A check that passes ends the run. Every counted failed check after the first adds to the run the time since the previous counted check, but at most 24 hours: a device that was switched off or offline did not watch its post office meanwhile, so a long gap counts as a day, and no gap ends the run. The run reaches 48 hours at a point (`due`) that is the previous counted check plus what the run still lacked there: with checks every 6 hours, `fail_since` plus 48 hours; with checks a day or more apart, a day after the second failed check.

A device clock that ran ahead and was put right leaves these times, and the time each witness is to be asked again, in the future. They MUST NOT hold off the alarm: a check that is not later than the previous one by the device clock adds nothing to the run, and the device brings back to the present the time of its last check and of its last passed check, `fail_since` and `due`, and treats a witness to be asked more than a day and an hour ahead as due now. An answer of the post office or a head recorded further ahead of the device clock than a head may be (5 minutes) shows nothing, as when it came is not known.

A device clock that is behind MUST NOT leave these times in the past either: a run would then seem longer than it was, and an old answer would seem to come after `due`. Real time is past the `time` of the newest head of the office's log that the device verified with the cosignatures its policy requires (section 16.7), or that a witness the policy lists reported, less 5 minutes; for a log the policy sets no witnesses for, of any head the log signed. Only heads whose time the witnesses vouch for count where there are witnesses, as a witness cosigns or reports no head from its future (section 16.9): otherwise a log that signed a head far ahead while the device clock ran ahead could make the device take its right clock for one behind.

The times the device keeps never go below that head's `time`, and `due` brought back to it goes a second past it: the head shows that the log published at its time, not after it. While the device clock is more than 5 minutes behind it, the clock is behind: the device records nothing of its checks, does not count them, asks no witness, raises neither the overdue nor the unverified alarm and shows no notice of checks that do not run (below), until the clock is right.

If the run reaches 48 hours while the log kept publishing past `due`, the device raises an alarm: a post office that hides the history, or locks one device out, looks different from one that is down. What shows that the log kept publishing is a head of the office's log whose `time` is at least `due` and at most 5 minutes ahead of the device clock, from any of:

- a lookup or log head the office serves the device that verifies as in section 16.7, fresh and with the cosignatures the client requires, at the device's time;
- a 401 or 403 to the history request itself whose HTTP `Date` is within 5 minutes of the device clock, at the device's time;
- a seen head in a letter (section 16.10) whose signature verifies under the log's domain key, at its `time`;
- in a witness report (section 16.9) signed by a witness the client's policy lists for the domain, its `head`, and the `ahead` head of its `stalled` entry if the log's signature on it verifies, at their `time`.

The post office controls the first two for one device: it can answer that device with errors (503, 429) or malformed histories, or not let it connect, while it serves everyone else. Letters and witnesses it cannot withhold.

So when the run has reached 48 hours and nothing has shown yet that the log kept publishing past `due`, the device asks the witnesses its policy lists for the domain for their reports, `GET /v0/kt/witness/{log}` at each witness's own post office (found as in section 5.1, with the domain key the policy lists for the witness), one at a time in random order, each under its own `request_timeout`, within the time left of the check. It stops as soon as a report shows the log publishing past `due`. A report that verifies but shows an older head, from a witness the post office stopped sending updates to, does not stop it: the next witness is asked. A device that asks only whether it has a network stops at the first witness it reaches, unless the run has reached 48 hours by then: then it goes on as above.

When to ask each witness again follows from what came of asking it:

- If its report verifies and shows a head that is fresh (at most 2 hours 10 minutes old, section 16.7) but from before `due`, the log publishes and its witnesses hold a head past `due` 2 hours 10 minutes after it, so the device asks that witness again then.
- After another report, or an error such as 404 for a log the witness does not know, it asks that witness again no sooner than a day later, with up to an hour of random delay.
- A witness the device reached that gave no answer, none within its timeout, the check's deadline came while the device waited, or 429 or a 5xx status, is asked again at the next failed check 5 hours or more later: an hour less than the 6 hours between failed checks, so that a check the system starts a little early still asks it, and so that a witness busy at times, or a network near the device that keeps the witness from answering it, cannot hold the alarm off for days.
- A witness the device did not reach, with no connection completed, saw no request and is tried again at the next failed check.

A witness that cosigns fresh heads of the log while the post office refuses the device makes the alarm fire on schedule. The request is not signed, but it shows the witness that the device's IP address checks that log, only while the device's checks fail (section 14).

A real outage raises no alarm: a log that publishes nothing has no fresh signed head anywhere. Nor does an outage of the witnesses: the post office then serves no heads with enough cosignatures, and the witnesses have no fresh head to report. A device whose clock differs from the post office's `Date` by more than 5 minutes shows "Check your device clock" with the failing check: proofs and signed requests fail until the clock is right. A lying `Date` adds that message and keeps a 401 or 403 from counting, so it can delay the alarm while the device has nothing else; it cannot hide the heads that letters and witnesses carry. A device whose clock is behind takes no fresh head as proof, since fresh heads seem to come from its future.

**Checks that fail for weeks.** The overdue alarm needs a head that shows the log kept publishing, from a letter or a witness, and a device may get none in time: witnesses that its network or a post office near it keeps from answering, deadlines that cut most of its checks short, or witnesses that are silent or answer 404. So a device also keeps, per own address, how long its checks have failed while it reached a host (`unverified`), and the time of the last such check.

Every failed check in which the device reached a host, the post office or a witness, adds the time since the previous such check, at most 7 days (`unverified_break`); a check stopped before its requests timed out adds too if it reached a host, though it does not count toward the run above. A check that reached nobody adds nothing. A passed check sets `unverified` to 0. Once it reaches 21 days (`own_unverified`), the device raises the unverified alarm on that address, whatever the witnesses answer: "The keys of your address could not be verified for 3 weeks". It carries no evidence and does not say that the post office misbehaved; it stays until a check passes.

A device switched off, or without a network, adds a week at most for the gap, so a device that comes back after a month does not raise it at its first failed check. The clock rules above apply: a clock behind adds nothing and raises nothing, and the time of the last check a clock that ran ahead left in the future is brought back. As it is brought back, the device takes off `unverified` what that clock counted: the difference between the two times, at most 7 days, and never below 0. A clock that runs ahead now and then thus counts no time that did not pass; since the real time between such checks is not known, they may count for less than it.

A post office that hides the history from one device thus cannot keep doing so for more than 3 weeks of that device's failed checks, even while it keeps the witnesses from the device.

**Checks that do not run.** A device that cannot check, for example because the system rarely lets the app run in the background, protects its owner no better than one that does not check at all. When no check of an own address has passed for 7 days (`unchecked_notice`), counted from when the device began to watch the address if none has, the app says so quietly on the address screen: "Your post office hasn't been checked for N days". The owner has nothing to do and it passes by itself, so it is not an alarm, not a notification and not shown with the mail.

Asking for the notice may save the time the device began to watch an address it had not watched yet, and brings back a watch time left in the future, as below; it changes nothing else. Each time the device checks or asks for the notice, a watch time that a clock that ran ahead left in the future is brought back to the present, once a head the witnesses vouch for shows that the clock is not behind (above); without one, the device cannot tell a clock that ran ahead from one that is behind now, and keeps the time. A passed check cannot leave a time far ahead, since it needs a head fresh by the device clock (section 16.7). While the clock is behind there is no notice.

**The owner's own changes.** After a device uploads a change (`PUT /v0/address-record?kt_since=<its last verified version>`), it checks the answer at once: the returned record MUST be byte for byte the record it uploaded, and the proof MUST verify as in section 16.7, ending at a pending binding for the new version. The device then remembers the upload, by version and record hash; the promise is checked like any other when its epoch is published. Registration is checked the same way, but for a request sent again (below). The next history check starts at the checkpoint as always and checks the uploaded version like any other version, but a version whose record hash is one the device uploaded is checked for the identity key only, so the change is not reported back to the device that made it.

A registration sent again after a lost answer is answered `201` too ([section 9.1](#91-registration)), and its device MUST NOT take that success for a failure:

- **The record.** If the device built the request anew, the answer may carry the record of an earlier request of it ("already yours"). That record has other signatures and so other bytes. The device accepts it if it verifies, is signed by the device's own identity key and says what the record it sent says, apart from the signatures of the record and of the device certificate. It takes the returned record for its own, checks the proof for that one and remembers that one as its upload. Any other difference fails the check. If the request that created the address is sent again byte for byte, the answer carries exactly its record; a closed post office answers no other.
- **The proof.** By then the version may be in the tree. The proof ends at its leaf, and `pending` is absent as step 7 of [section 16.7](#167-proofs-for-senders) says; while the version still waits, it ends at the pending binding.

The owner's other devices see the change in their own history check: added devices are shown as "A new device was added" ([section 6.5](#65-adding-a-device)), not as alarms, when the owner's devices know them: a device that certifies another SHOULD record the new device in the copy the owner's devices synchronise ([section 8.5](#85-between-the-owners-devices)), so its siblings know it. A device that fails this check after an upload treats the change as not made and shows an error; it does not remember the upload.

### 16.9. Witnesses

A **witness** is another server, for example another post office or a volunteer, that audits every epoch of a log and cosigns its heads; how many a listed post office should use is in [section 15.4](#154-witnesses). Any post office can act as a witness; a volunteer runs the post office software with witnessing only. A witness is identified by its domain and signs with the domain key of its office descriptor.

```
cosignature = {
  "witness": tstr,                    ; witness domain
  "sig": hybrid-signature             ; by the witness domain key, object type "kt-cosignature",
}                                     ; over { "log", "gen", "epoch", "time", "chain", "witness" }
```

After closing an epoch, the post office sends it to each of its witnesses:

`POST /v0/federation/kt/cosign/{witness}` with a `kt-update`, signed by the log's post office ([section 10.1](#101-request-signing)), answered with a `cosignature`. `{witness}` is the witness's domain, the name it cosigns under; the signature covers the path, so a request for one witness cannot be replayed to another witness of the same log. The request MUST carry `Content-Length` and `DearPost-Body-SHA256` (400 `bad-request` otherwise).

Updates can be large, so the witness checks the request from its headers before it reads the body, in this order:

1. the authentication headers well formed and in time (`unauthorized` otherwise, section 9.2);
2. `DearPost-Body-SHA256` present;
3. the request for this witness and from a log it witnesses (`forbidden` otherwise);
4. `Content-Length` within its cap (413 otherwise);
5. the signature over the hash in `DearPost-Body-SHA256`, verified under the log's domain key (`unauthorized` otherwise).

Requests that fail the signature are limited per network source (section 9.2): beyond their budget, a source's requests are answered `rate-limited` after the checks above and before the witness verifies the signature or fetches the log's descriptor; a request takes from its source's budget before the witness verifies it, so that requests sent at once cannot pass a budget that has fewer left, and gets it back only if it verifies in full, or if the witness fails for a reason of its own (an internal error). A valid signature under a domain key whose change is not confirmed, or a replayed nonce, keeps the token. A witness fetches a log's descriptor again after a signature fails under the key it holds at most once a minute, one fetch at a time, and keeps or drops the descriptor it holds as in section 10.1.

Only then does it take a place for the body; it checks the body against the hash once read (`unauthorized` if it differs) and decodes it after that. A witness holds only a few update bodies in memory at once, per log, per network source (section 9.2) and in all (the reference post office: 2 per log, 2 per source, 8 in all); beyond that it answers `office-down` (503 with `Retry-After`) before reading the body, and the post office asks again as below. A body must keep arriving: the reference post office answers a request whose body has not arrived 30 seconds plus the time its declared length takes at 16 KiB/s after the headers with 408 `slow-upload` and closes the connection. Nobody but the log can take the places of a log, and a log that sends slowly holds places only until its deadline.

```
kt-update = {
  "head": signed-head,                ; the new head; "cosigs" may be empty
  "changes": [* kt-change],           ; at most 16384, sorted by index, no index twice
  "path": kt-path                     ; for the changed indexes, against the previous head's root
}
kt-change = { "index": bstr .size 32, ? "old": kt-leaf, "new": kt-leaf }
```

A witness that does not answer is asked again after 5 seconds, then after twice as long each time, up to once a minute.

The post office serves the same update to its own witnesses, and only to them, by `GET /v0/federation/kt/update/{epoch}` for at least 8 days (`update_retention`), within a budget of bytes per witness and hour (`forbidden` for other post offices, `rate-limited` beyond the budget). Epoch 0 has no update to serve. The post office sends its head to the witnesses with empty `changes` and an empty path, as soon as its comparison with them after the start allows ([section 16.12](#1612-generations-endpoints-and-errors)), so that clients that need a quorum accept the first head of a generation without waiting an hour for the next one.

A witness keeps, per log, the last head it accepted. It cosigns a head of epoch `e` only after it has accepted head `e - 1` of the same generation and checked the update of epoch `e`:

1. The head extends the previous one (section 16.5), its signature verifies under the log's domain key, and its time is at most 5 minutes ahead of the witness's clock.
2. Every change has `new.epoch = e`. A change with `old` has `new.version = old.version + 1`, `new.prev` equal to the history of `old`, and `old.epoch < e`. A change without `old` has `new.version = 1` and `new.prev` of 32 zero bytes.
3. The path, taken with the old leaves (32 zero bytes where `old` is absent), gives the previous head's root; taken with the new leaves, it gives the new head's root.
4. `size` grew by the number of changes without `old`.

An epoch without changes has an empty `changes` list, a path with empty `bitmap` and `siblings`, and the root and size of the previous head.

A witness that has not accepted `e - 1` fetches the missing updates and audits them in order before it answers. Until it has caught up it answers `kt-behind` (503 with `Retry-After`), at once and before it reads the body, so that a request does not hold a place while it waits. If an update is no longer served, the witness fetches the heads across the gap (`GET /v0/federation/kt/log/{log}/heads`), checks that they link to the head it accepted and follow the rules of section 16.5, and crosses the gap only up to the last head whose `time` is more than 7 days (`update_window`) before its own clock: an honest post office keeps updates for 8 days, so it no longer has those. Heads crossed this way are never cosigned. If the first missing epoch is younger, the post office withholds an update it must serve: the witness stays at its last head, keeps that fact, and cosigns no later head of the log, answering `kt-rejected` (422), until the post office serves the missing update or starts a new generation. A gap that was withheld is never crossed, however old it becomes.

A witness that has accepted a head of an epoch never accepts a different head of the same generation and epoch: it answers `kt-fork` (409) and keeps both signed heads as evidence. A head or update that breaks a rule is answered with `kt-rejected` (422). On first contact, and at a new generation it accepts (section 16.12), a witness starts from the head it is sent. A new generation ends a stall; a witness that held the log stalled when the generation started keeps that fact, with the stalled epoch and since when, for a year past the reset: a log that withholds an update and then restarts escapes the stall, but not the record.

What a witness keeps about a log is public: `GET /v0/kt/witness/{log}` returns

```
kt-witness-report = {
  "witness": tstr,                    ; the witness domain
  "log": tstr,
  "time": uint,                       ; when the witness made the report
  ? "head": signed-head,              ; the last head accepted with the log's signature
  ? "stalled": kt-stall,              ; while the log withholds an update
  "restarts": [* kt-restart],         ; generations started while stalled, newest first, at most 16
  "evidence": [* kt-evidence],        ; newest first, at most 16
  "sig": hybrid-signature             ; by the witness domain key, object type "kt-witness-report",
}                                     ; over the report without "sig"
kt-stall = {
  "epoch": uint,                      ; the first withheld epoch
  "since": uint,                      ; when the witness found the stall
  ? "last": signed-head,              ; the last head the witness accepted before it, as the log signed it
  ? "ahead": signed-head              ; the later head the log asked it to cosign, as the log signed it
}
kt-restart = { "gen": uint, "stall": kt-stall, "started": uint }
```

or `kt-unavailable` (404) for a log it does not witness. The request is not signed. The witness makes a report at most once a minute per log, and limits the requests per network source (an IPv4 address, an IPv6 /64), never per wider network, so that a host outside the device's address (IPv4) or /64 (IPv6) cannot use up the device's share. It sets no limit on all requests together: such a limit would let one network make the witness refuse devices on every other. Beyond its limit a network's request is answered `rate-limited` (429), which a device takes as no answer (section 16.8). Owners' devices ask for it once their checks of their own address have failed for two days (section 16.8).

A report is the witness's word, signed by it. Only some of it proves something by itself: evidence verifies under the log's domain key (section 16.11), and a stall's `last` and `ahead` show, under the log's own signatures, the epochs between which the witness says the log withheld an update. A witness gives them together and only as such a pair: `last` of an epoch before the stall's `epoch`, `ahead` of an epoch after it, both of one log and generation. The directory maintainers read the reports of every listed post office's witnesses and act only on evidence, or on a stall, or a restart during one, reported by a strict majority of the witnesses the directory lists for the office: one witness alone cannot have an office delisted by claiming a stall ([section 15.5](#155-approval-and-delisting)).

Because every witness checks every change, versions only grow, no leaf disappears, and nobody can rewrite history or fork the log without every witness seeing it.

**Quorum.** The post office directory ([section 15](#15-post-office-directory)) lists approved witnesses with their keys and, for each listed post office, at least one witness it uses. Clients require on heads of a directory-listed post office valid cosignatures from a strict majority of the witnesses listed for it: `floor(n / 2) + 1` of `n`. Two majorities always share a witness, and a witness never cosigns two heads of one epoch. Cosignatures of witnesses not listed for that post office do not count. [Section 15.4](#154-witnesses) asks a listed post office for at least 3 witnesses, each on a server of its own, so that one witness that is away does not leave its heads without a quorum. Each witness counts once, and the quorum of valid cosignatures is all that lets such a head pass.

A cosignature that does not verify under the key the directory lists counts as missing: the client MUST NOT reject a head for it when the others make the quorum. The log's signature does not cover the cosignatures, so whoever passes a head on can leave one out, and a client that refused the head would guard against nothing. It would only hold up letters to every post office that uses a witness whose key changed before the client's directory did. For other post offices no cosignature is required in v0.1, and clients do not look at those on their heads.

### 16.10. Gossip in letters

To catch a post office that shows different heads to different people, every signed letter carries heads its sender has verified:

```
seen-heads = [* seen-head]            ; at most 4
seen-head  = {
  "log": tstr,
  "gen": uint,
  "epoch": uint,
  "time": uint,
  "chain": bstr .size 32,
  "sig": hybrid-signature             ; the log's own "kt-checkpoint" signature
}
```

The sender includes the latest head it has verified of its own post office's log and of the recipient's. The recipient's client, for each seen head whose signature verifies under that log's domain key:

- if it is of a newer generation than the client's latest head of the log: if its `time` is earlier than that head's, the log ran two generations at once (`bad-generation` evidence of the two heads). Otherwise the client learns the log anew (`GET /v0/kt/log/{log}`, section 16.12). If the post office still answers with the older generation, the client keeps the newer seen head (one per log, the one with the earliest time), and any head of an older generation it verifies from then on with a later time than that is `bad-generation` evidence;
- if it is of an older generation: if its `time` is later than the `kt_start` of the generation the client knows, or than the client's latest head, it is `bad-generation` evidence; otherwise there is nothing to compare;
- compares it with the head of the same log and generation it has verified itself. The same epoch with a different chain, or the same chain with a different `time`, is a split view;
- otherwise, if the two epochs are at most 720 apart (30 days), fetches the heads between them, `GET /v0/kt/log/{log}/heads?from=<lower>&to=<higher>`, and checks that they link the two chains by `prev` alone. Heads that do not link the two signed heads are evidence of a split view; heads that link them but break the other rules of section 16.5 are evidence of a bad chain. An answer that does not hold every head of the range asked for is rejected and ends the check of that seen head. A seen head further from the client's own head is ignored: it says little about the log now, and a log can sign any epoch number, so that one letter could otherwise make a client ask without end.

Each try at a seen head costs at most two requests, one for the log's latest head and one for the heads between, and the check of a letter's seen heads has a deadline, as every check of [section 16.8](#168-monitoring-by-the-owner) has. A client MAY try a seen head again after a try that did not finish, a few times at most (for example 5), and counts each try before it makes the try's requests, so that a try cut short, by a crash or a closed app, counts too. A client computes the epochs so that they never wrap around. A client MAY also keep a budget of these requests per run and a cap on the seen heads that wait for a check, for example while it is offline; a seen head beyond them is checked in a later run or ignored, and never costs the letter that carries it.

Because heads travel inside encrypted letters, post offices cannot see or filter this exchange. A seen head whose signature does not verify is ignored.

A seen head is self-contained: `chain` commits to the whole tree head (generation, epoch, time, size, root, VRF key and every previous head through `prev`), and `sig` is the log's signature over `{log, gen, epoch, time, chain}`. So two seen heads of one log, generation and epoch with different chains, both signed by the log, prove a split view by themselves, and a seen head of a later generation with an earlier time than a seen head of an earlier generation proves two generations at once. Anyone holding the log's domain key can check them without asking anyone.

`GET /v0/kt/log/{log}` returns the latest head of a log, and `GET /v0/kt/log/{log}/heads?from=<epoch>&to=<epoch>` up to 1024 consecutive published heads of the current generation:

```
kt-log-response   = { "descriptor": office-descriptor, "head": signed-head }
kt-heads-response = { "descriptor": office-descriptor, "heads": [* tree-head], ? "last": signed-head }
```

`last` is the signed head of epoch `to`, present while the post office keeps its signature (30 days). Heads in between are not signed: they are checked by their links to signed heads. `descriptor` is the office descriptor of the domain that names the log. For logs of other post offices, the client's post office fetches them with `GET /v0/federation/kt/log/{log}` and `GET /v0/federation/kt/log/{log}/heads` and relays the answers byte for byte.

### 16.11. Evidence and alarms

When a client detects misbehaviour it shows a clear warning to the person affected, keeps the evidence, and offers to send it to the post office directory maintainers. Evidence is self-contained:

```
kt-evidence = {
  "kind": "split-view" / "bad-chain" / "bad-generation" /
          "broken-promise" / "rewritten-history" / "published-version",
  "descriptor": office-descriptor,    ; binds the log name to the domain key
  ; split-view, bad-chain, bad-generation
  ? "a": seen-head,
  ? "b": seen-head,
  ? "heads": [* tree-head],
  ; broken-promise, rewritten-history, published-version
  ? "index": bstr .size 32,
  ? "first": kt-statement,
  ? "second": kt-statement,
  ; published-version
  ? "address": tstr,
  ? "vrf_proof": bstr .size 80,
  ? "base": bstr .size 32,
  ? "versions": [* kt-version]
}

kt-statement = {                      ; what the log signed about one index
  ? "head": signed-head,              ; with "path": the leaf, or an empty position, in this head
  ? "path": kt-path,
  ? "leaf": kt-leaf,
  ? "steps": kt-steps,                ; versions before the leaf, signed
  ? "ahead": [* kt-step],             ; versions leaf.version+1 .. promise.version
  ? "promise": pending-binding
}
```

Evidence is checked against the domain key the checker trusts for the log: the key it pinned for the log's domain, or the one whose fingerprint the directory lists. The descriptor MUST be signed by that key, and every head, step list and promise MUST be signed by it; nothing unsigned proves anything. Its kinds:

- **split-view**: `a` and `b` are seen heads of the log and of one generation, both signed. Either they have the same epoch and differ in `chain` or `time`, or `heads` runs from epoch `a.epoch` to `b.epoch`, each linked to the one before by `prev`, ends at `b.chain`, and starts with a chain different from `a.chain`. Only the links count.
- **bad-chain**: `b` is a signed seen head, and `heads`, linked by `prev` up to `b.chain`, break another rule of section 16.5 (time going back, size shrinking, another log, generation or VRF key), or the last of them has another `log`, `gen` or `time` than `b`. The log signed a history that is not one.
- **bad-generation**: `a` is a signed seen head of the log. Either `b` is a signed seen head of a later generation whose `time` is earlier than `a.time`, or, without `b`, the descriptor names a later generation whose `kt_start` is earlier than `a.time`. The log ran two generations at once.
- **broken-promise** and **rewritten-history**: `first` and, optionally, `second` are statements about `index`. Each statement's parts are signed by the log, of one generation, and fit together: the path proves the leaf (or an empty position) against the head, `steps` lead from their base to the version below the leaf, and `ahead` leads from the leaf's history to the promise. Taken together they state the history of some versions and the version in the tree of some epochs, including the promised version in the promised epoch. The evidence holds if two of these disagree: two histories of one version, or a tree that holds a lower version (or no leaf) in a later epoch. `broken-promise` is used when one statement is a promise the other breaks.
- **published-version**: `first` proves, as above, a leaf or a promise at `index`; the VRF proof binds `address` to `index`; and folding the consecutive `versions` onto `base` passes through the proven history. It proves that the post office published these records or promised to, for example a version the owner did not make. It contains the owner's address and public keys and is shared only by the owner.

Evidence never contains letters.

### 16.12. Generations, endpoints and errors

A log can lose its state, for example when a post office is restored from an old backup or its tree is damaged. It must then not publish heads that contradict heads it published before. It starts a new **generation** instead: the same log name and domain key, the same VRF key unless the post office replaces it (section 16.2), `gen` higher than any generation it published (one higher, unless the lost state included the start of a generation), and epochs counted again from 0. Epoch 0 of the new generation holds every existing address at its current version, with `prev` of 32 zero bytes. Its head's time is the generation's start, which the descriptor names as `kt_start` with `kt_generation`.

- **Clients** accept a head of a newer generation only if the descriptor names that generation, `kt_start` is not earlier than the time of the newest head of the log the client has verified, and not more than 5 minutes in the future. A generation that starts before a head the client verified is evidence of misbehaviour (`bad-generation`): the log would hide what it published after the start. So is any pair of signed heads in which the later generation has the earlier time: generations follow each other, and a log that shows some people one generation and others another one is caught when their letters meet (section 16.10). Statements of different generations are not compared otherwise.

  A record that differs from the version the client knew, or is older, is accepted only after the person confirms it, like a key change: an honest restore can lose recent versions. So is the record of another person's address the client first looked up less than 7 days before the new generation's `kt_start`, even if it continues the version the client knew: the old generation may have shown the client a key its owner never checked, and the owner's devices can no longer check it (they are told of a `generation-gap`, section 16.8). An owner's device that checks less often than about every 3.5 days raises the overdue alarm more than 7 days after its first failed check; its owner is still told of the gap.
- **A new domain key** ([section 5.1](#51-finding-a-post-office)) goes one of two ways. If the old key signed it, the log goes on in the same generation. The post office signs the heads it still serves signed, and the promises that are not yet in the tree, again with the new key before it publishes the new descriptor; their contents MUST stay the same. Clients keep the versions, histories, devices and heads they know of the log and its epochs, and hold it to them. They drop what only the old key signed and could serve as evidence, since evidence is checked with one key (section 16.11): a contradiction between the two keys is then rejected, not proven.

  If the old key did not sign the new one, it cannot vouch for its log either: the post office MUST start a new generation under the new key. To a client the log under the new key is of a newer generation than the one it knows, whatever the two numbers are, and the rules above for a newer generation apply, without the comparison of `kt_start` with earlier heads: records that changed or went back, and those of addresses first looked up less than 7 days before, are accepted only after the person confirms them, and an owner's device asks for its history since 0 and reports a `generation-gap`. While the new key waited, no check of the device's own addresses there could pass, whatever the post office did: when the key counts, their run of failed checks ends ([section 16.8](#168-monitoring-by-the-owner)), so that one more failed check raises no overdue alarm.
- **Witnesses** apply the same rule to the heads they accepted: `kt_start` MUST NOT be earlier than the time of the newest head they accepted, signed or reached across a gap, and the first head of the new generation MUST NOT be older than `kt_start`. They keep `bad-generation` evidence of a log whose generation starts before a head it signed.
- **The post office** compares its log with its witnesses before it publishes after a start: `GET /v0/federation/kt/witnessed/{log}` returns the last head of the log the witness accepted, as the log signed it (`kt-witnessed-response = { "head": signed-head }`). While any witness holds a head of the current generation that the post office does not have (a later epoch, or another chain for an epoch it has) or of a later generation, the post office publishes nothing and alerts its operator. It waits up to an hour for witnesses that do not answer.

  It also keeps the generation, epoch, time and chain of the latest head it signed outside the store it could restore from a backup (the reference post office: a file next to its database, written durably before the head leaves it), and publishes nothing while its log lacks that head or has another one at its epoch; this holds without witnesses, too. A new generation starts no earlier than that head.

  A post office that lost its store but kept its keys MUST NOT start generation 0 again: its log published heads under those keys, and it starts the generation above the last one it published, which the kept head names (or, without it, the heads its witnesses report). A new generation is started only by the operator ([the postoffice documentation](https://github.com/DearPost/postoffice/blob/main/docs/key-transparency.md#losing-the-database)); giving the post office a new domain key in place of a lost one is such a decision too.

Starting a generation is visible to every client and witness: it costs the post office the continuity of all its addresses in the eyes of their contacts, so it cannot hide a single change cheaply.

| Endpoint | Signed by | Section |
|---|---|---|
| `GET /v0/address/{address}?kt_since=` and `POST /v0/address/{address}/prekeys?kt_since=` | device | 16.7 |
| `GET /v0/kt/history/{address}?since=` | a current device, or one removed in the last 30 days | 16.8 |
| `GET /v0/kt/log/{log}` and `GET /v0/kt/log/{log}/heads?from=&to=` | device | 16.10 |
| `POST /v0/federation/address/{address}?kt_since=` and `POST .../prekeys?kt_since=` | post office | 10.3 |
| `GET /v0/federation/kt/log/{log}` and `GET /v0/federation/kt/log/{log}/heads?from=&to=` | post office | 16.10 |
| `GET /v0/federation/kt/update/{epoch}` | a witness of the log | 16.9 |
| `POST /v0/federation/kt/cosign/{witness}` | the log's post office | 16.9 |
| `GET /v0/federation/kt/witnessed/{log}` | post office | 16.12 |
| `GET /v0/kt/witness/{log}` | nobody | 16.9 |

| `error` | Status | Meaning |
|---|---|---|
| `kt-unavailable` | 404 | The log, epoch or update is not known here, or no longer kept. |
| `kt-behind` | 503 + `Retry-After` | A witness is still auditing earlier epochs of this log. |
| `kt-fork` | 409 | A witness has accepted a different head of this epoch. |
| `kt-rejected` | 422 | A witness refuses a head or update that breaks the rules of section 16.9, or the log withheld an update the witness needs. |

Record writes may also be refused by the log with `rate-limited` (429) and `office-down` (503), both with `Retry-After` (section 16.6).

### 16.13. Storage

Measured with the reference post office (SQLite page sizes, indexes included) with one million addresses, of which 10000 changed in one epoch:

| What | Size |
|---|---|
| Tree | 167 bytes per address: 121 for its leaf with the index, 46 for inner nodes. 167 MB for one million addresses |
| Heads | About 130 bytes per hour, about 1.1 MB per year; signatures for 30 days |
| Record versions and their steps | 117 bytes per change and the record itself, kept 30 days after the version that superseded them entered the tree; at most 24 MiB of records per person ([section 16.8](#168-monitoring-by-the-owner)) |
| Pending bindings | Until the version is in the tree |
| Updates for witnesses | 478 bytes per change, kept 8 days |
| Nodes a build replaced | About 340 bytes per change of the last epoch, until the next build |
| Devices removed from an address | 30 days |

Everything a log signs is on stable storage before anyone else sees it. A post office writes the versions a pending binding promises durably before it signs the promise. It signs a head and then writes it durably, in its store and as the mark beside it ([section 16.12](#1612-generations-endpoints-and-errors)), before it hands it to a witness, a client or another post office; a head that was signed but lost in a crash never left it. A witness writes a head it accepts durably before it cosigns it. A log that lost a head it had handed out could sign a different one for the same epoch, which is a fork ([section 16.9](#169-witnesses)).

Nothing grows with time beyond the heads of a generation. With one million addresses of which 1% change every day, the log takes about 167 MB for the tree, 35 MB for superseded versions and 38 MB for updates.

### 16.14. Post-quantum note

Integrity rests on SHA-256 and on hybrid signatures and remains secure against quantum attacks. The VRF is classical. A future quantum attacker could reverse VRF outputs and list addresses, which affects the privacy of the address list only, not the security of letters. A post-quantum VRF will replace it when one is standardised.

## 17. Versioning and conformance

- Objects that are signed or sealed and outlive a request carry `"v"`: device certificates, descriptors, letters, envelopes, old email, address settings, acceptances, tree heads, the directory and its confirmations. An address record has none of its own, only those of its certificates, and the bodies of requests and answers go by the API path, which carries the major version (`/v0/`).
- A later version adds optional fields to an object without a new `"v"`. A change that a reader of an older version would get wrong brings a new `"v"`, and a reader refuses an object whose `"v"` it does not know. Fields a reader does not know are handled as [section 3.2](#32-encoding) says; by object:

  | Object | What covers the fields | Kept and passed on as received by |
  |---|---|---|
  | Device certificate | the identity key's signature | everyone who keeps or relays a record or letter that holds it |
  | Address record | the identity key's signature, and the record hash in the log ([16.3](#163-leaves-and-history)) | the post office that stores and serves it, post offices that relay it, clients that keep it |
  | Prekey | the device key's signature | the post office that stores and hands it out |
  | Signed letter, with the letter and the sender certificate in it | the sender device's signature | the recipient's devices, which keep the letter ([7.1](#71-letter-plaintext)) |
  | Office descriptor | the domain key's signature | clients, post offices and witnesses that keep it, and the answers and evidence that carry it ([16.10](#1610-gossip-in-letters), [16.11](#1611-evidence-and-alarms)) |
  | Move pointer, address settings | the signature of the identity key, of a device | the post office that keeps and serves them |
  | Address deletion | the identity key's signature | nobody: the post office only checks it |
  | Registration and rebind requests | the binding of their attestation ([9.1](#91-registration)), over the request without `attestation` | nobody: the post office only checks it |
  | Old email | the signature of the post office that received the message: the recipient's or, with `written_to`, the one that forwards role mail ([12.10](#1210-role-mail-for-another-post-office)) | nobody: the device keeps what it shows |
  | Push gateway descriptor | the gateway key's signature | post offices that keep it |
  | Tree head | its chain ([16.5](#165-epochs-and-heads)) | logs, witnesses and clients |
  | Pending binding, signed steps, witness report | the signature of the log, of the witness | clients and maintainers that keep them as evidence |
  | Directory | the directory keys' signatures ([15.2](#152-signatures)) | post offices that confirm it, apps |
  | Directory confirmation | the domain key's signature ([15.6](#156-confirmations)) | post offices that confirm the directory, apps |

  Checkpoints, cosignatures, seen heads, request signatures and the signature of a domain key change cover values built from named fields, not an encoding of their own, so a field a reader does not know next to them changes nothing and is ignored. Envelopes and the `meta` of deliveries have rules of their own ([sections 9.5](#95-send-an-envelope) and [10.2](#102-deliver-an-envelope)). In the bodies of requests and answers, fields the reader does not know are ignored.
- Before 1.0 any version may break compatibility.
- **One specification.** This document, published in the [DearPost/protocol](https://github.com/DearPost/protocol) repository, defines the DearPost protocol, and the DearPost project decides what goes into it. Anyone can propose a change there. Versions, field names, letter types, error codes, signed object types and the paths under `/v0/` are defined only here. Software that changes them on its own speaks another protocol: it MUST NOT call that protocol DearPost, and MUST NOT answer for it at the places of [section 5.1](#51-finding-a-post-office), the SRV record `_dearpost._tcp` and `/.well-known/dearpost`.
- **Extensions.** Anyone MAY add fields of their own to the objects their software makes, where [section 3.2](#32-encoding) has readers ignore the fields they do not know. The name of such a field begins with a domain its maker controls and a colon, such as `example.org:paper`, so that it never meets a field of this specification or of somebody else. Whoever reads a letter without knowing the field MUST still see everything the sender wrote. An extension MUST NOT carry what the [design principles](#1-design-principles) rule out, such as a receipt, presence or typing.
- The protocol repository has [test vectors](testvectors/) for the objects and the cryptography, for fields a reader does not know, for key transparency, for the post office directory, for the answers about limits, for push tokens and signals, for letters that name earlier envelopes and for device synchronisation, which every client and post office should pass, and `dearpost-smoke`, which sends letters both ways between two post offices with open registration.
- `dearpost-conformance` checks a running post office from outside, as the directory maintainers check one that applies to be listed ([section 15](#15-post-office-directory)) and as its operator can before applying: `dearpost-conformance -domain example.org`. Each check names the section it checks and ends with pass, fail, warn (a SHOULD not met) or skip (with the reason). The tool exits with status 1 if any check fails; `-json` writes the report for machines.
  - By default it only reads: GET requests without a signature, DNS queries and TLS handshakes. It checks:
    - discovery ([section 5.1](#51-finding-a-post-office));
    - the descriptor: its signature, with the fingerprint of the domain key that the directory lists, its domain, `valid_until`, key transparency and the generation, the registration mode, `key_change`, `service_address` and `push_gateway`;
    - TLS 1.3 and the certificate of the API host, with a warning when X25519MLKEM768 is not offered;
    - that each endpoint which needs a signature, of a device or of a post office, answers a request without one with `401 unauthorized`;
    - the witness reports (`GET /v0/kt/witness/{log}`, [section 16.9](#169-witnesses));
    - the descriptor of the push gateway ([section 11.3](#113-gateway-descriptor)), with a warning when the post office names none;
    - that every answer of the API carries `Date` and `DearPost-Time`, with a clock within 5 minutes, error bodies in CBOR, and `Retry-After` on each 429 and 503 it happens to get. It never tries to provoke one.
  - With `-write` it also registers two test addresses: with the operator's grants of two names kept for it (`-grant-a` and `-grant-b`, each the code or the registration link, [section 9.1](#91-registration)), or under made-up names on a post office with open registration. It uploads prekeys, checks the head of the log, looks up both addresses and one that does not exist and checks each proof ([section 16.7](#167-proofs-for-senders)), claims prekeys, sends a letter from one address to the other and a reply, and with `-reference <domain>` exchanges letters with an address at that post office ([section 10](#10-federation-api)). Then it asks for the deletion of every address it created ([section 6.9](#69-deleting-the-address)); their names are never issued again ([section 4.3](#43-no-reuse)), so each run needs new ones. It also sends the requests that carry a body, without a signature, to see them refused. Lookups, proofs and prekeys answer only a signed-in device, so a run without `-write` skips those checks. A post office with attested registration registers no address for a tool: its operator runs the write checks on a post office of the same build with open registration.

## 18. Open items

- Complete CDDL schemas and published test vectors. Field names are the CBOR text keys shown in this document.
- Confirm the HPKE KEM identifier for X-Wing (`0x647a`) when the draft is final.
- Format of the recovery code.
- Review the reference values of [section 13](#13-abuse-resistance) against measured traffic.
- Post-quantum VRF once standardised.
