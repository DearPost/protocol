# Post office directory

This folder is the source of the post office directory. This page tells the operator of a post office how to apply to be listed, and the maintainers how to sign the directory.

DearPost apps offer the post offices of this directory when someone registers an address, and hold each listed post office to what the directory says about its keys ([PROTOCOL.md, section 15](../PROTOCOL.md#15-post-office-directory)). The maintainers build the directory from this folder and sign it with their keys. The post office of dearpost.org answers with it, and with the confirmations of the post offices that vouch for it being the newest, at `https://dearpost.org/v0/directory`.

Being listed allows two things, and nothing else needs it:

- **Registration**: the apps offer the post office to new people.
- **Notices**: the push gateway of the DearPost apps shows its people the two fixed notices on a closed app, that letters have waited for a day and that there is a security warning ([section 11.5](../PROTOCOL.md#115-gateway-api)). They appear in the name of the app, so we answer for who can cause them.

Any post office, listed or not, exchanges letters with every other one and wakes its own people's apps.

## What a post office needs

A post office can be listed when it:

1. **Passes the protocol conformance suite**, `dearpost-conformance`, run against it, and the [test vectors](../testvectors/).
2. **Publishes a privacy policy** at an `https` URL: what it stores, for how long, and whom it answers.
3. **Names its country and operator.** The country is where the operator is responsible for the post office (ISO 3166-1 alpha-2, such as `SK`). The operator is an organisation or a role, such as "Example Mail Association", never a person's name.
4. **Reaches a human at `abuse@`** of each of its domains ([section 4.2](../PROTOCOL.md#42-reserved-names)), and lists those addresses. It may list more.
5. **Publishes its limits** on registration and on sending at an `https` URL: how many addresses one person or account can register, and how many letters an address can send, per hour and per day.
6. **Runs key transparency with witnesses** ([sections 15.4 and 16.9](../PROTOCOL.md#154-witnesses)):
   - At least one witness, which is never the post office itself.
   - Use at least 3 witnesses, each on a server of its own. With fewer, one witness that is away stops apps from accepting your new heads after about two hours, until it is back.
   - Witnesses guard against a break-in on your post office, so give their servers credentials of their own (hosting accounts, SSH keys, administrators' machines).
7. **Registers new addresses**: its descriptor does not say `"registration": "closed"`.
8. **Wakes the apps through a push gateway**: its descriptor names one ([section 11.3](../PROTOCOL.md#113-gateway-descriptor)), and `dearpost-conformance` warns when it does not. Only the gateway of the DearPost apps, `https://push.dearpost.app`, can wake them; the reference post office uses it by default. Without it people learn of a letter only when they open the app. The gateway knows a listed post office by its `domain_key_fingerprint`, also for the domains it hosts for their owners.
9. **Keeps to the [design principles](../PROTOCOL.md#1-design-principles)**: it deletes envelopes once they are picked up, keeps no archive of letters, and no record of who sends a letter to whom or from which IP address.
10. **Has a name of its own**: nobody could take its domains or the name of its operator for DearPost or for a post office of the DearPost project ([Name](../README.md#name)).

The maintainers decide whom to list: the apps offer these post offices to new people in their own name. Meeting the conditions gives no right to be listed, and no post office needs the directory to exchange letters.

## What to write

One file for your post office, `offices/<first domain>.json`:

```json
{
  "domains": ["example.org", "example.net"],
  "domain_key_fingerprint": "<64 hex digits>",
  "country": "SK",
  "operator": "Example Mail Association",
  "privacy_policy": "https://example.org/privacy/",
  "limits": "https://example.org/limits/",
  "abuse_contacts": ["abuse@example.org", "abuse@example.net"],
  "witnesses": ["witness.example.com", "post.example.info", "audit.example.edu"],
  "note": "Anything people who read this file should know. The directory leaves it out."
}
```

- `domains`: the domains apps offer at registration, in the order they show them. Every domain of the post office in the directory is held to its domain key and witnesses.
- `domain_key_fingerprint`: SHA-256 of the domain key in your descriptors ([section 5.1](../PROTOCOL.md#51-finding-a-post-office)). Get it with `dearpost-directory domain-key <domain>` (below); never type it by hand.
- `witnesses`: the names your witnesses cosign under, each with a file in `witnesses/`. Apps require on your heads cosignatures from a strict majority of them: 1 of 1, 2 of 2 or 3, 3 of 4 or 5.

One file for each witness that is not listed yet, `witnesses/<domain>.json`:

```json
{
  "domain": "witness.example.com",
  "operator": "Example Audit Foundation",
  "key": "<base64url of the CBOR of its domain key>",
  "note": "Optional."
}
```

The name is the domain the witness cosigns under: the reference post office cosigns under its first domain. The key is the domain key of that domain's descriptor: `dearpost-directory domain-key witness.example.com` prints it. A witness that is itself a listed post office has its domain key and operator here too. No two witnesses share a key.

The maintainers add `"confirms": true` to the witnesses whose post offices confirm the directory ([section 15.6](../PROTOCOL.md#156-confirmations)). You need not apply for it.

## How to apply

1. Fork the protocol repository and add your files.
2. Run the check, from `go/` (Go 1.26 or later):

   ```bash
   go run ./cmd/dearpost-directory domain-key example.org
   go run ./cmd/dearpost-directory check ../directory
   go run ./cmd/dearpost-directory check -online ../directory
   ```

   `check` reads the source and applies every rule the apps apply. `check -online` also fetches the descriptor of every domain and every witness over HTTPS, as apps find them, and compares their keys, and asks for every privacy policy and limits page. Anybody can run both, without the maintainers' keys or any CI.
3. Open a pull request. Tell us who runs your witnesses and how to reach a human at your post office.

The maintainers check the request, run the conformance suite against your post office, and sign a new directory. Apps fetch it within a day, and the push gateway within about an hour.

## Staying listed

The maintainers sign a new directory after every change of this folder, and at least once a year. Tell us before you change your domain key: apps accept a new key at once only if your old key signed it ([section 5.1](../PROTOCOL.md#51-finding-a-post-office)), and a witness's cosignatures under a new key count only once the directory lists that key. The push gateway shows your notices under the new key only from then on, too.

The maintainers read the reports of every listed post office's witnesses. A post office whose log withholds updates, restarts while stalled, or leaves evidence of misbehaviour is delisted. The maintainers act on evidence that verifies by itself, or on a stall reported by a majority of the post office's listed witnesses. One witness alone cannot have a post office delisted.

A post office that stops meeting the conditions above is delisted too. A person decides that after writing to its operator, never a failed check by itself.

A delisted post office loses registration in the apps and, within about an hour, its notices. Its people keep their addresses and letters, and their apps are still woken.

## For maintainers

### Reviewing an application

- [ ] `dearpost-directory check -online` passes on the branch of the request.
- [ ] `cd go && go run ./cmd/dearpost-conformance -domain example.org` passes against every domain of the post office, without the warning that it names no push gateway. By default it only reads.
- [ ] The privacy policy and the limits were read by a person, and they say what [a post office needs](#what-a-post-office-needs).
- [ ] Its domains and the name of its operator cannot be taken for DearPost.
- [ ] A letter to `abuse@` of each domain was answered by a person.
- [ ] The witnesses run on servers of their own, by the applicant's word.
- [ ] The daily look at listed post offices takes in this one, and its result was read every day of the first two weeks.

The daily look ([`review` of `dearpost-watch`](https://github.com/DearPost/postoffice/blob/main/docs/watch.md#post-offices-of-others)) asks every listed post office of another operator the same read-only questions as the conformance suite and tells the maintainers what failed. It decides nothing: it never changes, signs or removes an entry of the directory. A failed check may be an outage or an error of ours, so a person looks first, writes to the operator, and only then decides.

It cannot show what an operator does inside: whether they log who writes to whom, or which code they run. A changed server answers any question about itself as it likes, so we do not ask for a hash of its program. The apps protect the letters themselves from a post office they cannot trust.

### Signing

Three directory keys are kept offline, each apart from the others, and every directory carries the signatures of at least two. The apps ship the three public keys, which are in `keys.txt` here. A new directory is signed:

- after every change of this folder;
- before the last one has 60 days left. A directory is valid for a year.

```bash
go run ./cmd/dearpost-directory keygen -out <seed file> >> <keys file>  # once per key, offline
go run ./cmd/dearpost-directory build ../directory -out directory.cbor
go run ./cmd/dearpost-directory show directory.cbor
go run ./cmd/dearpost-directory sign -key <seed file> directory.cbor -out directory.cbor
go run ./cmd/dearpost-directory verify -keys ../directory/keys.txt directory.cbor
```

`keygen` writes the 64-byte seed to a new file readable by its owner only and prints only the public key line and its fingerprint.

The signed directory is `directory.cbor` in this folder. Nothing signs it every week. The post offices marked `"confirms": true` say that it is still the newest, with their domain keys ([section 15.6](../PROTOCOL.md#156-confirmations)): each confirms it once a week, and the apps offer its list for 30 days after a majority of them did. To publish a new one, give it to one of these post offices (`postoffice -directory <file>`, [deployment](https://github.com/DearPost/postoffice/blob/main/docs/deploy.md)); the others take it over within about an hour.

Anyone can check what is published, and who confirmed it when:

```bash
curl -fsS https://dearpost.org/v0/directory -o published.cbor
go run ./cmd/dearpost-directory verify -keys ../directory/keys.txt published.cbor
```
