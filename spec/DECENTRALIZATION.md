# Decentralized transport

Status: **phase 1 running.** Three nodes (EU, US, Asia-Pacific) and a push relay. The web app
uses the node network by default: a device keeps a prekey pool on its mailbox swarm, receives
from nodes as well as the server, sends to devices that do the same (others keep using the
server), and registers its Web Push subscription with the relay for wake-ups. The iOS app has
the same transport behind a setting, off for now (its notification extension still reads from
the server). Directory, KEM keys, attachments and calls still use the central server.

## Goals

- No single operator can see who talks to whom, read messages, or stop the network.
- Messages, prekeys and attachments live on independently run nodes, **encrypted and for a
  limited time** (not on a permanent chain).
- The existing end-to-end protocol (`SPEC.md`) stays as it is: only the transport changes.
- Subscriptions, push notifications, spam control and calls keep working.

Non-goals: a blockchain for messages; anonymity against a global passive adversary (traffic
analysis of the whole network).

## Overview

```
 app ──onion (3 hops)──▶ swarm of the recipient's mailbox (5 nodes, replicated)
                              │  "new message" for an opaque push id
                              ▼
                         push relay ──APNs / Web Push──▶ recipient device (content-free)
```

- **Node**: stores encrypted envelopes and attachments with a TTL, replicates them within its
  swarm, relays onion requests, issues TURN credentials. Knows no accounts.
- **Swarm**: the 5 nodes responsible for a mailbox, chosen from the node list by hashing.
- **Mailbox**: where a device receives; its address is a hash of the device's identity key.
- **Push relay**: the only component that talks to Apple / browsers. Sees push ids, not
  mailboxes or content.
- **Issuer**: sells subscriptions and hands out unlinkable access tokens (blind signatures).

## Phases

| Phase | What changes | Who runs nodes | Sybil resistance |
|---|---|---|---|
| 0 | Apps talk through a `Transport` interface; identities, Nuven IDs and prekeys become key-based and self-published. The current server is the first `Transport`. | Nuven (one server) | — |
| 1 | `nuven-node` network: swarms, onion routing, TTL storage. The server becomes one node among several. | Nuven, 3–5 regions | Signed node list from Nuven |
| 2 | Partners and community run nodes. | Anyone admitted | Stake in an existing asset (e.g. USDC on an L2) via a registry contract |
| 3 | Optional own token for staking and node rewards. | Anyone | Token stake (after legal review) |

Each phase keeps the previous transport working until all apps have moved.

## 1. Identities and addressing (phase 0)

- **Account key**: a random Ed25519 key pair created on the first device and copied to new
  devices during linking (the existing QR pairing, end-to-end encrypted). It signs the account
  record. Not derived from the 16-digit account number: that number has about 53 bits, which
  an offline attacker could search if it determined a public key.
- **Account number**: stays the way to sign in on the central server during the transition.
  On the node network, a new device joins by linking from an existing one, or by a recovery
  phrase (24 words) introduced in phase 0.
- **Nuven ID** (12 characters): the first 60 bits of `SHA-256("Nuven-ID-v1" ‖ account key)`,
  in the existing alphabet. Lookup returns the account record, which the client checks hashes
  to the ID. Grinding a colliding key costs about 2^60 work; safety numbers still catch it, and
  links and QR codes carry the full account key, which cannot collide.
- **Account record**, stored in the swarm of `SHA-256("Nuven-Account-v1" ‖ account key)`:
  ```
  { version, accountKey, devices: [{ deviceId, identityKey, mailbox, signedPreKey,
    kemLastResort, addedAt }], profile?: encrypted, signature }
  ```
  Signed by the account key; nodes keep only the highest version. Device lists change only by
  a new signed record, so a node cannot add a device.
- **Device mailbox**: `SHA-256("Nuven-Mailbox-v1" ‖ device identity key)`, 32 bytes, hex.
- **Prekeys**: the signed prekey and the last-resort KEM key travel in the account record.
  One-time prekeys (X25519 and KEM) are published to the device's mailbox swarm as a pool;
  a sender claims one with a single node request (the node deletes it and tells its swarm).
  A double claim during a swarm disagreement only means two senders share a one-time key;
  the hybrid handshake stays secure with the signed and last-resort keys.

## 2. Node list and swarms (phase 1)

- **Node record**: `{ nodeId (Ed25519), x25519 key, address, region, capabilities: [store,
  files, turn], since }`.
- **Phase 1 list**: a JSON manifest signed by Nuven's release key, fetched from several mirrors
  and pinned in the apps. Phase 2: the registry contract is the list; a node appears after its
  stake is locked and is removed on unstake or slashing.
- **Swarm assignment**: place every node at `SHA-256("Nuven-Ring-v1" ‖ nodeId)` on a ring; a
  mailbox's swarm is the 5 nodes after `SHA-256("Nuven-Ring-v1" ‖ mailbox)` on the ring. When
  the list changes, nodes hand over data they are no longer responsible for.
- **Replication**: the node that accepts a store forwards it to the other swarm members; reads
  ask any member; clients query two members and merge.

## 3. Storage API (phase 1)

All requests reach the swarm through an onion (section 4). Bodies are JSON with base64 bytes.

| Method | Body | Rules |
|---|---|---|
| `store` | mailbox, envelope (≤ 256 KB), ttl (≤ 14 days), pow, accessToken | PoW and token checked; per-mailbox quota (see 6) |
| `retrieve` | mailbox, after (cursor), timestamp, signature by the device identity key over `("retrieve", mailbox, after, timestamp)` | Only the mailbox owner reads; timestamp within 60 s |
| `delete` | mailbox, ids, timestamp, signature | Delete on delivery (keeps "deleted once delivered") |
| `claimPreKey` | mailbox, kind (ec/kem) | Returns and deletes one pooled key |
| `poolCount` | mailbox | Size of the pool; > 0 tells a sender the device reads the node network |
| `putPreKeys` | mailbox, keys, signature | Owner only |
| `putAccount` / `getAccount` | record / account address | Signature and version checked |
| `subscribe` (push) | mailbox, pushId, signature | See 7 |

Envelopes are the existing sealed-sender envelopes: a node sees a mailbox, a size and a time,
never a sender.

## 4. Onion requests

The client picks 3 nodes from the list (different regions when possible); the last one is a
member of the target swarm (or forwards to it inside the trusted network).

Each layer is HPKE-like: ephemeral X25519 to the hop's key, `HKDF(dh, salt eph ‖ hopKey,
"Nuven-Onion-v1")`, AES-256-GCM. Layer plaintext:

```
{ next: address | null, payload: bytes }   // next = null at the last hop
```

The response travels back the same path, each hop encrypting with the key of its layer, so
only the client can read it. A hop learns only the previous and next hop. All onion bodies are
padded to fixed buckets (1 KB, 16 KB, 256 KB) to hide sizes.

## 5. Subscriptions without accounts

- The issuer sells subscriptions (App Store, crypto). For each paid day the app obtains a
  **blind-signed token**: it blinds a random token, the issuer signs it (RSA blind signatures,
  RFC 9474, a key per month), the app unblinds it. The issuer cannot link the token it signed
  to the token later spent.
- `store` and `uploadFile` require a valid token for the current month: the node checks the
  signature with the month's public key. Tokens are not spent per message (the sender is
  unknown, so per-sender counting isn't possible); volume is limited by proof of work and
  per-mailbox quotas. TURN credentials spend one token per hour. Tokens are not tied to the
  sender, so nodes still cannot see who sends.
- Free trial: the issuer hands out 14 days of tokens once per device, limited by the App
  Store / Play Integrity attestation or a proof of work.

## 6. Spam

Spam in a network without accounts is the main risk Session faces. Nuven layers:

1. **Paid tokens**: every send costs a subscription token (above). Spamming costs money.
2. **Proof of work** per `store`, scaled by size and by the recipient's choice:
   difficulty = base + log2(size); unknown-sender inboxes ask for more.
3. **Message requests**: a first message from someone not in contacts goes to a separate
   request inbox, capped (e.g. 50 pending), with no notification until accepted.
4. **Per-mailbox quotas** at nodes: messages per hour and bytes per day; above it, extra PoW.
5. **Rotate ID** (already in the apps): an attacker who has your Nuven ID loses it.

## 7. Push notifications

Apple and browser push need a central sender. The push relay is designed so it can't map
people:

- A device registers its APNs token (or Web Push subscription) with the push relay through an
  onion, receiving a random **push id**. The relay stores `pushId → token` only.
- The device tells its own swarm (signed `subscribe`): `mailbox → pushId`.
- When a message arrives, a swarm node sends `pushId` to the relay (through an onion). The
  relay pushes a **content-free** wake-up; the app fetches and decrypts.

The relay never learns mailboxes; nodes never learn device tokens. Several relays can run;
the app picks one.

## 8. Calls

Signalling already travels as encrypted messages. Media goes through TURN relays run by nodes
with the `turn` capability:

- The caller asks a TURN node (through an onion, with an access token) for credentials. The
  node issues time-limited credentials with the standard TURN REST scheme
  (`username = expiry:random`, `credential = HMAC-SHA1(nodeSecret, username)`).
- Both sides use relay-only ICE (as today), so neither sees the other's IP, and the relay sees
  only the two encrypted media streams.

## 9. Attachments

- Encrypted with `AttachmentCipher` as today; the blob is addressed by `SHA-256(ciphertext)`.
- Stored on 3 nodes with the `files` capability chosen by hashing the address, for up to
  30 days. Upload needs an access token and proof of work scaled by size; download by address
  through an onion. The key and digest travel inside the end-to-end encrypted message.

## 10. Migration

1. Apps ship the `Transport` interface with the server implementation (phase 0); identities,
   account records and prekey pools are published to the server through it.
2. The server runs the node software and joins the phase 1 network; apps talk to nodes, with
   the server's old API kept for older versions.
3. When old versions are gone, the server's API is retired and it is one node among others.

## 11. Legal and operational notes

- Phases 2–3 involve staking and possibly a token: crypto-asset rules (Türkiye's 2024 law
  under the Capital Markets Board, the EU's MiCA, US securities law) need legal advice first.
- App Store rules limit token rewards and distribution inside apps.
- Node operators store encrypted data they cannot read; the operator agreement and the takedown
  process (by mailbox address) need to be written before phase 2.
