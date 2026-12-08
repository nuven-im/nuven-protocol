# Audit brief

For security firms scoping an assessment of Nuven. Questions: iletisim@nuven.tr.

## What Nuven is

An end-to-end encrypted messenger without phone numbers or email. Accounts are a random
16-digit number; contacts find each other by a 12-character Nuven ID. Apps: iOS (Swift,
CryptoKit), web (TypeScript, Next.js, noble libraries) and Windows (Electron, runs the web app).
Server: NestJS, MongoDB, Redis.

## Requested scope, by priority

1. **Cryptographic protocol and its two implementations** (`spec/SPEC.md`):
   hybrid X3DH + ML-KEM-1024 (PQXDH), Double Ratchet with a post-quantum ratchet, sealed
   sender, safety numbers, downgrade protection, classic→hybrid session upgrade.
   Web and iOS must agree byte for byte; test vectors are in `test-vectors/`.
2. **Key management on devices**: at-rest sealing (iOS Secure Enclave, WebCrypto
   non-extractable key, Windows DPAPI), account key, backups by passkey (WebAuthn PRF) and by
   24-word phrase, account-key sync between own devices.
3. **Server API**: authentication (bearer tokens per device), device linking (QR pairing),
   prekey distribution, message queue, attachments, rate limiting, subscriptions
   (App Store, Cryptomus webhooks), blind-signed access tokens.
4. **Node network** (`spec/DECENTRALIZATION.md`, repo `nuven-node`): onion requests, swarm
   storage, proof of work, signed node list. Off by default in the apps.

Out of scope: marketing website, admin panel (unless as a path to user data).

## Threat model

- **Server operator or anyone who controls the server**: must not read messages, attachments,
  profiles or contact lists, or learn who sends a message. Known limit: it sees which device
  receives, when and how much, and it distributes keys. A malicious server could hand out a
  fake key; this is caught only by comparing safety numbers. Questions on how far this can go
  are welcome.
- **Network attacker**: TLS everywhere; content is end-to-end encrypted regardless.
- **Future quantum attacker recording traffic now**: new sessions use ML-KEM-1024 in the
  handshake and ratchet. Devices on iOS < 26 fall back to classic X3DH.
- **Stolen or seized device (locked)**: data sealed with hardware-bound keys.
- **Malicious contact**: malformed messages, attachment parsing, ratchet state exhaustion.
- **Spam and abuse**: proof of work on account creation, rate limits, paid tokens on nodes.

## Code map

| Area | Web (`nuven-chat-app-web-engine`) | iOS (`nuven-chat-app-ios`) |
|---|---|---|
| Primitives | `src/features/crypto/lib/primitives.ts` | `NuvenKit/Sources/NuvenKit/Crypto/` |
| X3DH / PQXDH | `src/features/crypto/lib/x3dh.ts` | `Crypto/X3DH.swift`, `Crypto/KEM.swift` |
| Double Ratchet + PQ | `src/features/crypto/lib/double-ratchet.ts` | `Crypto/DoubleRatchet.swift` |
| Sessions | `src/features/crypto/lib/session-cipher.ts` | `Crypto/SessionCipher.swift` |
| Sealed sender | `src/features/crypto/lib/session-cipher.ts` | `Crypto/SealedSender.swift` |
| Safety numbers | `src/features/crypto/lib/safety-number.ts` | `Crypto/SafetyNumber.swift` |
| At-rest sealing | `src/features/messenger/lib/at-rest.ts`, `db.ts` | `Shared/DeviceSeal.swift`, `Keychain.swift` |
| Account key, backups | `src/features/messenger/lib/account-identity.ts` | `NuvenKit/Sources/NuvenKit/Identity/` |
| Node network client | `src/features/messenger/lib/nodes/client.ts` | `NuvenKit/Sources/NuvenKit/Network/` |

Server (`nuven-chat-app-backend`): `src/modules/devices` (auth), `keys`, `messages`,
`identity` (backups, account records, tokens), `pairing`, `attachments`, `subscriptions`.

This repository holds the specification, ProVerif models (`proverif/`), reference code and
test vectors. Source access to the app and server repositories is given to the auditor.

## Existing assurance

- Unit and cross-platform interop tests (web↔iOS fixtures, live interop tests).
- ProVerif models of the handshake and ratchet, written by the Nuven team (not a proof by a
  third party).
- No previous external audit or penetration test.

## Practical

- Size: roughly 2–3 person-weeks for areas 1–2, 1–2 for area 3, 1 for area 4.
- A test environment with test accounts and subscriptions can be provided.
- We will publish the report, with fixes, after remediation.
