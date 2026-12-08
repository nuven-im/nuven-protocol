# Nuven protocol

This document describes how Nuven encrypts messages. The TypeScript package (`typescript/`,
used by the web and Windows apps) and the Swift package (`swift/`, used by the iPhone app)
implement it byte for byte; `test-vectors/` checks this.

Status: implemented and tested, **not yet independently audited**. The ProVerif models in
`../proverif/` are a symbolic analysis written by the Nuven team, not a third-party proof.

## Primitives

| Purpose | Algorithm | Web | iOS |
|---|---|---|---|
| Key agreement | X25519 | @noble/curves | CryptoKit |
| Signatures | Ed25519 | @noble/curves | CryptoKit |
| Post-quantum KEM | ML-KEM-1024 (FIPS 203) | @noble/post-quantum | CryptoKit (iOS 26+) |
| KDF | HKDF-SHA-256, HMAC-SHA-256 | @noble/hashes | CryptoKit |
| Encryption | AES-256-GCM | @noble/ciphers | CryptoKit |

ML-KEM private keys are stored as their 64-byte seed (d ‖ z, FIPS 203), so both apps derive
the same key pair from the same seed.

## Keys of a device

- Identity: Ed25519 signing key ‖ X25519 agreement key (64-byte public identity).
- Signed prekey: X25519, signed by the identity.
- One-time prekeys: X25519, unsigned (as in X3DH).
- KEM prekeys: ML-KEM-1024, each signed by the identity. A batch of one-time keys plus one
  last-resort key that stays until replaced.

Devices on systems without ML-KEM (iOS before 26) publish no KEM keys and use classic X3DH.

## Handshake: X3DH and the hybrid PQXDH

The initiator fetches a bundle and verifies every signature. With identities IK, signed prekey
SPK, optional one-time prekey OPK and ephemeral key EK:

```
DH1 = DH(IK_A, SPK_B)   DH2 = DH(EK_A, IK_B)   DH3 = DH(EK_A, SPK_B)   [DH4 = DH(EK_A, OPK_B)]
```

- Classic: `SK = HKDF(0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4], salt 0×32, "Nuven-X3DH-v1")`.
- Hybrid, when the bundle has a KEM prekey: `(CT, SS) = ML-KEM.Encaps(KEM_B)` and
  `SK = HKDF(0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS, salt 0×32, "Nuven-PQXDH-v1")`.
  The prekey header sent with the first messages carries the KEM key id and CT.

Breaking the hybrid key needs both X25519 and ML-KEM broken. The separate label keeps a
classic and a hybrid derivation from ever producing the same key.

Downgrade: once a device has a post-quantum session with a remote device and identity, a new
session with it is refused if its bundle has no KEM key (`postQuantumRequired`).

Upgrade: when a device that had a classic session starts publishing KEM keys, the other side
opens a new hybrid session. The old session is kept only to read messages already sent on it.

## Double Ratchet

The Signal Double Ratchet, with `KDF_RK = HKDF(dh_out, salt rk, "Nuven-Ratchet-v1", 64)` and
`KDF_CK(ck) = (HMAC(ck, 0x02), HMAC(ck, 0x01))`. Message keys expand to an AES-256-GCM key and
nonce with `HKDF(mk, 0×32, "Nuven-MessageKeys", 44)`. Associated data is both identities and
the header. Up to 1,000 skipped messages per chain, 2,000 stored.

Header: `DH public key (32) ‖ previous chain length (4) ‖ message number (4)`.

## Post-quantum ratchet ("triple ratchet")

Each sealed message says whether its sender reads post-quantum headers (`pqRatchet: true`;
older apps ignore the field and never receive the longer headers). Once a device knows the
other side does:

- Every message of a sending chain carries a flags byte and the chain's ML-KEM-1024 public key
  (a fresh key per chain).
- At a DH ratchet step, if the triggering header carries the other side's KEM key, the device
  encapsulates to it. The new sending chain's root step becomes
  `HKDF(dh_out ‖ SS, salt rk, "Nuven-Ratchet-PQ-v1", 64)`, and every message of that chain
  carries the ciphertext.
- The receiver, seeing a ciphertext in a new chain, decapsulates with the key of its own last
  chain and mixes the secret into its receiving root step the same way.

From the third message of a conversation on, every ratchet step mixes a fresh ML-KEM secret, so
a session also recovers from a compromise against an attacker who can break X25519. The cost
is about 3 KB of header per message. (Signal's SPQR spreads the KEM data over many messages to
save bandwidth; this design keeps it whole for simplicity.)

## Sealed sender

The payload (sender, prekey header, ratchet header, ciphertext, `pqRatchet`) is JSON, sealed to
the recipient device's identity key: ephemeral X25519, `HKDF(dh, salt eph ‖ recipient,
"Nuven-Sealed-v1")`, AES-256-GCM. The server sees only the recipient device.

## Safety numbers

For each identity: `SHA-512` iterated 5,200 times over `"Nuven-Safety-v1" ‖ identity`, first
30 bytes, as six 5-digit groups. Both people see the same 60 digits (the two halves in a fixed
order). The QR code is `nuven-safety:` followed by the 60 digits; scanning or pasting the other
person's number marks the contact verified only if they match.

## Key transparency

The server keeps an append-only Merkle log (RFC 9162) of Nuven ID → account key bindings:

- Leaf: `SHA-256("Nuven-KT-Contact-v1" ‖ contactId) ‖ SHA-256("Nuven-KT-Leaf-v1" ‖ contactId ‖
  accountKey)`. Without the Nuven ID, a leaf reveals neither the ID nor the key, so the log
  doesn't link a rotated ID to the old one.
- Head: `"Nuven-KT-Head-v1\n" size "\n" root(hex) "\n" timestamp(ms)`, signed with Ed25519 by a
  log key pinned in the apps (`NNi3g/Ef6/3BT8urUMz5HJWaNolSQVm2Q8+ERUO5HHA=`).
- `GET /v1/transparency/head`, `GET /v1/transparency/consistency?first&second` (public);
  `GET /v1/transparency/lookup/:contactId` (record, leaf index, inclusion proof, head) and
  `GET /v1/transparency/me` (every entry for the caller's ID), for signed-in devices.

Apps:

1. Keep the last head they saw and accept a new one only with a valid consistency proof.
2. Accept a contact's account record only with a valid inclusion proof and the account key's
   signature; pin the account key per contact (a change is shown like a changed safety number).
3. Send only to devices the signed record lists. A device the server added on its own gets
   nothing.
4. Every 6 hours, check that every log entry for their own Nuven ID names their own account
   key, and warn the user if one doesn't.

Witness: a GitHub Actions job in this repository (`transparency/`) fetches the head every hour,
checks it is consistent with the last one it recorded, and commits it. Apps compare their own
view with `transparency/latest.json` (one history: the smaller head must be a prefix of the
larger). Showing two people two different logs would need GitHub's copy to agree with both.

Limits: contacts whose apps have no account key yet fall back to trust on first use.

## Storage on the device

- iPhone: Keychain items (this device only, after first unlock) and Data Protection files,
  both additionally sealed with AES-256-GCM under a key derived inside the Secure Enclave.
- Web: IndexedDB records sealed with AES-256-GCM under a non-extractable WebCrypto key.
- Windows: as web, with the key held in Windows DPAPI by the desktop app.
