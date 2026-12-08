# Symbolic models (ProVerif)

Symbolic (Dolev-Yao) models of the Nuven handshake and post-quantum ratchet, checked with
[ProVerif](https://bblanchet.gitlabpages.inria.fr/proverif/) 2.05. They were written by the Nuven
team; they are not a third-party proof and not an audit. See `../SPEC.md` for the protocol.

Run: `PROVERIF=/path/to/proverif sh run.sh` (output in `results.txt`).

| Model | Adversary | Property | Result |
|---|---|---|---|
| `pqxdh.pv` | Active, classic | Both first messages secret; Bob's key implies Alice made it for him | Proved |
| `pqxdh.pv` | Active, ML-KEM broken | Same | Proved (X25519 still protects) |
| `pqxdh-hndl.pv` | Records the handshake, later learns every X25519 private key | Messages secret | Proved (ML-KEM protects) |
| `pqxdh-hndl.pv` | Same, and ML-KEM broken | Messages secret | Attack found, as expected (sanity check) |
| `pq-ratchet.pv` | Knows the root key, breaks X25519 | Message after one KEM ratchet step secret | Proved (the session heals) |
| `pq-ratchet.pv` | Same, and ML-KEM broken | Same | Attack found, as expected (sanity check) |

## What the models do not cover

- Primitives are ideal: no side channels, no implementation bugs, no proof of the code itself.
- An attacker with a quantum computer *during* the handshake can impersonate a party, because
  identity keys and signatures are classical (same limit as Signal's PQXDH). Post-quantum
  protection is for confidentiality against recording now and decrypting later.
- Healing after a compromise needs one exchange the attacker doesn't tamper with, as for any
  ratchet.
- One-time prekeys, sealed sender, multiple devices, skipped messages and safety numbers are
  not modelled.
