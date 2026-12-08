# Nuven Protocol

The end-to-end encryption protocol of [Nuven](https://www.nuven.im), a messenger that works
without a phone number or email. This repository holds the specification, the two
implementations the apps run, cross-implementation test vectors and symbolic models of the
protocol in ProVerif.

| | |
|---|---|
| Handshake | Hybrid X25519 + ML-KEM-1024 (PQXDH-style), falling back to X3DH for devices without ML-KEM |
| Messages | Double Ratchet with a post-quantum (ML-KEM-1024) ratchet step |
| Metadata | Sealed sender: the server sees only the recipient device |
| Verification | 60-digit safety numbers, comparable by QR code |
| Primitives | X25519, Ed25519, ML-KEM-1024, HKDF/HMAC-SHA-256, AES-256-GCM |

Status: in production in the Nuven apps. **Not yet independently audited.** The ProVerif models
were written by the Nuven team; they are a symbolic analysis, not a proof of this code.

## Layout

| Path | What it is |
|---|---|
| [`spec/SPEC.md`](spec/SPEC.md) | The protocol, byte for byte |
| [`typescript/`](typescript) | `@nuven/protocol`, used by the web and Windows apps (on the audited [noble](https://paulmillr.com/noble/) libraries) |
| [`swift/`](swift) | `NuvenProtocol`, used by the iPhone app (on CryptoKit; ML-KEM needs iOS 26 or later) |
| [`test-vectors/`](test-vectors) | Envelopes each implementation made for the other to open (test keys only) |
| [`proverif/`](proverif) | Symbolic models and their results |

## Run the checks

```sh
cd typescript && npm install && npm test        # TypeScript tests
cd swift && swift test                          # Swift tests (macOS 26+ for ML-KEM)
./test-vectors/check.sh                         # each implementation opens the other's envelope
PROVERIF=/path/to/proverif sh proverif/run.sh   # ProVerif 2.05
```

## What the models show

Against the adversaries described in [`proverif/README.md`](proverif/README.md):

- The handshake keeps messages secret and authenticates the initiator against a classic active
  attacker, and still does if ML-KEM is broken.
- Messages stay secret if the attacker records the handshake and later learns every X25519
  private key ("harvest now, decrypt later").
- After an attacker learns the root key and can break X25519, one post-quantum ratchet step
  makes new messages secret again.
- Sanity checks: with both X25519 and ML-KEM broken, ProVerif finds the attacks.

Known limit: an attacker with a quantum computer *during* a handshake can impersonate a party,
since identity keys and signatures are classical (as in Signal's PQXDH).

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE).
