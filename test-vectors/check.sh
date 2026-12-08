#!/bin/sh
# Cross-implementation check: each side opens the other's PQXDH envelope (and writes a new one).
set -e
cd "$(dirname "$0")/.."
V=$PWD/test-vectors
(cd typescript && NUVEN_FIXTURE_IN=$V/pqxdh-from-swift.json npx vitest run src/interop-fixture.test.ts)
(cd swift && NUVEN_FIXTURE_IN=$V/pqxdh-from-typescript.json swift test --filter opensWebEnvelope)
