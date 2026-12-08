#!/bin/sh
# Runs each model against the adversaries it is meant for and prints ProVerif's verdicts.
# "true" means ProVerif proved the property; "false" means it found an attack.
cd "$(dirname "$0")"
PV=${PROVERIF:-proverif}
cat nuven.pvl > /tmp/nuven-classic.pvl
cat nuven.pvl broken-kem.pvl > /tmp/nuven-brokenkem.pvl
cat nuven.pvl quantum-dh.pvl > /tmp/nuven-quantum.pvl
cat nuven.pvl quantum-dh.pvl broken-kem.pvl > /tmp/nuven-both.pvl
run() {
  echo "== $1 / $2 (expected: $3)"
  "$PV" -lib "/tmp/nuven-$2" "$1.pv" | grep -E '^RESULT' | sed 's/^/   /'
}
run pqxdh classic "all true"
run pqxdh brokenkem "all true: X25519 still protects"
run pqxdh-hndl classic "true: ML-KEM protects after X25519 falls"
run pqxdh-hndl brokenkem "false: sanity check, nothing left"
run pq-ratchet quantum "true: the KEM step heals"
run pq-ratchet both "false: sanity check"
