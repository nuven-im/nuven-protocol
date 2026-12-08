import { sha512 } from '@noble/hashes/sha2.js';

import { type Bytes, concat, utf8 } from './bytes.js';
import { Identity, type IdentityPublicKey } from './identity.js';

function fingerprint(key: IdentityPublicKey): Bytes {
  const combined = Identity.combined(key);
  let hash = concat(utf8('Nuven-Safety-v1'), combined);
  for (let i = 0; i < 5200; i++) hash = sha512(concat(hash, combined));
  return hash.slice(0, 30);
}

function precedes(a: Bytes, b: Bytes): boolean {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return a.length < b.length;
}

function chunks(data: Bytes): string[] {
  const out: string[] = [];
  for (let i = 0; i < 30; i += 5) {
    let v = BigInt(0);
    for (let j = 0; j < 5; j++) v = (v << BigInt(8)) | BigInt(data[i + j]);
    out.push((v % BigInt(100000)).toString().padStart(5, '0'));
  }
  return out;
}

/** 60-digit safety number (12 groups of 5) both people see identically (SafetyNumber.swift). */
export function safetyNumber(
  a: IdentityPublicKey,
  b: IdentityPublicKey,
): string[] {
  const fa = fingerprint(a);
  const fb = fingerprint(b);
  const [first, second] = precedes(fa, fb) ? [fa, fb] : [fb, fa];
  return [...chunks(first), ...chunks(second)];
}
