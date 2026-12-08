/** Byte helpers shared by the protocol code (mirrors NuvenKit's Bytes.swift). */

export type Bytes = Uint8Array;

export class NuvenCryptoError extends Error {
  constructor(
    readonly code:
      | 'invalidKey'
      | 'invalidSignature'
      | 'invalidMessage'
      | 'decryptionFailed'
      | 'tooManySkippedMessages'
      | 'missingPreKey'
      | 'unknownSession'
      | 'postQuantumRequired',
  ) {
    super(code);
    this.name = 'NuvenCryptoError';
  }
}

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function equal(
  a: Bytes | null | undefined,
  b: Bytes | null | undefined,
): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function u32be(value: number): Bytes {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

export function readU32be(data: Bytes, offset: number): number {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(
    offset,
    false,
  );
}

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
export const fromUtf8 = (b: Bytes): string => new TextDecoder().decode(b);

/** Standard base64 with padding, as Swift's `base64EncodedString()` writes it. */
export function toBase64(data: Bytes): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < data.length; i += chunk) {
    binary += String.fromCharCode(...data.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromBase64(s: string): Bytes {
  const binary = atob(s);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function randomBytes(n: number): Bytes {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

export function zeros(n: number): Bytes {
  return new Uint8Array(n);
}
