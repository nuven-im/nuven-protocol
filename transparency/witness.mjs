// Key transparency witness: fetches the signed log head from the Nuven API, checks that the
// log only grew since the last witnessed head (RFC 9162 consistency proof), and records it.
// Apps compare their own view with transparency/latest.json, so the server can't show two
// different logs to two people. Runs hourly in GitHub Actions; no dependencies.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';

const API = 'https://api.nuven.im/v1/transparency';
const LOG_KEY = 'NNi3g/Ef6/3BT8urUMz5HJWaNolSQVm2Q8+ERUO5HHA=';
const dir = new URL('.', import.meta.url).pathname;

const sha = (...p) => createHash('sha256').update(Buffer.concat(p)).digest();
const node = (l, r) => sha(Buffer.from([1]), l, r);

function verifyHead(h) {
  const root = Buffer.from(h.root, 'base64');
  const msg = Buffer.from(`Nuven-KT-Head-v1\n${h.size}\n${root.toString('hex')}\n${h.timestamp}`);
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(LOG_KEY, 'base64').toString('base64url') }, format: 'jwk' });
  if (!verify(null, msg, key, Buffer.from(h.signature, 'base64'))) throw new Error('bad head signature');
  return root;
}

function verifyConsistency(first, second, firstRoot, secondRoot, proof) {
  if (first === second) return proof.length === 0 && firstRoot.equals(secondRoot);
  if (first === 0 || first > second || proof.length === 0) return false;
  const path = (first & (first - 1)) === 0 ? [firstRoot, ...proof] : proof;
  let fn = first - 1, sn = second - 1;
  while (fn % 2 === 1) { fn >>= 1; sn >>= 1; }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = node(c, fr); sr = node(c, sr);
      while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else sr = node(sr, c);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && fr.equals(firstRoot) && sr.equals(secondRoot);
}

const get = async (path) => {
  const res = await fetch(API + path);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return (await res.json()).data;
};

const head = await get('/head');
const root = verifyHead(head);
const latestFile = dir + 'latest.json';
const last = existsSync(latestFile) ? JSON.parse(readFileSync(latestFile, 'utf8')) : null;
if (last) {
  const lastRoot = verifyHead(last);
  if (head.size < last.size) throw new Error(`log shrank: ${last.size} → ${head.size}`);
  if (head.size === last.size) {
    if (!root.equals(lastRoot)) throw new Error('log rewritten: same size, different root');
    console.log('unchanged at', head.size);
    process.exit(0);
  }
  if (last.size > 0) {
    const { proof } = await get(`/consistency?first=${last.size}&second=${head.size}`);
    if (!verifyConsistency(last.size, head.size, lastRoot, root, proof.map((p) => Buffer.from(p, 'base64'))))
      throw new Error(`log rewritten between ${last.size} and ${head.size}`);
  }
}
const { publicKey, ...signed } = head;
writeFileSync(latestFile, JSON.stringify(signed, null, 2) + '\n');
appendFileSync(dir + 'heads.jsonl', JSON.stringify(signed) + '\n');
console.log('witnessed', head.size);
