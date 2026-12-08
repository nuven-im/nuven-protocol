// Records which code engine.nuven.im serves: the SHA-256 of every script and stylesheet the
// app's pages load. Runs hourly in GitHub Actions. Any change to the served web app shows up
// in transparency/web/history.jsonl, so it can't be swapped quietly for everyone.
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const ORIGIN = 'https://engine.nuven.im';
const PAGES = ['/', '/tr', '/en'];
const dir = new URL('./web/', import.meta.url).pathname;
mkdirSync(dir, { recursive: true });

const assets = new Set();
for (const page of PAGES) {
  const res = await fetch(ORIGIN + page, { redirect: 'follow' });
  if (!res.ok) continue;
  const html = await res.text();
  for (const m of html.matchAll(/\/_next\/static\/[^"'\\\s)]+?\.(?:js|css)/g)) assets.add(m[0]);
}
if (assets.size === 0) throw new Error('no assets found');

const hashes = {};
for (const path of [...assets].sort()) {
  const res = await fetch(ORIGIN + path);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  hashes[path] = createHash('sha256').update(Buffer.from(await res.arrayBuffer())).digest('hex');
}
const digest = createHash('sha256').update(JSON.stringify(hashes)).digest('hex');
const latestFile = dir + 'latest.json';
const last = existsSync(latestFile) ? JSON.parse(readFileSync(latestFile, 'utf8')) : null;
if (last?.digest === digest) {
  console.log('unchanged', digest);
  process.exit(0);
}
const entry = { at: new Date().toISOString(), digest, assets: hashes };
writeFileSync(latestFile, JSON.stringify(entry, null, 2) + '\n');
appendFileSync(dir + 'history.jsonl', JSON.stringify({ at: entry.at, digest }) + '\n');
console.log('recorded', digest, Object.keys(hashes).length, 'files');
