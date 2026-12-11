import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createDecipheriv, createECDH, hkdfSync } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { parseDuration } from '../bin/fuse.js';
import { makeSampleEpub } from '../examples/make-sample.js';
import { buildLoanEpub, inspectEpub, openResource, readLoanEpub, resourceKey, resourcePath, seal, unseal } from '../lib/epub.js';
import { openapi } from '../lib/openapi.js';
import { createServer, RateGate } from '../lib/server.js';
import { CopiesOutError, ReservedError, Vault } from '../lib/vault.js';
import { listEntries, readEntry } from '../lib/zip.js';
import { findMarks, markCode, markOf, markXhtml, stripMarks } from '../lib/watermark.js';
import { writeZip } from '../lib/zipwrite.js';

// Tests must not pick up a vault secret from the developer's shell.
delete process.env.FUSE_VAULT_SECRET;
delete process.env.FUSE_VAULT_SECRET_FILE;
delete process.env.FUSE_DATA;
delete process.env.FUSE_ADMIN_TOKEN;
delete process.env.FUSE_ADMIN_TOKEN_FILE;

const CLI = fileURLToPath(new URL('../bin/fuse.js', import.meta.url));
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'fuse-test-'));
const inflate = async (b) => new Uint8Array(inflateRawSync(b));

// A stand-in for the reader's one-time ECDH key pair.
const READER = createECDH('prime256v1');
READER.generateKeys();
const BODY = JSON.stringify({ pub: READER.getPublicKey('base64') });

// Unwraps resource key n from an /open or /keys response, as the reader does.
function unwrap(res, loanId, n = 0) {
  const shared = READER.computeSecret(Buffer.from(res.epk, 'base64'));
  const wrapKey = Buffer.from(hkdfSync('sha256', shared, Buffer.from(loanId, 'hex'), 'fuse:v2:wrap', 32));
  const w = Buffer.from(res.keys[n], 'base64');
  const d = createDecipheriv('aes-256-gcm', wrapKey, w.subarray(0, 12));
  d.setAAD(Buffer.from(`fuse:v2:wrap:${loanId}:${n}`));
  d.setAuthTag(w.subarray(w.length - 16));
  return Buffer.concat([d.update(w.subarray(12, w.length - 16)), d.final()]);
}

function fakeClock(start = 1_800_000_000_000) {
  const c = { t: start, now: () => c.t };
  return c;
}

test('zip round trip, with mimetype stored first at offset 38', async () => {
  const zip = writeZip([
    { name: 'mimetype', data: 'application/epub+zip', store: true },
    { name: 'a/b.txt', data: 'hello '.repeat(100) },
    { name: 'ü.txt', data: 'utf8 name' },
  ]);
  assert.equal(zip.subarray(30, 38).toString(), 'mimetype');
  assert.equal(zip.subarray(38, 58).toString(), 'application/epub+zip');
  const entries = listEntries(zip);
  assert.deepEqual([...entries.keys()], ['mimetype', 'a/b.txt', 'ü.txt']);
  assert.equal(Buffer.from(await readEntry(zip, entries.get('a/b.txt'), inflate)).toString(), 'hello '.repeat(100));
  assert.equal(Buffer.from(await readEntry(zip, entries.get('ü.txt'), inflate)).toString(), 'utf8 name');
});

test('system unzip accepts our archives', () => {
  const dir = tmp();
  const f = path.join(dir, 's.epub');
  fs.writeFileSync(f, makeSampleEpub());
  const out = execFileSync('unzip', ['-t', f]).toString();
  assert.match(out, /No errors detected/);
});

test('seal and unseal; wrong loan id fails authentication', () => {
  const key = Buffer.alloc(32, 7);
  const sealed = seal(Buffer.from('secret book'), key, 'a'.repeat(32));
  assert.equal(unseal(sealed, key, 'a'.repeat(32)).toString(), 'secret book');
  assert.throws(() => unseal(sealed, key, 'b'.repeat(32)));
  assert.throws(() => unseal(sealed, Buffer.alloc(32, 8), 'a'.repeat(32)));
});

test('inspectEpub reads the title and refuses DRM and loan files', async () => {
  const info = await inspectEpub(makeSampleEpub());
  assert.equal(info.title, 'This Message Will Burn & Other Errands');
  assert.deepEqual(info.chapters, ['OEBPS/text/ch1.xhtml', 'OEBPS/text/ch2.xhtml', 'OEBPS/text/ch3.xhtml']);
  assert.equal(info.files.size, 8);
  assert.ok(!info.files.has('mimetype'));

  const drm = writeZip([
    { name: 'mimetype', data: 'application/epub+zip', store: true },
    { name: 'META-INF/rights.xml', data: '<rights/>' },
  ]);
  await assert.rejects(inspectEpub(drm), /already carries DRM/);

  const enc = writeZip([
    { name: 'mimetype', data: 'application/epub+zip', store: true },
    { name: 'META-INF/encryption.xml', data: '<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>' },
  ]);
  await assert.rejects(inspectEpub(enc), /already encrypted/);

  const loanFile = buildLoanEpub({ loanId: 'c'.repeat(32), server: 'http://localhost:8080', title: 'T', master: Buffer.alloc(32), chapters: info.chapters, files: info.files, termsText: 'x' });
  await assert.rejects(inspectEpub(loanFile), /already a Fuse loan/);
  await assert.rejects(inspectEpub(Buffer.from('not a zip')), /Not an EPUB/);
});

test('parseDuration', () => {
  assert.equal(parseDuration('30s'), 30_000);
  assert.equal(parseDuration('1d12h'), 36 * 3600_000);
  assert.equal(parseDuration('2w'), 14 * 86400_000);
  assert.throws(() => parseDuration('soon'), /Can't read/);
  assert.throws(() => parseDuration('14'), /Can't read/);
});

test('vault: loan from lend time burns its key at expiry', () => {
  const dir = tmp();
  const c = fakeClock();
  const v = new Vault(dir, { now: c.now });
  const { rec, key } = v.create({ title: 'B', durationMs: 60_000 });
  const keyFile = path.join(dir, 'keys', `${rec.id}.key`);
  assert.deepEqual(fs.readFileSync(keyFile), key);

  c.t += 59_999;
  assert.ok(v.open(rec.id).key, 'still readable one ms before expiry');

  c.t += 1;
  const after = v.open(rec.id);
  assert.equal(after.key, null);
  assert.equal(after.rec.reason, 'expired');
  assert.equal(after.rec.burnedAt, rec.expiresAt);
  assert.equal(fs.existsSync(keyFile), false, 'key file is gone');
});

test('vault: --from-open loans start the clock on first open only', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  const { rec } = v.create({ title: 'B', durationMs: 10_000, startsOn: 'open' });
  assert.equal(rec.expiresAt, null);

  c.t += 86400_000; // a day on the shelf does not count
  const first = v.open(rec.id);
  assert.equal(first.rec.expiresAt, c.t + 10_000);

  c.t += 5_000;
  assert.equal(v.open(rec.id).rec.expiresAt, first.rec.expiresAt, 'reopening does not reset the clock');

  c.t += 5_000;
  assert.equal(v.open(rec.id).key, null);
});

test('vault: sweep burns expired loans; revoke and missing keys burn too', () => {
  const dir = tmp();
  const c = fakeClock();
  const v = new Vault(dir, { now: c.now });
  const a = v.create({ title: 'A', durationMs: 1000 }).rec;
  const b = v.create({ title: 'B', durationMs: 100_000 }).rec;
  const d = v.create({ title: 'D', durationMs: 100_000 }).rec;
  c.t += 1000;
  assert.deepEqual(v.sweep().map((r) => r.id), [a.id]);
  v.burn(b.id, 'revoked');
  assert.equal(v.open(b.id).rec.reason, 'revoked');
  fs.unlinkSync(path.join(dir, 'keys', `${d.id}.key`));
  assert.equal(v.open(d.id).key, null);
  assert.equal(v.get('nope'), null);
  assert.equal(v.get('../../etc/passwd'), null);
});

test('CLI lend writes a loan EPUB that decrypts to the original only with the vault key', async () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  const original = makeSampleEpub();
  fs.writeFileSync(book, original);
  const data = path.join(dir, 'vault');
  const out = path.join(dir, 'loan.epub');
  const log = execFileSync('node', [CLI, 'lend', book, '--for', '2h', '--data', data, '--out', out]).toString();
  assert.match(log, /Lent "This Message Will Burn & Other Errands" for 2 hours/);

  const loanBytes = fs.readFileSync(out);
  assert.equal(loanBytes.subarray(30, 58).toString(), 'mimetypeapplication/epub+zip');
  assert.ok(!loanBytes.includes(Buffer.from('candle')), 'book text is not in the loan file');
  assert.ok(!loanBytes.includes(Buffer.from('ch1.xhtml')), 'nor are its file names');

  const { meta, get } = await readLoanEpub(loanBytes);
  assert.equal(meta.version, 2);
  assert.equal(meta.server, 'http://localhost:8080');
  const master = fs.readFileSync(path.join(data, 'keys', `${meta.loan}.key`));
  const index = JSON.parse(openResource(await get(meta.index), master, meta.loan, 0).toString());
  const { files, chapters } = await inspectEpub(original);
  assert.equal(index.files.length, files.size);
  assert.deepEqual(index.files.slice(0, 3).map(([p]) => p), chapters, 'chapters come first, in reading order');
  for (const [p, n, z] of index.files) {
    const opened = openResource(await get(resourcePath(n)), master, meta.loan, n, z);
    if (/\.xhtml$/.test(p)) {
      assert.notDeepEqual(opened, files.get(p), `${p} is watermarked`);
      assert.equal(stripMarks(opened.toString()), files.get(p).toString(), `${p} is otherwise untouched`);
      assert.ok(findMarks(opened.toString()).found.has(markOf(meta.loan)) || opened.length < 600, p);
    } else {
      assert.deepEqual(opened, files.get(p), p);
    }
  }
  // One resource's key opens nothing else.
  const k1 = resourceKey(master, meta.loan, 1);
  const second = await get(resourcePath(2));
  assert.throws(() => unseal(second, k1, `fuse:v2:${meta.loan}:2`));
  const rec = JSON.parse(fs.readFileSync(path.join(data, 'loans', `${meta.loan}.json`), 'utf8'));
  assert.equal(rec.chapterCount, 3);
  assert.equal(rec.resourceCount, 8);

  const listed = execFileSync('node', [CLI, 'list', '--data', data]).toString();
  assert.match(listed, new RegExp(`${meta.loan}\\s+active`));
  execFileSync('node', [CLI, 'revoke', meta.loan, '--data', data]);
  assert.match(execFileSync('node', [CLI, 'list', '--data', data]).toString(), /burned.*revoked/);
});

test('CLI refuses plain http for a non-local server', () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  fs.writeFileSync(book, makeSampleEpub());
  assert.throws(
    () => execFileSync('node', [CLI, 'lend', book, '--for', '1h', '--data', dir, '--server', 'http://library.example'], { stdio: 'pipe' }),
    (e) => /must use https/.test(e.stderr.toString()),
  );
});

test('HTTP: status, open, expiry, return', async (t) => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  const server = createServer(v, { sweepEveryMs: 10 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, type = 'application/json') => fetch(base + p, { method: 'POST', headers: { 'Content-Type': type }, body: BODY });

  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal((await fetch(`${base}/zip.js`)).status, 200);

  const { rec, key } = v.create({ title: 'Book', durationMs: 60_000, startsOn: 'open' });
  let s = await (await fetch(`${base}/api/loans/${rec.id}`)).json();
  assert.equal(s.state, 'waiting');
  assert.equal(s.key, undefined, 'status never carries the key');

  assert.equal((await post(`/api/loans/${rec.id}/open`, 'text/plain')).status, 405, 'form-style posts are refused');

  const opened = await (await post(`/api/loans/${rec.id}/open`)).json();
  assert.equal(opened.state, 'active');
  assert.equal(opened.key, undefined, 'the raw key is never sent');
  assert.deepEqual(unwrap(opened, rec.id), resourceKey(key, rec.id, 0), 'open yields only the index key');
  assert.deepEqual(Object.keys(opened.keys), ['0']);
  assert.equal(opened.expiresAt, c.t + 60_000);

  c.t += 60_000;
  await new Promise((r) => setTimeout(r, 50)); // let the sweeper run
  const gone = await post(`/api/loans/${rec.id}/open`);
  assert.equal(gone.status, 410);
  s = await gone.json();
  assert.equal(s.state, 'burned');
  assert.equal(s.key, undefined);

  const other = v.create({ title: 'Other', durationMs: 60_000 }).rec;
  const returned = await (await post(`/api/loans/${other.id}/return`)).json();
  assert.equal(returned.reason, 'returned');
  assert.equal((await post(`/api/loans/${other.id}/open`)).status, 410);

  assert.equal((await fetch(`${base}/api/loans/${'f'.repeat(32)}`)).status, 404);
  assert.equal((await fetch(`${base}/api/loans/../keys`)).status, 404);
});

test('vault: loan binds to the first device; release lets a new one claim it', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  const { rec } = v.create({ title: 'B', durationMs: 60_000, startsOn: 'open' });

  const first = v.open(rec.id);
  assert.ok(first.key);
  assert.match(first.token, /^[a-f0-9]{64}$/);
  assert.ok(v.isBound(rec.id));

  const stranger = v.open(rec.id, 'f'.repeat(64));
  assert.equal(stranger.key, null);
  assert.equal(stranger.denied, true);
  assert.equal(v.open(rec.id).denied, true, 'no token is denied too');

  const again = v.open(rec.id, first.token);
  assert.ok(again.key);
  assert.equal(again.token, null, 'no new token for the bound device');

  v.release(rec.id);
  const moved = v.open(rec.id, 'f'.repeat(64));
  assert.ok(moved.key, 'any browser may claim a released loan');
  assert.equal(v.open(rec.id, first.token).denied, true, 'old device lost it');
  assert.equal(moved.rec.expiresAt, first.rec.expiresAt, 'release does not reset the clock');
});

test('vault: a denied open never starts the clock, and burning clears the binding', () => {
  const c = fakeClock();
  const dir = tmp();
  const v = new Vault(dir, { now: c.now });
  const { rec } = v.create({ title: 'B', durationMs: 60_000, startsOn: 'open' });
  fs.writeFileSync(path.join(dir, 'keys', `${rec.id}.device`), Buffer.alloc(32)); // someone else's claim
  assert.equal(v.open(rec.id, 'x').denied, true);
  assert.equal(v.get(rec.id).expiresAt, null);
  v.burn(rec.id, 'revoked');
  assert.equal(fs.existsSync(path.join(dir, 'keys', `${rec.id}.device`)), false);
});

test('HTTP: device cookie binds the loan to one browser', async (t) => {
  const v = new Vault(tmp());
  const server = createServer(v);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const { rec } = v.create({ title: 'Book', durationMs: 3600_000 });
  const api = `${base}/api/loans/${rec.id}`;
  const post = (p, cookie) => fetch(api + p, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
    body: BODY,
  });

  assert.equal((await (await fetch(api)).json()).device, 'none');

  const first = await post('/open');
  assert.equal(first.status, 200);
  const setCookie = first.headers.get('set-cookie');
  assert.match(setCookie, new RegExp(`^fuse_${rec.id}=[a-f0-9]{64}; Path=/api/loans/${rec.id}; Max-Age=\\d+; HttpOnly; SameSite=Strict$`));
  const cookie = setCookie.split(';')[0];

  assert.equal((await (await fetch(api, { headers: { Cookie: cookie } })).json()).device, 'this');
  assert.equal((await (await fetch(api)).json()).device, 'other');

  const again = await post('/open', cookie);
  assert.equal(again.status, 200);
  assert.equal(again.headers.get('set-cookie'), null);

  const stranger = await post('/open');
  assert.equal(stranger.status, 403);
  const body = await stranger.json();
  assert.equal(body.key, undefined);
  assert.equal(body.device, 'other');

  assert.equal((await post('/return')).status, 403, 'a stranger cannot burn your loan');
  assert.equal((await post('/open', `fuse_${rec.id}=${'0'.repeat(64)}`)).status, 403, 'forged token');

  const returned = await post('/return', cookie);
  assert.equal(returned.status, 200);
  assert.equal((await returned.json()).reason, 'returned');
});

test('HTTP: cookie is Secure when served on a real host name', async (t) => {
  const v = new Vault(tmp());
  const server = createServer(v);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const { rec } = v.create({ title: 'Book', durationMs: 3600_000 });
  const res = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port: server.address().port, method: 'POST', path: `/api/loans/${rec.id}/open`,
      headers: { Host: 'books.example.org', 'Content-Type': 'application/json' },
    }, resolve);
    req.on('error', reject);
    req.end(BODY);
  });
  res.resume();
  assert.match(res.headers['set-cookie'][0], /; Secure$/);
});

test('CLI release frees a bound loan', () => {
  const dir = tmp();
  const v = new Vault(dir);
  const { rec } = v.create({ title: 'Book', durationMs: 3600_000 });
  v.open(rec.id);
  assert.match(execFileSync('node', [CLI, 'list', '--data', dir]).toString(), /bound to a browser/);
  assert.match(execFileSync('node', [CLI, 'release', rec.id, '--data', dir]).toString(), /Released "Book"/);
  assert.equal(v.isBound(rec.id), false);
});

test('vault: time never runs backwards, even across restarts', () => {
  const dir = tmp();
  const c = fakeClock();
  const v = new Vault(dir, { now: c.now });
  const { rec } = v.create({ title: 'B', durationMs: 60_000 });
  c.t += 30_000;
  v.sweep(); // persists the clock
  c.t -= 3600_000; // someone winds the system clock back an hour
  assert.equal(v.now(), rec.createdAt + 30_000, 'time is frozen, not rewound');

  const restarted = new Vault(dir, { now: c.now });
  assert.equal(restarted.now(), rec.createdAt + 30_000, 'a restart does not forget');
  assert.equal(restarted.get(rec.id).expiresAt, rec.expiresAt);

  c.t += 3600_000 + 30_000; // real time catches up to the expiry
  assert.equal(restarted.open(rec.id).key, null);
});

test('vault: audit log records the life of a loan', () => {
  const v = new Vault(tmp());
  const { rec } = v.create({ title: 'B', durationMs: 60_000 });
  const { token } = v.open(rec.id, null, { ip: '10.0.0.1' });
  v.open(rec.id, 'wrong', { ip: '10.0.0.2' });
  v.open(rec.id, token, { ip: '10.0.0.1' });
  v.burn(rec.id, 'revoked');
  v.burn(rec.id, 'revoked'); // second burn logs nothing
  const log = v.readAudit(rec.id);
  assert.deepEqual(log.map((e) => e.event), ['lent', 'bound', 'opened', 'denied', 'opened', 'burned']);
  assert.equal(log[3].ip, '10.0.0.2');
  assert.ok(!JSON.stringify(log).includes(token), 'device tokens are never logged');
});

test('HTTP: a bad or missing public key is refused before the loan is touched', async (t) => {
  const v = new Vault(tmp());
  const server = createServer(v);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const { rec } = v.create({ title: 'Book', durationMs: 60_000, startsOn: 'open' });
  const url = `http://127.0.0.1:${server.address().port}/api/loans/${rec.id}/open`;
  const post = (body) => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });

  assert.equal((await post('{}')).status, 400);
  assert.equal((await post(JSON.stringify({ pub: Buffer.alloc(65, 4).toString('base64') }))).status, 400, 'point not on the curve');
  assert.equal((await post('not json')).status, 400);
  assert.equal((await post(JSON.stringify({ pub: 'A'.repeat(5000) }))).status, 413);
  assert.equal(v.isBound(rec.id), false, 'not bound');
  assert.equal(v.get(rec.id).expiresAt, null, 'clock not started');
});

test('HTTP: cross-site requests are refused', async (t) => {
  const v = new Vault(tmp());
  const server = createServer(v);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const { rec } = v.create({ title: 'Book', durationMs: 60_000 });
  const host = `127.0.0.1:${server.address().port}`;
  const post = (headers) => fetch(`http://${host}/api/loans/${rec.id}/open`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: BODY,
  });

  assert.equal((await post({ Origin: 'https://evil.example' })).status, 403);
  assert.equal((await post({ 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.equal((await post({ 'Sec-Fetch-Site': 'same-site' })).status, 403);
  assert.equal(v.isBound(rec.id), false);
  assert.equal((await post({ Origin: `http://${host}`, 'Sec-Fetch-Site': 'same-origin' })).status, 200);
});

test('HTTP: --origin pins the allowed origin, forces Secure cookies and HSTS', async (t) => {
  const v = new Vault(tmp());
  const server = createServer(v, { origin: 'https://books.example.org' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const { rec } = v.create({ title: 'Book', durationMs: 60_000 });
  const url = `http://127.0.0.1:${server.address().port}/api/loans/${rec.id}/open`;
  const post = (headers) => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: BODY });

  assert.equal((await post({ Origin: `http://127.0.0.1:${server.address().port}` })).status, 403, 'proxy-internal host is not the public origin');
  const ok = await post({ Origin: 'https://books.example.org', 'X-Forwarded-For': '203.0.113.9, 10.0.0.1' });
  assert.equal(ok.status, 200);
  assert.match(ok.headers.get('set-cookie'), /; Secure$/);
  assert.equal(ok.headers.get('strict-transport-security'), 'max-age=31536000');
  assert.equal(v.readAudit(rec.id).find((e) => e.event === 'bound').ip, '203.0.113.9');
});

test('vault secret: key files are encrypted and need the right secret', () => {
  const dir = tmp();
  const secret = 'correct horse battery staple';
  const v = new Vault(dir, { secret });
  assert.equal(v.encrypted, true);
  const { rec, key } = v.create({ title: 'B', durationMs: 60_000 });
  const onDisk = fs.readFileSync(path.join(dir, 'keys', `${rec.id}.key`));
  assert.equal(onDisk.length, 60);
  assert.ok(!onDisk.includes(key), 'the raw key is not on disk');
  assert.ok(!fs.readFileSync(path.join(dir, 'vault.json'), 'utf8').includes(secret));

  assert.deepEqual(new Vault(dir, { secret }).open(rec.id).key, key);
  assert.throws(() => new Vault(dir, { secret: 'a different secret, also long' }), /does not match/);
  assert.throws(() => new Vault(dir), /vault is encrypted/);
  assert.throws(() => new Vault(tmp(), { secret: 'short' }), /at least 16/);
});

test('vault secret: a key file moved to another loan does not open', () => {
  const dir = tmp();
  const v = new Vault(dir, { secret: 'correct horse battery staple' });
  const a = v.create({ title: 'A', durationMs: 60_000 }).rec;
  const b = v.create({ title: 'B', durationMs: 60_000 }).rec;
  fs.copyFileSync(path.join(dir, 'keys', `${a.id}.key`), path.join(dir, 'keys', `${b.id}.key`));
  assert.throws(() => v.open(b.id));
});

test('vault secret: first run with a secret encrypts existing keys; burn still destroys', () => {
  const dir = tmp();
  const plain = new Vault(dir);
  const one = plain.create({ title: 'A', durationMs: 60_000 });
  const two = plain.create({ title: 'B', durationMs: 60_000 });

  const v = new Vault(dir, { secret: 'correct horse battery staple' });
  assert.equal(v.migrated, 2);
  assert.equal(fs.readFileSync(path.join(dir, 'keys', `${one.rec.id}.key`)).length, 60);
  assert.deepEqual(v.open(one.rec.id).key, one.key);
  assert.equal(new Vault(dir, { secret: 'correct horse battery staple' }).migrated, 0);

  v.burn(two.rec.id, 'revoked');
  assert.equal(fs.existsSync(path.join(dir, 'keys', `${two.rec.id}.key`)), false);
  assert.equal(v.open(two.rec.id).key, null);
});

test('CLI reads the vault secret from the environment or a file', () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  fs.writeFileSync(book, makeSampleEpub());
  const data = path.join(dir, 'vault');
  const secretFile = path.join(dir, 'secret.txt');
  fs.writeFileSync(secretFile, 'correct horse battery staple\n');
  const run = (args, env) => execFileSync('node', [CLI, ...args, '--data', data], { env: { ...process.env, FUSE_VAULT_SECRET: '', FUSE_VAULT_SECRET_FILE: '', ...env }, stdio: 'pipe' }).toString();

  run(['lend', book, '--for', '1h', '--out', path.join(dir, 'loan.epub')], { FUSE_VAULT_SECRET: 'correct horse battery staple' });
  assert.match(run(['list'], { FUSE_VAULT_SECRET_FILE: secretFile }), /active/);
  assert.throws(() => run(['list'], {}), (e) => /vault is encrypted/.test(e.stderr.toString()));
  assert.throws(() => run(['list'], { FUSE_VAULT_SECRET: 'the wrong secret entirely' }), (e) => /does not match/.test(e.stderr.toString()));
});

test('RateGate: chapters unlock at a reading pace; repeats are free', () => {
  const c = fakeClock();
  const gate = new RateGate({ now: c.now, chapterBurst: 3, chapterEveryMs: 10_000 });
  const CH = 10; // chapters are resources 1..10

  assert.equal(gate.take('a', [1, 2, 3], CH), 0, 'burst');
  assert.equal(gate.take('a', [4], CH), 10_000, 'bucket empty: wait one interval');
  assert.equal(gate.take('a', [1, 2, 3], CH), 0, 'already granted: free');
  assert.equal(gate.take('a', [11, 12, 13, 14, 15], CH), 0, 'styles and images use their own budget');
  assert.equal(gate.take('b', [1], CH), 0, 'another loan has its own budget');

  c.t += 4_000;
  assert.equal(gate.take('a', [4], CH), 6_000);
  c.t += 6_000;
  assert.equal(gate.take('a', [4], CH), 0);
  assert.equal(gate.take('a', [5, 6], CH), 20_000, 'all or nothing');
  c.t += 3600_000;
  assert.equal(gate.take('a', [5, 6, 7, 8], CH), 0, 'a request above the burst passes on a full bucket');
  assert.equal(gate.take('a', [9], CH), 10_000, 'and leaves it empty');
});

test('HTTP: chapter keys go only to the holding browser, one resource at a time, rate-limited', async (t) => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  const server = createServer(v, { chapterBurst: 2, chapterEveryMs: 10_000 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const { rec, key } = v.create({ title: 'Book', durationMs: 3600_000, chapterCount: 5, resourceCount: 9 });
  const api = `http://127.0.0.1:${server.address().port}/api/loans/${rec.id}`;
  const post = (p, body, cookie) => fetch(api + p, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
    body: JSON.stringify({ pub: READER.getPublicKey('base64'), ...body }),
  });

  assert.equal((await post('/keys', { items: [1] })).status, 403, 'not opened yet: nobody holds it');
  const cookie = (await post('/open')).headers.get('set-cookie').split(';')[0];
  assert.equal((await post('/keys', { items: [1] })).status, 403, 'no cookie');

  const got = await post('/keys', { items: [1, 6] }, cookie);
  assert.equal(got.status, 200);
  const body = await got.json();
  assert.deepEqual(unwrap(body, rec.id, 1), resourceKey(key, rec.id, 1));
  assert.deepEqual(unwrap(body, rec.id, 6), resourceKey(key, rec.id, 6));
  assert.notDeepEqual(unwrap(body, rec.id, 1), unwrap(body, rec.id, 6));

  for (const items of [undefined, [], [0], [1.5], ['1'], [10], Array(65).fill(1)]) {
    assert.equal((await post('/keys', { items }, cookie)).status, 400, JSON.stringify(items));
  }

  assert.equal((await post('/keys', { items: [2] }, cookie)).status, 200, 'second chapter of the burst');
  const slow = await post('/keys', { items: [3] }, cookie);
  assert.equal(slow.status, 429);
  assert.equal(slow.headers.get('retry-after'), '10');
  const slowBody = await slow.json();
  assert.equal(slowBody.retryAfterMs, 10_000);
  assert.equal(slowBody.keys, undefined);
  assert.equal((await post('/keys', { items: [1, 2] }, cookie)).status, 200, 'chapters already read stay open');
  assert.equal((await post('/keys', { items: [7, 8, 9] }, cookie)).status, 200, 'other files are not held back');
  await post('/keys', { items: [3] }, cookie);
  assert.equal(v.readAudit(rec.id).filter((e) => e.event === 'throttled').length, 1, 'logged once per minute, not per request');

  c.t += 10_000;
  assert.equal((await post('/keys', { items: [3] }, cookie)).status, 200);

  v.burn(rec.id, 'revoked');
  const gone = await post('/keys', { items: [1] }, cookie);
  assert.equal(gone.status, 410);
  assert.equal((await gone.json()).keys, undefined);
});

const PROSE = Array.from({ length: 260 }, (_, i) => `word${i}`).join(' ');
const DOC = `<?xml version="1.0"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head><title>A title here</title><style>p { color: red }</style></head>
<body><h1>Chapter one</h1><p>${PROSE}</p>
<pre>keep   these spaces\n  exactly</pre><p>She said <code>rm -rf a b</code> and <img alt="a > b c" src="x.png"/> left.</p><!-- a b c --></body></html>`;
const LOAN = '4d818b13a0c2e977' + '0'.repeat(16);

test('watermark: invisible, leaves markup and code alone, and removable only on purpose', () => {
  const marked = markXhtml(DOC, LOAN);
  assert.notEqual(marked, DOC);
  assert.equal(stripMarks(marked), DOC, 'only zero-width characters and the notice were added');
  assert.ok(marked.includes('<title>A title here</title>'), 'head untouched');
  assert.ok(marked.includes('<pre>keep   these spaces\n  exactly</pre>'), 'pre untouched');
  assert.ok(marked.includes('<code>rm -rf a b</code>'), 'code untouched');
  assert.ok(marked.includes('<img alt="a > b c" src="x.png"/>'), 'attributes untouched');
  assert.ok(marked.includes('<!-- a b c -->'), 'comments untouched');
  assert.match(marked, /<p class="fuse-loan-notice"[^>]*>Library loan 4D818-B13A0\. [^<]*<\/p><\/body>/);
  assert.ok(!markXhtml(DOC, LOAN, { notice: false }).includes('Library loan'));
  assert.equal(markCode(LOAN), '4D818-B13A0');
});

test('watermark: read back from a whole chapter, a pasted passage, and reflowed text', () => {
  const marked = markXhtml(DOC, LOAN, { notice: false });
  const whole = findMarks(marked);
  assert.deepEqual([...whole.found.keys()], ['4d818b13a0']);
  assert.ok(whole.found.get('4d818b13a0').hidden >= 5);
  assert.equal(whole.damaged, 0);

  // Copy-paste from the middle: tags gone, starting and ending mid-frame.
  const text = marked.replace(/<[^>]+>/g, ' ');
  const words = text.slice(text.indexOf('word100')).split(' ');
  for (const start of [0, 7, 23, 48]) {
    const passage = words.slice(start, start + 50).join(' ');
    assert.ok(findMarks(passage).found.has('4d818b13a0'), `50 words from offset ${start}`);
  }
  assert.equal(findMarks(words.slice(0, 30).join(' ')).found.size, 0, '30 words is too short to say');

  const reflowed = words.slice(0, 120).join(' ').replace(/ /g, '\n');
  assert.ok(findMarks(reflowed).found.has('4d818b13a0'), 'line breaks instead of spaces');
});

test('watermark: two loans of one book differ; edits are reported, not misread', () => {
  const other = 'aaaaaaaaaa' + '1'.repeat(22);
  const a = markXhtml(DOC, LOAN, { notice: false });
  const b = markXhtml(DOC, other, { notice: false });
  assert.notEqual(a, b);
  assert.deepEqual([...findMarks(b).found.keys()], ['aaaaaaaaaa']);

  // Flip marks all through the text: no frame survives, and none decodes to a wrong loan.
  let n = 0;
  const vandalized = a.replace(/[​‌]/g, (ch) => (n++ % 7 === 3 ? (ch === '​' ? '‌' : '​') : ch));
  const r = findMarks(vandalized);
  assert.ok(r.damaged > 0);
  for (const mark of r.found.keys()) assert.equal(mark, '4d818b13a0', 'a CRC collision may keep the true id, never invent a vault hit');

  assert.equal(findMarks(DOC).found.size, 0);
  assert.equal(findMarks('Library loan 4D818-B13A0. Typed by hand.').found.get('4d818b13a0').visible, 1);
});

test('CLI: lend --to records the borrower and trace finds them from leaked text', async () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  fs.writeFileSync(book, makeSampleEpub());
  const data = path.join(dir, 'vault');
  const out = path.join(dir, 'loan.epub');
  const lent = execFileSync('node', [CLI, 'lend', book, '--for', '1h', '--to', 'card 1042', '--data', data, '--out', out]).toString();
  assert.match(lent, /Lent ".*" to card 1042 for 1 hour/);
  assert.match(execFileSync('node', [CLI, 'list', '--data', data]).toString(), /to card 1042/);

  // What a leak looks like: a chapter someone saved out of the reader.
  const { meta, get } = await readLoanEpub(fs.readFileSync(out));
  const master = fs.readFileSync(path.join(data, 'keys', `${meta.loan}.key`));
  const leak = path.join(dir, 'leak.html');
  fs.writeFileSync(leak, openResource(await get(resourcePath(2)), master, meta.loan, 2, 1));

  const traced = execFileSync('node', [CLI, 'trace', leak, '--data', data]).toString();
  assert.match(traced, new RegExp(`Mark ${markCode(meta.loan)}: 1 intact hidden mark, 1 visible notice`));
  assert.match(traced, new RegExp(`Loan:\\s+${meta.loan}`));
  assert.match(traced, /Lent to:\s+card 1042/);

  // The loan file itself gives nothing away, and the original has no marks.
  assert.match(execFileSync('node', [CLI, 'trace', out, '--data', data]).toString(), /No loan marks found/);
  assert.match(execFileSync('node', [CLI, 'trace', book, '--data', data]).toString(), /No loan marks found/);
  assert.match(execFileSync('node', [CLI, 'trace', '-', '--data', data], { input: fs.readFileSync(leak) }).toString(), /card 1042/);

  // Still traceable after the loan has burned.
  execFileSync('node', [CLI, 'revoke', meta.loan, '--data', data]);
  assert.match(execFileSync('node', [CLI, 'trace', leak, '--data', data]).toString(), /State:\s+burned, revoked/);

  // --no-notice keeps the hidden mark only.
  const quiet = path.join(dir, 'quiet.epub');
  execFileSync('node', [CLI, 'lend', book, '--for', '1h', '--no-notice', '--data', data, '--out', quiet]);
  const q = await readLoanEpub(fs.readFileSync(quiet));
  const qMaster = fs.readFileSync(path.join(data, 'keys', `${q.meta.loan}.key`));
  const qText = openResource(await q.get(resourcePath(2)), qMaster, q.meta.loan, 2, 1).toString();
  assert.ok(!qText.includes('Library loan'));
  assert.equal(findMarks(qText).found.get(markOf(q.meta.loan)).hidden, 1);
});

const BOOK = 'b'.repeat(32);

test('copies: a limited book lends only that many at once; any way a loan ends frees a copy', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  v.setCopies(BOOK, 'Book', 2);
  const lend = (extra = {}) => v.create({ title: 'Book', durationMs: 60_000, bookId: BOOK, ...extra }).rec;

  const a = lend({ borrower: 'ann' });
  const b = lend({ durationMs: 120_000 });
  assert.throws(() => lend(), (e) => {
    assert.ok(e instanceof CopiesOutError);
    assert.equal(e.availability.copies, 2);
    assert.equal(e.availability.out.length, 2);
    assert.equal(e.availability.nextBack, a.expiresAt, 'the earliest return');
    return true;
  });
  assert.equal(v.list().length, 2, 'a refused lend leaves nothing behind');
  assert.equal(v.readAudit(BOOK).at(-1).event, 'copies-out');

  c.t += 60_000; // ann's loan expires, with no server running to sweep it
  const d = lend();
  assert.throws(() => lend(), CopiesOutError);
  v.burn(d.id, 'returned');
  lend();
  v.burn(b.id, 'revoked');
  assert.equal(v.availability(BOOK).free, 1);

  // Other books and books without a limit are unaffected.
  for (let i = 0; i < 5; i++) v.create({ title: 'Other', durationMs: 60_000, bookId: 'c'.repeat(32) });
  for (let i = 0; i < 5; i++) v.create({ title: 'No book', durationMs: 60_000 });
  assert.equal(v.availability('c'.repeat(32)).free, Infinity);
});

test('copies: the limit can change; lowering it never takes a copy back', () => {
  const v = new Vault(tmp());
  v.setCopies(BOOK, 'Book', 3);
  for (let i = 0; i < 3; i++) v.create({ title: 'Book', durationMs: 60_000, bookId: BOOK });
  v.setCopies(BOOK, 'Book', 1);
  assert.equal(v.availability(BOOK).out.length, 3);
  assert.equal(v.availability(BOOK).free, 0);
  v.setCopies(BOOK, 'Book', 4);
  v.create({ title: 'Book', durationMs: 60_000, bookId: BOOK });
  v.setCopies(BOOK, 'Book', null);
  v.create({ title: 'Book', durationMs: 60_000, bookId: BOOK });
  assert.throws(() => v.setCopies(BOOK, 'Book', 0), /whole number/);
  assert.throws(() => v.setCopies(BOOK, 'Book', 1.5), /whole number/);
  assert.equal(v.books().length, 1);
});

test('pickup: an unopened --from-open loan goes back on the shelf; an opened one does not', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  v.setCopies(BOOK, 'Book', 1);
  const mk = () => v.create({ title: 'Book', durationMs: 7 * 86400_000, startsOn: 'open', pickupMs: 3 * 86400_000, bookId: BOOK }).rec;

  const forgotten = mk();
  assert.equal(forgotten.openBy, forgotten.createdAt + 3 * 86400_000);
  assert.equal(v.availability(BOOK).nextBack, forgotten.openBy + forgotten.durationMs, 'latest possible return');
  c.t += 3 * 86400_000 - 1;
  assert.throws(mk, CopiesOutError);
  c.t += 1;
  assert.deepEqual(v.sweep().map((r) => [r.id, r.reason, r.burnedAt]), [[forgotten.id, 'unclaimed', forgotten.openBy]]);
  assert.equal(v.open(forgotten.id).key, null);

  const read = mk();
  c.t += 86400_000;
  assert.ok(v.open(read.id).key);
  c.t += 5 * 86400_000; // past the pickup deadline, but it was opened in time
  assert.equal(v.get(read.id).burnedAt, null);
  assert.equal(v.availability(BOOK).nextBack, read.createdAt + 86400_000 + 7 * 86400_000);
});

test('CLI: copies, books, and a clear refusal when every copy is out', () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  fs.writeFileSync(book, makeSampleEpub());
  const data = path.join(dir, 'vault');
  const run = (...args) => execFileSync('node', [CLI, ...args, '--data', data], { stdio: 'pipe' }).toString();

  assert.match(run('books'), /No book has a copy limit yet/);
  assert.match(run('copies', book), /no copy limit/);
  assert.match(run('copies', book, '1'), /1 copy, 0 out, 1 free/);
  assert.match(run('lend', book, '--for', '2h', '--to', 'card 7', '--out', path.join(dir, 'a.epub')), /Copies:\s+1 of 1 out now/);

  assert.throws(() => run('lend', book, '--for', '2h', '--out', path.join(dir, 'b.epub')), (e) => {
    const msg = e.stderr.toString();
    assert.match(msg, /The only copy of ".*" is out\. Nothing was lent\./);
    assert.match(msg, /card 7: due back /);
    assert.match(msg, /The next copy is free /);
    return true;
  });
  assert.equal(fs.existsSync(path.join(dir, 'b.epub')), false, 'no loan file is written');
  assert.match(run('books'), /1 of 1 out, 0 free \(next free /);

  assert.match(run('copies', book, '2'), /2 copies, 1 out, 1 free/);
  const waiting = run('lend', book, '--for', '2h', '--from-open', '--pickup', '1d', '--out', path.join(dir, 'b.epub'));
  assert.match(waiting, /Unopened, it goes back on /);
  assert.match(run('list'), /not opened yet, 2 hours once opened, goes back /);
  assert.throws(() => run('copies', book, 'many'), (e) => /whole number/.test(e.stderr.toString()));
});

test('CLI: lends racing for the last copies never exceed the limit', async () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  fs.writeFileSync(book, makeSampleEpub());
  const data = path.join(dir, 'vault');
  execFileSync('node', [CLI, 'copies', book, '2', '--data', data]);

  const results = await Promise.all(Array.from({ length: 6 }, (_, i) => new Promise((resolve) => {
    execFile('node', [CLI, 'lend', book, '--for', '1h', '--out', path.join(dir, `l${i}.epub`), '--data', data], (err) => resolve(!err));
  })));
  assert.equal(results.filter(Boolean).length, 2, 'exactly two lends succeed');
  assert.equal(new Vault(data).availability(new Vault(data).books()[0].id).out.length, 2);
  assert.equal(fs.readdirSync(path.join(data, 'books')).filter((f) => f.endsWith('.lock')).length, 0, 'no lock left behind');
});

const DAY = 86400_000;

test('queue: a freed copy is held for the first in line, in order', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  v.setCopies(BOOK, 'Book', 1);
  const lend = (borrower, extra = {}) => v.create({ title: 'Book', durationMs: 14 * DAY, bookId: BOOK, borrower, ...extra }).rec;

  const first = lend('ann');
  assert.equal(v.hold(BOOK, 'bob', 3 * DAY).position, 1);
  assert.equal(v.hold(BOOK, 'Cy', 3 * DAY).position, 2);
  assert.throws(() => v.hold(BOOK, ' BOB ', 3 * DAY), /already in line, number 1/);
  assert.throws(() => v.hold(BOOK, 'ann', 3 * DAY), /already has this book/);
  assert.throws(() => v.hold(BOOK, '', 3 * DAY), /who is waiting/);
  assert.throws(() => lend('bob'), CopiesOutError, 'being in line does not conjure a copy');

  v.burn(first.id, 'returned');
  assert.throws(() => lend('cy'), ReservedError, 'second in line must wait');
  assert.throws(() => lend('dee'), ReservedError, 'so must a walk-in');
  assert.throws(() => lend(null), ReservedError);
  assert.deepEqual(v.availability(BOOK).ready.map((h) => h.borrower), ['bob']);

  lend('Bob'); // matched without regard to case
  assert.deepEqual(v.availability(BOOK).holds.map((h) => h.borrower), ['Cy'], 'bob left the line when he borrowed');
  assert.deepEqual(v.readAudit(BOOK).map((e) => e.event), ['hold', 'hold', 'copies-out', 'hold-ready', 'reserved', 'reserved', 'reserved']);
});

test('queue: an unclaimed hold lapses and the next in line is up', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  v.setCopies(BOOK, 'Book', 1);
  const lend = (borrower, extra = {}) => v.create({ title: 'Book', durationMs: 14 * DAY, bookId: BOOK, borrower, ...extra }).rec;
  const first = lend('ann');
  v.hold(BOOK, 'bob', 2 * DAY);
  v.hold(BOOK, 'cy', 2 * DAY);

  c.t += 5 * DAY; // waiting in line does not use up the pickup time
  v.burn(first.id, 'returned');
  v.sweep();
  const readyAt = v.availability(BOOK).ready[0].readyAt;
  assert.equal(readyAt, c.t, 'the clock starts when a copy comes free');

  c.t += 2 * DAY - 1;
  v.sweep();
  assert.throws(() => lend('cy'), ReservedError);
  c.t += 1;
  v.sweep();
  assert.deepEqual(v.availability(BOOK).holds.map((h) => [h.borrower, Boolean(h.readyAt)]), [['cy', true]], "bob's hold lapsed; cy is up");
  assert.throws(() => lend('bob'), ReservedError, 'bob lost his place');
  lend('cy');
  assert.equal(v.availability(BOOK).holds.length, 0);
});

test('queue: spare copies stay open, the line can be left, and it can be jumped on purpose', () => {
  const c = fakeClock();
  const v = new Vault(tmp(), { now: c.now });
  v.setCopies(BOOK, 'Book', 2);
  const lend = (borrower, extra = {}) => v.create({ title: 'Book', durationMs: 14 * DAY, bookId: BOOK, borrower, ...extra }).rec;

  assert.throws(() => v.hold(BOOK, 'bob', DAY), /A copy is free right now/);
  assert.throws(() => v.hold('d'.repeat(32), 'bob', DAY), /no copy limit/);
  const a = lend('ann');
  const b = lend('ben');
  v.hold(BOOK, 'bob', DAY);
  v.hold(BOOK, 'cy', DAY);
  v.hold(BOOK, 'dee', DAY);

  assert.equal(v.unhold(BOOK, 'cy'), true);
  assert.equal(v.unhold(BOOK, 'cy'), false);
  v.burn(a.id, 'returned');
  v.burn(b.id, 'returned');
  // Two free copies, two in line: both are spoken for.
  assert.throws(() => lend('eve'), ReservedError);
  lend('dee'); // second in line may go before the first: a copy is ready for each
  assert.deepEqual(v.availability(BOOK).ready.map((h) => h.borrower), ['bob']);

  lend('eve', { jumpQueue: true });
  const after = v.availability(BOOK);
  assert.equal(after.free, 0);
  assert.deepEqual(after.holds.map((h) => [h.borrower, h.readyAt]), [['bob', null]], 'bob keeps his place but no copy is held now');
  assert.equal(v.readAudit(BOOK).at(-1).event, 'queue-jumped');

  // Raising the limit serves the line first, then anyone.
  v.setCopies(BOOK, 'Book', 4);
  assert.deepEqual(v.settle(BOOK).ready.map((h) => h.borrower), ['bob']);
  lend('zed');
  assert.throws(() => lend('yan'), ReservedError);
});

test('CLI: hold, unhold and the refusal that names who is next', () => {
  const dir = tmp();
  const book = path.join(dir, 'book.epub');
  fs.writeFileSync(book, makeSampleEpub());
  const data = path.join(dir, 'vault');
  const run = (...args) => execFileSync('node', [CLI, ...args, '--data', data], { stdio: 'pipe' }).toString();
  const fails = (...args) => { try { run(...args); } catch (e) { return e.stderr.toString(); } assert.fail('expected the command to fail'); };

  run('copies', book, '1');
  const lent = run('lend', book, '--for', '2h', '--to', 'card 1', '--out', path.join(dir, 'a.epub'));
  const id = lent.match(/Loan id:\s+([a-f0-9]{32})/)[1];
  assert.match(fails('lend', book, '--for', '2h', '--to', 'card 2', '--out', path.join(dir, 'b.epub')), /To wait for a copy:\s+fuse hold/);
  assert.match(run('hold', book, '--to', 'card 2'), /card 2 is number 1 in line for ".*": expect a copy around /);
  assert.match(run('hold', book, '--to', 'card 3', '--hold-for', '1d'), /card 3 is number 2 in line.*after those ahead of them/);
  assert.match(fails('hold', book), /Say who/);
  assert.match(run('copies', book), /In line:\n  1\. card 2: expect a copy around .*\n  2\. card 3/);

  run('revoke', id);
  assert.match(run('books'), /0 of 1 out, 1 free \(held for the line\), 2 in line\n  Ready for card 2: lend it by /);
  const refused = fails('lend', book, '--for', '2h', '--to', 'card 3', '--out', path.join(dir, 'b.epub'));
  assert.match(refused, /The free copy of ".*" is held for the line\. Nothing was lent\./);
  assert.match(refused, /1\. card 2: a copy is held for them until /);
  assert.match(refused, /--for 2h --to "card 2"/);
  assert.match(refused, /card 3 is number 2 in line; it is not their turn yet\./);
  assert.equal(fs.existsSync(path.join(dir, 'b.epub')), false);

  assert.match(run('unhold', book, '--to', 'card 2'), /no longer in line/);
  assert.match(fails('unhold', book, '--to', 'card 2'), /is not in line/);
  assert.match(run('lend', book, '--for', '2h', '--to', 'card 3', '--out', path.join(dir, 'b.epub')), /Lent ".*" to card 3/);
  assert.match(run('books'), /1 of 1 out, 0 free \(next free [^)]*\)\n$/);
});

const TOKEN = 'test-admin-token-0123456789abcdef';

async function adminServer(t, options = {}) {
  const dir = tmp();
  const v = new Vault(dir);
  const server = createServer(v, { adminToken: TOKEN, ...options });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (method, p, { body, headers = {}, token = TOKEN } = {}) => {
    const isJson = body !== undefined && !Buffer.isBuffer(body) && typeof body !== 'string';
    const res = await fetch(base + p, {
      method,
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(isJson ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: isJson ? JSON.stringify(body) : body,
    });
    const type = res.headers.get('content-type') || '';
    return { status: res.status, headers: res.headers, body: type.includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer()) };
  };
  return { v, dir, base, call };
}

test('admin API: off without a token, and closed without the right one', async (t) => {
  const v = new Vault(tmp());
  const off = createServer(v);
  await new Promise((r) => off.listen(0, '127.0.0.1', r));
  t.after(() => off.close());
  const res = await fetch(`http://127.0.0.1:${off.address().port}/api/admin/loans`, { headers: { Authorization: `Bearer ${TOKEN}` } });
  assert.equal(res.status, 404);
  assert.match((await res.json()).error, /admin API is off/);
  assert.throws(() => createServer(v, { adminToken: 'short' }), /at least 24 characters/);

  const { call } = await adminServer(t);
  const none = await call('GET', '/api/admin/loans', { token: null });
  assert.equal(none.status, 401);
  assert.match(none.headers.get('www-authenticate'), /^Bearer/);
  assert.equal((await call('GET', '/api/admin/loans', { token: `${TOKEN}x` })).status, 401);
  assert.equal((await call('GET', '/api/admin/loans', { token: TOKEN.slice(0, -1) })).status, 401);
  assert.equal((await call('POST', '/api/admin/loans/' + 'a'.repeat(32) + '/revoke', { token: null })).status, 401);
  assert.equal((await call('POST', '/api/admin/trace', { body: 'x', headers: { Origin: 'https://evil.example' } })).status, 403, 'cross-site, even with the token');
  assert.deepEqual((await call('GET', '/api/admin/loans')).body, { loans: [] });
});

test('admin API: the whole library day over HTTP', async (t) => {
  const { v, dir, base, call } = await adminServer(t);
  const epub = makeSampleEpub();

  // copies
  const looked = await call('POST', '/api/admin/books', { body: epub });
  assert.equal(looked.status, 200);
  assert.equal(looked.body.copies, null);
  const bookId = looked.body.id;
  const reg = await call('POST', '/api/admin/books?copies=1', { body: epub });
  assert.deepEqual([reg.body.title, reg.body.copies, reg.body.out, reg.body.free], ['This Message Will Burn & Other Errands', 1, 0, 1]);
  assert.equal((await call('POST', '/api/admin/books?copies=0', { body: epub })).status, 400);
  assert.equal((await call('POST', '/api/admin/books', { body: Buffer.from('not an epub') })).status, 400);

  // lend
  assert.equal((await call('POST', '/api/admin/loans', { body: epub })).status, 400, 'no duration');
  assert.equal((await call('POST', '/api/admin/loans?for=soon', { body: epub })).status, 400);
  const lent = await call('POST', '/api/admin/loans?for=2h', { body: epub, headers: { 'X-Fuse-Borrower': encodeURIComponent('читательский 1042') } });
  assert.equal(lent.status, 201);
  assert.equal(lent.headers.get('content-type'), 'application/epub+zip');
  const loanId = lent.headers.get('x-fuse-loan-id');
  assert.equal(lent.headers.get('x-fuse-book-id'), bookId);
  assert.equal(lent.headers.get('x-fuse-mark'), markCode(loanId));
  assert.equal(lent.headers.get('location'), `/api/admin/loans/${loanId}`);
  const { meta } = await readLoanEpub(lent.body);
  assert.deepEqual([meta.version, meta.loan, meta.server], [2, loanId, base]);

  const one = await call('GET', `/api/admin/loans/${loanId}`);
  assert.deepEqual([one.body.borrower, one.body.state, one.body.bookId, one.body.boundToBrowser], ['читательский 1042', 'active', bookId, false]);
  assert.match(one.body.expiresAt, /^\d{4}-\d\d-\d\dT/);
  assert.equal((await call('GET', '/api/admin/loans?state=active')).body.loans.length, 1);
  assert.equal((await call('GET', '/api/admin/loans?state=burned')).body.loans.length, 0);
  assert.equal((await call('GET', '/api/admin/loans?state=odd')).status, 400);

  // every copy out
  const refused = await call('POST', '/api/admin/loans?for=2h', { body: epub, headers: { 'X-Fuse-Borrower': 'card%207' } });
  assert.equal(refused.status, 409);
  assert.equal(refused.body.code, 'copies_out');
  assert.equal(refused.body.book.loans[0].borrower, 'читательский 1042');

  // the line
  const held = await call('POST', `/api/admin/books/${bookId}/holds`, { body: { borrower: 'card 7', holdFor: '1d' } });
  assert.deepEqual([held.status, held.body.position, held.body.book.queue[0].borrower], [201, 1, 'card 7']);
  assert.match(held.body.book.queue[0].expected, /^\d{4}-/);
  assert.equal((await call('POST', `/api/admin/books/${bookId}/holds`, { body: { borrower: 'card 7' } })).status, 409);
  assert.equal((await call('POST', `/api/admin/books/${bookId}/holds`, { body: {} })).status, 400);
  assert.equal((await call('POST', `/api/admin/books/${'0'.repeat(32)}/holds`, { body: { borrower: 'x' } })).status, 404);

  // revoke frees the copy, which is then held for the line
  const revoked = await call('POST', `/api/admin/loans/${loanId}/revoke`);
  assert.deepEqual([revoked.body.state, revoked.body.reason], ['burned', 'revoked']);
  assert.equal((await call('POST', `/api/admin/loans/${loanId}/release`)).status, 409);
  const walkIn = await call('POST', '/api/admin/loans?for=2h', { body: epub, headers: { 'X-Fuse-Borrower': 'card%2099' } });
  assert.deepEqual([walkIn.status, walkIn.body.code], [409, 'held_for_line']);
  assert.match(walkIn.body.book.queue[0].heldUntil, /^\d{4}-/);
  const turn = await call('POST', '/api/admin/loans?for=2h&fromOpen=true&pickup=1d&notice=false', { body: epub, headers: { 'X-Fuse-Borrower': 'card%207' } });
  assert.equal(turn.status, 201);
  const second = (await call('GET', `/api/admin/loans/${turn.headers.get('x-fuse-loan-id')}`)).body;
  assert.deepEqual([second.state, second.startsOn, second.expiresAt], ['waiting', 'open', null]);
  assert.match(second.openBy, /^\d{4}-/);

  const book = (await call('GET', `/api/admin/books/${bookId}`)).body;
  assert.deepEqual([book.out, book.free, book.queue.length], [1, 0, 0]);
  assert.equal((await call('PUT', `/api/admin/books/${bookId}`, { body: { copies: 3 } })).body.free, 2);
  assert.equal((await call('PUT', `/api/admin/books/${bookId}`, { body: { copies: null } })).body.copies, null);
  assert.equal((await call('PUT', `/api/admin/books/${bookId}`, { body: { copies: 0 } })).status, 400);
  assert.equal((await call('PUT', `/api/admin/books/${'0'.repeat(32)}`, { body: { copies: 1 } })).status, 404);
  assert.equal((await call('POST', `/api/admin/books/${bookId}/holds/cancel`, { body: { borrower: 'nobody' } })).status, 404);
  assert.equal((await call('GET', '/api/admin/books')).body.books.length, 1);

  // release
  v.open(turn.headers.get('x-fuse-loan-id'));
  const bound = `/api/admin/loans/${turn.headers.get('x-fuse-loan-id')}`;
  assert.equal((await call('GET', bound)).body.boundToBrowser, true);
  assert.equal((await call('POST', `${bound}/release`)).body.boundToBrowser, false);

  // trace a leaked chapter back to the first borrower, after the loan has burned
  const leakVault = new Vault(tmp());
  const made = leakVault.create({ title: 'T', durationMs: 60_000, borrower: 'card 5' });
  const marked = markXhtml(DOC, made.rec.id);
  const { v: v2, call: call2 } = await adminServer(t);
  const here = v2.create({ title: 'Book', durationMs: 60_000, borrower: 'card 1042' });
  const traced = await call2('POST', '/api/admin/trace', { body: markXhtml(DOC, here.rec.id), headers: { 'Content-Type': 'text/plain' } });
  assert.equal(traced.status, 200);
  assert.deepEqual([traced.body.marks[0].code, traced.body.marks[0].loans[0].borrower, traced.body.marks[0].visible], [markCode(here.rec.id), 'card 1042', 1]);
  assert.ok(traced.body.marks[0].hidden >= 5);
  const foreign = await call2('POST', '/api/admin/trace', { body: marked });
  assert.deepEqual(foreign.body.marks[0].loans, [], 'a mark from another vault is reported but names nobody');
  assert.deepEqual((await call2('POST', '/api/admin/trace', { body: 'plain words' })).body, { marks: [], damaged: 0 });
  assert.equal((await call2('POST', '/api/admin/trace', { body: '' })).status, 400);

  // log
  const log = (await call('GET', `/api/admin/log?loan=${loanId}`)).body.events;
  assert.deepEqual(log.map((e) => e.event), ['lent', 'burned']);
  assert.equal(log[1].via, 'api');
  assert.equal((await call('GET', '/api/admin/log?limit=2')).body.events.length, 2);
  assert.ok(!fs.readFileSync(path.join(dir, 'audit.log'), 'utf8').includes(TOKEN), 'the admin token is never logged');
});

test('OpenAPI: served, in sync with docs/openapi.json, and every documented path is answered', async (t) => {
  const { base, call } = await adminServer(t);
  const served = await (await fetch(`${base}/api/openapi.json`)).json();
  const spec = JSON.parse(JSON.stringify(openapi()));
  assert.deepEqual(served, spec);
  const onDisk = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../docs/openapi.json', import.meta.url)), 'utf8'));
  assert.deepEqual(onDisk, spec, 'run: npm run openapi');

  let ops = 0;
  for (const [template, methods] of Object.entries(spec.paths)) {
    const p = template.replace(/\{[^}]+\}/g, '0'.repeat(32));
    for (const [method, op] of Object.entries(methods)) {
      ops++;
      assert.ok(op.operationId && op.summary && op.tags.length === 1, `${method} ${template} is described`);
      const res = await call(method.toUpperCase(), p, { body: method === 'get' ? undefined : {} });
      const text = JSON.stringify(res.body);
      assert.ok(![405, 500].includes(res.status), `${method} ${template} -> ${res.status}`);
      assert.ok(!/No such admin endpoint|"Not found"/.test(text), `${method} ${template} has no handler: ${text}`);
      if (template.startsWith('/api/admin/')) assert.deepEqual(op.security, [{ adminToken: [] }], `${method} ${template} needs the token`);
    }
  }
  assert.equal(ops, 17);
  // And nothing undocumented hides under /api/admin.
  assert.match((await call('GET', '/api/admin/secrets')).body.error, /No such admin endpoint/);
});

test('docs: Swagger UI only with docs on, pinned by hash, and the reader page stays closed', async (t) => {
  const plain = await adminServer(t);
  assert.equal((await fetch(`${plain.base}/docs`)).status, 404);

  const { base } = await adminServer(t, { docs: true });
  const page = await fetch(`${base}/docs`);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.equal((html.match(/integrity="sha384-[A-Za-z0-9+/=]{64}"/g) || []).length, 2, 'both CDN files are pinned');
  assert.ok(!/<script(?![^>]*\bsrc=)/.test(html), 'no inline script');
  assert.match(page.headers.get('content-security-policy'), /script-src 'self' https:\/\/cdn\.jsdelivr\.net;/);
  assert.equal((await fetch(`${base}/docs.js`)).status, 200);

  const reader = await fetch(`${base}/`);
  assert.ok(!reader.headers.get('content-security-policy').includes('jsdelivr'), 'the reader page trusts no third party');
  assert.match(reader.headers.get('content-security-policy'), /script-src 'self';/);
});
