import { createCipheriv, createECDH, hkdfSync, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { createAdmin } from './admin.js';
import { resourceKey, wrapAad } from './epub.js';
import { HttpError, readJson } from './http.js';
import { openapi } from './openapi.js';
import { stateOf } from './vault.js';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const STATIC = {
  '/': [here('../public/index.html'), 'text/html; charset=utf-8'],
  '/reader.js': [here('../public/reader.js'), 'text/javascript; charset=utf-8'],
  '/reader.css': [here('../public/reader.css'), 'text/css; charset=utf-8'],
  '/zip.js': [here('./zip.js'), 'text/javascript; charset=utf-8'],
};
const DOCS = {
  '/docs': [here('../public/docs.html'), 'text/html; charset=utf-8'],
  '/docs.js': [here('../public/docs.js'), 'text/javascript; charset=utf-8'],
};
// The docs page loads Swagger UI from a CDN, pinned by version and integrity
// hash. It gets its own policy so the reader's stays closed to third parties.
const DOCS_CSP = [
  "default-src 'none'",
  "script-src 'self' https://cdn.jsdelivr.net",
  "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
  "img-src 'self' data:",
  "font-src data:",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

// Book pages render in a sandboxed srcdoc iframe without scripts; they inherit this policy.
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' blob:",
  "img-src 'self' blob: data:",
  "font-src 'self' blob: data:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

const API = /^\/api\/loans\/([a-f0-9]{32})(?:\/(open|keys|return))?$/;
const MAX_ITEMS = 64;

// The device token lives in an HttpOnly cookie scoped to the loan's own API path,
// so page script never sees it and other loans never receive it.
const cookieName = (id) => `fuse_${id}`;
function readCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

// The book key never crosses the wire, or reaches page script, in the clear.
// The reader sends a one-time ECDH public key whose private half is
// non-extractable in its browser; we wrap the book key for that key only.
// The reader unwraps it straight into a non-extractable CryptoKey.
// Returns a function so the public key is validated before the vault is touched.
export function wrapperFor(clientPub) {
  const pub = typeof clientPub === 'string' ? Buffer.from(clientPub, 'base64') : Buffer.alloc(0);
  if (pub.length !== 65 || pub[0] !== 4) throw new HttpError(400, 'Send "pub": an uncompressed P-256 public key in base64');
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  let shared;
  try {
    shared = ecdh.computeSecret(pub);
  } catch {
    throw new HttpError(400, '"pub" is not a valid P-256 public key');
  }
  // keys: Map of resource number -> resource key. Each is wrapped on its own,
  // tagged with its number so the reader cannot be handed a swapped key.
  return (keys, loanId) => {
    const wrapKey = Buffer.from(hkdfSync('sha256', shared, Buffer.from(loanId, 'hex'), 'fuse:v2:wrap', 32));
    const out = {};
    for (const [n, key] of keys) {
      const iv = randomBytes(12);
      const c = createCipheriv('aes-256-gcm', wrapKey, iv);
      c.setAAD(Buffer.from(wrapAad(loanId, n)));
      out[n] = Buffer.concat([iv, c.update(key), c.final(), c.getAuthTag()]).toString('base64');
      key.fill(0);
    }
    shared.fill(0);
    wrapKey.fill(0);
    return { epk: ecdh.getPublicKey().toString('base64'), keys: out };
  };
}

// Decides how fast one loan may collect resource keys. A chapter or file
// already granted is free to ask for again; only new ones spend allowance.
// Chapters are the tight budget; other files (styles, images, fonts) a loose one.
export class RateGate {
  #loans = new Map();

  constructor({ now, chapterBurst = 6, chapterEveryMs = 15000, otherBurst = 300, otherEveryMs = 50 }) {
    this.now = now;
    this.limits = { chapter: [chapterBurst, chapterEveryMs], other: [otherBurst, otherEveryMs] };
  }

  // Returns 0 when granted, otherwise how many ms to wait. All or nothing.
  take(id, items, chapterCount) {
    const now = this.now();
    let st = this.#loans.get(id);
    if (!st) {
      st = { granted: new Set(), chapter: { tokens: this.limits.chapter[0], at: now }, other: { tokens: this.limits.other[0], at: now } };
      this.#loans.set(id, st);
    }
    const fresh = [...new Set(items)].filter((n) => !st.granted.has(n));
    const need = { chapter: fresh.filter((n) => n <= chapterCount).length, other: fresh.filter((n) => n > chapterCount).length };
    let wait = 0;
    for (const kind of ['chapter', 'other']) {
      const [burst, every] = this.limits[kind];
      const b = st[kind];
      b.tokens = Math.min(burst, b.tokens + (now - b.at) / every);
      b.at = now;
      const want = Math.min(need[kind], burst); // a request larger than the burst waits for a full bucket
      if (b.tokens < want) wait = Math.max(wait, Math.ceil((want - b.tokens) * every));
    }
    if (wait) return wait;
    for (const kind of ['chapter', 'other']) st[kind].tokens = Math.max(0, st[kind].tokens - need[kind]);
    for (const n of fresh) st.granted.add(n);
    return 0;
  }

  forget(id) { this.#loans.delete(id); }
}

// device: 'none' (not opened yet), 'this' (bound to the asking browser), 'other'
export function publicView(rec, now, device = 'none') {
  return {
    id: rec.id,
    title: rec.title,
    state: stateOf(rec),
    durationMs: rec.durationMs,
    expiresAt: rec.expiresAt,
    openBy: rec.openBy ?? null,
    burnedAt: rec.burnedAt,
    reason: rec.reason,
    device,
    now,
  };
}

// origin: the public address readers use, e.g. https://books.example.org.
// Set it when a reverse proxy sits in front: it pins the cross-site check to
// that address, marks cookies Secure, sends HSTS and trusts X-Forwarded-For.
// adminToken: turns on the admin API under /api/admin. docs: serves Swagger UI at /docs.
export function createServer(vault, { sweepEveryMs = 1000, origin = null, chapterBurst, chapterEveryMs, adminToken = null, docs = false } = {}) {
  const admin = createAdmin(vault, { token: adminToken, publicUrl: origin ? new URL(origin).origin : null });
  const gate = new RateGate({ now: () => vault.now(), chapterBurst, chapterEveryMs });
  const lastThrottleLog = new Map();
  const publicOrigin = origin ? new URL(origin).origin : null;
  const https = Boolean(publicOrigin && publicOrigin.startsWith('https:'));

  const sweeper = setInterval(() => {
    try {
      for (const rec of vault.sweep()) { gate.forget(rec.id); lastThrottleLog.delete(rec.id); }
    } catch (e) { console.error('sweep failed:', e.message); }
  }, sweepEveryMs);
  sweeper.unref();

  // Browsers label every request with where it came from; a page on another
  // site must not be able to open, return or probe a loan with the reader's cookie.
  const sameSite = (req) => {
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin') return false;
    const from = req.headers.origin;
    if (!from) return true;
    if (publicOrigin) return from === publicOrigin;
    try { return new URL(from).host === req.headers.host; } catch { return false; }
  };

  const isSecure = (req) => {
    if (publicOrigin) return https;
    const host = (req.headers.host || '').replace(/:\d+$/, '');
    return !['localhost', '127.0.0.1', '[::1]'].includes(host);
  };

  const clientIp = (req) => {
    const fwd = publicOrigin && req.headers['x-forwarded-for'];
    return (fwd ? String(fwd).split(',')[0].trim() : req.socket.remoteAddress) || 'unknown';
  };

  const deviceCookie = (req, id, token, expiresAt) => {
    const maxAge = Math.max(60, Math.ceil((expiresAt - vault.now()) / 1000) + 86400);
    return `${cookieName(id)}=${token}; Path=/api/loans/${id}; Max-Age=${maxAge}; HttpOnly; SameSite=Strict${isSecure(req) ? '; Secure' : ''}`;
  };

  async function handle(req, res) {
    const send = (status, body, type = 'application/json; charset=utf-8', extra = {}) => {
      res.writeHead(status, {
        'Content-Security-Policy': CSP,
        ...extra,
        ...(https ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}),
        'Content-Type': type,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cross-Origin-Resource-Policy': 'same-origin',
      });
      res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    };

    try {
      const url = new URL(req.url, 'http://localhost');
      const asset = STATIC[url.pathname];
      if (asset && req.method === 'GET') return send(200, fs.readFileSync(asset[0]), asset[1]);
      if (req.method === 'GET' && url.pathname === '/api/openapi.json') {
        return send(200, openapi({ adminEnabled: adminToken !== null }));
      }
      if (docs && DOCS[url.pathname] && req.method === 'GET') {
        return send(200, fs.readFileSync(DOCS[url.pathname][0]), DOCS[url.pathname][1], { 'Content-Security-Policy': DOCS_CSP });
      }
      if (await admin({ req, url, send, sameSite, ip: clientIp(req) })) return;

      const m = url.pathname.match(API);
      if (!m) return send(404, { error: 'Not found' });
      const [, id, action] = m;
      const token = readCookie(req, cookieName(id));
      const meta = { ip: clientIp(req) };
      const deviceOf = () => {
        if (!vault.isBound(id)) return 'none';
        return vault.authorize(id, token) ? 'this' : 'other';
      };
      const view = (rec) => publicView(rec, vault.now(), rec.burnedAt ? 'none' : deviceOf());

      if (!action && req.method === 'GET') {
        const rec = vault.get(id);
        return rec ? send(200, view(rec)) : send(404, { error: 'Unknown loan' });
      }

      // A JSON content type keeps plain cross-site form posts from starting a loan's clock.
      if (req.method !== 'POST' || !(req.headers['content-type'] || '').startsWith('application/json')) {
        return send(405, { error: 'Use POST with a JSON body' });
      }
      if (!sameSite(req)) {
        return send(403, { error: 'Cross-site request refused. Behind a proxy, start the server with --origin <public address>.' });
      }
      const body = await readJson(req);

      if (action === 'open') {
        const wrap = wrapperFor(body.pub); // throws 400 before the vault is touched
        const { rec, key, token: issued, denied } = vault.open(id, token, meta);
        if (!rec) return send(404, { error: 'Unknown loan' });
        if (denied) return send(403, { ...view(rec), error: 'This loan is open in another browser.' });
        if (!key) return send(410, view(rec));
        const extra = issued ? { 'Set-Cookie': deviceCookie(req, id, issued, rec.expiresAt) } : {};
        // Opening yields only the key to the index: which sealed file is which.
        const sealedKeys = wrap(new Map([[0, resourceKey(key, id, 0)]]), id);
        key.fill(0);
        return send(200, { ...publicView(rec, vault.now(), 'this'), ...sealedKeys }, undefined, extra);
      }

      if (action === 'keys') {
        const wrap = wrapperFor(body.pub);
        const items = body.items;
        if (!Array.isArray(items) || !items.length || items.length > MAX_ITEMS || !items.every((n) => Number.isInteger(n) && n >= 1)) {
          throw new HttpError(400, `Send "items": 1 to ${MAX_ITEMS} resource numbers`);
        }
        const { rec, key, denied } = vault.master(id, token);
        if (!rec) return send(404, { error: 'Unknown loan' });
        if (denied) {
          vault.audit('denied', id, { ...meta, action: 'keys' });
          return send(403, { ...view(rec), error: 'This loan is open in another browser.' });
        }
        if (!key) { gate.forget(id); return send(410, view(rec)); }
        if (items.some((n) => n > rec.resourceCount)) { key.fill(0); throw new HttpError(400, 'No such resource'); }

        const waitMs = gate.take(id, items, rec.chapterCount);
        if (waitMs) {
          key.fill(0);
          // One log line per loan per minute is enough to see a scraper.
          if (vault.now() - (lastThrottleLog.get(id) ?? -Infinity) >= 60000) {
            lastThrottleLog.set(id, vault.now());
            vault.audit('throttled', id, meta);
          }
          return send(429, { error: 'Chapters are being opened too fast.', retryAfterMs: waitMs }, undefined, { 'Retry-After': String(Math.ceil(waitMs / 1000)) });
        }
        const sealedKeys = wrap(new Map(items.map((n) => [n, resourceKey(key, id, n)])), id);
        key.fill(0);
        return send(200, { ...sealedKeys, now: vault.now() });
      }

      if (action === 'return') {
        const rec = vault.get(id);
        if (!rec) return send(404, { error: 'Unknown loan' });
        if (rec.burnedAt) return send(200, view(rec));
        // Only the browser holding the loan may end it early.
        if (!vault.authorize(id, token)) {
          vault.audit('denied', id, { ...meta, action: 'return' });
          return send(403, { ...view(rec), error: 'This loan is open in another browser.' });
        }
        return send(200, view(vault.burn(id, 'returned', meta)));
      }
      return send(404, { error: 'Not found' });
    } catch (e) {
      if (e instanceof HttpError) {
        if (e.status === 413) res.once('finish', () => req.destroy());
        return send(e.status, { error: e.message, ...(e.extra.body || {}) }, undefined, {
          ...(e.extra.headers || {}),
          ...(e.status === 413 ? { Connection: 'close' } : {}),
        });
      }
      console.error(e);
      return send(500, { error: 'Server error' });
    }
  }

  const server = http.createServer((req, res) => { handle(req, res); });
  server.on('close', () => clearInterval(sweeper));
  return server;
}
