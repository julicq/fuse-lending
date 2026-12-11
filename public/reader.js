import { listEntries, readEntry } from '/zip.js';

const $ = (id) => document.getElementById(id);
const SCREENS = ['pick', 'brief', 'reader', 'ash'];
const WARN_MS = 5000;
const HEARTBEAT_MS = 15000;
const utf8 = new TextDecoder();
const OTHER_DEVICE = "This book is already open in another browser, and a loan works in one browser only. If that browser was yours and you've lost it, ask the library to release the loan.";

function show(name) {
  for (const s of SCREENS) $(s).hidden = s !== name;
}

const inflateRaw = async (bytes) => new Uint8Array(
  await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer(),
);

// ---------- state ----------

let loan = null;      // the loan file: { loan, server, title, index, bytes, entries }; all ciphertext
let session = null;   // { pair, pub, keys, queue, timer }: this reading session's keys
let book = null;      // the book's structure: { index, manifest, byPath, spine, labels }; no content
let blobUrls = new Map();  // decrypted resources of the chapter on screen
let staleUrls = [];        // ones from chapters we have left, waiting to be released
let renderSeq = 0;
let clock = null;     // { expiresAt, skew, perfEnd, durationMs }
let tickTimer = 0;
let heartbeatTimer = 0;
let current = 0;
let destroyed = false;

// ---------- server ----------

async function api(path, method = 'GET', payload = {}) {
  const res = await fetch(`/api/loans/${loan.loan}${path}`, {
    method,
    headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {},
    body: method === 'POST' ? JSON.stringify(payload) : undefined,
    cache: 'no-store',
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 404) throw new Error("The library has no record of this loan. It may come from a different Fuse server.");
  if (res.status === 403) throw new Error(body.device ? OTHER_DEVICE : body.error || 'The server refused this request.');
  if (res.status === 429) return { ...body, throttled: true };
  if (!res.ok && res.status !== 410) throw new Error(body.error || `The server answered ${res.status}.`);
  return body;
}

// ---------- formatting ----------

function fmtDuration(ms) {
  const parts = [];
  let r = Math.max(0, Math.round(ms / 1000));
  for (const [name, size] of [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]]) {
    const n = Math.floor(r / size);
    r -= n * size;
    if (n) parts.push(`${n} ${name}${n === 1 ? '' : 's'}`);
  }
  return parts.slice(0, 2).join(' and ') || 'no time';
}

function fmtClock(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  const d = Math.floor(s / 86400);
  const hms = [Math.floor((s % 86400) / 3600), Math.floor((s % 3600) / 60), s % 60]
    .map((n) => String(n).padStart(2, '0')).join(':');
  return d ? `${d}d ${hms}` : hms;
}

const fmtDate = (t) => new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

// ---------- step 1: open the loan file ----------

async function readLoanFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let entries;
  try {
    entries = listEntries(bytes);
  } catch {
    throw new Error("This file isn't an EPUB.");
  }
  const metaEntry = entries.get('META-INF/fuse.json');
  if (!metaEntry) throw new Error("This EPUB isn't a Fuse loan. Ordinary EPUBs open in any e-reader.");
  const meta = JSON.parse(utf8.decode(await readEntry(bytes, metaEntry, inflateRaw)));
  if (meta.format !== 'fuse-loan' || !/^[a-f0-9]{32}$/.test(meta.loan)) {
    throw new Error('This loan file was made by an unknown version of Fuse.');
  }
  if (meta.version === 1) throw new Error('This loan file was made by an older version of Fuse. Ask the library for a new copy.');
  if (meta.version !== 2) throw new Error('This loan file was made by a newer version of Fuse.');
  if (new URL(meta.server).origin !== location.origin) {
    throw new Error(`This loan belongs to ${meta.server}. Open the file there.`);
  }
  if (!entries.has(meta.index)) throw new Error('This loan file is damaged: the sealed book is missing.');
  return { ...meta, bytes, entries };
}

async function pickFile(file) {
  $('pick-err').textContent = '';
  try {
    loan = await readLoanFile(file);
    const status = await api('');
    if (status.state === 'burned') return showAsh(status.reason, status.burnedAt, false);
    if (status.device === 'other') throw new Error(OTHER_DEVICE);
    showBriefing(status);
  } catch (e) {
    loan = null;
    $('pick-err').textContent = e.message;
  }
}

// ---------- step 2: the briefing ----------

function showBriefing(status) {
  $('brief-title').textContent = status.title || loan.title;
  $('brief-terms').textContent = status.state === 'waiting'
    ? `The clock starts when you open it. From then on you have ${fmtDuration(status.durationMs)}.${status.openBy ? ` Open it by ${fmtDate(status.openBy)}, or the library takes the copy back.` : ''}`
    : `You have ${fmtDuration(status.expiresAt - status.now)} left. It self-destructs on ${fmtDate(status.expiresAt)}.`;
  $('brief-device').textContent = status.device === 'this'
    ? 'This browser holds the loan.'
    : 'The loan works only in the browser that opens it first: this one.';
  $('brief-err').textContent = '';
  show('brief');
  $('accept').focus();
}

const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const enc = (s) => new TextEncoder().encode(s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const KEY_BATCH = 64;

// The server wraps each resource key for our one-time public key. Every step
// here yields a non-extractable CryptoKey, so no key's bytes ever exist in
// page script or in the network log.
async function unwrapKeys(s, res) {
  const serverPub = await crypto.subtle.importKey('raw', fromB64(res.epk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await crypto.subtle.deriveKey({ name: 'ECDH', public: serverPub }, s.pair.privateKey, 'HKDF', false, ['deriveKey']);
  const salt = Uint8Array.from(loan.loan.match(/../g), (h) => parseInt(h, 16));
  const wrapKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc('fuse:v2:wrap') },
    shared,
    { name: 'AES-GCM', length: 256 },
    false,
    ['unwrapKey'],
  );
  for (const [n, b64] of Object.entries(res.keys)) {
    const wrapped = fromB64(b64);
    s.keys.set(Number(n), await crypto.subtle.unwrapKey(
      'raw', wrapped.subarray(12), wrapKey,
      { name: 'AES-GCM', iv: wrapped.subarray(0, 12), additionalData: enc(`fuse:v2:wrap:${loan.loan}:${n}`) },
      'AES-GCM', false, ['decrypt'],
    ));
  }
}

// The key for resource n. Requests made close together travel as one batch.
function keyFor(n) {
  const s = session;
  if (!s) return Promise.reject(new Error('The book is closed.'));
  if (s.keys.has(n)) return Promise.resolve(s.keys.get(n));
  return new Promise((resolve, reject) => {
    if (!s.queue.has(n)) s.queue.set(n, []);
    s.queue.get(n).push({ resolve, reject });
    if (!s.timer) s.timer = setTimeout(() => flushKeys(s), 10);
  });
}

async function flushKeys(s) {
  s.timer = 0;
  const waiting = s.queue;
  s.queue = new Map();
  const items = [...waiting.keys()];
  try {
    for (let i = 0; i < items.length; i += KEY_BATCH) {
      for (;;) {
        if (session !== s) throw new Error('The book is closed.');
        const res = await api('/keys', 'POST', { pub: s.pub, items: items.slice(i, i + KEY_BATCH) });
        if (res.throttled) { await slowDown(s, res.retryAfterMs); continue; }
        if (!res.keys) {
          destruct(res.reason, res.burnedAt);
          throw new Error('This book has burned.');
        }
        await unwrapKeys(s, res);
        break;
      }
    }
    for (const [n, list] of waiting) for (const w of list) w.resolve(s.keys.get(n));
  } catch (e) {
    for (const list of waiting.values()) for (const w of list) w.reject(e);
  }
}

// The server unlocks new chapters at a reading pace. Wait it out, visibly.
async function slowDown(s, ms) {
  const end = performance.now() + ms;
  $('slow').hidden = false;
  while (performance.now() < end && session === s) {
    const n = Math.ceil((end - performance.now()) / 1000);
    $('slow-n').textContent = `${n} second${n === 1 ? '' : 's'}`;
    await sleep(250);
  }
  $('slow').hidden = true;
}

async function accept() {
  const btn = $('accept');
  btn.disabled = true;
  btn.textContent = 'Opening';
  try {
    // One-time key pair; the private half cannot be exported from this browser.
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
    const pub = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))));
    const res = await api('/open', 'POST', { pub });
    if (!res.keys) return showAsh(res.reason, res.burnedAt, false);

    // Opening yields one key: the index. Chapters are unlocked one by one as they are read.
    session = { pair, pub, keys: new Map(), queue: new Map(), timer: 0 };
    await unwrapKeys(session, res);
    book = await loadBook();
    destroyed = false;
    startClock(res);
    openReader();
  } catch (e) {
    session = null;
    $('brief-err').textContent = e.name === 'OperationError'
      ? "The key doesn't fit this file. The loan file may be damaged."
      : e.message;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Accept and open';
  }
}

// ---------- step 3: read the decrypted EPUB ----------

const dirOf = (p) => p.slice(0, p.lastIndexOf('/') + 1);

function resolvePath(dir, href) {
  const u = new URL(href, `https://book.invalid/${dir}`);
  return { path: decodeURIComponent(u.pathname.slice(1)), hash: decodeURIComponent(u.hash.slice(1)) };
}

function parseXml(text) {
  return new DOMParser().parseFromString(text, 'application/xml');
}

// Decrypts one sealed file of the loan with its own key.
async function openSealed(zipPath, n, z) {
  const entry = loan.entries.get(zipPath);
  if (!entry) throw new Error('This loan file is damaged: part of the book is missing.');
  const sealed = await readEntry(loan.bytes, entry, inflateRaw);
  const key = await keyFor(n);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: sealed.subarray(0, 12), additionalData: enc(`fuse:v2:${loan.loan}:${n}`) },
    key,
    sealed.subarray(12),
  ));
  return z ? inflateRaw(plain) : plain;
}

async function loadBook() {
  const list = JSON.parse(utf8.decode(await openSealed(loan.index, 0, 0)));
  const b = { index: new Map(list.files.map(([path, n, z]) => [path, { n, z }])) };
  const container = parseXml(await bookText(b, 'META-INF/container.xml'));
  const opfPath = decodeURIComponent(container.getElementsByTagName('rootfile')[0]?.getAttribute('full-path') || '');
  if (!opfPath) throw new Error('The book is damaged: no package file.');
  const opf = parseXml(await bookText(b, opfPath));
  const base = dirOf(opfPath);

  const manifest = new Map();
  const byPath = new Map();
  for (const item of opf.getElementsByTagName('item')) {
    const entry = {
      id: item.getAttribute('id'),
      path: resolvePath(base, item.getAttribute('href')).path,
      type: item.getAttribute('media-type') || '',
      props: item.getAttribute('properties') || '',
    };
    manifest.set(entry.id, entry);
    byPath.set(entry.path, entry);
  }
  const spine = [...opf.getElementsByTagName('itemref')]
    .filter((r) => r.getAttribute('linear') !== 'no')
    .map((r) => manifest.get(r.getAttribute('idref')))
    .filter(Boolean);
  if (!spine.length) throw new Error('The book is damaged: it has no chapters.');

  const labels = new Map();
  const navItem = [...manifest.values()].find((m) => m.props.split(/\s+/).includes('nav'));
  if (navItem) {
    try {
      const nav = parseXml(await bookText(b, navItem.path));
      for (const a of nav.getElementsByTagName('a')) {
        const { path } = resolvePath(dirOf(navItem.path), a.getAttribute('href') || '');
        if (!labels.has(path)) labels.set(path, a.textContent.replace(/[\u200B\u200C]/g, '').trim().replace(/\s+/g, ' '));
      }
    } catch { /* table of contents is optional */ }
  }
  return { ...b, manifest, byPath, spine, labels };
}

async function bookBytes(b, path) {
  const e = b.index.get(path);
  if (!e) throw new Error(`The book is missing ${path}.`);
  return openSealed(`fuse/r/${e.n}.bin`, e.n, e.z);
}

// Asks for the keys of several files at once, so they arrive in one round trip.
function prefetchKeys(paths) {
  const known = [...new Set(paths)].map((p) => book.index.get(p)).filter(Boolean);
  return Promise.all(known.map((e) => keyFor(e.n).catch(() => null)));
}

const isLocal = (href) => href && !/^[a-z][a-z0-9+.-]*:/i.test(href) && !href.startsWith('#');
const bookText = async (b, path) => utf8.decode(await bookBytes(b, path));

const MIME = { css: 'text/css', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', otf: 'font/otf', ttf: 'font/ttf', woff: 'font/woff', woff2: 'font/woff2', mp3: 'audio/mpeg', mp4: 'video/mp4' };

async function resourceUrl(path) {
  if (blobUrls.has(path)) return blobUrls.get(path);
  if (!book.index.has(path)) return null;
  let data = await bookBytes(book, path);
  const type = book.byPath.get(path)?.type || MIME[path.split('.').pop().toLowerCase()] || 'application/octet-stream';
  if (type === 'text/css') data = new TextEncoder().encode(await rewriteCss(utf8.decode(data), dirOf(path)));
  const url = URL.createObjectURL(new Blob([data], { type }));
  blobUrls.set(path, url);
  return url;
}

// Points url(...) and @import at blob URLs; drops anything outside the book.
async function rewriteCss(css, dir) {
  const refs = [...css.matchAll(/url\(\s*(['"]?)([^'")]+)\1\s*\)|@import\s+(['"])([^'"]+)\3/g)];
  await prefetchKeys(refs.map((m) => (m[2] || m[4]).trim()).filter(isLocal).map((h) => resolvePath(dir, h).path));
  const out = [];
  let last = 0;
  for (const m of refs) {
    const href = (m[2] || m[4]).trim();
    let url = null;
    if (href.startsWith('data:')) url = href;
    else if (!/^[a-z][a-z0-9+.-]*:/i.test(href) && !href.startsWith('#')) url = await resourceUrl(resolvePath(dir, href).path);
    out.push(css.slice(last, m.index), m[4] ? `@import url("${url || 'about:invalid'}")` : `url("${url || 'about:invalid'}")`);
    last = m.index + m[0].length;
  }
  out.push(css.slice(last));
  return out.join('');
}

const BASE_STYLE = `
html { background: #fbfaf6; color: #1b1f23; }
body { max-width: 36em; margin: 0 auto; padding: 3rem 1.5rem 5rem;
  font-family: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, serif;
  font-size: 1.125rem; line-height: 1.6; }
img, svg, video { max-width: 100%; height: auto; }
a { color: #8a3b12; }
`;

const DROP = 'script, iframe, frame, frameset, object, embed, applet, form, base, meta, noscript, portal';

function renderChapter(index, hash = '') {
  return showChapter(index, hash).catch((e) => { if (!destroyed && book) console.error(e); });
}

async function showChapter(index, hash) {
  if (!book) return;
  const seq = ++renderSeq;
  current = index;
  const item = book.spine[index];
  const dir = dirOf(item.path);
  $('toc').value = String(index);
  $('prev').disabled = index === 0;
  $('next').disabled = index === book.spine.length - 1;
  const src = await bookText(book, item.path);
  if (seq !== renderSeq || !book) return;

  // Only the chapter on screen stays decrypted: the previous one's resources are released once this one shows.
  staleUrls.push(blobUrls);
  blobUrls = new Map();

  let doc = new DOMParser().parseFromString(src, 'application/xhtml+xml');
  if (doc.getElementsByTagName('parsererror').length) doc = new DOMParser().parseFromString(src, 'text/html');

  // Move into an HTML document so it serializes as HTML, not XML.
  const out = document.implementation.createHTMLDocument(item.path);
  const head = doc.getElementsByTagName('head')[0];
  const body = doc.getElementsByTagName('body')[0];
  if (head) for (const n of [...head.childNodes]) out.head.appendChild(out.importNode(n, true));
  if (body) out.body.replaceWith(out.importNode(body, true));

  out.querySelectorAll(DROP).forEach((el) => el.remove());
  for (const el of out.querySelectorAll('*')) {
    for (const attr of [...el.attributes]) {
      if (/^on/i.test(attr.name) || /^\s*javascript:/i.test(attr.value)) el.removeAttribute(attr.name);
    }
  }

  // Inline <style> first: linked sheets below are rewritten as they are inlined.
  for (const style of out.querySelectorAll('style')) style.textContent = await rewriteCss(style.textContent, dir);
  const wanted = [];
  for (const el of out.querySelectorAll('link[href], [src], [poster], image, use')) {
    for (const name of ['href', 'xlink:href', 'src', 'poster']) {
      const v = el.getAttribute(name);
      if (isLocal(v)) wanted.push(resolvePath(dir, v).path);
    }
  }
  await prefetchKeys(wanted);

  for (const link of [...out.querySelectorAll('link')]) {
    const rel = (link.getAttribute('rel') || '').toLowerCase();
    const href = link.getAttribute('href');
    if (rel.split(/\s+/).includes('stylesheet') && href && !/^[a-z][a-z0-9+.-]*:/i.test(href)) {
      const path = resolvePath(dir, href).path;
      if (book.index.has(path)) {
        const style = out.createElement('style');
        style.textContent = await rewriteCss(await bookText(book, path), dirOf(path));
        link.replaceWith(style);
        continue;
      }
    }
    link.remove();
  }
  for (const el of out.querySelectorAll('[style*="url("]')) el.setAttribute('style', await rewriteCss(el.getAttribute('style'), dir));

  for (const el of out.querySelectorAll('[src], [poster], image, use')) {
    for (const name of ['src', 'poster', 'href', 'xlink:href']) {
      const v = el.getAttribute(name);
      if (v === null || (name.endsWith('href') && !['image', 'use'].includes(el.localName))) continue;
      if (v.startsWith('data:') || v.startsWith('#')) continue;
      const url = /^[a-z][a-z0-9+.-]*:/i.test(v) ? null : await resourceUrl(resolvePath(dir, v).path);
      if (url) el.setAttribute(name, url); else el.removeAttribute(name);
    }
    el.removeAttribute('srcset');
  }

  for (const a of out.querySelectorAll('a[href]')) {
    const href = a.getAttribute('href');
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) {
      a.dataset.fuseExternal = href;
    } else {
      const { path, hash } = resolvePath(dir, href);
      a.dataset.fuseHref = `${path}#${hash}`;
    }
    a.setAttribute('href', '#');
  }

  const base = out.createElement('style');
  base.textContent = BASE_STYLE;
  out.head.prepend(base);

  if (seq !== renderSeq || !book) return;
  const frame = $('page');
  frame.onload = () => {
    for (const urls of staleUrls) for (const url of urls.values()) URL.revokeObjectURL(url);
    staleUrls = [];
    const fdoc = frame.contentDocument;
    if (!fdoc) return;
    fdoc.addEventListener('click', onFrameClick);
    fdoc.addEventListener('keydown', onKey);
    const target = hash && (fdoc.getElementById(hash) || fdoc.getElementsByName(hash)[0]);
    if (target) target.scrollIntoView(); else frame.contentWindow.scrollTo(0, 0);
  };
  frame.srcdoc = `<!doctype html>${out.documentElement.outerHTML}`;
}

function onFrameClick(e) {
  const a = e.target.closest && e.target.closest('a');
  if (!a) return;
  e.preventDefault();
  if (a.dataset.fuseExternal) {
    if (/^https?:/i.test(a.dataset.fuseExternal)) window.open(a.dataset.fuseExternal, '_blank', 'noopener,noreferrer');
    return;
  }
  const [path, hash] = (a.dataset.fuseHref || '').split('#');
  const index = book.spine.findIndex((s) => s.path === path);
  if (index === current && hash) {
    $('page').contentDocument.getElementById(hash)?.scrollIntoView();
  } else if (index >= 0) {
    renderChapter(index, hash);
  }
}

function onKey(e) {
  if (!book || e.target.closest?.('select, input, button')) return;
  if (e.key === 'ArrowRight' && current < book.spine.length - 1) renderChapter(current + 1);
  if (e.key === 'ArrowLeft' && current > 0) renderChapter(current - 1);
}

function openReader() {
  $('r-title').textContent = loan.title;
  const toc = $('toc');
  toc.replaceChildren(...book.spine.map((s, i) => new Option(book.labels.get(s.path) || `Section ${i + 1}`, String(i))));
  show('reader');
  renderChapter(0);
}

// ---------- the clock ----------

function startClock(res) {
  // Two clocks, take the earlier: the wall clock can be wound back, the
  // monotonic one can pause while the computer sleeps.
  clock = {
    expiresAt: res.expiresAt,
    skew: res.now - Date.now(),
    perfEnd: performance.now() + (res.expiresAt - res.now),
    durationMs: res.durationMs,
  };
  tick();
  tickTimer = setInterval(tick, 250);
  heartbeatTimer = setInterval(heartbeat, HEARTBEAT_MS);
}

function remaining() {
  return Math.min(clock.expiresAt - (Date.now() + clock.skew), clock.perfEnd - performance.now());
}

function tick() {
  if (destroyed) return;
  const r = remaining();
  const el = $('r-clock');
  el.textContent = fmtClock(r);
  el.classList.toggle('late', r <= 60000);
  $('fuse-cord').style.width = `${Math.max(0, Math.min(1, r / clock.durationMs)) * 100}%`;

  if (r <= WARN_MS) {
    const n = Math.max(0, Math.ceil(r / 1000));
    $('warn-n').textContent = String(n);
    $('warn-unit').textContent = n === 1 ? 'second' : 'seconds';
    $('warning').hidden = false;
  }
  if (r <= 0) destruct('expired', clock.expiresAt);
}

// The server is the authority: a revoked loan burns on the next heartbeat.
async function heartbeat() {
  if (destroyed) return;
  try {
    const s = await api('');
    if (s.state === 'burned') return destruct(s.reason, s.burnedAt);
    if (s.device !== 'this') return moved();
    if (s.expiresAt) {
      clock.expiresAt = s.expiresAt;
      clock.skew = s.now - Date.now();
      clock.perfEnd = Math.min(clock.perfEnd, performance.now() + (s.expiresAt - s.now));
    }
  } catch { /* offline: the local clock keeps counting */ }
}

// ---------- the end ----------

function wipe() {
  clearInterval(tickTimer);
  clearInterval(heartbeatTimer);
  for (const urls of [blobUrls, ...staleUrls]) for (const url of urls.values()) URL.revokeObjectURL(url);
  blobUrls = new Map();
  staleUrls = [];
  renderSeq++;
  if (session) { clearTimeout(session.timer); session.keys.clear(); }
  session = null;
  book = null;
  $('slow').hidden = true;
  if (loan) { loan.bytes = null; loan.entries = null; }
}

async function destruct(reason, burnedAt) {
  if (destroyed) return;
  destroyed = true;
  wipe();
  $('page').style.pointerEvents = 'none';
  $('warning').hidden = true;
  await burn();
  $('page').srcdoc = '';
  showAsh(reason, burnedAt, true);
  $('fire').hidden = true;
}

// The library released the loan to another browser: close the book without burning it.
function moved() {
  if (destroyed) return;
  destroyed = true;
  wipe();
  $('warning').hidden = true;
  $('page').srcdoc = '';
  $('file').value = '';
  $('pick-err').textContent = 'The library released this loan, so this browser closed the book. Open the loan file again to read here.';
  show('pick');
}

function showAsh(reason, burnedAt, justNow) {
  const when = fmtDate(burnedAt || Date.now());
  const what = {
    expired: `The loan ran out on ${when}.`,
    unclaimed: `Nobody opened it by ${when}, so the library took the copy back.`,
    returned: `You returned it on ${when}.`,
    revoked: `The library ended this loan on ${when}.`,
  }[reason] || `The loan ended on ${when}.`;
  $('ash-detail').textContent = `${what} Its key ${justNow ? 'has been' : 'was'} destroyed, so this file can't be opened again, here or in any other reader.`;
  show('ash');
  $('again').focus();
}

async function returnNow() {
  if (!confirm('Return this book now? It will burn immediately and you won\'t be able to open it again.')) return;
  try {
    const s = await api('/return', 'POST');
    destruct(s.reason || 'returned', s.burnedAt);
  } catch (e) {
    alert(`The book wasn't returned: ${e.message}`);
  }
}

// ---------- the burn ----------

function makeNoise(seed) {
  const N = 64;
  const grid = new Float32Array(N * N);
  let s = seed >>> 0 || 1;
  for (let i = 0; i < grid.length; i++) {
    s ^= s << 13; s ^= s >>> 17; s ^= s << 5;
    grid[i] = (s >>> 0) / 4294967296;
  }
  const at = (x, y) => grid[((y & (N - 1)) * N) + (x & (N - 1))];
  const smooth = (t) => t * t * (3 - 2 * t);
  const value = (x, y) => {
    const xi = Math.floor(x), yi = Math.floor(y);
    const u = smooth(x - xi), v = smooth(y - yi);
    const a = at(xi, yi), b = at(xi + 1, yi), c = at(xi, yi + 1), d = at(xi + 1, yi + 1);
    return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
  };
  return (x, y) => {
    let sum = 0, amp = 0.5, f = 1;
    for (let o = 0; o < 4; o++) { sum += value(x * f, y * f) * amp; amp *= 0.5; f *= 2; }
    return sum / 0.9375;
  };
}

// The page catches near the bottom and burns outward, leaving ash behind.
function burn() {
  return new Promise((resolve) => {
    if (document.hidden || matchMedia('(prefers-reduced-motion: reduce)').matches) return resolve();
    const canvas = $('fire');
    const CELL = 5;
    const w = Math.ceil(innerWidth / CELL);
    const h = Math.ceil(innerHeight / CELL);
    canvas.width = w;
    canvas.height = h;
    canvas.hidden = false;
    const ctx = canvas.getContext('2d');
    const img = ctx.createImageData(w, h);
    const px = img.data;

    const noise = makeNoise(Math.random() * 4294967296);
    const ox = w * (0.35 + Math.random() * 0.3);
    const oy = h * 0.92;
    const field = new Float32Array(w * h);
    let lo = Infinity, hi = -Infinity;
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const d = Math.hypot((x - ox) / w, (y - oy) / h * 0.8);
        const v = d * 0.8 + noise(x / w * 7, y / h * 7) * 0.45;
        field[y * w + x] = v;
        if (v < lo) lo = v;
        if (v > hi) hi = v;
      }
    }
    for (let i = 0; i < field.length; i++) field[i] = (field[i] - lo) / (hi - lo);

    const ASH = [42, 43, 44];
    const EMBER = 0.07;
    const SCORCH = 0.08;
    const DURATION = 2800;
    const start = performance.now();
    let done = false;
    const finish = () => { if (!done) { done = true; resolve(); } };
    setTimeout(finish, DURATION + 1500);

    const frame = (now) => {
      if (done) return;
      const t = ((now - start) / DURATION) * (1 + EMBER + SCORCH) - SCORCH;
      for (let i = 0, p = 0; i < field.length; i++, p += 4) {
        const k = t - field[i];
        if (k > EMBER) {
          px[p] = ASH[0]; px[p + 1] = ASH[1]; px[p + 2] = ASH[2]; px[p + 3] = 255;
        } else if (k > 0) {
          // glowing edge: white-hot, then orange, then dark red as it cools
          const u = k / EMBER;
          const glow = u < 0.35 ? u / 0.35 : 1;
          const cool = u < 0.35 ? 0 : (u - 0.35) / 0.65;
          px[p] = 255 - cool * 200;
          px[p + 1] = (235 - glow * 140) * (1 - cool * 0.85);
          px[p + 2] = (170 - glow * 150) * (1 - cool);
          px[p + 3] = 255;
        } else if (k > -SCORCH) {
          // scorch ring creeping ahead of the flame
          const s = 1 + k / SCORCH;
          px[p] = 96; px[p + 1] = 58; px[p + 2] = 30; px[p + 3] = s * s * 230;
        } else {
          px[p + 3] = 0;
        }
      }
      ctx.putImageData(img, 0, 0);
      if (t >= 1 + EMBER) return finish();
      requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  });
}

// ---------- wiring ----------

$('file').addEventListener('change', (e) => e.target.files[0] && pickFile(e.target.files[0]));
const drop = $('drop');
drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  if (e.dataTransfer.files[0]) pickFile(e.dataTransfer.files[0]);
});
$('accept').addEventListener('click', accept);
$('decline').addEventListener('click', () => { loan = null; $('file').value = ''; show('pick'); });
$('again').addEventListener('click', () => location.reload());
$('r-return').addEventListener('click', returnNow);
$('prev').addEventListener('click', () => renderChapter(current - 1));
$('next').addEventListener('click', () => renderChapter(current + 1));
$('toc').addEventListener('change', (e) => renderChapter(Number(e.target.value)));
document.addEventListener('keydown', onKey);
// Catch up at once when the tab comes back after sleep or a long switch away.
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && clock && !destroyed) { tick(); heartbeat(); }
});
