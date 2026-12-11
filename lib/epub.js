import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { listEntries, readEntry } from './zip.js';
import { isMarkable, markXhtml } from './watermark.js';
import { writeZip } from './zipwrite.js';

const inflateRaw = async (b) => new Uint8Array(inflateRawSync(b));
const utf8 = new TextDecoder();

// Font obfuscation is not DRM; any reader that can't undo it falls back to other fonts.
const HARMLESS_ALGORITHMS = new Set([
  'http://www.idpf.org/2008/embedding',
  'http://ns.adobe.com/pdf/enc#RC',
]);

export const INDEX_PATH = 'fuse/index.bin';
export const resourcePath = (n) => `fuse/r/${n}.bin`;

// Format v2: every file of the original book is sealed on its own, under its
// own key. Resource 0 is the index (which path is which number); numbers
// 1..chapterCount are the reading-order chapters, the rest is everything else.
export const resAad = (loanId, n) => `fuse:v2:${loanId}:${n}`;
export const wrapAad = (loanId, n) => `fuse:v2:wrap:${loanId}:${n}`;

// Each resource key is derived from the loan's master key, which never leaves
// the server. Handing out one resource key reveals nothing about the others.
export function resourceKey(master, loanId, n) {
  return Buffer.from(hkdfSync('sha256', master, Buffer.from(loanId, 'hex'), `fuse:v2:res:${n}`, 32));
}

// AES-256-GCM. Layout: iv (12) | ciphertext | tag (16), the layout WebCrypto expects.
export function seal(plain, key, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad, 'utf8'));
  return Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]);
}

export function unseal(sealed, key, aad) {
  const d = createDecipheriv('aes-256-gcm', key, sealed.subarray(0, 12));
  d.setAAD(Buffer.from(aad, 'utf8'));
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([d.update(sealed.subarray(12, sealed.length - 16)), d.final()]);
}

function decodeEntities(s) {
  return s
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ').trim();
}

export function escapeXml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// Checks the file is a plain EPUB we are allowed to wrap and returns its title.
export async function inspectEpub(bytes) {
  let entries;
  try {
    entries = listEntries(bytes);
  } catch (e) {
    throw new Error(`Not an EPUB: ${e.message}`);
  }
  const text = async (name) => {
    const e = entries.get(name);
    if (!e) throw new Error(`Not an EPUB: missing ${name}`);
    return utf8.decode(await readEntry(bytes, e, inflateRaw));
  };

  if (entries.has('META-INF/fuse.json')) throw new Error('This file is already a Fuse loan. Lend the original EPUB instead.');
  if (entries.has('META-INF/rights.xml') || entries.has('META-INF/license.lcpl')) {
    throw new Error('This EPUB already carries DRM (Adobe or Readium LCP). Lend a DRM-free original.');
  }
  if (entries.has('META-INF/encryption.xml')) {
    const enc = await text('META-INF/encryption.xml');
    const algs = [...enc.matchAll(/Algorithm\s*=\s*"([^"]+)"/g)].map((m) => m[1]);
    const foreign = algs.filter((a) => !HARMLESS_ALGORITHMS.has(a));
    if (foreign.length) throw new Error('This EPUB is already encrypted. Lend a DRM-free original.');
  }

  const container = await text('META-INF/container.xml');
  const rootfile = container.match(/<rootfile\b[^>]*\bfull-path\s*=\s*"([^"]+)"/);
  if (!rootfile) throw new Error('Not an EPUB: container.xml names no package file');
  const opfPath = decodeURIComponent(rootfile[1]);
  const opf = await text(opfPath);
  const title = opf.match(/<dc:title\b[^>]*>([\s\S]*?)<\/dc:title>/);

  // Reading-order chapters: the spine's documents, resolved to paths in the archive.
  const attr = (tag, name) => (tag.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`)) || []).slice(1).find((v) => v !== undefined);
  const base = opfPath.slice(0, opfPath.lastIndexOf('/') + 1);
  const hrefById = new Map();
  for (const [tag] of opf.matchAll(/<item\b[^>]*>/g)) {
    const href = attr(tag, 'href');
    if (!href) continue;
    const resolved = decodeURIComponent(new URL(decodeEntities(href), `https://book.invalid/${base}`).pathname.slice(1));
    hrefById.set(attr(tag, 'id'), resolved);
  }
  const chapters = [];
  for (const [tag] of opf.matchAll(/<itemref\b[^>]*>/g)) {
    const p = hrefById.get(attr(tag, 'idref'));
    if (p && entries.has(p) && !chapters.includes(p)) chapters.push(p);
  }
  if (!chapters.length) throw new Error('Not an EPUB: the package lists no chapters');

  const files = new Map();
  for (const name of entries.keys()) {
    if (name === 'mimetype' || name.endsWith('/')) continue;
    files.set(name, Buffer.from(await readEntry(bytes, entries.get(name), inflateRaw)));
  }
  return { title: title ? decodeEntities(title[1]) || 'Untitled' : 'Untitled', chapters, files };
}

// The loan file is itself a valid EPUB. Ordinary readers show the notice page;
// the real book rides inside as separately sealed resources.
// master: the loan's master key. chapters/files: from inspectEpub.
// watermark: weave the loan id into the text; notice: also print it under each chapter.
export function buildLoanEpub({ loanId, server, title, master, chapters, files, termsText, watermark = true, notice = true }) {
  const t = escapeXml(title);
  const readUrl = escapeXml(new URL('/', server).href);

  // Number the resources: chapters first (the server rate-limits those), then the rest.
  const order = [...chapters, ...[...files.keys()].filter((p) => !chapters.includes(p))];
  const index = [];
  const sealedFiles = [];
  order.forEach((p, i) => {
    const n = i + 1;
    let raw = files.get(p);
    if (watermark && isMarkable(p, chapters.includes(p))) {
      raw = Buffer.from(markXhtml(raw.toString('utf8'), loanId, { notice: notice && chapters.includes(p) }), 'utf8');
    }
    const packed = deflateRawSync(raw);
    const z = packed.length < raw.length ? 1 : 0;
    const key = resourceKey(master, loanId, n);
    sealedFiles.push({ name: resourcePath(n), data: seal(z ? packed : raw, key, resAad(loanId, n)), store: true });
    key.fill(0);
    index.push([p, n, z]);
  });
  const indexKey = resourceKey(master, loanId, 0);
  const sealedIndex = seal(Buffer.from(JSON.stringify({ version: 2, files: index })), indexKey, resAad(loanId, 0));
  indexKey.fill(0);

  const meta = { format: 'fuse-loan', version: 2, loan: loanId, server, title, index: INDEX_PATH };

  const container = `<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="fuse/package.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>
`;
  const opf = `<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="uid">urn:fuse-loan:${loanId}</dc:identifier>
    <dc:title>${t} (on loan)</dc:title>
    <dc:language>en</dc:language>
    <meta property="dcterms:modified">${new Date().toISOString().replace(/\.\d+Z$/, 'Z')}</meta>
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="notice" href="notice.xhtml" media-type="application/xhtml+xml"/>
  </manifest>
  <spine><itemref idref="notice"/></spine>
</package>
`;
  const nav = `<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
<head><title>${t}</title></head>
<body><nav epub:type="toc"><ol><li><a href="notice.xhtml">On loan</a></li></ol></nav></body>
</html>
`;
  const noticePage = `<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml">
<head><title>${t}</title></head>
<body>
  <h1>${t}</h1>
  <p>This copy is on loan. It is sealed, so this e-reader can only show this page.</p>
  <p>To read it, open this file at <a href="${readUrl}">${readUrl}</a>.</p>
  <p>${escapeXml(termsText)} When the loan ends, its key is destroyed and this file can never be opened again.</p>
</body>
</html>
`;
  return writeZip([
    { name: 'mimetype', data: 'application/epub+zip', store: true },
    { name: 'META-INF/container.xml', data: container },
    { name: 'META-INF/fuse.json', data: JSON.stringify(meta, null, 2) },
    { name: 'fuse/package.opf', data: opf },
    { name: 'fuse/nav.xhtml', data: nav },
    { name: 'fuse/notice.xhtml', data: noticePage },
    { name: INDEX_PATH, data: sealedIndex, store: true },
    ...sealedFiles,
  ]);
}

// For tests and tools: the loan file's metadata and raw sealed entries.
export async function readLoanEpub(bytes) {
  const entries = listEntries(bytes);
  const get = async (n) => Buffer.from(await readEntry(bytes, entries.get(n), inflateRaw));
  const meta = JSON.parse((await get('META-INF/fuse.json')).toString('utf8'));
  return { meta, get, entries };
}

// Opens one sealed resource with the master key (what the server never lets a reader do).
export function openResource(sealed, master, loanId, n, z = 0) {
  const plain = unseal(sealed, resourceKey(master, loanId, n), resAad(loanId, n));
  return z ? inflateRawSync(plain) : plain;
}
