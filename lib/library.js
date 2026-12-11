// What the library does with a vault, shared by the command line and the admin API.
import { createHash } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { buildLoanEpub, inspectEpub } from './epub.js';
import { findMarks, markCode } from './watermark.js';
import { listEntries, readEntry } from './zip.js';

const UNITS = { s: 1e3, m: 60e3, h: 3600e3, d: 86400e3, w: 604800e3 };

export function parseDuration(text) {
  const s = String(text).trim().toLowerCase();
  if (!/^(\d+(\.\d+)?[smhdw])+$/.test(s)) throw new Error(`Can't read loan length "${text}". Try 30s, 15m, 2h or 14d.`);
  let ms = 0;
  for (const [, n, u] of s.matchAll(/(\d+(?:\.\d+)?)([smhdw])/g)) ms += Number(n) * UNITS[u];
  return Math.round(ms);
}

export function formatDuration(ms) {
  const parts = [];
  let r = Math.round(ms / 1000);
  for (const [name, size] of [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]]) {
    const n = Math.floor(r / size);
    r -= n * size;
    if (n) parts.push(`${n} ${name}${n === 1 ? '' : 's'}`);
  }
  return parts.slice(0, 2).join(' ') || '0 seconds';
}

// The address readers open a book at. Returns its origin.
export function checkServerUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error(`Address "${raw}" is not a URL`); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  // Browsers only allow WebCrypto on https or localhost pages.
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
    throw new Error(`Address "${raw}" must use https:// (plain http only works for localhost)`);
  }
  return u.origin;
}

// A book is the same book if its EPUB file is byte-for-byte the same.
export const bookIdOf = (bytes) => createHash('sha256').update(bytes).digest('hex').slice(0, 32);

export async function identifyBook(original) {
  const { title } = await inspectEpub(original);
  return { bookId: bookIdOf(original), title };
}

// Lends one copy: reserves it in the vault (which enforces the copy limit and
// the line) and builds the loan file. Throws CopiesOutError or ReservedError
// with nothing lent.
//   pickupMs: for startsOn 'open', how long the reader has to open it; null = no deadline
export async function lendBook(vault, original, { durationMs, startsOn = 'lend', pickupMs = null, borrower = null, notice = true, jumpQueue = false, server }) {
  const { title, chapters, files } = await inspectEpub(original);
  const bookId = bookIdOf(original);
  const { rec, key } = vault.create({
    title, durationMs, startsOn, bookId, jumpQueue,
    pickupMs: startsOn === 'open' ? pickupMs : null,
    chapterCount: chapters.length, resourceCount: files.size, borrower: borrower || null,
  });
  const termsText = startsOn === 'open'
    ? `The loan lasts ${formatDuration(durationMs)} from the first time it is opened.${rec.openBy ? ` It must be opened by ${new Date(rec.openBy).toUTCString()}.` : ''}`
    : `The loan ends on ${new Date(rec.expiresAt).toUTCString()}.`;
  const file = buildLoanEpub({ loanId: rec.id, server, title, master: key, chapters, files, termsText, notice });
  key.fill(0);
  return { rec, file, bookId, title };
}

// The text to search for marks: the bytes themselves, or every file inside an EPUB/ZIP.
async function textsOf(bytes) {
  if (bytes.subarray(0, 2).toString() !== 'PK') return [bytes.toString('utf8')];
  const texts = [];
  for (const e of listEntries(bytes).values()) {
    if (e.size > 32 * 1024 * 1024) continue;
    try {
      texts.push(Buffer.from(await readEntry(bytes, e, async (b) => inflateRawSync(b))).toString('utf8'));
    } catch { /* unreadable entry: nothing to find in it */ }
  }
  return texts;
}

// Whose copy is this? Reads loan marks out of leaked text and looks them up.
// Returns { marks: [{ mark, code, hidden, visible, loans }], damaged }, best match first.
export async function traceBytes(vault, bytes) {
  const totals = new Map();
  let damaged = 0;
  for (const text of await textsOf(bytes)) {
    const r = findMarks(text);
    damaged += r.damaged;
    for (const [mark, n] of r.found) {
      const t = totals.get(mark) || { hidden: 0, visible: 0 };
      totals.set(mark, { hidden: t.hidden + n.hidden, visible: t.visible + n.visible });
    }
  }
  const marks = [...totals]
    .sort((a, b) => b[1].hidden - a[1].hidden)
    .map(([mark, n]) => ({ mark, code: markCode(mark), hidden: n.hidden, visible: n.visible, loans: vault.findByMark(mark) }));
  return { marks, damaged };
}
