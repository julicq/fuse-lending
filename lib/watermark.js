// Marks every lent copy with its loan, so leaked text points back to a loan.
//
// Hidden mark: one zero-width character after each space between words.
// A frame is a start marker followed by 48 bits: the first 5 bytes of the loan
// id and a CRC-8. Frames repeat back to back through the whole text, so any
// unbroken passage of about 50 words carries a complete one, wherever it starts.
// The marks survive copy-paste, saving as HTML or text, and repackaging.
// They do not survive a screenshot, retyping, or someone who strips them on
// purpose: that takes one line of code. The visible notice covers screenshots.
//
// Only the loan id is embedded, never a name: the vault maps it to a borrower.

const ZERO = '​'; // zero width space
const ONE = '‌';  // zero width non-joiner: after a space it shapes nothing and blocks no line break
const START = ZERO + ONE;
const ID_BYTES = 5;
const FRAME_BITS = (ID_BYTES + 1) * 8;

// Text inside these is left alone: exact whitespace matters there, or it is not prose.
const SKIP = new Set(['pre', 'code', 'kbd', 'samp', 'tt', 'script', 'style', 'textarea', 'svg', 'math', 'head', 'title']);
const TOKEN = /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<(?:[^>"']|"[^"]*"|'[^']*')*>|[^<]+/g;
const WORD_SPACE = /(?<=[^\s​‌]) (?=[^\s​‌])/g;
const NOTICE_CLASS = 'fuse-loan-notice';
const VISIBLE = /Library loan ([0-9A-F]{5}-[0-9A-F]{5})/g;

function crc8(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b;
    for (let i = 0; i < 8; i++) crc = crc & 0x80 ? ((crc << 1) ^ 0x07) & 0xff : (crc << 1) & 0xff;
  }
  return crc;
}

// The 10 hex digits a mark carries, e.g. "4d818b13a0".
export const markOf = (loanId) => loanId.slice(0, ID_BYTES * 2).toLowerCase();

// The same, as printed in the visible notice: "4D818-B13A0".
export const markCode = (loanId) => markOf(loanId).toUpperCase().match(/.{5}/g).join('-');

function frameBits(loanId) {
  const id = Buffer.from(markOf(loanId), 'hex');
  const bytes = [...id, crc8(id)];
  return bytes.flatMap((b) => Array.from({ length: 8 }, (_, i) => (b >> (7 - i)) & 1));
}

export function isMarkable(path, isChapter) {
  return isChapter || /\.x?html?$/i.test(path);
}

// Returns the document with the hidden mark woven into its prose and,
// with notice: true, a visible line added at the end of the body.
export function markXhtml(src, loanId, { notice = true } = {}) {
  const bits = frameBits(loanId);
  let pos = -1; // -1: the next mark is a frame start
  const next = () => {
    if (pos === -1) { pos = 0; return START; }
    const bit = bits[pos++];
    if (pos === bits.length) pos = -1;
    return bit ? ONE : ZERO;
  };

  let inBody = false;
  const skipping = [];
  let out = src.replace(TOKEN, (tok) => {
    if (tok[0] !== '<') {
      return inBody && !skipping.length ? tok.replace(WORD_SPACE, (space) => space + next()) : tok;
    }
    const m = tok.match(/^<(\/?)([A-Za-z][\w:.-]*)/);
    if (!m) return tok; // comment, CDATA, processing instruction, doctype
    const name = m[2].toLowerCase().replace(/^.*:/, '');
    if (name === 'body') inBody = !m[1];
    else if (SKIP.has(name)) {
      if (m[1]) { if (skipping.at(-1) === name) skipping.pop(); }
      else if (!tok.endsWith('/>')) skipping.push(name);
    }
    return tok;
  });

  if (notice) {
    const line = `<p class="${NOTICE_CLASS}" style="margin:3em 0 0;font-size:0.75em;text-align:center;opacity:0.65">Library loan ${markCode(loanId)}. This copy is traceable to its borrower.</p>`;
    const end = out.search(/<\/(?:[\w.-]+:)?body\s*>(?![\s\S]*<\/(?:[\w.-]+:)?body\s*>)/i);
    if (end >= 0) out = out.slice(0, end) + line + out.slice(end);
  }
  return out;
}

// Reads marks out of any text: a pasted passage, an HTML file, a whole chapter.
// Returns Map<mark, { hidden, visible }>: how many intact hidden frames and
// visible notices name each loan, plus how many frames were found damaged.
export function findMarks(text) {
  const found = new Map();
  const entry = (mark) => {
    if (!found.has(mark)) found.set(mark, { hidden: 0, visible: 0 });
    return found.get(mark);
  };

  const symbols = (text.match(/[​‌]+/g) || []).map((run) => (run === START ? 'S' : run === ZERO ? 0 : run === ONE ? 1 : null));
  // Frames sit back to back, so the bits before a start marker are the end of
  // the previous frame. A passage cut mid-frame still decodes: take what
  // follows the marker and complete it with what precedes it.
  const bitsFrom = (i, step) => {
    const run = [];
    for (let j = i + step; j >= 0 && j < symbols.length && run.length < FRAME_BITS; j += step) {
      if (symbols[j] !== 0 && symbols[j] !== 1) break;
      run.push(symbols[j]);
    }
    return step > 0 ? run : run.reverse();
  };
  let damaged = 0;
  for (let i = 0; i < symbols.length; i++) {
    if (symbols[i] !== 'S') continue;
    const after = bitsFrom(i, 1);
    const before = after.length < FRAME_BITS ? bitsFrom(i, -1) : [];
    if (after.length + before.length < FRAME_BITS) continue; // too short a passage to say anything
    // A whole frame right before this marker was already read on its own: don't count it twice.
    if (after.length < FRAME_BITS && before.length === FRAME_BITS && symbols[i - FRAME_BITS - 1] === 'S') continue;
    const bits = [...after, ...before.slice(before.length - (FRAME_BITS - after.length))];
    const bytes = [];
    for (let b = 0; b < FRAME_BITS; b += 8) bytes.push(parseInt(bits.slice(b, b + 8).join(''), 2));
    const id = bytes.slice(0, ID_BYTES);
    if (crc8(id) !== bytes[ID_BYTES]) { damaged++; continue; }
    entry(Buffer.from(id).toString('hex')).hidden++;
  }
  for (const [, code] of text.matchAll(VISIBLE)) entry(code.replace(/-/g, '').toLowerCase()).visible++;
  return { found, damaged };
}

// What anyone can do to remove the hidden mark. Here so tests can compare
// marked text with the original, and as a reminder of how weak it is alone.
export function stripMarks(text) {
  return text
    .replace(/[​‌]/g, '')
    .replace(new RegExp(`<p class="${NOTICE_CLASS}"[^>]*>[^<]*</p>`, 'g'), '');
}
