// The librarian's side of the server: every command of the fuse CLI as an
// HTTP endpoint under /api/admin, guarded by a bearer token.
import { createHash, timingSafeEqual } from 'node:crypto';
import { HttpError, readBody, readJson } from './http.js';
import { checkServerUrl, identifyBook, lendBook, parseDuration, traceBytes } from './library.js';
import { CopiesOutError, dueBack, ReservedError, stateOf } from './vault.js';
import { markCode } from './watermark.js';

const LOAN = '([a-f0-9]{32})';
const iso = (t) => (t === null || t === undefined ? null : new Date(t).toISOString());
const sha256 = (s) => createHash('sha256').update(String(s)).digest();

export function loanView(vault, rec) {
  return {
    id: rec.id,
    title: rec.title,
    borrower: rec.borrower ?? null,
    bookId: rec.bookId ?? null,
    state: stateOf(rec),
    startsOn: rec.startsOn,
    durationMs: rec.durationMs,
    createdAt: iso(rec.createdAt),
    openBy: iso(rec.openBy),
    openedAt: iso(rec.openedAt),
    expiresAt: iso(rec.expiresAt),
    dueBack: rec.burnedAt ? null : iso(dueBack(rec)),
    burnedAt: iso(rec.burnedAt),
    reason: rec.reason,
    boundToBrowser: !rec.burnedAt && vault.isBound(rec.id),
    mark: markCode(rec.id),
  };
}

// A book with its copies and its line, brought up to date. Null if the vault has never seen it.
export function bookView(vault, bookId) {
  const book = vault.book(bookId);
  const a = vault.settle(bookId);
  if (!book && !a.out.length) return null;
  return {
    id: bookId,
    title: book ? book.title : a.out[0].title,
    copies: a.copies,
    out: a.out.length,
    free: a.copies === null ? null : a.free,
    nextBack: iso(a.nextBack),
    loans: a.out.map((r) => ({ id: r.id, borrower: r.borrower ?? null, opened: r.expiresAt !== null && r.openedAt !== null, dueBack: iso(dueBack(r)) })),
    queue: a.holds.map((h, i) => ({
      position: i + 1,
      borrower: h.borrower,
      since: iso(h.at),
      heldUntil: h.readyAt ? iso(h.readyAt + h.pickupMs) : null,
      expected: h.readyAt ? null : iso(a.dues[i - a.free]),
    })),
  };
}

const bool = (v) => v === 'true' || v === '1';

function duration(text, name) {
  try {
    return parseDuration(text);
  } catch {
    throw new HttpError(400, `Can't read "${name}": use 30s, 15m, 2h, 14d or a mix like 1d12h`);
  }
}

// token: the admin secret, or null to leave the admin API off.
// publicUrl: the address readers use, if the server was told one.
export function createAdmin(vault, { token = null, publicUrl = null, maxUploadBytes = 64 * 1024 * 1024 } = {}) {
  if (token !== null && String(token).length < 24) throw new Error('The admin token must be at least 24 characters. Make one with: openssl rand -base64 32');
  const want = token === null ? null : sha256(token);

  const authorized = (req) => {
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    return Boolean(m) && timingSafeEqual(sha256(m[1]), want);
  };

  const readerUrl = (req) => {
    if (publicUrl) return publicUrl;
    try {
      return checkServerUrl(`http://${req.headers.host}`);
    } catch {
      throw new HttpError(400, 'This server does not know its public https address. Start it with --origin <address>.');
    }
  };

  const loanOr404 = (id) => {
    const rec = vault.get(id);
    if (!rec) throw new HttpError(404, 'Unknown loan');
    return rec;
  };

  const bookOr404 = (id) => {
    const view = bookView(vault, id);
    if (!view) throw new HttpError(404, 'Unknown book. Register it by uploading the EPUB to POST /api/admin/books.');
    return view;
  };

  const epubOr400 = async (bytes, fn) => {
    if (!bytes.length) throw new HttpError(400, 'Send the EPUB file as the request body');
    try {
      return await fn();
    } catch (e) {
      if (e instanceof HttpError || e instanceof CopiesOutError || e instanceof ReservedError) throw e;
      throw new HttpError(400, e.message);
    }
  };

  // Returns true if the request was for the admin API (and has been answered).
  return async function admin({ req, url, send, sameSite, ip }) {
    if (!url.pathname.startsWith('/api/admin/')) return false;
    if (want === null) throw new HttpError(404, 'The admin API is off. Set FUSE_ADMIN_TOKEN and restart the server.');
    if (!authorized(req)) {
      throw new HttpError(401, 'Send the admin token: Authorization: Bearer <token>', { headers: { 'WWW-Authenticate': 'Bearer realm="fuse-admin"' } });
    }
    if (req.method !== 'GET' && !sameSite(req)) throw new HttpError(403, 'Cross-site request refused.');

    const path = url.pathname.slice('/api/admin'.length);
    const q = url.searchParams;
    const route = (method, pattern) => (req.method === method ? new RegExp(`^${pattern}$`).exec(path) : null);
    const meta = { ip, via: 'api' };
    let m;

    // ----- loans -----
    if (route('GET', '/loans')) {
      const state = q.get('state');
      if (state && !['waiting', 'active', 'burned'].includes(state)) throw new HttpError(400, '"state" is waiting, active or burned');
      const loans = vault.list().map((r) => loanView(vault, r)).filter((l) => !state || l.state === state);
      return send(200, { loans }), true;
    }

    if (route('POST', '/loans')) {
      if (!q.get('for')) throw new HttpError(400, 'Say how long the loan lasts: ?for=14d');
      const durationMs = duration(q.get('for'), 'for');
      const pickup = q.get('pickup') || '3d';
      const pickupMs = pickup === 'never' ? null : duration(pickup, 'pickup');
      let borrower = req.headers['x-fuse-borrower'] || null;
      try {
        if (borrower) borrower = decodeURIComponent(borrower);
      } catch {
        throw new HttpError(400, 'X-Fuse-Borrower must be URL-encoded UTF-8');
      }
      const server = readerUrl(req);
      const original = await readBody(req, maxUploadBytes);
      try {
        const lent = await epubOr400(original, () => lendBook(vault, original, {
          durationMs, pickupMs, borrower, server,
          startsOn: bool(q.get('fromOpen')) ? 'open' : 'lend',
          notice: q.get('notice') !== 'false',
          jumpQueue: bool(q.get('jumpQueue')),
        }));
        return send(201, lent.file, 'application/epub+zip', {
          'Content-Disposition': `attachment; filename="loan-${lent.rec.id.slice(0, 8)}.epub"`,
          Location: `/api/admin/loans/${lent.rec.id}`,
          'X-Fuse-Loan-Id': lent.rec.id,
          'X-Fuse-Book-Id': lent.bookId,
          'X-Fuse-Mark': markCode(lent.rec.id),
        }), true;
      } catch (e) {
        if (e instanceof CopiesOutError || e instanceof ReservedError) {
          const { bookId } = await identifyBook(original);
          const out = e instanceof CopiesOutError;
          throw new HttpError(409, out ? 'Every copy of this book is out. Nothing was lent.' : 'The free copies are held for the line. Nothing was lent.', {
            body: { code: out ? 'copies_out' : 'held_for_line', book: bookView(vault, bookId) },
          });
        }
        throw e;
      }
    }

    if ((m = route('GET', `/loans/${LOAN}`))) return send(200, loanView(vault, loanOr404(m[1]))), true;

    if ((m = route('POST', `/loans/${LOAN}/revoke`))) {
      const rec = loanOr404(m[1]);
      return send(200, loanView(vault, rec.burnedAt ? rec : vault.burn(m[1], 'revoked', meta))), true;
    }

    if ((m = route('POST', `/loans/${LOAN}/release`))) {
      const rec = loanOr404(m[1]);
      if (rec.burnedAt) throw new HttpError(409, 'This loan has already burned. Lend a new copy instead.');
      vault.release(m[1]);
      return send(200, loanView(vault, vault.get(m[1]))), true;
    }

    // ----- books, copies, the line -----
    if (route('GET', '/books')) {
      const ids = new Set([...vault.books().map((b) => b.id), ...vault.list().filter((r) => r.bookId && !r.burnedAt).map((r) => r.bookId)]);
      const books = [...ids].map((id) => bookView(vault, id)).filter(Boolean).sort((a, b) => a.title.localeCompare(b.title));
      return send(200, { books }), true;
    }

    if (route('POST', '/books')) {
      const original = await readBody(req, maxUploadBytes);
      const { bookId, title } = await epubOr400(original, () => identifyBook(original));
      const copies = q.get('copies');
      if (copies !== null) {
        const n = copies === 'unlimited' ? null : Number(copies);
        if (n !== null && !(Number.isInteger(n) && n > 0)) throw new HttpError(400, '"copies" is a whole number above zero, or "unlimited"');
        vault.setCopies(bookId, title, n);
      }
      return send(200, bookView(vault, bookId) || { id: bookId, title, copies: null, out: 0, free: null, nextBack: null, loans: [], queue: [] }), true;
    }

    if ((m = route('GET', `/books/${LOAN}`))) return send(200, bookOr404(m[1])), true;

    if ((m = route('PUT', `/books/${LOAN}`))) {
      const book = vault.book(m[1]);
      if (!book) throw new HttpError(404, 'Unknown book. Register it by uploading the EPUB to POST /api/admin/books.');
      const { copies } = await readJson(req);
      if (copies !== null && !(Number.isInteger(copies) && copies > 0)) throw new HttpError(400, '"copies" is a whole number above zero, or null for no limit');
      vault.setCopies(m[1], book.title, copies);
      return send(200, bookOr404(m[1])), true;
    }

    if ((m = route('POST', `/books/${LOAN}/holds`))) {
      bookOr404(m[1]);
      const { borrower, holdFor = '3d' } = await readJson(req);
      if (typeof borrower !== 'string' || !borrower.trim()) throw new HttpError(400, 'Say who is waiting: "borrower"');
      const pickupMs = duration(holdFor, 'holdFor');
      let position;
      try {
        ({ position } = vault.hold(m[1], borrower, pickupMs));
      } catch (e) {
        throw new HttpError(409, e.message);
      }
      return send(201, { position, book: bookOr404(m[1]) }), true;
    }

    if ((m = route('POST', `/books/${LOAN}/holds/cancel`))) {
      bookOr404(m[1]);
      const { borrower } = await readJson(req);
      if (typeof borrower !== 'string' || !vault.unhold(m[1], borrower)) throw new HttpError(404, 'That borrower is not in line for this book');
      return send(200, bookOr404(m[1])), true;
    }

    // ----- audit and tracing -----
    if (route('GET', '/log')) {
      const loan = q.get('loan');
      const limit = Math.min(1000, Math.max(1, Number(q.get('limit')) || 200));
      return send(200, { events: vault.readAudit(loan || null).slice(-limit) }), true;
    }

    if (route('POST', '/trace')) {
      const bytes = await readBody(req, maxUploadBytes);
      if (!bytes.length) throw new HttpError(400, 'Send the leaked text or file as the request body');
      const { marks, damaged } = await traceBytes(vault, bytes);
      return send(200, {
        marks: marks.map((k) => ({ code: k.code, hidden: k.hidden, visible: k.visible, loans: k.loans.map((r) => loanView(vault, r)) })),
        damaged,
      }), true;
    }

    throw new HttpError(404, 'No such admin endpoint. See /api/openapi.json.');
  };
}
