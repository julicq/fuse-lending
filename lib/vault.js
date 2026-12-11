import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ID = /^[a-f0-9]{32}$/;

const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const CHECK = Buffer.from('fuse-vault');

function gcmSeal(kek, plain, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', kek, iv);
  c.setAAD(Buffer.from(aad));
  return Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]);
}

function gcmOpen(kek, sealed, aad) {
  const d = createDecipheriv('aes-256-gcm', kek, sealed.subarray(0, 12));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([d.update(sealed.subarray(12, sealed.length - 16)), d.final()]);
}

// Thrown by create() when every licensed copy of the book is on loan.
export class CopiesOutError extends Error {
  constructor(availability) {
    super(`All ${availability.copies} ${availability.copies === 1 ? 'copy is' : 'copies are'} out`);
    this.availability = availability;
  }
}

// Thrown by create() when the free copies are being held for people in the queue.
export class ReservedError extends Error {
  constructor(availability) {
    super('The free copy is held for someone in the queue');
    this.availability = availability;
  }
}

const sameBorrower = (a, b) => Boolean(a) && Boolean(b) && a.trim().toLowerCase() === b.trim().toLowerCase();

// When a live loan will be back at the latest, or null if nothing bounds it.
export function dueBack(rec) {
  if (rec.expiresAt !== null) return rec.expiresAt;
  return rec.openBy ? rec.openBy + rec.durationMs : null;
}

const hashToken = (token) => createHash('sha256').update(String(token)).digest();

// One JSON record and one key file per loan. The key file existing is the
// source of truth: a loan without its key is burned, whatever the record says.
// With a vault secret, key files hold the loan key wrapped by a key derived
// from that secret (scrypt, then AES-256-GCM), so a copy of the vault folder
// alone opens nothing. The secret is never written into the vault.
// A loan is bound to the first browser that opens it: keys/<id>.device holds
// the SHA-256 of that browser's device token.
export class Vault {
  #highWater = 0;   // latest time this vault has ever seen
  #savedClock = 0;

  #kek = null;      // key-encryption key, in memory only

  constructor(dir, { now = () => Date.now(), secret = null } = {}) {
    this.dir = dir;
    fs.mkdirSync(path.join(dir, 'loans'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(dir, 'keys'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(dir, 'books'), { recursive: true, mode: 0o700 });
    this.migrated = this.#unlock(secret);
    try {
      this.#highWater = this.#savedClock = Number(fs.readFileSync(this.#clockPath(), 'utf8')) || 0;
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
    // Vault time never runs backwards: winding the system clock back freezes
    // it at the latest moment seen, so a loan cannot be un-expired or stretched
    // beyond the size of the rollback.
    this.now = () => {
      const t = now();
      if (t > this.#highWater) this.#highWater = t;
      return this.#highWater;
    };
  }

  get encrypted() { return this.#kek !== null; }

  // Derives the key-encryption key, or refuses to start if the secret is
  // missing or wrong. The first run with a secret encrypts existing keys.
  // Returns how many plain keys were encrypted.
  #unlock(secret) {
    const metaPath = path.join(this.dir, 'vault.json');
    let meta = null;
    try {
      meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
    if (!secret) {
      if (meta) throw new Error('This vault is encrypted. Set FUSE_VAULT_SECRET (or FUSE_VAULT_SECRET_FILE) to open it.');
      return 0;
    }
    if (String(secret).length < 16) throw new Error('The vault secret must be at least 16 characters. Make one with: openssl rand -base64 32');

    const salt = meta ? Buffer.from(meta.salt, 'base64') : randomBytes(16);
    const params = meta ? { ...SCRYPT, N: meta.N, r: meta.r, p: meta.p } : SCRYPT;
    const kek = scryptSync(String(secret), salt, 32, params);
    if (meta) {
      try {
        gcmOpen(kek, Buffer.from(meta.check, 'base64'), 'fuse:v1:check');
      } catch {
        throw new Error('The vault secret does not match this vault.');
      }
    } else {
      const fresh = {
        version: 1, kdf: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p,
        salt: salt.toString('base64'),
        check: gcmSeal(kek, CHECK, 'fuse:v1:check').toString('base64'),
      };
      fs.writeFileSync(metaPath, JSON.stringify(fresh, null, 2), { mode: 0o600, flag: 'wx' });
    }
    this.#kek = kek;

    // Encrypt keys written before the vault had a secret (also finishes an interrupted run).
    let migrated = 0;
    for (const f of fs.readdirSync(path.join(this.dir, 'keys'))) {
      if (!/^[a-f0-9]{32}\.key$/.test(f)) continue;
      const id = f.slice(0, 32);
      const raw = fs.readFileSync(this.#keyPath(id));
      if (raw.length !== 32) continue;
      this.#storeKey(id, raw, 'w');
      raw.fill(0);
      migrated++;
    }
    return migrated;
  }

  #storeKey(id, key, flag = 'wx') {
    const data = this.#kek ? gcmSeal(this.#kek, key, `fuse:v1:key:${id}`) : key;
    fs.writeFileSync(this.#keyPath(id), data, { mode: 0o600, flag });
  }

  // Throws ENOENT when the key is gone, like a plain read.
  #loadKey(id) {
    const data = fs.readFileSync(this.#keyPath(id));
    if (!this.#kek) {
      if (data.length !== 32) throw new Error('This vault is encrypted. Set FUSE_VAULT_SECRET to open it.');
      return data;
    }
    return gcmOpen(this.#kek, data, `fuse:v1:key:${id}`);
  }

  #clockPath() { return path.join(this.dir, 'clock'); }

  #saveClock(force = false) {
    const t = this.now();
    if (!force && t - this.#savedClock < 5000) return;
    fs.writeFileSync(this.#clockPath(), String(t), { mode: 0o600 });
    this.#savedClock = t;
  }

  // Append-only record of what happened to each loan, one JSON object per line.
  audit(event, id, extra = {}) {
    const line = JSON.stringify({ at: new Date(this.now()).toISOString(), event, loan: id, ...extra });
    fs.appendFileSync(path.join(this.dir, 'audit.log'), `${line}\n`, { mode: 0o600 });
  }

  readAudit(id = null) {
    let text;
    try {
      text = fs.readFileSync(path.join(this.dir, 'audit.log'), 'utf8');
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
    return text.split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((e) => !id || e.loan === id);
  }

  #recPath(id) { return path.join(this.dir, 'loans', `${id}.json`); }
  #keyPath(id) { return path.join(this.dir, 'keys', `${id}.key`); }
  #devicePath(id) { return path.join(this.dir, 'keys', `${id}.device`); }

  #deviceHash(id) {
    try {
      return fs.readFileSync(this.#devicePath(id));
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
  }

  isBound(id) {
    return ID.test(id) && this.#deviceHash(id) !== null;
  }

  // True when the loan is not bound yet, or the token belongs to its device.
  authorize(id, token) {
    const bound = this.#deviceHash(id);
    if (!bound) return true;
    return Boolean(token) && timingSafeEqual(bound, hashToken(token));
  }

  // Binds the loan to a fresh device token. The 'wx' flag makes the first
  // claim win even with several processes racing; losers get null.
  #claim(id) {
    const token = randomBytes(32).toString('hex');
    try {
      fs.writeFileSync(this.#devicePath(id), hashToken(token), { mode: 0o600, flag: 'wx' });
      return token;
    } catch (e) {
      if (e.code === 'EEXIST') return null;
      throw e;
    }
  }

  // Lets the borrower open the loan again from a new browser.
  release(id) {
    const rec = this.get(id);
    if (!rec) return null;
    if (this.isBound(id)) this.audit('released', id);
    fs.rmSync(this.#devicePath(id), { force: true });
    return rec;
  }

  #write(rec) {
    const p = this.#recPath(rec.id);
    const tmp = `${p}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(rec, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, p);
  }

  #read(id) {
    if (!ID.test(id)) return null;
    try {
      return JSON.parse(fs.readFileSync(this.#recPath(id), 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
  }

  // startsOn: 'lend' (clock runs from now) or 'open' (clock runs from first open)
  // ---------- copies ----------
  // A book is known by the hash of its EPUB file. A book with a copy limit can
  // have only that many live loans at once, like copies on a shelf.

  #bookPath(bookId) { return path.join(this.dir, 'books', `${bookId}.json`); }

  book(bookId) {
    if (!/^[a-f0-9]{32}$/.test(bookId)) return null;
    try {
      return JSON.parse(fs.readFileSync(this.#bookPath(bookId), 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
  }

  // copies: a positive integer, or null for no limit.
  setCopies(bookId, title, copies) {
    if (copies !== null && !(Number.isInteger(copies) && copies > 0)) throw new Error('Copies must be a whole number above zero, or "unlimited"');
    const book = { ...(this.book(bookId) || { id: bookId, addedAt: this.now() }), title, copies };
    fs.writeFileSync(this.#bookPath(bookId), JSON.stringify(book, null, 2), { mode: 0o600 });
    return book;
  }

  books() {
    return fs.readdirSync(path.join(this.dir, 'books'))
      .filter((f) => /^[a-f0-9]{32}\.json$/.test(f))
      .map((f) => this.book(f.slice(0, 32)))
      .sort((a, b) => a.title.localeCompare(b.title));
  }

  // Who has the book now, how many copies are free, and when the next comes back.
  availability(bookId) {
    const book = this.book(bookId);
    const out = this.list().filter((r) => r.bookId === bookId && !r.burnedAt);
    const copies = book ? book.copies : null;
    const dues = out.map(dueBack).filter((t) => t !== null).sort((a, b) => a - b);
    const free = copies === null ? Infinity : Math.max(0, copies - out.length);
    const holds = (book && book.holds) || [];
    return {
      copies,
      out,
      free,
      nextBack: dues.length ? dues[0] : null,
      dues,
      holds,                                   // the queue, first in line first
      ready: holds.filter((h) => h.readyAt),   // those a free copy is being held for
    };
  }

  // ---------- the queue ----------
  // A free copy is held for whoever is first in line. They get pickupMs from
  // the moment it came free; after that the hold lapses and the next person
  // is up. Call under the book lock.
  #settle(bookId) {
    const book = this.book(bookId);
    if (!book || !book.holds || !book.holds.length) return book;
    const now = this.now();
    let changed = false;
    const lapsed = book.holds.filter((h) => h.readyAt && now >= h.readyAt + h.pickupMs);
    if (lapsed.length) {
      book.holds = book.holds.filter((h) => !lapsed.includes(h));
      for (const h of lapsed) this.audit('hold-lapsed', bookId, { borrower: h.borrower });
      changed = true;
    }
    const out = this.list().filter((r) => r.bookId === bookId && !r.burnedAt).length;
    const free = book.copies === null ? book.holds.length : Math.max(0, book.copies - out);
    for (const h of book.holds.slice(0, free)) {
      if (h.readyAt) continue;
      h.readyAt = now;
      this.audit('hold-ready', bookId, { borrower: h.borrower });
      changed = true;
    }
    // A copy that was lent out of turn is no longer being held for anyone.
    for (const h of book.holds.slice(free)) {
      if (h.readyAt) { h.readyAt = null; changed = true; }
    }
    if (changed) fs.writeFileSync(this.#bookPath(bookId), JSON.stringify(book, null, 2), { mode: 0o600 });
    return book;
  }

  // Adds a borrower to the end of the line. Returns their place (1 = next).
  hold(bookId, borrower, pickupMs) {
    if (!borrower || !borrower.trim()) throw new Error('Say who is waiting: --to <borrower>');
    return this.#withBookLock(bookId, () => {
      const book = this.#settle(bookId);
      if (!book || book.copies === null) throw new Error('This book has no copy limit, so there is nothing to wait for. Lend it.');
      const a = this.availability(bookId);
      if (a.free > a.holds.length) throw new Error('A copy is free right now. Lend it instead of holding.');
      if (a.out.some((r) => sameBorrower(r.borrower, borrower))) throw new Error(`${borrower} already has this book.`);
      const at = a.holds.findIndex((h) => sameBorrower(h.borrower, borrower));
      if (at >= 0) throw new Error(`${borrower} is already in line, number ${at + 1}.`);
      book.holds = [...a.holds, { borrower: borrower.trim(), at: this.now(), pickupMs, readyAt: null }];
      fs.writeFileSync(this.#bookPath(bookId), JSON.stringify(book, null, 2), { mode: 0o600 });
      this.audit('hold', bookId, { borrower: borrower.trim() });
      return { position: book.holds.length, availability: this.availability(bookId) };
    });
  }

  // Takes a borrower out of the line. Returns false if they were not in it.
  unhold(bookId, borrower) {
    return this.#withBookLock(bookId, () => {
      const book = this.#settle(bookId);
      const holds = (book && book.holds) || [];
      const rest = holds.filter((h) => !sameBorrower(h.borrower, borrower));
      if (rest.length === holds.length) return false;
      book.holds = rest;
      fs.writeFileSync(this.#bookPath(bookId), JSON.stringify(book, null, 2), { mode: 0o600 });
      this.audit('unhold', bookId, { borrower });
      this.#settle(bookId);
      return true;
    });
  }

  // Brings a book's queue up to date and returns its availability.
  settle(bookId) {
    const book = this.book(bookId);
    if (book && book.holds && book.holds.length) this.#withBookLock(bookId, () => this.#settle(bookId));
    return this.availability(bookId);
  }

  // One lender at a time per book, across processes: mkdir is atomic.
  #withBookLock(bookId, fn) {
    const lock = path.join(this.dir, 'books', `${bookId}.lock`);
    for (let tries = 0; ; tries++) {
      try {
        fs.mkdirSync(lock);
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        let age = 0;
        try { age = Date.now() - fs.statSync(lock).mtimeMs; } catch { continue; }
        if (age > 30000) { fs.rmSync(lock, { recursive: true, force: true }); continue; } // left by a crashed lend
        if (tries > 600) throw new Error('Another lend of this book is taking too long. Try again.');
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
      }
    }
    try {
      return fn();
    } finally {
      fs.rmSync(lock, { recursive: true, force: true });
    }
  }

  // chapterCount/resourceCount: how the book was split (see buildLoanEpub).
  // borrower: a label only the library understands (a card number, a name).
  // bookId: which book this is a copy of; enforces that book's copy limit.
  // pickupMs: a loan that starts on first open is taken back if not opened in this time.
  create(opts) {
    if (!(opts.durationMs > 0)) throw new Error('Loan duration must be positive');
    if (!opts.bookId) return this.#create(opts);
    return this.#withBookLock(opts.bookId, () => {
      const book = this.#settle(opts.bookId);
      const a = this.availability(opts.bookId);
      const who = opts.borrower ? { borrower: opts.borrower } : {};
      if (a.free < 1) {
        this.audit('copies-out', opts.bookId, { title: opts.title, ...who });
        throw new CopiesOutError(a);
      }
      // Free copies go to the front of the line first; only what is left over is open to anyone.
      const place = a.holds.findIndex((h) => sameBorrower(h.borrower, opts.borrower));
      const theirTurn = place >= 0 && place < a.free;
      if (!theirTurn && a.free <= a.holds.length) {
        if (!opts.jumpQueue) {
          this.audit('reserved', opts.bookId, { title: opts.title, ...who });
          throw new ReservedError(a);
        }
        this.audit('queue-jumped', opts.bookId, { title: opts.title, ...who });
      }
      const made = this.#create(opts);
      if (place >= 0) {
        book.holds = a.holds.filter((_, i) => i !== place);
        fs.writeFileSync(this.#bookPath(opts.bookId), JSON.stringify(book, null, 2), { mode: 0o600 });
      }
      this.#settle(opts.bookId); // the copy just lent may have been one held for the line
      return made;
    });
  }

  #create({ title, durationMs, startsOn = 'lend', chapterCount = 0, resourceCount = 0, borrower = null, bookId = null, pickupMs = null }) {
    const id = randomBytes(16).toString('hex');
    const key = randomBytes(32);
    const now = this.now();
    this.#storeKey(id, key);
    const rec = {
      id, title, durationMs, startsOn, chapterCount, resourceCount, borrower, bookId,
      createdAt: now,
      openBy: startsOn === 'open' && pickupMs ? now + pickupMs : null,
      openedAt: null,
      expiresAt: startsOn === 'lend' ? now + durationMs : null,
      burnedAt: null,
      reason: null,
    };
    this.#write(rec);
    this.#saveClock(true);
    this.audit('lent', id, { title, durationMs, startsOn, ...(borrower ? { borrower } : {}) });
    return { rec, key };
  }

  // Returns the record after enforcing expiry, or null if unknown.
  get(id) {
    const rec = this.#read(id);
    if (!rec || rec.burnedAt) return rec;
    if (rec.expiresAt !== null && this.now() >= rec.expiresAt) return this.burn(id, 'expired');
    if (rec.expiresAt === null && rec.openBy && this.now() >= rec.openBy) return this.burn(id, 'unclaimed');
    if (!fs.existsSync(this.#keyPath(id))) return this.burn(id, 'revoked');
    return rec;
  }

  // Hands out the key for a live loan, starting the clock on first open if needed.
  // token: the caller's device token, if it has one. Returns a new token when
  // this open is the one that binds the loan; denied when another device owns it.
  // meta: who is asking (ip), for the audit log only.
  open(id, token = null, meta = {}) {
    let rec = this.get(id);
    if (!rec || rec.burnedAt) return { rec, key: null };

    const deny = () => {
      this.audit('denied', id, { ...meta, action: 'open' });
      return { rec, key: null, denied: true };
    };
    let newToken = null;
    if (!this.authorize(id, token)) return deny();
    if (!this.isBound(id)) {
      newToken = this.#claim(id);
      if (!newToken && !this.authorize(id, token)) return deny();
      if (newToken) this.audit('bound', id, meta);
    }

    let key;
    try {
      key = this.#loadKey(id);
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
      return { rec: this.burn(id, 'revoked'), key: null };
    }
    if (rec.expiresAt === null) {
      rec = { ...rec, openedAt: this.now(), expiresAt: this.now() + rec.durationMs };
      this.#write(rec);
    } else if (rec.openedAt === null) {
      rec = { ...rec, openedAt: this.now() };
      this.#write(rec);
    }
    this.audit('opened', id, meta);
    return { rec, key, token: newToken };
  }

  // The master key for a loan that is live and held by this device, for
  // deriving resource keys. Unlike open(), never binds and never starts the clock.
  master(id, token) {
    const rec = this.get(id);
    if (!rec || rec.burnedAt) return { rec, key: null };
    if (!this.isBound(id) || !this.authorize(id, token)) return { rec, key: null, denied: true };
    try {
      return { rec, key: this.#loadKey(id) };
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
      return { rec: this.burn(id, 'revoked'), key: null };
    }
  }

  // Destroys the key. Overwrites before unlinking; on SSDs and copy-on-write
  // filesystems that is best effort, so keep the vault off backups.
  burn(id, reason, meta = {}) {
    const kp = this.#keyPath(id);
    try {
      const fd = fs.openSync(kp, 'r+');
      try {
        fs.writeSync(fd, Buffer.alloc(fs.fstatSync(fd).size));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.unlinkSync(kp);
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
    fs.rmSync(this.#devicePath(id), { force: true });
    const rec = this.#read(id);
    if (!rec) return null;
    if (rec.burnedAt) return rec;
    const burnedAt = reason === 'expired' && rec.expiresAt !== null ? rec.expiresAt
      : reason === 'unclaimed' && rec.openBy ? rec.openBy
        : this.now();
    const out = { ...rec, burnedAt, reason };
    this.#write(out);
    this.audit('burned', id, { ...meta, reason });
    return out;
  }

  // The loans a watermark names: mark is the first 10 hex digits of the id.
  // Usually one; a large vault can have several sharing those digits.
  // Burned loans are found too; their records outlive their keys.
  findByMark(mark) {
    if (!/^[a-f0-9]{10}$/.test(mark)) return [];
    return fs.readdirSync(path.join(this.dir, 'loans'))
      .filter((f) => f.startsWith(mark) && /^[a-f0-9]{32}\.json$/.test(f))
      .map((f) => this.get(f.slice(0, 32)));
  }

  list() {
    return fs.readdirSync(path.join(this.dir, 'loans'))
      .filter((f) => /^[a-f0-9]{32}\.json$/.test(f))
      .map((f) => this.get(f.slice(0, 32)))
      .filter(Boolean)
      .sort((a, b) => a.createdAt - b.createdAt);
  }

  // Burns every loan whose time is up. Called on a timer by the server.
  sweep() {
    this.#saveClock();
    for (const b of this.books()) if (b.holds && b.holds.length) this.settle(b.id);
    const burned = [];
    for (const f of fs.readdirSync(path.join(this.dir, 'loans'))) {
      if (!/^[a-f0-9]{32}\.json$/.test(f)) continue;
      const rec = this.#read(f.slice(0, 32));
      if (!rec || rec.burnedAt) continue;
      if (rec.expiresAt !== null && this.now() >= rec.expiresAt) burned.push(this.burn(rec.id, 'expired'));
      else if (rec.expiresAt === null && rec.openBy && this.now() >= rec.openBy) burned.push(this.burn(rec.id, 'unclaimed'));
    }
    return burned;
  }
}

export function stateOf(rec) {
  if (rec.burnedAt) return 'burned';
  return rec.expiresAt === null ? 'waiting' : 'active';
}
