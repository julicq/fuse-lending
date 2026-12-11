#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { inspectEpub } from '../lib/epub.js';
import { bookIdOf, checkServerUrl, formatDuration, lendBook, parseDuration, traceBytes } from '../lib/library.js';
import { createServer } from '../lib/server.js';
import { CopiesOutError, dueBack, ReservedError, stateOf, Vault } from '../lib/vault.js';
import { markCode } from '../lib/watermark.js';

export { formatDuration, parseDuration };

const USAGE = `fuse: lend EPUBs that burn when the loan ends

  fuse lend <book.epub> --for <time> [--to <borrower>] [--from-open]
                        [--server <url>] [--out <file>] [--no-notice]
  fuse copies <book.epub> <n|unlimited>
                           how many copies of this book may be out at once
  fuse books               every book with a copy limit: out, free, next due back
  fuse hold <book.epub> --to <borrower>
                           put them in line for the next free copy
  fuse unhold <book.epub> --to <borrower>
                           take them out of the line
  fuse trace <file>        whose copy is this? reads the loan mark out of leaked
                           text: a .txt, .html or .epub file, or - for stdin
  fuse list
  fuse revoke <loan-id>
  fuse release <loan-id>   let the borrower reopen from a new browser
  fuse log [loan-id]       what happened: lent, bound, opened, denied, burned
  fuse serve [--port 8080] [--host 127.0.0.1] [--origin <public address>] [--docs]

  --for        loan length: 30s, 15m, 2h, 14d, or combined like 1d12h
  --to         who borrows it: a card number or name. Stays in the vault; the
               file carries only the loan id. "fuse trace" shows it.
  --no-notice  leave out the visible "Library loan ..." line under each
               chapter (the hidden mark stays)
  --jump-queue lend a free copy even though it is held for someone in line
  --hold-for   with "hold": how long a free copy waits for them before the
               next in line is up (default 3d)
  --from-open  start the clock when the reader first opens the book,
               not when you lend it
  --pickup     with --from-open: how long they have to open it before the
               copy goes back on the shelf (default 3d; "never" to wait forever)
  --server     address readers will open the book at
               (default http://localhost:8080; must be https unless local)
  Each loan opens in one browser only: the first one to open it.

  --chapter-burst, --chapter-every
               for "serve": how fast new chapters unlock. Default: 6 at once,
               then one every 15s. A reader never notices; a scraper does.
  --docs       for "serve": show Swagger UI at /docs. The API description is
               always at /api/openapi.json.
  --origin     for "serve" behind a reverse proxy: the public https address.
               Pins the cross-site check to it, marks cookies Secure, sends HSTS.
  --data       vault folder (default ./fuse-data, or $FUSE_DATA)

  Set FUSE_VAULT_SECRET (or FUSE_VAULT_SECRET_FILE, a path) to encrypt the keys
  in the vault. Every command then needs it. Make one: openssl rand -base64 32

  Set FUSE_ADMIN_TOKEN (or FUSE_ADMIN_TOKEN_FILE) before "serve" to turn on the
  admin API: every command above as an HTTP endpoint under /api/admin.
`;

// The secret comes from the environment only: a command-line flag would show
// up in the process list and in shell history.
function readSecret(name) {
  if (process.env[name]) return process.env[name];
  if (process.env[`${name}_FILE`]) return fs.readFileSync(process.env[`${name}_FILE`], 'utf8').trim();
  return null;
}

const holder = (r) => r.borrower || `loan ${r.id.slice(0, 8)}`;

function dueText(r) {
  const due = dueBack(r);
  if (due === null) return 'not opened yet, no return date';
  return r.expiresAt === null ? `not opened yet, back by ${new Date(due).toLocaleString()} at the latest` : `due back ${new Date(due).toLocaleString()}`;
}

const untilText = (h) => new Date(h.readyAt + h.pickupMs).toLocaleString();

// When the person at this place in line (0 = first) can expect a copy:
// the returns are handed out in order, one per person waiting.
function expectText(a, place) {
  if (place < a.free) return 'a copy is ready for them now';
  const due = a.dues[place - a.free];
  return due === undefined ? 'after those ahead of them, no date yet' : `expect a copy around ${new Date(due).toLocaleString()}`;
}

function queueLines(a) {
  return a.holds.map((h, i) => `  ${i + 1}. ${h.borrower}: ${h.readyAt ? `a copy is held for them until ${untilText(h)}` : expectText(a, i)}`);
}

function reservedMessage(title, a, file, opts) {
  const n = a.ready.length;
  const lines = [`${a.free === 1 ? 'The free copy' : `The ${a.free} free copies`} of "${title}" ${a.free === 1 ? 'is' : 'are'} held for the line. Nothing was lent.`];
  lines.push(...queueLines(a));
  const first = a.ready[0];
  if (first) lines.push(`Lend to the first in line:  fuse lend "${file}" --for ${opts.for} --to "${first.borrower}"`);
  const place = a.holds.findIndex((h) => opts.to && h.borrower.toLowerCase() === opts.to.trim().toLowerCase());
  if (place >= 0) lines.push(`${opts.to} is number ${place + 1} in line; it is not their turn yet.`);
  else lines.push(opts.to ? `To put ${opts.to} in line:  fuse hold "${file}" --to "${opts.to}"` : `To put someone in line:  fuse hold "${file}" --to <borrower>`);
  lines.push('To lend out of turn anyway, add --jump-queue.');
  return lines.join('\n');
}

function copiesOutMessage(title, a, file) {
  const lines = [`${a.copies === 1 ? `The only copy of "${title}" is` : `All ${a.copies} copies of "${title}" are`} out. Nothing was lent.`];
  for (const r of [...a.out].sort((x, y) => (dueBack(x) ?? Infinity) - (dueBack(y) ?? Infinity))) {
    lines.push(`  ${holder(r)}: ${dueText(r)}`);
  }
  lines.push(a.nextBack !== null
    ? `The next copy is free ${new Date(a.nextBack).toLocaleString()}, or sooner if it is returned.`
    : 'No copy has a return date yet. Free one with: fuse revoke <loan-id>');
  if (a.holds.length) lines.push(`${a.holds.length} waiting in line:`, ...queueLines(a));
  lines.push(`To wait for a copy:  fuse hold "${file}" --to <borrower>`);
  return lines.join('\n');
}

async function copies(vault, file, count) {
  if (!file) throw new Error('Name the book: fuse copies <book.epub> <n|unlimited>');
  const original = fs.readFileSync(file);
  const { title } = await inspectEpub(original);
  const bookId = bookIdOf(original);
  if (count !== undefined) {
    const n = count === 'unlimited' ? null : Number(count);
    vault.setCopies(bookId, title, n);
  }
  const a = vault.settle(bookId);
  if (a.copies === null) return console.log(`"${title}": no copy limit. ${a.out.length} out now.`);
  console.log(`"${title}": ${a.copies} ${a.copies === 1 ? 'copy' : 'copies'}, ${a.out.length} out, ${a.free} free.`);
  for (const r of a.out) console.log(`  ${holder(r)}: ${dueText(r)}`);
  if (a.holds.length) console.log(`In line:\n${queueLines(a).join('\n')}`);
}

async function hold(vault, file, opts, remove) {
  if (!file) throw new Error(`Name the book: fuse ${remove ? 'unhold' : 'hold'} <book.epub> --to <borrower>`);
  if (!opts.to) throw new Error('Say who: --to <borrower>');
  const original = fs.readFileSync(file);
  const { title } = await inspectEpub(original);
  const bookId = bookIdOf(original);
  if (remove) {
    if (!vault.unhold(bookId, opts.to)) throw new Error(`${opts.to} is not in line for "${title}".`);
    return console.log(`${opts.to} is no longer in line for "${title}".`);
  }
  const { position, availability: a } = vault.hold(bookId, opts.to, parseDuration(opts['hold-for']));
  console.log(`${opts.to} is number ${position} in line for "${title}": ${expectText(a, position - 1)}.`);
  console.log(`  When a copy comes free it is held for them for ${formatDuration(parseDuration(opts['hold-for']))}. See who is up with: fuse books`);
}

function books(vault) {
  const all = vault.books().filter((b) => b.copies !== null);
  if (!all.length) return console.log('No book has a copy limit yet. Set one with: fuse copies <book.epub> 3');
  for (const b of all) {
    const a = vault.settle(b.id);
    const open = a.free - a.ready.length;
    const next = open > 0 ? 'available now' : a.free > 0 ? 'held for the line' : a.nextBack !== null ? `next free ${new Date(a.nextBack).toLocaleString()}` : 'no return date yet';
    console.log(`${b.title}: ${a.out.length} of ${b.copies} out, ${a.free} free (${next})${a.holds.length ? `, ${a.holds.length} in line` : ''}`);
    for (const h of a.ready) console.log(`  Ready for ${h.borrower}: lend it by ${untilText(h)}`);
  }
}

async function lend(vault, file, opts) {
  if (!file) throw new Error('Name the EPUB to lend: fuse lend <book.epub> --for 14d');
  if (!opts.for) throw new Error('Say how long the loan lasts: --for 14d');
  const durationMs = parseDuration(opts.for);
  const server = checkServerUrl(opts.server);
  const original = fs.readFileSync(file);
  const startsOn = opts['from-open'] ? 'open' : 'lend';
  let lent;
  try {
    lent = await lendBook(vault, original, {
      durationMs, startsOn, server,
      pickupMs: opts.pickup === 'never' ? null : parseDuration(opts.pickup),
      borrower: opts.to, notice: !opts['no-notice'], jumpQueue: opts['jump-queue'],
    });
  } catch (e) {
    const { title } = e.availability ? await inspectEpub(original) : {};
    if (e instanceof CopiesOutError) throw new Error(copiesOutMessage(title, e.availability, file));
    if (e instanceof ReservedError) throw new Error(reservedMessage(title, e.availability, file, opts));
    throw e;
  }
  const { rec, title, bookId } = lent;
  const out = opts.out || path.join(path.dirname(file),
    `${path.basename(file, path.extname(file))}.loan-${rec.id.slice(0, 8)}.epub`);
  fs.writeFileSync(out, lent.file);

  console.log(`Lent "${title}"${opts.to ? ` to ${opts.to}` : ''} for ${formatDuration(durationMs)}.`);
  console.log(startsOn === 'open'
    ? `  Clock starts when the reader first opens it.${rec.openBy ? ` Unopened, it goes back on ${new Date(rec.openBy).toLocaleString()}.` : ''}`
    : `  Burns at ${new Date(rec.expiresAt).toLocaleString()}.`);
  const a = vault.availability(bookId);
  if (a.copies !== null) console.log(`  Copies:    ${a.out.length} of ${a.copies} out now`);
  console.log(`  Loan id:   ${rec.id}`);
  console.log(`  Mark:      ${markCode(rec.id)} (woven into the text; see "fuse trace")`);
  console.log(`  Give them: ${out}`);
  console.log(`  They read it at ${server}/ (keep "fuse serve" running there)`);
}

function list(vault) {
  const loans = vault.list();
  if (!loans.length) return console.log('No loans yet. Lend one with: fuse lend <book.epub> --for 14d');
  for (const r of loans) {
    const state = stateOf(r);
    const when = state === 'burned'
      ? `${r.reason} ${new Date(r.burnedAt).toLocaleString()}`
      : state === 'waiting'
        ? `not opened yet, ${formatDuration(r.durationMs)} once opened${r.openBy ? `, goes back ${new Date(r.openBy).toLocaleString()}` : ''}`
        : `burns ${new Date(r.expiresAt).toLocaleString()}`;
    const device = state === 'burned' ? '' : vault.isBound(r.id) ? ', bound to a browser' : '';
    console.log(`${r.id}  ${state.padEnd(7)}  ${r.title}  (${r.borrower ? `to ${r.borrower}, ` : ''}${when}${device})`);
  }
}

async function trace(vault, file) {
  if (!file) throw new Error('Name the file to check: fuse trace <file>, or - to read stdin');
  const { marks, damaged } = await traceBytes(vault, file === '-' ? fs.readFileSync(0) : fs.readFileSync(file));
  if (!marks.length) {
    console.log('No loan marks found.');
    console.log(damaged
      ? `  ${damaged} damaged marks were seen: the text was probably cut or edited. Try a longer passage.`
      : '  That proves little: the hidden mark is easy to strip, and a screenshot or retyped text never has it.');
    return;
  }
  for (const m of marks) {
    console.log(`Mark ${m.code}: ${m.hidden} intact hidden mark${m.hidden === 1 ? '' : 's'}, ${m.visible} visible notice${m.visible === 1 ? '' : 's'}`);
    if (!m.loans.length) { console.log('  Not a loan from this vault.'); continue; }
    if (m.loans.length > 1) console.log(`  ${m.loans.length} loans share this mark; it is one of them:`);
    for (const rec of m.loans) {
      console.log(`  Loan:     ${rec.id}`);
      console.log(`  Title:    ${rec.title}`);
      console.log(`  Lent to:  ${rec.borrower || '(no borrower recorded; lend with --to next time)'}`);
      console.log(`  Lent on:  ${new Date(rec.createdAt).toLocaleString()}`);
      console.log(`  State:    ${rec.burnedAt ? `burned, ${rec.reason} ${new Date(rec.burnedAt).toLocaleString()}` : stateOf(rec)}`);
    }
    if (m.hidden === 0) console.log('  Only the visible notice matched. It is plain text anyone can type, so treat it as a hint.');
  }
}

function serve(vault, opts) {
  const port = Number(opts.port);
  const server = createServer(vault, {
    origin: opts.origin ? checkServerUrl(opts.origin) : null,
    chapterBurst: Number(opts['chapter-burst']),
    chapterEveryMs: parseDuration(opts['chapter-every']),
    adminToken: readSecret('FUSE_ADMIN_TOKEN'),
    docs: opts.docs,
  });
  server.listen(port, opts.host, () => {
    const at = `http://${opts.host === '0.0.0.0' ? 'localhost' : opts.host}:${port}`;
    console.log(`Fuse is serving loans at ${at}/`);
    console.log(`Admin API: ${readSecret('FUSE_ADMIN_TOKEN') ? 'on, at /api/admin' : 'off (set FUSE_ADMIN_TOKEN to turn it on)'}`);
    console.log(`API docs:  ${opts.docs ? `${at}/docs` : `${at}/api/openapi.json (add --docs for Swagger UI)`}`);
    console.log(`Vault: ${path.resolve(vault.dir)} (${vault.encrypted ? 'keys encrypted' : 'keys NOT encrypted: set FUSE_VAULT_SECRET'})`);
  });
}

async function main(argv) {
  const { values: opts, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      for: { type: 'string' },
      to: { type: 'string' },
      pickup: { type: 'string', default: '3d' },
      'jump-queue': { type: 'boolean', default: false },
      'hold-for': { type: 'string', default: '3d' },
      'no-notice': { type: 'boolean', default: false },
      'from-open': { type: 'boolean', default: false },
      server: { type: 'string', default: 'http://localhost:8080' },
      out: { type: 'string' },
      data: { type: 'string', default: process.env.FUSE_DATA || './fuse-data' },
      port: { type: 'string', default: '8080' },
      host: { type: 'string', default: '127.0.0.1' },
      origin: { type: 'string' },
      docs: { type: 'boolean', default: false },
      'chapter-burst': { type: 'string', default: '6' },
      'chapter-every': { type: 'string', default: '15s' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [cmd, arg, arg2] = positionals;
  if (opts.help || !cmd) return console.log(USAGE);

  const vault = new Vault(opts.data, { secret: readSecret('FUSE_VAULT_SECRET') });
  if (vault.migrated) console.error(`Encrypted ${vault.migrated} existing key${vault.migrated === 1 ? '' : 's'} with the vault secret.`);
  if (cmd === 'lend') return lend(vault, arg, opts);
  if (cmd === 'list') return list(vault);
  if (cmd === 'copies') return copies(vault, arg, arg2);
  if (cmd === 'books') return books(vault);
  if (cmd === 'hold') return hold(vault, arg, opts, false);
  if (cmd === 'unhold') return hold(vault, arg, opts, true);
  if (cmd === 'trace') return trace(vault, arg);
  if (cmd === 'serve') return serve(vault, opts);
  if (cmd === 'log') {
    const events = vault.readAudit(arg || null);
    if (!events.length) return console.log('Nothing logged yet.');
    for (const { at, event, loan, ...rest } of events) {
      const detail = Object.entries(rest).map(([k, v]) => `${k}=${v}`).join(' ');
      console.log(`${at}  ${event.padEnd(8)}  ${loan}  ${detail}`);
    }
    return;
  }
  if (cmd === 'revoke') {
    if (!vault.get(arg ?? '')) throw new Error(`No loan with id "${arg}". See: fuse list`);
    const rec = vault.burn(arg, 'revoked');
    return console.log(`Revoked "${rec.title}". Its key is destroyed.`);
  }
  if (cmd === 'release') {
    const rec = vault.get(arg ?? '');
    if (!rec) throw new Error(`No loan with id "${arg}". See: fuse list`);
    if (rec.burnedAt) throw new Error(`"${rec.title}" has already burned. Lend a new copy instead.`);
    vault.release(arg);
    return console.log(`Released "${rec.title}". The next browser to open it gets it. The clock keeps running.`);
  }
  throw new Error(`Unknown command "${cmd}".\n\n${USAGE}`);
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(`fuse: ${e.message}`);
    process.exit(1);
  });
}
