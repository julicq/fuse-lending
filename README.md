# Fuse

Lend an EPUB for a fixed time, like a library loan. When the time is up, the
book's key is destroyed, the reader shows "This book will self-destruct in 5
seconds", and the page burns. The file the borrower holds can never be opened
again, in this reader or any other.

## Try it (about 2 minutes)

```bash
node examples/make-sample.js sample.epub
node bin/fuse.js lend sample.epub --for 1m --from-open
node bin/fuse.js serve
```

Open http://localhost:8080/, choose `sample.loan-XXXXXXXX.epub`, accept, and wait a minute.

## Commands

| Command | What it does |
| --- | --- |
| `fuse lend <book.epub> --for 14d` | Seals the book and writes a loan file to give the borrower |
| `--to "card 1042"` | Records who borrows it. Stays in the vault; the file carries only the loan id |
| `--no-notice` | Leaves out the visible "Library loan ..." line under each chapter |
| `fuse trace <file>` | Reads the loan mark out of leaked text (.txt, .html, .epub, or `-` for stdin) and shows the loan and borrower |
| `--from-open` | Clock starts at first open instead of at lending |
| `--pickup 3d` | With `--from-open`: unopened after this long, the copy goes back on the shelf (default 3d; `never` to wait forever) |
| `fuse copies <book.epub> 3` | Sets how many copies of this book may be out at once (`unlimited` removes the limit) |
| `fuse books` | Every limited book: how many out, how many free, when the next is due back, who a free copy is held for |
| `fuse hold <book.epub> --to "card 7"` | Puts them in line for the next free copy (`--hold-for 3d`: how long a free copy waits for them) |
| `fuse unhold <book.epub> --to "card 7"` | Takes them out of the line |
| `lend --jump-queue` | Lends a free copy even though it is held for someone in line |
| `--server https://books.example.org` | Address the borrower reads at (https required unless localhost) |
| `fuse list` | Shows every loan and when it burns |
| `fuse revoke <id>` | Burns a loan now |
| `fuse release <id>` | Lets the borrower reopen from a new browser (lost cookies, new laptop); the clock keeps running |
| `fuse log [id]` | Shows the audit trail: lent, bound, opened, denied, released, burned, with IP |
| `fuse serve` | Runs the key server and the reader |
| `--origin https://books.example.org` | For `serve` behind a reverse proxy: pins the cross-site check, forces Secure cookies, sends HSTS |

Requires Node 20.15 or newer. No dependencies. Tests: `npm test`.

## How it works

1. `lend` makes a random 256-bit master key for this one loan. Every file of
   the book (each chapter, stylesheet, image, font) is sealed on its own with
   AES-256-GCM under its own key, derived from the master key with HKDF. A
   sealed index says which file is which.
2. The loan file is still a valid EPUB. Ordinary e-readers show a single page
   saying the book is on loan and where to read it. The sealed files ride
   inside under numbered names; titles and file names are not visible.
3. The master key never leaves the vault (`fuse-data/keys/<id>.key`). Opening
   the book yields only the index key. The reader then asks for each chapter's
   key as the borrower turns to it. Keys travel wrapped (ECDH P-256, HKDF,
   AES-GCM) for a one-time key the reader generates, and are unwrapped into
   non-extractable WebCrypto keys. Only the chapter on screen is decrypted;
   the previous one is released.
   New chapters unlock at a reading pace: 6 at once, then one every 15 seconds
   (`serve --chapter-burst`, `--chapter-every`). Chapters already read stay
   open. A reader never notices; bulk extraction is slowed and shows up in
   `fuse log` as `throttled`.
4. The server sweeps every second. At expiry it overwrites and deletes the key.
   Without the key every copy of the loan file is ciphertext.
5. The reader keeps its own countdown (wall clock and monotonic clock, whichever
   ends first), checks in with the server every 15 seconds, warns at 5 seconds,
   wipes the decrypted book from memory and plays the burn.

6. Each loan opens in one browser only. The first open gets a random device
   token in an HttpOnly, SameSite=Strict cookie scoped to that loan's API path;
   the vault keeps only its SHA-256 (`keys/<id>.device`). Any other browser gets
   "already open in another browser", and only the holding browser can return
   the loan early. After `fuse release`, the next browser to open it takes it
   over and the old one closes the book on its next check-in.

Book pages render in a sandboxed iframe with scripts stripped and blocked by CSP.

## HTTP API and Swagger

Every command is also an HTTP endpoint, described in OpenAPI 3.1.

```bash
export FUSE_ADMIN_TOKEN="$(openssl rand -base64 32)"
node bin/fuse.js serve --docs
```

- **Swagger UI:** http://localhost:8080/docs. Press Authorize and paste the token.
- **The description itself:** `/api/openapi.json` on the server, and
  [docs/openapi.json](docs/openapi.json) in this repository.

| Command | Endpoint |
| --- | --- |
| `lend` | `POST /api/admin/loans?for=14d` (body: the EPUB; answer: the loan file) |
| `list` | `GET /api/admin/loans` |
| `revoke` | `POST /api/admin/loans/{id}/revoke` |
| `release` | `POST /api/admin/loans/{id}/release` |
| `copies` | `POST /api/admin/books?copies=3` (body: the EPUB), `PUT /api/admin/books/{bookId}` |
| `books` | `GET /api/admin/books` |
| `hold` | `POST /api/admin/books/{bookId}/holds` |
| `unhold` | `POST /api/admin/books/{bookId}/holds/cancel` |
| `log` | `GET /api/admin/log` |
| `trace` | `POST /api/admin/trace` (body: the leaked text or file) |

```bash
curl -H "Authorization: Bearer $FUSE_ADMIN_TOKEN" -H "X-Fuse-Borrower: card%201042" \
     --data-binary @book.epub -o loan.epub "http://localhost:8080/api/admin/loans?for=14d"
```

What to know:

- **Off by default.** Without `FUSE_ADMIN_TOKEN` (or `FUSE_ADMIN_TOKEN_FILE`)
  every `/api/admin` path answers 404. The token must be at least 24 characters.
- **The token is the whole key to the library**: it can lend, revoke and read
  borrower labels. Keep it out of the repository and out of shell history,
  and serve the API over https only.
- **Swagger UI is opt-in** (`--docs`) because the page loads its script from
  a CDN (jsDelivr). It is pinned to one version and checked against its hash,
  and only `/docs` may load it; the reading page allows no third-party code.
- The borrower travels in a header, URL-encoded, so it stays out of access logs.
- After changing `lib/openapi.js`, run `npm run openapi` to refresh
  `docs/openapi.json`. A test fails if they differ, and another checks that
  every documented path is really served.

## Copies

A library owns a number of copies. Tell Fuse how many:

```bash
node bin/fuse.js copies book.epub 3
```

From then on `lend` refuses a fourth loan and says who has the book and when
the next copy is due:

```
All 3 copies of "Title" are out. Nothing was lent.
  card 7: not opened yet, back by 12/21/2026 at the latest
  card 1042: due back 12/25/2026
The next copy is free 12/21/2026, or sooner if it is returned.
```

A copy is free again the moment its loan ends, however it ends: time runs out,
the reader returns it, you revoke it, or a `--from-open` loan is never opened
within its pickup time. A book is recognised by the exact bytes of its EPUB
file; a re-exported or edited file counts as a different book. Books without a
limit lend freely. Lowering a limit never takes a copy back from a reader.
### The line

When every copy is out, put the reader in line:

```bash
node bin/fuse.js hold book.epub --to "card 7"
```

- A copy that comes free is held for whoever is first in line. `fuse books`
  shows it: `Ready for card 7: lend it by 12/14/2026`. Fuse has no way to
  contact readers; telling them is up to you.
- While it is held, `lend` to anyone else is refused and names who is next.
  Lending to the person it is held for works as usual and takes them out of
  the line.
- They have 3 days (`--hold-for`) from the moment the copy came free. After
  that the hold lapses and the next in line is up. Time spent waiting in line
  does not count.
- Copies beyond the number of people in line stay open to anyone.
- `--jump-queue` lends out of turn on purpose; it is logged as `queue-jumped`.
- Readers are matched by the exact `--to` label, ignoring case. "card 7" and
  "Card 7" are the same reader; "card 7" and "card seven" are not.

## Watermark

Every lent copy is different. `lend` weaves the loan's mark into the text
before sealing it, so whatever a borrower extracts is already marked.

- **Hidden mark.** One zero-width character after each space between words,
  repeating the first 10 hex digits of the loan id with a checksum. Invisible,
  changes no layout, and survives copy-paste, saving as HTML or text, and
  repackaging as a new EPUB. Any unbroken passage of about 50 words is enough.
- **Visible notice.** A small line under each chapter: "Library loan
  3BE21-16F1A. This copy is traceable to its borrower." It deters, and it is
  what remains in a screenshot.

```bash
node bin/fuse.js trace leaked-chapter.html
```

prints the loan, its title, who it was lent to and when, even after the loan
has burned.

Know its limits: stripping the hidden mark takes one line of code for anyone
who knows it is there, and it is not in a screenshot or retyped text. A hit is
strong evidence of where a copy came from; no hit proves nothing. The mark
catches careless leaks, not careful ones. Text inside `pre` and `code` is not
marked. Browser find-in-page may miss phrases in some browsers because of the
hidden characters.

## Security model

What each kind of attacker can and cannot do.

| Attacker | Result |
| --- | --- |
| Has no loan file | Nothing. Loan ids are 128-bit random; the server reveals nothing without one. |
| Got a forwarded copy of the file | Cannot open it: the loan is bound to the first browser. The attempt is logged (`fuse log`). |
| Another website open in the borrower's browser | Cannot open, return or probe the loan: cross-site requests are refused (Origin and Sec-Fetch-Site checks, SameSite=Strict cookie). |
| Borrower, after expiry | Nothing. The key is destroyed; the file is ciphertext. |
| Borrower copying keys from DevTools Network or the JS console | Not possible: keys travel wrapped for a one-time ECDH key and are unwrapped into non-extractable CryptoKeys. Their bytes never exist in page script. |
| Borrower dumping the whole book from memory | The whole book is never there: one chapter is decrypted at a time, and the master key never reaches the browser. |
| Borrower who rewinds the server's clock (admin of the host) | Vault time never runs backwards; a rollback freezes it rather than extending loans. |
| Malicious EPUB content | Runs no script: tags are stripped, the iframe is sandboxed, CSP blocks script and network access. |
| Borrower who leaks text they copied or extracted | The text carries the loan's hidden mark and visible notice; `fuse trace` names the loan and borrower. A leaker who knows about the mark can strip it. |
| Borrower with a debugger, during the loan | **Can copy the chapters they open**, at the pace the server unlocks them, by hooking `crypto.subtle.decrypt` or saving the rendered pages. See below. |
| Someone without the admin token calling `/api/admin` | 401, or 404 when the admin API is off. The token is compared in constant time and never logged. |
| Someone who steals the vault folder or its backup | Nothing, if a vault secret is set: key files are AES-256-GCM wrapped under a key derived from the secret (scrypt). Without a secret, **they get every live key**. |
| Someone who steals the vault *and* the secret | **Gets every live key**, and from an old backup, keys of loans that have since burned. |

### What it does not protect against

- **A determined borrower during the loan.** The plain text has to exist in
  the borrower's browser to be read, so a debugger can capture it. Every DRM
  has this gap; commercial systems narrow it with closed, certified reader
  apps, which a web page cannot be. Fuse makes it take skill and time instead
  of a copy-paste, leaves a trace when someone rushes through every chapter,
  and guarantees only that the *file* dies on time.
- **Books that are mostly images.** Only chapter documents are held to the
  reading pace; images, styles and fonts have a loose limit, so a comic's
  pages can be collected faster than a novel's chapters.
- **The borrower moving their own cookie.** They can copy the device cookie
  out of their browser profile into another one. Clearing cookies or a private
  window locks the borrower out too; use `fuse release` for that.
- **Vault and secret stolen together.** Keep the secret away from the vault:
  an environment variable from your secret manager, never a file inside
  `fuse-data/` or the same backup. A backup that holds a key outlives that
  loan's burn, so a leaked secret plus an old backup revives burned loans.
- **The audit log and loan records are not encrypted.** `fuse-data/audit.log`
  and `fuse-data/loans/` hold titles, borrower labels, times and IP addresses
  in plain text.
- **Server must run.** If it is down at expiry, the key is burned on the next
  start or request; the server never hands out an expired key either way.

## Encrypting the vault

```bash
export FUSE_VAULT_SECRET="$(openssl rand -base64 32)"
```

Or point `FUSE_VAULT_SECRET_FILE` at a file holding it. Every command (`lend`,
`serve`, `list`, ...) then needs the secret. The first run with a secret
encrypts keys already in the vault. There is no recovery: lose the secret and
every live loan is unreadable. The secret is never written into the vault and
is not accepted as a command-line flag (flags show up in the process list).

## Deploying

Run `fuse serve --origin https://your-host` behind an HTTPS reverse proxy
(WebCrypto only works on https or localhost) and lend with
`--server https://your-host`. The host is baked into each loan file. Have the
proxy set `X-Forwarded-For` so the audit log shows real addresses.
