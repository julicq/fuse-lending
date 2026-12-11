<p align="center">
  <img src="docs/img/demo.gif" width="820" alt="A borrowed book counts down its last five seconds, burns away from the bottom of the page, and leaves a screen that says: This book has burned.">
</p>

<h1 align="center">Fuse</h1>

<p align="center">
  <b>Lend an EPUB like a library book. When the loan ends, it burns.</b>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1f262c" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20.15-1f262c" alt="Node 20.15 or newer">
  <img src="https://img.shields.io/badge/dependencies-0-e8a33d" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/tests-44%20passing-1f262c" alt="44 tests passing">
  <img src="https://img.shields.io/badge/API-OpenAPI%203.1-1f262c" alt="OpenAPI 3.1">
</p>

<p align="center">
  <a href="#try-it-in-two-minutes">Try it</a> |
  <a href="#who-it-is-for">Who it is for</a> |
  <a href="#how-it-works">How it works</a> |
  <a href="#commands">Commands</a> |
  <a href="#http-api-and-swagger">API</a> |
  <a href="#security-model">Security</a> |
  <a href="#faq">FAQ</a>
</p>

---

Fuse is a small, self-hosted lending desk for ebooks. You hand someone a file,
they read it in their browser, and when the time is up the book's key is
destroyed on your server. The file they still hold is noise, in this reader or
any other. On their screen the page gets a five-second warning and then
catches fire.

It is one Node.js program with no dependencies: no database, no build step,
nothing to `npm install`.

## Try it in two minutes

```bash
git clone https://github.com/julicq/fuse-lending.git
cd fuse-lending

node examples/make-sample.js sample.epub                    # a tiny DRM-free book
node bin/fuse.js lend sample.epub --for 1m --from-open      # lend it for one minute
node bin/fuse.js serve                                      # the reading room
```

Open <http://localhost:8080>, drop in the `sample.loan-XXXXXXXX.epub` that
`lend` just wrote, press **Accept and open**, and wait a minute.

Port 8080 taken? Add `--port 8081` to `serve` and `--server http://localhost:8081` to `lend`.

## Who it is for

| You are | You want to | Fuse gives you |
| --- | --- | --- |
| A school, club or small library | Lend the ebooks you own, a few copies at a time | Loan periods, a copy limit per book, a waiting line |
| An author or small press | Send review copies that stop working after the review window | Timed loans, one browser per loan, a mark in every copy |
| A course or workshop | Give material for the length of the course | Loans that start on first open and end on their own |
| A developer | An honest, readable example of lending DRM | About 3,400 lines of plain JavaScript, 44 tests, a threat model |

**It is not for you if** your readers must use a Kindle, Kobo or a reading app
of their choice, or need to read offline. A Fuse loan opens only in Fuse's own
web reader, with your server reachable. For certified DRM that works in
third-party apps, look at [Readium LCP](https://www.edrlab.org/readium-lcp/).

## What the borrower sees

<table>
  <tr>
    <td width="50%"><img src="docs/img/brief.png" alt="The briefing screen: the title, how long the loan lasts, and an Accept and open button"></td>
    <td width="50%"><img src="docs/img/read.png" alt="The reading view: a chapter of the book, a countdown, and a burning fuse across the top"></td>
  </tr>
  <tr>
    <td><b>1. The briefing.</b> What they are borrowing, for how long, and what happens at the end.</td>
    <td><b>2. Reading.</b> The fuse across the top burns down with the time left.</td>
  </tr>
  <tr>
    <td><img src="docs/img/warning.png" alt="A banner over the page: This book will self-destruct in 3 seconds"></td>
    <td><img src="docs/img/burn.png" alt="The page burning away from the bottom, edges glowing orange"></td>
  </tr>
  <tr>
    <td><b>3. Five seconds left.</b></td>
    <td><b>4. Time is up.</b> The key is already gone; the reader wipes its memory and the page burns.</td>
  </tr>
</table>

## What you get

**Lending**
- Loans of any length: `30s`, `2h`, `14d`. The clock starts now, or when the reader first opens the book.
- Return early, revoke at any moment, or let an unopened loan go back on the shelf by itself.
- A copy limit per book ("we own 3") and a waiting line with holds that lapse if not picked up.

**Protection**
- Every chapter, image and font is encrypted on its own (AES-256-GCM). The master key never leaves your server.
- Keys reach the browser wrapped (ECDH P-256) and land in non-extractable WebCrypto keys. They are not in the Network tab and not readable from the console.
- A loan opens in one browser only: the first one. A forwarded file is refused.
- New chapters unlock at a reading pace, so bulk extraction is slow and shows up in the log.
- Keys in the vault can be encrypted at rest with a secret that is never stored beside them.

**Accountability**
- Every copy is watermarked with its loan: invisibly in the text, and visibly under each chapter.
- `fuse trace leaked.html` reads the mark out of a leaked passage of about 50 words and names the loan and the borrower.
- An append-only audit log: lent, opened, denied, throttled, burned, with IP addresses.

**Operations**
- Everything is a command, and every command is also an HTTP endpoint with an OpenAPI 3.1 description and Swagger UI.
- State is plain files in one folder. Back it up, or do not: see the [security model](#security-model).

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant L as Librarian
    participant S as Fuse server and vault
    participant B as Borrower's browser

    L->>S: lend book.epub for 14 days
    S-->>L: loan.epub, sealed and watermarked
    L->>B: gives them loan.epub
    B->>S: open, with a one-time public key
    S-->>B: the index key, wrapped. This browser now holds the loan
    loop as they read
        B->>S: key for the next chapter
        S-->>B: that one key, wrapped, at a reading pace
    end
    Note over S: Time is up. The master key is overwritten and deleted.
    B->>S: still alive?
    S-->>B: burned
    Note over B: Warning, memory wiped, the page burns
```

The loan file is still a valid EPUB. An ordinary e-reader opens it and shows a
single page: this book is on loan, read it at this address. The real book rides
inside, sealed:

```
loan.epub
├── mimetype
├── META-INF/
│   ├── container.xml      points ordinary readers at the notice page
│   └── fuse.json          the loan id and your server's address. No title list, no names.
└── fuse/
    ├── notice.xhtml       "This copy is on loan..."
    ├── index.bin          sealed: which numbered file is which
    └── r/
        ├── 1.bin          chapter 1, sealed with its own key
        ├── 2.bin          chapter 2, sealed with its own key
        └── ...            every image, stylesheet and font, each on its own
```

The step that matters is the one in the middle of the diagram. Expiry is not a
date the reader app promises to respect. It is the destruction of the only key
that can open the file. After that there is nothing left to bypass.

<details>
<summary><b>The cryptography, in one paragraph</b></summary>

<br>

Each loan has a random 256-bit master key that stays in the vault. Every file
of the book gets its own key, `HKDF-SHA256(master, salt = loan id, info = "fuse:v2:res:N")`,
and is sealed with AES-256-GCM, with the loan id and file number as associated
data so files cannot be swapped between loans or positions. To hand a key to
the browser, the reader generates a one-time ECDH P-256 key pair whose private
half is non-extractable; the server derives a wrapping key from the shared
secret with HKDF and wraps each resource key separately; the browser unwraps
straight into non-extractable `CryptoKey` objects. With a vault secret set,
master keys on disk are themselves wrapped under a key derived with scrypt.
All of it is Node's built-in `crypto` and the browser's WebCrypto: no
home-made primitives.

</details>

## Commands

```bash
fuse lend book.epub --for 14d --to "card 1042"   # lend a copy, write the loan file
fuse list                                        # every loan and when it burns
fuse revoke <loan-id>                            # burn one now
fuse release <loan-id>                           # let the borrower move to a new browser

fuse copies book.epub 3                          # we own three copies of this
fuse books                                       # what is out, what is free, who is next
fuse hold book.epub --to "card 7"                # put someone in line
fuse unhold book.epub --to "card 7"

fuse trace leaked.html                           # whose copy is this?
fuse log                                         # what happened, and from where

fuse serve --docs                                # the reading room, the API, Swagger UI
```

(`fuse` is `node bin/fuse.js`, or run `npm link` once.)

<details>
<summary><b>Every option</b></summary>

<br>

| Option | For | What it does |
| --- | --- | --- |
| `--for 14d` | `lend` | Loan length: `30s`, `15m`, `2h`, `14d`, `2w`, or a mix like `1d12h` |
| `--to "card 1042"` | `lend`, `hold` | Who it is for. Stays in the vault; the file carries only the loan id |
| `--from-open` | `lend` | Start the clock at first open instead of now |
| `--pickup 3d` | `lend` | With `--from-open`: unopened after this long, the copy goes back on the shelf. `never` waits forever |
| `--no-notice` | `lend` | Leave out the visible "Library loan ..." line. The hidden mark stays |
| `--jump-queue` | `lend` | Lend a free copy even though it is held for someone in line |
| `--server https://...` | `lend` | The address readers open the book at. Baked into the loan file. Must be https unless localhost |
| `--out file.epub` | `lend` | Where to write the loan file |
| `--hold-for 3d` | `hold` | How long a free copy waits for them before the next in line is up |
| `--port`, `--host` | `serve` | Where to listen. Default `127.0.0.1:8080` |
| `--origin https://...` | `serve` | Behind a reverse proxy: your public address. Pins the cross-site check, forces Secure cookies, sends HSTS |
| `--docs` | `serve` | Serve Swagger UI at `/docs` |
| `--chapter-burst 6`, `--chapter-every 15s` | `serve` | How fast new chapters unlock |
| `--data ./fuse-data` | all | The vault folder. Also `$FUSE_DATA` |

| Environment variable | What it does |
| --- | --- |
| `FUSE_VAULT_SECRET` or `FUSE_VAULT_SECRET_FILE` | Encrypts the keys in the vault. Every command then needs it |
| `FUSE_ADMIN_TOKEN` or `FUSE_ADMIN_TOKEN_FILE` | Turns on the admin API. At least 24 characters |

</details>

### Copies and the line

Tell Fuse how many copies you own, and it lends like a shelf:

```
$ fuse lend book.epub --for 14d --to "card 99"
fuse: All 2 copies of "The Title" are out. Nothing was lent.
  card 7: not opened yet, back by 12/21/2026 at the latest
  card 1042: due back 12/25/2026
The next copy is free 12/21/2026, or sooner if it is returned.
To wait for a copy:  fuse hold "book.epub" --to <borrower>
```

A copy is free the moment its loan ends, however it ends. With people in line,
a freed copy is held for the first of them for three days, then offered to the
next. Fuse cannot contact readers, so `fuse books` tells you who is up:
`Ready for card 7: lend it by 12/14/2026`.

A book is recognised by the exact bytes of its EPUB file, and readers by the
exact `--to` label, ignoring case.

### Tracing a leak

Every lent copy is different. Before sealing, Fuse weaves the loan's mark into
the text: one zero-width character after each space, repeating a short code
with a checksum. It changes no layout and survives copy-paste, saving as HTML
or text, and repackaging as a new EPUB.

```
$ fuse trace leaked.html
Mark 6D055-7BAB7: 1 intact hidden mark, 1 visible notice
  Loan:     6d0557bab7d8a206fcd585a52f03c78b
  Title:    The Title
  Lent to:  card 1042
  Lent on:  12/11/2026, 10:54:11 PM
  State:    burned, expired 12/25/2026, 10:54:11 PM
```

## HTTP API and Swagger

Every command is also an endpoint, described in OpenAPI 3.1.

```bash
export FUSE_ADMIN_TOKEN="$(openssl rand -base64 32)"
node bin/fuse.js serve --docs
```

Then open <http://localhost:8080/docs>, press **Authorize** and paste the token.
The description itself is at `/api/openapi.json` and in
[docs/openapi.json](docs/openapi.json).

| Command | Endpoint |
| --- | --- |
| `lend` | `POST /api/admin/loans?for=14d` (body: the EPUB; answer: the loan file) |
| `list` | `GET /api/admin/loans` |
| `revoke`, `release` | `POST /api/admin/loans/{id}/revoke`, `.../release` |
| `copies` | `POST /api/admin/books?copies=3` (body: the EPUB), `PUT /api/admin/books/{bookId}` |
| `books` | `GET /api/admin/books`, `GET /api/admin/books/{bookId}` |
| `hold`, `unhold` | `POST /api/admin/books/{bookId}/holds`, `.../holds/cancel` |
| `log` | `GET /api/admin/log` |
| `trace` | `POST /api/admin/trace` (body: the leaked text or file) |

```bash
curl -H "Authorization: Bearer $FUSE_ADMIN_TOKEN" -H "X-Fuse-Borrower: card%201042" \
     --data-binary @book.epub -o loan.epub "http://localhost:8080/api/admin/loans?for=14d"
```

- **Off by default.** Without a token, every `/api/admin` path answers 404.
- **The token is the key to the whole library.** It can lend, revoke and read borrower labels. Keep it out of the repository and out of shell history.
- **Swagger UI is opt-in** because its script comes from a CDN. It is pinned to one version and verified by hash, and only `/docs` may load it. The reading page allows no third-party code at all.

## Security model

What each kind of attacker can and cannot do.

| Attacker | Result |
| --- | --- |
| Has no loan file | Nothing. Loan ids are 128-bit random; the server reveals nothing without one. |
| Got a forwarded copy of the file | Cannot open it: the loan is bound to the first browser. The attempt is logged. |
| Another website open in the borrower's browser | Cannot open, return or probe the loan: cross-site requests are refused. |
| Borrower, after the loan ends | Nothing. The key is destroyed; the file is ciphertext. |
| Borrower copying keys from DevTools | Not possible: keys arrive wrapped and live in non-extractable `CryptoKey` objects. Their bytes never exist in page script. |
| Borrower dumping the whole book from memory | The whole book is never there: one chapter is decrypted at a time, and the master key never reaches the browser. |
| Borrower who leaks text they copied | The text carries the loan's mark; `fuse trace` names the loan and borrower. A leaker who knows about the mark can strip it. |
| Someone who winds the server's clock back | Vault time never runs backwards; a rollback freezes it rather than extending loans. |
| A malicious EPUB | Runs no script: tags are stripped, the page is a sandboxed frame, and the content policy blocks script and network access. |
| Someone without the admin token | 401, or 404 when the admin API is off. The token is compared in constant time and never logged. |
| Someone who steals the vault folder or a backup of it | Nothing, if a vault secret is set. Without one, **they get every live key**. |
| **A determined borrower with a debugger, during the loan** | **Can save the chapters they open**, at the pace the server unlocks them. |

### What Fuse does not do

Read this before you rely on it.

- **It does not stop a determined borrower from copying while the loan is live.**
  To be read, text has to exist in the borrower's browser, and a debugger can
  capture it there. Every DRM has this gap; commercial systems narrow it with
  closed, certified reading apps, which a web page cannot be. Fuse makes copying
  take skill and time instead of a copy-paste, leaves a trace when someone
  rushes through every chapter, marks what they take, and guarantees one thing
  fully: the *file* dies on time.
- **The watermark catches careless leaks, not careful ones.** Stripping the
  hidden mark takes one line of code for anyone who knows it is there, and it is
  not in a screenshot. A match is strong evidence; no match proves nothing.
- **It does not work offline.** The reader asks the server for each chapter's key.
- **Books that are mostly images** (comics) can be collected faster than a
  novel: the reading pace applies to chapters, not to pictures.
- **Burned is burned, except in your own backups.** A vault backup that holds a
  key outlives that loan's burn. Keep the vault secret away from the vault.

## How it compares

|  | Fuse | Readium LCP | Adobe DRM | Watermark only ("social DRM") |
| --- | --- | --- | --- | --- |
| Cost | Free, MIT | Open specification; production use needs EDRLab certification | Commercial licence | Varies |
| Runs on | Your own server, one Node process | A licence server plus certified reading apps | Adobe's licensing service | Nothing |
| Readers | Fuse's web reader only | Many third-party apps | Many apps and e-ink devices | Any |
| Offline reading | No | Yes | Yes | Yes |
| What ends a loan | The key is destroyed | The app honours the licence's end date | The app honours the licence | Nothing |
| Leak tracing | Built in | No | No | That is all it does |
| Code you can read | All of it | Most; the hardened part is closed | No | Varies |

Fuse trades reach for simplicity: it works in one reader, and in exchange it
needs no certification, no vendor and no client you cannot inspect.

## Deploying

1. Put the server behind an HTTPS reverse proxy. WebCrypto only works on https (or localhost).
2. Start it with your public address and both secrets from your secret manager:

   ```bash
   FUSE_VAULT_SECRET=... FUSE_ADMIN_TOKEN=... \
     node bin/fuse.js serve --origin https://books.example.org --data /var/lib/fuse
   ```

3. Lend with the same address: `fuse lend book.epub --for 14d --server https://books.example.org`. It is baked into each loan file.
4. Have the proxy set `X-Forwarded-For`, so the audit log shows real addresses.

Losing the vault secret makes every live loan unreadable. There is no recovery,
by design.

## FAQ

**Can a borrower just copy the text?**
While the loan is live, a determined one can, chapter by chapter. See
[what Fuse does not do](#what-fuse-does-not-do). What they cannot do is keep a
working copy of the *file*, pass it on, or pull the key out of the browser.

**What does an ordinary e-reader show for a loan file?**
One page: the title, a note that this copy is on loan, and your server's address.

**Does it work on a Kindle or Kobo?**
No. Loans open in Fuse's web reader, in a current browser.

**What happens if my server is down when a loan expires?**
The key is destroyed at the next start or request. The server never hands out
a key for a loan whose time has passed.

**A reader cleared their cookies and is locked out.**
`fuse release <loan-id>`. The next browser to open the loan takes it; the clock keeps running.

**Is the borrower's name inside the file?**
No. The file and the watermark carry only the loan id. The label you pass with
`--to` stays in your vault.

**Which EPUBs can I lend?**
DRM-free EPUB 2 and 3. Fuse refuses files that already carry Adobe or LCP
protection. Lend only what you have the right to lend.

**Why does a failed lend say "Nothing was lent"?**
Because nothing was: no loan record, no file, no copy taken off the shelf.

## Development

```bash
npm test             # 44 tests, a few seconds, no network
npm run openapi      # regenerate docs/openapi.json after changing lib/openapi.js
```

```
bin/fuse.js          the command line
lib/vault.js         keys, loans, copies, the line, the audit log: all the state
lib/epub.js          reading EPUBs and building loan files
lib/watermark.js     weaving the mark in, reading it back
lib/server.js        the reader API, key wrapping, the rate gate
lib/admin.js         the admin API
lib/openapi.js       the API description
public/              the web reader (and the fire)
test/                everything above, tested
```

There is nothing to install: Fuse uses only what ships with Node 20.15 or newer.

Issues and pull requests are welcome. For a change to the security model,
please open an issue first and describe the attacker you have in mind. If you
find a way around the protections that the table above says should hold,
report it privately through GitHub's "Report a vulnerability".

## License

[MIT](LICENSE). Use it, change it, run a library with it.
