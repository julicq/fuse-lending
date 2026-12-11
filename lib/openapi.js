// The OpenAPI description of the Fuse server, served at /api/openapi.json.
// One source of truth: docs/openapi.json is generated from this (npm run openapi),
// and a test checks that every path here is answered by the server.

const ref = (name) => ({ $ref: `#/components/schemas/${name}` });
const json = (schema) => ({ 'application/json': { schema } });
const dateTime = (description) => ({ type: ['string', 'null'], format: 'date-time', description });
const DURATION = 'A length of time: `30s`, `15m`, `2h`, `14d`, `2w`, or a mix like `1d12h`.';

const error = (description) => ({ description, content: json(ref('Error')) });
const ADMIN_ERRORS = {
  401: error('The admin token is missing or wrong.'),
  404: error('No such thing, or the admin API is off (the server was started without FUSE_ADMIN_TOKEN).'),
};
const admin = (op) => ({ ...op, security: [{ adminToken: [] }], responses: { ...op.responses, ...ADMIN_ERRORS, ...pick(op.responses, ['404']) } });
const pick = (obj, keys) => Object.fromEntries(keys.filter((k) => obj[k]).map((k) => [k, obj[k]]));

const loanId = { name: 'id', in: 'path', required: true, description: 'The loan id: 32 hex digits.', schema: { type: 'string', pattern: '^[a-f0-9]{32}$' } };
const bookId = { name: 'bookId', in: 'path', required: true, description: 'The book id: the first 32 hex digits of the SHA-256 of its EPUB file.', schema: { type: 'string', pattern: '^[a-f0-9]{32}$' } };
const epubBody = (description) => ({ required: true, description, content: { 'application/epub+zip': { schema: { type: 'string', format: 'binary' } } } });
const readerErrors = {
  403: error('The loan is open in another browser, or the request came from another site.'),
  404: error('Unknown loan.'),
  410: { description: 'The loan has burned. Its key is destroyed.', content: json(ref('LoanStatus')) },
};

export function openapi({ adminEnabled = true } = {}) {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Fuse',
      version: '1.0.0',
      summary: 'Lend EPUBs that burn when the loan ends.',
      description: [
        'Two APIs on one server.',
        '',
        '**Admin** (`/api/admin`): everything the `fuse` command line does: lend, list, revoke, release, copies, the waiting line, the audit log and tracing a leaked copy.',
        `Send \`Authorization: Bearer <token>\`, where the token is the server's \`FUSE_ADMIN_TOKEN\`.${adminEnabled ? '' : ' **The admin API is off on this server**: it was started without a token.'}`,
        '',
        '**Reader** (`/api/loans`): what the reading page uses. A loan id is the only credential to see a loan; after the first open, a device cookie is needed too.',
        '',
        'Times are ISO 8601 in the admin API and milliseconds since 1970 in the reader API.',
      ].join('\n'),
      license: { name: 'MIT' },
    },
    tags: [
      { name: 'Loans', description: 'Lend a book, see loans, end them. CLI: `lend`, `list`, `revoke`, `release`.' },
      { name: 'Books', description: 'Copy limits and the waiting line. CLI: `copies`, `books`, `hold`, `unhold`.' },
      { name: 'Audit', description: 'What happened, and whose copy leaked. CLI: `log`, `trace`.' },
      { name: 'Reader', description: 'Used by the reading page in the borrower\'s browser.' },
    ],
    paths: {
      '/api/admin/loans': {
        get: admin({
          tags: ['Loans'],
          operationId: 'listLoans',
          summary: 'List every loan',
          description: 'CLI: `fuse list`. Burned loans stay listed; their records outlive their keys.',
          parameters: [{ name: 'state', in: 'query', description: 'Only loans in this state.', schema: { type: 'string', enum: ['waiting', 'active', 'burned'] } }],
          responses: { 200: { description: 'The loans, oldest first.', content: json({ type: 'object', required: ['loans'], properties: { loans: { type: 'array', items: ref('Loan') } } }) } },
        }),
        post: admin({
          tags: ['Loans'],
          operationId: 'lend',
          summary: 'Lend a book',
          description: [
            'CLI: `fuse lend`. Send the original, DRM-free EPUB as the body. The answer is the loan file to give the borrower: each chapter sealed under its own key, watermarked with this loan.',
            '',
            'Refused with 409 when every copy is out, or when the free copies are held for people in line.',
            '',
            'The borrower goes in a header, not the URL, so it stays out of access logs.',
          ].join('\n'),
          parameters: [
            { name: 'for', in: 'query', required: true, description: `How long the loan lasts. ${DURATION}`, schema: { type: 'string' }, example: '14d' },
            { name: 'fromOpen', in: 'query', description: 'Start the clock when the reader first opens the book, not now.', schema: { type: 'boolean', default: false } },
            { name: 'pickup', in: 'query', description: `With \`fromOpen\`: unopened after this long, the copy goes back on the shelf. \`never\` waits forever. ${DURATION}`, schema: { type: 'string', default: '3d' } },
            { name: 'notice', in: 'query', description: 'Print the visible "Library loan ..." line under each chapter. The hidden mark is always there.', schema: { type: 'boolean', default: true } },
            { name: 'jumpQueue', in: 'query', description: 'Lend a free copy even though it is held for someone in line.', schema: { type: 'boolean', default: false } },
            { name: 'X-Fuse-Borrower', in: 'header', description: 'Who borrows it: a card number or name, as URL-encoded UTF-8. Kept in the vault only; the loan file carries just the loan id.', schema: { type: 'string' }, example: 'card%201042' },
          ],
          requestBody: epubBody('The original EPUB.'),
          responses: {
            201: {
              description: 'Lent. The body is the loan file.',
              headers: {
                'X-Fuse-Loan-Id': { description: 'The new loan\'s id.', schema: { type: 'string' } },
                'X-Fuse-Book-Id': { description: 'The book\'s id, for the Books endpoints.', schema: { type: 'string' } },
                'X-Fuse-Mark': { description: 'The mark woven into this copy\'s text, e.g. `4D818-B13A0`.', schema: { type: 'string' } },
                Location: { description: 'Where to read the loan\'s record.', schema: { type: 'string' } },
              },
              content: { 'application/epub+zip': { schema: { type: 'string', format: 'binary' } } },
            },
            400: error('Not a usable EPUB (not an EPUB, already DRM-protected, already a loan file), or a bad parameter.'),
            409: { description: 'Nothing was lent: `copies_out` (every copy is on loan) or `held_for_line` (the free copies are reserved).', content: json(ref('LendRefused')) },
            413: error('The file is larger than the server accepts (64 MiB).'),
          },
        }),
      },
      '/api/admin/loans/{id}': {
        get: admin({
          tags: ['Loans'], operationId: 'getLoan', summary: 'One loan', parameters: [loanId],
          responses: { 200: { description: 'The loan.', content: json(ref('Loan')) } },
        }),
      },
      '/api/admin/loans/{id}/revoke': {
        post: admin({
          tags: ['Loans'], operationId: 'revokeLoan', summary: 'Burn a loan now',
          description: 'CLI: `fuse revoke`. Destroys the key; an open reader burns within 15 seconds. The copy is free again at once. Revoking a burned loan changes nothing.',
          parameters: [loanId],
          responses: { 200: { description: 'The loan, now burned.', content: json(ref('Loan')) } },
        }),
      },
      '/api/admin/loans/{id}/release': {
        post: admin({
          tags: ['Loans'], operationId: 'releaseLoan', summary: 'Let the borrower reopen from a new browser',
          description: 'CLI: `fuse release`. Unbinds the loan from the browser that first opened it. The next browser to open it takes it; the old one closes the book. The clock keeps running.',
          parameters: [loanId],
          responses: { 200: { description: 'The loan, no longer bound.', content: json(ref('Loan')) }, 409: error('The loan has already burned.') },
        }),
      },
      '/api/admin/books': {
        get: admin({
          tags: ['Books'], operationId: 'listBooks', summary: 'Every book with a copy limit or a copy out',
          description: 'CLI: `fuse books`. Brings each waiting line up to date first: lapsed holds are dropped and free copies assigned to the next in line.',
          responses: { 200: { description: 'The books, by title.', content: json({ type: 'object', required: ['books'], properties: { books: { type: 'array', items: ref('Book') } } }) } },
        }),
        post: admin({
          tags: ['Books'], operationId: 'registerBook', summary: 'Identify a book and set how many copies it has',
          description: 'CLI: `fuse copies <book.epub> <n>`. Send the EPUB; the answer names its book id. With `copies`, also sets the limit. A book is recognised by the exact bytes of its file.',
          parameters: [{ name: 'copies', in: 'query', description: 'How many copies may be out at once: a whole number above zero, or `unlimited`. Leave out to only look the book up.', schema: { type: 'string' }, example: '3' }],
          requestBody: epubBody('The original EPUB.'),
          responses: { 200: { description: 'The book.', content: json(ref('Book')) }, 400: error('Not a usable EPUB, or a bad `copies`.'), 413: error('The file is larger than the server accepts (64 MiB).') },
        }),
      },
      '/api/admin/books/{bookId}': {
        get: admin({
          tags: ['Books'], operationId: 'getBook', summary: 'One book: copies out and the line', parameters: [bookId],
          description: 'CLI: `fuse copies <book.epub>`.',
          responses: { 200: { description: 'The book.', content: json(ref('Book')) } },
        }),
        put: admin({
          tags: ['Books'], operationId: 'setCopies', summary: 'Change how many copies a book has', parameters: [bookId],
          description: 'Lowering the limit never takes a copy back from a reader; it only stops new loans until enough return.',
          requestBody: { required: true, content: json({ type: 'object', required: ['copies'], properties: { copies: { type: ['integer', 'null'], minimum: 1, description: 'Null removes the limit.' } } }) },
          responses: { 200: { description: 'The book.', content: json(ref('Book')) }, 400: error('A bad `copies`.') },
        }),
      },
      '/api/admin/books/{bookId}/holds': {
        post: admin({
          tags: ['Books'], operationId: 'hold', summary: 'Put a borrower in line for the next free copy', parameters: [bookId],
          description: 'CLI: `fuse hold`. A copy that comes free is held for the first in line; lending to anyone else is then refused.',
          requestBody: { required: true, content: json({ type: 'object', required: ['borrower'], properties: { borrower: { type: 'string', example: 'card 7' }, holdFor: { type: 'string', default: '3d', description: `How long a free copy waits for them before the next in line is up. ${DURATION}` } } }) },
          responses: {
            201: { description: 'In line.', content: json({ type: 'object', required: ['position', 'book'], properties: { position: { type: 'integer', description: '1 is next.' }, book: ref('Book') } }) },
            400: error('No borrower, or a bad `holdFor`.'),
            409: error('Not possible: a copy is free right now, the book has no limit, or they are already in line or already have the book.'),
          },
        }),
      },
      '/api/admin/books/{bookId}/holds/cancel': {
        post: admin({
          tags: ['Books'], operationId: 'unhold', summary: 'Take a borrower out of the line', parameters: [bookId],
          description: 'CLI: `fuse unhold`.',
          requestBody: { required: true, content: json({ type: 'object', required: ['borrower'], properties: { borrower: { type: 'string', example: 'card 7' } } }) },
          responses: { 200: { description: 'The book, with the line as it is now.', content: json(ref('Book')) }, 404: error('Unknown book, or that borrower is not in line.') },
        }),
      },
      '/api/admin/log': {
        get: admin({
          tags: ['Audit'], operationId: 'log', summary: 'The audit trail',
          description: 'CLI: `fuse log`. Events: `lent`, `bound`, `opened`, `denied`, `throttled`, `released`, `burned`, `copies-out`, `reserved`, `queue-jumped`, `hold`, `hold-ready`, `hold-lapsed`, `unhold`.',
          parameters: [
            { name: 'loan', in: 'query', description: 'Only events of this loan id (or, for line events, this book id).', schema: { type: 'string' } },
            { name: 'limit', in: 'query', description: 'The most recent this many events.', schema: { type: 'integer', minimum: 1, maximum: 1000, default: 200 } },
          ],
          responses: { 200: { description: 'Events, oldest first.', content: json({ type: 'object', required: ['events'], properties: { events: { type: 'array', items: ref('AuditEvent') } } }) } },
        }),
      },
      '/api/admin/trace': {
        post: admin({
          tags: ['Audit'], operationId: 'trace', summary: 'Whose copy is this?',
          description: 'CLI: `fuse trace`. Send leaked text (a passage of about 50 words or more), an HTML file, or a whole EPUB. Reads the loan marks out of it and names the loans. No marks proves little: the hidden mark can be stripped and is never in a screenshot.',
          requestBody: { required: true, content: { 'text/plain': { schema: { type: 'string' } }, 'application/octet-stream': { schema: { type: 'string', format: 'binary' } } } },
          responses: {
            200: { description: 'The marks found, strongest first.', content: json(ref('TraceResult')) },
            400: error('The body is empty.'),
            413: error('The file is larger than the server accepts (64 MiB).'),
          },
        }),
      },
      '/api/loans/{id}': {
        get: {
          tags: ['Reader'], operationId: 'loanStatus', summary: 'Is this loan still alive?', parameters: [loanId],
          description: 'The reading page asks every 15 seconds. Never returns a key.',
          responses: { 200: { description: 'The loan as the borrower may see it.', content: json(ref('LoanStatus')) }, 404: readerErrors[404] },
        },
      },
      '/api/loans/{id}/open': {
        post: {
          tags: ['Reader'], operationId: 'openLoan', summary: 'Open the book', parameters: [loanId],
          description: 'Binds the loan to this browser (sets an HttpOnly cookie), starts the clock for a `fromOpen` loan, and returns the key to the book\'s index, wrapped for the caller\'s one-time ECDH key. Chapter keys come from `/keys`.',
          security: [{}, { deviceCookie: [] }],
          requestBody: { required: true, content: json(ref('KeyRequest')) },
          responses: { 200: { description: 'Opened.', content: json({ allOf: [ref('LoanStatus'), ref('WrappedKeys')] }) }, 400: error('A missing or invalid public key.'), ...readerErrors },
        },
      },
      '/api/loans/{id}/keys': {
        post: {
          tags: ['Reader'], operationId: 'loanKeys', summary: 'Keys for chapters and files', parameters: [loanId],
          description: 'Each file of the book has its own key. New chapters unlock at a reading pace (by default 6 at once, then one every 15 seconds); chapters already granted are free to ask for again.',
          security: [{ deviceCookie: [] }],
          requestBody: { required: true, content: json({ allOf: [ref('KeyRequest'), { type: 'object', required: ['items'], properties: { items: { type: 'array', minItems: 1, maxItems: 64, items: { type: 'integer', minimum: 1 }, description: 'Resource numbers from the book\'s index.' } } }] }) },
          responses: {
            200: { description: 'The keys, each wrapped on its own.', content: json(ref('WrappedKeys')) },
            400: error('Bad `pub` or `items`.'),
            429: { description: 'Chapters are being opened too fast.', headers: { 'Retry-After': { description: 'Seconds to wait.', schema: { type: 'integer' } } }, content: json({ type: 'object', properties: { error: { type: 'string' }, retryAfterMs: { type: 'integer' } } }) },
            ...readerErrors,
          },
        },
      },
      '/api/loans/{id}/return': {
        post: {
          tags: ['Reader'], operationId: 'returnLoan', summary: 'Return the book early', parameters: [loanId],
          description: 'Burns the loan now. Only the browser holding it may do this.',
          security: [{}, { deviceCookie: [] }],
          requestBody: { required: true, content: json({ type: 'object' }) },
          responses: { 200: { description: 'Burned.', content: json(ref('LoanStatus')) }, 403: readerErrors[403], 404: readerErrors[404] },
        },
      },
    },
    components: {
      securitySchemes: {
        adminToken: { type: 'http', scheme: 'bearer', description: 'The value of FUSE_ADMIN_TOKEN on the server.' },
        deviceCookie: { type: 'apiKey', in: 'cookie', name: 'fuse_{loanId}', description: 'Set by the first `open` of a loan. HttpOnly, SameSite=Strict, scoped to that loan.' },
      },
      schemas: {
        Error: { type: 'object', required: ['error'], properties: { error: { type: 'string', description: 'What went wrong, in plain words.' } } },
        Loan: {
          type: 'object',
          required: ['id', 'title', 'state', 'mark'],
          properties: {
            id: { type: 'string' },
            title: { type: 'string' },
            borrower: { type: ['string', 'null'], description: 'The label given when lending.' },
            bookId: { type: ['string', 'null'] },
            state: { type: 'string', enum: ['waiting', 'active', 'burned'], description: '`waiting`: lent, clock not started. `active`: clock running. `burned`: over, key destroyed.' },
            startsOn: { type: 'string', enum: ['lend', 'open'] },
            durationMs: { type: 'integer' },
            createdAt: dateTime('When it was lent.'),
            openBy: dateTime('For a waiting loan: unopened by then, it goes back on the shelf.'),
            openedAt: dateTime('First open.'),
            expiresAt: dateTime('When it burns. Null until the clock starts.'),
            dueBack: dateTime('When the copy is back at the latest. Null if nothing bounds it, or it is already back.'),
            burnedAt: dateTime('When it burned.'),
            reason: { type: ['string', 'null'], enum: ['expired', 'returned', 'revoked', 'unclaimed', null] },
            boundToBrowser: { type: 'boolean', description: 'A browser has opened it; no other can until `release`.' },
            mark: { type: 'string', description: 'The mark in this copy\'s text.', example: '4D818-B13A0' },
          },
        },
        Book: {
          type: 'object',
          required: ['id', 'title', 'copies', 'out', 'loans', 'queue'],
          properties: {
            id: { type: 'string' },
            title: { type: 'string' },
            copies: { type: ['integer', 'null'], description: 'How many may be out at once. Null: no limit.' },
            out: { type: 'integer', description: 'Copies on loan now.' },
            free: { type: ['integer', 'null'], description: 'Copies not on loan, including ones held for the line. Null when there is no limit.' },
            nextBack: dateTime('When the next copy is due back at the latest.'),
            loans: { type: 'array', items: { type: 'object', properties: { id: { type: 'string' }, borrower: { type: ['string', 'null'] }, opened: { type: 'boolean' }, dueBack: dateTime('Latest return.') } } },
            queue: {
              type: 'array',
              description: 'The line, first first.',
              items: {
                type: 'object',
                properties: {
                  position: { type: 'integer' },
                  borrower: { type: 'string' },
                  since: dateTime('When they joined.'),
                  heldUntil: dateTime('A free copy is held for them until then. Null if none is.'),
                  expected: dateTime('Roughly when a copy should reach them. Null if unknown or one is already held.'),
                },
              },
            },
          },
        },
        LendRefused: {
          type: 'object',
          required: ['error', 'code', 'book'],
          properties: { error: { type: 'string' }, code: { type: 'string', enum: ['copies_out', 'held_for_line'] }, book: ref('Book') },
        },
        AuditEvent: {
          type: 'object',
          required: ['at', 'event', 'loan'],
          properties: {
            at: { type: 'string', format: 'date-time' },
            event: { type: 'string' },
            loan: { type: 'string', description: 'A loan id, or a book id for copy and line events.' },
            ip: { type: 'string' },
            borrower: { type: 'string' },
            reason: { type: 'string' },
          },
          additionalProperties: true,
        },
        TraceResult: {
          type: 'object',
          required: ['marks', 'damaged'],
          properties: {
            marks: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  code: { type: 'string', example: '4D818-B13A0' },
                  hidden: { type: 'integer', description: 'Intact hidden marks naming this loan. Strong evidence.' },
                  visible: { type: 'integer', description: 'Visible notices naming it. Plain text anyone can type: a hint.' },
                  loans: { type: 'array', items: ref('Loan'), description: 'The loans with this mark. Empty: not from this vault.' },
                },
              },
            },
            damaged: { type: 'integer', description: 'Hidden marks seen but unreadable: the text was cut or edited.' },
          },
        },
        LoanStatus: {
          type: 'object',
          required: ['id', 'title', 'state', 'now'],
          properties: {
            id: { type: 'string' },
            title: { type: 'string' },
            state: { type: 'string', enum: ['waiting', 'active', 'burned'] },
            durationMs: { type: 'integer' },
            expiresAt: { type: ['integer', 'null'], description: 'Milliseconds since 1970.' },
            openBy: { type: ['integer', 'null'] },
            burnedAt: { type: ['integer', 'null'] },
            reason: { type: ['string', 'null'] },
            device: { type: 'string', enum: ['none', 'this', 'other'], description: 'Which browser holds the loan, from the caller\'s point of view.' },
            now: { type: 'integer', description: 'The server\'s clock, so the page need not trust its own.' },
          },
        },
        KeyRequest: {
          type: 'object',
          required: ['pub'],
          properties: { pub: { type: 'string', description: 'A one-time ECDH P-256 public key: 65 bytes uncompressed, base64. Keys are wrapped for it, so they never travel or reach page script in the clear.' } },
        },
        WrappedKeys: {
          type: 'object',
          required: ['epk', 'keys'],
          properties: {
            epk: { type: 'string', description: 'The server\'s one-time ECDH public key, base64.' },
            keys: { type: 'object', additionalProperties: { type: 'string' }, description: 'Resource number to its key: AES-256-GCM (iv, ciphertext, tag) under HKDF-SHA256(ECDH secret), base64.' },
          },
        },
      },
    },
  };
}
