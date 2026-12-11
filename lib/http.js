// Small HTTP helpers shared by the reader API and the admin API.

export class HttpError extends Error {
  constructor(status, message, extra = {}) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

// Reads the whole request body, refusing anything over maxBytes with 413.
export function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      // Past the limit: stop keeping data and answer 413; the caller closes the socket.
      if (size > maxBytes) reject(new HttpError(413, 'Request body is too large'));
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export async function readJson(req, maxBytes = 4096) {
  const raw = await readBody(req, maxBytes);
  try {
    const v = JSON.parse(raw.toString('utf8') || '{}');
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
    return v;
  } catch {
    throw new HttpError(400, 'Request body is not JSON');
  }
}
