// Minimal ZIP reader shared by Node and the browser (served as /zip.js).
// Supports stored and deflated entries. No ZIP64, no ZIP encryption.

const utf8 = new TextDecoder();

export function listEntries(bytes) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  const floor = Math.max(0, bytes.length - 22 - 0xffff);
  for (let i = bytes.length - 22; i >= floor; i--) {
    if (v.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('Not a ZIP file');

  const count = v.getUint16(eocd + 10, true);
  let p = v.getUint32(eocd + 16, true);
  if (count === 0xffff || p === 0xffffffff) throw new Error('ZIP64 archives are not supported');

  const entries = new Map();
  for (let k = 0; k < count; k++) {
    if (p + 46 > bytes.length || v.getUint32(p, true) !== 0x02014b50) {
      throw new Error('Corrupt ZIP central directory');
    }
    const flags = v.getUint16(p + 8, true);
    const method = v.getUint16(p + 10, true);
    const compSize = v.getUint32(p + 20, true);
    const size = v.getUint32(p + 24, true);
    const nameLen = v.getUint16(p + 28, true);
    const extraLen = v.getUint16(p + 30, true);
    const commentLen = v.getUint16(p + 32, true);
    const local = v.getUint32(p + 42, true);
    const name = utf8.decode(bytes.subarray(p + 46, p + 46 + nameLen));
    if (flags & 1) throw new Error(`ZIP entry ${name} is encrypted`);
    entries.set(name, { name, method, compSize, size, local });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

// inflateRaw: async (Uint8Array) => Uint8Array, supplied by the caller
// (zlib in Node, DecompressionStream in the browser).
export async function readEntry(bytes, entry, inflateRaw) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const p = entry.local;
  if (v.getUint32(p, true) !== 0x04034b50) throw new Error(`Corrupt ZIP entry ${entry.name}`);
  const start = p + 30 + v.getUint16(p + 26, true) + v.getUint16(p + 28, true);
  const raw = bytes.subarray(start, start + entry.compSize);

  let out;
  if (entry.method === 0) out = raw.slice();
  else if (entry.method === 8) out = await inflateRaw(raw);
  else throw new Error(`Unsupported compression method ${entry.method} in ${entry.name}`);

  if (out.length !== entry.size) throw new Error(`Size mismatch in ${entry.name}`);
  return out;
}
