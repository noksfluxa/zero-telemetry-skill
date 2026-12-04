import * as zlib from 'node:zlib';
import { promisify } from 'node:util';
import { open } from 'node:fs/promises';

const inflate = promisify(zlib.inflateRaw);
const directoryCap = 32 * 1024 ** 2;
const entryCap = 50_000;

function requireZip(condition, message) {
  if (!condition) throw new Error(message);
}

function number64(value) {
  requireZip(value <= BigInt(Number.MAX_SAFE_INTEGER), 'ZIP64 offset exceeds safe range');
  return Number(value);
}

async function exact(read, size, offset, length) {
  requireZip(Number.isSafeInteger(offset) && Number.isSafeInteger(length) && offset >= 0 &&
    length >= 0 && offset <= size - length, 'ZIP data extends outside the file');
  const data = await read(offset, length);
  requireZip(data.length === length, 'ZIP changed while reading');
  return data;
}

async function zipDirectory(read, size) {
  const tailAt = Math.max(0, size - 65_557);
  const tail = await exact(read, size, tailAt, size - tailAt);
  let footer = tail.length - 22;
  while (footer >= 0 && (tail.readUInt32LE(footer) !== 0x06054b50 ||
    footer + 22 + tail.readUInt16LE(footer + 20) !== tail.length)) footer--;
  requireZip(footer >= 0, 'ZIP end record is missing');
  const end = tail.subarray(footer);
  requireZip(end.readUInt16LE(4) === 0 && end.readUInt16LE(6) === 0 &&
    end.readUInt16LE(8) === end.readUInt16LE(10), 'Split ZIP archives are unsupported');
  let count = end.readUInt16LE(10);
  let length = end.readUInt32LE(12);
  let offset = end.readUInt32LE(16);
  let endAt = tailAt + footer;
  if (count === 0xffff || length === 0xffffffff || offset === 0xffffffff) {
    const location = await exact(read, size, endAt - 20, 20);
    requireZip(location.readUInt32LE() === 0x07064b50 && location.readUInt32LE(4) === 0 &&
      location.readUInt32LE(16) === 1, 'Invalid ZIP64 locator');
    endAt = number64(location.readBigUInt64LE(8));
    const header = await exact(read, size, endAt, 56);
    requireZip(header.readUInt32LE() === 0x06064b50 && header.readUInt32LE(16) === 0 && header.readUInt32LE(20) === 0 &&
      header.readBigUInt64LE(24) === header.readBigUInt64LE(32), 'Invalid ZIP64 directory');
    count = number64(header.readBigUInt64LE(32));
    length = number64(header.readBigUInt64LE(40));
    offset = number64(header.readBigUInt64LE(48));
  }
  requireZip(count <= entryCap && length <= directoryCap && offset <= endAt - length, 'Oversized or invalid ZIP directory');
  return { table: await exact(read, size, offset, length), count, offset };
}

function zip64Fields(entry, extras) {
  const fields = ['size', 'compressed', 'offset'].filter(field => entry[field] === 0xffffffff);
  if (!fields.length) return;
  let current = 0;
  while (current + 4 <= extras.length) {
    const key = extras.readUInt16LE(current);
    const length = extras.readUInt16LE(current + 2);
    current += 4;
    requireZip(current + length <= extras.length, 'Truncated ZIP entry extra field');
    if (key === 1) {
      requireZip(length >= fields.length * 8, 'Truncated ZIP64 sizes');
      for (const field of fields) { entry[field] = number64(extras.readBigUInt64LE(current)); current += 8; }
      return;
    }
    current += length;
  }
  throw new Error('ZIP64 entry extra field is missing');
}

async function visitZip(size, read, visit) {
  const { table, count, offset } = await zipDirectory(read, size);
  let at = 0;
  for (let i = 0; i < count; i++) {
    requireZip(at + 46 <= table.length && table.readUInt32LE(at) === 0x02014b50, 'Missing ZIP entry header');
    const header = table.subarray(at, at + 46);
    const nameAt = at + 46;
    const nameEnd = nameAt + header.readUInt16LE(28);
    const extraEnd = nameEnd + header.readUInt16LE(30);
    at = extraEnd + header.readUInt16LE(32);
    requireZip(at <= table.length && header.readUInt16LE(34) === 0, 'Invalid ZIP entry');
    const rawName = table.toString('utf8', nameAt, nameEnd);
    const name = rawName.replaceAll('\\', '/');
    if (name.endsWith('/')) continue;
    const entry = { name, size: header.readUInt32LE(24), compressed: header.readUInt32LE(20), offset: header.readUInt32LE(42),
      symlink: header[5] === 3 && (header.readUInt32LE(38) >>> 28) === 10,
      unsafeName: !name || name.length > 4096 || name.includes('\0') || name.split('/').some(part => !part || part === '..' || part === '.') || /^[a-z]:/i.test(name) };
    zip64Fields(entry, table.subarray(nameEnd, extraEnd));
    const flags = header.readUInt16LE(8);
    const method = header.readUInt16LE(10);
    const checksum = header.readUInt32LE(16);
    await visit(entry, async limit => {
      requireZip(!(flags & 1) && [0, 8].includes(method), 'Unsupported ZIP entry compression or encryption');
      requireZip(entry.size <= limit && entry.compressed <= limit + 65_536, 'Oversized ZIP entry');
      const local = await exact(read, offset, entry.offset, 30);
      requireZip(local.readUInt32LE() === 0x04034b50 && local.readUInt16LE(8) === method && !(local.readUInt16LE(6) & 1), 'Invalid local ZIP header');
      const start = entry.offset + 30 + local.readUInt16LE(26) + local.readUInt16LE(28);
      const blob = await exact(read, offset, start, entry.compressed);
      const data = method === 0 ? blob : await inflate(blob, { maxOutputLength: Math.max(1, entry.size) });
      requireZip(data.length === entry.size && (!zlib.crc32 || zlib.crc32(data) === checksum), 'ZIP entry size or checksum mismatch');
      return data;
    });
  }
}

export async function walkArchive(path, visit) {
  if (Buffer.isBuffer(path)) return visitZip(path.length, (offset, length) => path.subarray(offset, offset + length), visit);
  const file = await open(path, 'r');
  try {
    const info = await file.stat();
    requireZip(info.isFile() && Number.isSafeInteger(info.size), 'Expected a regular ZIP archive');
    const read = async (offset, length) => {
      const data = Buffer.alloc(length);
      let used = 0;
      while (used < length) {
        const { bytesRead } = await file.read(data, used, length - used, offset + used);
        if (!bytesRead) break;
        used += bytesRead;
      }
      return data.subarray(0, used);
    };
    await visitZip(info.size, read, visit);
  } finally { await file.close(); }
}

export function* binaryStrings(bytes) {
  // Scan byte strings and both possible UTF-16LE alignments without executing the artifact.
  for (const [encoding, start, width] of [['latin1', 0, 1], ['utf16le', 0, 2], ['utf16le', 1, 2]]) {
    const text = bytes.toString(encoding, start);
    for (const match of text.matchAll(/[\x20-\x7e]{6,}/g)) {
      const run = match[0];
      for (let offset = 0; offset < run.length; offset += 2000) {
        yield { offset: start + (match.index + offset) * width, value: run.slice(offset, offset + 2200) };
      }
    }
  }
}
