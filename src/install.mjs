import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { verifyFileSha256 } from './checksum.mjs';
import { validateRepo, validateSemver } from './manifest.mjs';

const VALID_HOSTS = new Set([
  'macos-arm64',
  'linux-x86_64',
  'linux-arm64',
  'windows-x86_64',
]);

const MAX_SUMS_BYTES = 1024 * 1024; // 1 MiB
const MAX_ARCHIVE_BYTES = 512 * 1024 * 1024; // 512 MiB
const MAX_TAR_META_BYTES = 1024 * 1024; // 1 MiB
const PROOF_PATH_RE = /^share\/blood\/std-store\/k2-std\/[0-9a-fA-F]+\/proofs\//;
const DOTNET_UNIX_EPOCH_TICKS = 621355968000000000n;
const DOTNET_MAX_TICKS = 3155378975999999999n;

// Fallback CRC-32 table for Node 20.0–20.14 where `zlib.crc32` may not exist
let CRC32_TABLE = null;
function computeCrc32(chunk, prev = 0) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(chunk, prev);
  }
  if (!CRC32_TABLE) {
    CRC32_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n += 1) {
      let c = n;
      for (let k = 0; k < 8; k += 1) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      CRC32_TABLE[n] = c >>> 0;
    }
  }
  let crc = (prev ^ 0xffffffff) >>> 0;
  for (let i = 0; i < chunk.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ chunk[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function assertSingleLineValue(name, value) {
  const str = String(value);
  if (str.includes('\r') || str.includes('\n') || str.includes('\0')) {
    throw new Error(`Refusing unsafe control character in '${name}'`);
  }
  return str;
}

/**
 * Validate a single archive member path against Zip-Slip / Tar-Slip attacks.
 * Rejects empty names, control/NUL bytes, absolute/UNC paths, Windows drive
 * letters, NTFS ADS colons, and `..` traversal segments.
 *
 * @param {string} rawPath
 * @returns {string} Normalized relative path using `/` separators
 */
export function validateArchiveEntryPath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new Error('Archive contains an empty entry path');
  }
  if (rawPath.includes('\0') || rawPath.includes('\r') || rawPath.includes('\n')) {
    throw new Error(`Archive entry contains unsafe control character: ${JSON.stringify(rawPath)}`);
  }

  const norm = rawPath.replace(/\\/g, '/');
  if (norm.startsWith('/')) {
    throw new Error(`Archive contains unsafe absolute or UNC path: '${rawPath}'`);
  }
  if (/^[A-Za-z]:/.test(norm)) {
    throw new Error(`Archive contains unsafe drive-qualified path: '${rawPath}'`);
  }

  const segments = norm.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      throw new Error(`Archive contains unsafe parent traversal ('..') path: '${rawPath}'`);
    }
    if (seg.includes(':')) {
      throw new Error(`Archive contains unsafe colon in path segment: '${rawPath}'`);
    }
  }

  return norm;
}

function readNulTermAscii(buf, start, end) {
  let pos = start;
  while (pos < end && buf[pos] !== 0) {
    pos += 1;
  }
  return buf.subarray(start, pos).toString('utf8');
}

function parseTarSize(header) {
  if ((header[124] & 0x80) !== 0) {
    // GNU/STAR base-256 big-endian integer
    let val = BigInt(header[124] & 0x7f);
    for (let i = 125; i < 136; i += 1) {
      val = (val << 8n) | BigInt(header[i]);
    }
    if (val < 0n || val > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('TAR entry size exceeds safe integer bounds');
    }
    return Number(val);
  }
  const raw = readNulTermAscii(header, 124, 136).trim();
  if (raw.length === 0) {
    return 0;
  }
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Malformed octal size in TAR header: '${raw}'`);
  }
  return parseInt(raw, 8);
}

function verifyTarHeaderChecksum(header) {
  const rawChk = readNulTermAscii(header, 148, 156).trim();
  if (!/^[0-7]+$/.test(rawChk)) {
    throw new Error('Malformed TAR header checksum');
  }
  const expected = parseInt(rawChk, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i += 1) {
    const b = i >= 148 && i < 156 ? 0x20 : header[i];
    unsignedSum += b;
    signedSum += b > 127 ? b - 256 : b;
  }
  if (expected !== unsignedSum && expected !== signedSum) {
    throw new Error(`TAR header checksum mismatch (expected ${expected}, got ${unsignedSum})`);
  }
}

function parsePaxRecords(buf) {
  const records = new Map();
  let offset = 0;
  while (offset < buf.length) {
    const spaceIdx = buf.indexOf(0x20, offset);
    if (spaceIdx === -1) {
      throw new Error('Malformed PAX extended header: missing length delimiter');
    }
    const lenStr = buf.subarray(offset, spaceIdx).toString('ascii');
    if (!/^[0-9]+$/.test(lenStr)) {
      throw new Error('Malformed PAX extended header: invalid record length');
    }
    const recLen = Number(lenStr);
    if (recLen <= spaceIdx - offset + 2 || offset + recLen > buf.length) {
      throw new Error('Malformed PAX extended header: record length out of bounds');
    }
    if (buf[offset + recLen - 1] !== 0x0a) {
      throw new Error('Malformed PAX extended header: missing trailing newline');
    }
    const kv = buf.subarray(spaceIdx + 1, offset + recLen - 1).toString('utf8');
    const eqIdx = kv.indexOf('=');
    if (eqIdx <= 0) {
      throw new Error('Malformed PAX extended header: missing key=value separator');
    }
    records.set(kv.slice(0, eqIdx), kv.slice(eqIdx + 1));
    offset += recLen;
  }
  return records;
}

function isAllZeroBlock(block) {
  for (let i = 0; i < 512; i += 1) {
    if (block[i] !== 0) {
      return false;
    }
  }
  return true;
}

/**
 * Stream-inspect a `.tar.gz` archive BEFORE extraction, verifying every header
 * checksum, PAX/GNU path override, path-traversal rule, and entry type
 * (permitting ONLY regular files `'0'`/`'\0'` and directories `'5'`).
 *
 * @param {string} archivePath
 * @returns {Promise<Array<{ name: string, type: 'file' | 'directory', size: number }>>}
 */
export async function inspectTarGzArchive(archivePath) {
  const entries = [];
  const gunzip = zlib.createGunzip();
  const src = fs.createReadStream(archivePath);
  src.on('error', (err) => gunzip.destroy(err));
  const stream = src.pipe(gunzip);

  let stash = Buffer.alloc(0);
  let state = 'header'; // 'header' | 'meta' | 'skip' | 'eof'
  let remainingBytes = 0;
  let metaKind = '';
  let metaChunks = [];
  let metaActualLen = 0;

  let globalPaxPath = null;
  let pendingPaxPath = null;
  let pendingPaxSize = null;
  let pendingGnuLongName = null;

  for await (const chunk of stream) {
    stash = stash.length === 0 ? chunk : Buffer.concat([stash, chunk]);

    while (stash.length > 0) {
      if (state === 'skip') {
        const take = Math.min(stash.length, remainingBytes);
        stash = stash.subarray(take);
        remainingBytes -= take;
        if (remainingBytes === 0) {
          state = 'header';
        }
        continue;
      }

      if (state === 'meta') {
        if (stash.length < remainingBytes) {
          break;
        }
        const rawBlock = stash.subarray(0, metaActualLen);
        stash = stash.subarray(remainingBytes);
        metaChunks.push(rawBlock);
        const metaBuf = metaChunks.length === 1 ? metaChunks[0] : Buffer.concat(metaChunks);
        metaChunks = [];
        remainingBytes = 0;

        if (metaKind === 'x' || metaKind === 'g') {
          const pax = parsePaxRecords(metaBuf);
          if (pax.has('linkpath') && pax.get('linkpath').length > 0) {
            throw new Error(
              `Archive contains unsafe PAX linkpath entry: '${pax.get('linkpath')}'`,
            );
          }
          if (pax.has('path')) {
            const p = pax.get('path');
            validateArchiveEntryPath(p);
            if (metaKind === 'g') {
              globalPaxPath = p;
            } else {
              pendingPaxPath = p;
            }
          }
          if (metaKind === 'x' && pax.has('size')) {
            const szStr = pax.get('size');
            if (!/^[0-9]+$/.test(szStr)) {
              throw new Error(`Malformed PAX size '${szStr}'`);
            }
            pendingPaxSize = Number(szStr);
          }
        } else if (metaKind === 'L') {
          const longName = readNulTermAscii(metaBuf, 0, metaBuf.length);
          validateArchiveEntryPath(longName);
          pendingGnuLongName = longName;
        }

        state = 'header';
        continue;
      }

      if (stash.length < 512) {
        break;
      }

      const block = stash.subarray(0, 512);
      stash = stash.subarray(512);

      if (isAllZeroBlock(block)) {
        state = 'eof';
        continue;
      }
      if (state === 'eof') {
        throw new Error('Malformed TAR archive: non-zero block after EOF marker');
      }

      verifyTarHeaderChecksum(block);

      const typeByte = block[156];
      const typeFlag = typeByte === 0 ? '0' : String.fromCharCode(typeByte);
      const headerSize = parseTarSize(block);
      const paddedSize = Math.ceil(headerSize / 512) * 512;

      if (typeFlag === 'x' || typeFlag === 'g' || typeFlag === 'L') {
        if (headerSize > MAX_TAR_META_BYTES) {
          throw new Error(`TAR metadata block ('${typeFlag}') exceeds safety limit`);
        }
        if (paddedSize === 0) {
          continue;
        }
        metaKind = typeFlag;
        metaActualLen = headerSize;
        remainingBytes = paddedSize;
        state = 'meta';
        continue;
      }

      if (typeFlag === 'K') {
        throw new Error('Archive contains unsafe GNU LongLink entry');
      }

      const nameField = readNulTermAscii(block, 0, 100);
      const magic = block.subarray(257, 262).toString('ascii');
      const prefixField = magic === 'ustar' ? readNulTermAscii(block, 345, 500) : '';
      const ustarPath = prefixField ? `${prefixField}/${nameField}` : nameField;

      const entryPath = pendingPaxPath ?? pendingGnuLongName ?? globalPaxPath ?? ustarPath;
      const effectiveSize = pendingPaxSize ?? headerSize;
      pendingPaxPath = null;
      pendingGnuLongName = null;
      pendingPaxSize = null;

      if (typeFlag !== '0' && typeFlag !== '5') {
        throw new Error(
          `Archive contains unsafe non-regular entry '${entryPath}' (typeflag '${typeFlag}')`,
        );
      }

      const normPath = validateArchiveEntryPath(entryPath);
      const linkName = readNulTermAscii(block, 157, 257);
      if (linkName.length > 0) {
        throw new Error(`Archive entry '${entryPath}' carries unexpected link target '${linkName}'`);
      }

      entries.push({
        name: normPath,
        type: typeFlag === '5' ? 'directory' : 'file',
        size: effectiveSize,
      });

      const effectivePadded = Math.ceil(effectiveSize / 512) * 512;
      if (effectivePadded > 0) {
        remainingBytes = effectivePadded;
        state = 'skip';
      }
    }
  }

  if (
    stash.length !== 0 ||
    (state !== 'header' && state !== 'eof') ||
    pendingPaxPath !== null ||
    pendingGnuLongName !== null
  ) {
    throw new Error('Truncated or malformed TAR archive');
  }
  if (entries.length === 0) {
    throw new Error('Archive contains zero entries');
  }

  return entries;
}

function parseZip64Extra(extraBuf, needUncomp, needComp, needOffset) {
  let pos = 0;
  while (pos + 4 <= extraBuf.length) {
    const headerId = extraBuf.readUInt16LE(pos);
    const dataSize = extraBuf.readUInt16LE(pos + 2);
    if (pos + 4 + dataSize > extraBuf.length) {
      break;
    }
    if (headerId === 0x0001) {
      let cursor = pos + 4;
      const end = pos + 4 + dataSize;
      const out = {};
      if (needUncomp) {
        if (cursor + 8 > end) throw new Error('Truncated ZIP64 uncompressed size');
        out.uncompressedSize = Number(extraBuf.readBigUInt64LE(cursor));
        cursor += 8;
      }
      if (needComp) {
        if (cursor + 8 > end) throw new Error('Truncated ZIP64 compressed size');
        out.compressedSize = Number(extraBuf.readBigUInt64LE(cursor));
        cursor += 8;
      }
      if (needOffset) {
        if (cursor + 8 > end) throw new Error('Truncated ZIP64 local header offset');
        out.localHeaderOffset = Number(extraBuf.readBigUInt64LE(cursor));
      }
      return out;
    }
    pos += 4 + dataSize;
  }
  throw new Error('Missing required ZIP64 extended information extra field');
}

/**
 * Inspect a `.zip` archive's Central Directory BEFORE extraction, rejecting
 * path traversal, absolute/drive paths, symlinks/reparse points, encrypted entries,
 * and case-colliding duplicate file entries.
 *
 * @param {string} archivePath
 * @returns {Promise<Array<{
 *   name: string,
 *   type: 'file' | 'directory',
 *   compressionMethod: number,
 *   crc32: number,
 *   compressedSize: number,
 *   uncompressedSize: number,
 *   localHeaderOffset: number
 * }>>}
 */
export async function inspectZipArchive(archivePath) {
  const fh = await fs.promises.open(archivePath, 'r');
  try {
    const stat = await fh.stat();
    if (stat.size < 22) {
      throw new Error('Malformed ZIP archive: file smaller than 22-byte EOCD');
    }

    const tailLen = Math.min(stat.size, 65557);
    const tailOffset = stat.size - tailLen;
    const tail = Buffer.allocUnsafe(tailLen);
    await fh.read(tail, 0, tailLen, tailOffset);

    let eocdPos = -1;
    for (let pos = tailLen - 22; pos >= 0; pos -= 1) {
      if (tail.readUInt32LE(pos) === 0x06054b50) {
        const commentLen = tail.readUInt16LE(pos + 20);
        if (pos + 22 + commentLen === tailLen) {
          eocdPos = pos;
          break;
        }
      }
    }
    if (eocdPos === -1) {
      throw new Error('Malformed ZIP archive: End of Central Directory not found');
    }

    const diskNum = tail.readUInt16LE(eocdPos + 4);
    const cdDisk = tail.readUInt16LE(eocdPos + 6);
    if (diskNum !== 0 || cdDisk !== 0) {
      throw new Error('Multi-disk ZIP archives are not supported');
    }

    let totalEntries = tail.readUInt16LE(eocdPos + 10);
    let cdSize = tail.readUInt32LE(eocdPos + 12);
    let cdOffset = tail.readUInt32LE(eocdPos + 16);

    if (
      totalEntries === 0xffff ||
      cdSize === 0xffffffff ||
      cdOffset === 0xffffffff
    ) {
      const locPos = eocdPos - 20;
      if (locPos < 0 || tail.readUInt32LE(locPos) !== 0x07064b50) {
        throw new Error('Malformed ZIP64 archive: EOCD locator missing');
      }
      const zip64EocdOffset = Number(tail.readBigUInt64LE(locPos + 8));
      const z64Buf = Buffer.allocUnsafe(56);
      await fh.read(z64Buf, 0, 56, zip64EocdOffset);
      if (z64Buf.readUInt32LE(0) !== 0x06064b50) {
        throw new Error('Malformed ZIP64 archive: EOCD record signature mismatch');
      }
      totalEntries = Number(z64Buf.readBigUInt64LE(32));
      cdSize = Number(z64Buf.readBigUInt64LE(40));
      cdOffset = Number(z64Buf.readBigUInt64LE(48));
    }

    if (totalEntries === 0) {
      throw new Error('Archive contains zero entries');
    }
    if (cdOffset < 0 || cdSize <= 0 || cdOffset + cdSize > stat.size) {
      throw new Error('Malformed ZIP archive: Central Directory out of bounds');
    }

    const cdBuf = Buffer.allocUnsafe(cdSize);
    await fh.read(cdBuf, 0, cdSize, cdOffset);

    const entries = [];
    const seenFilesLower = new Set();
    let offset = 0;

    for (let i = 0; i < totalEntries; i += 1) {
      if (offset + 46 > cdBuf.length || cdBuf.readUInt32LE(offset) !== 0x02014b50) {
        throw new Error(`Malformed ZIP Central Directory header at entry ${i}`);
      }

      const versionMadeBy = cdBuf.readUInt16LE(offset + 4);
      const hostOs = versionMadeBy >> 8;
      const flags = cdBuf.readUInt16LE(offset + 8);
      if ((flags & 0x0001) !== 0) {
        throw new Error('Encrypted ZIP entries are not permitted');
      }

      const compressionMethod = cdBuf.readUInt16LE(offset + 10);
      const crc32 = cdBuf.readUInt32LE(offset + 16);
      let compressedSize = cdBuf.readUInt32LE(offset + 20);
      let uncompressedSize = cdBuf.readUInt32LE(offset + 24);
      const nameLen = cdBuf.readUInt16LE(offset + 28);
      const extraLen = cdBuf.readUInt16LE(offset + 30);
      const commentLen = cdBuf.readUInt16LE(offset + 32);
      const extAttr = cdBuf.readUInt32LE(offset + 38);
      let localHeaderOffset = cdBuf.readUInt32LE(offset + 42);

      const recordEnd = offset + 46 + nameLen + extraLen + commentLen;
      if (recordEnd > cdBuf.length) {
        throw new Error(`Truncated ZIP Central Directory entry ${i}`);
      }

      const rawName = cdBuf.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');
      const normName = validateArchiveEntryPath(rawName);

      // Unix / macOS mode bits check: permit only regular file (0o100000), dir (0o040000), or 0
      if (hostOs === 3 || hostOs === 19) {
        const unixType = (extAttr >>> 16) & 0o170000;
        if (unixType !== 0 && unixType !== 0o100000 && unixType !== 0o040000) {
          throw new Error(
            `Archive contains unsafe non-regular entry '${rawName}' (Unix mode 0o${(extAttr >>> 16).toString(8)})`,
          );
        }
      }

      // Windows / DOS FILE_ATTRIBUTE_REPARSE_POINT (0x0400) check
      if ((extAttr & 0x0400) !== 0) {
        throw new Error(`Archive contains unsafe reparse-point/symlink entry '${rawName}'`);
      }

      const needUncomp = uncompressedSize === 0xffffffff;
      const needComp = compressedSize === 0xffffffff;
      const needOffset = localHeaderOffset === 0xffffffff;
      if (needUncomp || needComp || needOffset) {
        const extraBuf = cdBuf.subarray(offset + 46 + nameLen, offset + 46 + nameLen + extraLen);
        const z64 = parseZip64Extra(extraBuf, needUncomp, needComp, needOffset);
        if (needUncomp) uncompressedSize = z64.uncompressedSize;
        if (needComp) compressedSize = z64.compressedSize;
        if (needOffset) localHeaderOffset = z64.localHeaderOffset;
      }

      const isDir = normName.endsWith('/');
      const cleanRel = normName.replace(/^\.\/+/, '').replace(/\/+$/, '');

      if (!isDir) {
        if (cleanRel.length === 0) {
          throw new Error(`Invalid file entry name '${rawName}' in ZIP archive`);
        }
        const key = cleanRel.toLowerCase();
        if (seenFilesLower.has(key)) {
          throw new Error(`Archive contains duplicate normalized file path '${rawName}'`);
        }
        seenFilesLower.add(key);
      }

      entries.push({
        name: normName,
        type: isDir ? 'directory' : 'file',
        compressionMethod,
        crc32,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
      });

      offset = recordEnd;
    }

    if (offset !== cdBuf.length) {
      throw new Error('Malformed ZIP Central Directory: trailing unparsed bytes');
    }

    return entries;
  } finally {
    await fh.close();
  }
}

/**
 * Inspect an archive file (`.zip` or `.tar.gz`) fail-closed before extraction.
 *
 * @param {string} archivePath
 */
export async function inspectArchive(archivePath) {
  if (archivePath.endsWith('.zip')) {
    return inspectZipArchive(archivePath);
  }
  if (archivePath.endsWith('.tar.gz') || archivePath.endsWith('.tgz')) {
    return inspectTarGzArchive(archivePath);
  }
  throw new Error(`Unsupported archive extension: '${archivePath}'`);
}

async function readZipEntryDataOffset(fh, localHeaderOffset, fileSize) {
  if (localHeaderOffset < 0 || localHeaderOffset + 30 > fileSize) {
    throw new Error('ZIP local file header offset out of bounds');
  }
  const hdr = Buffer.allocUnsafe(30);
  await fh.read(hdr, 0, 30, localHeaderOffset);
  if (hdr.readUInt32LE(0) !== 0x04034b50) {
    throw new Error('Malformed ZIP local file header signature');
  }
  const nameLen = hdr.readUInt16LE(26);
  const extraLen = hdr.readUInt16LE(28);
  const dataOffset = localHeaderOffset + 30 + nameLen + extraLen;
  if (dataOffset > fileSize) {
    throw new Error('ZIP entry payload offset out of bounds');
  }
  return dataOffset;
}

async function extractZipEntryToBuffer(archivePath, fileSize, entry) {
  const fh = await fs.promises.open(archivePath, 'r');
  let dataOffset;
  try {
    dataOffset = await readZipEntryDataOffset(fh, entry.localHeaderOffset, fileSize);
  } finally {
    await fh.close();
  }

  if (dataOffset + entry.compressedSize > fileSize) {
    throw new Error(`ZIP entry '${entry.name}' payload exceeds archive bounds`);
  }

  const chunks = [];
  let totalBytes = 0;
  let crc = 0;

  const verifier = new Transform({
    transform(chunk, _enc, cb) {
      totalBytes += chunk.length;
      if (totalBytes > entry.uncompressedSize) {
        cb(new Error(`ZIP entry '${entry.name}' exceeded declared uncompressed size`));
        return;
      }
      crc = computeCrc32(chunk, crc);
      chunks.push(chunk);
      cb();
    },
  });

  if (entry.compressedSize === 0) {
    if (entry.uncompressedSize !== 0 || entry.crc32 !== 0) {
      throw new Error(`Corrupt empty ZIP entry '${entry.name}'`);
    }
    return Buffer.alloc(0);
  }

  const sliceStream = fs.createReadStream(archivePath, {
    start: dataOffset,
    end: dataOffset + entry.compressedSize - 1,
  });

  if (entry.compressionMethod === 0) {
    await pipeline(sliceStream, verifier);
  } else if (entry.compressionMethod === 8) {
    await pipeline(sliceStream, zlib.createInflateRaw(), verifier);
  } else {
    throw new Error(
      `Unsupported ZIP compression method ${entry.compressionMethod} on '${entry.name}'`,
    );
  }

  if (totalBytes !== entry.uncompressedSize) {
    throw new Error(
      `ZIP size mismatch on '${entry.name}': expected ${entry.uncompressedSize}, got ${totalBytes}`,
    );
  }
  if ((crc >>> 0) !== (entry.crc32 >>> 0)) {
    throw new Error(
      `ZIP CRC-32 mismatch on '${entry.name}': expected 0x${entry.crc32.toString(16)}, got 0x${(crc >>> 0).toString(16)}`,
    );
  }

  return Buffer.concat(chunks);
}

async function extractZipEntryToFile(archivePath, fileSize, entry, destPath) {
  const fh = await fs.promises.open(archivePath, 'r');
  let dataOffset;
  try {
    dataOffset = await readZipEntryDataOffset(fh, entry.localHeaderOffset, fileSize);
  } finally {
    await fh.close();
  }

  if (dataOffset + entry.compressedSize > fileSize) {
    throw new Error(`ZIP entry '${entry.name}' payload exceeds archive bounds`);
  }

  fs.mkdirSync(path.dirname(destPath), { recursive: true });

  if (entry.compressedSize === 0) {
    if (entry.uncompressedSize !== 0 || entry.crc32 !== 0) {
      throw new Error(`Corrupt empty ZIP entry '${entry.name}'`);
    }
    fs.writeFileSync(destPath, '');
    return;
  }

  let totalBytes = 0;
  let crc = 0;
  const verifier = new Transform({
    transform(chunk, _enc, cb) {
      totalBytes += chunk.length;
      if (totalBytes > entry.uncompressedSize) {
        cb(new Error(`ZIP entry '${entry.name}' exceeded declared uncompressed size`));
        return;
      }
      crc = computeCrc32(chunk, crc);
      cb(null, chunk);
    },
  });

  const sliceStream = fs.createReadStream(archivePath, {
    start: dataOffset,
    end: dataOffset + entry.compressedSize - 1,
  });
  const outStream = fs.createWriteStream(destPath, { flags: 'wx' });

  if (entry.compressionMethod === 0) {
    await pipeline(sliceStream, verifier, outStream);
  } else if (entry.compressionMethod === 8) {
    await pipeline(sliceStream, zlib.createInflateRaw(), verifier, outStream);
  } else {
    outStream.destroy();
    throw new Error(
      `Unsupported ZIP compression method ${entry.compressionMethod} on '${entry.name}'`,
    );
  }

  if (totalBytes !== entry.uncompressedSize) {
    throw new Error(
      `ZIP size mismatch on '${entry.name}': expected ${entry.uncompressedSize}, got ${totalBytes}`,
    );
  }
  if ((crc >>> 0) !== (entry.crc32 >>> 0)) {
    throw new Error(
      `ZIP CRC-32 mismatch on '${entry.name}': expected 0x${entry.crc32.toString(16)}, got 0x${(crc >>> 0).toString(16)}`,
    );
  }
}

function toWindowsExtendedPath(fullPath) {
  if (fullPath.startsWith('\\\\?\\')) {
    return fullPath;
  }
  if (fullPath.startsWith('\\\\')) {
    return `\\\\?\\UNC\\${fullPath.slice(2)}`;
  }
  return `\\\\?\\${fullPath}`;
}

function restoreProofMtimes(metaBuf, proofPaths, tempDir) {
  if (metaBuf.length !== 8 * proofPaths.length) {
    throw new Error(
      `K2 proof timestamp metadata mismatch: ${metaBuf.length} bytes for ${proofPaths.length} proof files`,
    );
  }
  if (proofPaths.length === 0) {
    return;
  }

  const pairs = [];
  for (let i = 0; i < proofPaths.length; i += 1) {
    const ticks = metaBuf.readBigInt64LE(i * 8);
    if (ticks <= 0n || ticks > DOTNET_MAX_TICKS) {
      throw new Error(`Invalid K2 proof timestamp ticks (${ticks}) in .blood-proof-mtimes`);
    }
    pairs.push({ ticks, filePath: proofPaths[i] });
  }

  if (process.platform === 'win32') {
    const listFile = path.join(tempDir, `proof-mtimes-${crypto.randomUUID()}.tsv`);
    const lines = pairs
      .map(({ ticks, filePath }) => `${ticks.toString()}\t${toWindowsExtendedPath(filePath)}`)
      .join('\n');
    fs.writeFileSync(listFile, lines, 'utf8');
    try {
      const psScript = [
        '$ErrorActionPreference = "Stop"',
        'foreach ($line in [System.IO.File]::ReadLines($env:BLOOD_MTIME_LIST)) {',
        '  if ($line.Length -eq 0) { continue }',
        '  $idx = $line.IndexOf([char]9)',
        '  $ticks = [long]$line.Substring(0, $idx)',
        '  $p = $line.Substring($idx + 1)',
        '  [System.IO.File]::SetLastWriteTimeUtc($p, [System.DateTime]::new($ticks, [System.DateTimeKind]::Utc))',
        '}',
      ].join('; ');
      execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], {
        shell: false,
        stdio: 'pipe',
        env: { ...process.env, BLOOD_MTIME_LIST: listFile },
        timeout: 60_000,
      });
    } finally {
      fs.rmSync(listFile, { force: true });
    }
  } else {
    for (const { ticks, filePath } of pairs) {
      const unixSeconds = Number(ticks - DOTNET_UNIX_EPOCH_TICKS) / 1e7;
      fs.utimesSync(filePath, unixSeconds, unixSeconds);
    }
  }
}

/**
 * Inspect and extract a `.zip` archive into `destDir` with CRC-32 verification,
 * Zip-Slip path containment checks, and `.blood-proof-mtimes` restoration.
 *
 * @param {string} archivePath
 * @param {string} destDir
 * @param {string} [tempDir=os.tmpdir()]
 */
export async function extractZipArchive(archivePath, destDir, tempDir = os.tmpdir()) {
  const entries = await inspectZipArchive(archivePath);
  const stat = await fs.promises.stat(archivePath);
  const resolvedDest = path.resolve(destDir);
  const destPrefix = resolvedDest.endsWith(path.sep)
    ? resolvedDest
    : `${resolvedDest}${path.sep}`;

  fs.mkdirSync(resolvedDest, { recursive: true });

  let metaEntry = null;
  const proofDestPaths = [];

  for (const entry of entries) {
    const cleanRel = entry.name.replace(/^\.\/+/, '');
    if (cleanRel.length === 0) {
      continue;
    }

    if (entry.type === 'file' && cleanRel.toLowerCase() === '.blood-proof-mtimes') {
      metaEntry = entry;
      continue;
    }

    const targetPath = path.resolve(resolvedDest, cleanRel);
    if (targetPath !== resolvedDest && !targetPath.startsWith(destPrefix)) {
      throw new Error(`Refusing archive entry escaping destination root: '${entry.name}'`);
    }

    if (entry.type === 'directory') {
      fs.mkdirSync(targetPath, { recursive: true });
      continue;
    }

    await extractZipEntryToFile(archivePath, stat.size, entry, targetPath);

    if (PROOF_PATH_RE.test(cleanRel)) {
      proofDestPaths.push(targetPath);
    }
  }

  if (metaEntry !== null) {
    const metaBuf = await extractZipEntryToBuffer(archivePath, stat.size, metaEntry);
    restoreProofMtimes(metaBuf, proofDestPaths, tempDir);
  }
}

/**
 * Inspect and extract a `.zip` or `.tar.gz` archive into `destDir` after
 * fail-closed pre-extraction inspection.
 *
 * @param {string} archivePath
 * @param {string} destDir
 * @param {string} [tempDir=os.tmpdir()]
 */
export async function extractArchive(archivePath, destDir, tempDir = os.tmpdir()) {
  if (archivePath.endsWith('.zip')) {
    await extractZipArchive(archivePath, destDir, tempDir);
    return;
  }
  if (archivePath.endsWith('.tar.gz') || archivePath.endsWith('.tgz')) {
    await inspectTarGzArchive(archivePath);
    fs.mkdirSync(destDir, { recursive: true });
    execFileSync('tar', ['-xzf', archivePath, '-C', destDir], {
      shell: false,
      stdio: 'pipe',
      timeout: 300_000,
    });
    return;
  }
  throw new Error(`Unsupported archive format: '${archivePath}'`);
}

function isRegularNonEmptyFile(filePath) {
  try {
    const st = fs.lstatSync(filePath);
    return st.isFile() && st.size > 0;
  } catch {
    return false;
  }
}

function isRealDirectory(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    return st.isDirectory();
  } catch {
    return false;
  }
}

/**
 * Check whether `toolchainDir` contains all required Blood compiler + K2 sysroot
 * artifacts (without symlinks) and optionally matches `.source-repo` provenance.
 *
 * @param {string} toolchainDir
 * @param {string} host
 * @param {string | null} [expectedRepo=null]
 * @returns {boolean}
 */
export function isInstallComplete(toolchainDir, host, expectedRepo = null) {
  if (!isRealDirectory(toolchainDir)) {
    return false;
  }

  if (expectedRepo !== null) {
    const provenancePath = path.join(toolchainDir, '.source-repo');
    try {
      const st = fs.lstatSync(provenancePath);
      if (!st.isFile()) {
        return false;
      }
      const recorded = fs.readFileSync(provenancePath, 'utf8').trim();
      if (recorded !== expectedRepo) {
        return false;
      }
    } catch {
      return false;
    }
  }

  if (host.startsWith('windows-')) {
    return (
      isRegularNonEmptyFile(path.join(toolchainDir, 'bin', 'blood.exe')) &&
      isRealDirectory(path.join(toolchainDir, 'share', 'blood')) &&
      isRealDirectory(path.join(toolchainDir, 'share', 'blood', 'std-store')) &&
      isRegularNonEmptyFile(
        path.join(toolchainDir, 'share', 'blood', 'std-store', 'sysroot.k2'),
      )
    );
  }

  return (
    isRegularNonEmptyFile(path.join(toolchainDir, 'blood')) &&
    isRealDirectory(path.join(toolchainDir, 'std-store')) &&
    isRegularNonEmptyFile(path.join(toolchainDir, 'std-store', 'sysroot.k2'))
  );
}

function atomicSymlink(target, linkPath) {
  const parent = path.dirname(linkPath);
  if (!isRealDirectory(parent)) {
    throw new Error(`Refusing to write symlink into non-directory '${parent}'`);
  }
  try {
    const existing = fs.lstatSync(linkPath);
    if (!existing.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite existing non-symlink '${linkPath}'`);
    }
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  const tmpLink = path.join(parent, `.tmp-link-${crypto.randomUUID()}`);
  fs.symlinkSync(target, tmpLink);
  try {
    fs.renameSync(tmpLink, linkPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpLink);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

/**
 * Update Unix `rootDir/default` -> `toolchains/v<ver>` and `rootDir/bin/blood`
 * (plus `blood-dev` if present) -> `../default/...` symlinks atomically.
 *
 * @param {string} rootDir
 * @param {string} toolchainDir
 * @param {string} version
 * @returns {string} `binDir` (`path.join(rootDir, 'bin')`)
 */
export function updateUnixSymlinks(rootDir, toolchainDir, version) {
  const binDir = path.join(rootDir, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  if (!isRealDirectory(rootDir) || !isRealDirectory(binDir)) {
    throw new Error(`Toolchain root '${rootDir}' and '${binDir}' must be real directories`);
  }

  const bloodBin = path.join(toolchainDir, 'blood');
  fs.chmodSync(bloodBin, 0o755);

  const bloodDevBin = path.join(toolchainDir, 'blood-dev');
  const hasDev = isRegularNonEmptyFile(bloodDevBin);
  if (hasDev) {
    fs.chmodSync(bloodDevBin, 0o755);
  }

  atomicSymlink('../default/blood', path.join(binDir, 'blood'));
  if (hasDev) {
    atomicSymlink('../default/blood-dev', path.join(binDir, 'blood-dev'));
  }
  atomicSymlink(`toolchains/v${version}`, path.join(rootDir, 'default'));

  if (!hasDev) {
    const devShim = path.join(binDir, 'blood-dev');
    try {
      if (fs.lstatSync(devShim).isSymbolicLink()) {
        fs.unlinkSync(devShim);
      }
    } catch {
      // absent is fine
    }
  }

  return binDir;
}

async function streamResponseToFile(res, destPath, maxBytes, label) {
  if (!res.body) {
    throw new Error(`Empty HTTP response body while downloading ${label}`);
  }
  let received = 0;
  const limiter = new Transform({
    transform(chunk, _enc, cb) {
      received += chunk.length;
      if (received > maxBytes) {
        cb(new Error(`Downloaded ${label} exceeds maximum size limit (${maxBytes} bytes)`));
        return;
      }
      cb(null, chunk);
    },
  });
  const out = fs.createWriteStream(destPath, { flags: 'wx' });
  await pipeline(Readable.fromWeb(res.body), limiter, out);
}

async function resolvePrivateAssetApiUrl(repo, tag, assetName, token, fetchImpl) {
  const apiUrl = `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`;
  const res = await fetchImpl(apiUrl, {
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'User-Agent': 'setup-blood',
      'X-GitHub-Api-Version': '2022-11-28',
    },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    return null;
  }
  const release = await res.json();
  if (!release || !Array.isArray(release.assets)) {
    return null;
  }
  const found = release.assets.find((a) => a && a.name === assetName);
  return found && typeof found.url === 'string' ? found.url : null;
}

/**
 * Download a release asset from `https://github.com/<repo>/releases/download/v<ver>/<file>`,
 * falling back to the GitHub Release Assets API for private repositories when `token` is provided.
 */
export async function downloadReleaseAsset({
  repo,
  version,
  assetName,
  destPath,
  maxBytes,
  token = '',
  fetchImpl = fetch,
}) {
  const tag = `v${version}`;
  const directUrl = `https://github.com/${repo}/releases/download/${tag}/${assetName}`;
  const headers = { 'User-Agent': 'setup-blood' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let lastError = null;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      fs.rmSync(destPath, { force: true });
      let res = await fetchImpl(directUrl, {
        headers,
        signal: AbortSignal.timeout(300_000),
      });

      if (res.status === 404 && token) {
        const apiAssetUrl = await resolvePrivateAssetApiUrl(
          repo,
          tag,
          assetName,
          token,
          fetchImpl,
        );
        if (apiAssetUrl) {
          res = await fetchImpl(apiAssetUrl, {
            headers: {
              Accept: 'application/octet-stream',
              Authorization: `Bearer ${token}`,
              'User-Agent': 'setup-blood',
              'X-GitHub-Api-Version': '2022-11-28',
            },
            signal: AbortSignal.timeout(300_000),
          });
        }
      }

      if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt < 3) {
        await new Promise((r) => setTimeout(r, attempt * 1000));
        continue;
      }
      if (!res.ok) {
        throw new Error(
          `Failed to download '${assetName}' from ${repo}@${tag}: HTTP ${res.status} ${res.statusText}`,
        );
      }

      await streamResponseToFile(res, destPath, maxBytes, assetName);
      return;
    } catch (err) {
      lastError = err;
      fs.rmSync(destPath, { force: true });
      const isRetryable =
        err &&
        (err.name === 'TimeoutError' ||
          err.name === 'TypeError' ||
          err.code === 'ECONNRESET');
      if (isRetryable && attempt < 3) {
        await new Promise((r) => setTimeout(r, attempt * 1000));
        continue;
      }
      throw err;
    }
  }
  throw lastError || new Error(`Failed to download '${assetName}'`);
}

function unwrapPayloadRootIfWrapped(stagePayload, host) {
  const expectRel = host.startsWith('windows-')
    ? path.join('bin', 'blood.exe')
    : 'blood';
  if (isRegularNonEmptyFile(path.join(stagePayload, expectRel))) {
    return stagePayload;
  }
  const children = fs.readdirSync(stagePayload, { withFileTypes: true });
  if (children.length === 1 && children[0].isDirectory()) {
    const inner = path.join(stagePayload, children[0].name);
    if (isRegularNonEmptyFile(path.join(inner, expectRel))) {
      return inner;
    }
  }
  return stagePayload;
}

/**
 * Main entrypoint for `src/install.mjs`.
 *
 * @param {Record<string, string | undefined>} [env=process.env]
 * @param {typeof fetch} [fetchImpl=fetch]
 * @param {typeof execFileSync} [execImpl=execFileSync]
 */
export async function runInstall(
  env = process.env,
  fetchImpl = fetch,
  execImpl = execFileSync,
) {
  const version = validateSemver((env.BLOOD_VERSION || '').trim());
  const host = assertSingleLineValue('BLOOD_HOST', (env.BLOOD_HOST || '').trim());
  if (!VALID_HOSTS.has(host)) {
    throw new Error(`Invalid BLOOD_HOST '${host}'`);
  }

  const repo = validateRepo((env.BLOOD_TOOLCHAIN_REPO || 'anomalyco/blood').trim());
  const rootDir = assertSingleLineValue('BLOOD_ROOT_DIR', (env.BLOOD_ROOT_DIR || '').trim());
  const toolchainDir = assertSingleLineValue(
    'BLOOD_TOOLCHAIN_DIR',
    (env.BLOOD_TOOLCHAIN_DIR || '').trim(),
  );
  if (!rootDir || !toolchainDir) {
    throw new Error('BLOOD_ROOT_DIR and BLOOD_TOOLCHAIN_DIR must be set');
  }

  const explicitVersion = (env.EXPLICIT_VERSION || '').trim() === 'true';
  const token = (env.GITHUB_TOKEN || '').trim();
  const isWindowsHost = host === 'windows-x86_64';
  const ext = isWindowsHost ? 'zip' : 'tar.gz';
  const archiveName = `blood-${version}-${host}.${ext}`;

  if (isInstallComplete(toolchainDir, host, repo)) {
    console.log(`Blood v${version} (${host}) already cached at ${toolchainDir}`);
  } else {
    const toolchainsParent = path.dirname(toolchainDir);
    fs.mkdirSync(toolchainsParent, { recursive: true, mode: 0o755 });
    if (!isRealDirectory(rootDir) || !isRealDirectory(toolchainsParent)) {
      throw new Error(
        `Toolchain root '${rootDir}' and '${toolchainsParent}' must be directories, not symlinks`,
      );
    }

    const downloadTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'setup-blood-dl-'));
    const stageParent = fs.mkdtempSync(
      path.join(toolchainsParent, `.stage-${version}-`),
    );
    const stagePayload = path.join(stageParent, 'payload');
    fs.mkdirSync(stagePayload, { mode: 0o700 });

    try {
      const sumsPath = path.join(downloadTmp, 'SHA256SUMS.txt');
      const archivePath = path.join(downloadTmp, archiveName);

      console.log(`Downloading Blood v${version} (${host}) from ${repo}...`);
      await Promise.all([
        downloadReleaseAsset({
          repo,
          version,
          assetName: 'SHA256SUMS.txt',
          destPath: sumsPath,
          maxBytes: MAX_SUMS_BYTES,
          token,
          fetchImpl,
        }),
        downloadReleaseAsset({
          repo,
          version,
          assetName: archiveName,
          destPath: archivePath,
          maxBytes: MAX_ARCHIVE_BYTES,
          token,
          fetchImpl,
        }),
      ]);

      const sumsText = fs.readFileSync(sumsPath, 'utf8');
      const verifiedSha = await verifyFileSha256(archivePath, sumsText, archiveName);
      console.log(`Verified SHA-256 (${archiveName}): ${verifiedSha}`);

      await extractArchive(archivePath, stagePayload, downloadTmp);

      const payloadRoot = unwrapPayloadRootIfWrapped(stagePayload, host);
      if (!isWindowsHost) {
        const stagedBlood = path.join(payloadRoot, 'blood');
        if (isRegularNonEmptyFile(stagedBlood)) {
          fs.chmodSync(stagedBlood, 0o755);
        }
        const stagedDev = path.join(payloadRoot, 'blood-dev');
        if (isRegularNonEmptyFile(stagedDev)) {
          fs.chmodSync(stagedDev, 0o755);
        }
      }

      if (!isInstallComplete(payloadRoot, host, null)) {
        throw new Error(
          `Extracted archive '${archiveName}' is incomplete (missing compiler binary or std-store/sysroot.k2)`,
        );
      }

      fs.writeFileSync(path.join(payloadRoot, '.source-repo'), `${repo}\n`, 'utf8');
      fs.writeFileSync(
        path.join(payloadRoot, '.archive-sha256'),
        `${verifiedSha}\n`,
        'utf8',
      );
      if (!isWindowsHost) {
        fs.chmodSync(payloadRoot, 0o755);
      }

      if (fs.existsSync(toolchainDir)) {
        fs.rmSync(toolchainDir, { recursive: true, force: true });
      }
      await renameWithRetry(payloadRoot, toolchainDir);
      console.log(`Installed Blood v${version} to ${toolchainDir}`);
    } finally {
      fs.rmSync(stageParent, { recursive: true, force: true });
      fs.rmSync(downloadTmp, { recursive: true, force: true });
    }
  }

  const binDir = isWindowsHost
    ? path.join(toolchainDir, 'bin')
    : updateUnixSymlinks(rootDir, toolchainDir, version);

  assertSingleLineValue('binDir', binDir);

  if (env.GITHUB_PATH) {
    fs.appendFileSync(env.GITHUB_PATH, `${binDir}\n`, 'utf8');
  }

  if (env.GITHUB_ENV) {
    const envLines = [`BLOOD_TOOLCHAIN_REPO=${repo}`];
    if (explicitVersion) {
      envLines.push(`BLOOD_TOOLCHAIN=${version}`);
    }
    fs.appendFileSync(env.GITHUB_ENV, `${envLines.join('\n')}\n`, 'utf8');
  }

  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, `bin-dir=${binDir}\n`, 'utf8');
  }

  const bloodExe = path.join(binDir, isWindowsHost ? 'blood.exe' : 'blood');
  const versionOut = execImpl(bloodExe, ['--version'], {
    shell: false,
    cwd: os.tmpdir(),
    encoding: 'utf8',
    timeout: 30_000,
    env: {
      ...env,
      BLOOD_TOOLCHAIN: 'local',
      BLOOD_TOOLCHAIN_AUTO: '0',
    },
  }).trim();

  console.log(versionOut);
  const firstLine = versionOut.split(/\r?\n/, 1)[0] || '';
  const escapedVersion = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (!new RegExp(`(?:^|\\s)${escapedVersion}(?:\\s|$)`).test(firstLine)) {
    throw new Error(
      `Installed blood binary reported unexpected version '${versionOut}' (expected '${version}')`,
    );
  }
  return { binDir, versionOut };
}

async function renameWithRetry(srcPath, destPath) {
  const retryCodes = new Set(['EPERM', 'EACCES', 'EBUSY']);
  for (let attempt = 1; attempt <= 5; attempt += 1) {
    try {
      fs.renameSync(srcPath, destPath);
      return;
    } catch (err) {
      if (process.platform !== 'win32' || !retryCodes.has(err?.code) || attempt === 5) {
        throw err;
      }
      await new Promise((r) => setTimeout(r, attempt * 50));
    }
  }
}

function isDirectRun() {
  if (!process.argv[1]) {
    return false;
  }
  const selfPath = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(selfPath);
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(selfPath);
  }
}

if (isDirectRun()) {
  runInstall().catch((err) => {
    console.error(`::error::setup-blood (install): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
