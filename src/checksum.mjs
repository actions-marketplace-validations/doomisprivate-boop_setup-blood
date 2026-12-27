import crypto from 'node:crypto';
import fs from 'node:fs';

const HEX64_RE = /^[0-9a-fA-F]{64}$/;

/**
 * Parse `SHA256SUMS.txt` content (`<64-hex>  <filename>` or `<64-hex> *<filename>`),
 * failing closed on missing, malformed, or conflicting duplicate entries.
 *
 * @param {string} text
 * @param {string} filename
 * @returns {string} Lowercase 64-character SHA-256 hex digest
 */
export function parseSha256Sums(text, filename) {
  if (typeof text !== 'string') {
    throw new Error('SHA256SUMS content must be a string');
  }
  if (typeof filename !== 'string' || filename.length === 0) {
    throw new Error('Target filename for SHA256SUMS lookup must be a non-empty string');
  }

  const wantName = filename.startsWith('./') ? filename.slice(2) : filename;
  let found = null;

  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i];
    if (line.length === 0) {
      continue;
    }
    if (line.length < 67) {
      throw new Error(`Malformed SHA256SUMS.txt line ${i + 1}: line too short`);
    }

    const digest = line.slice(0, 64);
    const sep = line.slice(64, 66);
    const rawName = line.slice(66);

    if (!HEX64_RE.test(digest)) {
      throw new Error(`Malformed SHA256SUMS.txt line ${i + 1}: invalid 64-hex digest`);
    }
    if (sep !== '  ' && sep !== ' *') {
      throw new Error(
        `Malformed SHA256SUMS.txt line ${i + 1}: expected two-space ('  ') or binary (' *') separator`,
      );
    }

    const entryName = rawName.startsWith('./') ? rawName.slice(2) : rawName;
    if (entryName.length === 0 || entryName.includes('\0')) {
      throw new Error(`Malformed SHA256SUMS.txt line ${i + 1}: invalid filename`);
    }

    if (entryName !== wantName) {
      continue;
    }

    const lower = digest.toLowerCase();
    if (found === null) {
      found = lower;
    } else if (found !== lower) {
      throw new Error(
        `Conflicting duplicate SHA-256 entries for '${wantName}' in SHA256SUMS.txt`,
      );
    }
  }

  if (found === null) {
    throw new Error(`SHA256SUMS.txt contains no entry for '${wantName}'`);
  }

  return found;
}

/**
 * Compute the lowercase SHA-256 hex digest of a file using streaming `node:crypto`.
 *
 * @param {string} filePath
 * @returns {Promise<string>}
 */
export async function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  const stream = fs.createReadStream(filePath);
  for await (const chunk of stream) {
    hash.update(chunk);
  }
  return hash.digest('hex').toLowerCase();
}

/**
 * Verify a file's SHA-256 digest against `SHA256SUMS.txt` content fail-closed
 * before any archive inspection or extraction.
 *
 * @param {string} filePath
 * @param {string} sumsText
 * @param {string} filename
 * @returns {Promise<string>} Verified lowercase 64-hex SHA-256 digest
 */
export async function verifyFileSha256(filePath, sumsText, filename) {
  if (typeof filename !== 'string' || filename.length === 0) {
    throw new Error('Filename is required for SHA-256 verification');
  }
  const expected = parseSha256Sums(sumsText, filename);
  const actual = await sha256File(filePath);

  const expectedBuf = Buffer.from(expected, 'hex');
  const actualBuf = Buffer.from(actual, 'hex');
  if (
    expectedBuf.length !== actualBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, actualBuf)
  ) {
    throw new Error(
      `SHA-256 mismatch for '${filename}': expected ${expected}, got ${actual}`,
    );
  }

  return actual;
}
