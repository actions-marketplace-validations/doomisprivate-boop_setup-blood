import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import zlib from 'node:zlib';

import {
  parseSha256Sums,
  sha256File,
  verifyFileSha256,
} from '../src/checksum.mjs';
import {
  extractZipArchive,
  inspectTarGzArchive,
  inspectZipArchive,
  isInstallComplete,
  runInstall,
  updateUnixSymlinks,
  validateArchiveEntryPath,
} from '../src/install.mjs';
import {
  detectHost,
  findManifestPin,
  parseToolchainPin,
  validateRepo,
  validateSemver,
} from '../src/manifest.mjs';
import {
  computeToolchainPaths,
  formatGithubOutputs,
  resolveVersion,
  runResolve,
} from '../src/resolve.mjs';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'setup-blood-test-'));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });
}

/**
 * Build a minimal POSIX USTAR `.tar.gz` buffer in memory for deterministic unit testing.
 *
 * @param {Array<{ name: string, typeFlag?: string, content?: Buffer | string, linkName?: string }>} items
 */
function buildTarGzBuffer(items) {
  const blocks = [];

  for (const item of items) {
    const typeFlag = item.typeFlag ?? '0';
    const data =
      item.content !== undefined
        ? Buffer.isBuffer(item.content)
          ? item.content
          : Buffer.from(item.content, 'utf8')
        : Buffer.alloc(0);

    const hdr = Buffer.alloc(512, 0);
    hdr.write(item.name, 0, Math.min(Buffer.byteLength(item.name), 100), 'utf8');
    hdr.write('0000755\0', 100, 8, 'ascii');
    hdr.write('0000000\0', 108, 8, 'ascii');
    hdr.write('0000000\0', 116, 8, 'ascii');
    hdr.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
    hdr.write(`${Math.floor(1700000000).toString(8).padStart(11, '0')}\0`, 136, 12, 'ascii');
    hdr.fill(0x20, 148, 156);
    hdr[156] = typeFlag.charCodeAt(0);
    if (item.linkName) {
      hdr.write(item.linkName, 157, Math.min(Buffer.byteLength(item.linkName), 100), 'utf8');
    }
    hdr.write('ustar\0', 257, 6, 'ascii');
    hdr.write('00', 263, 2, 'ascii');

    let sum = 0;
    for (let i = 0; i < 512; i += 1) {
      sum += hdr[i];
    }
    hdr.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');

    blocks.push(hdr);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) {
        blocks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }

  // Two 512-byte zero EOF blocks
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

function testCrc32(buf) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let b = 0; b < 8; b += 1) {
      crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Build a valid `.zip` buffer in memory supporting Stored (0) and Deflate (8) entries,
 * plus custom `versionMadeBy` and `externalAttributes` for symlink/reparse tests.
 *
 * @param {Array<{
 *   name: string,
 *   content?: Buffer | string,
 *   method?: 0 | 8,
 *   hostOs?: number,
 *   unixMode?: number,
 *   dosAttrs?: number,
 *   flags?: number
 * }>} items
 */
function buildZipBuffer(items) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const item of items) {
    const nameBuf = Buffer.from(item.name, 'utf8');
    const isDir = item.name.endsWith('/');
    const rawData =
      item.content !== undefined
        ? Buffer.isBuffer(item.content)
          ? item.content
          : Buffer.from(item.content, 'utf8')
        : Buffer.alloc(0);
    const method = isDir ? 0 : (item.method ?? 8);
    const compData = method === 8 ? zlib.deflateRawSync(rawData) : rawData;
    const crc = isDir ? 0 : testCrc32(rawData);
    const flags = item.flags ?? 0;

    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4);
    localHdr.writeUInt16LE(flags, 6);
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(0, 10);
    localHdr.writeUInt16LE(0, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(compData.length, 18);
    localHdr.writeUInt32LE(rawData.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);

    const localOffset = offset;
    localParts.push(localHdr, nameBuf, compData);
    offset += localHdr.length + nameBuf.length + compData.length;

    const hostOs = item.hostOs ?? 3; // Unix by default
    const defaultUnixMode = isDir ? 0o040755 : 0o100644;
    const unixMode = item.unixMode ?? defaultUnixMode;
    const dosAttrs = item.dosAttrs ?? (isDir ? 0x10 : 0x00);
    const extAttr = (((unixMode & 0xffff) << 16) | (dosAttrs & 0xffff)) >>> 0;

    const cdHdr = Buffer.alloc(46);
    cdHdr.writeUInt32LE(0x02014b50, 0);
    cdHdr.writeUInt16LE(((hostOs & 0xff) << 8) | 20, 4);
    cdHdr.writeUInt16LE(20, 6);
    cdHdr.writeUInt16LE(flags, 8);
    cdHdr.writeUInt16LE(method, 10);
    cdHdr.writeUInt16LE(0, 12);
    cdHdr.writeUInt16LE(0, 14);
    cdHdr.writeUInt32LE(crc, 16);
    cdHdr.writeUInt32LE(compData.length, 20);
    cdHdr.writeUInt32LE(rawData.length, 24);
    cdHdr.writeUInt16LE(nameBuf.length, 28);
    cdHdr.writeUInt16LE(0, 30);
    cdHdr.writeUInt16LE(0, 32);
    cdHdr.writeUInt16LE(0, 34);
    cdHdr.writeUInt16LE(0, 36);
    cdHdr.writeUInt32LE(extAttr, 38);
    cdHdr.writeUInt32LE(localOffset, 42);

    cdParts.push(cdHdr, nameBuf);
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(items.length, 8);
  eocd.writeUInt16LE(items.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

describe('manifest.mjs — validateRepo & validateSemver & detectHost', () => {
  it('validates GitHub owner/repo slugs strictly', () => {
    assert.equal(validateRepo('anomalyco/blood'), 'anomalyco/blood');
    assert.equal(validateRepo('doomisprivate-boop/setup-blood'), 'doomisprivate-boop/setup-blood');
    assert.equal(validateRepo('org_1.2-a/repo_3.4-b'), 'org_1.2-a/repo_3.4-b');

    for (const bad of [
      '',
      'anomalyco',
      '/blood',
      'anomalyco/',
      'a/b/c',
      '../blood',
      'anomalyco/..',
      'anom..alyco/blood',
      'anomalyco/blo..od',
      './blood',
      'anomalyco/.',
      'anomalyco/blood repo',
      'anomalyco/blood\nfoo',
      'anömalyco/blood',
      'anomalyco/blood?x=1',
      null,
      undefined,
    ]) {
      assert.throws(() => validateRepo(bad), /Invalid repository/);
    }
  });

  it('validates strict X.Y.Z semver without leading v or leading zeros', () => {
    assert.equal(validateSemver('0.0.24'), '0.0.24');
    assert.equal(validateSemver('0.1.0'), '0.1.0');
    assert.equal(validateSemver('12.34.56'), '12.34.56');

    for (const bad of [
      '',
      'v0.0.24',
      'V1.0.0',
      '01.0.0',
      '0.01.0',
      '0.0.00',
      '1.2',
      '1.2.3.4',
      '1.2.3-alpha.1',
      '1.2.3+build1',
      'latest',
      ' 0.1.0 ',
      '0.1.0\n',
      null,
    ]) {
      assert.throws(() => validateSemver(bad), /Invalid version/);
    }
  });

  it('maps supported platforms and rejects unsupported hosts', () => {
    assert.equal(detectHost('darwin', 'arm64'), 'macos-arm64');
    assert.equal(detectHost('linux', 'x64'), 'linux-x86_64');
    assert.equal(detectHost('linux', 'arm64'), 'linux-arm64');
    assert.equal(detectHost('win32', 'x64'), 'windows-x86_64');

    assert.throws(() => detectHost('darwin', 'x64'), /Unsupported host platform/);
    assert.throws(() => detectHost('win32', 'arm64'), /Unsupported host platform/);
    assert.throws(() => detectHost('freebsd', 'x64'), /Unsupported host platform/);
  });
});

describe('manifest.mjs — parseToolchainPin & findManifestPin', () => {
  it('parses single-line and multi-line Blood manifests', () => {
    assert.equal(
      parseToolchainPin('Package { name: "app", toolchain: "0.0.24" }'),
      '0.0.24',
    );

    const multiLine = `
      /// Root workspace manifest
      Workspace {
          toolchain: "1.2.3"
          members: ["std", "compiler", "pkg/**", "apps/*"]
      }
    `;
    assert.equal(parseToolchainPin(multiLine), '1.2.3');

    const newlineAfterColon = `
      Package {
          name: "split"
          toolchain:
            "0.4.2"
          caps: [.Fs, .Net]
      }
    `;
    assert.equal(parseToolchainPin(newlineAfterColon), '0.4.2');
  });

  it('returns null when no root-level toolchain pin exists', () => {
    const unpinned = `
      Package {
          name: "blood"
          entry: "blood.toolchain.main"
          my_toolchain: "9.9.9"
      }
    `;
    assert.equal(parseToolchainPin(unpinned), null);
    assert.equal(parseToolchainPin('// empty comment only\n'), null);
  });

  it('ignores // comments, /* */ comments, and string literals containing toolchain:', () => {
    const tricky = `
      // toolchain: "9.9.9"
      /// Doc comment with "unbalanced quote and toolchain: "8.8.8"
      Package {
          name: "demo"
          homepage: "https://example.com // not a comment toolchain: \\"7.7.7\\""
          description: "Use toolchain: \\"6.6.6\\" in docs"
          /* toolchain: "5.5.5" */
          members: ["pkg/**", "toolchain: \\"4.4.4\\""]
          toolchain: "0.0.24" // inline comment with "quote
      }
    `;
    assert.equal(parseToolchainPin(tricky), '0.0.24');
  });

  it('ignores toolchain keys inside nested braces (depth >= 2)', () => {
    const nestedOnly = `
      Package {
          name: "outer"
          target: Custom {
              toolchain: "9.9.9"
              deep: {
                  toolchain: "8.8.8"
              }
          }
      }
    `;
    assert.equal(parseToolchainPin(nestedOnly), null);

    const nestedPlusRoot = `
      Workspace {
          meta: Nested {
              toolchain: "9.9.9"
          }
          toolchain: "0.1.2"
      }
    `;
    assert.equal(parseToolchainPin(nestedPlusRoot), '0.1.2');
  });

  it('rejects duplicate root-level toolchain keys cleanly', () => {
    const dupDifferent = `
      Workspace {
          toolchain: "0.0.24"
          members: ["a"]
          toolchain: "0.0.25"
      }
    `;
    assert.throws(() => parseToolchainPin(dupDifferent), /Duplicate root-level 'toolchain:'/);

    const dupIdentical = `
      Package { toolchain: "0.0.24", toolchain: "0.0.24" }
    `;
    assert.throws(() => parseToolchainPin(dupIdentical), /Duplicate root-level 'toolchain:'/);
  });

  it('rejects malformed toolchain pins and broken syntax cleanly', () => {
    const malformedCases = [
      'Package { toolchain: 123 }',
      'Package { toolchain: ["0.1.0"] }',
      'Package { toolchain: { ver: "0.1.0" } }',
      'Package { toolchain: }',
      'Package { toolchain = "0.1.0" }',
      'Package { toolchain "0.1.0" }',
      'Package { toolchain: "" }',
      'Package { toolchain: "v0.1.0" }',
      'Package { toolchain: "01.0.0" }',
      'Package { toolchain: "latest" }',
      'Package { toolchain: "0.1.0" "0.2.0" }',
      'Package { toolchain: "0.1.0 }',
      'Package { toolchain: "0.1.0"',
      'Package { toolchain: "0.1.0" }}',
      'toolchain: "0.1.0"',
    ];
    for (const src of malformedCases) {
      assert.throws(() => parseToolchainPin(src), /Malformed|Invalid/);
    }
  });

  it('checks workspace.blood before package.blood in findManifestPin', async () => {
    await withTempDir((dir) => {
      assert.equal(findManifestPin(dir), null);

      fs.writeFileSync(
        path.join(dir, 'package.blood'),
        'Package { name: "p", toolchain: "0.1.0" }\n',
      );
      assert.equal(findManifestPin(dir), '0.1.0');

      fs.writeFileSync(
        path.join(dir, 'workspace.blood'),
        'Workspace { toolchain: "0.2.0", members: ["."] }\n',
      );
      assert.equal(findManifestPin(dir), '0.2.0');

      // When workspace.blood has no pin, falls back to package.blood
      fs.writeFileSync(
        path.join(dir, 'workspace.blood'),
        'Workspace { members: ["."] }\n',
      );
      assert.equal(findManifestPin(dir), '0.1.0');

      // Malformed workspace.blood still fails closed
      fs.writeFileSync(
        path.join(dir, 'workspace.blood'),
        'Workspace { toolchain: "v0.2.0" }\n',
      );
      assert.throws(() => findManifestPin(dir), /Invalid 'toolchain:' pin/);
    });
  });
});

describe('checksum.mjs — parseSha256Sums, sha256File, verifyFileSha256', () => {
  const hashA = 'e17a873659d8efbc8b772a50fdfda5d4caa34918f03d69b7bbc519028aceda94';
  const hashB = '4ccd1918b849cb54553112a2b00e8241a4e9b2b5f195dd6adef20937a86e1ab2';

  it('parses valid SHA256SUMS.txt lines (standard, binary mode, CRLF, ./ prefix, identical dup)', () => {
    const sums = [
      `${hashA.toUpperCase()}  blood-0.0.24-linux-x86_64.tar.gz`,
      `${hashB} *./blood-0.0.24-windows-x86_64.zip`,
      `${hashB}  blood-0.0.24-windows-x86_64.zip`,
      '',
    ].join('\r\n');

    assert.equal(
      parseSha256Sums(sums, 'blood-0.0.24-linux-x86_64.tar.gz'),
      hashA,
    );
    assert.equal(
      parseSha256Sums(sums, 'blood-0.0.24-windows-x86_64.zip'),
      hashB,
    );
  });

  it('fails closed on missing, conflicting duplicate, or malformed SHA256SUMS.txt lines', () => {
    const validSums = `${hashA}  blood-0.0.24-linux-x86_64.tar.gz\n`;
    assert.throws(
      () => parseSha256Sums(validSums, 'blood-0.0.24-macos-arm64.tar.gz'),
      /no entry/,
    );
    assert.throws(() => parseSha256Sums('', 'blood-0.0.24-linux-x86_64.tar.gz'), /no entry/);

    const conflicting = [
      `${hashA}  blood-0.0.24-linux-x86_64.tar.gz`,
      `${hashB}  blood-0.0.24-linux-x86_64.tar.gz`,
    ].join('\n');
    assert.throws(
      () => parseSha256Sums(conflicting, 'blood-0.0.24-linux-x86_64.tar.gz'),
      /Conflicting duplicate/,
    );

    const malformedCases = [
      `${hashA} blood-0.0.24-linux-x86_64.tar.gz`, // single space
      `${hashA}\tblood-0.0.24-linux-x86_64.tar.gz`, // tab
      `${hashA.slice(1)}  blood-0.0.24-linux-x86_64.tar.gz`, // 63 hex
      `z${hashA.slice(1)}  blood-0.0.24-linux-x86_64.tar.gz`, // non-hex
      `${hashA}  `, // missing filename
      `${hashA}  blood-0.0.24-linux-x86_64.tar.gz\n<html>503 error</html>`, // trailing corrupt line
    ];
    for (const bad of malformedCases) {
      assert.throws(
        () => parseSha256Sums(bad, 'blood-0.0.24-linux-x86_64.tar.gz'),
        /Malformed SHA256SUMS\.txt/,
      );
    }
  });

  it('hashes and verifies files via streaming SHA-256 and rejects mismatches', async () => {
    await withTempDir(async (dir) => {
      const payload = Buffer.from('blood-compiler-archive-payload-bytes', 'utf8');
      const expected = crypto.createHash('sha256').update(payload).digest('hex');
      const file = path.join(dir, 'blood-0.0.24-linux-x86_64.tar.gz');
      fs.writeFileSync(file, payload);

      assert.equal(await sha256File(file), expected);

      const goodSums = `${expected}  blood-0.0.24-linux-x86_64.tar.gz\n`;
      assert.equal(
        await verifyFileSha256(file, goodSums, 'blood-0.0.24-linux-x86_64.tar.gz'),
        expected,
      );

      const wrongSums = `${hashB}  blood-0.0.24-linux-x86_64.tar.gz\n`;
      await assert.rejects(
        () => verifyFileSha256(file, wrongSums, 'blood-0.0.24-linux-x86_64.tar.gz'),
        /SHA-256 mismatch/,
      );
    });
  });
});

describe('install.mjs — archive path-traversal & entry-type guards', () => {
  it('validates safe archive paths and rejects traversal, absolute, UNC, drive, and ADS paths', () => {
    assert.equal(validateArchiveEntryPath('blood'), 'blood');
    assert.equal(validateArchiveEntryPath('./blood'), './blood');
    assert.equal(
      validateArchiveEntryPath('share\\blood\\std-store\\sysroot.k2'),
      'share/blood/std-store/sysroot.k2',
    );

    const unsafePaths = [
      '',
      '..',
      '../evil',
      './../evil',
      'bin/../../evil',
      'bin/..',
      'bin\\..\\evil.exe',
      '/etc/passwd',
      '\\Windows\\System32\\cmd.exe',
      '//server/share/payload',
      '\\\\server\\share\\payload',
      'C:/Windows/evil.exe',
      'C:\\Windows\\evil.exe',
      'c:relative.exe',
      'bin/blood.exe:zone.identifier',
      'bin/blood\0.exe',
      'bin/blood\n.exe',
    ];
    for (const unsafe of unsafePaths) {
      assert.throws(() => validateArchiveEntryPath(unsafe), /Archive/);
    }
  });

  it('inspects .tar.gz archives before extraction and rejects traversal, symlinks, hardlinks, and PAX overrides', async () => {
    await withTempDir(async (dir) => {
      const validTar = path.join(dir, 'valid.tar.gz');
      fs.writeFileSync(
        validTar,
        buildTarGzBuffer([
          { name: './', typeFlag: '5' },
          { name: './blood', typeFlag: '0', content: '#!/bin/sh\necho blood 0.0.24\n' },
          { name: './std-store/', typeFlag: '5' },
          { name: './std-store/sysroot.k2', typeFlag: '0', content: 'k2-manifest' },
        ]),
      );
      const entries = await inspectTarGzArchive(validTar);
      assert.equal(entries.length, 4);

      // Parent traversal in tar
      const traversalTar = path.join(dir, 'traversal.tar.gz');
      fs.writeFileSync(
        traversalTar,
        buildTarGzBuffer([{ name: 'std-store/../../evil', typeFlag: '0', content: 'x' }]),
      );
      await assert.rejects(() => inspectTarGzArchive(traversalTar), /parent traversal/);

      // Symlink entry (typeflag '2')
      const symlinkTar = path.join(dir, 'symlink.tar.gz');
      fs.writeFileSync(
        symlinkTar,
        buildTarGzBuffer([{ name: 'blood', typeFlag: '2', linkName: '/bin/sh' }]),
      );
      await assert.rejects(() => inspectTarGzArchive(symlinkTar), /unsafe non-regular entry/);

      // Hardlink entry (typeflag '1')
      const hardlinkTar = path.join(dir, 'hardlink.tar.gz');
      fs.writeFileSync(
        hardlinkTar,
        buildTarGzBuffer([{ name: 'blood2', typeFlag: '1', linkName: 'blood' }]),
      );
      await assert.rejects(() => inspectTarGzArchive(hardlinkTar), /unsafe non-regular entry/);

      // FIFO entry (typeflag '6')
      const fifoTar = path.join(dir, 'fifo.tar.gz');
      fs.writeFileSync(
        fifoTar,
        buildTarGzBuffer([{ name: 'pipe', typeFlag: '6' }]),
      );
      await assert.rejects(() => inspectTarGzArchive(fifoTar), /unsafe non-regular entry/);

      // PAX path traversal override (`x` extended header overriding clean USTAR name)
      const paxRecordBody = ' path=../../evil.sh\n';
      const paxLen = 2 + Buffer.byteLength(paxRecordBody);
      const paxPayload = `${paxLen}${paxRecordBody}`;
      const paxTar = path.join(dir, 'pax-evil.tar.gz');
      fs.writeFileSync(
        paxTar,
        buildTarGzBuffer([
          { name: 'PaxHeader/safe', typeFlag: 'x', content: paxPayload },
          { name: 'safe', typeFlag: '0', content: 'payload' },
        ]),
      );
      await assert.rejects(() => inspectTarGzArchive(paxTar), /parent traversal/);
    });
  });

  it('inspects and extracts .zip archives, rejecting Zip-Slip, symlinks, reparse points, and duplicates', async () => {
    await withTempDir(async (dir) => {
      const validZip = path.join(dir, 'valid.zip');
      const proofTicks = 639028224001234567n; // 2026-01-01T00:00:00.1234567Z
      const metaBuf = Buffer.alloc(8);
      metaBuf.writeBigInt64LE(proofTicks, 0);

      fs.writeFileSync(
        validZip,
        buildZipBuffer([
          { name: '.blood-proof-mtimes', content: metaBuf, method: 8 },
          { name: 'bin/', content: '' },
          { name: 'bin/blood.exe', content: 'MZ-blood-binary', method: 8 },
          { name: 'share/blood/std-store/sysroot.k2', content: 'k2-sysroot-data', method: 0 },
          {
            name: 'share/blood/std-store/k2-std/deadbeef/proofs/p1.proof',
            content: 'proof-bytes',
            method: 8,
          },
        ]),
      );

      const inspected = await inspectZipArchive(validZip);
      assert.equal(inspected.length, 5);

      const stageDir = path.join(dir, 'extracted');
      await extractZipArchive(validZip, stageDir, dir);

      assert.equal(
        fs.readFileSync(path.join(stageDir, 'bin', 'blood.exe'), 'utf8'),
        'MZ-blood-binary',
      );
      assert.equal(
        fs.readFileSync(
          path.join(stageDir, 'share', 'blood', 'std-store', 'sysroot.k2'),
          'utf8',
        ),
        'k2-sysroot-data',
      );
      assert.equal(fs.existsSync(path.join(stageDir, '.blood-proof-mtimes')), false);
      assert.equal(isInstallComplete(stageDir, 'windows-x86_64', null), true);

      // Zip-Slip parent traversal
      const slipZip = path.join(dir, 'slip.zip');
      fs.writeFileSync(
        slipZip,
        buildZipBuffer([{ name: 'bin/../../outside.exe', content: 'bad' }]),
      );
      await assert.rejects(() => inspectZipArchive(slipZip), /parent traversal/);

      // Unix symlink in ZIP (S_IFLNK = 0o120000)
      const symlinkZip = path.join(dir, 'symlink.zip');
      fs.writeFileSync(
        symlinkZip,
        buildZipBuffer([
          { name: 'bin/blood.exe', content: '/etc/passwd', hostOs: 3, unixMode: 0o120777 },
        ]),
      );
      await assert.rejects(() => inspectZipArchive(symlinkZip), /unsafe non-regular entry/);

      // Windows reparse point in ZIP (FILE_ATTRIBUTE_REPARSE_POINT = 0x0400)
      const reparseZip = path.join(dir, 'reparse.zip');
      fs.writeFileSync(
        reparseZip,
        buildZipBuffer([
          { name: 'bin/blood.exe', content: 'target', hostOs: 0, unixMode: 0, dosAttrs: 0x0400 },
        ]),
      );
      await assert.rejects(() => inspectZipArchive(reparseZip), /reparse-point/);

      // Case-colliding duplicate file entries
      const dupZip = path.join(dir, 'dup.zip');
      fs.writeFileSync(
        dupZip,
        buildZipBuffer([
          { name: 'bin/blood.exe', content: 'one' },
          { name: 'BIN/BLOOD.EXE', content: 'two' },
        ]),
      );
      await assert.rejects(() => inspectZipArchive(dupZip), /duplicate normalized file path/);
    });
  });

  it('verifies install completeness, .source-repo provenance, and Unix symlinks', async () => {
    await withTempDir(async (dir) => {
      const tcWin = path.join(dir, 'win-tc');
      fs.mkdirSync(path.join(tcWin, 'bin'), { recursive: true });
      fs.mkdirSync(path.join(tcWin, 'share', 'blood', 'std-store'), { recursive: true });
      fs.writeFileSync(path.join(tcWin, 'bin', 'blood.exe'), 'MZ');
      fs.writeFileSync(path.join(tcWin, 'share', 'blood', 'std-store', 'sysroot.k2'), 'k2');
      fs.writeFileSync(path.join(tcWin, '.source-repo'), 'anomalyco/blood\n');

      assert.equal(isInstallComplete(tcWin, 'windows-x86_64', 'anomalyco/blood'), true);
      assert.equal(isInstallComplete(tcWin, 'windows-x86_64', 'other/fork'), false);

      if (process.platform !== 'win32') {
        const unixRoot = path.join(dir, 'unix-root');
        const unixTc = path.join(unixRoot, 'toolchains', 'v0.0.24');
        fs.mkdirSync(path.join(unixTc, 'std-store'), { recursive: true });
        fs.writeFileSync(path.join(unixTc, 'blood'), '#!/bin/sh\n');
        fs.writeFileSync(path.join(unixTc, 'blood-dev'), '#!/bin/sh\n');
        fs.writeFileSync(path.join(unixTc, 'std-store', 'sysroot.k2'), 'k2');
        fs.writeFileSync(path.join(unixTc, '.source-repo'), 'anomalyco/blood\n');

        assert.equal(isInstallComplete(unixTc, 'linux-x86_64', 'anomalyco/blood'), true);
        const binDir = updateUnixSymlinks(unixRoot, unixTc, '0.0.24');
        assert.equal(binDir, path.join(unixRoot, 'bin'));
        assert.equal(fs.readlinkSync(path.join(unixRoot, 'default')), 'toolchains/v0.0.24');
        assert.equal(fs.readlinkSync(path.join(binDir, 'blood')), '../default/blood');
        assert.equal(fs.readlinkSync(path.join(binDir, 'blood-dev')), '../default/blood-dev');
      }
    });
  });
});

describe('resolve.mjs — version resolution & path computation', () => {
  it('computes Windows and Unix toolchain/cache directories per contract', () => {
    const winPaths = computeToolchainPaths({
      version: '0.0.24',
      platform: 'win32',
      homedir: 'D:\\RunnerHome',
      env: { LOCALAPPDATA: 'D:\\RunnerHome\\AppData\\Local' },
    });
    assert.equal(winPaths.rootDir, 'D:\\RunnerHome\\AppData\\Local\\blood');
    assert.equal(
      winPaths.toolchainDir,
      'D:\\RunnerHome\\AppData\\Local\\blood\\toolchains\\v0.0.24',
    );
    assert.equal(
      winPaths.pkgCacheDir,
      'D:\\RunnerHome\\AppData\\Local\\blood\\cache\\v1\\pkgs',
    );

    const unixPaths = computeToolchainPaths({
      version: '0.0.24',
      platform: 'linux',
      homedir: '/home/runner',
      env: {},
    });
    assert.equal(unixPaths.rootDir, '/home/runner/.blood');
    assert.equal(unixPaths.toolchainDir, '/home/runner/.blood/toolchains/v0.0.24');
    assert.equal(unixPaths.pkgCacheDir, '/home/runner/.cache/blood/v1/pkgs');
  });

  it('resolves explicit version, explicit latest, manifest pin, and fails closed when unpinned', async () => {
    await withTempDir(async (dir) => {
      let apiCalls = 0;
      const mockFetch = async () => {
        apiCalls += 1;
        return {
          ok: true,
          status: 200,
          statusText: 'OK',
          async json() {
            return { tag_name: 'v0.0.24' };
          },
        };
      };

      // Fail closed when no input and no manifest pin
      await assert.rejects(
        () =>
          resolveVersion({
            inputVersion: '',
            repo: 'anomalyco/blood',
            workDir: dir,
            fetchImpl: mockFetch,
          }),
        /No Blood version specified/,
      );
      assert.equal(apiCalls, 0);

      // Manifest pin takes precedence when input is omitted
      fs.writeFileSync(
        path.join(dir, 'workspace.blood'),
        'Workspace { toolchain: "0.0.21", members: ["."] }\n',
      );
      const fromPin = await resolveVersion({
        inputVersion: '',
        repo: 'anomalyco/blood',
        workDir: dir,
        fetchImpl: mockFetch,
      });
      assert.deepEqual(fromPin, { version: '0.0.21', explicit: false });
      assert.equal(apiCalls, 0);

      // Explicit semver overrides manifest pin without hitting API
      const explicitVer = await resolveVersion({
        inputVersion: '0.0.23',
        repo: 'anomalyco/blood',
        workDir: dir,
        fetchImpl: mockFetch,
      });
      assert.deepEqual(explicitVer, { version: '0.0.23', explicit: true });
      assert.equal(apiCalls, 0);

      // Explicit 'latest' overrides manifest pin and sets explicit=true
      const explicitLatest = await resolveVersion({
        inputVersion: 'latest',
        repo: 'anomalyco/blood',
        workDir: dir,
        fetchImpl: mockFetch,
      });
      assert.deepEqual(explicitLatest, { version: '0.0.24', explicit: true });
      assert.equal(apiCalls, 1);
    });
  });

  it('guards GITHUB_OUTPUT formatting against newline injection', () => {
    const ok = formatGithubOutputs({ version: '0.0.24', host: 'linux-x86_64' });
    assert.equal(ok, 'version=0.0.24\nhost=linux-x86_64\n');
    assert.throws(
      () => formatGithubOutputs({ version: '0.0.24\nevil=1' }),
      /unsafe control character/,
    );
  });

  it('runs end-to-end resolve -> install -> cache-hit pipeline cleanly', async () => {
    await withTempDir(async (dir) => {
      const ghOutput1 = path.join(dir, 'gh_output_resolve.txt');
      const ghOutput2 = path.join(dir, 'gh_output_install.txt');
      const ghPath = path.join(dir, 'gh_path.txt');
      const ghEnv = path.join(dir, 'gh_env.txt');

      const resolved = await runResolve({
        INPUT_VERSION: '0.0.24',
        INPUT_REPO: 'anomalyco/blood',
        INPUT_WORKDIR: dir,
        LOCALAPPDATA: path.join(dir, 'LocalAppData'),
        GITHUB_OUTPUT: ghOutput1,
      });

      assert.equal(resolved.version, '0.0.24');
      assert.equal(resolved.explicit, 'true');
      const outText = fs.readFileSync(ghOutput1, 'utf8');
      assert.match(outText, /version=0\.0\.24\n/);
      assert.match(outText, /explicit=true\n/);

      // Exercise Windows-host install pipeline (pure-Node zip extraction) on any OS
      const winRoot = path.join(dir, 'blood-root');
      const winTc = path.join(winRoot, 'toolchains', 'v0.0.24');
      const zipBytes = buildZipBuffer([
        { name: 'bin/blood.exe', content: 'MZ-stub-blood' },
        { name: 'share/blood/std-store/sysroot.k2', content: 'sealed-k2-sysroot' },
      ]);
      const zipSha = crypto.createHash('sha256').update(zipBytes).digest('hex');
      const archiveName = 'blood-0.0.24-windows-x86_64.zip';
      const sumsBytes = Buffer.from(`${zipSha}  ${archiveName}\n`, 'utf8');

      let fetchCalls = 0;
      const mockFetch = async (url) => {
        fetchCalls += 1;
        const payload = String(url).endsWith('SHA256SUMS.txt') ? sumsBytes : zipBytes;
        return new Response(payload, { status: 200 });
      };

      const execCalls = [];
      const mockExec = (file, args, opts) => {
        execCalls.push({ file, args, opts });
        assert.equal(opts.shell, false);
        return 'blood 0.0.24 (#deadbeef)\n';
      };

      const installEnv = {
        BLOOD_VERSION: '0.0.24',
        BLOOD_HOST: 'windows-x86_64',
        BLOOD_ROOT_DIR: winRoot,
        BLOOD_TOOLCHAIN_DIR: winTc,
        BLOOD_TOOLCHAIN_REPO: 'anomalyco/blood',
        EXPLICIT_VERSION: 'true',
        GITHUB_PATH: ghPath,
        GITHUB_ENV: ghEnv,
        GITHUB_OUTPUT: ghOutput2,
      };

      const res1 = await runInstall(installEnv, mockFetch, mockExec);
      assert.equal(fetchCalls, 2);
      assert.equal(res1.binDir, path.join(winTc, 'bin'));
      assert.equal(res1.versionOut, 'blood 0.0.24 (#deadbeef)');
      assert.equal(execCalls.length, 1);
      assert.equal(
        fs.readFileSync(path.join(winTc, '.source-repo'), 'utf8').trim(),
        'anomalyco/blood',
      );
      assert.equal(fs.readFileSync(ghPath, 'utf8'), `${path.join(winTc, 'bin')}\n`);
      assert.equal(
        fs.readFileSync(ghEnv, 'utf8'),
        'BLOOD_TOOLCHAIN_REPO=anomalyco/blood\nBLOOD_TOOLCHAIN=0.0.24\n',
      );
      assert.equal(
        fs.readFileSync(ghOutput2, 'utf8'),
        `bin-dir=${path.join(winTc, 'bin')}\n`,
      );

      // Second run with cached install + matching provenance skips all downloads!
      const ghEnv2 = path.join(dir, 'gh_env_implicit.txt');
      await runInstall(
        { ...installEnv, EXPLICIT_VERSION: 'false', GITHUB_ENV: ghEnv2 },
        mockFetch,
        mockExec,
      );
      assert.equal(fetchCalls, 2); // zero new network calls
      assert.equal(
        fs.readFileSync(ghEnv2, 'utf8'),
        'BLOOD_TOOLCHAIN_REPO=anomalyco/blood\n',
      );
    });
  });
});
