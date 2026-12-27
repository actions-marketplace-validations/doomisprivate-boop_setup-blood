import fs from 'node:fs';
import path from 'node:path';

const REPO_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;

const HOST_MAP = Object.freeze({
  'darwin/arm64': 'macos-arm64',
  'linux/x64': 'linux-x86_64',
  'linux/arm64': 'linux-arm64',
  'win32/x64': 'windows-x86_64',
});

/**
 * Validate a GitHub `owner/repo` slug.
 * Rejects `..`, `.`, empty segments, extra slashes, and non-ASCII characters.
 *
 * @param {string} repo
 * @returns {string}
 */
export function validateRepo(repo) {
  if (typeof repo !== 'string' || repo.length === 0) {
    throw new Error(`Invalid repository '${String(repo)}': expected 'owner/repo'`);
  }
  if (repo.includes('..')) {
    throw new Error(`Invalid repository '${repo}': '..' is not permitted`);
  }
  const parts = repo.split('/');
  if (parts.length !== 2) {
    throw new Error(`Invalid repository '${repo}': expected 'owner/repo'`);
  }
  const [owner, name] = parts;
  if (
    !owner ||
    !name ||
    owner === '.' ||
    name === '.' ||
    !REPO_SEGMENT_RE.test(owner) ||
    !REPO_SEGMENT_RE.test(name)
  ) {
    throw new Error(
      `Invalid repository '${repo}': owner and repo must match [A-Za-z0-9._-]+`,
    );
  }
  return repo;
}

/**
 * Validate a strict `X.Y.Z` semantic version without leading `v` or leading zeros.
 *
 * @param {string} ver
 * @returns {string}
 */
export function validateSemver(ver) {
  if (typeof ver !== 'string' || !SEMVER_RE.test(ver)) {
    throw new Error(
      `Invalid version '${String(ver)}': expected X.Y.Z without leading 'v' or leading zeros`,
    );
  }
  return ver;
}

function isIdentStart(ch) {
  return (
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= 'a' && ch <= 'z') ||
    ch === '_'
  );
}

function isIdentContinue(ch) {
  return isIdentStart(ch) || (ch >= '0' && ch <= '9');
}

/**
 * Tokenize a Blood manifest (`workspace.blood` or `package.blood`) while tracking
 * brace/bracket/paren nesting, skipping `//` line comments (and `/* ... *\/` block
 * comments) and preserving string literals cleanly.
 *
 * @param {string} content
 */
function tokenizeManifest(content) {
  const src = content.startsWith('\uFEFF') ? content.slice(1) : content;
  const tokens = [];
  let i = 0;
  let line = 1;
  let braceDepth = 0;
  let bracketDepth = 0;
  let parenDepth = 0;

  while (i < src.length) {
    const ch = src[i];

    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i += 1;
      continue;
    }

    // Line comment (includes `//` and `///`)
    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < src.length && src[i] !== '\n') {
        i += 1;
      }
      continue;
    }

    // Block comment (`/* ... */`)
    if (ch === '/' && src[i + 1] === '*') {
      const startLine = line;
      i += 2;
      let closed = false;
      while (i < src.length) {
        if (src[i] === '\n') {
          line += 1;
        } else if (src[i] === '*' && src[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new Error(`Malformed manifest: unclosed block comment starting at line ${startLine}`);
      }
      continue;
    }

    // Double-quoted string literal
    if (ch === '"') {
      const startLine = line;
      const depthSnapshot = { braceDepth, bracketDepth, parenDepth };
      i += 1;
      let val = '';
      let closed = false;
      while (i < src.length) {
        const c = src[i];
        if (c === '\\') {
          if (i + 1 >= src.length) {
            throw new Error(`Malformed manifest: unclosed string escape at line ${line}`);
          }
          const esc = src[i + 1];
          if (esc === '\n') {
            line += 1;
          }
          if (esc === '"' || esc === '\\' || esc === '/') {
            val += esc;
          } else if (esc === 'n') {
            val += '\n';
          } else if (esc === 'r') {
            val += '\r';
          } else if (esc === 't') {
            val += '\t';
          } else {
            val += `\\${esc}`;
          }
          i += 2;
          continue;
        }
        if (c === '"') {
          i += 1;
          closed = true;
          break;
        }
        if (c === '\n') {
          throw new Error(`Malformed manifest: unclosed string literal at line ${startLine}`);
        }
        val += c;
        i += 1;
      }
      if (!closed) {
        throw new Error(`Malformed manifest: unclosed string literal at line ${startLine}`);
      }
      tokens.push({
        type: 'string',
        value: val,
        line: startLine,
        ...depthSnapshot,
      });
      continue;
    }

    if (ch === '{') {
      tokens.push({ type: 'lbrace', value: '{', line, braceDepth, bracketDepth, parenDepth });
      braceDepth += 1;
      i += 1;
      continue;
    }
    if (ch === '}') {
      if (braceDepth === 0) {
        throw new Error(`Malformed manifest: unexpected '}' at line ${line}`);
      }
      braceDepth -= 1;
      tokens.push({ type: 'rbrace', value: '}', line, braceDepth, bracketDepth, parenDepth });
      i += 1;
      continue;
    }
    if (ch === '[') {
      tokens.push({ type: 'lbracket', value: '[', line, braceDepth, bracketDepth, parenDepth });
      bracketDepth += 1;
      i += 1;
      continue;
    }
    if (ch === ']') {
      if (bracketDepth === 0) {
        throw new Error(`Malformed manifest: unexpected ']' at line ${line}`);
      }
      bracketDepth -= 1;
      tokens.push({ type: 'rbracket', value: ']', line, braceDepth, bracketDepth, parenDepth });
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'lparen', value: '(', line, braceDepth, bracketDepth, parenDepth });
      parenDepth += 1;
      i += 1;
      continue;
    }
    if (ch === ')') {
      if (parenDepth === 0) {
        throw new Error(`Malformed manifest: unexpected ')' at line ${line}`);
      }
      parenDepth -= 1;
      tokens.push({ type: 'rparen', value: ')', line, braceDepth, bracketDepth, parenDepth });
      i += 1;
      continue;
    }

    if (isIdentStart(ch)) {
      const start = i;
      i += 1;
      while (i < src.length && isIdentContinue(src[i])) {
        i += 1;
      }
      tokens.push({
        type: 'ident',
        value: src.slice(start, i),
        line,
        braceDepth,
        bracketDepth,
        parenDepth,
      });
      continue;
    }

    if (ch === ':' || ch === ',' || ch === ';' || ch === '.' || ch === '=') {
      tokens.push({
        type: 'punct',
        value: ch,
        line,
        braceDepth,
        bracketDepth,
        parenDepth,
      });
      i += 1;
      continue;
    }

    // Other literals/operators (numbers, `@derive`, etc.)
    const start = i;
    i += 1;
    while (
      i < src.length &&
      !' \t\r\n{}[]()":,;.=/'.includes(src[i])
    ) {
      i += 1;
    }
    tokens.push({
      type: 'other',
      value: src.slice(start, i),
      line,
      braceDepth,
      bracketDepth,
      parenDepth,
    });
  }

  if (braceDepth !== 0) {
    throw new Error('Malformed manifest: unclosed "{"');
  }
  if (bracketDepth !== 0) {
    throw new Error('Malformed manifest: unclosed "["');
  }
  if (parenDepth !== 0) {
    throw new Error('Malformed manifest: unclosed "("');
  }

  return tokens;
}

/**
 * Parse the root-level (brace depth 1) `toolchain: "X.Y.Z"` pin from a
 * `workspace.blood` or `package.blood` manifest string.
 *
 * Returns `null` if no root-level `toolchain:` key is present.
 * Throws on duplicate or malformed root-level `toolchain:` entries.
 *
 * @param {string} content
 * @returns {string | null}
 */
export function parseToolchainPin(content) {
  if (typeof content !== 'string') {
    throw new Error('Manifest content must be a string');
  }

  const tokens = tokenizeManifest(content);
  let foundPin = null;

  for (let idx = 0; idx < tokens.length; idx += 1) {
    const tok = tokens[idx];
    if (tok.type !== 'ident' || tok.value !== 'toolchain') {
      continue;
    }

    // Reject bare top-level `toolchain:` outside `Workspace { ... }` / `Package { ... }`
    if (tok.braceDepth === 0 && tok.bracketDepth === 0 && tok.parenDepth === 0) {
      throw new Error(
        `Malformed manifest at line ${tok.line}: 'toolchain:' must appear inside a Workspace or Package block`,
      );
    }

    // Only inspect root-level struct fields (brace depth 1, outside `[...]` and `(...)`)
    if (tok.braceDepth !== 1 || tok.bracketDepth !== 0 || tok.parenDepth !== 0) {
      continue;
    }

    const prev = idx > 0 ? tokens[idx - 1] : null;
    if (
      prev &&
      prev.braceDepth === 1 &&
      prev.bracketDepth === 0 &&
      prev.parenDepth === 0 &&
      prev.type === 'punct' &&
      (prev.value === '.' || prev.value === ':')
    ) {
      // `toolchain` is part of a dotted value or identifier value (`foo: toolchain`), not a key
      continue;
    }

    const colon = tokens[idx + 1];
    if (
      !colon ||
      colon.type !== 'punct' ||
      colon.value !== ':' ||
      colon.braceDepth !== 1
    ) {
      throw new Error(
        `Malformed 'toolchain' entry at line ${tok.line}: expected 'toolchain: "X.Y.Z"'`,
      );
    }

    const valTok = tokens[idx + 2];
    if (
      !valTok ||
      valTok.type !== 'string' ||
      valTok.braceDepth !== 1 ||
      valTok.bracketDepth !== 0 ||
      valTok.parenDepth !== 0
    ) {
      throw new Error(
        `Malformed 'toolchain:' value at line ${tok.line}: expected string literal "X.Y.Z"`,
      );
    }

    const afterVal = tokens[idx + 3];
    if (
      afterVal &&
      afterVal.braceDepth === 1 &&
      afterVal.bracketDepth === 0 &&
      afterVal.parenDepth === 0 &&
      !(
        afterVal.type === 'ident' ||
        (afterVal.type === 'punct' && (afterVal.value === ',' || afterVal.value === ';')) ||
        afterVal.type === 'other' // e.g. `@attribute` on next field
      )
    ) {
      throw new Error(
        `Malformed 'toolchain:' entry at line ${tok.line}: unexpected token '${afterVal.value}' after version string`,
      );
    }

    let validated;
    try {
      validated = validateSemver(valTok.value);
    } catch (err) {
      throw new Error(
        `Invalid 'toolchain:' pin '${valTok.value}' at line ${valTok.line}: ${err.message}`,
      );
    }

    if (foundPin !== null) {
      throw new Error(
        `Duplicate root-level 'toolchain:' key at line ${tok.line}`,
      );
    }

    foundPin = validated;
    idx += 2;
  }

  return foundPin;
}

/**
 * Inspect `workDir` for `workspace.blood` first, then `package.blood`,
 * returning the parsed `toolchain:` pin (`X.Y.Z`) or `null` if none is set.
 *
 * @param {string} [workDir='.']
 * @returns {string | null}
 */
export function findManifestPin(workDir = '.') {
  const baseDir = path.resolve(workDir || '.');
  for (const filename of ['workspace.blood', 'package.blood']) {
    const candidate = path.join(baseDir, filename);
    let stat;
    try {
      stat = fs.statSync(candidate);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        continue;
      }
      throw err;
    }
    if (!stat.isFile()) {
      continue;
    }
    const content = fs.readFileSync(candidate, 'utf8');
    const pin = parseToolchainPin(content);
    if (pin !== null) {
      return pin;
    }
  }
  return null;
}

/**
 * Map Node.js `(platform, arch)` to a Blood release host triple.
 *
 * @param {string} [platform=process.platform]
 * @param {string} [arch=process.arch]
 * @returns {string}
 */
export function detectHost(platform = process.platform, arch = process.arch) {
  const key = `${platform}/${arch}`;
  const mapped = HOST_MAP[key];
  if (!mapped) {
    throw new Error(
      `Unsupported host platform '${key}' (supported: darwin/arm64, linux/x64, linux/arm64, win32/x64)`,
    );
  }
  return mapped;
}
