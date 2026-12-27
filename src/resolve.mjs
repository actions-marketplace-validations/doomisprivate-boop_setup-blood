import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  detectHost,
  findManifestPin,
  validateRepo,
  validateSemver,
} from './manifest.mjs';

function assertSingleLineValue(name, value) {
  const str = String(value);
  if (str.includes('\r') || str.includes('\n') || str.includes('\0')) {
    throw new Error(`Refusing unsafe control character in '${name}'`);
  }
  return str;
}

/**
 * Fetch the latest release version (`X.Y.Z`, stripped of leading `v`) from GitHub's API.
 *
 * @param {string} repo
 * @param {string} [token='']
 * @param {typeof fetch} [fetchImpl=fetch]
 * @returns {Promise<string>}
 */
export async function fetchLatestVersion(repo, token = '', fetchImpl = fetch) {
  validateRepo(repo);
  const url = `https://api.github.com/repos/${repo}/releases/latest`;
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'setup-blood',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let lastError = null;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      const res = await fetchImpl(url, {
        headers,
        signal: AbortSignal.timeout(30_000),
      });
      if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt < 3) {
        await new Promise((r) => setTimeout(r, attempt * 1000));
        continue;
      }
      if (!res.ok) {
        throw new Error(
          `Failed to resolve latest release for '${repo}': HTTP ${res.status} ${res.statusText}`,
        );
      }
      const body = await res.json();
      if (!body || typeof body.tag_name !== 'string' || body.tag_name.length === 0) {
        throw new Error(
          `Latest release response for '${repo}' did not contain a valid tag_name`,
        );
      }
      const rawVer = body.tag_name.startsWith('v')
        ? body.tag_name.slice(1)
        : body.tag_name;
      return validateSemver(rawVer);
    } catch (err) {
      lastError = err;
      const isAbortOrNet =
        err &&
        (err.name === 'TimeoutError' ||
          err.name === 'TypeError' ||
          err.code === 'ECONNRESET');
      if (isAbortOrNet && attempt < 3) {
        await new Promise((r) => setTimeout(r, attempt * 1000));
        continue;
      }
      throw err;
    }
  }
  throw lastError || new Error(`Failed to resolve latest release for '${repo}'`);
}

/**
 * Resolve target Blood version and whether an explicit input `version` was set.
 *
 * @param {object} options
 * @param {string} [options.inputVersion='']
 * @param {string} [options.repo='anomalyco/blood']
 * @param {string} [options.workDir='.']
 * @param {string} [options.token='']
 * @param {typeof fetch} [options.fetchImpl=fetch]
 * @returns {Promise<{ version: string, explicit: boolean }>}
 */
export async function resolveVersion({
  inputVersion = '',
  repo = 'anomalyco/blood',
  workDir = '.',
  token = '',
  fetchImpl = fetch,
} = {}) {
  const cleanRepo = validateRepo(repo.trim() || 'anomalyco/blood');
  const trimmedInput = inputVersion.trim();

  if (trimmedInput !== '') {
    if (trimmedInput === 'latest') {
      const version = await fetchLatestVersion(cleanRepo, token, fetchImpl);
      return { version, explicit: true };
    }
    return { version: validateSemver(trimmedInput), explicit: true };
  }

  const pinned = findManifestPin(workDir);
  if (pinned !== null) {
    return { version: pinned, explicit: false };
  }

  throw new Error(
    `No Blood version specified and no 'toolchain:' pin found in workspace.blood or package.blood under '${workDir}'. Set the 'version' input (e.g. '0.0.24' or 'latest') or pin 'toolchain:' in your manifest.`,
  );
}

/**
 * Compute platform-appropriate `rootDir`, `toolchainDir`, and `pkgCacheDir`.
 *
 * @param {object} options
 * @param {string} options.version
 * @param {string} [options.platform=process.platform]
 * @param {string} [options.homedir=os.homedir()]
 * @param {Record<string, string | undefined>} [options.env=process.env]
 */
export function computeToolchainPaths({
  version,
  platform = process.platform,
  homedir = os.homedir(),
  env = process.env,
}) {
  validateSemver(version);
  const isWin = platform === 'win32';
  const p = isWin ? path.win32 : path.posix;

  const rootDir = isWin
    ? p.join(env.LOCALAPPDATA || p.join(homedir, 'AppData', 'Local'), 'blood')
    : p.join(homedir, '.blood');
  const toolchainDir = p.join(rootDir, 'toolchains', `v${version}`);
  const pkgCacheDir = isWin
    ? p.join(rootDir, 'cache', 'v1', 'pkgs')
    : p.join(homedir, '.cache', 'blood', 'v1', 'pkgs');

  return { rootDir, toolchainDir, pkgCacheDir };
}

/**
 * Format key-value pairs for `GITHUB_OUTPUT`, guarding against newline injection.
 *
 * @param {Record<string, string>} entries
 * @returns {string}
 */
export function formatGithubOutputs(entries) {
  const lines = [];
  for (const [key, val] of Object.entries(entries)) {
    assertSingleLineValue(key, key);
    lines.push(`${key}=${assertSingleLineValue(key, val)}`);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Main entrypoint for `src/resolve.mjs`.
 *
 * @param {Record<string, string | undefined>} [env=process.env]
 * @param {typeof fetch} [fetchImpl=fetch]
 */
export async function runResolve(env = process.env, fetchImpl = fetch) {
  const inputVersion = env.INPUT_VERSION ?? '';
  const inputRepo = (env.INPUT_REPO || 'anomalyco/blood').trim();
  const inputWorkDir = (env.INPUT_WORKDIR || '.').trim() || '.';
  const token = (env.INPUT_TOKEN || env.GITHUB_TOKEN || '').trim();

  const repo = validateRepo(inputRepo);
  const host = detectHost();
  const { version, explicit } = await resolveVersion({
    inputVersion,
    repo,
    workDir: inputWorkDir,
    token,
    fetchImpl,
  });

  const { rootDir, toolchainDir, pkgCacheDir } = computeToolchainPaths({
    version,
    platform: process.platform,
    homedir: os.homedir(),
    env,
  });

  const outputs = {
    version,
    host,
    explicit: explicit ? 'true' : 'false',
    'root-dir': rootDir,
    'toolchain-dir': toolchainDir,
    'pkg-cache-dir': pkgCacheDir,
  };

  const formatted = formatGithubOutputs(outputs);
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, formatted, 'utf8');
    console.log(
      `Resolved Blood v${version} (${host}) [explicit=${outputs.explicit}] -> ${toolchainDir}`,
    );
  } else {
    process.stdout.write(formatted);
  }

  return outputs;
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
  runResolve().catch((err) => {
    console.error(`::error::setup-blood (resolve): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
