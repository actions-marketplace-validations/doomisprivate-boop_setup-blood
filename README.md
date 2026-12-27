# setup-blood

Install the [Blood](https://github.com/anomalyco/blood) compiler toolchain on GitHub Actions across `linux-x86_64`, `linux-arm64`, `macos-arm64`, and `windows-x86_64` with zero npm dependencies.

## Quick Start

Save this workflow as `.github/workflows/blood.yml` in a Blood project:

```yaml
name: Check Blood
on: [push, pull_request]
permissions: { contents: read }

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: doomisprivate-boop/setup-blood@v1
        with:
          version: '0.0.24'
      - run: blood --version
      - run: blood check
```

Omit `version` to read the project's `toolchain:` pin from `workspace.blood` or `package.blood`. Pass `version: 'latest'` explicitly if you want to track the newest release.

## Behavior

- **Platforms:** `linux-x86_64`, `linux-arm64`, `macos-arm64`, and `windows-x86_64`.
- **Caching:** Caches the installed toolchain directory and Blood's `v1/pkgs` package cache when `package.lock` is present.
- **Verification:** Verifies downloaded archives against the release `SHA256SUMS.txt` before extraction, and inspects `.tar.gz` and `.zip` entries against path traversal and symlinks before unpacking.
- **Windows:** Extracts `.zip` archives using long-path (`\\?\`) support and restores `.blood-proof-mtimes` timestamps for the precompiled standard library store.
- **Runtime:** Pure Node.js 20+ built-ins and Bash, with zero third-party npm packages.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `''` | Exact `X.Y.Z` version without a leading `v`, or `'latest'`. When omitted, reads `toolchain:` from `workspace.blood` or `package.blood` in `working-directory` and fails if no pin is found. |
| `repo` | `anomalyco/blood` | GitHub repository hosting Blood releases (`owner/repo`). |
| `token` | `''` | Optional GitHub token for API rate limits and private release downloads. Defaults to `github.token`. |
| `cache` | `'true'` | Cache the installed toolchain and `v1/pkgs` directory (`'true'` or `'false'`). |
| `working-directory` | `.` | Directory to inspect for `workspace.blood`, `package.blood`, and `package.lock`. |

## Outputs

| Output | Description |
| --- | --- |
| `version` | Resolved Blood compiler version (`X.Y.Z`). |
| `host` | Resolved host triple (`macos-arm64`, `linux-x86_64`, `linux-arm64`, or `windows-x86_64`). |
| `bin-dir` | Directory added to `PATH` containing the `blood` executable. |
| `cache-hit` | Whether the toolchain was restored from GitHub Actions cache. |

## License

[MIT](LICENSE)
