# Contributing

Contributions are welcome. Please keep the project zero-dependency, deterministic, offline, and fail-closed.

## Development rules

- Do not add runtime or development dependencies.
- Run `npm test` before submitting changes.
- Run `node scripts/build-cjs.mjs` after editing `src/*.mjs` and commit the regenerated `cjs/index.cjs`.
- Run `node scripts/build-cjs.mjs --check`, `node scripts/check-types.mjs`, `node scripts/cli-smoke.mjs`, and `npm pack --dry-run`.
- Add regression tests for every security fix.
- Preserve Node.js 18 compatibility.
- Do not use shell globs in test discovery because Windows support is required.
- Keep ESM and CommonJS behavior identical.

## Security contributions

Do not open public pull requests for unpatched vulnerabilities. Use the private reporting process in `SECURITY.md` first.

## Style

- Use strict validation and typed `IpCageError` failures.
- Keep public objects immutable.
- Prefer explicit bounded parsing over permissive regular expressions.
- Do not introduce DNS, network, filesystem, process-environment, or platform-dependent behavior into the library core.
