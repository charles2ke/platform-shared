# Contributing

Thanks for improving `platform-shared`. This package is consumed by `social`,
`travel`, `workout`, and `basa`, so changes must stay backward compatible or be
released with a clear migration note.

## Requirements

- Node.js 22 or newer (`engines.node` is `>=22`).
- No runtime dependencies. New third-party runtime dependencies are rejected by
  default; open an issue first if you believe one is unavoidable.

## Local workflow

```bash
npm test        # Node's built-in test runner
npm run build   # syntax check across src, tests, examples, scripts
npm run check   # build + test
```

## Pull requests

1. Keep changes focused; one behavioral change per pull request.
2. Add or update tests in `tests/` for every behavior change.
3. Update `README.md` and `docs/index.html` when public behavior changes.
4. Update the relevant example in `examples/` when an API surface changes;
   examples are executed by `tests/examples.test.js`.
5. Ensure `npm run check` passes before requesting review.

## Coding conventions

- ES modules only (`"type": "module"`), Node built-ins only.
- Throw `PlatformError` with a stable `code` instead of bare `Error`.
- Keep guards and revocation stores synchronous.
- Keep new persistent state in a `RecordStore`, so it works with every backend; test the store
  itself with `tests/helpers/record-store-contract.js`.
- Hash secrets at rest, make single-use state atomic with `take()` or a versioned `replace()`, and
  add negative tests (replay, expiry, wrong audience) to security features.
- Constructor-inject stores, schedulers, and channel adapters; never reach for
  globals or module-level mutable state.
- Two-space indentation, single quotes, semicolons.

## Releasing

1. Update the version with `npm version <version> --no-git-tag-version`, and complete its
   `CHANGELOG.md` entry with a date and, for breaking changes, migration steps.
2. Confirm CI (tests, CodeQL) is green on `main`.
3. Push a `v<version>` tag. `.github/workflows/release.yml` checks it, attaches the package to a
   GitHub release, and publishes to npm with provenance. Publishing needs an `npm` environment
   with an `NPM_TOKEN` secret that may publish `@charles2ke/platform-shared`; without it only the
   npm job fails. GitHub Pages is published from `docs/` automatically.
