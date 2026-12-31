# platform-shared

[![Sponsor](https://img.shields.io/badge/Sponsor-charles2ke-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/charles2ke)

Shared platform foundations for authentication, profiles, and notifications across `social`, `travel`, `workout`, and `basa`.

Documentation site: <https://charles2ke.github.io/platform-shared/> (published from `docs/`).

- **Runtime:** Node.js >= 22, ES modules, zero runtime dependencies.
- **Quality gates:** CI test matrix (Node 22, 24, and 26), syntax checks, `npm audit`, CodeQL default setup, Dependabot for npm and GitHub Actions.
- **Governance:** [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), issue/PR templates, and `CODEOWNERS`.

## Architecture overview

This package is intentionally framework-light and dependency-free. Core business logic lives in reusable modules under `src/`, while app-specific HTTP, queue, or serverless integration should wrap these modules in each downstream repository.

```text
src/
  auth/            JWT issuing/verification, signing-key rotation, refresh pattern, route guards, RBAC helpers, password hashing
  profile/         Canonical profile model validation plus CRUD service and memory adapter
  notifications/   Unified send/schedule API, template rendering, channel adapters
  shared/          Environment config, structured errors, logging hooks
  adapters/        Framework/provider adapters: HTTP middleware, HTTP channel, worker loop
  storage/         MongoDB stores for accounts, profiles, and records
examples/          Integration stubs for social, travel, workout, and basa
```

## Module responsibilities

### Auth

- Issues and verifies JWT access and refresh tokens, signed with HS256 or, through a keyring, ES256/RS256 with a JWKS endpoint.
- Opt-in modules add [email verification and password reset](#verify-emails-and-reset-passwords), [TOTP and step-up](#require-a-second-factor), [passkeys](#sign-in-with-passkeys), [OIDC login](#sign-in-with-google-microsoft-or-another-oidc-provider), [device sessions](#list-and-end-device-sessions) and [organisations](#organisations-and-invitations).
- `createJwtKeyring({ keys: [{ id, secret }], activeKeyId })` rotates signing keys without logging users out. Pass `keyring` instead of `secret` to `issueToken()`, `verifyToken()`, `issueTokenPair()`, `refreshAccessToken()`, `rotateTokenPair()`, or `createAuthGuard()`. New tokens are signed with the active key and carry its id in the JWT `kid` header; verification uses only the key that `kid` names (unknown ids fail with `AUTH_UNKNOWN_KEY_ID`, 401). Tokens without a `kid` (issued with a plain `secret`) are checked against every key, so adopting a keyring is seamless. Passing both `secret` and `keyring` fails with `AUTH_INVALID_KEYRING` (500). Secrets live in private fields and never serialize.
- Covers the full token lifecycle: `issueTokenPair()`, `refreshAccessToken()`, `rotateTokenPair()` for refresh-token rotation, and revocation through a `TokenRevocationStore`.
- `rotateTokenPair()` detects refresh-token replay: presenting an already-rotated refresh token revokes every session for the subject (unless `revokeSubjectOnReuse: false`), invokes the optional `onReuseDetected({ subject, payload })` hook, and throws `AUTH_REFRESH_TOKEN_REUSED`.
- `decodeToken()` inspects a token without verifying it (logging/debugging only), and `describeToken()` summarizes a verified payload (`issuedAt`, `expiresAt`, `expiresInSeconds`, `expired`) for session/introspection endpoints.
- `InMemoryTokenRevocationStore` supports single-token revocation (`revokeToken()`), "log out everywhere" (`revokeSubject()`), and `prune()` for expired entries. Implementations must be synchronous so guards stay synchronous.
- Provides `createAuthGuard()` and `protect()` helpers for framework-specific route wrappers. Guards accept `revocationStore` and `roleRegistry` so revocation and RBAC are enforced on every request.
- `issueTokenPair()` stamps a shared session id (`sid`) on the access and refresh token and returns it as `sessionId`, so one login can be revoked as a unit. `revokeSession(payload, { revocationStore })` ends that session (logout) and falls back to single-token revocation for tokens issued without a `sid`. Each `rotateTokenPair()` call starts a new session unless `sessionId` is passed; replaying a rotated refresh token also revokes the replayed session.
- Includes RBAC scaffolding with role and permission checks, a `createRoleRegistry()` role-to-permission map with inheritance, `resolvePrincipal()` for expanding token roles into permissions, and `authorize()` for enforcement outside route guards.
- Role inheritance also applies to role checks: `registry.rolesFor()` expands inherited roles and `resolvePrincipal()` stores them on `principal.effectiveRoles` (token `roles` stay untouched), so a `coach` that inherits `athlete` satisfies `{ roles: ['athlete'] }`.
- `createAccessPolicy({ 'profile.update': { permissions: ['profile:write'] } })` maps action names to requirements so RBAC is enforced inside services, jobs, and queue consumers, not only on HTTP routes. `ProfileService` and `NotificationService` accept the resulting `policy` (or a plain requirement map) and a `roleRegistry`; callers then pass `{ principal }` per call. Actions without requirements stay open; a missing principal fails with `AUTH_PRINCIPAL_REQUIRED` unless `requirePrincipal: false`.
- Exposes an `AccountStore` interface plus an `InMemoryAccountStore` default; `insert()` atomically enforces unique IDs and case-insensitive emails, `updatePasswordHash()` compares the old hash, and `updatePasswordHashForEmail()` compares both the exact email and old hash before changing only the hash. `MongoAccountStore` (in `storage`) implements these operations, with uniqueness backed by indexes created by `ensureIndexes()`.
- `hashPassword(password)`, `verifyPassword(password, hash)`, and `needsRehash(hash)` store passwords as salted scrypt hashes in PHC format (`$scrypt$ln=17,r=8,p=1$<salt>$<hash>`), using Node's built-in `crypto`. Defaults follow OWASP (N=2^17, r=8, p=1): each hash uses about 128 MiB of memory and runs on the libuv threadpool (about 0.3 s in local measurements). Override with `{ cost, blockSize, parallelization }`. Passwords are NFKC-normalized and limited to 1,024 characters, and comparison is constant-time. Pass `undefined` as the hash for unknown accounts: `verifyPassword()` still runs scrypt at the target settings before returning `false`, and a wrong password checked against a hash with cheaper settings gets extra scrypt work to match, so failed checks take about the same time whether or not the account exists. Raise the cost over time but do not lower it: hashes stored with costlier settings than the target are not padded. Hashes record their own settings, so older hashes keep verifying after the defaults change; call `needsRehash()` after a successful login to upgrade them. Malformed stored hashes fail with `AUTH_INVALID_PASSWORD_HASH` (500), and `passwordHash` fields are redacted from logs.
- `createLoginThrottle({ maxAttempts, windowMs, lockoutMs, maxEntries })` slows password guessing: `recordFailure(key)` counts failures per caller-chosen key (account, IP, or both), `assertAllowed(key)` throws `AUTH_LOGIN_LOCKED` (429, `details.retryAfterSeconds`) while a key is locked out, and `recordSuccess(key)` clears it. Call `recordFailure()` before awaiting the password check, not after; otherwise concurrent guesses all pass `assertAllowed()` before any failure is counted. It is synchronous, in-process, and memory-bounded; scaled-out deployments should use `createSharedLoginThrottle()`.
- `createSharedLoginThrottle({ store })` uses a shared `RecordStore`; keep the result of `await throttle.attempt(key)` and pass it to `await throttle.recordSuccess(key, attempt)` only after a matching password. Success clears the count only if no newer attempt has replaced it, so a slow successful login cannot erase later failures or a lockout.

### Profile

- Uses a canonical profile shape: `id`, `displayName`, `contact`, `preferences`, `timezone`, `locale`, `avatarUrl`, `status`, and `metadata`.
- Normalizes display names, email addresses, locale/timezone defaults, and status.
- Provides validation helpers and `ProfileService` over the replaceable `ProfileStore` interface.
- Ships `InMemoryProfileStore` for tests, prototypes, and local development.
- `softDelete(id)` marks a profile `deleted` with a `deletedAt` timestamp (enforces `profile.delete`); `restore(id, { status })` brings it back (default `active`; enforces `profile.restore`, or `profile.delete` when no `profile.restore` requirement is configured). `delete(id)` still removes permanently. `update()` applies the same rules when a `status` change moves a profile into or out of `deleted` (extra policy check and `deletedAt` bookkeeping), so `profile.update` alone cannot soft-delete or restore.
- `search({ query, status, includeDeleted, limit, cursor })` matches `query` case-insensitively against display name and email, hides soft-deleted profiles by default, and returns `{ items, nextCursor }` ordered by `id` (enforces `profile.search`, or `profile.list` when not configured). Stores may implement `search()` natively (`InMemoryProfileStore`, `MongoProfileStore`, and `CachedProfileStore` do); otherwise the service filters `store.list()`, which is only complete if `list()` returns every profile.

### Notifications

- Provides one API for sending or scheduling notifications.
- Supports email, SMS, push, and in-app inbox channels.
- Opt-in: [idempotency keys](#avoid-double-sends), [channel preferences](#respect-channel-preferences), [digests](#combine-notifications-into-digests) and an [inbox](#add-an-in-app-inbox).
- `strategy: 'fallback'` tries `channels` in order and stops at the first channel that does not fail (for example push, then SMS, then email); the result is `sent` if any channel delivered. The default `strategy: 'all'` delivers on every channel.
- Quiet hours: when a notification carries `quietHours: { start: '22:00', end: '07:00', timezone }`, `send()` queues it for the end of the window (result `status: 'pending'`, `deferred: true`) and `schedule()` shifts times that fall inside the window. `bypassQuietHours: true` sends urgent messages immediately. `quietHoursFromProfile(profile)` reads `profile.preferences.quietHours` and defaults the timezone to `profile.timezone`. Quiet hours are evaluated at `send()`/`schedule()` time; retries queued by `dispatchScheduled()` are not re-checked.
- Renders `{{variable}}` template placeholders from provided variables.
- Returns delivery status objects with `sent`, `failed`, `partial`, `pending`, or (with preferences) `suppressed` states.
- Includes an in-memory scheduling workflow via `schedule()` and `dispatchScheduled()` for queue handoff patterns.
- Ships a `NotificationScheduler` interface plus `InMemoryNotificationScheduler` (enqueue/dequeueDue/requeue/countPending/list) as a reference queue adapter.
- Retries use configurable exponential backoff: `retryDelayMs * retryBackoffFactor ** (attempts - 1)`, capped by `maxRetryDelayMs`. `retryDelayFor(attempts)` exposes the computed delay.
- Exhausted retries (or schedulers without `requeue()`) call the optional `onDeadLetter({ notification, attempts, reason })` hook; `dispatchScheduled()` reports `retried` and `deadLettered` counts and per-result `attempts`, `retryScheduledFor`, and `deadLettered`.
- `dispatchScheduled()` returns `pending` plus `pendingKnown`; when an injected scheduler does not expose `countPending()`, `pending` is `0` and `pendingKnown` is `false`.
- In-memory retries honor `maxScheduleAttempts` and `retryDelayMs`; injected schedulers can support retries by implementing `requeue()`. Schedulers that return a `leaseId` receive it as the fourth `requeue()` argument and resolve `false` to drop the retry of an entry cancelled during the attempt.
- `maxScheduleAttempts` bounds total delivery attempts (initial attempt included). Scheduler adapters should return wrapped due entries as `{ notification, scheduledFor }` (or `{ notification, when }`).
- `listScheduled()` returns pending entries and `cancelScheduled(notificationId)` drops queued deliveries (trip cancelled, workout completed early); injected schedulers must implement `list()` and `cancel()` for these.
- Partial failures are retried per channel: only the channels that failed are re-queued (`result.retryChannels`), so delivered channels are never sent twice. Set `retryPartialFailures: false` to keep the previous behavior.
- A `deadLetterStore` (see `DeadLetterStore` / `InMemoryDeadLetterQueue`) persists `{ notification, attempts, reason, channels, failedAt }` records for exhausted retries so failures can be inspected and replayed with `replayDeadLetters()`.
- If a dead-letter write fails, pending channels are retained with the configured retry delay, preserving their attempt count. Leasing schedulers need `requeue()` to persist the narrowed entry safely; without it the lease is left unacknowledged. Unleased schedulers can recover through `enqueue()` when `requeue()` is unavailable.
- Enforces the shared access policy on `send()`, `schedule()`, `listScheduled()`, `cancelScheduled()`, and `dispatchScheduled()` when `policy` is supplied.
- Defines a `ChannelAdapter` interface and ships `MockChannelAdapter` for default/local provider behavior.

### Adapters

- `createExpressAuthMiddleware(guard, { requirements })` mounts a guard in Express/Connect apps and answers with the shared error envelope; `withFetchAuth(handler, guard, requirements)` does the same for fetch-style route handlers (Next.js, Hono, workers).
- `toHttpErrorResponse(error)` maps any error to `{ status, body }` for consistent API error responses.
- `HttpChannelAdapter` is a concrete channel adapter that POSTs rendered notifications to a provider endpoint, with `headers`, `transform`, and `timeoutMs` options. [Resend, Twilio and FCM adapters](#send-through-real-providers) build on it.
- `createNotificationWorker(service, { intervalMs })` drains scheduled notifications from a cron trigger (`runOnce()`) or a long-running worker (`start()` / `stop()`), and `replayDeadLetters({ service, store })` re-queues dead-lettered notifications after an outage.

### Runtime

- `createBackgroundWorker({ handler, intervalMs })` is a generic background job runner: schedule it with `start()` / `stop()` or trigger it on demand with `runOnce()` from an HTTP route, CLI command, or external cron. Overlapping runs are skipped, `timeoutMs` bounds a run, failures are normalized to `PlatformError` (and forwarded to `onError` instead of thrown when supplied), and `getStats()` exposes run counters for metrics and health endpoints.

### Cache

- `createRedisCache({ client, ttlSeconds, ttlByPrefix, metrics })` is a fail-open two-tier cache (bounded in-process LRU in front of an injected Redis client) with single-flight `getOrLoad()`. When a `metrics` registry is supplied it records `cache_hits_total`, `cache_misses_total`, and `cache_errors_total`.
- `ttlByPrefix: { 'profile:': 600, 'profile:hot:': 30 }` sets default TTLs per key prefix; the longest matching prefix wins, an explicit `set(key, value, { ttl })` still overrides, and `ttlFor(key)` reports the effective TTL.
- `CachedProfileStore` wraps any `ProfileStore` with read-through caching and passes `search()` through uncached.

### Shared

- `RecordStore` is the [persistence contract](#keep-state-in-one-record-store) of the stateful opt-in modules, and `AuditSink` the [audit contract](#record-who-did-what).
- `loadConfig()` reads environment configuration.
- `PlatformError` gives structured error objects with code, status, message, and details.
- Logger hooks accept any object with `debug`, `info`, `warn`, and `error` methods.

## Environment variables

Copy `.env.example` and set values in each app environment.

| Variable | Required | Purpose |
| --- | --- | --- |
| `PLATFORM_JWT_SECRET` | Production yes | JWT HMAC secret; use at least 32 random characters. |
| `PLATFORM_JWT_ISSUER` | No | JWT issuer, defaults to `platform-shared`. |
| `PLATFORM_JWT_AUDIENCE` | No | App or API audience to verify. |
| `PLATFORM_JWT_ACCESS_TTL_SECONDS` | No | Access token TTL, defaults to 900 seconds. |
| `PLATFORM_JWT_REFRESH_TTL_SECONDS` | No | Refresh token TTL, defaults to 30 days. |
| `PLATFORM_DEFAULT_LOCALE` | No | Profile default locale, defaults to `en-US`. |
| `PLATFORM_DEFAULT_TIMEZONE` | No | Profile default timezone, defaults to `UTC`. |
| `PLATFORM_DEFAULT_FROM_EMAIL` | No | Default email sender for provider adapters. |
| `PLATFORM_DEFAULT_SMS_SENDER` | No | Default SMS sender for provider adapters. |
| `PLATFORM_DEFAULT_PUSH_SENDER` | No | Default push sender for provider adapters. |

## Installation

Install a tagged version straight from GitHub, or from npm once a release has been published:

```bash
npm install github:charles2ke/platform-shared#v0.3.0
npm install @charles2ke/platform-shared
```

See [`CHANGELOG.md`](CHANGELOG.md) for changes and migration steps.

## Usage snippets

### Issue and verify auth tokens

```js
import { issueTokenPair, createAuthGuard } from '@charles2ke/platform-shared/auth';

const tokens = issueTokenPair({
  subject: 'user-123',
  roles: ['member'],
  permissions: ['profile:read'],
  secret: process.env.PLATFORM_JWT_SECRET,
  issuer: 'platform-shared',
  audience: 'social'
});

const guard = createAuthGuard({
  secret: process.env.PLATFORM_JWT_SECRET,
  issuer: 'platform-shared',
  audience: 'social'
});

const principal = guard(request, { permissions: ['profile:read'] });
```

### Rotate, revoke, and map roles to permissions

```js
import {
  createAuthGuard,
  createRoleRegistry,
  describeToken,
  InMemoryTokenRevocationStore,
  rotateTokenPair
} from '@charles2ke/platform-shared/auth';

const revocationStore = new InMemoryTokenRevocationStore();
const roleRegistry = createRoleRegistry({
  member: ['profile:read'],
  moderator: { permissions: ['post:delete'], inherits: ['member'] }
});

const guard = createAuthGuard({ secret, issuer: 'platform-shared', audience: 'social', revocationStore, roleRegistry });

// Refresh endpoint: rotate the pair, revoke the presented refresh token, and
// treat a replayed refresh token as a compromise (all sessions are revoked).
const rotated = rotateTokenPair(refreshToken, {
  secret,
  issuer: 'platform-shared',
  audience: 'social',
  revocationStore,
  onReuseDetected: ({ subject }) => securityLog.warn('refresh token replay', { subject })
});

// Session/introspection endpoint.
const session = describeToken(principal.claims); // { expiresAt, expiresInSeconds, expired, ... }

// Inherited roles are available on principal.effectiveRoles.
guard(request, { roles: ['member'] });

// Logout endpoints.
revokeSession(principal.claims, { revocationStore }); // ends this login (access + refresh)
revocationStore.revokeToken(principal.claims);        // single token
revocationStore.revokeSubject('user-123');            // everywhere
```

### Rotate JWT signing keys without logging users out

```js
import { createAuthGuard, createJwtKeyring, issueTokenPair } from '@charles2ke/platform-shared/auth';

// Key ids are yours to choose; the library reads no keyring environment variables.
const keyring = createJwtKeyring({
  activeKeyId: '2026-11',
  keys: [
    { id: '2026-11', secret: process.env.JWT_KEY_2026_11 },
    { id: '2026-05', secret: process.env.JWT_KEY_2026_05 } // previous key, verify only
  ]
});

const tokens = issueTokenPair({ subject: 'user-123', roles: ['member'], keyring, issuer: 'platform-shared', audience: 'social' });
const guard = createAuthGuard({ keyring, issuer: 'platform-shared', audience: 'social', revocationStore });
```

Rotation procedure:

1. Add the new key to every instance while `activeKeyId` still names the current key, so no instance sees a `kid` it does not know.
2. Switch `activeKeyId` to the new key. Outstanding tokens keep verifying with the previous key, and `rotateTokenPair()` re-signs sessions with the new one.
3. Remove the previous key once the longest token TTL has passed (refresh tokens: 30 days by default). Tokens still signed with it then fail with `AUTH_UNKNOWN_KEY_ID`.

To adopt a keyring, make the current `PLATFORM_JWT_SECRET` the first key: existing tokens have no `kid` and keep verifying. If a key leaks, remove it right away; sessions signed with it end.

### Enforce RBAC inside services, jobs, and consumers

```js
import { createAccessPolicy } from '@charles2ke/platform-shared/auth';
import { ProfileService } from '@charles2ke/platform-shared/profile';

const policy = createAccessPolicy({
  'profile.get': { permissions: ['profile:read'] },
  'profile.update': { permissions: ['profile:write'] },
  'profile.delete': { roles: ['admin'] }
}, { roleRegistry });

const profiles = new ProfileService({ store, policy });

await profiles.update(id, { timezone: 'Africa/Nairobi' }, { principal });
```

### Mount guards and providers in a consumer repo

```js
import { createExpressAuthMiddleware, createNotificationWorker, HttpChannelAdapter, replayDeadLetters, withFetchAuth } from '@charles2ke/platform-shared/adapters';

app.get('/feed', createExpressAuthMiddleware(guard, { requirements: { roles: ['member'] } }), handler);

export const GET = withFetchAuth(routeHandler, guard, { permissions: ['profile:read'] });

const notifications = new NotificationService({
  adapters: { email: new HttpChannelAdapter({ channel: 'email', endpoint: process.env.EMAIL_WEBHOOK_URL, headers: { authorization: providerKey } }) },
  scheduler,
  deadLetterStore
});

const worker = createNotificationWorker(notifications, { intervalMs: 60_000 });
worker.start();

await replayDeadLetters({ service: notifications, store: deadLetterStore });
```

### Manage profiles

```js
import { ProfileService } from '@charles2ke/platform-shared/profile';

const profiles = new ProfileService({ defaults: { locale: 'en-US', timezone: 'UTC' } });

const profile = await profiles.create({
  displayName: 'Charles',
  contact: { email: 'charles@example.com' },
  preferences: { units: 'metric' }
});

await profiles.softDelete(profile.id);
await profiles.restore(profile.id);

const page = await profiles.search({ query: 'charles', limit: 20 });
const next = await profiles.search({ query: 'charles', limit: 20, cursor: page.nextCursor });
```

### Plug in persistent stores and providers

```js
import { ProfileStore } from '@charles2ke/platform-shared/profile';
import { ChannelAdapter } from '@charles2ke/platform-shared/notifications';

class SqlProfileStore extends ProfileStore {
  async create(profile) { /* app-owned persistence */ }
  async get(id) { /* ... */ }
  async update(id, profile) { /* ... */ }
  async delete(id) { /* ... */ }
  async list() { /* ... */ }
}

class EmailProviderAdapter extends ChannelAdapter {
  async send(message) { /* call provider, return a delivery status object */ }
}
```

Unimplemented interface methods throw structured `PlatformError`s instead of failing silently.

### Fallback channels and quiet hours

```js
import { NotificationService, quietHoursFromProfile } from '@charles2ke/platform-shared/notifications';

await notifications.send({
  id: 'trip-reminder-42',
  channels: ['push', 'sms', 'email'],
  strategy: 'fallback',
  quietHours: quietHoursFromProfile(profile), // e.g. 22:00-07:00 in the profile's timezone
  body: 'Your flight boards in 3 hours'
});
```

### Hash passwords and throttle failed logins

```js
import { createLoginThrottle, hashPassword, needsRehash, verifyPassword } from '@charles2ke/platform-shared/auth';

// Sign-up: insert only; duplicate IDs/emails fail rather than replacing accounts.
await accounts.insert({ id, email, passwordHash: await hashPassword(password) });

const throttle = createLoginThrottle({ maxAttempts: 5, windowMs: 15 * 60_000, lockoutMs: 15 * 60_000 });

async function login(email, password, ip) {
  const keys = [`account:${email.toLowerCase()}`, `ip:${ip}`];
  keys.forEach((key) => throttle.assertAllowed(key)); // throws AUTH_LOGIN_LOCKED (429)
  // Count the attempt before any await, so concurrent guesses cannot all pass assertAllowed().
  keys.forEach((key) => throttle.recordFailure(key));
  const account = await accounts.findByEmail(email);
  // Unknown emails still run scrypt, so timing does not reveal which accounts exist.
  if (!(await verifyPassword(password, account?.passwordHash))) {
    throw new Error('Invalid credentials');
  }
  keys.forEach((key) => throttle.recordSuccess(key));
  if (needsRehash(account.passwordHash)) {
    const passwordHash = await hashPassword(password);
    // Compare-and-set changes only the hash; a concurrent password reset wins.
    await accounts.updatePasswordHash(account.id, account.passwordHash, passwordHash);
  }
  return account;
}
```

### Send notifications

```js
import { CHANNELS, MockChannelAdapter, NotificationService } from '@charles2ke/platform-shared/notifications';

const notifications = new NotificationService({
  adapters: {
    [CHANNELS.EMAIL]: new MockChannelAdapter({ channel: CHANNELS.EMAIL }),
    [CHANNELS.PUSH]: new MockChannelAdapter({ channel: CHANNELS.PUSH })
  }
});

await notifications.send({
  channels: [CHANNELS.EMAIL, CHANNELS.PUSH],
  to: { email: 'user@example.com', userId: 'user-123' },
  subject: 'Welcome {{name}}',
  body: 'Hi {{name}}, your account is ready.',
  variables: { name: 'Charles' }
});
```

### Schedule notifications with retries

```js
import { InMemoryNotificationScheduler, NotificationService } from '@charles2ke/platform-shared/notifications';

const scheduler = new InMemoryNotificationScheduler(); // swap for a queue-backed adapter
const notifications = new NotificationService({
  adapters,
  scheduler,
  maxScheduleAttempts: 4,
  retryDelayMs: 30_000,
  retryBackoffFactor: 2,
  maxRetryDelayMs: 15 * 60_000,
  deadLetterStore, // durable record of exhausted retries, replayable later
  onDeadLetter: ({ notification, attempts, reason }) => auditLog.write({ notification, attempts, reason })
});

await notifications.schedule(reminder, new Date(Date.now() + 60_000));

// Cron/worker loop
const { processed, retried, deadLettered, pending } = await notifications.dispatchScheduled();

// Cancel queued deliveries when the underlying event changes.
await notifications.listScheduled();
await notifications.cancelScheduled(reminder.id);
```

### Run a background job on a schedule or on demand

```js
import { createBackgroundWorker } from '@charles2ke/platform-shared/runtime';

const worker = createBackgroundWorker({
  name: 'profile-reindex',
  handler: async ({ trigger }) => reindexProfiles({ trigger }),
  intervalMs: 5 * 60_000,
  timeoutMs: 60_000,
  runOnStart: true,
  logger,
  onError: (error) => metrics.increment('profile_reindex_failed', { code: error.code })
});

worker.start(); // long-running process

// On demand: admin endpoint, CLI command, or external cron trigger.
const run = await worker.runOnce({ trigger: 'admin', requestedBy: principal.id });
if (run.status === 'skipped') {
  // a run was already in flight
}

worker.getStats(); // { runs, failures, skipped, lastDurationMs, ... }
worker.stop();
```

### Keep state in one record store

Every stateful opt-in feature takes a `store` implementing the small `RecordStore` contract. Use `InMemoryRecordStore` for tests and `MongoRecordStore` across instances; other databases implement seven methods (`get`, `insert`, `replace`, `take`, `delete`, `list`, `count`).

```js
import { MongoRecordStore } from '@charles2ke/platform-shared/storage';

const store = new MongoRecordStore({ collection: db.collection('platform_records'), encryptionKey });
await store.ensureIndexes(); // once at startup; includes the expiry index
```

Several instances share revocations, lockouts and the notification queue through it:

```js
const revocationStore = new SharedTokenRevocationStore({ store });
await revocationStore.refresh(); // load before serving traffic
revocationStore.start();         // then poll in the background (5 s by default)

const throttle = createSharedLoginThrottle({ store });
const attempt = await throttle.attempt(`account:${email}`); // counts first, throws while locked
// After verifying the password successfully:
await throttle.recordSuccess(`account:${email}`, attempt);

const scheduler = new RecordNotificationScheduler({ store });
```

`isRevoked()` stays synchronous, so another instance can accept a revoked access token until its next poll, and for longer while the database is down. Alert on `revocationStore.lastRefreshedAt`. Rotate refresh tokens with `await rotateSharedTokenPair()`, which allows one use across all instances. Set `retentionSeconds` (default 90 days) to at least the longest access **or** refresh token lifetime, `clockToleranceSeconds` to at least the largest verifier tolerance, and `clockSkewMs` to the maximum clock difference between instances. Session and subject markers add those margins and the poll interval to retention; repeated revocations extend it. `refreshMs` must be a whole number from 1 to 2,147,483,647; retention must be positive and skew non-negative, and timing values must be finite numbers within safe arithmetic limits.

On upgrade, configure every instance consistently and reissue still-needed session and subject revocations before their old records expire; existing records are not automatically extended. Already expired markers cannot be recovered, so invalidate affected tokens or require reauthentication. Keep token issuance and verification bounded by these settings and account for the documented cross-instance logout/rotation race.

Rotation claims are stored separately from explicit revocations and are read by token ID during rotation. Background polling reconciles explicit revocations, not the retained history of rotations. Explicitly revoking an already-claimed token promotes its existing marker into the polling group with a versioned write, preserving its identity and retention. A successful rotation resolves after its claim is durable and does not wait for unrelated queued revocations. If reuse is detected, storage failures while persisting its revocations propagate to the caller. Existing claims in the old revocation group remain readable and are still polled until they expire; upgraded instances should all use `rotateSharedTokenPair()` for reuse protection.

### Let other services verify tokens without the secret

```js
const keyring = createJwtKeyring({ keys: [{ id: '2027-01', privateKey: process.env.JWT_PRIVATE_KEY, algorithm: 'ES256' }] });
app.get('/.well-known/jwks.json', (req, res) => res.json(keyring.toJwks())); // Express
// In a fetch-style server, use createJwksHandler(keyring): it returns a cacheable Response.

// In another service:
const jwks = createRemoteJwks({ url: 'https://id.example.com/.well-known/jwks.json' });
const payload = verifyToken(token, { keyring: await jwks.keyringFor(token), issuer, audience: 'orders', expectedUse: 'access' });
```

A keyring may mix HS256, ES256 and RS256 keys. Each key works with one algorithm only, and HS256 secrets never appear in the JWKS. Always check `audience`: every service can now verify every token.

`createRemoteJwks()` requires finite, non-negative `cacheSeconds` and `cooldownSeconds` whose millisecond values fit JavaScript's Date range; invalid durations throw `AUTH_INVALID_JWKS_CONFIG` at construction. Zero and fractional seconds are supported.

### Verify emails and reset passwords

```js
const oneTimeTokens = createOneTimeTokenService({ store });
const { token } = await oneTimeTokens.issue({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject: account.id });
// In the reset handler:
const { subject } = await oneTimeTokens.consume({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, token });
```

Tokens are single-use, expire, are stored only as hashes, and a new one replaces the previous one for the same purpose and subject. Put the address in `data` when verifying an email, so the link proves only that address. End the user's sessions after a reset. When the token should be spent only if the follow-up work succeeds, use `redeem()`, as organisation invitations do.

When revoking a token after a failed send, include that token in `revoke({ purpose, subject, token })`. This prevents a delayed failure from revoking a newer replacement link; omitting `token` still revokes the subject's current token.

When upgrading from an earlier implementation of one-time tokens, outstanding links must be reissued. Update all instances together so older instances do not issue links using the previous storage format.

### Require a second factor

```js
const totp = createTotpService({ store, encryptionKey, issuer: 'Social' });
const { secret, uri } = await totp.beginEnrolment({ subject, accountName: email }); // show uri as a QR code
const { recoveryCodes } = await totp.confirmEnrolment({ subject, code });           // show once

const { method } = await totp.verify({ subject, code });
issueTokenPair({ subject, keyring, claims: createAuthenticationClaims({ methods: ['pwd', method] }) });

guard(request, { amr: ['mfa'], maxAuthAgeSeconds: 300 }); // AUTH_STEP_UP_REQUIRED (401) otherwise
```

The same requirements work in `authorize()` and access policies. Refreshing tokens keeps the original `auth_time`, so it never makes an old sign-in look recent.

### Sign in with passkeys

```js
const passkeys = createPasskeyService({ store, rpId: 'example.com', rpName: 'Social', origins: ['https://app.example.com'] });

const creation = await passkeys.startRegistration({ subject, userName: email });
const trustedCreationChallenge = creation.challenge; // store server-side in the authenticated browser session
await passkeys.finishRegistration({ subject, credential, name: 'Laptop', expectedChallenge: trustedCreationChallenge });

const request = await passkeys.startAuthentication();
const trustedAuthChallenge = request.challenge; // store in an HttpOnly, server-bound browser session
const { subject, methods, mfa } = await passkeys.finishAuthentication({ credential, expectedChallenge: trustedAuthChallenge });
```

In the browser, pass the options through `PublicKeyCredential.parseCreationOptionsFromJSON()` / `parseRequestOptionsFromJSON()` and send back `credential.toJSON()`. Store the challenge in a trusted, server-bound browser session (for example an HttpOnly, SameSite session cookie) and read the expected value from that server session; never trust a challenge submitted freely by the browser request. `finishRegistration()` and `finishAuthentication()` require it as `expectedChallenge` and reject the response without it. A response cannot then be substituted across browsers or sessions. Attestation is not checked, so do not rely on a passkey's make or model.

### Sign in with Google, Microsoft or another OIDC provider

```js
const google = createOidcClient({ issuer: 'https://accounts.google.com', clientId, clientSecret, redirectUri, store });
const { url, state } = await google.start({ returnTo: '/feed' }); // set state in an HttpOnly, SameSite=Lax cookie, then redirect

const { identity, returnTo } = await google.finish({ params: new URL(request.url).searchParams, expectedState: cookies.state });
const { profile, created } = await createIdentityLinker({ store, profiles }).resolve(identity);
```

The client uses the authorization code flow with PKCE, state and nonce. Accounts are matched by issuer and subject, never by email: to connect a provider to an existing account, call `link()` while that user is signed in. Microsoft needs a tenant-specific issuer (`common` is refused), and GitHub sign-in is not OIDC, so it is not supported.

### List and end device sessions

```js
const sessions = createSessionService({ store, revocationStore });
const refreshPayload = verifyToken(refreshToken, { secret, expectedUse: 'refresh' });
const accessPayload = verifyToken(accessToken, { secret, expectedUse: 'access' });
await sessions.track(refreshPayload, { accessPayload, device: { name: 'Pixel 9' } });
await sessions.list(subject, { currentSessionId: principal.sessionId });
await sessions.revoke({ subject, sessionId });
```

`refreshPayload` and `accessPayload` are verified token payloads from the same pair. Supplying both keeps the session record until both tokens expire, including when the access token outlives the refresh token. Pass `sessionId: refreshPayload.sid` when rotating and call `touch()` with the new refresh and access payloads, so each device stays one entry.

### Organisations and invitations

```js
const organizations = createOrganizationService({ store, tokens: oneTimeTokens, roles: { owner: ['*'], editor: ['doc:write'] } });
const { id } = await organizations.create({ name: 'Acme', owner: principal.id });
const { token } = await organizations.invite({ organizationId: id, actor: principal.id, email, role: 'editor' });
await organizations.acceptInvitation({ token, subject, verifiedEmail });

const member = await organizations.principalFor({ organizationId: id, principal });
authorize(member, { permissions: ['doc:write'] });
```

`principalFor()` replaces the global roles and permissions with those of the organisation. Roles are named `org:<role>`. The `org:` namespace is reserved: global role registries may neither define nor inherit those role names, and global role expansion ignores scoped roles. Permissions such as `*` are not renamed: use this principal only for things the organisation owns, not for `ProfileService` or other global services. People outside the organisation get a 404.

Members with `organization:members` can invite, change or remove only their own role and roles it inherits, for example `manager: { permissions: ['organization:members'], inherits: ['editor'] }`. Holding the same permissions is not enough, because `org:<role>` names can authorize on their own. Owners are exempt from this role rule.

### Record who did what

```js
class AuditTable extends AuditSink {
  record(event) { return db.collection('audit').insertOne(event); } // { id, at, action, outcome, actor, target, code, details }
}
```

Pass it as `audit` to the guard and to the auth, profile and notification services. Details are redacted. A failing sink is logged but does not block the action.

### Avoid double sends

```js
const notifications = new NotificationService({ adapters, idempotency: createNotificationIdempotency({ store }) });
await notifications.send(message, { idempotencyKey: `order-${order.id}-shipped` });
```

A repeated call returns the first result with `replayed: true`. Reusing a key for a different notification, or while the first call is still running, fails with 409. If nothing was delivered the key is free again. Keys last 24 hours and are scoped to the principal; pass a string `idempotencyScope` to further separate a principal's keys. Use `{ shared: true, scope: '...' }` only when intentionally sharing a key across principals. After a crash in the middle of a send, the key unlocks after `lockSeconds` (300) and a repeat may deliver again, unless the provider also removes duplicates (Resend does; Twilio does not).

When upgrading from an earlier implementation of idempotency scopes, old and new scope encodings do not deduplicate each other. Drain in-flight work before switching instances together.

### Respect channel preferences

```js
const preferences = createNotificationPreferences({ store });
await preferences.set(userId, { channels: { sms: false }, categories: { marketing: false, likes: { email: false } } });

new NotificationService({ adapters, preferences, essentialCategories: ['security'] });
```

Preferences are checked at delivery, so opting out also stops notifications already scheduled. Blocked channels are listed in `suppressedChannels`; the status is `suppressed` when none remain, and nothing is retried. Fallback skips to the next allowed channel. Notifications need `to.userId`; without it, or when preferences cannot be read, nothing is sent. To keep preferences on the profile, pass `{ get: async (id) => notificationPreferencesFromProfile(await profiles.get(id)) }`.

### Combine notifications into digests

```js
const digest = createNotificationDigest({ store, service: notifications, windowSeconds: 3600 });
await digest.add({ channel: 'email', category: 'likes', to: { userId, email }, body: '{{name}} liked your post', variables: { name } });

createNotificationWorker(notifications, { digest, intervalMs: 60_000 }).start();
```

When the window closes, the digest goes through `schedule()`, so policies, quiet hours, preferences, fallback, retries and dead letters all apply. Combined digests are text only by default; use `render({ items, total, category })` to change the text or add HTML.

### Add an in-app inbox

```js
const inbox = createInbox({ store });
const notifications = new NotificationService({ adapters: { inbox: new InboxChannelAdapter({ inbox }), email } });
await notifications.send({ channels: ['inbox', 'email'], to: { userId, email: address }, subject: 'New follower', body: 'Ada follows you' });

await inbox.list(principal.id, { unreadOnly: true, limit: 20, cursor });
await inbox.unreadCount(principal.id);
await inbox.markRead(principal.id, itemId);
```

Always take the user id from the verified principal, not from the request. Items are kept for 90 days by default.

### Send through real providers

```js
const adapters = {
  email: createResendEmailAdapter({ apiKey, from: 'Social <hello@example.com>' }),           // to.email
  sms: createTwilioSmsAdapter({ accountSid, authToken, from: '+15555550100' }),               // to.phone
  push: createFcmPushAdapter({ projectId, getAccessToken: createGoogleAccessTokenProvider({ serviceAccount }) }) // to.deviceToken
};
new NotificationService({ adapters, skipPermanentFailures: true });
```

Failures carry `details.retryable` and `details.providerCode`. With `skipPermanentFailures`, failures that cannot succeed (such as an invalid number) are not retried. For `strategy: 'fallback'`, a permanently failed alternative is removed from the retry chain while other alternatives remain; the fallback notification is dead-lettered once only if the remaining chain is exhausted. For other strategies, permanently failed channels are dead-lettered immediately. Delete a device token when FCM answers `UNREGISTERED`.

## Downstream integration approach

1. Install or vendor this package in the consuming app.
2. Load app-specific env vars with `loadConfig()` or the app's existing config layer.
3. Wrap `createAuthGuard()` in the app's router middleware layer.
4. Replace in-memory stores/adapters with app-owned persistence and provider adapters by extending `AccountStore`, `ProfileStore`, `ChannelAdapter`, `NotificationScheduler`, or `TokenRevocationStore` (or supplying objects with the same methods).
5. Keep domain-specific behavior in the app; keep shared identity/profile/notification contracts here.

See `examples/social.js`, `examples/travel.js`, `examples/workout.js`, `examples/basa.js`, `examples/open-tax-break.js`, `examples/legacy.js`, and `examples/secure-accounts.js` for starting points. They are executable stubs covered by `tests/examples.test.js` and `tests/downstream-integrations.test.js`:

| Example | Shows |
| --- | --- |
| `social.js` | Password sign-up and sign-in (scrypt hashes, login throttling, rehash on login), keyring-signed tokens, guarded routes (including Express middleware), refresh-token rotation with replay detection, session introspection, session/single-token/global logout, role registry. |
| `workout.js` | Role-derived and inherited-role permissions, `authorize()` in service code, scheduled push nudges with exponential backoff, cancellation, and dead lettering. |
| `travel.js` | Immediate and scheduled multi-channel reminders drained by `createNotificationWorker()`, plus pending listing, cancellation, dead-letter capture, and replay. |
| `basa.js` | RBAC-guarded order operations, policy-enforced profile CRUD (`createAccessPolicy()`), and scheduled email/SMS order updates with pending listing and cancellation. |
| `open-tax-break.js` | Open-Tax-Break's `user`/`admin` roles on shared JWTs read from its existing `tax_break_token` cookie or an `Authorization` header, Express middleware replacing `requireAuth`/`requireAdmin`, login throttling, server-side logout, and own-profile-only taxpayer profiles (admins manage any). |
| `legacy.js` | Legacy's `owner`/`moderator` roles applied to `express-session` users (no JWTs), Express middleware replacing `moderatorOnly`, per-account login throttling, password-reset email, and profile-decision emails retried with backoff and dead-lettered instead of dropped. |
| `secure-accounts.js` | The opt-in modules on one record store: email verification, password + TOTP or passkey sign-in, step-up, device sessions, password reset, JWKS, audit, and inbox digests. |
| `password-migration.js` | `verifyAndUpgradePassword()`: verifies existing bcrypt/argon2 hashes with an app-supplied verifier and returns a scrypt replacement on success, so accounts migrate on their next sign-in. |

The secure-accounts example requires a verified email for password, MFA and
passkey sign-in. Reset links are bound to the exact email and password hash
at issuance; custom account stores must implement `updateEmailVerified(id,
expectedEmail, verified)`, comparing the exact email before setting verification,
and `updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash)`,
comparing both the exact email and old hash before changing only the hash. Both
operations must be atomic, return whether they matched, and must not replace the
account. Existing custom stores must add these methods before using the example.
Links issued before email binding was added must be requested again.
Refresh requires an existing tracked session; if updating it fails, the example
rejects the refresh and attempts to durably revoke the session. A store failure
may delay that revocation until the queued write can be retried.

## Migration/adoption checklist

### social

- [ ] Use shared JWT issuing/verification for login and protected social routes.
- [ ] Map existing user profile fields to the canonical profile model.
- [ ] Replace local notification calls with `NotificationService` channel adapters.
- [ ] Add social-specific persistent account/profile store adapters.

### travel

- [ ] Verify API/mobile tokens with `createAuthGuard()` and travel audience settings.
- [ ] Store traveler locale/timezone/preferences through `ProfileService`.
- [ ] Route trip reminders through email and push adapters.
- [ ] Add provider-specific retry/queue integration around notification delivery.

### workout

- [ ] Guard workout read/write routes with shared permission names.
- [ ] Use profile preferences for units, timezone, and notification settings.
- [ ] Send workout nudges through push notifications.
- [ ] Add persistent adapters for workout user profiles.

### basa

- [ ] Align customer account auth with shared token claims and RBAC scaffolding.
- [ ] Normalize customer contact metadata with the canonical profile model.
- [ ] Route order updates through email/SMS adapters.
- [ ] Add commerce-specific permissions and persistent stores.

### open-tax-break

Start from `examples/open-tax-break.js`. These steps are changes in the Open-Tax-Break repository; none has been made there yet.

- [ ] Add `@charles2ke/platform-shared` to `server/package.json` (Node >= 22).
- [ ] Back an account store with the existing users table (`findByEmail`, `findById`, `insert`, compare-and-swap `updatePasswordHash`) and pass `verifyLegacyHash: bcrypt.compare` so bcrypt accounts are rehashed with scrypt on their next sign-in; configure the dummy hash and time budget described below, and remove `bcryptjs` once all hashes are upgraded.
- [ ] Replace `server/src/auth/jwt.ts` with `signIn`/`refresh`/`logout`, keep setting the `tax_break_token` cookie, and keep `lusca` CSRF protection on cookie-authenticated, state-changing routes. Existing `jsonwebtoken` cookies stop verifying at cut-over, so users sign in again.
- [ ] Mount the async `requireAuthMiddleware`/`requireAdminMiddleware` in place of `requireAuth`/`requireAdmin`; handlers read `req.principal.id` instead of `req.user.userId`. Each request and refresh reloads the account, so the store must return current roles and missing accounts immediately; await direct calls to authentication, refresh, and logout. Authorize with the resolved principal, not the original token's `claims.roles` or `claims.permissions`.
- [ ] Persist the token revocation store and profiles in the app database (the in-memory stores are single-process).

### legacy

Start from `examples/legacy.js`. These steps are changes in the Legacy repository; none has been made there yet.

- [ ] Add `@charles2ke/platform-shared` (Legacy's Node >= 24 already satisfies Node >= 22).
- [ ] Keep `express-session`; mount `requireUserMiddleware`/`moderatorOnlyMiddleware` after the middleware that loads `req.user`, in place of the existing signed-in checks and `moderatorOnly`.
- [ ] Back an account store with the SQLite users table and pass `verifyLegacyHash: (password, hash) => argon2.verify(hash, password)`, with the dummy hash and time budget described below. argon2id is not weaker than scrypt; migrating is optional and only removes the native `argon2` dependency.
- [ ] Wrap the existing nodemailer transport as the `email` channel adapter; send reset links with `sendPasswordReset()` and queue moderation results with `queueProfileDecision()` instead of the after-reply send.
- [ ] Run `dispatchDueEmails()` on a timer (or `createNotificationWorker()`), and persist the scheduler and dead-letter store so queued emails survive restarts.

For either password migration, configure `legacyDummyHash` as a valid hash for the legacy verifier and `legacyVerificationBudgetMs` above the slowest legacy verification measured under production load, including the dummy and all stored hash costs. Failed checks run both legacy and target-cost scrypt work. Reassess the budget as load or hash costs change: verifications exceeding it can still expose account existence through timing.

## Other repositories that could use shared components

Survey of the other `charles2ke` repositories (December 2026), based on each repository's package manifests and source layout. No repository depends on `platform-shared` yet. Integration stubs for `Open-Tax-Break` and `Legacy` are in `examples/` (see the checklists above). The package needs a Node.js >= 22 server-side process, so browser-only apps and non-Node services cannot import it directly.

### Current named consumers

`travel`, `workout`, and `basa` are currently static/browser apps (HTML, client-side JavaScript, Capacitor for `workout`) with no server-side process, so the checklists above apply once they gain a Node.js backend. `social` has a Fastify API and worker (`apps/api`) whose dashboard sessions are HMAC tokens derived from a single admin token (`apps/api/src/auth.ts`); shared auth fits once it needs per-user accounts, roles, or cross-instance session revocation.

### Strong candidates

| Repository | Stack | Overlap today | Shared modules |
| --- | --- | --- | --- |
| `Open-Tax-Break` | Express 5 API in `server/` (TypeScript) | Own JWT, password, and admin-role checks via `jsonwebtoken` and `bcryptjs` (`server/src/auth/jwt.ts`, `password.ts`, `middleware.ts`), `express-rate-limit`, `express-session` | `auth` (tokens, guard, RBAC, password hashing, login throttling), `profile` |
| `Legacy` | Express 5, ESM, Node >= 24 | `argon2` passwords and moderator role (`src/app.js`, `scripts/bootstrap-moderator.js`), `express-session`, `express-rate-limit`, `nodemailer` email (`src/mailer.js`) | `auth` (password hashing, login throttling, RBAC), `notifications` (email), `profile`, `shared` config |
| `Open-Enterprise-Force` | Fastify 5 server in `apps/server`, ESM, Node >= 24 | Role/permission principal (`apps/server/src/platform/principal.ts`), in-app notifications (`notifications.ts`), users, MFA/OIDC/SSO modules | `notifications` (email/push channels, scheduling, retries), `auth` (RBAC, access policies), `profile`; keep SAML/OIDC/MFA in the app |

### Partial candidates

| Repository | Stack | Possible reuse |
| --- | --- | --- |
| `GraphQL` | Express 5 + Apollo Server, ESM, Node >= 20 | Has its own `src/cache`, `src/config`, `src/observability`, `src/streaming`; could use `cache`, `streaming`, `shared`, and `auth` for resolvers. |
| `Open-Trading` | Vite/Electron app with a Node server (`scripts/server.js`, `src/server/`), MongoDB, OpenID Connect | `storage` (MongoDB), `runtime` health/metrics, `shared` resilience; price alerts could use `notifications`. |
| `TITO-Docs` | Express 5 + Hocuspocus/WebSockets, ESM, Node >= 24 | `runtime`, `shared` config/logger/resilience; `auth` guard for document access. |
| `Open-Baby-Model` | Express 5, SQLite, ESM, Node >= 20 | `runtime`, `shared` config/errors, `auth` throttling in place of `express-rate-limit`. |
| `Open-Card` | Dependency-free Node HTTP server (CommonJS, Node >= 18) | `src/server.js` has its own `/health` route, per-address rate limiter, and JSON audit log; it authenticates with opaque API keys, not JWTs. Could use `runtime` health/metrics and `shared` logger/redaction/errors. |
| `Open-Workflows` | Dependency-free Node HTTP server (CommonJS, Node >= 18.17) | Already implements its own `/healthz`, `/readyz`, `/metrics`, timeouts, and graceful shutdown in `server.js`; `runtime` and `shared` could replace them. |
| `Night-Sky` | Static browser site plus an ESM Node >= 20 MCP server (`package.json`, `mcp/server.js`) | The stdio server reads and caches bundled astronomy data; `shared` resilience may help with external lookups, but there is no apparent auth, profile, or notification overlap. Raise Node to >= 22 for direct import; the browser site cannot import the package. |

### Not a fit for direct import

- Browser-only or static sites: `5-Mins`, `Advantage`, `Beat-It`, `Glue`, `Heal`, `Open-Farming`, `Open-Philanthropy`, `Open-Portfolio-Watcher`, `Open-Recorder`, `X-Big-Brother`.
- Non-Node backends that could only align on token claims, role names, and notification payloads, or call a Node service over HTTP: `Nakshatra` (.NET; users, email/SMS/webhook notifications, Mongo/Redis/Kafka), `Pixel` and `SI` (Python/FastAPI), `Crabs` (Python; multi-channel alerts with retries), `Open-Mail` (Go).
- No overlapping functionality: `Aero`, `Agent-Chaos-Monkey`, `Charles2ke` (profile repository), `GitDB`, `Jarvis`, `Message-Flow`, `Open-Design-Patterns`, `TIT-OS`, `TITO`.

## Testing and local run instructions

This repository uses Node's built-in test runner and has no external runtime dependencies.

```bash
npm test           # unit and example tests
npm run build      # syntax checks across src, tests, examples, scripts
npm run check      # build + test (run this before opening a pull request)
npm run test:coverage  # tests with Node's experimental coverage report
npm run audit          # production dependency audit (high severity and above)
```

`npm run build` performs syntax checks across source, tests, examples, and scripts.

### TypeScript declarations

Type declarations are generated from the JSDoc in `src/` with the `typescript` dev dependency and are not committed:

```bash
npm run types        # emit .d.ts files into types/ (also runs on npm install/prepare and before publish)
npm run check:types  # type-check the TypeScript consumer tests against the JSDoc-derived types
```

Every `exports` subpath has a matching `types` entry, so `import { verifyToken } from '@charles2ke/platform-shared/auth'` is typed in TypeScript and editor tooling.

## Enterprise readiness

### Dependencies and supported runtimes

- The package has **no runtime dependencies**, so there is no transitive runtime supply-chain
  surface to patch. Its only dev dependency is `typescript`, which generates the type declarations.
  A committed `package-lock.json` keeps installs reproducible, and
  `npm audit --omit=dev --audit-level=high` runs in CI and reports no advisories.
- `engines.node` is `>=22`; CI verifies Node 22, 24, and 26, and runs the dependency audit on Node 26.
- Dependabot watches npm and GitHub Actions weekly, and all workflows pin the latest stable major
  versions of the actions they use.

### Automated controls

| Control | Where | Trigger |
| --- | --- | --- |
| Tests + syntax checks on Node 22/24/26 | `.github/workflows/ci.yml` | push, pull request, manual |
| Production dependency audit | `.github/workflows/ci.yml` | push, pull request, manual |
| CodeQL analysis | GitHub code scanning default setup | push, pull request, weekly |
| Dependency version updates | `.github/dependabot.yml` | weekly |
| Release to GitHub and npm with provenance | `.github/workflows/release.yml` | `v*.*.*` tag |
| Documentation site deploy | `.github/workflows/pages.yml` | push to `main` touching `docs/` |

Workflows declare least-privilege `permissions` and check out without persisting credentials.

### Hardening built into the modules

- Every JWT key is bound to one algorithm. HS256 signatures are compared in constant time, and `issuer`, `audience`, and expiry claims are
  verified explicitly.
- JWT keyrings verify a token only with the key its `kid` names, reject unknown key ids, and keep
  secrets in private fields.
- Passwords are hashed with salted scrypt and compared in constant time; unknown accounts and
  hashes with older, cheaper settings cost about the same scrypt work as other wrong passwords, and
  `passwordHash` fields are redacted from logs.
- Refresh-token rotation detects replay and revokes the affected sessions.
- One-time tokens and recovery codes are stored as hashes, TOTP secrets are encrypted, and each can
  be used once, even by parallel requests.
- Revocation stores are synchronous, so a guard cannot be bypassed by an unawaited promise.
- Access policies are action-keyed, so the same requirements apply to HTTP routes, jobs, and queue
  consumers.
- Errors are structured `PlatformError`s, and `toHttpErrorResponse()` maps them to a consistent
  `{ status, body }` envelope; it does not sanitize `error.message` or `PlatformError.details`, so
  callers must avoid putting sensitive data in either.

### Operator checklist

- [ ] `PLATFORM_JWT_SECRET` is at least 32 random characters, stored in a secret manager, and rotated on a schedule through a `createJwtKeyring()` keyring.
- [ ] Passwords are stored only as `hashPassword()` hashes, and login endpoints use `createLoginThrottle()`, recording each attempt before the password check.
- [ ] With more than one instance, revocation, login throttling and the notification queue use a shared `RecordStore`.
- [ ] The TOTP encryption key is separate from the JWT keys and backed up; losing it disables every authenticator app.
- [ ] Sensitive actions require `{ amr: ['mfa'], maxAuthAgeSeconds }`.
- [ ] Access-token TTLs stay short and refresh rotation is enabled.
- [ ] TLS terminates in front of every guarded service.
- [ ] Dead-letter records are monitored and replayed after provider outages.

See [`SECURITY.md`](SECURITY.md) for the vulnerability reporting process and the full security model.

## Documentation site

`docs/index.html` is a dependency-free single-page site covering every module, feature, and
hardening control in this repository. It is deployed to GitHub Pages by
`.github/workflows/pages.yml` whenever `docs/` changes on `main`. Enable it once under
**Settings → Pages → Build and deployment → GitHub Actions**. Update the site alongside `README.md`
whenever public behavior changes.

## Architecture decisions and next steps

- JWT, WebAuthn, TOTP and OIDC support use only built-in Node `crypto` and `fetch`, so the package stays free of runtime dependencies.
- Stateful modules share one small `RecordStore` contract, so a new database needs one adapter rather than one per feature.
- Signing keys rotate through `kid`-tagged keyrings, so changing a secret no longer forces every user to log in again.
- Password hashing uses Node's built-in scrypt instead of bcrypt or Argon2 packages, keeping the package dependency-free; hashes are self-describing PHC strings so their cost can be raised over time.
- Guards are request-shape based instead of Express/Fastify/Next specific, so each app can adapt them to its framework.
- Store and channel adapters are constructor-injected to make persistence and provider migration explicit.
- Notification scheduling supports in-memory queuing for local workflow depth; downstream apps should still connect production queues/schedulers through adapters.
- Token revocation is an injectable synchronous store so guards remain synchronous; production apps back it with a cache warmed from their session store.
- Access and refresh tokens carry a shared session id so logout and refresh-token replay can close a whole login without revoking every session for a subject.
- Authorization is expressed as action-keyed policies rather than hard-coded checks, so the same requirements apply to HTTP routes, background jobs, and queue consumers.
- Framework and provider glue lives in `src/adapters/` so the core modules stay framework-light while consumer repos get working starting points.

Recommended next steps:

1. Tag the first release and move one app onto it.
2. Add persistent adapters for each app's user/account/profile data store (`RecordStore` covers the other state).
3. Try the Resend, Twilio and FCM adapters with each app's provider accounts.
4. Standardize role and permission names across `social`, `travel`, `workout`, and `basa`.
