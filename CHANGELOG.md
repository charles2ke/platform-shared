# Changelog

This project follows [semantic versioning](https://semver.org). Breaking changes
bump the major version (the minor version while it is `0.x`) and come with
migration steps here.

## 0.3.0 (unreleased)

Everything new is opt-in. Existing exports, tokens and stored data keep working.

### Added

- **Persistence:** the `RecordStore` contract with `InMemoryRecordStore` and `MongoRecordStore`. It backs every stateful feature below, plus `SharedTokenRevocationStore`, `createSharedLoginThrottle()` and `RecordNotificationScheduler` for running several instances.
- **Tokens:** ES256/RS256 keys in `createJwtKeyring()`, `createJwksHandler()`, `keyringFromJwks()` and `createRemoteJwks()`.
- **Accounts:** `createOneTimeTokenService()` for email verification, password reset and invitations.
- **Sign-in:** `createPasskeyService()`, `createTotpService()` with recovery codes, `createOidcClient()` and `createIdentityLinker()`.
- **Step-up:** guards, `authorize()` and policies accept `amr`, `acr` and `maxAuthAgeSeconds`, and fail with `AUTH_STEP_UP_REQUIRED` (401).
- **Sessions and organisations:** `createSessionService()` and `createOrganizationService()`.
- **Audit:** the `AuditSink` contract and an `audit` option on the auth, profile and notification services.
- **Notifications:** `idempotencyKey` on `send()`/`schedule()`, channel preferences, digests, an in-app inbox and `skipPermanentFailures`.
- **Providers:** `createResendEmailAdapter()`, `createTwilioSmsAdapter()` and `createFcmPushAdapter()`. Provider errors carry `details.retryable` and `details.providerCode`.
- **Release:** a tag-triggered workflow that attaches the package to a GitHub release and publishes it to npm.

### Migrating from 0.2.x

1. Update the package. The `org:` role namespace is reserved for organisation roles: rename any global roles with that prefix and update references to them.
2. If you `switch` over delivery statuses or channels exhaustively, add `suppressed` and `inbox`. They appear only once you configure preferences or the inbox.
3. **More than one instance?** Move the in-memory stores to a shared record store, one at a time:

   | Replace | With | Code change |
   | --- | --- | --- |
   | `InMemoryTokenRevocationStore` | `SharedTokenRevocationStore` | Call `await store.refresh()` and `store.start()` at startup; rotate with `await rotateSharedTokenPair()`. |
   | `createLoginThrottle()` | `createSharedLoginThrottle()` | Capture `const attempt = await throttle.attempt(key)` instead of `assertAllowed()` + `recordFailure()`, then pass it to `await throttle.recordSuccess(key, attempt)` on success. A stale success leaves the entire newer count intact, including earlier attempts. Update all callers and instances together; older key-only success calls can erase newer failures. |
   | `InMemoryNotificationScheduler` | `RecordNotificationScheduler` | None. Drain the old queue first. |

   Revocations and lockouts held in memory are not copied over, so deploy with a restart and expect old revocations to be forgotten, as with any restart today.
4. **From HS256 to ES256:** add the new key to the keyring of every instance while the old one stays active, then switch `activeKeyId`, and remove the HS256 key after the refresh-token lifetime. Other services verify through the JWKS endpoint and no longer need the secret.

## 0.2.0

Baseline: JWT keyrings and refresh rotation, scrypt passwords, login throttling, RBAC policies, profiles, notifications with fallback, quiet hours, retries and dead letters, Redis cache, and HTTP adapters.
