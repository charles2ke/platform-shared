// Type-level smoke test: compiled by `npm run check:types` against the
// generated declarations via the package's own `exports` map. Never executed.
import {
  createAccessPolicy,
  createAuthenticationClaims,
  createAuthGuard,
  createIdentityLinker,
  createJwksHandler,
  createJwtKeyring,
  createLoginThrottle,
  createOidcClient,
  createOneTimeTokenService,
  createOrganizationService,
  createPasskeyService,
  createRemoteJwks,
  createRoleRegistry,
  createSessionService,
  createSharedLoginThrottle,
  createTotpService,
  hashPassword,
  InMemoryTokenRevocationStore,
  issueTokenPair,
  JwtKeyring,
  ONE_TIME_TOKEN_PURPOSE,
  needsRehash,
  revokeSession,
  rotateSharedTokenPair,
  rotateTokenPair,
  SharedTokenRevocationStore,
  verifyPassword,
  verifyToken,
  type PasswordHashOptions
} from '@charles2ke/platform-shared/auth';
import { createFcmPushAdapter, createNotificationWorker, createResendEmailAdapter } from '@charles2ke/platform-shared/adapters';
import { CachedProfileStore, createRedisCache } from '@charles2ke/platform-shared/cache';
import {
  CHANNELS,
  createInbox,
  createNotificationDigest,
  createNotificationIdempotency,
  createNotificationPreferences,
  InboxChannelAdapter,
  InMemoryNotificationScheduler,
  MockChannelAdapter,
  NotificationService,
  RecordNotificationScheduler,
  isWithinQuietHours,
  quietHoursFromProfile
} from '@charles2ke/platform-shared/notifications';
import { InMemoryProfileStore, ProfileService } from '@charles2ke/platform-shared/profile';
import { MongoAccountStore, MongoProfileStore, MongoRecordStore } from '@charles2ke/platform-shared/storage';
import { AuditSink, PlatformError, type AuditEvent, type RecordStore } from '@charles2ke/platform-shared/shared';
import * as platform from '@charles2ke/platform-shared';

declare const secret: string;
declare const redisClient: { get(key: string): Promise<string | null>; set(...args: unknown[]): Promise<unknown>; del(key: string): Promise<number> };
declare const collection: any;

export async function smoke(): Promise<void> {
  // Auth
  const revocationStore = new InMemoryTokenRevocationStore();
  const roleRegistry = createRoleRegistry({ member: ['profile:read'], admin: { permissions: ['profile:write'], inherits: ['member'] } });
  const tokens = issueTokenPair({ subject: 'user-1', roles: ['member'], secret });
  const sessionId: string = tokens.sessionId;
  const payload = verifyToken(tokens.accessToken, { secret, expectedUse: 'access', revocationStore });
  revokeSession(payload, { revocationStore });
  rotateTokenPair(tokens.refreshToken, { secret, revocationStore });
  const guard = createAuthGuard({ secret, revocationStore, roleRegistry });
  const authorization = ['Bearer', tokens.accessToken].join(' ');
  guard({ headers: { authorization } }, { permissions: ['profile:read'] });

  const keyring: JwtKeyring = createJwtKeyring({ keys: [{ id: '2026-11', secret }, { id: '2026-05', secret }], activeKeyId: '2026-11' });
  const activeKeyId: string = keyring.activeKeyId;
  const keyIds: string[] = keyring.keyIds;
  const keyringPair = rotateTokenPair(issueTokenPair({ subject: 'user-1', keyring }).refreshToken, { keyring, revocationStore });
  verifyToken(keyringPair.accessToken, { keyring, expectedUse: 'access' });
  createAuthGuard({ keyring, revocationStore, roleRegistry });
  // @ts-expect-error pass either secret or keyring, not both
  verifyToken(keyringPair.accessToken, { secret, keyring });

  const passwordOptions: PasswordHashOptions = { cost: 2 ** 17, blockSize: 8, parallelization: 1 };
  const passwordHash: string = await hashPassword('correct horse battery staple', passwordOptions);
  const passwordMatches: boolean = await verifyPassword('correct horse battery staple', passwordHash, passwordOptions);
  await verifyPassword('guess', undefined);
  const rehash: boolean = needsRehash(passwordHash, passwordOptions);

  const throttle = createLoginThrottle({ maxAttempts: 5 });
  const state = throttle.recordFailure('account:user@example.com');
  const allowed: boolean = state.allowed;
  const retryAfterMs: number = throttle.check('ip:10.0.0.1').retryAfterMs;
  throttle.assertAllowed('ip:10.0.0.1');
  throttle.recordSuccess('ip:10.0.0.1');

  const accounts = new MongoAccountStore({ collection });
  await accounts.upsert({ id: 'acct-1', email: 'user@example.com' });
  await accounts.findByEmail('user@example.com');

  // Profiles
  const policy = createAccessPolicy({ 'profile.update': { permissions: ['profile:write'] } }, { roleRegistry });
  const profiles = new ProfileService({ store: new MongoProfileStore({ collection }), policy, roleRegistry });
  const principal = { id: 'admin-1', roles: ['admin'] };
  const profile = await profiles.create({ displayName: 'Charles' }, { principal });
  await profiles.softDelete(profile.id, { principal });
  await profiles.restore(profile.id, { principal, status: 'inactive' });
  const page = await profiles.search({ query: 'char', limit: 10, principal });
  const nextCursor: string | undefined = page.nextCursor;
  await profiles.search({ cursor: nextCursor, includeDeleted: true });

  // Cache
  const cache = createRedisCache({ client: redisClient, ttlSeconds: 300, ttlByPrefix: { 'profile:': 600 } });
  const ttl: number = cache.ttlFor('profile:1');
  new CachedProfileStore({ store: new InMemoryProfileStore(), cache });

  // Notifications
  const notifications = new NotificationService({
    adapters: { [CHANNELS.EMAIL]: new MockChannelAdapter({ channel: CHANNELS.EMAIL }) },
    scheduler: new InMemoryNotificationScheduler(),
    retryDelayMs: 1_000
  });
  const quietHours = quietHoursFromProfile(profile);
  const result = await notifications.send(
    { id: 'n-1', channels: ['push', 'email'], strategy: 'fallback', quietHours, body: 'Hi' },
    { principal, now: new Date() }
  );
  const deferred: boolean | undefined = result.deferred;
  await notifications.schedule({ id: 'n-2', channels: 'email', body: 'Later' }, '2026-06-01T03:00:00Z');
  isWithinQuietHours(new Date(), { start: '22:00', end: '07:00', timezone: 'UTC' });

  // Opt-in modules on one record store
  class ConsoleAudit extends AuditSink {
    record(event: AuditEvent): void { void event.action; }
  }
  const audit = new ConsoleAudit();
  const store: RecordStore = new MongoRecordStore({ collection, encryptionKey: secret });
  const shared = new SharedTokenRevocationStore({ store });
  const signing = createJwtKeyring({ keys: [{ id: 'es', privateKey: 'pem', algorithm: 'ES256' }, { id: 'peer', publicKey: { kty: 'EC' } }] });
  // @ts-expect-error only ES256 and RS256 are supported
  createJwtKeyring({ keys: [{ id: 'es', privateKey: 'pem', algorithm: 'none' }] });
  const jwksStatus: number = createJwksHandler(signing)().status;
  const remote: JwtKeyring = await createRemoteJwks({ url: 'https://id.example.com/jwks' }).keyringFor('token');
  const claims = createAuthenticationClaims({ methods: ['pwd', 'otp'] });
  const { refreshToken } = issueTokenPair({ subject: 'user-1', keyring: signing, claims });
  await rotateSharedTokenPair(refreshToken, { keyring: signing, revocationStore: shared });
  createAuthGuard({ keyring: remote, revocationStore: shared, audit })({ headers: {} }, { amr: ['mfa'], maxAuthAgeSeconds: 300 });
  const sharedThrottle = createSharedLoginThrottle({ store });
  const throttleAttempt = await sharedThrottle.attempt('account:a');
  await sharedThrottle.recordSuccess('account:a', throttleAttempt);
  const oneTimeTokens = createOneTimeTokenService({ store, audit });
  await oneTimeTokens.issue({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject: 'user-1' });
  const { recoveryCodes } = await createTotpService({ store, encryptionKey: secret, issuer: 'App' }).confirmEnrolment({ subject: 'user-1', code: '123456' });
  const passkeys = createPasskeyService({ store, rpId: 'example.com', rpName: 'App', origins: ['https://example.com'] });
  const userVerified: boolean = (await passkeys.finishAuthentication({ credential: {}, expectedChallenge: 'server-session-challenge' })).userVerified;
  const oidc = createOidcClient({ issuer: 'https://accounts.google.com', clientId: 'id', redirectUri: 'https://example.com/callback', store });
  const { identity } = await oidc.finish({ params: new URLSearchParams(), expectedState: undefined });
  await createIdentityLinker({ store, profiles }).resolve(identity);
  await createSessionService({ store, revocationStore: shared }).list('user-1');
  const organizations = createOrganizationService({ store, tokens: oneTimeTokens, roles: { owner: ['*'], member: ['doc:read'] } });
  await organizations.create({ name: 'Acme', owner: 'user-1' });

  const inbox = createInbox({ store });
  const service = new NotificationService({
    adapters: { inbox: new InboxChannelAdapter({ inbox }), email: createResendEmailAdapter({ apiKey: secret, from: 'a@example.com' }), push: createFcmPushAdapter({ projectId: 'p', getAccessToken: () => 'token' }) },
    scheduler: new RecordNotificationScheduler({ store }),
    idempotency: createNotificationIdempotency({ store }),
    preferences: createNotificationPreferences({ store }),
    essentialCategories: ['security'],
    audit
  });
  const replayed: boolean | undefined = (await service.send({ channel: CHANNELS.INBOX, to: { userId: 'user-1' }, body: 'Hi' }, { idempotencyKey: 'k' })).replayed;
  createNotificationWorker(service, { digest: createNotificationDigest({ store, service }) });
  void [jwksStatus, recoveryCodes, userVerified, replayed];

  // Shared and root namespace
  const error: PlatformError = new PlatformError({ code: 'X', message: 'x' });
  platform.auth.issueToken({ subject: 'user-1', secret });

  void [sessionId, allowed, retryAfterMs, ttl, deferred, error, activeKeyId, keyIds, passwordMatches, rehash];
}
