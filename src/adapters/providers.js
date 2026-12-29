import { sign } from 'node:crypto';
import { createError } from '../shared/errors.js';
import { assertSecureUrl, fetchJson } from '../shared/fetch-json.js';
import { CHANNELS } from '../notifications/types.js';
import { HttpChannelAdapter } from './http-channel.js';

/**
 * Ready-made provider adapters: Resend (email), Twilio (SMS) and Firebase Cloud
 * Messaging (push). They read `to.email`, `to.phone` and `to.deviceToken`.
 */

/**
 * @typedef {{fetchImpl?: any, timeoutMs?: number, endpoint?: string}} ProviderAdapterOptions `endpoint` overrides the provider URL, for tests.
 */

function requireOptions(name, options) {
  for (const [key, value] of Object.entries(options)) {
    if (typeof value !== 'string' || value.length === 0) {
      throw createError('NOTIFICATION_ADAPTER_MISCONFIGURED', `${name} requires ${key}`, { status: 500 });
    }
  }
}

function requireAddress(message, channel, field) {
  const address = message.to?.[field];
  if (typeof address !== 'string' || address.length === 0) {
    throw createError('NOTIFICATION_ADDRESS_REQUIRED', `${channel} notifications need to.${field}`, { status: 400, details: { channel, retryable: false } });
  }
  return address;
}

function bearer(token) {
  return ['Bearer', token].join(' ');
}

/**
 * Email through Resend. An idempotency key given to `send()` is passed on, so
 * Resend also drops duplicates. Set `message.html` for an HTML part; it is sent
 * as given, so escape anything a user typed.
 * @param {ProviderAdapterOptions & {apiKey: string, from: string}} options
 */
export function createResendEmailAdapter({ apiKey, from, fetchImpl, timeoutMs = 10_000, endpoint = 'https://api.resend.com/emails' }) {
  requireOptions('createResendEmailAdapter()', { apiKey, from });
  return new HttpChannelAdapter({
    channel: CHANNELS.EMAIL,
    endpoint: assertSecureUrl(endpoint, 'endpoint'),
    fetchImpl,
    timeoutMs,
    headers: ({ idempotencyKey }) => ({ authorization: bearer(apiKey), ...(idempotencyKey ? { 'idempotency-key': idempotencyKey } : {}) }),
    transform: (message) => ({ from, to: [requireAddress(message, CHANNELS.EMAIL, 'email')], subject: message.subject ?? '', text: message.body, html: message.html }),
    describeError: (body) => ({ code: body?.name, retryable: body?.name === 'concurrent_idempotent_requests' ? true : undefined })
  });
}

/**
 * SMS through Twilio Programmable Messaging. Pass either `from` or
 * `messagingServiceSid`. Twilio has no idempotency keys: a request that timed
 * out may have been accepted, so a retry can send the message twice.
 * @param {ProviderAdapterOptions & {accountSid: string, authToken: string, from?: string, messagingServiceSid?: string}} options
 */
export function createTwilioSmsAdapter({ accountSid, authToken, from, messagingServiceSid, fetchImpl, timeoutMs = 10_000, endpoint }) {
  requireOptions('createTwilioSmsAdapter()', { accountSid, authToken, 'from or messagingServiceSid': from ?? messagingServiceSid });
  const sender = messagingServiceSid ? { MessagingServiceSid: messagingServiceSid } : { From: from };
  return new HttpChannelAdapter({
    channel: CHANNELS.SMS,
    endpoint: assertSecureUrl(endpoint ?? `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(accountSid)}/Messages.json`, 'endpoint'),
    fetchImpl,
    timeoutMs,
    encoding: 'form',
    headers: { authorization: `Basic ${Buffer.from(`${accountSid}:${authToken}`).toString('base64')}` },
    transform: (message) => ({ To: requireAddress(message, CHANNELS.SMS, 'phone'), Body: message.body, ...sender }),
    messageId: (body) => body?.sid,
    describeError: (body) => ({ code: body?.code === undefined ? undefined : String(body.code) })
  });
}

/**
 * Push through the Firebase Cloud Messaging HTTP v1 API. The provider code
 * `UNREGISTERED` means the device token should be deleted.
 * @param {ProviderAdapterOptions & {projectId: string, getAccessToken: () => string|Promise<string>}} options
 *   `getAccessToken` comes from `createGoogleAccessTokenProvider()` or your platform.
 */
export function createFcmPushAdapter({ projectId, getAccessToken, fetchImpl, timeoutMs = 10_000, endpoint }) {
  requireOptions('createFcmPushAdapter()', { projectId });
  if (typeof getAccessToken !== 'function') {
    throw createError('NOTIFICATION_ADAPTER_MISCONFIGURED', 'createFcmPushAdapter() requires getAccessToken', { status: 500 });
  }
  return new HttpChannelAdapter({
    channel: CHANNELS.PUSH,
    endpoint: assertSecureUrl(endpoint ?? `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/messages:send`, 'endpoint'),
    fetchImpl,
    timeoutMs,
    headers: async () => ({ authorization: bearer(await getAccessToken()) }),
    transform: (message) => ({
      message: {
        token: requireAddress(message, CHANNELS.PUSH, 'deviceToken'),
        notification: { title: message.subject, body: message.body },
        data: stringData(message.data)
      }
    }),
    messageId: (body) => body?.name,
    describeError: (body) => ({ code: body?.error?.details?.find?.(({ errorCode }) => errorCode)?.errorCode ?? body?.error?.status })
  });
}

/** FCM only accepts string values in `data`. */
function stringData(data) {
  return data && typeof data === 'object'
    ? Object.fromEntries(Object.entries(data).filter(([, value]) => value !== undefined).map(([key, value]) => [key, typeof value === 'string' ? value : JSON.stringify(value)]))
    : undefined;
}

/**
 * Exchanges a Google service-account key for access tokens and caches them
 * until shortly before they expire.
 * @param {{serviceAccount: {client_email: string, private_key: string, token_uri?: string}, scope?: string, fetchImpl?: any, now?: () => number}} options
 * @returns {() => Promise<string>}
 */
export function createGoogleAccessTokenProvider({ serviceAccount, scope = 'https://www.googleapis.com/auth/firebase.messaging', fetchImpl, now = () => Date.now() }) {
  const { client_email: email, private_key: privateKey, token_uri: tokenUri = 'https://oauth2.googleapis.com/token' } = serviceAccount ?? {};
  requireOptions('createGoogleAccessTokenProvider()', { client_email: email, private_key: privateKey });
  const url = assertSecureUrl(tokenUri, 'token_uri');
  let cached;
  let pending;

  async function request() {
    const issuedAt = Math.floor(now() / 1_000);
    const input = [{ alg: 'RS256', typ: 'JWT' }, { iss: email, scope, aud: url, iat: issuedAt, exp: issuedAt + 3_600 }]
      .map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.');
    const assertion = `${input}.${sign('sha256', Buffer.from(input), privateKey).toString('base64url')}`;
    const { ok, status, body } = await fetchJson(url, {
      fetchImpl,
      name: 'Google access token',
      init: { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }) }
    });
    if (!ok || typeof body?.access_token !== 'string') {
      throw createError('NOTIFICATION_PROVIDER_ERROR', 'Google refused the service account', { status: 502, details: { providerStatus: status, retryable: status >= 500 || status === 429 } });
    }
    cached = { token: body.access_token, expiresAt: now() + ((Number(body.expires_in) || 0) - 60) * 1_000 };
    return cached.token;
  }

  return async () => {
    if (cached && cached.expiresAt > now()) {
      return cached.token;
    }
    pending ??= request().finally(() => { pending = undefined; });
    return pending;
  };
}
