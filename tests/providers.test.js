import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import test from 'node:test';
import {
  createFcmPushAdapter,
  createGoogleAccessTokenProvider,
  createResendEmailAdapter,
  createTwilioSmsAdapter
} from '../src/adapters/index.js';

const message = { subject: 'Hi', body: 'Hello', to: { email: 'a@example.com', phone: '+15555550100', deviceToken: 'device' } };
function bearer(token) {
  return ['Bearer', token].join(' ');
}

function provider(status, body) {
  const calls = [];
  return { calls, fetchImpl: async (url, init) => { calls.push({ url, ...init }); return Response.json(body, { status }); } };
}

test('Resend adapter sends email and forwards the idempotency key', async () => {
  const { calls, fetchImpl } = provider(200, { id: 'r1' });
  const adapter = createResendEmailAdapter({ apiKey: 'key', from: 'App <app@example.com>', fetchImpl });
  assert.equal((await adapter.send({ ...message, idempotencyKey: 'idem' })).providerMessageId, 'r1');
  assert.equal(calls[0].url, 'https://api.resend.com/emails');
  assert.equal(calls[0].headers.authorization, bearer('key'));
  assert.equal(calls[0].headers['idempotency-key'], 'idem');
  assert.deepEqual(JSON.parse(calls[0].body), { from: 'App <app@example.com>', to: ['a@example.com'], subject: 'Hi', text: 'Hello' });
  await assert.rejects(adapter.send({ body: 'x', to: {} }), { code: 'NOTIFICATION_ADDRESS_REQUIRED' });
});

test('Twilio adapter sends a form-encoded SMS', async () => {
  const { calls, fetchImpl } = provider(201, { sid: 'SM1' });
  const adapter = createTwilioSmsAdapter({ accountSid: 'AC1', authToken: 'token', from: '+15555550101', fetchImpl });
  assert.equal((await adapter.send(message)).providerMessageId, 'SM1');
  assert.equal(calls[0].url, 'https://api.twilio.com/2010-04-01/Accounts/AC1/Messages.json');
  assert.equal(calls[0].headers['content-type'], 'application/x-www-form-urlencoded');
  assert.deepEqual(Object.fromEntries(new URLSearchParams(calls[0].body)), { To: '+15555550100', Body: 'Hello', From: '+15555550101' });
  assert.throws(() => createTwilioSmsAdapter({ accountSid: 'AC1', authToken: 'token' }), { code: 'NOTIFICATION_ADAPTER_MISCONFIGURED' });
});

test('FCM adapter sends a push with a cached service-account token', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
  let time = 0;
  const google = provider(200, { access_token: 'ya29', expires_in: 3_600 });
  const getAccessToken = createGoogleAccessTokenProvider({ serviceAccount: { client_email: 'sa@p.test', private_key: privateKey }, fetchImpl: google.fetchImpl, now: () => time });
  const fcm = provider(200, { name: 'projects/p/messages/1' });
  const adapter = createFcmPushAdapter({ projectId: 'p', getAccessToken, fetchImpl: fcm.fetchImpl });

  await Promise.all([adapter.send(message), adapter.send({ ...message, data: { count: 2, tag: 'x' } })]);
  assert.equal(google.calls.length, 1);
  assert.equal(fcm.calls[0].headers.authorization, bearer('ya29'));
  assert.deepEqual(JSON.parse(fcm.calls[1].body).message, { token: 'device', notification: { title: 'Hi', body: 'Hello' }, data: { count: '2', tag: 'x' } });
  const [header, claims, signature] = google.calls[0].body.get('assertion').split('.');
  assert.equal(verify('sha256', Buffer.from(`${header}.${claims}`), publicKey, Buffer.from(signature, 'base64url')), true);
  assert.equal(JSON.parse(Buffer.from(claims, 'base64url').toString()).aud, 'https://oauth2.googleapis.com/token');
  time = 3_600_000;
  await getAccessToken();
  assert.equal(google.calls.length, 2);
});

test('provider failures say whether a retry can help', async () => {
  const send = async (create, status, body) => create(provider(status, body).fetchImpl).send(message).then(() => assert.fail('should reject'), ({ details }) => [details.providerCode, details.retryable]);
  const resend = (fetchImpl) => createResendEmailAdapter({ apiKey: 'k', from: 'f', fetchImpl });
  const twilio = (fetchImpl) => createTwilioSmsAdapter({ accountSid: 'a', authToken: 't', from: 'f', fetchImpl });
  const fcm = (fetchImpl) => createFcmPushAdapter({ projectId: 'p', getAccessToken: () => 't', fetchImpl });
  assert.deepEqual(await send(resend, 422, { name: 'validation_error' }), ['validation_error', false]);
  assert.deepEqual(await send(resend, 429, { name: 'rate_limit_exceeded' }), ['rate_limit_exceeded', true]);
  assert.deepEqual(await send(resend, 409, { name: 'concurrent_idempotent_requests' }), ['concurrent_idempotent_requests', true]);
  assert.deepEqual(await send(twilio, 400, { code: 21211 }), ['21211', false]);
  assert.deepEqual(await send(fcm, 404, { error: { status: 'NOT_FOUND', details: [{ errorCode: 'UNREGISTERED' }] } }), ['UNREGISTERED', false]);
  assert.deepEqual(await send(fcm, 503, { error: { status: 'UNAVAILABLE' } }), ['UNAVAILABLE', true]);
  await assert.rejects(resend(async () => { throw new Error('timeout'); }).send(message), ({ code, details }) => code === 'NOTIFICATION_PROVIDER_UNREACHABLE' && details.retryable === true);
});
