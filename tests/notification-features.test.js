import assert from 'node:assert/strict';
import test from 'node:test';
import { createNotificationWorker, replayDeadLetters } from '../src/adapters/index.js';
import {
  CHANNELS,
  createInbox,
  createNotificationDigest,
  createNotificationIdempotency,
  createNotificationPreferences,
  InboxChannelAdapter,
  InMemoryDeadLetterQueue,
  isChannelAllowed,
  MockChannelAdapter,
  notificationPreferencesFromProfile,
  NotificationService,
  RecordNotificationScheduler
} from '../src/notifications/index.js';
import { ProfileService } from '../src/profile/index.js';
import { createError, InMemoryAuditSink, InMemoryRecordStore } from '../src/shared/index.js';

const NOON = Date.parse('2026-01-01T12:00:00Z');
const NIGHT = { start: '22:00', end: '07:00', timezone: 'UTC' };
const to = { userId: 'u1', email: 'ada@example.com' };
const message = { id: 'n1', channel: CHANNELS.EMAIL, to, subject: 'Hi', body: 'Hello' };

function setup(options = {}) {
  const clock = { time: NOON };
  const now = () => clock.time;
  const store = new InMemoryRecordStore({ now });
  const adapters = { email: new MockChannelAdapter({ channel: 'email' }), push: new MockChannelAdapter({ channel: 'push' }) };
  const service = new NotificationService({ adapters, ...(typeof options === 'function' ? options({ store, now }) : options) });
  return { clock, now, store, adapters, service };
}

test('idempotent send delivers once and replays the first result', async () => {
  const { service, adapters, store, clock } = setup(({ store, now }) => ({ idempotency: createNotificationIdempotency({ store, now }) }));
  const first = await service.send(message, { idempotencyKey: 'k' });
  const { id, ...rest } = message;
  const again = await service.send({ ...rest, id }, { idempotencyKey: 'k' });
  assert.deepEqual([first.replayed, again.replayed, again.status, again.deliveries[0].providerMessageId], [undefined, true, 'sent', 'email-1']);
  assert.equal(adapters.email.deliveries.length, 1);
  assert.match(adapters.email.deliveries[0].message.idempotencyKey, /^[\w-]{43}$/);
  assert.doesNotMatch(JSON.stringify(await store.list({ prefix: 'idem:' })), /ada@|Hello/);

  await assert.rejects(service.send({ ...message, body: 'Other' }, { idempotencyKey: 'k' }), { code: 'NOTIFICATION_IDEMPOTENCY_CONFLICT', status: 409 });
  await assert.rejects(service.schedule(message, NOON, { idempotencyKey: 'k' }), { code: 'NOTIFICATION_IDEMPOTENCY_CONFLICT' });
  await service.send(message, { idempotencyKey: 'k', principal: { id: 'someone-else' } });
  assert.equal(adapters.email.deliveries.length, 2, 'keys belong to one principal');
  clock.time += 86_400_000;
  await service.send(message, { idempotencyKey: 'k' });
  assert.equal(adapters.email.deliveries.length, 3);
  await assert.rejects(service.send(message, { idempotencyKey: '' }), { code: 'NOTIFICATION_INVALID_IDEMPOTENCY_KEY' });
  await assert.rejects(setup().service.send(message, { idempotencyKey: 'k' }), { code: 'NOTIFICATION_IDEMPOTENCY_NOT_CONFIGURED' });
});

test('idempotency can use an explicit stable scope across principals', async () => {
  const { service, adapters } = setup(({ store, now }) => ({
    idempotency: createNotificationIdempotency({ store, now })
  }));
  const first = await service.send(message, {
    idempotencyKey: 'digest-stable',
    idempotencyScope: { shared: true, scope: 'digest:recipient-u1' },
    principal: { id: 'worker-a', roles: [], permissions: [] }
  });
  const replayed = await service.send(message, {
    idempotencyKey: 'digest-stable',
    idempotencyScope: { shared: true, scope: 'digest:recipient-u1' },
    principal: { id: 'worker-b', roles: [], permissions: [] }
  });
  assert.equal(first.replayed, undefined);
  assert.equal(replayed.replayed, true);
  assert.equal(adapters.email.deliveries.length, 1);
});

test('idempotency scopes keep principal and shared namespaces unambiguous', async () => {
  const { service, adapters } = setup(({ store, now }) => ({
    idempotency: createNotificationIdempotency({ store, now })
  }));
  const send = (options) => service.send(message, { idempotencyKey: 'same-key', ...options });
  const results = await Promise.all([
    send({ idempotencyScope: 'c', principal: { id: 'a:b' } }),
    send({ idempotencyScope: 'b:c', principal: { id: 'a' } }),
    send({ principal: { id: 'u1' } }),
    send({ idempotencyScope: { shared: true, scope: 'principal:u1:default' } }),
    send({ principal: { id: 'u2' } }),
    send({ idempotencyScope: 'default', principal: { id: 'u2' } })
  ]);
  assert.deepEqual(results.map(({ replayed }) => replayed), Array(6).fill(undefined));
  assert.equal(adapters.email.deliveries.length, 6);

  await assert.rejects(send({ idempotencyScope: { shared: true, scope: '' } }), { code: 'NOTIFICATION_INVALID_IDEMPOTENCY_SCOPE' });
  await assert.rejects(send({ idempotencyScope: { shared: false, scope: 'x' } }), { code: 'NOTIFICATION_INVALID_IDEMPOTENCY_SCOPE' });
});

test('parallel sends with one key deliver once; failures free the key', async () => {
  const { service, adapters, clock } = setup(({ store, now }) => ({ idempotency: createNotificationIdempotency({ store, now }) }));
  const results = await Promise.allSettled([1, 2, 3].map(() => service.send(message, { idempotencyKey: 'k' })));
  assert.equal(adapters.email.deliveries.length, 1);
  assert.deepEqual(results.filter(({ status }) => status === 'rejected').map(({ reason }) => reason.code), ['NOTIFICATION_IDEMPOTENCY_IN_PROGRESS', 'NOTIFICATION_IDEMPOTENCY_IN_PROGRESS']);

  adapters.email.fail = true;
  assert.equal((await service.send(message, { idempotencyKey: 'f' })).status, 'failed');
  adapters.email.fail = false;
  assert.equal((await service.send(message, { idempotencyKey: 'f' })).status, 'sent');

  const partial = { ...message, channel: undefined, channels: ['email', 'push'] };
  adapters.push.fail = true;
  assert.equal((await service.send(partial, { idempotencyKey: 'p' })).status, 'partial');
  adapters.push.fail = false;
  const sent = adapters.email.deliveries.length;
  assert.deepEqual([(await service.send(partial, { idempotencyKey: 'p' })).status, adapters.email.deliveries.length], ['partial', sent]);

  await assert.rejects(service.send({ ...message, channel: 'fax' }, { idempotencyKey: 'v' }), { code: 'NOTIFICATION_INVALID_CHANNEL' });
  await service.send(message, { idempotencyKey: 'v' });
  assert.equal(clock.time, NOON);
});

test('idempotent schedule queues once, even when the retry computes a new time', async () => {
  const { service } = setup(({ store, now }) => ({ idempotency: createNotificationIdempotency({ store, now }) }));
  const first = await service.schedule(message, NOON, { idempotencyKey: 'k' });
  const again = await service.schedule(message, NOON + 5, { idempotencyKey: 'k' });
  assert.deepEqual([again.scheduledFor, again.replayed, again.notification], [first.scheduledFor, true, message]);
  assert.equal((await service.listScheduled()).length, 1);
});

test('a send still succeeds when its idempotency record cannot be saved', async () => {
  const { service, store } = setup(({ store, now }) => ({ idempotency: createNotificationIdempotency({ store, now }) }));
  store.get = async () => { throw new Error('down'); };
  assert.equal((await service.send(message, { idempotencyKey: 'k' })).status, 'sent');
});

test('preferences suppress channels and categories, including scheduled deliveries', async () => {
  const { service, adapters, store } = setup(({ store }) => ({ preferences: createNotificationPreferences({ store }), essentialCategories: ['security'] }));
  const preferences = createNotificationPreferences({ store });
  const both = { ...message, channel: undefined, channels: ['push', 'email'] };
  await preferences.set('u1', { channels: { push: false }, categories: { marketing: false, social: { email: false } } });

  const partly = await service.send(both);
  assert.deepEqual([partly.status, partly.suppressedChannels, partly.deliveries.map(({ channel }) => channel)], ['sent', ['push'], ['email']]);
  assert.equal((await service.send({ ...both, strategy: 'fallback' })).deliveries[0].channel, 'email');
  assert.deepEqual((await service.send({ ...message, category: 'marketing' })).status, 'suppressed');
  assert.equal((await service.send({ ...both, category: 'social' })).status, 'suppressed');

  await service.schedule(message, NOON);
  await preferences.set('u1', { optOutAll: true });
  const summary = await service.dispatchScheduled({ now: NOON });
  assert.deepEqual([summary.status, summary.retried, summary.deadLettered], ['suppressed', 0, 0], 'an opt-out after scheduling counts');
  assert.equal((await service.send({ ...message, category: 'security' })).status, 'sent');
  assert.equal(adapters.push.deliveries.length, 0);
  await assert.rejects(service.send({ ...message, to: { email: 'x@example.com' } }), { code: 'NOTIFICATION_RECIPIENT_REQUIRED' });
});

test('preference lookups fail closed and quiet hours come from preferences', async () => {
  const { service, adapters } = setup({ preferences: { get: () => { throw new Error('down'); } } });
  await assert.rejects(service.send(message), /down/);
  assert.equal(adapters.email.deliveries.length, 0);

  const profile = { timezone: 'UTC', preferences: { quietHours: { start: '22:00', end: '07:00' }, notifications: { channels: { sms: false } } } };
  const quiet = setup({ preferences: { get: () => notificationPreferencesFromProfile(profile) } }).service;
  const now = new Date('2026-01-01T23:00:00Z');
  assert.equal((await quiet.send(message, { now })).scheduledFor, '2026-01-02T07:00:00.000Z');
  assert.equal((await quiet.send({ ...message, bypassQuietHours: true }, { now })).status, 'sent');
  assert.equal((await quiet.send({ ...message, channel: 'sms' }, { now: NOON })).status, 'suppressed');
  assert.equal(isChannelAllowed({ channels: { email: /** @type {any} */ ('false') } }, { channel: 'email' }), false);
  assert.equal(isChannelAllowed({}, { channel: 'email', category: 'constructor' }), true);

  const preferences = createNotificationPreferences({ store: new InMemoryRecordStore() });
  for (const bad of [null, [], { optOutAll: 'no' }, { channels: { fax: true } }, { channels: { email: 'no' } }, { categories: { a: 1 } }]) {
    await assert.rejects(preferences.set('u1', /** @type {any} */ (bad)), { code: 'NOTIFICATION_INVALID_PREFERENCES' });
  }
});

test('inbox stores items per user with unread count and paging', async () => {
  const { store, now, clock } = setup();
  const inbox = createInbox({ store, now });
  const service = new NotificationService({ adapters: { inbox: new InboxChannelAdapter({ inbox }) } });
  for (const id of ['a', 'b', 'c', 'd']) {
    assert.equal((await service.send({ id, channel: CHANNELS.INBOX, to, subject: '{{ who }}', body: id, variables: { who: 'Ada' }, data: { id } })).status, 'sent');
    clock.time += id === 'b' ? 0 : 1;
  }
  assert.equal(await inbox.markRead('u1', 'b'), true);
  assert.equal(await inbox.markRead('u1', 'b'), true);
  assert.equal(await inbox.markRead('u2', 'a'), false, 'items of another user do not exist');
  assert.equal(await inbox.unreadCount('u1'), 3);

  const seen = [];
  let cursor;
  do {
    const page = await inbox.list('u1', { limit: 1, cursor });
    seen.push(...page.items.map(({ id }) => id));
    cursor = page.nextCursor;
  } while (cursor);
  assert.deepEqual([seen[0], seen[3], [...seen].sort()], ['d', 'a', ['a', 'b', 'c', 'd']]);
  assert.deepEqual((await inbox.list('u1', { unreadOnly: true })).items.map(({ id }) => id), ['d', 'c', 'a']);
  assert.equal((await inbox.list('u1')).items[0].title, 'Ada');
  assert.deepEqual((await inbox.list('u2')).items, []);

  await inbox.add('u1', { id: 'b', title: 'Ada', body: 'b', data: { id: 'b' } });
  assert.equal(await inbox.unreadCount('u1'), 3, 'a delivery retry does not mark an item unread');
  await inbox.add('u1', { id: 'b', body: 'changed' });
  assert.equal(await inbox.unreadCount('u1'), 4);
  assert.equal(await inbox.markAllRead('u1'), 4);
  assert.equal(await inbox.markUnread('u1', 'a'), true);
  assert.equal(await inbox.unreadCount('u1'), 1);
  assert.equal(await inbox.remove('u1', 'a'), true);
  await assert.rejects(inbox.list('u1', { cursor: 'nope' }), { code: 'INBOX_INVALID_CURSOR' });
  await assert.rejects(inbox.list('u1', { limit: 1_000 }), { code: 'INBOX_INVALID_LIMIT' });
  assert.equal((await service.send({ channel: 'inbox', body: 'x' })).status, 'failed');
  clock.time += 90 * 86_400_000;
  assert.deepEqual((await inbox.list('u1')).items, []);
});

test('inbox pages query only the requested window from each read state', async () => {
  const { store, now } = setup();
  const inbox = createInbox({ store, now });
  const queries = [];
  const listRecords = store.list.bind(store);
  store.list = async (query) => {
    queries.push(query);
    return listRecords({ ...query, limit: 1 });
  };
  for (let index = 0; index < 12; index += 1) {
    await inbox.add('u1', { id: `item-${index}`, body: 'body' });
  }
  await inbox.markRead('u1', 'item-0');
  queries.length = 0;

  const page = await inbox.list('u1', { limit: 2 });
  assert.equal(page.items.length, 2);
  assert.ok(page.nextCursor);
  assert.equal(queries.length, 5, 'read one extra empty page to establish the smaller group is exhausted');
  assert.ok(queries.every(({ limit }) => limit === 3));
});

test('digest combines a window, then follows quiet hours, preferences and policy', async () => {
  const { store, now, clock, service, adapters } = setup(({ store }) => ({ preferences: createNotificationPreferences({ store }) }));
  const preferences = createNotificationPreferences({ store });
  const digest = createNotificationDigest({ store, service, now, maxItems: 2 });
  await Promise.all(['one {{ x }}', 'two', 'three'].map((body, index) => digest.add({ ...message, id: `n${index}`, subject: 'S', body, variables: { x: '{{ y }}' } })));
  await digest.add({ ...message, to: { ...to, userId: 'u2' }, body: 'other user' });
  assert.deepEqual(await digest.flush(), { flushed: 0, failed: [] }, 'the window is still open');

  clock.time += 3_600_000;
  assert.equal((await digest.flush()).flushed, 2);
  assert.equal((await digest.flush()).flushed, 0);
  await service.dispatchScheduled({ now: clock.time });
  const bodies = adapters.email.deliveries.map(({ message: { subject, body, to: { userId } } }) => [userId, subject, body.split('\n').length, body]);
  const [mine, other] = bodies[0][0] === 'u1' ? bodies : [...bodies].reverse();
  assert.deepEqual(mine.slice(0, 3), ['u1', '3 new notifications', 3]);
  assert.match(mine[3], /and 1 more$/);
  assert.deepEqual(other, ['u2', 'Hi', 1, 'other user']);

  await preferences.set('u1', { quietHours: NIGHT });
  clock.time = Date.parse('2026-01-01T22:30:00Z');
  await digest.add(message);
  clock.time += 3_600_000;
  await digest.flush();
  assert.equal((await service.listScheduled())[0].scheduledFor, '2026-01-02T07:00:00.000Z');
  await preferences.set('u1', { categories: { likes: false } });
  await digest.add({ ...message, category: 'likes' });
  clock.time = Date.parse('2026-01-02T08:00:00Z');
  await digest.flush();
  const { results } = await service.dispatchScheduled({ now: clock.time });
  assert.deepEqual(results.map(({ delivery }) => delivery.status).sort(), ['sent', 'suppressed']);
  await assert.rejects(digest.add({ ...message, to: {} }), { code: 'NOTIFICATION_RECIPIENT_REQUIRED' });
});

test('digest buckets preserve channel order and quiet-hours semantics', async () => {
  const { store, now, clock, service } = setup();
  const digest = createNotificationDigest({ store, service, now });
  const quietHours = NIGHT;
  await digest.add({ ...message, channel: undefined, channels: [CHANNELS.EMAIL, CHANNELS.PUSH], strategy: 'fallback', quietHours });
  await digest.add({ ...message, channel: undefined, channels: [CHANNELS.PUSH, CHANNELS.EMAIL], strategy: 'fallback', quietHours, bypassQuietHours: true });
  clock.time += 3_600_000;
  assert.equal((await digest.flush()).flushed, 2);
  const pending = await service.listScheduled();
  assert.equal(pending.length, 2);
  assert.deepEqual(pending.map(({ notification }) => [notification.channels, notification.bypassQuietHours === true]),
    [[[CHANNELS.EMAIL, CHANNELS.PUSH], false], [[CHANNELS.PUSH, CHANNELS.EMAIL], true]]);
});

test('digest enforces the schedule policy on add and flush', async () => {
  const { store, now, service } = setup({ policy: { 'notification.schedule': { permissions: ['notify'] } } });
  const digest = createNotificationDigest({ store, service, now });
  await assert.rejects(digest.add(message, { principal: { id: 'u', roles: [], permissions: [] } }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(digest.flush());
  await digest.add(message, { principal: { id: 'u', roles: [], permissions: ['notify'] } });
});

test('a failed or interrupted digest is retried without being scheduled twice', async () => {
  const { store, now, clock, service } = setup(({ store, now }) => ({ idempotency: createNotificationIdempotency({ store, now }) }));
  let broken = true;
  const digest = createNotificationDigest({ store, service, now, render: () => { if (broken) { throw new Error('bad template'); } return { body: String(Math.random()) }; } });
  await digest.add(message);
  clock.time += 3_600_000;
  const { failed } = await digest.flush();
  assert.equal(failed[0].error.message, 'bad template');
  broken = false;
  clock.time += 60_000;
  const replace = store.replace;
  store.replace = async (key, value, options) => {
    if (options.group === undefined && key.startsWith('digest:')) { throw new Error('crash'); }
    return replace.call(store, key, value, options);
  };
  await digest.flush();
  store.replace = replace;
  clock.time += 60_000;
  assert.equal((await digest.flush()).flushed, 1);
  assert.equal((await service.listScheduled()).length, 1);
});

test('digest keeps its render while an idempotency claim is incomplete', async () => {
  let releaseFirst;
  let signalFirst;
  const firstStarted = new Promise((resolve) => { signalFirst = resolve; });
  const firstBlocked = new Promise((resolve) => { releaseFirst = resolve; });
  const enqueued = [];
  const attempts = [];
  const scheduler = {
    async enqueue(notification) {
      attempts.push(notification);
      if (attempts.length === 1) {
        signalFirst();
        await firstBlocked;
        throw new Error('worker interrupted before enqueue');
      }
      enqueued.push(notification);
    }
  };
  const { store, now, clock, service } = setup(({ store, now }) => ({
    scheduler,
    idempotency: createNotificationIdempotency({ store, now })
  }));
  let renders = 0;
  const digest = createNotificationDigest({ store, service, now, render: () => ({ body: `render ${++renders}` }) });
  const { digestId } = await digest.add(message);
  const key = `digest:${digestId}`;
  clock.time += 3_600_000;
  const first = digest.flush();
  await firstStarted;

  clock.time += 60_000;
  const pending = await digest.flush();
  assert.equal(pending.flushed, 0);
  assert.equal(pending.failed[0].error.code, 'NOTIFICATION_IDEMPOTENCY_IN_PROGRESS');
  assert.equal(enqueued.length, 0);
  const stored = await store.get(key);
  assert.equal(stored.group, 'digest');
  assert.equal(stored.value.renderedNotification.body, 'render 1');
  assert.equal(renders, 1);

  clock.time += 300_000;
  assert.deepEqual(await digest.flush(), { flushed: 1, failed: [] });
  assert.equal(enqueued.length, 1);
  assert.deepEqual(attempts[1], attempts[0]);
  assert.equal(renders, 1);
  assert.equal((await store.get(key)).group, undefined);
  releaseFirst();
  assert.equal((await first).failed[0].error.message, 'worker interrupted before enqueue');
});

test('an item added while its window is being sent goes into the next one', async () => {
  const { store, now, clock, service, adapters } = setup(({ store, now }) => ({ idempotency: createNotificationIdempotency({ store, now }) }));
  const digest = createNotificationDigest({ store, service, now });
  await digest.add({ ...message, body: 'first', html: '<p>first</p>' });
  const get = store.get;
  store.get = async (key) => {
    store.get = get;
    clock.time += 3_600_000;
    await digest.flush();
    return store.get(key);
  };
  await digest.add({ ...message, body: 'late' });
  clock.time += 3_600_000;
  assert.equal((await digest.flush()).flushed, 1);
  await service.dispatchScheduled({ now: clock.time });
  assert.deepEqual(adapters.email.deliveries.map(({ message: { body, html } }) => [body, html]), [['first', '<p>first</p>'], ['late', undefined]]);

  await digest.add({ ...message, html: '<p>a</p>' });
  await digest.add({ ...message, html: '<p>b</p>' });
  clock.time += 3_600_000;
  await digest.flush();
  await service.dispatchScheduled({ now: clock.time });
  assert.equal(adapters.email.deliveries.at(-1).message.html, undefined, 'a combined digest never shows only one item');
});

test('cancelling during a failing delivery stops the retry', async () => {
  const { store } = setup();
  const service = new NotificationService({
    adapters: { email: { send: async () => { await service.cancelScheduled('n1'); throw new Error('down'); } } },
    scheduler: new RecordNotificationScheduler({ store })
  });
  await service.schedule(message, NOON);
  const { retried, deadLettered, pending } = await service.dispatchScheduled({ now: NOON });
  assert.deepEqual([retried, deadLettered, pending], [0, 0, 0]);
});

test('digest failures reach retries and the dead-letter store through the worker', async () => {
  const deadLetterStore = new InMemoryDeadLetterQueue();
  const { store, now, clock, service, adapters } = setup({ deadLetterStore, maxScheduleAttempts: 1 });
  const digest = createNotificationDigest({ store, service, now });
  const worker = createNotificationWorker(service, { digest });
  await digest.add(message);
  adapters.email.fail = true;
  clock.time += 3_600_000;
  assert.equal((await worker.runOnce(new Date(clock.time))).deadLettered, 1);
  adapters.email.fail = false;
  await replayDeadLetters({ service, store: deadLetterStore, when: clock.time });
  assert.equal((await worker.runOnce(new Date(clock.time))).status, 'sent');

  const errors = [];
  const other = createNotificationWorker(service, { digest: { flush: async () => { throw new Error('down'); } }, logger: { error: (text) => errors.push(text) } });
  assert.equal((await other.runOnce(new Date(clock.time))).processed, 0);
  assert.deepEqual(errors, ['Notification digest flush failed']);
});

test('record scheduler leases entries so several workers deliver each once', async () => {
  const { store, clock, adapters } = setup();
  const services = [1, 2].map(() => new NotificationService({ adapters, scheduler: new RecordNotificationScheduler({ store, leaseMs: 60_000 }) }));
  for (let index = 0; index < 6; index += 1) {
    await services[0].schedule({ ...message, id: `n${index}` }, NOON + index);
  }
  assert.equal(await services[0].cancelScheduled('n5').then(({ cancelled }) => cancelled), 1);
  clock.time += 10;
  const summaries = await Promise.all(services.map((service) => service.dispatchScheduled({ now: clock.time })));
  assert.equal(summaries[0].processed + summaries[1].processed, 5);
  assert.equal(new Set(adapters.email.deliveries.map(({ message: { id } }) => id)).size, 5);
  assert.equal(adapters.email.deliveries.length, 5);
  assert.deepEqual(await services[0].listScheduled(), []);
});

test('entries of a crashed worker come back after the lease, retries keep attempts', async () => {
  const { store, adapters } = setup();
  const scheduler = new RecordNotificationScheduler({ store, leaseMs: 60_000 });
  const service = new NotificationService({ adapters, scheduler, retryDelayMs: 1_000 });
  await service.schedule(message, NOON);
  const [entry] = await scheduler.dequeueDue(NOON);
  assert.deepEqual(await scheduler.dequeueDue(NOON + 59_999), []);
  adapters.email.fail = true;
  assert.equal((await service.dispatchScheduled({ now: NOON + 60_000 })).retried, 1);
  assert.equal(await scheduler.acknowledge(entry.leaseId), false, 'the lost lease cannot remove the retry');
  assert.deepEqual((await service.listScheduled()).map(({ attempts, scheduledFor }) => [attempts, scheduledFor]), [[1, new Date(NOON + 61_000).toISOString()]]);
  assert.throws(() => new RecordNotificationScheduler({ store, leaseMs: 1 }), { code: 'NOTIFICATION_INVALID_SCHEDULER_CONFIG' });
});

test('permanent failures skip retries only when asked to', async () => {
  const failing = (retryable) => ({ send: async () => { throw createError('X', 'x', { details: { retryable } }); } });
  const run = async (options) => {
    const deadLetterStore = new InMemoryDeadLetterQueue();
    const service = new NotificationService({ adapters: { email: failing(false), push: failing(true) }, deadLetterStore, ...options });
    await service.schedule({ ...message, channel: undefined, channels: ['email', 'push'] }, NOON);
    const { results: [result] } = await service.dispatchScheduled({ now: NOON });
    return { result, dead: await deadLetterStore.list(), queued: (await service.listScheduled()).map(({ notification }) => notification.channels) };
  };
  const standard = await run({});
  assert.deepEqual([standard.dead.length, standard.queued], [0, [['email', 'push']]]);
  const strict = await run({ skipPermanentFailures: true });
  assert.deepEqual([strict.dead[0].reason, strict.dead[0].notification.channels, strict.result.deadLettered], ['permanent-failure', ['email'], true]);
  assert.deepEqual(strict.queued, [['push']]);
});

test('a failed dead-letter handoff during exception retry retains the entry and continues the batch', async (t) => {
  for (const unsupported of [false, true]) {
    await t.test(unsupported ? 'scheduler cannot requeue' : 'retry limit reached', async () => {
      const { store, adapters } = setup();
      const scheduler = new RecordNotificationScheduler({ store, leaseMs: 1_000 });
      if (unsupported) {
        scheduler.requeue = undefined;
      }
      let failedPreferences = false;
      let failedHandoff = true;
      const records = [];
      const service = new NotificationService({
        scheduler,
        adapters,
        maxScheduleAttempts: unsupported ? 3 : 1,
        retryDelayMs: 1_000,
        preferences: { get: async (id) => {
          if (failedPreferences && id === 'bad') {
            throw new Error('preferences unavailable');
          }
          return undefined;
        } },
        deadLetterStore: { add: async (record) => {
          if (failedHandoff) {
            throw createError('BACKEND_DOWN', 'dead-letter backend unavailable');
          }
          records.push(record);
        } }
      });
      await service.schedule({ ...message, id: 'bad', to: { userId: 'bad' } }, NOON);
      await service.schedule({ ...message, id: 'good', to: { userId: 'good' } }, NOON + 1);
      failedPreferences = true;
      const result = await service.dispatchScheduled({ now: NOON + 1 });
      assert.equal(result.processed, 2);
      assert.equal(result.deadLettered, 0);
      assert.equal(result.results[0].delivery.status, 'failed');
      assert.equal(result.results[1].delivery.status, 'sent');
      assert.deepEqual((await scheduler.list()).map(({ notification }) => notification.id), ['bad']);
      assert.equal((await scheduler.dequeueDue(NOON + 1_000)).length, 0);

      failedHandoff = false;
      const recovered = await service.dispatchScheduled({ now: NOON + 1_001 });
      assert.equal(recovered.deadLettered, 1);
      assert.equal(records[0].notification.id, 'bad');
      assert.equal(records[0].reason, unsupported ? 'scheduler-requeue-unsupported' : 'retry-limit-reached');
      assert.equal(await scheduler.countPending(), 0);
    });
  }
});

test('a failed dead-letter handoff retains an in-memory scheduled entry', async () => {
  const { adapters } = setup();
  let failedHandoff = true;
  const records = [];
  const service = new NotificationService({
    adapters,
    maxScheduleAttempts: 1,
    deadLetterStore: { add: async (record) => {
      if (failedHandoff) {
        throw new Error('dead-letter backend unavailable');
      }
      records.push(record);
    } }
  });
  adapters.email.fail = true;
  await service.schedule(message, NOON);
  const result = await service.dispatchScheduled({ now: NOON });
  assert.equal(result.deadLettered, 0);
  assert.equal(result.pending, 1);
  assert.deepEqual((await service.listScheduled()).map(({ notification, attempts }) => [notification.id, attempts]), [['n1', 0]]);
  failedHandoff = false;
  assert.equal((await service.dispatchScheduled({ now: NOON })).processed, 0);
  assert.equal((await service.dispatchScheduled({ now: NOON + 60_000 })).deadLettered, 1);
  assert.equal(records[0].notification.id, 'n1');
  assert.equal((await service.listScheduled()).length, 0);
});

test('replaying exhausted permanent and transient failures targets each channel once', async () => {
  const failing = (retryable) => ({ send: async () => { throw createError('X', 'x', { details: { retryable } }); } });
  const deadLetterStore = new InMemoryDeadLetterQueue();
  const service = new NotificationService({
    adapters: { email: failing(false), push: failing(true) },
    deadLetterStore,
    skipPermanentFailures: true,
    maxScheduleAttempts: 1
  });
  await service.schedule({ ...message, channel: undefined, channels: ['email', 'push'] }, NOON);
  await service.dispatchScheduled({ now: NOON });
  const records = await deadLetterStore.list();
  assert.deepEqual(records.map(({ reason, channels, notification }) => [reason, channels, notification.channels]), [
    ['permanent-failure', ['email'], ['email']],
    ['retry-limit-reached', ['push'], ['push']]
  ]);

  const email = new MockChannelAdapter({ channel: 'email' });
  const push = new MockChannelAdapter({ channel: 'push' });
  const replayService = new NotificationService({ adapters: { email, push } });
  assert.equal((await replayDeadLetters({ service: replayService, store: deadLetterStore, when: NOON })).replayed, 2);
  await replayService.dispatchScheduled({ now: NOON });
  assert.deepEqual([email.deliveries.length, push.deliveries.length], [1, 1]);
});

test('services audit who did what without personal data', async () => {
  const audit = new InMemoryAuditSink();
  const principal = { id: 'admin', roles: [], permissions: ['p'] };
  const { service, adapters } = setup({ audit, policy: { 'notification.send': { permissions: ['p'] } } });
  await service.send(message, { principal });
  await assert.rejects(service.send(message, { principal: { id: 'eve', roles: [], permissions: [] } }));
  adapters.email.fail = true;
  await service.send(message, { principal });
  const profiles = new ProfileService({ audit, policy: { 'profile.get': { permissions: ['none'] } } });
  const { id } = await profiles.create({ displayName: 'Ada', contact: { email: 'ada@example.com' } }, { principal });
  await profiles.update(id, { displayName: 'Countess' }, { principal });
  await assert.rejects(profiles.get(id, { principal }));

  assert.deepEqual(audit.events.map(({ action, actor, target, outcome }) => [action, actor, target, outcome]), [
    ['notification.send', 'admin', 'n1', 'success'],
    ['notification.send', 'eve', 'n1', 'denied'],
    ['notification.send', 'admin', 'n1', 'failure'],
    ['profile.create', 'admin', id, 'success'],
    ['profile.update', 'admin', id, 'success'],
    ['profile.get', 'admin', id, 'denied']
  ]);
  assert.deepEqual(audit.events[4].details, { fields: ['displayName'] });
  assert.doesNotMatch(JSON.stringify(audit.events), /ada@|Countess|Hello/);
});
