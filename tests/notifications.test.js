import assert from 'node:assert/strict';
import test from 'node:test';
import { CHANNELS, ChannelAdapter, DeadLetterStore, InMemoryDeadLetterQueue, DELIVERY_STATUS, InMemoryNotificationScheduler, MockChannelAdapter, NotificationScheduler, NotificationService, renderTemplate } from '../src/notifications/index.js';
import { createError } from '../src/shared/errors.js';

test('renders notification template variables', () => {
  assert.equal(renderTemplate('Hello {{ user.name }}', { user: { name: 'Charles' } }), 'Hello Charles');
});

test('routes notifications to channel adapters', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH });
  const service = new NotificationService({ adapters: { email, push } });

  const result = await service.send({
    id: 'notification-1',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH],
    to: { email: 'user@example.com', userId: 'user-1' },
    subject: 'Welcome {{name}}',
    body: 'Hi {{name}}',
    variables: { name: 'Charles' }
  });

  assert.equal(result.status, DELIVERY_STATUS.SENT);
  assert.equal(email.deliveries[0].message.subject, 'Welcome Charles');
  assert.equal(push.deliveries.length, 1);
});

test('accepts a string channel and rejects invalid channel input', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const service = new NotificationService({ adapters: { email } });

  const result = await service.send({ id: 'notification-string-channel', channels: CHANNELS.EMAIL, body: 'Hello' });

  assert.equal(result.status, DELIVERY_STATUS.SENT);
  await assert.rejects(
    () => service.send({ id: 'notification-invalid-channels', channels: {} }),
    (error) => error.code === 'NOTIFICATION_INVALID_CHANNELS' && error.status === 400
  );
});

test('returns partial failure details without hiding successful deliveries', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const sms = new MockChannelAdapter({ channel: CHANNELS.SMS, fail: true });
  const service = new NotificationService({ adapters: { email, sms } });

  const result = await service.send({
    id: 'notification-2',
    channels: [CHANNELS.EMAIL, CHANNELS.SMS],
    to: { email: 'user@example.com', phone: '+15555555555' },
    body: 'Account update'
  });

  assert.equal(result.status, DELIVERY_STATUS.PARTIAL);
  assert.equal(result.deliveries.find((delivery) => delivery.channel === CHANNELS.EMAIL).status, DELIVERY_STATUS.SENT);
  assert.equal(result.deliveries.find((delivery) => delivery.channel === CHANNELS.SMS).error.code, 'NOTIFICATION_DELIVERY_FAILED');
});

test('returns placeholder schedule status for future delivery integration', async () => {
  const service = new NotificationService();
  const scheduled = await service.schedule({ id: 'notification-3', body: 'Later' }, new Date('2026-01-01T00:00:00Z'));

  assert.equal(scheduled.notificationId, 'notification-3');
  assert.equal(scheduled.status, DELIVERY_STATUS.PENDING);
  assert.equal(scheduled.scheduledFor, '2026-01-01T00:00:00.000Z');
  assert.equal(scheduled.notification.body, 'Later');
});

test('validates supported channels and de-duplicates channel delivery requests', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const service = new NotificationService({ adapters: { email } });
  const result = await service.send({
    id: 'notification-dup-channel',
    channels: [CHANNELS.EMAIL, CHANNELS.EMAIL],
    body: 'Hello'
  });

  assert.equal(result.status, DELIVERY_STATUS.SENT);
  assert.equal(email.deliveries.length, 1);

  await assert.rejects(
    () => service.send({ id: 'notification-invalid-channel', channels: ['fax'], body: 'Hello' }),
    (error) => error.code === 'NOTIFICATION_INVALID_CHANNEL' && error.status === 400
  );
});

test('dispatches due scheduled notifications via in-memory workflow', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const service = new NotificationService({ adapters: { email } });

  await service.schedule({ id: 'notification-4', channel: CHANNELS.EMAIL, body: 'Soon' }, '2026-01-01T00:00:00.000Z');
  await service.schedule({ id: 'notification-5', channel: CHANNELS.EMAIL, body: 'Later' }, '2026-02-01T00:00:00.000Z');

  const firstDispatch = await service.dispatchScheduled({ now: '2026-01-15T00:00:00.000Z' });
  assert.equal(firstDispatch.status, DELIVERY_STATUS.SENT);
  assert.equal(firstDispatch.processed, 1);
  assert.equal(firstDispatch.pending, 1);
  assert.equal(firstDispatch.results[0].notificationId, 'notification-4');
  assert.equal(firstDispatch.results[0].delivery.status, DELIVERY_STATUS.SENT);

  const secondDispatch = await service.dispatchScheduled({ now: '2026-03-01T00:00:00.000Z' });
  assert.equal(secondDispatch.status, DELIVERY_STATUS.SENT);
  assert.equal(secondDispatch.processed, 1);
  assert.equal(secondDispatch.pending, 0);
  assert.equal(secondDispatch.results[0].notificationId, 'notification-5');
  assert.equal(email.deliveries.length, 2);
});

test('requires dequeueDue when dispatching with an injected scheduler', async () => {
  const service = new NotificationService({ scheduler: { enqueue: async () => {}, countPending: async () => 0 } });
  await assert.rejects(
    () => service.dispatchScheduled({ now: '2026-01-15T00:00:00.000Z' }),
    (error) => error.code === 'NOTIFICATION_DISPATCH_NOT_SUPPORTED' && error.status === 500
  );
});

test('requires enqueue when scheduling with an injected scheduler', async () => {
  const service = new NotificationService({ scheduler: { dequeueDue: async () => [] } });
  await assert.rejects(
    () => service.schedule({ id: 'notification-scheduler-no-enqueue', channel: CHANNELS.EMAIL, body: 'Later' }, '2026-01-15T00:00:00.000Z'),
    (error) => error.code === 'NOTIFICATION_SCHEDULE_NOT_SUPPORTED' && error.status === 500
  );
});

test('dispatches scheduler-provided entries and uses scheduler retry hooks', async () => {
  const sms = new MockChannelAdapter({ channel: CHANNELS.SMS, fail: true });
  const requeueCalls = [];
  const scheduler = {
    async dequeueDue() {
      return [{
        notification: { id: 'notification-scheduler', channel: CHANNELS.SMS, body: 'Retry via scheduler' },
        scheduledFor: '2026-01-01T00:00:00.000Z',
        attempts: 0
      }];
    },
    async countPending() {
      return 7;
    },
    async requeue(notification, when, attempts) {
      requeueCalls.push({ notification, when, attempts });
    }
  };
  const service = new NotificationService({ adapters: { sms }, scheduler, retryDelayMs: 0 });

  const result = await service.dispatchScheduled({ now: '2026-01-02T00:00:00.000Z' });
  assert.equal(result.status, DELIVERY_STATUS.FAILED);
  assert.equal(result.processed, 1);
  assert.equal(result.pending, 7);
  assert.equal(result.pendingKnown, true);
  assert.equal(requeueCalls.length, 1);
  assert.equal(requeueCalls[0].notification.id, 'notification-scheduler');
  assert.equal(requeueCalls[0].attempts, 1);
});

test('rejects invalid scheduler entry shapes', async () => {
  const scheduler = {
    async dequeueDue() {
      return [{ scheduledFor: '2026-01-01T00:00:00.000Z' }];
    }
  };
  const service = new NotificationService({ scheduler });

  await assert.rejects(
    () => service.dispatchScheduled({ now: '2026-01-02T00:00:00.000Z' }),
    (error) => error.code === 'NOTIFICATION_INVALID_SCHEDULER_RESPONSE' && error.status === 500
  );
});

test('re-queues failed in-memory scheduled deliveries for retry', async () => {
  const sms = new MockChannelAdapter({ channel: CHANNELS.SMS, fail: true });
  const service = new NotificationService({ adapters: { sms }, retryDelayMs: 0 });

  await service.schedule({ id: 'notification-retry', channel: CHANNELS.SMS, body: 'Retry me' }, '2026-01-01T00:00:00.000Z');
  const firstDispatch = await service.dispatchScheduled({ now: '2026-01-02T00:00:00.000Z' });
  assert.equal(firstDispatch.status, DELIVERY_STATUS.FAILED);
  assert.equal(firstDispatch.pending, 1);
  assert.equal(firstDispatch.results[0].notificationId, 'notification-retry');

  const secondDispatch = await service.dispatchScheduled({ now: '2026-01-03T00:00:00.000Z' });
  assert.equal(secondDispatch.status, DELIVERY_STATUS.FAILED);
  assert.equal(secondDispatch.processed, 1);
  assert.equal(secondDispatch.pending, 1);
  assert.equal(secondDispatch.results[0].notificationId, 'notification-retry');
  assert.equal(secondDispatch.results[0].delivery.status, DELIVERY_STATUS.FAILED);

  const thirdDispatch = await service.dispatchScheduled({ now: '2026-01-04T00:00:00.000Z' });
  assert.equal(thirdDispatch.status, DELIVERY_STATUS.FAILED);
  assert.equal(thirdDispatch.processed, 1);
  assert.equal(thirdDispatch.pending, 0);
  assert.equal(thirdDispatch.results[0].notificationId, 'notification-retry');
  assert.equal(thirdDispatch.results[0].delivery.status, DELIVERY_STATUS.FAILED);
});

test('rejects invalid maxScheduleAttempts configuration', () => {
  assert.throws(
    () => new NotificationService({ maxScheduleAttempts: 0 }),
    (error) => error.code === 'NOTIFICATION_INVALID_MAX_ATTEMPTS' && error.status === 500
  );
});

test('rejects invalid retryDelayMs configuration', () => {
  assert.throws(
    () => new NotificationService({ retryDelayMs: -1 }),
    (error) => error.code === 'NOTIFICATION_INVALID_RETRY_DELAY' && error.status === 500
  );
});

test('exposes a channel adapter contract that requires implementations', async () => {
  const adapter = new ChannelAdapter({ channel: CHANNELS.SMS });
  assert.ok(new MockChannelAdapter({ channel: CHANNELS.SMS }) instanceof ChannelAdapter);
  await assert.rejects(() => adapter.send({ body: 'hi' }), { code: 'NOTIFICATION_ADAPTER_NOT_IMPLEMENTED' });
});

test('in-memory scheduler drains due entries and retries failures with backoff', async () => {
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const scheduler = new InMemoryNotificationScheduler();
  const deadLetters = [];
  const service = new NotificationService({
    adapters: { push },
    scheduler,
    maxScheduleAttempts: 3,
    retryDelayMs: 1_000,
    retryBackoffFactor: 2,
    onDeadLetter: (entry) => deadLetters.push(entry)
  });

  const scheduledFor = new Date('2026-01-01T00:00:00Z');
  await service.schedule({ id: 'push-1', channel: CHANNELS.PUSH, to: { userId: 'user-1' }, body: 'Go' }, scheduledFor);
  assert.equal(await scheduler.countPending(), 1);

  const first = await service.dispatchScheduled({ now: scheduledFor });
  assert.equal(first.status, DELIVERY_STATUS.FAILED);
  assert.equal(first.retried, 1);
  assert.equal(first.deadLettered, 0);
  assert.equal(first.results[0].attempts, 1);
  assert.equal(first.results[0].retryScheduledFor, new Date('2026-01-01T00:00:01Z').toISOString());
  assert.equal(first.pending, 1);
  assert.equal(first.pendingKnown, true);

  const second = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:01Z') });
  assert.equal(second.results[0].attempts, 2);
  assert.equal(second.results[0].retryScheduledFor, new Date('2026-01-01T00:00:03Z').toISOString());

  const third = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:03Z') });
  assert.equal(third.results[0].deadLettered, true);
  assert.equal(third.deadLettered, 1);
  assert.equal(await scheduler.countPending(), 0);
  assert.deepEqual(deadLetters.map((entry) => entry.reason), ['retry-limit-reached']);
  assert.deepEqual(await scheduler.list(), []);
});

test('caps retry delays at maxRetryDelayMs', () => {
  const service = new NotificationService({ retryDelayMs: 1_000, retryBackoffFactor: 10, maxRetryDelayMs: 5_000 });
  assert.equal(service.retryDelayFor(1), 1_000);
  assert.equal(service.retryDelayFor(2), 5_000);
  assert.equal(service.retryDelayFor(0), 1_000);
});

test('validates retry backoff configuration', () => {
  assert.throws(() => new NotificationService({ retryBackoffFactor: 0 }), { code: 'NOTIFICATION_INVALID_RETRY_BACKOFF' });
  assert.throws(() => new NotificationService({ maxRetryDelayMs: -1 }), { code: 'NOTIFICATION_INVALID_MAX_RETRY_DELAY' });
  assert.throws(() => new NotificationService({ onDeadLetter: 'nope' }), { code: 'NOTIFICATION_INVALID_DEAD_LETTER_HANDLER' });
});

test('exposes a notification scheduler contract that requires implementations', async () => {
  assert.ok(new InMemoryNotificationScheduler() instanceof NotificationScheduler);
  await assert.rejects(() => new NotificationScheduler().dequeueDue(new Date()), { code: 'NOTIFICATION_SCHEDULER_NOT_IMPLEMENTED' });
  await assert.rejects(() => new NotificationScheduler().cancel('id'), { code: 'NOTIFICATION_SCHEDULER_NOT_IMPLEMENTED' });
  await assert.rejects(() => new InMemoryNotificationScheduler().enqueue({}, 'not-a-date'), { code: 'NOTIFICATION_INVALID_SCHEDULE_TIME' });
});

test('failed durable dead-letter handoff leaves a leased entry unacknowledged', async () => {
  let acknowledged = 0;
  const entries = [];
  const deadLetterStore = new InMemoryDeadLetterQueue();
  deadLetterStore.add = async () => { throw new Error('dead-letter backend unavailable'); };
  const scheduler = {
    async enqueue(notification, scheduledFor) {
      entries.push({ notification, scheduledFor, leaseId: 'lease-1', attempts: 0 });
    },
    async dequeueDue() {
      return [...entries];
    },
    async acknowledge() {
      acknowledged += 1;
    }
  };
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const service = new NotificationService({ adapters: { push }, scheduler, deadLetterStore, maxScheduleAttempts: 1 });

  await service.schedule({ id: 'push-durable', channel: CHANNELS.PUSH, body: 'Go' }, new Date('2026-01-01T00:00:00Z'));
  const result = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(result.deadLettered, 0);
  assert.equal(acknowledged, 0);
  assert.equal(entries.length, 1);
});

test('reports dead letters when an injected scheduler cannot requeue', async () => {
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const entries = [];
  const deadLetters = [];
  const scheduler = {
    async enqueue(notification, scheduledFor) {
      entries.push({ notification, scheduledFor });
    },
    async dequeueDue() {
      return entries.splice(0, entries.length);
    }
  };
  const service = new NotificationService({ adapters: { push }, scheduler, onDeadLetter: (entry) => deadLetters.push(entry) });

  await service.schedule({ id: 'push-2', channel: CHANNELS.PUSH, body: 'Go' }, new Date('2026-01-01T00:00:00Z'));
  const result = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });

  assert.equal(result.deadLettered, 1);
  assert.equal(result.pendingKnown, false);
  assert.deepEqual(deadLetters.map((entry) => entry.reason), ['scheduler-requeue-unsupported']);
});

test('requeues an entry when a non-leasing scheduler dead-letter handoff fails', async () => {
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const entries = [];
  let failedHandoff = true;
  const records = [];
  const scheduler = {
    async enqueue(notification, scheduledFor, attempts = 0) {
      const entry = { notification, scheduledFor: new Date(scheduledFor).toISOString(), attempts };
      entries.push(entry);
      return entry;
    },
    async dequeueDue(now) {
      const time = new Date(now).getTime();
      const due = entries.filter((entry) => Date.parse(entry.scheduledFor) <= time);
      entries.splice(0, entries.length, ...entries.filter((entry) => Date.parse(entry.scheduledFor) > time));
      return due;
    },
    async requeue(notification, scheduledFor, attempts) {
      return this.enqueue(notification, scheduledFor, attempts);
    },
    async countPending() {
      return entries.length;
    }
  };
  const deadLetterStore = { add: async (record) => {
    if (failedHandoff) throw new Error('dead-letter backend unavailable');
    records.push(record);
  } };
  const service = new NotificationService({ adapters: { push }, scheduler, deadLetterStore, maxScheduleAttempts: 1 });
  await service.schedule({ id: 'push-requeue', channel: CHANNELS.PUSH, body: 'Go' }, new Date('2026-01-01T00:00:00Z'));

  const first = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(first.deadLettered, 0);
  assert.equal(entries.length, 1);

  failedHandoff = false;
  assert.equal((await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') })).processed, 0);
  const recovered = await service.dispatchScheduled({ now: new Date('2026-01-01T00:01:00Z') });
  assert.equal(recovered.deadLettered, 1);
  assert.equal(records[0].notification.id, 'push-requeue');
  assert.equal(entries.length, 0);
});

test('lists and cancels scheduled notifications in the in-memory queue', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const service = new NotificationService({ adapters: { [CHANNELS.EMAIL]: email } });
  const when = new Date('2026-05-01T00:00:00Z');

  await service.schedule({ id: 'keep', channel: CHANNELS.EMAIL, to: { email: 'a@example.com' }, body: 'keep' }, when);
  await service.schedule({ id: 'drop', channel: CHANNELS.EMAIL, to: { email: 'b@example.com' }, body: 'drop' }, when);

  assert.deepEqual((await service.listScheduled()).map((entry) => entry.notification.id), ['keep', 'drop']);
  assert.deepEqual(await service.cancelScheduled('drop'), { notificationId: 'drop', cancelled: 1 });
  assert.deepEqual(await service.cancelScheduled('missing'), { notificationId: 'missing', cancelled: 0 });

  const dispatched = await service.dispatchScheduled({ now: when });
  assert.equal(dispatched.processed, 1);
  assert.equal(email.deliveries[0].message.body, 'keep');
  await assert.rejects(() => service.cancelScheduled(''), { code: 'NOTIFICATION_INVALID_ID' });
});

test('cancels and lists scheduled notifications through an injected scheduler', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const scheduler = new InMemoryNotificationScheduler();
  const service = new NotificationService({ adapters: { [CHANNELS.EMAIL]: email }, scheduler });
  const when = new Date('2026-05-01T00:00:00Z');

  await service.schedule({ id: 'trip-1', channel: CHANNELS.EMAIL, to: { email: 'a@example.com' }, body: 'trip' }, when);
  assert.deepEqual((await service.listScheduled()).map((entry) => entry.notification.id), ['trip-1']);
  assert.deepEqual(await service.cancelScheduled('trip-1'), { notificationId: 'trip-1', cancelled: 1 });
  assert.equal(await scheduler.countPending(), 0);
  assert.deepEqual(await service.listScheduled(), []);
});

test('reports unsupported cancel and list operations on partial schedulers', async () => {
  const partial = { enqueue: async () => {}, dequeueDue: async () => [] };
  const service = new NotificationService({ adapters: {}, scheduler: partial });

  await assert.rejects(() => service.cancelScheduled('trip-1'), { code: 'NOTIFICATION_CANCEL_NOT_SUPPORTED' });
  await assert.rejects(() => service.listScheduled(), { code: 'NOTIFICATION_LIST_NOT_SUPPORTED' });
  await assert.rejects(
    () => new NotificationService({ adapters: {}, scheduler: { ...partial, list: async () => 'nope' } }).listScheduled(),
    { code: 'NOTIFICATION_INVALID_SCHEDULER_RESPONSE' }
  );
  assert.equal(await new NotificationService({ adapters: {}, scheduler: { ...partial, cancel: async () => true } }).cancelScheduled('trip-1').then((result) => result.cancelled), 1);
  assert.equal(await new NotificationService({ adapters: {}, scheduler: { ...partial, cancel: async () => 2 } }).cancelScheduled('trip-1').then((result) => result.cancelled), 2);
  await assert.rejects(
    () => new NotificationService({ adapters: {}, scheduler: { ...partial, cancel: async () => '1' } }).cancelScheduled('trip-1'),
    { code: 'NOTIFICATION_INVALID_SCHEDULER_RESPONSE' }
  );
});

test('retries only the channels that failed on a partial delivery', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const service = new NotificationService({
    adapters: { email, push },
    maxScheduleAttempts: 3,
    retryDelayMs: 60_000
  });

  const notification = { id: 'partial-1', channels: [CHANNELS.EMAIL, CHANNELS.PUSH], body: 'hi' };
  await service.schedule(notification, new Date('2026-01-01T00:00:00Z'));
  const summary = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });

  assert.equal(summary.status, DELIVERY_STATUS.PARTIAL);
  assert.equal(summary.retried, 1);
  assert.deepEqual(summary.results[0].retryChannels, [CHANNELS.PUSH]);

  const [pending] = await service.listScheduled();
  assert.deepEqual(pending.notification.channels, [CHANNELS.PUSH]);
  assert.equal(pending.attempts, 1);
  assert.equal(email.deliveries.length, 1);
});

test('fallback retries remain a complete ordered channel unit', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true });
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const service = new NotificationService({
    adapters: { email, push },
    maxScheduleAttempts: 3,
    retryDelayMs: 60_000
  });
  await service.schedule({
    id: 'fallback-partial',
    channel: undefined,
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH],
    strategy: 'fallback',
    body: 'hi'
  }, new Date('2026-01-01T00:00:00Z'));

  const summary = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(summary.retried, 1);
  assert.deepEqual(summary.results[0].retryChannels, [CHANNELS.EMAIL, CHANNELS.PUSH]);
  const [pending] = await service.listScheduled();
  assert.deepEqual(pending.notification.channels, [CHANNELS.EMAIL, CHANNELS.PUSH]);
});

test('fallback does not dead-letter permanently failed alternatives that can be replaced by success', async () => {
  let emailAttempts = 0;
  const email = {
    send: async () => {
      emailAttempts++;
      throw createError('EMAIL_PERMANENT', 'email rejected', { details: { retryable: false } });
    }
  };
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const deadLetterStore = new InMemoryDeadLetterQueue();
  const service = new NotificationService({
    adapters: { email, push },
    deadLetterStore,
    skipPermanentFailures: true,
    maxScheduleAttempts: 3,
    retryDelayMs: 60_000
  });
  await service.schedule({
    id: 'fallback-permanent-recovery',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH],
    strategy: 'fallback',
    body: 'hi'
  }, new Date('2026-01-01T00:00:00Z'));

  const first = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(first.retried, 1);
  assert.equal(first.deadLettered, 0);
  assert.deepEqual(first.results[0].retryChannels, [CHANNELS.PUSH]);
  assert.equal(await deadLetterStore.size(), 0);
  assert.deepEqual((await service.listScheduled())[0].notification.channels, [CHANNELS.PUSH]);

  push.fail = false;
  const second = await service.dispatchScheduled({ now: new Date('2026-01-01T01:00:00Z') });
  assert.equal(second.status, DELIVERY_STATUS.SENT);
  assert.equal(second.deadLettered, 0);
  assert.equal(await deadLetterStore.size(), 0);
  assert.equal(push.deliveries.length, 1);
  assert.equal(emailAttempts, 1);
});

test('fallback permanent alternatives are skipped while one chain dead-letter is retained on exhaustion', async () => {
  let emailAttempts = 0;
  const email = {
    send: async () => {
      emailAttempts++;
      throw createError('EMAIL_PERMANENT', 'email rejected', { details: { retryable: false } });
    }
  };
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const deadLetterStore = new InMemoryDeadLetterQueue();
  const service = new NotificationService({
    adapters: { email, push },
    deadLetterStore,
    skipPermanentFailures: true,
    maxScheduleAttempts: 2,
    retryDelayMs: 0
  });
  await service.schedule({
    id: 'fallback-permanent-exhausted-with-retryable',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH],
    strategy: 'fallback',
    body: 'hi'
  }, new Date(0));

  const first = await service.dispatchScheduled({ now: new Date(0) });
  assert.equal(first.retried, 1);
  assert.deepEqual((await service.listScheduled())[0].notification.channels, [CHANNELS.PUSH]);
  const second = await service.dispatchScheduled({ now: new Date(1) });
  assert.equal(second.deadLettered, 1);
  const records = await deadLetterStore.list();
  assert.equal(records.length, 1);
  assert.equal(records[0].notification.id, 'fallback-permanent-exhausted-with-retryable');
  assert.deepEqual(records[0].notification.channels, [CHANNELS.PUSH]);
  assert.deepEqual(records[0].channels, [CHANNELS.PUSH]);
  assert.equal(emailAttempts, 1);
});

test('fallback permanent exhaustion creates one chain dead-letter', async () => {
  const failing = (channel) => ({
    send: async () => {
      throw createError(`${channel}_PERMANENT`, `${channel} rejected`, { details: { retryable: false } });
    }
  });
  const deadLetterStore = new InMemoryDeadLetterQueue();
  const service = new NotificationService({
    adapters: { email: failing('EMAIL'), push: failing('PUSH') },
    deadLetterStore,
    skipPermanentFailures: true,
    maxScheduleAttempts: 3
  });
  await service.schedule({
    id: 'fallback-permanent-exhausted',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH],
    strategy: 'fallback',
    body: 'hi'
  }, new Date('2026-01-01T00:00:00Z'));

  const summary = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(summary.deadLettered, 1);
  const records = await deadLetterStore.list();
  assert.equal(records.length, 1);
  assert.equal(records[0].notification.id, 'fallback-permanent-exhausted');
  assert.deepEqual(records[0].notification.channels, [CHANNELS.EMAIL, CHANNELS.PUSH]);
  assert.deepEqual(records[0].channels, [CHANNELS.EMAIL, CHANNELS.PUSH]);
});

test('keeps partial deliveries pending only when partial retries are enabled', async () => {
  const adapters = { email: new MockChannelAdapter({ channel: CHANNELS.EMAIL }), push: new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true }) };
  const service = new NotificationService({ adapters, retryPartialFailures: false });

  await service.schedule({ id: 'partial-2', channels: [CHANNELS.EMAIL, CHANNELS.PUSH], body: 'hi' }, new Date('2026-01-01T00:00:00Z'));
  const summary = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });

  assert.equal(summary.retried, 0);
  assert.equal(summary.deadLettered, 0);
  assert.equal(summary.pending, 0);
});

test('records exhausted notifications in a dead-letter store', async () => {
  const deadLetterStore = new InMemoryDeadLetterQueue();
  const service = new NotificationService({
    adapters: { email: new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true }) },
    maxScheduleAttempts: 1,
    deadLetterStore
  });

  await service.schedule({ id: 'dead-1', channels: [CHANNELS.EMAIL], body: 'hi' }, new Date('2026-01-01T00:00:00Z'));
  const summary = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });

  assert.equal(summary.deadLettered, 1);
  const records = await deadLetterStore.list();
  assert.equal(records.length, 1);
  assert.equal(records[0].notification.id, 'dead-1');
  assert.equal(records[0].reason, 'retry-limit-reached');
  assert.deepEqual(records[0].channels, [CHANNELS.EMAIL]);
  assert.equal(await deadLetterStore.size(), 1);
  assert.equal(await deadLetterStore.remove('dead-1'), 1);
  assert.deepEqual(await deadLetterStore.drain(), []);
});

test('validates dead-letter store configuration and records', async () => {
  assert.throws(() => new NotificationService({ deadLetterStore: {} }), { code: 'NOTIFICATION_INVALID_DEAD_LETTER_STORE' });
  await assert.rejects(() => new InMemoryDeadLetterQueue().add({}), { code: 'NOTIFICATION_INVALID_DEAD_LETTER_RECORD' });
  await assert.rejects(() => new DeadLetterStore().add({ notification: {} }), { code: 'NOTIFICATION_DEAD_LETTER_STORE_NOT_IMPLEMENTED' });
});

test('enforces access policies on notification service methods', async () => {
  const service = new NotificationService({
    adapters: { email: new MockChannelAdapter({ channel: CHANNELS.EMAIL }) },
    policy: {
      'notification.send': { permissions: ['notifications:send'] },
      'notification.schedule': { permissions: ['notifications:send'] },
      'notification.cancel': { permissions: ['notifications:manage'] },
      'notification.list': { permissions: ['notifications:manage'] },
      'notification.dispatch': { roles: ['worker'] }
    }
  });

  const sender = { id: 'sender', permissions: ['notifications:send'] };
  const worker = { id: 'worker-1', roles: ['worker'], permissions: ['notifications:manage'] };
  const notification = { id: 'policy-1', channels: [CHANNELS.EMAIL], body: 'hi' };

  assert.equal((await service.send(notification, { principal: sender })).status, DELIVERY_STATUS.SENT);
  await service.schedule(notification, new Date('2026-01-01T00:00:00Z'), { principal: sender });
  assert.equal((await service.listScheduled({ principal: worker })).length, 1);

  await assert.rejects(() => service.send(notification, { principal: worker }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(() => service.cancelScheduled('policy-1', { principal: sender }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(() => service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') }), { code: 'AUTH_PRINCIPAL_REQUIRED' });
  // Dispatch authorization is checked once; queued deliveries are not re-checked
  // against the send policy for the worker principal.
  const dispatched = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z'), principal: worker });
  assert.equal(dispatched.processed, 1);
  assert.equal(dispatched.status, DELIVERY_STATUS.SENT);
  assert.equal(dispatched.deadLettered, 0);
});
