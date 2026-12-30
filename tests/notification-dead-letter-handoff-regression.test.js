import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CHANNELS,
  InMemoryNotificationScheduler,
  MockChannelAdapter,
  NotificationService
} from '../src/notifications/index.js';
import { createError } from '../src/shared/errors.js';

test('failed dead-letter handoff retains only failed channels in an in-memory retry', async () => {
  let handoffFails = true;
  const records = [];
  const service = new NotificationService({
    adapters: {
      email: { send: async () => { throw createError('EMAIL_PERMANENT', 'email rejected', { details: { retryable: false } }); } },
      push: new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true }),
      sms: new MockChannelAdapter({ channel: CHANNELS.SMS })
    },
    deadLetterStore: { add: async (record) => {
      if (handoffFails) throw new Error('dead-letter backend unavailable');
      records.push(record);
    } },
    skipPermanentFailures: true,
    maxScheduleAttempts: 3
  });

  await service.schedule({
    id: 'mixed-failed-handoff',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH, CHANNELS.SMS],
    body: 'Hello'
  }, new Date('2026-01-01T00:00:00Z'));

  const first = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(first.deadLettered, 0);
  assert.deepEqual(
    (await service.listScheduled()).map(({ notification }) => notification.channels),
    [[CHANNELS.EMAIL, CHANNELS.PUSH]]
  );
});

test('retry-limit handoff failure after permanent handoff retains only retryable channels', async () => {
  let pushHandoffFails = true;
  const records = [];
  const service = new NotificationService({
    adapters: {
      email: { send: async () => { throw createError('EMAIL_PERMANENT', 'email rejected', { details: { retryable: false } }); } },
      push: new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true }),
      sms: new MockChannelAdapter({ channel: CHANNELS.SMS })
    },
    deadLetterStore: { add: async (record) => {
      if (record.channels?.includes(CHANNELS.PUSH) && pushHandoffFails) {
        throw new Error('dead-letter backend unavailable');
      }
      records.push(record);
    } },
    skipPermanentFailures: true,
    maxScheduleAttempts: 1
  });

  await service.schedule({
    id: 'permanent-then-retry-limit',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH, CHANNELS.SMS],
    body: 'Hello'
  }, new Date('2026-01-01T00:00:00Z'));

  const first = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(first.deadLettered, 0);
  assert.deepEqual(
    (await service.listScheduled()).map(({ notification }) => notification.channels),
    [[CHANNELS.PUSH]]
  );

  pushHandoffFails = false;
  const recovered = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(recovered.deadLettered, 1);
  assert.deepEqual(records.map(({ reason, channels }) => [reason, channels]), [
    ['permanent-failure', [CHANNELS.EMAIL]],
    ['retry-limit-reached', [CHANNELS.PUSH]]
  ]);
});

test('failed fallback handoff retains the fallback failed channels only', async () => {
  const service = new NotificationService({
    adapters: {
      email: new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true }),
      push: new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true }),
      sms: new MockChannelAdapter({ channel: CHANNELS.SMS, fail: true })
    },
    deadLetterStore: { add: async () => { throw new Error('dead-letter backend unavailable'); } },
    maxScheduleAttempts: 1
  });

  await service.schedule({
    id: 'fallback-failed-handoff',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH, CHANNELS.SMS],
    strategy: 'fallback',
    body: 'Hello'
  }, new Date('2026-01-01T00:00:00Z'));

  const result = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(result.deadLettered, 0);
  assert.deepEqual(
    (await service.listScheduled()).map(({ notification }) => notification.channels),
    [[CHANNELS.EMAIL, CHANNELS.PUSH, CHANNELS.SMS]]
  );
});

test('failed handoff requeues a narrowed entry in a non-leasing injected scheduler', async () => {
  const requeues = [];
  const entries = [];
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
    async requeue(notification, scheduledFor, attempts, leaseId) {
      requeues.push({ notification, scheduledFor, attempts, leaseId });
      return this.enqueue(notification, scheduledFor, attempts);
    },
    async countPending() { return entries.length; }
  };
  const service = new NotificationService({
    scheduler,
    adapters: {
      email: new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true }),
      push: new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true }),
      sms: new MockChannelAdapter({ channel: CHANNELS.SMS })
    },
    deadLetterStore: { add: async () => { throw new Error('dead-letter backend unavailable'); } },
    maxScheduleAttempts: 1
  });
  await service.schedule({
    id: 'non-leasing-failed-handoff',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH, CHANNELS.SMS],
    body: 'Hello'
  }, new Date('2026-01-01T00:00:00Z'));

  const result = await service.dispatchScheduled({ now: new Date('2026-01-01T00:00:00Z') });
  assert.equal(result.deadLettered, 0);
  assert.equal(requeues.length, 1);
  assert.deepEqual(requeues[0].notification.channels, [CHANNELS.EMAIL, CHANNELS.PUSH]);
  assert.equal(requeues[0].leaseId, undefined);
});

test('requeue recovery keeps only outstanding channels after partial delivery', async () => {
  class FailingOnceScheduler extends InMemoryNotificationScheduler {
    calls = [];

    async requeue(notification, scheduledFor, attempts) {
      this.calls.push(notification.channels);
      if (this.calls.length === 1) throw new Error('scheduler unavailable');
      return super.requeue(notification, scheduledFor, attempts);
    }
  }
  const scheduler = new FailingOnceScheduler();
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  let smsAttempts = 0;
  const records = [];
  const service = new NotificationService({
    scheduler,
    adapters: {
      email,
      push,
      sms: { send: async () => {
        smsAttempts++;
        throw createError('SMS_PERMANENT', 'sms rejected', { details: { retryable: false } });
      } }
    },
    deadLetterStore: { add: async (record) => records.push(record) },
    skipPermanentFailures: true,
    maxScheduleAttempts: 3,
    retryDelayMs: 1_000
  });
  const now = new Date('2026-01-01T00:00:00Z');
  await service.schedule({
    id: 'requeue-recovery',
    channels: [CHANNELS.EMAIL, CHANNELS.PUSH, CHANNELS.SMS],
    body: 'Hello'
  }, now);

  const first = await service.dispatchScheduled({ now });
  assert.equal(first.retried, 1);
  assert.deepEqual(scheduler.calls, [[CHANNELS.PUSH], [CHANNELS.PUSH]]);
  assert.deepEqual(records.map(({ channels }) => channels), [[CHANNELS.SMS]]);
  assert.deepEqual((await scheduler.list())[0].notification.channels, [CHANNELS.PUSH]);

  push.fail = false;
  await service.dispatchScheduled({ now: new Date(now.getTime() + 1_000) });
  assert.equal(email.deliveries.length, 1);
  assert.equal(smsAttempts, 1);
  assert.equal(push.deliveries.length, 1);
  assert.equal(await scheduler.countPending(), 0);
});
