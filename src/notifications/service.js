import { toAccessPolicy } from '../auth/policy.js';
import { AUDIT_OUTCOME, createAuditor } from '../shared/audit.js';
import { createError, normalizeError } from '../shared/errors.js';
import { noopLogger } from '../shared/logger.js';
import { isChannelAllowed, requireRecipientId } from './preferences.js';
import { nextAllowedDeliveryTime } from './quiet-hours.js';
import { renderTemplate } from './template.js';
import { CHANNELS, DELIVERY_STATUS, DELIVERY_STRATEGY } from './types.js';

// Precomputed once: channel validation runs on every send and every retry.
const SUPPORTED_CHANNELS = new Set(Object.values(CHANNELS));
const SUPPORTED_STRATEGIES = new Set(Object.values(DELIVERY_STRATEGY));

/**
 * @typedef {Date|string|number} DateInput
 * @typedef {import('./mock-adapter.js').NotificationMessage} ServiceNotificationMessage
 * @typedef {import('./mock-adapter.js').ChannelDelivery} ServiceChannelDelivery
 * @typedef {{notification: ServiceNotificationMessage, scheduledFor: string, attempts?: number, scheduledAt?: number, leaseId?: string}} ScheduledNotification
 * @typedef {{notificationId?: string, status: string, strategy?: string, deliveries?: ServiceChannelDelivery[], scheduledFor?: string, notification?: ServiceNotificationMessage, deferred?: boolean, suppressedChannels?: string[], replayed?: boolean}} DeliveryResult
 * @typedef {{enqueue?: (notification: ServiceNotificationMessage, scheduledFor: Date, attempts?: number) => Promise<any>, dequeueDue?: (now: Date) => Promise<any>, requeue?: (notification: ServiceNotificationMessage, scheduledFor: Date, attempts: number, leaseId?: string) => Promise<any>, cancel?: (notificationId: string) => Promise<any>, countPending?: (now?: Date) => Promise<any>, list?: () => Promise<any>, acknowledge?: (leaseId: string) => Promise<any>}} NotificationSchedulerLike
 * @typedef {{add: (record: object) => Promise<any>}} DeadLetterStoreLike
 */

export class NotificationService {
  #scheduled = [];

  /**
   * @param {{adapters?: Record<string, {send: (message: ServiceNotificationMessage) => Promise<ServiceChannelDelivery>}>, logger?: {debug?: Function, info?: Function, warn?: Function, error?: Function}, scheduler?: NotificationSchedulerLike, maxScheduleAttempts?: number, retryDelayMs?: number, retryBackoffFactor?: number, maxRetryDelayMs?: number, onDeadLetter?: any, deadLetterStore?: DeadLetterStoreLike|any, retryPartialFailures?: boolean, policy?: import('../auth/policy.js').AccessPolicy|Record<string, import('../auth/rbac.js').AccessRequirements>, roleRegistry?: object, idempotency?: import('./idempotency.js').NotificationIdempotency, preferences?: import('./preferences.js').NotificationPreferencesLike, essentialCategories?: string[], skipPermanentFailures?: boolean, audit?: import('../shared/audit.js').AuditSinkLike}} [options]
   *   `essentialCategories` ignore preferences (security alerts, receipts).
   *   `skipPermanentFailures` dead-letters permanent failures at once for
   *   all-channel deliveries. In a fallback chain, permanently failed
   *   alternatives are removed from retries while remaining alternatives can
   *   still deliver; the fallback request is dead-lettered once if that chain
   *   is exhausted.
   */
  constructor({ adapters = {}, logger = noopLogger, scheduler, maxScheduleAttempts = 3, retryDelayMs = 60_000, retryBackoffFactor = 1, maxRetryDelayMs, onDeadLetter, deadLetterStore, retryPartialFailures = true, policy, roleRegistry, idempotency, preferences, essentialCategories = [], skipPermanentFailures = false, audit } = {}) {
    this.adapters = adapters;
    this.logger = logger;
    this.scheduler = scheduler;
    if (!Number.isInteger(maxScheduleAttempts) || maxScheduleAttempts < 1) {
      throw createError('NOTIFICATION_INVALID_MAX_ATTEMPTS', 'maxScheduleAttempts must be a positive integer', { status: 500 });
    }
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0) {
      throw createError('NOTIFICATION_INVALID_RETRY_DELAY', 'retryDelayMs must be a non-negative integer', { status: 500 });
    }
    if (!Number.isFinite(retryBackoffFactor) || retryBackoffFactor < 1) {
      throw createError('NOTIFICATION_INVALID_RETRY_BACKOFF', 'retryBackoffFactor must be a number greater than or equal to 1', { status: 500 });
    }
    if (maxRetryDelayMs !== undefined && (!Number.isInteger(maxRetryDelayMs) || maxRetryDelayMs < 0)) {
      throw createError('NOTIFICATION_INVALID_MAX_RETRY_DELAY', 'maxRetryDelayMs must be a non-negative integer', { status: 500 });
    }
    if (onDeadLetter !== undefined && typeof onDeadLetter !== 'function') {
      throw createError('NOTIFICATION_INVALID_DEAD_LETTER_HANDLER', 'onDeadLetter must be a function', { status: 500 });
    }
    if (deadLetterStore !== undefined && typeof deadLetterStore.add !== 'function') {
      throw createError('NOTIFICATION_INVALID_DEAD_LETTER_STORE', 'deadLetterStore must implement add()', { status: 500 });
    }
    if (idempotency !== undefined && typeof idempotency.run !== 'function') {
      throw createError('NOTIFICATION_INVALID_IDEMPOTENCY_CONFIG', 'idempotency must come from createNotificationIdempotency()', { status: 500 });
    }
    if (preferences !== undefined && typeof preferences.get !== 'function') {
      throw createError('NOTIFICATION_INVALID_PREFERENCES', 'preferences must implement get()', { status: 500 });
    }
    this.idempotency = idempotency;
    this.preferences = preferences;
    this.essentialCategories = new Set(essentialCategories);
    this.skipPermanentFailures = skipPermanentFailures === true;
    this.auditor = createAuditor(audit, { logger });
    this.maxScheduleAttempts = maxScheduleAttempts;
    this.retryDelayMs = retryDelayMs;
    this.retryBackoffFactor = retryBackoffFactor;
    this.maxRetryDelayMs = maxRetryDelayMs;
    this.onDeadLetter = onDeadLetter;
    this.deadLetterStore = deadLetterStore;
    this.retryPartialFailures = retryPartialFailures !== false;
    this.policy = toAccessPolicy(policy, { roleRegistry });
  }

  #enforce(action, { principal } = {}) {
    if (this.policy) {
      this.policy.enforce(action, principal);
    }
  }

  /**
   * Runs `operation` once per idempotency key. Without a key it simply runs.
   * Keys are separate per principal, so callers cannot read each other's results.
   */
  async #once(action, notification, { idempotencyKey, idempotencyScope, principal }, operation) {
    if (idempotencyKey === undefined) {
      return operation(notification);
    }
    if (!this.idempotency) {
      throw createError('NOTIFICATION_IDEMPOTENCY_NOT_CONFIGURED', 'idempotencyKey needs the idempotency option on NotificationService', { status: 500 });
    }
    const { result, replayed } = await this.idempotency.run({
      key: idempotencyKey,
      scope: notificationIdempotencyScope(idempotencyScope, principal),
      request: { action, notification }
    }, async (id) => {
      const { notification: _notification, deliveries, ...rest } = await operation({ ...notification, idempotencyKey: id });
      return { ...rest, ...(deliveries ? { deliveries: deliveries.map(({ message, ...delivery }) => delivery) } : {}) };
    }, { shouldKeep: ({ status }) => status !== DELIVERY_STATUS.FAILED });
    return { ...result, ...(result.status === DELIVERY_STATUS.PENDING ? { notification } : {}), ...(replayed ? { replayed } : {}) };
  }

  /** Preferences that apply to a notification, or undefined when none do. */
  async #preferencesFor(notification) {
    if (!this.preferences || this.essentialCategories.has(notification.category)) {
      return undefined;
    }
    return await this.preferences.get(requireRecipientId(notification)) ?? undefined;
  }

  /** Delay in milliseconds before the retry that follows `attempts` failures. */
  /** @param {number} attempts @returns {number} */
  retryDelayFor(attempts) {
    const normalizedAttempts = Number.isFinite(attempts) ? Math.max(1, Math.floor(attempts)) : 1;
    const exponent = normalizedAttempts - 1;
    const delay = Math.round(this.retryDelayMs * this.retryBackoffFactor ** exponent);
    return this.maxRetryDelayMs === undefined ? delay : Math.min(delay, this.maxRetryDelayMs);
  }

  /**
   * Sends now, unless `notification.quietHours` is set and `options.now`
   * (default: current time) falls inside it. In that case the notification is
   * queued for the end of quiet hours and a `pending` result with
   * `deferred: true` is returned. Set `notification.bypassQuietHours` for
   * urgent messages.
   *
   * With the `preferences` option, channels the recipient opted out of are
   * skipped and their quiet hours apply when the notification has none.
   * With an `idempotencyKey`, repeating the call returns the first result with
   * `replayed: true`; a call that failed on every channel can be repeated.
   */
  /**
   * @param {ServiceNotificationMessage} notification
   * @param {{now?: DateInput, principal?: import('../auth/rbac.js').Principal, idempotencyKey?: string, idempotencyScope?: string|{shared: true, scope: string}}} [options]
   * @returns {Promise<DeliveryResult>}
   */
  async send(notification, options = {}) {
    return this.auditor.run(auditInput('notification.send', notification?.id, options), async () => {
      this.#enforce('notification.send', options);
      const validated = validateNotification(notification);
      return this.#once('send', notification, options, async (message) => {
        const preferences = await this.#preferencesFor(message);
        const deferUntil = quietHoursDeferral(message, options.now ?? new Date(), preferences);
        if (deferUntil) {
          const pending = await this.#enqueue(message, deferUntil);
          return { ...pending, deferred: true };
        }
        return this.#deliver(message, validated, preferences);
      });
    }, { describe: describeDelivery });
  }

  /** Delivery without a policy check, used by already-authorized dispatch runs. */
  /**
   * @param {ServiceNotificationMessage} notification
   * @returns {Promise<DeliveryResult>}
   */
  async #deliver(notification, validated = validateNotification(notification), preferences = undefined) {
    const { strategy } = validated;
    const { category } = notification;
    const channels = validated.channels.filter((channel) => isChannelAllowed(preferences, { channel, category }));
    const suppressedChannels = validated.channels.filter((channel) => !channels.includes(channel));
    const suppressed = suppressedChannels.length > 0 ? { suppressedChannels } : {};
    if (channels.length === 0) {
      return { notificationId: notification.id, status: DELIVERY_STATUS.SUPPRESSED, strategy, deliveries: [], ...suppressed };
    }

    const rendered = {
      ...notification,
      subject: notification.subject ? renderTemplate(notification.subject, notification.variables) : undefined,
      body: renderTemplate(notification.body ?? '', notification.variables)
    };

    const deliveries = [];
    for (const channel of channels) {
      const adapter = this.adapters[channel];
      if (!adapter) {
        deliveries.push({ channel, status: DELIVERY_STATUS.FAILED, error: createError('NOTIFICATION_ADAPTER_MISSING', `No adapter registered for ${channel}`, { status: 500 }).toJSON().error });
        continue;
      }

      try {
        const delivery = await adapter.send({ ...rendered, channel });
        deliveries.push(delivery);
        if (strategy === DELIVERY_STRATEGY.FALLBACK && delivery?.status !== DELIVERY_STATUS.FAILED) {
          break;
        }
      } catch (error) {
        const normalized = normalizeError(error, 'NOTIFICATION_DELIVERY_FAILED');
        this.logger.warn('Notification delivery failed', { channel, error: normalized });
        deliveries.push({ channel, status: DELIVERY_STATUS.FAILED, error: normalized.toJSON().error });
      }
    }

    const failedCount = deliveries.filter((delivery) => delivery.status === DELIVERY_STATUS.FAILED).length;
    let status;
    if (failedCount === 0) {
      status = DELIVERY_STATUS.SENT;
    } else if (failedCount === deliveries.length) {
      status = DELIVERY_STATUS.FAILED;
    } else {
      // A fallback chain succeeds as soon as any channel delivers.
      status = strategy === DELIVERY_STRATEGY.FALLBACK ? DELIVERY_STATUS.SENT : DELIVERY_STATUS.PARTIAL;
    }
    return {
      notificationId: notification.id,
      status,
      strategy,
      deliveries,
      ...suppressed
    };
  }

  /**
   * Queues a notification for `when`. If `notification.quietHours` is set and
   * `when` falls inside it, delivery is shifted to the end of quiet hours.
   */
  /**
   * @param {ServiceNotificationMessage} notification
   * @param {DateInput} when
   * @param {{principal?: import('../auth/rbac.js').Principal, idempotencyKey?: string, idempotencyScope?: string|{shared: true, scope: string}}} [options]
   * @returns {Promise<DeliveryResult>}
   */
  async schedule(notification, when, options = {}) {
    return this.auditor.run(auditInput('notification.schedule', notification?.id, options), async () => {
      this.#enforce('notification.schedule', options);
      const requested = normalizeScheduleDate(when);
      return this.#once('schedule', notification, options, async (message) => {
        const preferences = await this.#preferencesFor(message);
        return this.#enqueue(message, quietHoursDeferral(message, requested, preferences) ?? requested);
      });
    });
  }

  async #enqueue(notification, scheduledFor) {
    if (this.scheduler) {
      if (typeof this.scheduler.enqueue !== 'function') {
        throw createError('NOTIFICATION_SCHEDULE_NOT_SUPPORTED', 'Injected scheduler must implement enqueue() for schedule()', { status: 500 });
      }
      await this.scheduler.enqueue(notification, scheduledFor);
    } else {
      this.#scheduled.push({ notification, scheduledFor: scheduledFor.toISOString(), scheduledAt: scheduledFor.getTime(), attempts: 0 });
    }

    return {
      notificationId: notification.id,
      status: DELIVERY_STATUS.PENDING,
      scheduledFor: scheduledFor.toISOString(),
      notification
    };
  }

  /** Lists pending scheduled entries from the in-memory queue or injected scheduler. */
  /**
   * @param {{principal?: import('../auth/rbac.js').Principal}} [options]
   * @returns {Promise<ScheduledNotification[]>}
   */
  async listScheduled(options = {}) {
    this.#enforce('notification.list', options);
    if (!this.scheduler) {
      return this.#scheduled.map(({ scheduledAt, ...entry }) => ({ ...entry }));
    }

    if (typeof this.scheduler.list !== 'function') {
      throw createError('NOTIFICATION_LIST_NOT_SUPPORTED', 'Injected scheduler must implement list() for listScheduled()', { status: 500 });
    }

    const entries = await this.scheduler.list();
    if (!Array.isArray(entries)) {
      throw createError('NOTIFICATION_INVALID_SCHEDULER_RESPONSE', 'scheduler.list() must return an array of scheduled entries', { status: 500 });
    }

    return entries.map((entry) => normalizeScheduledEntry(entry));
  }

  /**
   * Cancels every pending scheduled entry for a notification id, for example
   * when a trip is cancelled or a workout is completed early.
   * @param {{principal?: import('../auth/rbac.js').Principal}} [options]
   * @returns {Promise<{notificationId: string, cancelled: number}>}
   */
  async cancelScheduled(notificationId, options = {}) {
    return this.auditor.run(auditInput('notification.cancel', notificationId, options), () => this.#cancelScheduled(notificationId, options), {
      describe: ({ cancelled }) => ({ details: { cancelled } })
    });
  }

  async #cancelScheduled(notificationId, options) {
    this.#enforce('notification.cancel', options);
    if (typeof notificationId !== 'string' || notificationId.length === 0) {
      throw createError('NOTIFICATION_INVALID_ID', 'A notification id is required to cancel scheduled deliveries', { status: 400 });
    }

    if (!this.scheduler) {
      const remaining = this.#scheduled.filter((entry) => entry.notification?.id !== notificationId);
      const cancelled = this.#scheduled.length - remaining.length;
      this.#scheduled = remaining;
      return { notificationId, cancelled };
    }

    if (typeof this.scheduler.cancel !== 'function') {
      throw createError('NOTIFICATION_CANCEL_NOT_SUPPORTED', 'Injected scheduler must implement cancel() for cancelScheduled()', { status: 500 });
    }

    const cancelled = await this.scheduler.cancel(notificationId);
    if (typeof cancelled === 'boolean') {
      return { notificationId, cancelled: cancelled ? 1 : 0 };
    }
    if (Number.isInteger(cancelled) && cancelled >= 0) {
      return { notificationId, cancelled };
    }
    throw createError('NOTIFICATION_INVALID_SCHEDULER_RESPONSE', 'scheduler.cancel() must return a boolean or a non-negative integer', { status: 500 });
  }

  /**
   * @param {{now?: DateInput, principal?: import('../auth/rbac.js').Principal}} [options]
   */
  async dispatchScheduled({ now = new Date(), principal } = {}) {
    return this.auditor.run(auditInput('notification.dispatch', undefined, { principal }), () => this.#dispatchScheduled({ now, principal }), { deniedOnly: true });
  }

  async #dispatchScheduled({ now, principal }) {
    this.#enforce('notification.dispatch', { principal });
    const nowDate = normalizeScheduleDate(now, { code: 'NOTIFICATION_INVALID_DISPATCH_TIME', message: 'Dispatch time must be a valid date value' });
    const dueEntries = await this.#loadDueEntries(nowDate);
    const results = [];
    const retryEntries = [];

    for (const entry of dueEntries) {
      let delivery;
      let deadLetterFailure = false;
      let retainedEntry = entry;
      try {
        const preferences = await this.#preferencesFor(entry.notification);
        delivery = await this.#deliver(entry.notification, undefined, preferences);
        const permanentlyFailed = this.skipPermanentFailures ? permanentlyFailedChannelsOf(delivery) : [];
        const allFailedChannels = failedChannelsOf(delivery);
        const failedChannels = allFailedChannels.filter((channel) => !permanentlyFailed.includes(channel));
        if (allFailedChannels.length > 0) {
          retainedEntry = { ...entry, notification: retryNotification(entry.notification, allFailedChannels) };
        }
        const isFallback = entry.notification.strategy === DELIVERY_STRATEGY.FALLBACK;
        let needsRetry;
        let givenUp;
        if (isFallback) {
          // A fallback chain is one delivery unit. Once one alternative
          // succeeds, the chain is complete and must not be split into
          // multiple dead-letter records. Permanently failed alternatives are
          // excluded from retries while viable alternatives remain.
          givenUp = this.skipPermanentFailures
            && delivery.status !== DELIVERY_STATUS.SENT
            && allFailedChannels.length > 0
            && allFailedChannels.every((channel) => permanentlyFailed.includes(channel));
          needsRetry = delivery.status === DELIVERY_STATUS.FAILED && failedChannels.length > 0 && !givenUp;
        } else {
          needsRetry = failedChannels.length > 0
            ? delivery.status === DELIVERY_STATUS.FAILED || (this.retryPartialFailures && delivery.status === DELIVERY_STATUS.PARTIAL)
            : delivery.status === DELIVERY_STATUS.FAILED && permanentlyFailed.length === 0;
          givenUp = permanentlyFailed.length > 0 && delivery.status !== DELIVERY_STATUS.SENT;
        }
        if (givenUp) {
          await this.#deadLetter(
            isFallback ? entry : { ...entry, notification: retryNotification(entry.notification, permanentlyFailed) },
            'permanent-failure',
            isFallback ? allFailedChannels : permanentlyFailed
          );
        }
        if (needsRetry) {
          retainedEntry = { ...entry, notification: retryNotification(entry.notification, failedChannels) };
        }
        const retry = needsRetry
          ? await this.#queueRetry(entry, retryEntries, nowDate, failedChannels)
          : undefined;
        results.push({
          notificationId: entry.notification.id,
          scheduledFor: entry.scheduledFor,
          attempts: (entry.attempts ?? 0) + 1,
          retryChannels: retry ? retry.notification.channels : undefined,
          retryScheduledFor: retry?.scheduledFor,
          deadLettered: givenUp || (needsRetry && retry === undefined),
          delivery
        });
      } catch (error) {
        const normalized = normalizeError(error, 'NOTIFICATION_DELIVERY_FAILED');
        if (normalized.code === 'NOTIFICATION_DEAD_LETTER_FAILED') {
          deadLetterFailure = true;
          results.push({
            notificationId: entry.notification.id,
            scheduledFor: entry.scheduledFor,
            attempts: (entry.attempts ?? 0) + 1,
            deadLettered: false,
            delivery: delivery ?? {
              notificationId: entry.notification.id,
              status: DELIVERY_STATUS.FAILED,
              deliveries: [{ status: DELIVERY_STATUS.FAILED, error: normalized.toJSON().error }]
            }
          });
        } else {
          this.logger.warn('Scheduled notification delivery failed', { notificationId: entry.notification.id, error: normalized });
          let retry;
          try {
            retry = await this.#queueRetry(retainedEntry, retryEntries, nowDate);
          } catch (retryError) {
            if (normalizeError(retryError).code !== 'NOTIFICATION_DEAD_LETTER_FAILED') {
              throw retryError;
            }
            deadLetterFailure = true;
          }
          results.push({
            notificationId: entry.notification.id,
            scheduledFor: entry.scheduledFor,
            attempts: (entry.attempts ?? 0) + 1,
            retryScheduledFor: retry?.scheduledFor,
            deadLettered: !deadLetterFailure && retry === undefined,
            delivery: {
              notificationId: entry.notification.id,
              status: DELIVERY_STATUS.FAILED,
              deliveries: [{ status: DELIVERY_STATUS.FAILED, error: normalized.toJSON().error }]
            }
          });
        }
      }
      if (deadLetterFailure) {
        const scheduledAt = nowDate.getTime() + this.retryDelayFor((retainedEntry.attempts ?? 0) + 1);
        retainedEntry = { ...retainedEntry, scheduledAt, scheduledFor: new Date(scheduledAt).toISOString() };
        if (!this.scheduler) {
          retryEntries.push(retainedEntry);
        } else {
          try {
            if (typeof this.scheduler.requeue === 'function') {
              await this.scheduler.requeue(
                retainedEntry.notification,
                new Date(retainedEntry.scheduledFor),
                retainedEntry.attempts ?? 0,
                entry.leaseId
              );
            } else if (entry.leaseId === undefined && typeof this.scheduler.enqueue === 'function') {
              await this.scheduler.enqueue(
                retainedEntry.notification,
                new Date(retainedEntry.scheduledFor),
                retainedEntry.attempts ?? 0
              );
            }
          } catch (requeueError) {
            this.logger.warn('Scheduled notification could not be requeued after a dead-letter handoff failed', {
              notificationId: entry.notification?.id,
              error: normalizeError(requeueError)
            });
          }
        }
      } else {
        await this.#acknowledge(entry);
      }
      this.auditor.record({
        ...auditInput('notification.deliver', entry.notification.id, { principal }),
        ...describeDelivery(results.at(-1).delivery)
      });
    }
    if (!this.scheduler && retryEntries.length > 0) {
      this.#scheduled.push(...retryEntries);
    }

    const pendingKnown = !this.scheduler || Boolean(this.scheduler.countPending);
    const pendingCount = this.scheduler
      ? (this.scheduler.countPending ? await this.scheduler.countPending(nowDate) : 0)
      : this.#scheduled.length;
    const status = aggregateDispatchStatus(results);
    return {
      status,
      processed: results.length,
      retried: results.filter((result) => result.retryScheduledFor !== undefined).length,
      deadLettered: results.filter((result) => result.deadLettered).length,
      pending: pendingCount,
      pendingKnown,
      results
    };
  }

  /** Tells a leasing scheduler that an entry has been dealt with. */
  async #acknowledge({ leaseId, notification }) {
    if (leaseId === undefined || typeof this.scheduler?.acknowledge !== 'function') {
      return;
    }
    try {
      await this.scheduler.acknowledge(leaseId);
    } catch (error) {
      this.logger.warn('Scheduled notification could not be acknowledged and may be delivered again', { notificationId: notification.id, error: normalizeError(error) });
    }
  }

  async #loadDueEntries(nowDate) {
    if (!this.scheduler) {
      const dueEntries = [];
      const pendingEntries = [];
      const nowMs = nowDate.getTime();

      for (const entry of this.#scheduled) {
        const scheduledAt = entry.scheduledAt ?? Date.parse(entry.scheduledFor);
        if (scheduledAt <= nowMs) {
          dueEntries.push(entry);
        } else {
          pendingEntries.push(entry);
        }
      }

      this.#scheduled = pendingEntries;
      return dueEntries;
    }

    if (typeof this.scheduler.dequeueDue !== 'function') {
      throw createError('NOTIFICATION_DISPATCH_NOT_SUPPORTED', 'Injected scheduler must implement dequeueDue() for dispatchScheduled()', { status: 500 });
    }

    const dueEntries = await this.scheduler.dequeueDue(nowDate);
    if (!Array.isArray(dueEntries)) {
      throw createError('NOTIFICATION_INVALID_SCHEDULER_RESPONSE', 'scheduler.dequeueDue() must return an array of scheduled entries', { status: 500 });
    }

    return dueEntries.map((entry) => normalizeScheduledEntry(entry));
  }

  async #queueRetry(entry, retryEntries, nowDate, failedChannels = []) {
    const retryEntry = this.#buildRetryEntry(entry, nowDate, failedChannels);
    if (!retryEntry) {
      const narrowEntry = failedChannels.length > 0
        ? { ...entry, notification: retryNotification(entry.notification, failedChannels) }
        : entry;
      await this.#deadLetter(narrowEntry, 'retry-limit-reached', failedChannels);
      return undefined;
    }

    if (!this.scheduler) {
      retryEntries.push(retryEntry);
      return retryEntry;
    }

    if (typeof this.scheduler.requeue === 'function') {
      const requeued = await this.scheduler.requeue(retryEntry.notification, new Date(retryEntry.scheduledFor), retryEntry.attempts, entry.leaseId);
      // Cancelled during this attempt: neither retried nor dead-lettered.
      return entry.leaseId !== undefined && requeued === false ? null : retryEntry;
    }

    this.logger.warn('Scheduled notification retry skipped because injected scheduler does not implement requeue()', {
      notificationId: entry.notification?.id
    });
    const narrowEntry = failedChannels.length > 0
      ? { ...entry, notification: retryNotification(entry.notification, failedChannels) }
      : entry;
    await this.#deadLetter(narrowEntry, 'scheduler-requeue-unsupported', failedChannels);
    return undefined;
  }

  async #deadLetter(entry, reason, failedChannels = []) {
    const record = {
      notification: entry.notification,
      attempts: (entry.attempts ?? 0) + 1,
      reason,
      channels: failedChannels.length > 0 ? failedChannels : undefined,
      failedAt: new Date().toISOString()
    };

    if (this.deadLetterStore) {
      try {
        await this.deadLetterStore.add(record);
      } catch (error) {
        const normalized = createError('NOTIFICATION_DEAD_LETTER_FAILED', 'Notification dead-letter store failed', {
          status: 503,
          details: { originalCode: normalizeError(error).code },
          cause: error
        });
        this.logger.warn('Notification dead-letter store failed', {
          notificationId: entry.notification?.id,
          error: normalized
        });
        throw normalized;
      }
    }

    if (!this.onDeadLetter) {
      return;
    }

    try {
      await this.onDeadLetter(record);
    } catch (error) {
      this.logger.warn('Notification dead-letter handler failed', {
        notificationId: entry.notification?.id,
        error: normalizeError(error, 'NOTIFICATION_DEAD_LETTER_FAILED')
      });
    }
  }

  #buildRetryEntry(entry, nowDate, failedChannels = []) {
    const attempts = (entry.attempts ?? 0) + 1;
    if (attempts >= this.maxScheduleAttempts) {
      this.logger.warn('Scheduled notification retry limit reached', {
        notificationId: entry.notification?.id,
        maxScheduleAttempts: this.maxScheduleAttempts
      });
      return undefined;
    }

    const scheduledAt = nowDate.getTime() + this.retryDelayFor(attempts);
    return {
      ...entry,
      notification: retryNotification(entry.notification, failedChannels),
      attempts,
      scheduledAt,
      scheduledFor: new Date(scheduledAt).toISOString()
    };
  }
}

/** Channels whose delivery failed, used to retry only what actually failed. */
function failedChannelsOf(delivery) {
  return (delivery?.deliveries ?? [])
    .filter((item) => item?.status === DELIVERY_STATUS.FAILED && typeof item.channel === 'string')
    .map((item) => item.channel);
}

/** Failed channels whose adapter said that trying again cannot help. */
function permanentlyFailedChannelsOf(delivery) {
  return delivery.deliveries
    .filter((item) => item?.status === DELIVERY_STATUS.FAILED && typeof item.channel === 'string' && item.error?.details?.retryable === false)
    .map((item) => item.channel);
}

function auditInput(action, target, { principal } = {}) {
  return { action, actor: principal?.id, target };
}

function describeDelivery({ status, deliveries = [], suppressedChannels, replayed }) {
  return {
    outcome: status === DELIVERY_STATUS.FAILED ? AUDIT_OUTCOME.FAILURE : AUDIT_OUTCOME.SUCCESS,
    details: { status, channels: deliveries.map((item) => ({ channel: item?.channel, status: item?.status, code: item?.error?.code })), suppressedChannels, replayed }
  };
}

function notificationIdempotencyScope(idempotencyScope, principal) {
  if (idempotencyScope === undefined) {
    return JSON.stringify(['principal', principal?.id ?? null, 'default']);
  }
  if (typeof idempotencyScope === 'string' && idempotencyScope.length > 0) {
    return JSON.stringify(['principal', principal?.id ?? null, 'custom', idempotencyScope]);
  }
  if (
    idempotencyScope !== null &&
    typeof idempotencyScope === 'object' &&
    !Array.isArray(idempotencyScope) &&
    idempotencyScope.shared === true &&
    typeof idempotencyScope.scope === 'string' &&
    idempotencyScope.scope.length > 0
  ) {
    return JSON.stringify(['shared', idempotencyScope.scope]);
  }
  throw createError('NOTIFICATION_INVALID_IDEMPOTENCY_SCOPE', 'idempotencyScope must be a non-empty string or { shared: true, scope: non-empty string }', { status: 400 });
}

/**
 * Narrows a retried notification to the channels that failed so already
 * delivered channels are not sent twice.
 */
function retryNotification(notification, failedChannels) {
  const channels = normalizeChannels(notification);
  if (failedChannels.length === 0 || failedChannels.length === channels.length) {
    return notification;
  }

  const failedChannelSet = new Set(failedChannels);
  const retryChannels = channels.filter((channel) => failedChannelSet.has(channel));
  if (retryChannels.length === 0) {
    return notification;
  }

  const { channel, ...rest } = notification;
  return { ...rest, channels: retryChannels };
}

function normalizeChannels(notification) {
  let channels;
  if (notification.channels === undefined) {
    channels = [notification.channel].filter(Boolean);
  } else if (typeof notification.channels === 'string') {
    channels = [notification.channels];
  } else if (Array.isArray(notification.channels)) {
    channels = notification.channels;
  } else {
    throw createError('NOTIFICATION_INVALID_CHANNELS', 'Notification channels must be a string or an array', { status: 400 });
  }

  for (const channel of channels) {
    if (typeof channel !== 'string' || !SUPPORTED_CHANNELS.has(channel)) {
      throw createError('NOTIFICATION_INVALID_CHANNEL', `Unsupported notification channel: ${String(channel)}`, { status: 400, details: { channel } });
    }
  }

  return [...new Set(channels)];
}

/** Checks channels and strategy. @param {ServiceNotificationMessage} notification @returns {{channels: string[], strategy: string}} */
export function validateNotification(notification) {
  const channels = normalizeChannels(notification);
  if (channels.length === 0) {
    throw createError('NOTIFICATION_CHANNEL_REQUIRED', 'At least one notification channel is required', { status: 400 });
  }
  return { channels, strategy: normalizeStrategy(notification) };
}

function normalizeStrategy(notification) {
  const strategy = notification.strategy ?? DELIVERY_STRATEGY.ALL;
  if (!SUPPORTED_STRATEGIES.has(strategy)) {
    throw createError('NOTIFICATION_INVALID_STRATEGY', `Unsupported delivery strategy: ${String(strategy)}`, { status: 400, details: { strategy } });
  }
  return strategy;
}

/** Returns the deferred delivery time when `at` is inside quiet hours. */
function quietHoursDeferral(notification, at, preferences) {
  const quietHours = notification?.quietHours ?? preferences?.quietHours;
  if (!quietHours || notification.bypassQuietHours === true) {
    return undefined;
  }
  const date = normalizeScheduleDate(at);
  const allowed = nextAllowedDeliveryTime(date, quietHours);
  return allowed.getTime() > date.getTime() ? allowed : undefined;
}

function normalizeScheduleDate(value, { code = 'NOTIFICATION_INVALID_SCHEDULE_TIME', message = 'Scheduled notification time must be a valid date value', status = 400 } = {}) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw createError(code, message, { status });
  }

  return date;
}

function normalizeScheduledEntry(entry) {
  if (!entry || typeof entry !== 'object' || !Object.hasOwn(entry, 'notification')) {
    throw createError('NOTIFICATION_INVALID_SCHEDULER_RESPONSE', 'Scheduled entries must be objects with notification and scheduledFor (or when)', { status: 500 });
  }

  const notification = entry.notification;
  if (!notification || typeof notification !== 'object') {
    throw createError('NOTIFICATION_INVALID_SCHEDULER_RESPONSE', 'Scheduled entry must include a notification object', { status: 500 });
  }
  const rawScheduledFor = entry?.scheduledFor ?? entry?.when;
  if (rawScheduledFor === undefined) {
    throw createError('NOTIFICATION_INVALID_SCHEDULER_RESPONSE', 'Scheduled entry must include scheduledFor or when', { status: 500 });
  }

  return {
    notification,
    scheduledFor: normalizeScheduleDate(rawScheduledFor, {
      code: 'NOTIFICATION_INVALID_SCHEDULER_RESPONSE',
      message: 'Scheduled entry time must be a valid date value',
      status: 500
    }).toISOString(),
    attempts: Number.isInteger(entry?.attempts) && entry.attempts >= 0 ? entry.attempts : 0,
    ...(typeof entry.leaseId === 'string' ? { leaseId: entry.leaseId } : {})
  };
}

function aggregateDispatchStatus(results) {
  if (results.length === 0) {
    return DELIVERY_STATUS.PENDING;
  }

  // Respecting an opt-out is not a failure.
  const statuses = results.map((result) => result.delivery?.status).filter((status) => status !== DELIVERY_STATUS.SUPPRESSED);
  if (statuses.length === 0) {
    return DELIVERY_STATUS.SUPPRESSED;
  }
  if (statuses.every((status) => status === DELIVERY_STATUS.SENT)) {
    return DELIVERY_STATUS.SENT;
  }
  if (statuses.every((status) => status === DELIVERY_STATUS.FAILED)) {
    return DELIVERY_STATUS.FAILED;
  }
  return DELIVERY_STATUS.PARTIAL;
}
