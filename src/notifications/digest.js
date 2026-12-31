import { createError, normalizeError } from '../shared/errors.js';
import { noopLogger } from '../shared/logger.js';
import { assertRecordStore, hashKey, updateRecord } from '../shared/record-store.js';
import { requireRecipientId } from './preferences.js';
import { validateNotification } from './service.js';
import { renderTemplate } from './template.js';

const GROUP = 'digest';
const TOMBSTONE_MS = 86_400_000;

/**
 * @typedef {{id?: string, subject?: string, body: string, html?: string, data?: any, addedAt: string}} DigestItem
 * @typedef {{recipientId: string, category?: string, items: DigestItem[], total: number, base: import('./mock-adapter.js').NotificationMessage}} DigestContext
 */

/**
 * Collects notifications per recipient and sends one combined notification per
 * time window. Windows are fixed (`windowSeconds: 3600` closes on the hour).
 *
 * `flush()` hands the digest to `service.schedule()`, so access policy, quiet
 * hours, preferences, fallback, retries and dead-lettering all apply to it.
 * Digests are only cleared after that succeeded. When the service has
 * idempotency configured, a crash in between cannot schedule one twice.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, service: import('./service.js').NotificationService, windowSeconds?: number, maxItems?: number, render?: (context: DigestContext) => Partial<import('./mock-adapter.js').NotificationMessage>, leaseMs?: number, logger?: {warn?: Function}, now?: () => number}} options
 */
export function createNotificationDigest({ store, service, windowSeconds = 3_600, maxItems = 50, render = renderDigest, leaseMs = 60_000, logger = noopLogger, now = () => Date.now() }) {
  assertRecordStore(store);
  if (typeof service?.schedule !== 'function') {
    throw createError('NOTIFICATION_INVALID_DIGEST_CONFIG', 'service must be a NotificationService', { status: 500 });
  }
  if (![windowSeconds, maxItems, leaseMs].every((value) => Number.isInteger(value) && value > 0)) {
    throw createError('NOTIFICATION_INVALID_DIGEST_CONFIG', 'windowSeconds, maxItems and leaseMs must be positive integers', { status: 500 });
  }
  const windowMs = windowSeconds * 1_000;

  return {
    /**
     * Adds a notification to the recipient's current window. Items share a
     * digest when recipient, address, category, channels and strategy match.
     * @param {import('./mock-adapter.js').NotificationMessage} notification
     * @param {{principal?: import('../auth/rbac.js').Principal}} [options]
     * @returns {Promise<{digestId: string, scheduledFor: string}>}
     */
    async add(notification, { principal } = {}) {
      // Otherwise anyone could have a worker with more rights send for them.
      service.policy?.enforce('notification.schedule', principal);
      const { channels, strategy } = validateNotification(notification);
      const recipientId = requireRecipientId(notification);
      const { id, subject, body, html, variables, data, ...base } = notification;
      const time = now();
      const item = {
        id,
        subject: subject ? renderTemplate(subject, variables) : undefined,
        body: renderTemplate(body ?? '', variables),
        html,
        data,
        addedAt: new Date(time).toISOString()
      };
      const bucket = hashKey(recipientId, JSON.stringify([
        notification.to,
        notification.category ?? null,
        channels,
        strategy,
        notification.quietHours ?? null,
        notification.bypassQuietHours === true
      ]));

      // A window that is already being sent is closed: use the next one.
      for (let closesAt = (Math.floor(time / windowMs) + 1) * windowMs; ; closesAt += windowMs) {
        const digestId = `digest-${hashKey(bucket, String(closesAt))}`;
        const stored = await updateRecord(store, `digest:${digestId}`, (record) => {
          if (record?.value.sealed) {
            return undefined;
          }
          const { items = [], total = 0 } = record?.value ?? {};
          return { value: { digestId, base, items: items.length < maxItems ? [...items, item] : items, total: total + 1 }, group: GROUP, order: closesAt };
        });
        if (stored) {
          return { digestId, scheduledFor: new Date(closesAt).toISOString() };
        }
      }
    },

    /**
     * Sends digests whose window has closed. Run it from the notification
     * worker (`createNotificationWorker(service, { digest })`) or a cron job.
     * A digest that cannot be handed over is kept and tried again later.
     * @param {{now?: Date, limit?: number, principal?: import('../auth/rbac.js').Principal}} [options]
     * @returns {Promise<{flushed: number, failed: Array<{digestId: string, error: import('../shared/errors.js').PlatformError}>}>}
     */
    async flush({ now: at = new Date(now()), limit = 100, principal } = {}) {
      service.policy?.enforce('notification.schedule', principal);
      const time = at.getTime();
      const failed = [];
      let flushed = 0;
      for (const { key, value, version } of await store.list({ group: GROUP, maxOrder: time, limit })) {
        const { digestId, base, items, total } = value;
        if (!await store.replace(key, { ...value, sealed: true }, { version, group: GROUP, order: time + leaseMs })) {
          continue;
        }
        let effectiveVersion = version + 1;
        try {
          const renderedNotification = value.renderedNotification
            ?? { ...base, ...render({ recipientId: base.to.userId, category: base.category, items, total, base }), id: digestId };
          if (!value.renderedNotification) {
            if (!await store.replace(key, { ...value, sealed: true, renderedNotification }, {
              version: effectiveVersion,
              group: GROUP,
              order: time + leaseMs
            })) {
              throw createError('NOTIFICATION_DIGEST_STATE_CONFLICT', 'Digest changed while scheduling', { status: 409 });
            }
            effectiveVersion += 1;
          }
          await scheduleOnce(renderedNotification, at, digestId, principal);
          // Kept outside the group for a while, so a late add() cannot reopen it.
          if (!await store.replace(key, { sealed: true }, { version: effectiveVersion, expiresAt: Math.max(time, now()) + TOMBSTONE_MS })) {
            throw createError('NOTIFICATION_DIGEST_STATE_CONFLICT', 'Digest could not be tombstoned', { status: 409 });
          }
          flushed += 1;
        } catch (error) {
          const normalized = normalizeError(error, 'NOTIFICATION_DIGEST_FAILED');
          logger.warn?.('Notification digest could not be scheduled', { digestId, error: normalized });
          failed.push({ digestId, error: normalized });
        }
      }
      return { flushed, failed };
    }
  };

  async function scheduleOnce(notification, at, digestId, principal) {
    await service.schedule(notification, at, {
      principal,
      ...(service.idempotency ? {
        idempotencyKey: digestId,
        idempotencyScope: { shared: true, scope: `digest:${digestId}` }
      } : {})
    });
  }
}

/** Default content; a combined digest is text only. Item text is passed as a variable so it is never treated as a template. */
function renderDigest({ items, total }) {
  if (total === 1) {
    const [{ subject, body, html, data }] = items;
    return { subject: subject && '{{ subject }}', body: '{{ body }}', html, variables: { subject, body }, data };
  }
  const lines = items.map(({ subject, body }) => `- ${[subject, body].filter(Boolean).join(': ')}`);
  if (total > items.length) {
    lines.push(`- and ${total - items.length} more`);
  }
  return { subject: `${total} new notifications`, body: '{{ lines }}', variables: { lines: lines.join('\n') } };
}
