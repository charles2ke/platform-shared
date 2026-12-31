import { randomUUID } from 'node:crypto';
import { createError, normalizeError } from './errors.js';
import { noopLogger } from './logger.js';
import { redact } from './redaction.js';

export const AUDIT_OUTCOME = Object.freeze({
  SUCCESS: 'success',
  FAILURE: 'failure',
  DENIED: 'denied'
});

/**
 * @typedef {{id: string, at: string, action: string, outcome: string, actor?: string, target?: string, code?: string, details?: any}} AuditEvent
 * @typedef {{action: string, outcome?: string, actor?: string, target?: string, code?: string, details?: any}} AuditInput
 * @typedef {{record: (event: AuditEvent) => unknown}} AuditSinkLike
 * @typedef {{record: (input: AuditInput) => AuditEvent, run: <T>(input: AuditInput, operation: () => Promise<T>|T, options?: {deniedOnly?: boolean, describe?: (result: T) => Partial<AuditInput>}) => Promise<T>}} Auditor
 */

/** Contract for audit sinks (database table, append-only log, SIEM forwarder). */
export class AuditSink {
  /** @param {AuditEvent} event @returns {unknown} */
  record(event) {
    throw createError('AUDIT_SINK_NOT_IMPLEMENTED', 'AuditSink.record() must be implemented', { status: 500 });
  }
}

/** Bounded sink for tests and local development; the oldest events are dropped. */
export class InMemoryAuditSink extends AuditSink {
  /** @type {AuditEvent[]} */
  events = [];
  #maxEvents;

  /** @param {{maxEvents?: number}} [options] */
  constructor({ maxEvents = 1_000 } = {}) {
    super();
    this.#maxEvents = maxEvents;
  }

  /** @param {AuditEvent} event */
  record(event) {
    this.events.push(event);
    if (this.events.length > this.#maxEvents) {
      this.events.shift();
    }
  }
}

const AUDITOR = Symbol('auditor');

/**
 * Turns a sink into the auditor used by services. Event details are redacted.
 * A failing sink is logged and never changes the outcome of the audited
 * operation, so a sink that must not lose events needs its own durable buffer.
 *
 * @param {AuditSinkLike} [sink] Omit to disable auditing.
 * @param {{logger?: {warn?: Function}, now?: () => Date}} [options]
 * @returns {Auditor}
 */
export function createAuditor(sink, { logger = noopLogger, now = () => new Date() } = {}) {
  if (sink?.[AUDITOR]) {
    return /** @type {any} */ (sink);
  }
  if (sink !== undefined && typeof sink?.record !== 'function') {
    throw createError('AUDIT_INVALID_SINK', 'An audit sink must implement record()', { status: 500 });
  }

  function failed(error) {
    logger.warn?.('Audit sink failed', { error: normalizeError(error, 'AUDIT_SINK_FAILED') });
  }

  const auditor = {
    [AUDITOR]: true,
    record({ outcome = AUDIT_OUTCOME.SUCCESS, details, ...input }) {
      const event = { id: randomUUID(), at: now().toISOString(), ...input, outcome, ...(details === undefined ? {} : { details: redact(details) }) };
      try {
        Promise.resolve(sink?.record(event)).catch(failed);
      } catch (error) {
        failed(error);
      }
      return event;
    },
    async run(input, operation, { deniedOnly = false, describe } = {}) {
      let result;
      try {
        result = await operation();
      } catch (error) {
        const { code, status } = normalizeError(error);
        const outcome = status === 401 || status === 403 ? AUDIT_OUTCOME.DENIED : AUDIT_OUTCOME.FAILURE;
        if (!deniedOnly || outcome === AUDIT_OUTCOME.DENIED) {
          auditor.record({ ...input, outcome, code });
        }
        throw error;
      }
      if (!deniedOnly) {
        auditor.record({ ...input, ...describe?.(result) });
      }
      return result;
    }
  };
  return auditor;
}
