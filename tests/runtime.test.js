import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import test from 'node:test';
import { loadConfig, requireJwtSecret } from '../src/shared/config.js';
import { chaosFromEnv } from '../src/shared/chaos.js';
import {
  createBackgroundWorker,
  createGracefulShutdown,
  createHealthRegistry,
  createMetricsRegistry,
  createOpsServer,
  registerProcessMetrics
} from '../src/runtime/index.js';

function fakeTimers() {
  const timers = new Map();
  let id = 0;
  return {
    setIntervalImpl(fn) {
      id += 1;
      timers.set(id, fn);
      return id;
    },
    clearIntervalImpl(handle) {
      timers.delete(handle);
    },
    tick() {
      for (const fn of [...timers.values()]) {
        fn();
      }
    },
    get size() {
      return timers.size;
    }
  };
}

test('background worker validates its options', () => {
  assert.throws(() => createBackgroundWorker(), TypeError);
  assert.throws(() => createBackgroundWorker({ handler: () => {}, intervalMs: 0 }), TypeError);
  assert.throws(() => createBackgroundWorker({ handler: () => {}, timeoutMs: -1 }), TypeError);
});

test('background worker runs on demand and reports the result', async () => {
  const contexts = [];
  const worker = createBackgroundWorker({
    name: 'digest',
    handler: (context) => {
      contexts.push(context);
      return 'ok';
    }
  });

  const run = await worker.runOnce({ reason: 'manual-trigger' });
  assert.equal(run.status, 'completed');
  assert.equal(run.result, 'ok');
  assert.equal(contexts[0].trigger, 'manual');
  assert.equal(contexts[0].reason, 'manual-trigger');
  assert.equal(contexts[0].name, 'digest');

  const stats = worker.getStats();
  assert.equal(stats.runs, 1);
  assert.equal(stats.failures, 0);
  assert.equal(stats.running, false);
  assert.ok(stats.lastDurationMs >= 0);
});

test('background worker skips overlapping runs', async () => {
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const worker = createBackgroundWorker({ handler: () => gate });

  const first = worker.runOnce();
  assert.equal(worker.isRunning(), true);
  const second = await worker.runOnce();
  assert.equal(second.status, 'skipped');

  release();
  assert.equal((await first).status, 'completed');
  assert.equal(worker.getStats().skipped, 1);
});

test('background worker throws normalized errors unless onError is supplied', async () => {
  const strict = createBackgroundWorker({ handler: () => { throw new Error('boom'); } });
  await assert.rejects(() => strict.runOnce(), (error) => error.code === 'BACKGROUND_WORKER_FAILED' && error.message === 'boom');
  assert.equal(strict.getStats().failures, 1);

  const seen = [];
  const lenient = createBackgroundWorker({
    handler: () => { throw new Error('boom'); },
    onError: (error) => seen.push(error)
  });
  const run = await lenient.runOnce();
  assert.equal(run.status, 'failed');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].code, 'BACKGROUND_WORKER_FAILED');
});

test('background worker fails runs that exceed timeoutMs', async () => {
  const worker = createBackgroundWorker({
    handler: () => new Promise(() => {}),
    timeoutMs: 5
  });

  await assert.rejects(() => worker.runOnce(), (error) => error.code === 'BACKGROUND_WORKER_FAILED' && /timed out after 5ms/.test(error.message));
  assert.equal(worker.isRunning(), false);
});

test('background worker can be scheduled on an interval and stopped', async () => {
  const timers = fakeTimers();
  let runs = 0;
  const worker = createBackgroundWorker({
    handler: () => { runs += 1; },
    intervalMs: 1_000,
    runOnStart: true,
    setIntervalImpl: timers.setIntervalImpl,
    clearIntervalImpl: timers.clearIntervalImpl
  });

  assert.equal(worker.isStarted(), false);
  worker.start();
  worker.start();
  assert.equal(timers.size, 1);
  assert.equal(worker.isStarted(), true);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(runs, 1);

  timers.tick();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(runs, 2);

  worker.stop();
  assert.equal(worker.isStarted(), false);
  timers.tick();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(runs, 2);
});

test('interval runs do not reject when the handler fails', async () => {
  const timers = fakeTimers();
  const worker = createBackgroundWorker({
    handler: () => { throw new Error('boom'); },
    setIntervalImpl: timers.setIntervalImpl,
    clearIntervalImpl: timers.clearIntervalImpl
  });

  worker.start();
  timers.tick();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(worker.getStats().failures, 1);
  worker.stop();
});

test('health registry caches readiness checks and reports failures and draining', async () => {
  let now = 1_000;
  let criticalHealthy = true;
  const health = createHealthRegistry({ cacheMs: 100, now: () => now });
  let checks = 0;
  health.register('database', () => {
    checks += 1;
    return criticalHealthy;
  });
  health.register('optional', () => false, { critical: false });

  assert.equal((await health.ready()).status, 'unready');
  health.markStarted();
  now += 101;
  assert.equal((await health.ready()).status, 'ok');
  assert.equal(checks, 2);
  assert.equal((await health.ready()).status, 'ok');
  assert.equal(checks, 2);

  now += 101;
  criticalHealthy = false;
  assert.equal((await health.ready()).status, 'unready');
  health.beginDraining();
  assert.deepEqual(await health.ready(), { status: 'draining', checks: [] });
  assert.equal(health.live().status, 'draining');
});

test('health registry marks timed-out checks unhealthy', async () => {
  const health = createHealthRegistry({ checkTimeoutMs: 5 });
  health.register('slow', () => new Promise((resolve) => setTimeout(resolve, 20)));
  health.markStarted();

  const result = await health.ready();
  assert.equal(result.status, 'unready');
  assert.equal(result.checks[0].error, 'HEALTH_CHECK_FAILED');
});

test('metrics registry renders bounded series and process metrics', () => {
  const metrics = createMetricsRegistry({ maxSeriesPerMetric: 1 });
  const requests = metrics.counter('requests_total', 'HTTP requests');
  requests.inc({ route: '/first' });
  requests.inc({ route: '/second' });
  const duration = metrics.histogram('request_duration_seconds', 'Request duration', { buckets: [1] });
  duration.observe(0.5);
  const collect = registerProcessMetrics(metrics, {
    processRef: { memoryUsage: () => ({ heapUsed: 1, heapTotal: 2, rss: 3, external: 4 }), uptime: () => 5 }
  });
  collect();

  const output = metrics.render();
  assert.match(output, /requests_total\{route="\/first"\} 1/);
  assert.match(output, /requests_total\{overflow="true"\} 1/);
  assert.match(output, /request_duration_seconds_bucket\{le="1"\} 1/);
  assert.match(output, /process_heap_used_bytes 1/);
  metrics.reset();
  assert.doesNotMatch(metrics.render(), /requests_total\{/);
});

test('ops server exposes probes and metrics and closes cleanly', async () => {
  const health = createHealthRegistry();
  health.register('database', () => true);
  health.markStarted();
  const metrics = createMetricsRegistry();
  metrics.counter('jobs_total', 'Completed jobs').inc();
  let collections = 0;
  const ops = createOpsServer({ health, metrics, collect: () => { collections += 1; }, port: 0, host: '127.0.0.1' });
  await ops.start();
  const address = ops.server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const startup = await fetch(`${baseUrl}/startupz`);
    assert.equal(startup.status, 200);
    assert.deepEqual(await startup.json(), { status: 'ok' });

    const readiness = await fetch(`${baseUrl}/readyz`);
    assert.equal(readiness.status, 200);
    assert.equal((await readiness.json()).status, 'ok');

    const liveness = await fetch(`${baseUrl}/livez`);
    assert.equal(liveness.status, 200);
    assert.equal((await liveness.json()).status, 'ok');

    const scrape = await fetch(`${baseUrl}/metrics`);
    assert.equal(scrape.status, 200);
    assert.match(await scrape.text(), /jobs_total 1/);
    assert.equal(collections, 1);

    assert.equal((await fetch(`${baseUrl}/missing`)).status, 404);
    assert.equal((await fetch(baseUrl, { method: 'POST' })).status, 405);
  } finally {
    const closed = once(ops.server, 'close');
    await ops.close();
    await closed;
  }
});

test('ops server maps startup, readiness, and metrics failures to 503 and 500', async () => {
  const health = createHealthRegistry({ cacheMs: 0 });
  health.register('database', () => false);
  const metrics = { render: () => { throw new Error('render failed'); } };
  const ops = createOpsServer({ health, metrics, port: 0, host: '127.0.0.1' });
  await ops.start();
  const baseUrl = `http://127.0.0.1:${ops.server.address().port}`;

  try {
    const startup = await fetch(`${baseUrl}/startupz`);
    assert.equal(startup.status, 503);
    assert.deepEqual(await startup.json(), { status: 'starting' });

    health.markStarted();
    const failed = await fetch(`${baseUrl}/readyz`);
    assert.equal(failed.status, 503);
    const failedBody = await failed.json();
    assert.equal(failedBody.status, 'unready');
    assert.equal(failedBody.checks[0].status, 'fail');

    health.beginDraining();
    const draining = await fetch(`${baseUrl}/readyz`);
    assert.equal(draining.status, 503);
    assert.deepEqual(await draining.json(), { status: 'draining', checks: [] });

    const scrape = await fetch(`${baseUrl}/metrics`);
    assert.equal(scrape.status, 500);
    assert.deepEqual(await scrape.json(), { error: { code: 'METRICS_RENDER_FAILED', status: 500 } });
  } finally {
    await ops.close();
  }
});

test('graceful shutdown exits 0 or 1 on signals and removes listeners', async () => {
  for (const { timesOut, outcome, code } of [
    { timesOut: false, outcome: 'closed', code: 0 },
    { timesOut: true, outcome: 'timeout', code: 1 }
  ]) {
    const processRef = new EventEmitter();
    let exit;
    const exited = new Promise((resolve) => { exit = resolve; });
    const shutdown = createGracefulShutdown({ gracePeriodMs: 20, processRef, exit });
    let releaseHook;
    shutdown.onShutdown('hook', () => timesOut ? new Promise((resolve) => { releaseHook = resolve; }) : undefined);
    shutdown.listen();
    assert.equal(processRef.listenerCount('SIGTERM'), 1);
    assert.equal(processRef.listenerCount('SIGINT'), 1);

    let watchdog;
    // Keep the loop alive for the unref'd deadline and bound failures.
    const deadline = new Promise((_, reject) => {
      watchdog = setTimeout(() => reject(new Error('shutdown did not exit')), 5_000);
    });
    try {
      processRef.emit('SIGTERM');

      assert.equal(await Promise.race([exited, deadline]), code);
      assert.equal(await shutdown.shutdown(), outcome);
      assert.equal(processRef.listenerCount('SIGTERM'), 0);
      assert.equal(processRef.listenerCount('SIGINT'), 0);
    } finally {
      clearTimeout(watchdog);
      releaseHook?.();
    }
  }
});

test('graceful shutdown drains health and closes hooks in reverse order', async () => {
  const events = [];
  const health = { beginDraining: () => events.push('draining') };
  const shutdown = createGracefulShutdown({ health, gracePeriodMs: 1_000 });
  shutdown.onShutdown('first', () => events.push('first'));
  shutdown.onShutdown('second', () => events.push('second'));

  assert.equal(await shutdown.shutdown(), 'closed');
  assert.deepEqual(events, ['draining', 'second', 'first']);
  assert.equal(await shutdown.shutdown(), 'closed');
});

test('configuration reads environment values and validates the JWT secret', () => {
  const config = loadConfig({
    NODE_ENV: 'production',
    PLATFORM_JWT_SECRET: 'a'.repeat(32),
    PLATFORM_JWT_ACCESS_TTL_SECONDS: '600',
    PLATFORM_DEFAULT_LOCALE: 'fr-CA'
  });

  assert.equal(config.environment, 'production');
  assert.equal(config.auth.accessTokenTtlSeconds, 600);
  assert.equal(config.auth.refreshTokenTtlSeconds, 2_592_000);
  assert.equal(config.profile.defaultLocale, 'fr-CA');
  assert.equal(requireJwtSecret(config), 'a'.repeat(32));
  assert.throws(() => requireJwtSecret(loadConfig({})), /PLATFORM_JWT_SECRET/);
  assert.equal(loadConfig({}).environment, 'development');
  assert.equal(loadConfig({ PLATFORM_ENV: 'staging', NODE_ENV: 'production' }).environment, 'staging');
  assert.equal(loadConfig({ PLATFORM_ENV: '', NODE_ENV: 'production' }).environment, '');
});

test('chaos environment precedence and production safeguards', async () => {
  const enabled = { PLATFORM_CHAOS_ENABLED: 'true', PLATFORM_CHAOS_FAILURE_RATE: '1' };
  assert.equal(chaosFromEnv({ NODE_ENV: 'staging' }).enabled, false);

  for (const env of [
    { NODE_ENV: 'production' },
    { NODE_ENV: 'prod' },
    { PLATFORM_ENV: 'production', NODE_ENV: 'staging' },
    { PLATFORM_ENV: 'prod', NODE_ENV: 'staging' }
  ]) {
    const chaos = chaosFromEnv({ ...enabled, ...env });
    assert.equal(chaos.enabled, false);
    assert.equal(chaos.arm(), false);
    assert.equal(await chaos.run(() => 'ok'), 'ok');
  }

  const staging = chaosFromEnv({ ...enabled, PLATFORM_ENV: 'staging', NODE_ENV: 'production' }, { random: () => 0 });
  assert.equal(staging.enabled, true);
  await assert.rejects(() => staging.run(() => 'ok'), (error) => error.code === 'CHAOS_INJECTED_FAILURE');

  const empty = chaosFromEnv({ ...enabled, PLATFORM_ENV: '', NODE_ENV: 'production' });
  assert.equal(empty.enabled, true);

  const overridden = chaosFromEnv({ ...enabled, NODE_ENV: 'production' }, { allowInProduction: true, random: () => 0 });
  assert.equal(overridden.enabled, true);
  await assert.rejects(() => overridden.run(() => 'ok'), (error) => error.code === 'CHAOS_INJECTED_FAILURE');
});
