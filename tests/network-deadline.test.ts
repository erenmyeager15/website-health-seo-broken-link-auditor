import { test } from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { withDeadline } from '../src/network/deadline.js';
import { createSecureAgents, secureCheckUrlStatus, secureFetchPage } from '../src/security/dns-guard.js';
type MockResponse = EventEmitter & { statusCode: number; headers: Record<string, string>; destroy(): void };

test('Deadline returns when an operation ignores cancellation and aborts the signal', async () => {
  let signal: AbortSignal | undefined;
  await assert.rejects(withDeadline(async (value) => {
    signal = value;
    return await new Promise(() => {});
  }, 20, 'Stuck operation'), /deadline/);
  assert.equal(signal?.aborted, true);
  assert.equal(await withDeadline(async () => 42, 100, 'Fast operation'), 42);
});

test('Expired DNS work cannot make a later link status request', async (context) => {
  context.mock.method(dns, 'lookup', async () => {
    await delay(60);
    return [{ address: '93.184.216.34', family: 4 }];
  });
  let requests = 0;
  context.mock.method(https, 'request', () => { requests++; throw new Error('No request should start after deadline.'); });
  const result = await secureCheckUrlStatus('https://example.com/', 'HEAD', { timeoutMs: 20 });
  assert.match(result.errorMessage ?? '', /deadline/);
  await delay(80);
  assert.equal(requests, 0);
});

test('Slow streaming page is aborted even while data keeps arriving', async (context) => {
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  let destroyed = false;
  context.mock.method(https, 'request', (_url: unknown, options: { signal: AbortSignal }, callback: (response: MockResponse) => void) => {
    const request = new EventEmitter();
    let interval: ReturnType<typeof setInterval>;
    const response = Object.assign(new EventEmitter(), { statusCode: 200, headers: { 'content-type': 'text/html' }, destroy() { clearInterval(interval); } });
    const destroyRequest = (error: Error) => { destroyed = true; clearInterval(interval); request.emit('error', error); };
    Object.assign(request, {
      setTimeout() {},
      end() { queueMicrotask(() => { callback(response); interval = setInterval(() => response.emit('data', Buffer.from('x')), 10); }); },
      destroy: destroyRequest,
    });
    options.signal.addEventListener('abort', () => destroyRequest(options.signal.reason), { once: true });
    return request;
  });
  const agents = createSecureAgents();
  try {
    await assert.rejects(secureFetchPage('https://example.com/', { agents, allowedRegistrableDomain: 'example.com', timeoutMs: 1_000 }), /deadline/);
    assert.equal(destroyed, true);
  } finally { agents.httpAgent.destroy(); agents.httpsAgent.destroy(); }
});
