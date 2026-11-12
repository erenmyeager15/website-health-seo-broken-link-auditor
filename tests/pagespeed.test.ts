import { test } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import { fetchPageSpeedMetrics, parsePageSpeedMetrics, redactApiKey } from '../src/audit/pagespeed.js';
type MockResponse = EventEmitter & { statusCode: number; headers: Record<string, string>; destroy(): void };

test('Missing, null, invalid and failed performance scores are unmeasured', () => {
  for (const score of [undefined, null, '0.5', NaN, -0.2, 1.1]) {
    const result = parsePageSpeedMetrics({ lighthouseResult: { categories: { performance: { score } } } });
    assert.equal(result.measured, false);
    assert.equal(result.labData, undefined);
  }
  assert.equal(parsePageSpeedMetrics({}).measured, false);
  assert.equal(parsePageSpeedMetrics({ lighthouseResult: { runtimeError: { code: 'NO_FCP' }, categories: { performance: { score: 0.5 } } } }).measured, false);
});

test('Genuine zero score and zero CLS are retained, missing timings stay unknown', () => {
  const result = parsePageSpeedMetrics({
    lighthouseResult: { categories: { performance: { score: 0 } }, audits: { 'cumulative-layout-shift': { numericValue: 0 } } },
    loadingExperience: { metrics: { CUMULATIVE_LAYOUT_SHIFT_SCORE: { percentile: 0 } } },
  });
  assert.equal(result.measured, true);
  assert.equal(result.labData?.performanceScore, 0);
  assert.equal(result.labData?.firstContentfulPaintMs, undefined);
  assert.equal(result.labData?.cumulativeLayoutShift, 0);
  assert.equal(result.fieldData?.cls, 0);
  assert.equal(result.fieldData?.available, true);
});

test('Aborted response skips cleanly instead of leaving a pending PageSpeed request', async (context) => {
  context.mock.method(https, 'get', (_url: unknown, _options: unknown, callback: (response: MockResponse) => void) => {
    const request = Object.assign(new EventEmitter(), { destroy() {} });
    queueMicrotask(() => {
      const response = Object.assign(new EventEmitter(), { statusCode: 200, headers: {}, destroy() {} });
      callback(response);
      response.emit('aborted');
      response.emit('error', new Error('Connection reset'));
    });
    return request;
  });
  const result = await fetchPageSpeedMetrics('https://example.com/');
  assert.equal(result.measured, false);
  assert.match(result.skipReason ?? '', /premature/);
});

test('A continuous response cannot extend the fixed PageSpeed deadline', async (context) => {
  let destroyed = false;
  context.mock.method(https, 'get', (_url: unknown, options: { signal: AbortSignal }, callback: (response: MockResponse) => void) => {
    const request = new EventEmitter();
    let interval: ReturnType<typeof setInterval>;
    options.signal.addEventListener('abort', () => {
      destroyed = true;
      clearInterval(interval);
      request.emit('error', options.signal.reason);
    }, { once: true });
    queueMicrotask(() => {
      const response = Object.assign(new EventEmitter(), { statusCode: 200, headers: {}, destroy() { clearInterval(interval); } });
      callback(response);
      interval = setInterval(() => response.emit('data', Buffer.from(' ')), 3);
    });
    return request;
  });
  const result = await fetchPageSpeedMetrics('https://example.com/', undefined, 30);
  assert.equal(result.measured, false);
  assert.equal(destroyed, true);
  assert.match(result.skipReason ?? '', /deadline/);
});

test('HTTP failures and malformed responses do not leak trimmed or encoded API keys', async (context) => {
  const key = '  secret+key  ';
  assert.equal(redactApiKey('key=secret%2Bkey and secret+key', key).includes('secret'), false);
  context.mock.method(https, 'get', (_url: unknown, _options: unknown, callback: (response: MockResponse) => void) => {
    const request = new EventEmitter();
    queueMicrotask(() => {
      const response = Object.assign(new EventEmitter(), { statusCode: 200, headers: {}, destroy() {} });
      callback(response);
      response.emit('data', Buffer.from('invalid secret+key'));
      response.emit('end');
    });
    return request;
  });
  const result = await fetchPageSpeedMetrics('https://example.com/', key);
  assert.equal(JSON.stringify(result).includes('secret'), false);
  assert.equal(result.measured, false);
});
