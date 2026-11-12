import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import { inspectTlsCertificate } from '../src/security/dns-guard.js';

test('Certificate inspection connects to the same permitted port as the audited HTTPS URL', async (context) => {
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  const ports: number[] = [];
  context.mock.method(tls, 'connect', (options: { port: number }) => {
    ports.push(options.port);
    const socket = Object.assign(new EventEmitter(), {
      authorized: true, setTimeout: () => socket, end() {},
      getPeerCertificate: () => ({ valid_from: 'Jan 1 00:00:00 2020 GMT', valid_to: 'Jan 1 00:00:00 2030 GMT' }),
    });
    queueMicrotask(() => socket.emit('secureConnect'));
    return socket;
  });
  assert.equal((await inspectTlsCertificate('https://example.com/')).valid, true);
  assert.equal((await inspectTlsCertificate('https://example.com:80/')).valid, true);
  assert.deepEqual(ports, [443, 80]);
});

test('TLS inspection classifies actual socket timeout and certificate error paths differently', async (context) => {
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  let code = 'ETIMEDOUT';
  context.mock.method(tls, 'connect', () => {
    const socket = Object.assign(new EventEmitter(), { setTimeout: () => socket });
    queueMicrotask(() => socket.emit('error', Object.assign(new Error(`TLS failure: ${code}`), { code })));
    return socket;
  });
  const timeout = await inspectTlsCertificate('https://example.com/');
  assert.equal(timeout.checked, false);
  assert.equal(timeout.valid, undefined);
  assert.equal(timeout.errorCode, 'ETIMEDOUT');
  code = 'CERT_HAS_EXPIRED';
  const certificate = await inspectTlsCertificate('https://example.com/');
  assert.equal(certificate.checked, true);
  assert.equal(certificate.valid, false);
});

test('DNS failure does not establish invalid certificate', async (context) => {
  context.mock.method(dns, 'lookup', async () => { throw Object.assign(new Error('DNS unavailable'), { code: 'ENOTFOUND' }); });
  const result = await inspectTlsCertificate('https://example.com/');
  assert.equal(result.checked, false);
  assert.equal(result.valid, undefined);
  assert.match(result.error ?? '', /DNS/);
});

test('Missing certificate dates leave expiry unverified after a successful connection', async (context) => {
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  context.mock.method(tls, 'connect', () => {
    const socket = Object.assign(new EventEmitter(), {
      authorized: true, setTimeout: () => socket, end: () => undefined, getPeerCertificate: () => ({}),
    });
    queueMicrotask(() => socket.emit('secureConnect'));
    return socket;
  });
  const result = await inspectTlsCertificate('https://example.com/');
  assert.equal(result.checked, false);
  assert.equal(result.valid, undefined);
  assert.match(result.error ?? '', /dates were unavailable/);
});
