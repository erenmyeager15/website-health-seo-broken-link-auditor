import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import https from 'node:https';
import { gzipSync, deflateSync, brotliCompressSync } from 'node:zlib';
import { isHtmlContentType, loadPageHtml } from '../src/audit/page-context.js';
import { createSecureAgents, secureFetchPage } from '../src/security/dns-guard.js';

function responseTransport(context: TestContext, body: Buffer, encoding?: string | string[]): void {
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  context.mock.method(https, 'request', (_url: URL, _options: unknown, callback: (response: EventEmitter) => void) => {
    const request = Object.assign(new EventEmitter(), {
      setTimeout() {}, destroy() {}, end() {
        queueMicrotask(() => {
          const response = Object.assign(new EventEmitter(), { statusCode: 200,
            headers: { 'content-type': 'text/html', ...(encoding ? { 'content-encoding': encoding } : {}) }, destroy() {} });
          callback(response);
          response.emit('data', body);
          response.emit('end');
        });
      },
    });
    return request;
  });
}

async function fetchResponse(context: TestContext, body: Buffer, encoding?: string | string[], maxBytes?: number) {
  responseTransport(context, body, encoding);
  const agents = createSecureAgents();
  try { return await secureFetchPage('https://example.com/', { agents, allowedRegistrableDomain: 'example.com', maxBytes }); }
  finally { agents.httpAgent.destroy(); agents.httpsAgent.destroy(); }
}

test('HTML MIME matching accepts exact essences and rejects names appearing only in parameters or suffixes', () => {
  for (const type of ['text/html', 'TEXT/HTML; charset="UTF-8"', 'application/xhtml+xml; charset=utf-8']) {
    assert.equal(isHtmlContentType(type), true, type);
  }
  for (const type of ['application/json; profile="text/html"', 'text/htmlish', 'application/xhtml+xmlish',
    'text/plain; note="application/xhtml+xml"', 'application/text/html', '', 'invalid']) {
    assert.equal(isHtmlContentType(type), false, type);
  }
  assert.equal(loadPageHtml(Buffer.from('<title>Not HTML</title>'), 'application/json; profile="text/html"')('title').length, 0);
});

test('Encoding precedence retains HTTP declarations, BOMs, meta pragmas and the UTF-8 fallback', () => {
  const latin = Buffer.from('<meta charset="utf-8"><title>Caf\xe9 \x93agency\x94</title>', 'latin1');
  assert.equal(loadPageHtml(latin, 'text/html; charset="ISO-8859-1"')('title').text(), 'Café “agency”');
  const meta = Buffer.from('<meta http-equiv="Content-Type" content="text/html; charset=windows-1252"><title>Caf\xe9</title>', 'latin1');
  assert.equal(loadPageHtml(meta, 'text/html')('title').text(), 'Café');
  assert.equal(loadPageHtml(meta, 'text/html; charset=not-a-real-encoding')('title').text(), 'Café');
  const utf8 = Buffer.from('<title>Café</title>');
  assert.equal(loadPageHtml(utf8, 'text/html')('title').text(), 'Café');
  assert.equal(loadPageHtml(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), utf8]), 'text/html; charset=windows-1252')('title').text(), 'Café');
  const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('<title>Café</title>', 'utf16le')]);
  assert.equal(loadPageHtml(utf16, 'text/html; charset=utf-8')('title').text(), 'Café');
});

test('Secure page fetching reverses all supported coding layers and preserves decompressed bytes', async (context) => {
  const original = Buffer.from('<html><title>Compressed fixture</title></html>');
  const variants: Array<[Buffer, string | string[] | undefined]> = [
    [original, undefined], [original, 'identity'], [gzipSync(original), 'gzip'],
    [brotliCompressSync(gzipSync(original)), ' GZIP, BR '],
    [gzipSync(deflateSync(original)), 'deflate, gzip'],
    [gzipSync(brotliCompressSync(original)), 'br, gzip'],
    [brotliCompressSync(gzipSync(original)), ['gzip', 'br']],
    [brotliCompressSync(gzipSync(deflateSync(original))), 'deflate, gzip, br'],
  ];
  for (const [body, encoding] of variants) {
    const result = await fetchResponse(context, body, encoding);
    assert.equal(result.statusCode, 200);
    assert.equal(result.body, original.toString('utf8'));
    assert.deepEqual(result.bodyBytes, original);
  }
});

test('Both final and intermediate decompression outputs retain the bounded body limit', async (context) => {
  const expanded = brotliCompressSync(gzipSync(Buffer.alloc(100_000, 65)));
  await assert.rejects(fetchResponse(context, expanded, 'gzip, br', 64 * 1024), /larger than|too large|limit/i);
  const paddedGzip = Buffer.concat([gzipSync(Buffer.from('Small final body')), Buffer.alloc(80_000)]);
  await assert.rejects(fetchResponse(context, brotliCompressSync(paddedGzip), 'gzip, br', 64 * 1024), /larger than|too large|limit/i);
});

test('Unsupported codings and excessive layers reject the response without returning partial decoded text', async (context) => {
  await assert.rejects(fetchResponse(context, Buffer.from('Untrusted body'), 'gzip, zstd'), /Unsupported content encoding/);
  await assert.rejects(fetchResponse(context, Buffer.from('Untrusted body'), 'identity, identity, identity, identity'), /3-layer safety limit/);
});
