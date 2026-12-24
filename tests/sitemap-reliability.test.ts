import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import https from 'node:https';
import { gzipSync, deflateSync, brotliCompressSync } from 'node:zlib';
import { fetchRobotsTxt, isAllowedByRobotsTxt, fetchSitemapGraph, robotsPolicyForResponse } from '../src/crawler/robots-sitemap.js';

interface Document { body: Buffer | string; headers?: Record<string, string | string[] | undefined>; status?: number }
function transport(context: TestContext, documents: Record<string, Document>): string[] {
  const requests: string[] = [];
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  context.mock.method(https, 'request', (url: URL, _options: unknown, callback: (response: EventEmitter) => void) => {
    requests.push(url.href);
    return Object.assign(new EventEmitter(), {
      setTimeout() {}, destroy() {}, end() {
        queueMicrotask(() => {
          const document = documents[url.href];
          const response = Object.assign(new EventEmitter(), {
            statusCode: document?.status ?? (document ? 200 : 404), headers: document?.headers ?? {}, destroy() {},
          });
          callback(response);
          response.emit('data', Buffer.from(document?.body ?? ''));
          response.emit('end');
        });
      },
    });
  });
  return requests;
}

const root = 'https://example.com/sitemap.xml';
const robots = 'https://example.com/robots.txt';
const xml = '<urlset><url><loc>https://example.com/one</loc></url></urlset>';
const index = '<sitemapindex><sitemap><loc>https://example.com/a.xml</loc></sitemap><sitemap><loc>https://example.com/b.xml</loc></sitemap></sitemapindex>';

test('Robots transport codings retain restrictions and sitemap declarations after redirects', async (context) => {
  const body = Buffer.from('User-agent: *\nDisallow: /private\nSitemap: https://example.com/sitemap.xml');
  const variants: Array<[Buffer, string | string[] | undefined]> = [
    [body, undefined], [gzipSync(body), 'gzip'], [deflateSync(body), 'deflate'],
    [brotliCompressSync(body), 'br'], [brotliCompressSync(gzipSync(body)), ['gzip', 'br']],
  ];
  for (const [bytes, coding] of variants) {
    const requests = transport(context, {
      [robots]: { status: 302, headers: { location: '/policy.txt' }, body: '' },
      'https://example.com/policy.txt': { body: bytes, headers: { 'content-encoding': coding } },
    });
    const policy = await fetchRobotsTxt('https://example.com/');
    assert.equal(isAllowedByRobotsTxt('https://example.com/private', policy), false);
    assert.equal(isAllowedByRobotsTxt('https://example.com/public', policy), true);
    assert.deepEqual(policy.sitemapUrls, [root]);
    assert.deepEqual(requests, [robots, 'https://example.com/policy.txt']);
  }
});

test('Unreadable, unsupported and oversized robots responses fail closed', async (context) => {
  const oversized = gzipSync(Buffer.from(`User-agent: *\nAllow: /\n#${'x'.repeat(1024 * 1024)}`));
  const variants: Document[] = [
    { body: 'not gzip', headers: { 'content-encoding': 'gzip' } },
    { body: 'User-agent: *\nAllow: /', headers: { 'content-encoding': 'zstd' } },
    { body: 'User-agent: *\nAllow: /', headers: { 'content-encoding': 'identity, identity, identity, identity' } },
    { body: Buffer.from([0xff, 0xfe, 0xfd]) },
    { body: oversized, headers: { 'content-encoding': 'gzip' } },
  ];
  for (const document of variants) {
    transport(context, { [robots]: document });
    assert.equal(isAllowedByRobotsTxt('https://example.com/public', await fetchRobotsTxt('https://example.com/')), false);
  }
  transport(context, { [robots]: { body: gzipSync(Buffer.alloc(0)), headers: { 'content-encoding': 'gzip' } } });
  assert.equal(isAllowedByRobotsTxt('https://example.com/public', await fetchRobotsTxt('https://example.com/')), true);
});

test('Sitemaps decode HTTP codings and gzip files without double decoding suffixes', async (context) => {
  const bytes = Buffer.from(xml);
  const variants: Document[] = [
    { body: bytes }, { body: gzipSync(bytes) },
    { body: gzipSync(bytes), headers: { 'content-encoding': 'gzip' } },
    { body: brotliCompressSync(gzipSync(bytes)), headers: { 'content-encoding': 'gzip, br' } },
    { body: brotliCompressSync(gzipSync(bytes)), headers: { 'content-encoding': 'br' } },
    { body: gzipSync(gzipSync(bytes)), headers: { 'content-encoding': 'gzip' } },
  ];
  for (const document of variants) {
    transport(context, { 'https://example.com/sitemap.xml.gz': document });
    const result = await fetchSitemapGraph('https://example.com/sitemap.xml.gz');
    assert.deepEqual([...result.urls], ['https://example.com/one']);
    assert.equal(result.complete, true);
  }
});

test('Decompressed sitemap sizes count toward the graph-wide byte budget', async (context) => {
  const first = `${xml}\n<!--${'a'.repeat(300)}-->`;
  const requests = transport(context, {
    [root]: { body: index },
    'https://example.com/a.xml': { body: gzipSync(Buffer.from(first)) },
    'https://example.com/b.xml': { body: xml },
  });
  const result = await fetchSitemapGraph(root, { maxTotalBytes: Buffer.byteLength(index) + Buffer.byteLength(first) });
  assert.equal(result.complete, false);
  assert.equal(result.limitReached, true);
  assert.deepEqual([...result.urls], ['https://example.com/one']);
  assert.deepEqual(requests, [root, 'https://example.com/a.xml']);
});

test('Sitemap compression bombs, unknown codings and malformed XML cannot supply URLs', async (context) => {
  const padded = `${xml}\n<!--${'a'.repeat(5000)}-->`;
  const intermediate = brotliCompressSync(Buffer.concat([gzipSync(Buffer.from(xml)), Buffer.alloc(5000)]));
  const variants: Document[] = [
    { body: gzipSync(Buffer.from(padded)) },
    { body: gzipSync(Buffer.from(padded)), headers: { 'content-encoding': 'gzip' } },
    { body: intermediate, headers: { 'content-encoding': 'gzip, br' } },
    { body: xml, headers: { 'content-encoding': 'unknown' } },
    { body: xml.replace('</urlset>', '</invalid>') },
    { body: `<!DOCTYPE urlset [<!ENTITY injected "https://example.com/private">]>${xml}` },
    { body: '<html><body>Not a sitemap</body></html>' },
  ];
  for (const document of variants) {
    transport(context, { [root]: document });
    const result = await fetchSitemapGraph(root, { maxTotalBytes: 1000 });
    assert.equal(result.complete, false);
    assert.equal(result.failedSitemaps, 1);
    assert.equal(result.urls.size, 0);
  }
});

test('Only speculative missing roots establish absence; failed or missing declared files stay incomplete', async (context) => {
  for (const status of [302, 403, 404, 410, 429, 500]) {
    transport(context, { [root]: { status, body: '' } });
    const declared = await fetchSitemapGraph(root);
    assert.equal(declared.complete, false, String(status));
    assert.equal(declared.failedSitemaps, 1);
    const speculative = await fetchSitemapGraph(root, { allowMissingRoot: true });
    assert.equal(speculative.complete, [404, 410].includes(status), String(status));
  }
  transport(context, { [root]: { body: index }, 'https://example.com/a.xml': { body: xml } });
  const childMissing = await fetchSitemapGraph(root, { allowMissingRoot: true });
  assert.deepEqual([...childMissing.urls], ['https://example.com/one']);
  assert.equal(childMissing.complete, false);
  assert.equal(childMissing.failedSitemaps, 1);
});

test('Exact sitemap limits permit complete discovery; omitted unique entries mark incomplete coverage', async (context) => {
  const two = xml.replace('</urlset>', '<url><loc>https://example.com/two</loc></url></urlset>');
  transport(context, { [root]: { body: xml } });
  assert.equal((await fetchSitemapGraph(root, { maxUrls: 1 })).complete, true);
  transport(context, { [root]: { body: two } });
  const limited = await fetchSitemapGraph(root, { maxUrls: 1 });
  assert.equal(limited.complete, false);
  assert.equal(limited.limitReached, true);
  const requests = transport(context, {
    [root]: { body: index }, 'https://example.com/a.xml': { body: xml }, 'https://example.com/b.xml': { body: xml },
  });
  const files = await fetchSitemapGraph(root, { maxSitemaps: 2 });
  assert.equal(files.complete, false);
  assert.equal(files.limitReached, true);
  assert.deepEqual(requests, [root, 'https://example.com/a.xml']);
});

test('Sitemap redirects and robots denials retain scope and never request prohibited targets', async (context) => {
  const requests = transport(context, { [root]: { status: 302, body: '', headers: { location: 'http://127.0.0.1/admin' } } });
  const unsafe = await fetchSitemapGraph(root);
  assert.equal(unsafe.complete, false);
  assert.deepEqual(requests, [root]);
  assert.equal((await fetchSitemapGraph(root, { isRequestAllowed: async () => false })).complete, false);
  assert.deepEqual(requests, [root]);
});

test('Unexpected robots policy or refusal fails closed',()=>{
 for(const [status,body] of [[400,''],[401,''],[403,''],[429,''],[500,''],[200,'<html>Sign in</html>']] as const)
  assert.equal(isAllowedByRobotsTxt('https://example.com/public',robotsPolicyForResponse(status,body,robots)),false);
 for(const status of [404,410])assert.equal(isAllowedByRobotsTxt('https://example.com/public',robotsPolicyForResponse(status,'',robots)),true);
});
