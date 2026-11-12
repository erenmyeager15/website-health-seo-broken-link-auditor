import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import https from 'node:https';
import { fetchAndParseSitemap } from '../src/crawler/robots-sitemap.js';

function sitemapTransport(context: TestContext, documents: Record<string, string>): string[] {
  const requested: string[] = [];
  context.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  context.mock.method(https, 'request', (url: URL, _options: unknown, callback: (response: EventEmitter) => void) => {
    requested.push(url.href);
    const request = Object.assign(new EventEmitter(), {
      setTimeout() {}, destroy() {}, end() {
        queueMicrotask(() => {
          const xml = documents[url.href];
          const response = Object.assign(new EventEmitter(), { statusCode: xml === undefined ? 404 : 200,
            headers: { 'content-type': 'application/xml' }, destroy() {} });
          callback(response);
          response.emit('data', Buffer.from(xml ?? ''));
          response.emit('end');
        });
      },
    });
    return request;
  });
  return requested;
}

test('Sitemap URLs decode named and numeric entities once, preserving literal CDATA', async (context) => {
  sitemapTransport(context, { 'https://example.com/sitemap.xml': `<urlset>
    <url><loc>https://example.com/?encoding=amp&amp;ok=1</loc></url>
    <url><loc>https://example.com/?encoding=decimal&#38;ok=1</loc></url>
    <url><loc>https://example.com/?encoding=hex&#x26;ok=1</loc></url>
    <url><loc><![CDATA[https://example.com/?literal=&amp;]]></loc></url>
    <url><loc>https://example.com/?literal=&amp;amp;</loc></url>
    </urlset>` });
  const urls = await fetchAndParseSitemap('https://example.com/sitemap.xml');
  assert.deepEqual([...urls].sort(), ['https://example.com/?encoding=amp&ok=1',
    'https://example.com/?encoding=decimal&ok=1', 'https://example.com/?encoding=hex&ok=1',
    'https://example.com/?literal=&amp;'].sort());
});

test('Escaped sitemap-index locations request the decoded child URL', async (context) => {
  const requested = sitemapTransport(context, {
    'https://example.com/sitemap.xml': '<sitemapindex><sitemap><loc>https://example.com/child.xml?a=1&amp;b=2</loc></sitemap></sitemapindex>',
    'https://example.com/child.xml?a=1&b=2': '<urlset><url><loc>https://example.com/product</loc></url></urlset>',
  });
  assert.deepEqual([...await fetchAndParseSitemap('https://example.com/sitemap.xml')], ['https://example.com/product']);
  assert.deepEqual(requested, ['https://example.com/sitemap.xml', 'https://example.com/child.xml?a=1&b=2']);
});

test('Duplicate index entries consume no unique-file slots in the sitemap graph budget', async (context) => {
  const requested = sitemapTransport(context, {
    'https://example.com/sitemap.xml': '<sitemapindex><sitemap><loc>https://example.com/a.xml</loc></sitemap><sitemap><loc>https://example.com/a.xml</loc></sitemap><sitemap><loc>https://example.com/b.xml</loc></sitemap></sitemapindex>',
    'https://example.com/a.xml': '<urlset><url><loc>https://example.com/a</loc></url></urlset>',
    'https://example.com/b.xml': '<urlset><url><loc>https://example.com/b</loc></url></urlset>',
  });
  const urls = await fetchAndParseSitemap('https://example.com/sitemap.xml', { maxSitemaps: 3 });
  assert.deepEqual([...urls].sort(), ['https://example.com/a', 'https://example.com/b']);
  assert.equal(requested.length, 3);
});

test('Entity declarations remain disabled and cannot produce sitemap crawl targets', async (context) => {
  const requested = sitemapTransport(context, { 'https://example.com/sitemap.xml':
    '<!DOCTYPE urlset [<!ENTITY target "https://example.com/private">]><urlset><url><loc>&target;</loc></url></urlset>' });
  assert.equal((await fetchAndParseSitemap('https://example.com/sitemap.xml')).size, 0);
  assert.deepEqual(requested, ['https://example.com/sitemap.xml']);
});

test('Sitemap graph limits, domain safety, and robots denial still bound all requests', async (context) => {
  const requested = sitemapTransport(context, { 'https://example.com/sitemap.xml':
    '<urlset><url><loc>https://outside.example/product</loc></url><url><loc>http://127.0.0.1/</loc></url><url><loc>https://example.com/one</loc></url><url><loc>https://example.com/two</loc></url></urlset>' });
  assert.deepEqual([...await fetchAndParseSitemap('https://example.com/sitemap.xml', { maxUrls: 1 })], ['https://example.com/one']);
  assert.equal((await fetchAndParseSitemap('https://example.com/denied.xml', { isRequestAllowed: async () => false })).size, 0);
  assert.deepEqual(requested, ['https://example.com/sitemap.xml']);
});
