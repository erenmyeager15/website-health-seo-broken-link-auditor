import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AuditSummary, BaselineStore, PageAuditRecord } from '../src/types.js';

interface FixtureResult { rows: PageAuditRecord[]; summary?: AuditSummary; baseline?: BaselineStore; failures: string[]; requests: string[]; html?: string }
async function runFixture(scenario: string, baseline?: BaselineStore): Promise<FixtureResult> {
  const { stdout } = await promisify(execFile)(process.execPath, [fileURLToPath(new URL('./fixtures/actor-harness.js', import.meta.url))], {
    env: { ...process.env, APIFY_IS_AT_HOME: '0', SEO_DEBUG_SCENARIO: scenario,
      SEO_DEBUG_STORAGE_DIR: join(tmpdir(), `seo-debug-${randomUUID()}`), SEO_DEBUG_BASELINE: baseline ? JSON.stringify(baseline) : '' },
    timeout: 30_000, maxBuffer: 2 * 1024 * 1024,
  });
  const result = stdout.split('\n').find((line) => line.startsWith('SEO_DEBUG_RESULT='));
  assert.ok(result, 'The isolated Actor fixture must produce a result.');
  return JSON.parse(result.slice('SEO_DEBUG_RESULT='.length)) as FixtureResult;
}

test('Exactly spending the page allowance preserves full reports and permits repeated baseline comparison', async () => {
  const first = await runFixture('exact');
  assert.deepEqual(first.failures, []);
  assert.ok(first.summary);
  assert.equal(first.rows.length, 3);
  assert.equal(first.summary.pagesAudited, 3);
  assert.equal(first.summary.coverage?.budgetLimited, false);
  assert.equal(first.summary.baselineSaved, true);
  const repeat = await runFixture('exact', first.baseline);
  assert.deepEqual(repeat.failures, []);
  assert.ok(repeat.summary);
  assert.equal(repeat.summary.baselineCompared, true);
  assert.equal(repeat.summary.baselineSaved, true);
  assert.equal(repeat.summary.newIssues + repeat.summary.resolvedIssues + repeat.summary.materiallyChangedIssues, 0);
  assert.ok(repeat.summary.unchangedIssues > 0);
});

test('A genuinely smaller allowance discloses partial coverage and preserves a prior baseline', async () => {
  const baseline: BaselineStore = { domain: 'example.com', updatedAt: '2026-01-01T00:00:00.000Z',
    coverageSignature: 'prior-coverage', summary: { pagesAudited: 3, score: 90 }, issues: {} };
  const partial = await runFixture('trimmed', baseline);
  assert.deepEqual(partial.failures, []);
  assert.ok(partial.summary);
  assert.equal(partial.rows.length, 2);
  assert.equal(partial.summary.coverage?.budgetLimited, true);
  assert.equal(partial.summary.baselineCompared, false);
  assert.equal(partial.summary.baselineSaved, false);
  assert.deepEqual(partial.baseline, baseline);
});

test('Stalled initial DNS validation fails within its deadline before page crawling or charging', async () => {
  const stalled = await runFixture('dns-stall');
  assert.equal(stalled.rows.length, 0);
  assert.equal(stalled.summary, undefined);
  assert.equal(stalled.baseline, undefined);
  assert.equal(stalled.failures.length, 1);
  assert.match(stalled.failures[0], /Initial DNS validation.*15000ms deadline/);
});

test('Slash-distinct routes survive queue deduplication for both priority URLs and discovered links', async () => {
  for (const scenario of ['trailing-seeds', 'trailing-links']) {
    const result = await runFixture(scenario);
    assert.deepEqual(result.failures, []);
    assert.equal(result.rows.length, 3, scenario);
    assert.deepEqual(result.rows.map((row) => row.normalizedUrl).sort(),
      ['https://example.com/', 'https://example.com/catalog', 'https://example.com/catalog/']);
    assert.ok(result.summary);
    assert.equal(result.summary.pagesAudited, 3);
    assert.equal(result.summary.coverage?.budgetLimited, false);
    assert.equal(result.summary.baselineSaved, true);
  }
});

test('Failed, restricted, policy-denied and unresolved redirect checks retain pages without false broken-link errors', async () => {
  const baseline: BaselineStore = { domain: 'example.com', updatedAt: '2026-01-01T00:00:00.000Z',
    coverageSignature: 'prior-coverage', summary: { pagesAudited: 1, score: 90 }, issues: {} };
  for (const scenario of ['link-failure', 'blocked-link', 'policy-link', 'redirect-link']) {
    const result = await runFixture(scenario, baseline);
    assert.deepEqual(result.failures, [], scenario);
    assert.equal(result.rows.length, 1);
    assert.ok(result.summary);
    assert.equal(result.summary.ciPassed, true);
    assert.equal(result.summary.brokenLinks, 0);
    assert.equal(result.rows[0].linkSummary.brokenLinksCount, 0);
    assert.equal(result.summary.baselineSaved, false);
    assert.deepEqual(result.baseline, baseline);
    if (['link-failure', 'redirect-link'].includes(scenario)) {
      assert.equal(result.summary.coverage?.unverifiedLinks, 1);
      assert.equal(result.rows[0].linkSummary.unverifiedLinksCount, 1);
      assert.ok(result.rows[0].issues.some((issue) => issue.ruleId === 'LINK_UNVERIFIED' && issue.severity === 'info'));
      assert.match(result.html ?? '', /1 unverified link targets/);
    } else {
      assert.equal(result.summary.blockedLinks, 1);
      assert.equal(result.rows[0].brokenLinks[0].findingType, 'blocked');
    }
    if (scenario === 'policy-link') {
      assert.equal(result.requests.some((url) => url.includes('127.0.0.1')), false);
      assert.match(result.rows[0].issues.find((issue) => issue.ruleId === 'BLOCKED_LINK_INFO')?.message ?? '', /URL safety/);
    }
  }
});

test('Malformed hrefs remain actionable errors rather than unverified network results', async () => {
  const result = await runFixture('invalid-link');
  assert.ok(result.summary);
  assert.equal(result.summary.ciPassed, false);
  assert.equal(result.summary.brokenLinks, 1);
  assert.equal(result.rows[0].brokenLinks[0].findingType, 'invalid');
  assert.ok(result.rows[0].issues.some((issue) => issue.ruleId === 'INVALID_LINK_TARGET' && issue.severity === 'error'));
});

test('HTML extraction respects document bases, rel tokens, metadata case and malformed canonicals', async () => {
  const valid = await runFixture('document-base');
  assert.equal(valid.rows[0].canonicalUrl, 'https://example.com/catalog/product');
  assert.match(valid.rows[0].metaDescription ?? '', /descriptive fixture summary/);
  assert.equal(valid.rows[0].issues.some((issue) => ['CANONICAL_MISSING', 'VIEWPORT_MISSING', 'META_DESC_MISSING'].includes(issue.ruleId)), false);
  const invalid = await runFixture('invalid-canonical');
  assert.ok(invalid.rows[0].canonicalError);
  assert.ok(invalid.rows[0].issues.some((issue) => issue.ruleId === 'CANONICAL_BROKEN' && issue.severity === 'error'));
  const mixed = await runFixture('mixed-base');
  assert.ok(mixed.rows[0].issues.some((issue) => issue.ruleId === 'MIXED_CONTENT'));
});

test('A hosted client cannot authorize another tenant through the same private suffix', async () => {
  const result = await runFixture('cross-tenant');
  assert.equal(result.rows.length, 0);
  assert.equal(result.requests.length, 0);
  assert.match(result.failures[0], /authorized startUrl domain/);
});

test('Changing HTML applicability prevents old content findings from being reported resolved', async () => {
  const html = await runFixture('exact');
  const statusOnly = await runFixture('non-html', html.baseline);
  assert.ok(statusOnly.summary);
  assert.equal(statusOnly.summary.pagesAudited, 3);
  assert.equal(statusOnly.summary.coverage?.htmlPagesAudited, 0);
  assert.equal(statusOnly.rows.every((row) => row.auditScope === 'status_only'), true);
  assert.equal(statusOnly.summary.baselineCompared, false);
  assert.equal(statusOnly.summary.resolvedIssues, 0);
});

test('An unresolved robots redirect never establishes permission to request or bill pages', async () => {
  const baseline: BaselineStore = { domain: 'example.com', updatedAt: '2026-01-01T00:00:00.000Z',
    coverageSignature: 'prior-coverage', summary: { pagesAudited: 3, score: 90 }, issues: {} };
  const result = await runFixture('robots-redirect', baseline);
  assert.equal(result.rows.length, 0);
  assert.equal(result.summary, undefined);
  assert.ok(result.failures.some((failure) => /Zero useful pages/.test(failure)));
  assert.equal(result.requests.every((url) => ['/robots.txt', '/sitemap.xml'].includes(new URL(url).pathname)), true);
  assert.deepEqual(result.baseline, baseline);
});

test('Unresolved page redirects disclose unavailable destinations and preserve the prior baseline', async () => {
  const first = await runFixture('exact');
  const result = await runFixture('page-redirect', first.baseline);
  assert.deepEqual(result.failures, []);
  assert.ok(result.summary);
  assert.equal(result.rows.length, 3);
  assert.equal(result.rows.every((row) => row.issues.some((issue) => issue.ruleId === 'PAGE_REDIRECT_UNRESOLVED')), true);
  assert.equal(result.summary.coverage?.unresolvedRedirectPages, 3);
  assert.equal(result.summary.baselineCompared, false);
  assert.equal(result.summary.baselineSaved, false);
  assert.equal(result.summary.resolvedIssues, 0);
  assert.match(result.html ?? '', /3 page redirect destination\(s\) could not be verified/);
  assert.deepEqual(result.baseline, first.baseline);
});

test('A storage API rate limit is disclosed as a write failure, retaining other rows and the prior baseline', async () => {
  const first = await runFixture('exact');
  const result = await runFixture('storage-failure', first.baseline);
  assert.deepEqual(result.failures, []);
  assert.ok(result.summary);
  assert.equal(result.rows.length, 2);
  assert.equal(result.summary.pagesAudited, 2);
  assert.equal(result.summary.coverage?.failedPageWrites, 1);
  assert.equal(result.summary.coverage?.budgetLimited, false);
  assert.equal(result.summary.baselineSaved, false);
  assert.match(result.html ?? '', /Could not confirm saving 1 page record\(s\)/);
  assert.deepEqual(result.baseline, first.baseline);
});

test('Resolved robots and page redirects retain their successful pages and baseline eligibility', async () => {
  for (const scenario of ['robots-resolved', 'page-resolved']) {
    const result = await runFixture(scenario);
    assert.deepEqual(result.failures, [], scenario);
    assert.ok(result.summary);
    assert.equal(result.rows.length, 3);
    assert.equal(result.rows.every((row) => row.statusCode === 200), true);
    assert.equal(result.summary.coverage?.unresolvedRedirectPages, 0);
    assert.equal(result.summary.baselineSaved, true);
    if (scenario === 'robots-resolved') assert.ok(result.requests.includes('https://example.com/rules.txt'));
    else assert.equal(result.rows.every((row) => new URL(row.url).pathname === '/landing' && row.redirectChain.length === 1), true);
  }
});

test('Failed storage operations never produce a fabricated run-budget error or replace a baseline', async () => {
  const baseline: BaselineStore = { domain: 'example.com', updatedAt: '2026-01-01T00:00:00.000Z',
    coverageSignature: 'prior-coverage', summary: { pagesAudited: 3, score: 90 }, issues: {} };
  const result = await runFixture('storage-all-failed', baseline);
  assert.equal(result.rows.length, 0);
  assert.equal(result.summary, undefined);
  assert.deepEqual(result.failures, ['No page audit writes could be confirmed. Check the dataset, storage API, and run log.']);
  assert.deepEqual(result.baseline, baseline);
});

test('A real charge-limit failure stops additional writes and discloses budget-limited coverage', async () => {
  const baseline: BaselineStore = { domain: 'example.com', updatedAt: '2026-01-01T00:00:00.000Z',
    coverageSignature: 'prior-coverage', summary: { pagesAudited: 3, score: 90 }, issues: {} };
  const result = await runFixture('storage-cost-limit', baseline);
  assert.deepEqual(result.failures, []);
  assert.ok(result.summary);
  assert.equal(result.rows.length, 1);
  assert.equal(result.summary.coverage?.failedPageWrites, 0);
  assert.equal(result.summary.coverage?.budgetLimited, true);
  assert.equal(result.summary.baselineSaved, false);
  assert.deepEqual(result.baseline, baseline);
});

test('HTML charset declarations preserve accented metadata without corrupting audit evidence', async () => {
  for (const scenario of ['charset-header', 'charset-meta']) {
    const result = await runFixture(scenario);
    assert.deepEqual(result.failures, [], scenario);
    assert.equal(result.rows.length, 1);
    assert.equal(result.rows[0].title, 'Café agency');
    assert.ok(result.rows[0].metaDescription?.includes('café agency'));
    assert.deepEqual(result.rows[0].headings.h1Texts, ['Café agency']);
    assert.ok(result.html?.includes('Café agency'));
    assert.equal(JSON.stringify(result.rows).includes('\ufffd'), false);
  }
});

test('Content-Type parameters cannot turn a JSON response into HTML or trigger PageSpeed checks', async () => {
  const result = await runFixture('mime-parameter');
  assert.deepEqual(result.failures, []);
  assert.equal(result.rows.length, 1);
  assert.equal(result.rows[0].auditScope, 'status_only');
  assert.equal(result.rows[0].issues.some((issue) => ['TITLE_MISSING', 'H1_MISSING', 'LANG_MISSING', 'VIEWPORT_MISSING'].includes(issue.ruleId)), false);
  assert.equal(result.requests.some((url) => new URL(url).hostname === 'www.googleapis.com'), false);
  assert.equal(result.summary?.coverage?.htmlPagesAudited, 0);
});

test('A response encoded with gzip then Brotli retains its useful page and reports', async () => {
  const result = await runFixture('stacked-content');
  assert.deepEqual(result.failures, []);
  assert.equal(result.rows.length, 1);
  assert.equal(result.rows[0].title, 'Fixture audit page');
  assert.equal(result.rows[0].auditScope, 'html');
  assert.equal(result.summary?.baselineSaved, true);
});

test('Compressed robots restrictions prevent page requests and paid records', async () => {
  const result = await runFixture('robots-compressed');
  assert.equal(result.rows.length, 0);
  assert.equal(result.summary, undefined);
  assert.deepEqual(result.requests, ['https://example.com/robots.txt']);
  assert.ok(result.failures.some((failure) => /Zero useful pages/.test(failure)));
});

test('Gzip sitemap files discover and audit pages absent from navigation', async () => {
  const result = await runFixture('sitemap-gzip');
  assert.deepEqual(result.failures, []);
  assert.equal(result.rows.length, 3);
  assert.ok(result.rows.some((row) => row.url === 'https://example.com/from-sitemap'
    && row.sitemapContext.inSitemap && row.businessContext?.discoverySource === 'sitemap'));
  assert.equal(result.summary?.coverage?.sitemapUrlsDiscovered, 2);
  assert.equal(result.summary?.baselineSaved, true);
});

test('Incomplete sitemap graphs cannot claim missing membership or replace the prior baseline', async () => {
  const complete = await runFixture('sitemap-complete');
  assert.equal(complete.summary?.baselineSaved, true);
  assert.ok(complete.rows[0].issues.some((issue) => issue.ruleId === 'SITEMAP_URL_MISSING'));
  for (const scenario of ['sitemap-partial', 'sitemap-malformed']) {
    const result = await runFixture(scenario, complete.baseline);
    assert.deepEqual(result.failures, [], scenario);
    assert.equal(result.rows.length, 2);
    assert.equal(result.rows.some((row) => row.issues.some((issue) => issue.ruleId === 'SITEMAP_URL_MISSING')), false);
    assert.equal(result.summary?.baselineCompared, false);
    assert.equal(result.summary?.baselineSaved, false);
    assert.deepEqual(result.baseline, complete.baseline);
    assert.equal(result.summary?.coverage?.sitemapDiscoveryComplete, false);
    assert.equal(result.summary?.coverage?.failedSitemaps, 1);
    assert.equal(result.rows.every((row) => row.sitemapContext.discoveryComplete === false), true);
    assert.match(result.summary?.coverage?.baselineReason ?? '', /Sitemap discovery is incomplete/);
    assert.match(result.html ?? '', /Sitemap discovery is incomplete/);
  }
});
