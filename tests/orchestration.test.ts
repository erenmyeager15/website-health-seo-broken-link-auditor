import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AuditSummary, BaselineStore, PageAuditRecord } from '../src/types.js';
import type { CrawlCoverageReceipt } from '../src/crawler/coverage-ledger.js';

interface FixtureResult { rows: PageAuditRecord[]; summary?: AuditSummary; baseline?: BaselineStore; failures: string[]; requests: string[]; html?: string; coverageReceipt?:CrawlCoverageReceipt; pushAttempts?:number;baselineWrites?:number;dnsLookups?:string[] }
async function runFixture(scenario: string, baseline?: BaselineStore): Promise<FixtureResult> {
  const { stdout } = await promisify(execFile)(process.execPath, [fileURLToPath(new URL('./fixtures/actor-harness.js', import.meta.url))], {
    env: { ...process.env, APIFY_IS_AT_HOME: '0', SEO_DEBUG_SCENARIO: scenario,
      SEO_DEBUG_STORAGE_DIR: join(tmpdir(), `seo-debug-${randomUUID()}`), SEO_DEBUG_BASELINE: baseline ? JSON.stringify(baseline) : '' },
    timeout: scenario.startsWith('strict-twenty')?75_000:30_000, maxBuffer: 2 * 1024 * 1024,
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
  assert.match(result.failures[0], /authorized startUrl origin/);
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


test('Strict 20-URL plan never follows sitemap extras, links, redirects, or hidden performance calls; terminal receipts match billed evidence',async()=>{
 const prior:BaselineStore={domain:'example.com',updatedAt:'2026-01-01T00:00:00.000Z',coverageSignature:'prior',summary:{pagesAudited:20,score:99},issues:{}};
 const r=await runFixture('strict-twenty',prior);
 const c=r.coverageReceipt;assert.ok(c);assert.equal(c.plannedCount,20);assert.equal(c.urls.length,20);
 assert.equal(new Set(c.urls.map(x=>x.plannedUrl)).size,20);
 assert.equal(c.status,'partial');assert.equal(c.fetchedCount,19);assert.equal(c.savedCount,18);assert.equal(c.confirmedChargedEvents,18);assert.equal(r.rows.length,18);assert.equal(r.pushAttempts,18);
 assert.equal(c.outcomes.blocked,2);assert.equal(c.urls.find(x=>x.plannedUrl.endsWith('/audit-05'))?.reason,'robots_txt');
 assert.ok(r.requests.every(u=>u==='https://example.com/robots.txt'||c.urls.some(x=>x.plannedUrl===u)));
 assert.equal(r.requests.some(u=>/sitemap|extra-|unplanned|off-list|outside-script|foreign|secret|googleapis/i.test(u)),false);
 assert.ok(r.requests.includes('https://example.com/audit-00?utm_source=fixture&b=2&a=1'));
 const canonical=c.urls.find(x=>x.plannedUrl.endsWith('/audit-01'));assert.equal(canonical?.canonicalMatchesPage,false);
 const missing=c.urls.find(x=>x.plannedUrl.endsWith('/audit-02'));assert.equal(missing?.h1Count,0);assert.equal(missing?.tableCount,0);
 assert.ok(r.rows.find(x=>x.url.endsWith('/audit-02'))?.issues.some(i=>i.ruleId==='H1_MISSING'));
 const js=c.urls.find(x=>x.plannedUrl.endsWith('/audit-03'));assert.equal(js?.staticContentVerified,false);assert.equal(js?.htmlAudited,false);
 const jsRow=r.rows.find(x=>x.url.endsWith('/audit-03'));assert.ok(jsRow?.issues.some(i=>i.ruleId==='STATIC_HTML_UNVERIFIED'));assert.ok(!jsRow?.issues.some(i=>i.ruleId==='H1_MISSING'||i.ruleId==='TITLE_MISSING'));
 assert.equal(c.urls.find(x=>x.plannedUrl.endsWith('/audit-04'))?.httpStatus,404);
 assert.equal(c.urls.find(x=>x.plannedUrl.endsWith('/audit-06'))?.httpStatus,302);
 assert.ok(r.failures.some(message=>/Exact URL audit incomplete/.test(message)));
 assert.equal(r.summary?.coverage?.auditStatus,'partial');assert.equal(r.summary?.baselineSaved,false);assert.deepEqual(r.baseline,prior);
 assert.equal(JSON.stringify(r.rows).includes('u:secret'),false);
});
test('Strict list budget stops unrequested remainder and preserves prior baseline',async()=>{
 const prior:BaselineStore={domain:'example.com',updatedAt:'2026-01-01T00:00:00.000Z',coverageSignature:'prior',summary:{pagesAudited:20,score:99},issues:{}};
 const r=await runFixture('strict-twenty-budget',prior);const c=r.coverageReceipt;assert.ok(c);
 assert.equal(c.plannedCount,20);assert.equal(c.fetchedCount,3);assert.equal(c.savedCount,3);assert.equal(c.confirmedChargedEvents,3);assert.equal(c.outcomes['budget-stopped'],17);assert.equal(r.rows.length,3);assert.equal(r.pushAttempts,3);
 assert.equal(r.requests.length,4);assert.ok(r.requests.every(u=>u.endsWith('/robots.txt')||c.urls.slice(0,3).some(x=>x.plannedUrl===u)));
 assert.equal(r.summary?.coverage?.auditStatus,'partial');assert.equal(r.summary?.baselineSaved,false);assert.deepEqual(r.baseline,prior);
});

test('Strict one-page coverage succeeds when actual plan fits allowance even if requested cap is larger',async()=>{
 const r=await runFixture('strict-one-complete');
 assert.deepEqual(r.failures,[]);
 assert.equal(r.coverageReceipt?.plannedCount,1);
 assert.equal(r.coverageReceipt?.savedCount,1);
 assert.equal(r.coverageReceipt?.status,'complete');
 assert.equal(r.summary?.coverage?.auditStatus,'complete');
 assert.equal(r.summary?.coverage?.budgetLimited,false);
 assert.equal(r.summary?.baselineSaved,true);
 assert.equal(r.requests.length,2);
 assert.match(r.html??'',/Exact URL list/);
});
test('Strict zero allowance records all planned URLs and performs no HTTP or charge',async()=>{
 const r=await runFixture('strict-zero-allowance');
 assert.equal(r.coverageReceipt?.outcomes['budget-stopped'],1);
 assert.equal(r.coverageReceipt?.fetchedCount,0);
 assert.equal(r.requests.length,0);
 assert.equal(r.pushAttempts,0);
 assert.ok(r.failures.length);
});
test('Strict source refusal stops the remaining selected URLs without retries or charge',async()=>{
 for(const scenario of ['strict-refused','strict-refused-oversize','strict-refused-invalid-body','strict-refused-407']){
  const r=await runFixture(scenario);
  assert.equal(r.coverageReceipt?.plannedCount,3,scenario);
  assert.equal(r.coverageReceipt?.outcomes.blocked,3,scenario);
  assert.equal(r.coverageReceipt?.fetchedCount,1,scenario);
  assert.equal(r.coverageReceipt?.urls[0].httpStatus,scenario==='strict-refused-407'?407:403,scenario);
  assert.equal(r.requests.length,2,scenario);
  assert.equal(r.pushAttempts,0,scenario);
  assert.ok(r.failures.length,scenario);
 }
});

test('Malformed robots directives without a valid group deny all planned pages before requests',async()=>{
 for(const scenario of ['robots-invalid-agent','robots-invalid-group']){
  const r=await runFixture(scenario);
  assert.equal(r.coverageReceipt?.outcomes.blocked,3);
  assert.equal(r.requests.length,1);
  assert.equal(r.pushAttempts,0);
  assert.ok(r.failures.length);
 }
});
test('Unknown or changed prior baseline cannot be overwritten after a complete useful audit',async()=>{
 const prior:BaselineStore={domain:'example.com',updatedAt:'2026-01-01T00:00:00.000Z',coverageSignature:'prior',summary:{pagesAudited:3,score:99},issues:{}};
 for(const scenario of ['baseline-read-failed','baseline-malformed','baseline-changed']){
  const r=await runFixture(scenario,prior);
  assert.equal(r.rows.length,3,scenario);
  assert.equal(r.summary?.coverage?.auditStatus,'complete',scenario);
  assert.equal(r.summary?.baselineSaved,false,scenario);
  assert.deepEqual(r.baseline,prior,scenario);
  assert.equal(r.baselineWrites,0,scenario);
 }
});

test('Refused sitemap headers stop the origin before page or alternate sitemap probes',async()=>{
 const r=await runFixture('sitemap-refused');
 assert.deepEqual(r.requests,['https://example.com/robots.txt','https://example.com/sitemap.xml']);
 assert.equal(r.coverageReceipt?.outcomes.blocked,3);
 assert.equal(r.coverageReceipt?.fetchedCount,0);
 assert.equal(r.pushAttempts,0);
 assert.ok(r.failures.length);
});

test('Strict single paid page with observed SDK aggregate shape produces one confirmed page event',async()=>{
 const r=await runFixture('strict-sdk-aggregate');
 assert.deepEqual(r.failures,[]);
 assert.equal(r.rows.length,1);
 assert.equal(r.pushAttempts,1);
 assert.equal(r.coverageReceipt?.plannedCount,1);
 assert.equal(r.coverageReceipt?.savedCount,1);
 assert.equal(r.coverageReceipt?.confirmedChargedEvents,1);
 assert.equal(r.coverageReceipt?.urls[0].chargedCount,1);
 assert.equal(r.summary?.coverage?.confirmedChargedEvents,1);
 assert.equal(r.summary?.coverage?.auditStatus,'complete');
});

test('Unchanged native sandbox prefill and filled schema defaults audit exactly one page without user consent override',async()=>{
 for(const scenario of ['sandbox-prefill','sandbox-filled-defaults']){
  const r=await runFixture(scenario);
  assert.deepEqual(r.failures,[],scenario);
  assert.deepEqual(r.requests,['https://books.toscrape.com/robots.txt','https://books.toscrape.com/']);
  assert.ok(r.dnsLookups?.every(host=>host==='books.toscrape.com'));
  assert.equal(r.rows.length,1);
  assert.equal(r.pushAttempts,1);
  assert.equal(r.coverageReceipt?.mode,'exact_url_list');
  assert.equal(r.coverageReceipt?.status,'complete');
  assert.equal(r.coverageReceipt?.plannedCount,1);
  assert.equal(r.coverageReceipt?.confirmedChargedEvents,1);
  assert.equal(r.coverageReceipt?.urls[0].chargedCount,1);
  assert.equal(r.summary?.ciPassed,true);
  assert.equal(r.summary?.baselineSaved,false);
  assert.equal(r.baselineWrites,0);
 }
});
test('Sandbox target variation, unknown field or omitted broader-default field stop before DNS HTTP and billing',async()=>{
 for(const scenario of ['sandbox-changed-target','sandbox-unknown-input','sandbox-broader-default']){
  const r=await runFixture(scenario);
  assert.match(r.failures[0],/Unauthorized/);
  assert.equal(r.rows.length,0);
  assert.deepEqual(r.dnsLookups,[]);
  assert.deepEqual(r.requests,[]);
  assert.equal(r.pushAttempts,0);
  assert.equal(r.baselineWrites,0);
 }
});
test('Sandbox prefill robots denial source refusal and zero budget never charge a blocked page or retry',async()=>{
 const zero=await runFixture('sandbox-zero-budget');
 assert.equal(zero.rows.length,0);assert.deepEqual(zero.dnsLookups,[]);assert.deepEqual(zero.requests,[]);
 assert.equal(zero.pushAttempts,0);assert.equal(zero.coverageReceipt?.outcomes['budget-stopped'],1);
 const robots=await runFixture('sandbox-robots-denied');
 assert.deepEqual(robots.requests,['https://books.toscrape.com/robots.txt']);
 assert.equal(robots.coverageReceipt?.outcomes.blocked,1);assert.equal(robots.pushAttempts,0);
 const refused=await runFixture('sandbox-refused');
 assert.deepEqual(refused.requests,['https://books.toscrape.com/robots.txt','https://books.toscrape.com/']);
 assert.equal(refused.coverageReceipt?.outcomes.blocked,1);assert.equal(refused.coverageReceipt?.urls[0].httpStatus,403);
 assert.equal(refused.pushAttempts,0);
 assert.ok(zero.failures.length&&robots.failures.length&&refused.failures.length);
});
