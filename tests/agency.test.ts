import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { load } from 'cheerio';
import { Actor, log } from 'apify';
import { hasNoindexDirective, readRobotsMeta, countMissingAlt, inferPageType } from '../src/audit/page-context.js';
import { compareWithBaseline, createCoverageSignature, deriveBaselineKey, isBaselineComparable, hasVerifiedTlsCoverage, saveBaseline } from '../src/baseline/regression-tracker.js';
import { enrichCollectedPages } from '../src/audit/enrichment.js';
import { atomicPushAndChargePage, getPageAuditAllowance } from '../src/billing/charging.js';
import { buildFixQueue } from '../src/reports/fix-queue.js';
import { generateFixQueueCsv, generateHtmlReportString } from '../src/reports/reporter.js';
import { secureCheckUrlStatus, secureFetchPage, createSecureAgents, classifyTlsInspectionError } from '../src/security/dns-guard.js';
import { evaluateLinkRules, evaluatePageRules } from '../src/audit/rules-engine.js';
import { selectAdditionalLinkTargets } from '../src/crawler/link-targets.js';
import type { ActorInput, AuditIssue, AuditSummary, BaselineStore, PageAuditRecord } from '../src/types.js';

const input: ActorInput = { startUrl: 'https://example.com/', confirmAuthorizedUse: false };
const issue = (ruleId: string, fingerprint: string, severity: AuditIssue['severity'] = 'warning'): AuditIssue => ({
  ruleId, fingerprint, severity, category: 'SEO', message: 'Test finding', evidence: 'Test evidence', recommendation: 'Review page settings.',
});
const page = (url: string, priorityPage = false): PageAuditRecord => ({
  recordType: 'page_audit', url, normalizedUrl: url, statusCode: 200, contentType: 'text/html', redirectChain: [],
  title: 'Example test page', metaDescription: null, canonicalUrl: null,
  indexability: { isIndexable: true, robotsMeta: [], xRobotsTag: [], robotsTxtAllowed: true },
  headings: { h1Count: 1, h1Texts: ['Test'], h2Count: 0, h3Count: 0 },
  linkSummary: { internalLinksCount: 0, externalLinksCount: 0, brokenLinksCount: 0, blockedLinksCount: 0 },
  brokenLinks: [], imageSummary: { totalImages: 0, missingAltCount: 0 }, sitemapContext: { inSitemap: false },
  performanceSummary: { measured: false }, tlsSummary: { checked: false },
  securityHeaders: { strictTransportSecurity: null, contentSecurityPolicy: null, xContentTypeOptions: null,
    xFrameOptions: null, referrerPolicy: null, permissionsPolicy: null },
  issues: [], score: 100, auditedAt: '2026-10-14T00:00:00.000Z',
  businessContext: { priorityPage, pageType: 'general', discoverySource: 'start' },
});

describe('Agency workflows and reliable comparisons', () => {
  test('Optional inspection failures retain collected pages, redact secrets, and consume the attempt limit', async () => {
    const records = [page(input.startUrl), page('https://example.com/pricing'), page('https://example.com/api')];
    records[2].contentType = 'application/json';
    let tlsChecks = 0, performanceChecks = 0;
    await enrichCollectedPages(records, { includePerformance: true, maxPerformancePages: 1, pageSpeedApiKey: 'secret+key' }, {
      inspectTls: async () => {
        tlsChecks++;
        throw Object.assign(new Error('Handshake timed out'), { code: 'ETIMEDOUT' });
      },
      fetchPerformance: async () => { performanceChecks++; throw new Error('Request failed with key=secret%2Bkey'); },
    });
    assert.equal(records.length, 3);
    assert.equal(tlsChecks, 1);
    assert.equal(performanceChecks, 1);
    assert.equal(records[0].performanceSummary.skipped, true);
    assert.equal(records[0].performanceSummary.labData, undefined);
    assert.equal(JSON.stringify(records).includes('secret'), false);
    assert.equal(records[1].performanceSummary.skipped, undefined);
    assert.equal(records.every((record) => record.tlsSummary.valid === undefined), true);
    assert.equal(records.every((record) => record.issues.some((finding) => finding.ruleId === 'TLS_UNVERIFIED')), true);
    assert.equal(records.flatMap((record) => record.issues).some((finding) => finding.severity === 'critical'), false);
  });

  test('PageSpeed samples only successful HTML pages and TLS checks are shared per origin', async () => {
    const records = [page('https://example.com/missing'), page('https://example.com/api'), page('https://example.com/a'), page('https://www.example.com/b')];
    records[0].statusCode = 404;
    records[1].contentType = 'application/json';
    const inspected: string[] = [], measured: string[] = [];
    await enrichCollectedPages(records, { includePerformance: true, maxPerformancePages: 2 }, {
      inspectTls: async (url) => { inspected.push(url); return { checked: true, valid: true }; },
      fetchPerformance: async (url) => { measured.push(url); return { measured: true, labData: { performanceScore: 90 } }; },
    });
    assert.deepEqual(measured, records.slice(2).map((record) => record.url));
    assert.deepEqual(inspected, [records[0].url, records[3].url]);
    assert.equal(records[0].performanceSummary.measured, false);
    assert.equal(records[1].performanceSummary.measured, false);
  });

  test('Exhausted PPE budget prevents a dataset write while the final allowed page is retained', async (context) => {
    let remaining = 0, pushes = 0;
    context.mock.method(Actor, 'getChargingManager', () => ({
      getPricingInfo: () => ({ isPayPerEvent: true, perEventPrices: { 'page-audited': 0.005 } }),
      calculateMaxEventChargeCountWithinLimit: () => remaining,
      getChargedEventCount: (name: string) => name === 'page-audited' ? pushes : 0,
    }));
    context.mock.method(Actor, 'pushData', async () => {
      pushes++;
      remaining--;
      return { eventChargeLimitReached: true, chargedCount: 1, chargeableWithinLimit: { 'page-audited': 0 } };
    });
    assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)), { success: false, limitReached: true });
    assert.equal(pushes, 0);
    remaining = 1;
    assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)), { success: true, limitReached: true, chargedCount: 1 });
    assert.deepEqual(await atomicPushAndChargePage(page('https://example.com/next')), { success: false, limitReached: true });
    assert.equal(pushes, 1);
  });

  test('Installed Apify SDK aggregates synthetic default item and page charges, but receipt counts the named page event only', async (context) => {
    // Actual installed SDK 3.7.2 charging implementation, synthetic config and
    // fake platform client. Its explicit push helper merges both events.
    const require = createRequire(import.meta.url);
    type Manager = ReturnType<typeof Actor.getChargingManager>;
    type PushResult = Awaited<ReturnType<typeof Actor.pushData>>;
    const sdk = require(join(dirname(require.resolve('apify')), 'charging.js')) as {
      ChargingManager: new (configuration: { get: (key: string) => unknown }, client: unknown) => Manager;
      pushDataAndCharge: (opts: { chargingManager: Manager; items: PageAuditRecord; eventName: string;
        isDefaultDataset: boolean; pushFn: (item: PageAuditRecord) => Promise<void> }) => Promise<PushResult>;
    };
    const configValues: Record<string, unknown> = {
      isAtHome: true, actorRunId: 'fixture', maxTotalChargeUsd: 0.01, useChargingLogDataset: false,
      testPayPerEvent: false, purgeOnStart: false,
      actorPricingInfo: JSON.stringify({ pricingModel: 'PAY_PER_EVENT', pricingPerEvent: { actorChargeEvents: {
        'apify-actor-start': { eventPriceUsd: 0.00005, eventTitle: 'Start' },
        'page-audited': { eventPriceUsd: 0.005, eventTitle: 'Page' },
      } } }),
      chargedEventCounts: JSON.stringify({ 'apify-actor-start': 1, 'page-audited': 0 }),
    };
    const charges: {eventName: string; count: number}[] = [];
    const manager = new sdk.ChargingManager({ get: (key) => configValues[key] }, {
      run: () => ({ charge: async (charge: {eventName:string;count:number}) => { charges.push(charge); } }),
    });
    await manager.init();
    const stored: PageAuditRecord[] = [];
    let rawResult: PushResult | undefined;
    context.mock.method(Actor, 'getChargingManager', () => manager);
    context.mock.method(Actor, 'pushData', async (record: PageAuditRecord, eventName: string) => {
      rawResult = await sdk.pushDataAndCharge({ chargingManager: manager, items:record, eventName,
        isDefaultDataset:true, pushFn: async (item) => { stored.push(item); } });
      return rawResult;
    });
    assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)), { success:true,limitReached:true,chargedCount:1 });
    assert.equal(rawResult?.chargedCount,2);
    assert.equal(stored.length,1);
    assert.deepEqual(charges,[{eventName:'page-audited',count:1}]);
    assert.equal(manager.getChargedEventCount('page-audited'),1);
    assert.equal(manager.getChargedEventCount('apify-default-dataset-item'),1);
    assert.equal(manager.getChargedEventCount('apify-actor-start'),1);
    assert.deepEqual(await atomicPushAndChargePage(page('https://example.com/next')),{success:false,limitReached:true});
    assert.equal(stored.length,1);

    const freshManager=new sdk.ChargingManager({ get:key=>configValues[key] }, {
      run:()=>({charge:async (charge:{eventName:string;count:number})=>{charges.push(charge);}}),
    });
    await freshManager.init();
    context.mock.method(Actor,'getChargingManager',()=>freshManager);
    assert.equal(getPageAuditAllowance(1),1);
    // A previously permitted page was planned, then another confirmed event
    // used its budget before the next dataset push. The SDK itself would
    // deliberately overcharge if called, so make sure it is never called.
    await freshManager.charge({eventName:'page-audited',count:1});
    assert.equal(freshManager.calculateMaxEventChargeCountWithinLimit('page-audited'),0);
    const storedBefore=stored.length,chargesBefore=charges.length;
    assert.deepEqual(await atomicPushAndChargePage(page('https://example.com/stale-planned')), {success:false,limitReached:true});
    assert.equal(stored.length,storedBefore);
    assert.equal(charges.length,chargesBefore);
  });

  test('Invalid named capacities fail before planning or writing a page',async(context)=>{
    context.mock.method(log,'warning',()=>{});
    context.mock.method(log,'error',()=>{});
    let capacity=NaN;let pushes=0;
    context.mock.method(Actor,'getChargingManager',()=>({
      getPricingInfo:()=>({isPayPerEvent:true,perEventPrices:{'page-audited':0.005}}),
      calculateMaxEventChargeCountWithinLimit:()=>capacity,getChargedEventCount:()=>0,
    }));
    context.mock.method(Actor,'pushData',async()=>{pushes++;throw new Error('Unexpected push');});
    for(const invalid of [NaN,-1,0.5,-Infinity]){
      capacity=invalid;assert.equal(getPageAuditAllowance(1),0);
      assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)),{success:false,limitReached:false});
    }
    capacity=0;assert.equal(getPageAuditAllowance(1),0);
    assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)),{success:false,limitReached:true});
    assert.equal(pushes,0);
  });

  test('Inconsistent or rejected SDK event counters do not confirm a paid page receipt', async (context) => {
    context.mock.method(log,'error',()=>{});
    let pageCount=0;let wrongDelta=0;let reject=false;let aggregate=2;
    context.mock.method(Actor,'getChargingManager',()=>({
      getPricingInfo:()=>({isPayPerEvent:true,perEventPrices:{'page-audited':0.005}}),
      calculateMaxEventChargeCountWithinLimit:()=>1,
      getChargedEventCount:()=>pageCount,
    }));
    context.mock.method(Actor,'pushData',async()=>{
      pageCount+=wrongDelta;
      if(reject)throw new Error('Synthetic charge confirmation failure');
      return {eventChargeLimitReached:false,chargedCount:aggregate,chargeableWithinLimit:{'page-audited':1}};
    });
    for(const delta of [0,2,-1]){
      pageCount=3;wrongDelta=delta;
      assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)),{success:false,limitReached:false});
    }
    pageCount=0;wrongDelta=0;aggregate=0;
    assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)),{success:false,limitReached:false});
    pageCount=0;wrongDelta=1;aggregate=2;reject=true;
    assert.deepEqual(await atomicPushAndChargePage(page(input.startUrl)),{success:false,limitReached:false});
  });

  test('A failed baseline write cannot be reported saved and a zero-page audit never writes', async (context) => {
    let writes = 0;
    context.mock.method(log, 'warning', () => {});
    context.mock.method(Actor, 'openKeyValueStore', async () => ({
      setValue: async () => { writes++; throw new Error('Storage unavailable'); },
    }));
    assert.equal(await saveBaseline('example.com', [], 0, 100), false);
    assert.equal(writes, 0);
    assert.equal(await saveBaseline('example.com', [{ issue: issue('TEST', 'baseline'), url: input.startUrl }], 1, 95), false);
    assert.equal(writes, 1);
    const persisted: Array<{ key: string; data: BaselineStore }> = [];
    context.mock.method(Actor, 'openKeyValueStore', async () => ({
      setValue: async (key: string, data: BaselineStore) => { persisted.push({ key, data }); },
    }));
    assert.equal(await saveBaseline('example.com', [{ issue: issue('TEST', 'baseline'), url: input.startUrl }], 1, 95, undefined, 'coverage'), true);
    assert.equal(persisted[0].key, 'BASELINE_DATA');
    assert.equal(persisted[0].data.coverageSignature, 'coverage');
    assert.equal(persisted[0].data.issues.baseline.evidenceHash, createHash('sha256').update('Test evidence').digest('hex'));
  });

  test('Agency baseline labels cannot collide across clients or sanitized names', () => {
    assert.notEqual(deriveBaselineKey('example.com', 'weekly'), deriveBaselineKey('example.org', 'weekly'));
    assert.notEqual(deriveBaselineKey('example.com', 'a/b'), deriveBaselineKey('example.com', 'a-b'));
    assert.ok(deriveBaselineKey(`${'a'.repeat(60)}.com`, 'weekly').length <= 63);
  });
  test('Same page count with different URLs is never comparable', () => {
    const signature = createCoverageSignature(['https://example.com/a', 'https://example.com/b'], input);
    const baseline: BaselineStore = { domain: 'example.com', updatedAt: '', issues: {}, summary: { pagesAudited: 2, score: 100 }, coverageSignature: signature };
    assert.equal(isBaselineComparable(baseline, 'example.com', createCoverageSignature(['https://example.com/a', 'https://example.com/c'], input)), false);
    assert.equal(isBaselineComparable(baseline, 'example.com', createCoverageSignature(['https://example.com/b', 'https://example.com/a'], input)), true);
    assert.equal(isBaselineComparable(baseline, 'example.com', createCoverageSignature(['https://example.com/a', 'https://example.com/b'], { ...input, checkExternalLinks: true })), false);
    assert.equal(isBaselineComparable({ ...baseline, coverageSignature: undefined }, 'example.com', signature), false);
  });

  test('Changing branding does not invalidate crawl comparisons', () => {
    assert.equal(createCoverageSignature([input.startUrl], input), createCoverageSignature([input.startUrl], { ...input, agencyName: 'New brand', clientName: 'Client' }));
  });

  test('Changed link-check coverage cannot silently resolve unverified links', () => {
    const before = createCoverageSignature([input.startUrl], input, ['https://example.com/a']);
    const after = createCoverageSignature([input.startUrl], input, ['https://example.com/b']);
    assert.notEqual(before, after);
  });

  test('Severity changes and multiple findings match one-to-one', () => {
    const url = input.startUrl;
    const baseline: BaselineStore = { domain: 'example.com', updatedAt: '', summary: { pagesAudited: 1, score: 80 }, issues: {
      a: { ruleId: 'LINK', severity: 'warning', url, fingerprint: 'a' },
      b: { ruleId: 'LINK', severity: 'warning', url, fingerprint: 'b' },
    } };
    assert.deepEqual(compareWithBaseline([{ issue: issue('LINK', 'a', 'error'), url }, { issue: issue('LINK', 'c'), url }, { issue: issue('LINK', 'd'), url }], baseline), {
      newIssues: 1, resolvedIssues: 0, unchangedIssues: 0, materiallyChangedIssues: 2,
    });
    assert.deepEqual(compareWithBaseline([{ issue: issue('LINK', 'a'), url }], baseline), {
      newIssues: 0, resolvedIssues: 1, unchangedIssues: 1, materiallyChangedIssues: 0,
    });
  });

  test('Evidence can change while issue identity remains stable', () => {
    const url = input.startUrl;
    const baseline: BaselineStore = { domain: 'example.com', updatedAt: '', summary: { pagesAudited: 1, score: 80 }, issues: {
      a: { ruleId: 'LINK', severity: 'warning', url, fingerprint: 'a', evidenceHash: createHash('sha256').update('HTTP 404').digest('hex') },
    } };
    const result = compareWithBaseline([{ url, issue: { ...issue('LINK', 'a'), evidence: 'HTTP 503' } }], baseline);
    assert.equal(result.materiallyChangedIssues, 1);
    assert.equal(result.unchangedIssues, 0);
  });

  test('Robots none, Googlebot rules, and targeted headers produce correct indexability', () => {
    assert.equal(hasNoindexDirective(['none'], []), true);
    assert.equal(hasNoindexDirective(['notnoindex'], []), false);
    assert.equal(hasNoindexDirective([], ['otherbot: noindex, nofollow']), false);
    assert.equal(hasNoindexDirective([], ['googlebot: noindex']), true);
    assert.equal(hasNoindexDirective([], ['noindex, nofollow']), true);
    assert.equal(hasNoindexDirective([], ['otherbot: noindex', 'none']), true);
    const $ = load('<meta name="GoogleBot" content="NOINDEX"><meta name="otherbot" content="none">');
    assert.deepEqual(readRobotsMeta($), ['noindex']);
  });

  test('Preview parameter none never blocks page indexing, with or without spacing', () => {
    for (const directive of ['max-image-preview: none', 'max-image-preview:none', 'MAX-IMAGE-PREVIEW : NONE']) {
      assert.equal(hasNoindexDirective([directive], []), false, directive);
      assert.equal(hasNoindexDirective([], [directive]), false, directive);
      assert.equal(hasNoindexDirective([], [`googlebot: ${directive}`]), false, directive);
      assert.equal(hasNoindexDirective([`${directive}, noindex`], []), true);
      assert.equal(hasNoindexDirective([], [`googlebot: ${directive}, noindex`]), true);
      assert.equal(hasNoindexDirective([], [`otherbot: ${directive}, noindex`]), false);
    }
    assert.equal(hasNoindexDirective(['max-image-preview: none, none'], []), true);
    assert.equal(hasNoindexDirective(['max-snippet: 0, max-video-preview: -1, noimageindex'], []), false);
    assert.equal(hasNoindexDirective([], ['otherbot: noindex', 'googlebot: none']), true);
  });

  test('Unverified TLS findings never claim invalidity or breach the critical threshold', () => {
    const record = page(input.startUrl);
    const $ = load('<html lang="en"><head><meta name="viewport" content="width=device-width"></head><body><h1>Test</h1></body></html>');
    for (const code of ['ETIMEDOUT', 'ECONNRESET', 'ENOTFOUND', 'ERR_TLS_HANDSHAKE_TIMEOUT', 'ERR_SSL_WRONG_VERSION_NUMBER']) {
      record.tlsSummary = classifyTlsInspectionError(Object.assign(new Error(`Inspection failed: ${code}`), { code }));
      assert.equal(record.tlsSummary.valid, undefined);
      const findings = evaluatePageRules(record, $);
      assert.equal(findings.some((finding) => finding.ruleId === 'TLS_UNVERIFIED' && finding.severity === 'info'), true);
      assert.equal(findings.some((finding) => finding.severity === 'critical'), false, code);
    }
  });

  test('Unverified TLS coverage preserves baselines instead of resolving prior certificate findings', () => {
    const record = page(input.startUrl);
    record.tlsSummary = classifyTlsInspectionError(Object.assign(new Error('Connection timed out'), { code: 'ETIMEDOUT' }));
    assert.equal(hasVerifiedTlsCoverage([record]), false);
    record.tlsSummary = { checked: true, valid: true };
    assert.equal(hasVerifiedTlsCoverage([record]), true);
    record.tlsSummary = { checked: true, valid: false };
    assert.equal(hasVerifiedTlsCoverage([record]), true);
    record.url = 'http://example.com/';
    record.tlsSummary = { checked: false };
    assert.equal(hasVerifiedTlsCoverage([record]), true);
  });

  test('Certificate-validation errors remain critical', () => {
    const record = page(input.startUrl);
    for (const code of ['CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE']) {
      record.tlsSummary = classifyTlsInspectionError(Object.assign(new Error(`Certificate error: ${code}`), { code }));
      assert.equal(record.tlsSummary.checked, true);
      assert.equal(record.tlsSummary.valid, false);
      const findings = evaluatePageRules(record, load(''));
      assert.equal(findings.some((finding) => finding.ruleId === 'TLS_INVALID' && finding.severity === 'critical'), true, code);
    }
  });

  test('A valid certificate with less than a day remaining warns instead of claiming expiry', () => {
    const record = page(input.startUrl);
    record.tlsSummary = { checked: true, valid: true, daysRemaining: 0, validTo: new Date(Date.now() + 3_600_000).toISOString() };
    const findings = evaluatePageRules(record, load(''));
    assert.equal(findings.some((finding) => finding.ruleId === 'TLS_EXPIRED' || finding.ruleId === 'TLS_INVALID'), false);
    assert.equal(findings.some((finding) => finding.ruleId === 'TLS_EXPIRING_SOON' && finding.severity === 'warning'), true);
  });

  test('Additional link cap excludes cached pages before selecting unchecked targets', () => {
    const cached = new Map([['https://example.com/crawled', { statusCode: 200 }]]);
    const targets = ['https://example.com/crawled', 'https://example.com/first', 'https://example.com/first', 'https://example.com/second'];
    assert.deepEqual(selectAdditionalLinkTargets(targets, cached, 1), ['https://example.com/first']);
    assert.deepEqual(selectAdditionalLinkTargets(targets, cached, 2), ['https://example.com/first', 'https://example.com/second']);
    assert.deepEqual(selectAdditionalLinkTargets(targets, cached, 0), []);
    assert.deepEqual(selectAdditionalLinkTargets(['https://example.com/crawled'], cached, 2), []);
  });

  test('Decorative empty alt does not create an accessibility finding', () => {
    assert.equal(countMissingAlt(load('<img alt=""><img alt="Product"><img src="missing.png">')), 1);
  });

  test('Business-page hints are bounded URL-path classifications', () => {
    assert.equal(inferPageType('https://example.com/pricing/'), 'conversion');
    assert.equal(inferPageType('https://example.com/products/widget'), 'product');
    assert.equal(inferPageType('https://example.com/services/plumbing'), 'service');
    assert.equal(inferPageType('https://example.com/blog/checkout-performance'), 'content');
  });

  test('Fix queue counts unique pages and prioritizes severity before business exposure', () => {
    const home = page(input.startUrl), pricing = page('https://example.com/pricing', true);
    const findings = [
      { issue: issue('META_DESC_MISSING', '1'), url: home.url },
      { issue: issue('META_DESC_MISSING', '2'), url: home.url },
      { issue: issue('TITLE_TOO_LONG', '3'), url: pricing.url },
      { issue: issue('SERVER_ERROR', '4', 'critical'), url: home.url },
    ];
    const queue = buildFixQueue([home, pricing], findings);
    assert.deepEqual(queue.map((item) => item.ruleId), ['SERVER_ERROR', 'TITLE_TOO_LONG', 'META_DESC_MISSING']);
    assert.equal(queue[2].affectedPages, 1);
    assert.equal(queue[1].priorityPages, 1);
    assert.equal(queue[0].priority, 'P0');
  });

  test('Queue export neutralizes formulas and report branding cannot inject HTML or CSS', () => {
    const queue = buildFixQueue([], [{ issue: { ...issue('TITLE_MISSING', 'x'), recommendation: '=CMD()' }, url: input.startUrl }]);
    assert.equal(generateFixQueueCsv(queue).includes("'=CMD()"), true);
    const malicious = '<script>alert(1)</script>';
    const summary: AuditSummary = { pagesAudited: 0, linksChecked: 0, brokenLinks: 0, blockedLinks: 0, errors: 0, warnings: 0,
      score: 100, newIssues: 0, resolvedIssues: 0, unchangedIssues: 0, materiallyChangedIssues: 0,
      baselineCompared: false, ciPassed: true, agentSummary: '', reports: { jsonSummaryUrl: '', htmlReportUrl: '' },
      branding: { agencyName: malicious, clientName: malicious, brandColor: "red;}body{background:url('https://bad.example')" } };
    const html = generateHtmlReportString(summary, [], [{ issue: issue('TITLE_MISSING', 'x'), url: 'javascript:alert(1)' }]);
    assert.equal(html.includes(malicious), false);
    assert.equal(html.includes("background:url("), false);
    assert.equal(html.includes('href="javascript:'), false);
  });

  test('Robots-denied link checks are informational and never make network requests', async () => {
    const result = await secureCheckUrlStatus('https://example.com/blocked', 'HEAD', { isRequestAllowed: async () => false });
    assert.equal(result.blockedReason, 'robots_txt');
    const record = page(input.startUrl);
    record.brokenLinks = [{ url: 'https://example.com/blocked', isExternal: false, blockedReason: result.blockedReason, anchorText: 'Book now' }];
    const findings = evaluateLinkRules(record);
    assert.equal(findings[0].severity, 'info');
    assert.equal(findings[0].evidence.includes('Book now'), true);
    const agents = createSecureAgents();
    try {
      await assert.rejects(secureFetchPage('https://example.com/blocked', { agents, allowedRegistrableDomain: 'example.com', isRequestAllowed: async () => false }), /ROBOTS_DISALLOWED/);
    } finally { agents.httpAgent.destroy(); agents.httpsAgent.destroy(); }
  });
});
