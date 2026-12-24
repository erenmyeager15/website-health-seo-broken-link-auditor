import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from 'cheerio';
import { evaluateLinkRules, evaluatePageRules } from '../src/audit/rules-engine.js';
import { getLinkFindingType } from '../src/audit/link-context.js';
import { getDocumentBaseUrl, readCanonicalLink, readMetaContent } from '../src/audit/page-context.js';
import { validateUrlSafety, isSameScope } from '../src/security/url-validator.js';
import { createCoverageSignature } from '../src/baseline/regression-tracker.js';
import type { PageAuditRecord } from '../src/types.js';

function page(overrides: Partial<PageAuditRecord> = {}): PageAuditRecord {
  return { recordType: 'page_audit', url: 'https://www.example.com/page', normalizedUrl: 'https://www.example.com/page',
    statusCode: 200, contentType: 'text/html', redirectChain: [], title: 'Fixture page title',
    metaDescription: 'A descriptive fixture summary with sufficient length for the audit.', canonicalUrl: 'https://www.example.com/page',
    indexability: { isIndexable: true, robotsMeta: [], xRobotsTag: [], robotsTxtAllowed: true },
    headings: { h1Count: 1, h1Texts: ['Fixture'], h2Count: 0, h3Count: 0 },
    linkSummary: { internalLinksCount: 0, externalLinksCount: 0, brokenLinksCount: 0, blockedLinksCount: 0 },
    brokenLinks: [], imageSummary: { totalImages: 0, missingAltCount: 0 }, sitemapContext: { inSitemap: false },
    performanceSummary: { measured: false }, tlsSummary: { checked: false },
    securityHeaders: { strictTransportSecurity: null, contentSecurityPolicy: null, xContentTypeOptions: null,
      xFrameOptions: null, referrerPolicy: null, permissionsPolicy: null }, issues: [], score: 100, auditedAt: '', ...overrides };
}

test('Network and policy inspection failures never establish a broken link', () => {
  for (const statusCode of [undefined, 0, 302]) {
    const record = page({ brokenLinks: [{ url: 'https://example.com/target', isExternal: false, statusCode, errorMessage: 'Inspection unavailable' }] });
    assert.equal(getLinkFindingType(record.brokenLinks[0]), 'unverified');
    assert.deepEqual(evaluateLinkRules(record).map((issue) => [issue.ruleId, issue.severity]), [['LINK_UNVERIFIED', 'info']]);
  }
});

test('Definite HTTP errors, malformed targets and restrictions keep distinct classifications', () => {
  for (const statusCode of [404, 410, 500]) {
    const internal = page({ brokenLinks: [{ url: 'https://example.com/missing', statusCode, isExternal: false }] });
    assert.equal(getLinkFindingType(internal.brokenLinks[0]), 'broken');
    assert.equal(evaluateLinkRules(internal)[0].severity, 'error');
    internal.brokenLinks[0].isExternal = true;
    assert.equal(evaluateLinkRules(internal)[0].severity, 'warning');
  }
  for (const statusCode of [401, 403, 407, 429, 451]) {
    assert.equal(getLinkFindingType({ url: 'https://example.com/', isExternal: false, statusCode }), 'blocked');
  }
  const invalid = page({ brokenLinks: [{ url: 'http://[broken', isExternal: false, findingType: 'invalid' }] });
  assert.equal(evaluateLinkRules(invalid)[0].ruleId, 'INVALID_LINK_TARGET');
});

test('Document bases and canonical rel tokens resolve correctly without losing parse errors', () => {
  const doc = load('<base href="/catalog/"><link rel="alternate CANONICAL" href="product">');
  assert.equal(getDocumentBaseUrl(doc, 'https://example.com/page'), 'https://example.com/catalog/');
  assert.deepEqual(readCanonicalLink(doc, 'https://example.com/page'), { url: 'https://example.com/catalog/product' });
  const malformed = readCanonicalLink(load('<link rel="canonical" href="http://[broken">'), 'https://example.com/');
  assert.equal(malformed.url, null);
  assert.ok(malformed.error);
  for (const raw of ['javascript:alert(1)', 'data:text/html,test', 'http://[broken']) {
    assert.equal(getDocumentBaseUrl(load(`<base href="${raw}"><base href="https://other.example/">`), 'https://example.com/page'), 'https://example.com/page');
  }
  const opaque = readCanonicalLink(load('<base href="mailto:test@example.com"><link rel="canonical" href="product">'), 'https://example.com/');
  assert.ok(opaque.error);
  const unsafe=load('<base href="https://u:fixture-secret@example.com/"><link rel="canonical" href="product">');
  assert.equal(getDocumentBaseUrl(unsafe,'https://example.com/page'),'about:invalid');
  const invalidRelative=readCanonicalLink(unsafe,'https://example.com/page');
  assert.equal(invalidRelative.url,null);assert.ok(invalidRelative.error);
  assert.equal(JSON.stringify(invalidRelative).includes('fixture-secret'),false);

});

test('Standard metadata names are case-insensitive and canonical domains remain tenant-aware', () => {
  const doc = load('<html lang="en"><meta name="DESCRIPTION" content="Good description"><meta name="VIEWPORT" content="width=device-width"><h1>Fixture</h1>');
  assert.equal(readMetaContent(doc, 'description'), 'Good description');
  assert.equal(evaluatePageRules(page(), doc).some((issue) => issue.ruleId === 'VIEWPORT_MISSING'), false);
  assert.equal(evaluatePageRules(page({ canonicalUrl: 'https://shop.example.com/master' }), doc).some((issue) => issue.ruleId.startsWith('CANONICAL_')), false);
  const external = evaluatePageRules(page({ canonicalUrl: 'https://publisher.example.net/master' }), doc).find((issue) => issue.ruleId === 'CANONICAL_EXTERNAL');
  assert.equal(external?.severity, 'info');
  assert.ok(evaluatePageRules(page({ canonicalUrl: 'javascript:alert(1)' }), doc).some((issue) => issue.ruleId === 'CANONICAL_BROKEN'));
});

test('Mixed resources use the document base and JSON-LD MIME types ignore case', () => {
  const mixed = load('<html lang="en"><base href="http://cdn.example.com/"><meta name="viewport" content="width=device-width"><script src="bundle.js"></script><link rel="alternate STYLESHEET" href="theme.css"><script type="Application/LD+JSON; charset=UTF-8">{bad}</script><h1>Fixture</h1>');
  const issues = evaluatePageRules(page(), mixed);
  assert.ok(issues.some((issue) => issue.ruleId === 'MIXED_CONTENT'));
  assert.ok(issues.some((issue) => issue.ruleId === 'STRUCTURED_DATA_SYNTAX_ERROR'));
  const secure = load('<html lang="en"><base href="https://cdn.example.com/"><meta name="viewport" content="width=device-width"><script src="//cdn.example.com/app.js"></script><h1>Fixture</h1>');
  assert.equal(evaluatePageRules(page(), secure).some((issue) => issue.ruleId === 'MIXED_CONTENT'), false);
});

test('Private suffixes isolate hosted clients and baseline namespaces', () => {
  for (const suffix of ['github.io', 'blogspot.com', 's3.amazonaws.com']) {
    const client = `agency-one.${suffix}`;
    const domain = validateUrlSafety(`https://${client}/`).registrableDomain;
    assert.equal(domain, client);
    assert.equal(isSameScope(`https://agency-two.${suffix}/`, domain), false);
    assert.equal(isSameScope(`https://docs.${client}/`, domain), true);
  }
});

test('Coverage signatures include which pages received HTML content checks', () => {
  const input = { startUrl: 'https://example.com/', confirmAuthorizedUse: false };
  assert.notEqual(createCoverageSignature([input.startUrl], input, [], [{ url: input.startUrl, htmlAudited: true }]),
    createCoverageSignature([input.startUrl], input, [], [{ url: input.startUrl, htmlAudited: false }]));
});
