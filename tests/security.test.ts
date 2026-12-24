import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AUDIT_INPUT_DEFAULTS, SANDBOX_DEMO_INPUT, isExactSandboxDemoInput } from '../src/security/demo-input.js';
import {
  validateAuthorization,
  isPrivateOrBlockedIp,
  validateUrlSafety,
  isSameOrigin,
  parseAndNormalizeHostname,
} from '../src/security/url-validator.js';
import { isBlockedDomain } from '../src/security/blocklist.js';
import { secureLookupHook } from '../src/security/dns-guard.js';

describe('Security & SSRF Protections', () => {
  test('Authorization boundary requirements', () => {
    assert.doesNotThrow(() => validateAuthorization(SANDBOX_DEMO_INPUT));
    assert.throws(() => validateAuthorization({startUrl:'https://example.com',confirmAuthorizedUse:false}), /Unauthorized: confirmAuthorizedUse=true is required/);
    assert.throws(() => validateAuthorization({startUrl:'https://customer-site.com',confirmAuthorizedUse:false}), /Unauthorized: confirmAuthorizedUse=true is required/);
    assert.doesNotThrow(() => validateAuthorization({startUrl:'https://customer-site.com',confirmAuthorizedUse:true}));
  });

  test('Actual Actor schema prefill and schema-filled effective defaults match the narrow sandbox contract',()=>{
    const schema=JSON.parse(readFileSync('.actor/INPUT_SCHEMA.json','utf8')) as {properties:Record<string,Record<string,unknown>>};
    const props=Object.entries(schema.properties);
    const prefill:Record<string,unknown>=Object.fromEntries(props.filter(([,v])=>Object.hasOwn(v,'prefill')).map(([k,v])=>[k,v.prefill]));
    const defaults:Record<string,unknown>=Object.fromEntries(props.filter(([,v])=>Object.hasOwn(v,'default')).map(([k,v])=>[k,v.default]));
    assert.deepEqual(prefill,SANDBOX_DEMO_INPUT);
    assert.deepEqual({...defaults,priorityUrls:[]},AUDIT_INPUT_DEFAULTS);
    assert.equal(defaults.confirmAuthorizedUse,false);
    assert.equal(defaults.crawlMode,'website');
    assert.equal(isExactSandboxDemoInput(prefill),true);
    assert.equal(isExactSandboxDemoInput({...defaults,...prefill}),true);
    const safeOmissions:Record<string,unknown>={...prefill};
    for(const key of ['confirmAuthorizedUse','priorityUrls','checkExternalLinks','crawlSitemap','includePerformance','maxPerformancePages','generateHtmlReport','generatePdfReport','generateCsvReport','failOnSeverity'])delete safeOmissions[key];
    assert.equal(isExactSandboxDemoInput(safeOmissions),true);
    for(const key of ['startUrl','crawlMode','maxPages','maxCrawlDepth','maxLinksPerPage','maxInternalLinks','maxExternalLinks','compareWithPreviousRun']){
      const altered:Record<string,unknown>={...prefill};delete altered[key];
      assert.equal(isExactSandboxDemoInput(altered),false,key);
      assert.throws(()=>validateAuthorization(altered),/Unauthorized/);
    }
  });

  test('Any changed literal target, scope, unknown input, or malformed authorization rejects unchecked sandbox use',()=>{
    const variants:Record<string,unknown>[]=[
      {startUrl:'https://books.toscrape.com'},{startUrl:'http://books.toscrape.com/'},
      {startUrl:'https://books.toscrape.com/?x=1'},{startUrl:'https://books.toscrape.com/#x'},
      {startUrl:'https://books.toscrape.com/catalogue/page-2.html'},
      {startUrl:'https://other.toscrape.com/'},{startUrl:'https://books.toscrape.com:443/'},
      {startUrl:'https://name:fixture-secret@books.toscrape.com/'},{startUrl:'https://example.com/'},
      {priorityUrls:['https://books.toscrape.com/']},{priorityUrls:null},{maxPages:2},{maxCrawlDepth:1},
      {maxLinksPerPage:26},{maxInternalLinks:1},{maxExternalLinks:1},{checkExternalLinks:true},
      {crawlMode:'website'},{crawlMode:'url_list'},{crawlSitemap:true},{includePerformance:true},
      {maxPerformancePages:2},{pageSpeedApiKey:'fixture-placeholder'},{compareWithPreviousRun:true},
      {baselineKey:'fixture'},{proxyConfiguration:{useApifyProxy:true}},{proxy:true},{unexpected:false},
      {agencyName:'other'},{generatePdfReport:true},{failOnSeverity:'error'},{confirmAuthorizedUse:'true'},
      {confirmAuthorizedUse:null},{maxPages:'1'},{maxPages:null},
    ];
    for(const change of variants){const input={...SANDBOX_DEMO_INPUT,...change};
      assert.equal(isExactSandboxDemoInput(input),false,JSON.stringify(change));
      assert.throws(()=>validateAuthorization(input),/Unauthorized/);
    }
    assert.equal(isExactSandboxDemoInput(null),false);
    assert.throws(()=>validateAuthorization(undefined),/Unauthorized/);
    assert.doesNotThrow(()=>validateAuthorization({...SANDBOX_DEMO_INPUT,startUrl:'https://authorized-client.example/',confirmAuthorizedUse:true}));
  });

  test('Protocol, credential, and port restrictions', () => {
    assert.throws(() => validateUrlSafety('ftp://example.com'), /Prohibited protocol/);
    assert.throws(() => validateUrlSafety('file:///etc/passwd'), /Prohibited protocol/);
    assert.throws(() => validateUrlSafety('http://admin:secret@example.com'), /URL credentials are strictly prohibited/);
    assert.throws(() => validateUrlSafety('http://example.com:8080/path'), /Custom port '8080'/);
    assert.throws(() => validateUrlSafety('https://example.com:22/'), /Custom port '22'/);

    // Standard ports 80 and 443 are allowed
    assert.doesNotThrow(() => validateUrlSafety('http://example.com:80/'));
    assert.doesNotThrow(() => validateUrlSafety('https://example.com:443/'));
  });

  test('Enforced Domain Blocklist', () => {
    assert.equal(isBlockedDomain('169.254.169.254').blocked, true);
    assert.equal(isBlockedDomain('instance-data').blocked, true);
    assert.equal(isBlockedDomain('metadata.google.internal').blocked, true);
    assert.equal(isBlockedDomain('authorized-public-site.gov').blocked, false);
    assert.equal(isBlockedDomain('optout-example-domain.com').blocked, true);
    assert.equal(isBlockedDomain('example.com').blocked, false);

    assert.throws(() => validateUrlSafety('https://optout-example-domain.com'), /Blocked domain:/);
  });

  test('Private, Loopback, Link-Local, and Metadata IP Rejection across Formats', () => {
    const blockedHosts = [
      'localhost',
      'sub.localhost',
      '127.0.0.1',
      '127.0.1.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.100',
      '169.254.169.254', // AWS/Cloud metadata
      '100.100.100.200', // Alibaba metadata
      '0.0.0.0',
      '224.0.0.1',
      '192.0.2.1', // Documentation
      '192.0.0.1', // IETF protocol assignments
      '198.18.0.1', // Benchmarking
      '198.19.255.254', // Benchmarking
      '::1',
      '::127.0.0.1', // Deprecated IPv4-compatible IPv6
      '::7f00:1', // Hex IPv4-compatible loopback
      'fe80::1',
      'fc00::1',
      '2001:db8::1',
      '2001:10::1', // ORCHID
      '2001:20::1', // ORCHIDv2
      '2002::1', // 6to4 tunneling
    ];

    for (const host of blockedHosts) {
      const res = isPrivateOrBlockedIp(host);
      assert.equal(res.blocked, true, `Expected ${host} to be blocked as private/prohibited IP.`);
      assert.throws(() => validateUrlSafety(`http://${host}/`), /SSRF security check failed|Blocked domain|Malformed URL/);
    }

    assert.equal(isPrivateOrBlockedIp('8.8.8.8').blocked, false);
    assert.equal(isPrivateOrBlockedIp('172.66.147.243').blocked, false);
  });

  test('Alternative IP Representations (Decimal, Hex, Octal, Encoded, IPv4-Mapped)', () => {
    const alternativeFormats = [
      { host: '2130706433', desc: 'Decimal for 127.0.0.1' },
      { host: '2852039166', desc: 'Decimal for 169.254.169.254' },
      { host: '0x7f000001', desc: 'Hex for 127.0.0.1' },
      { host: '0xa9fea9fe', desc: 'Hex for 169.254.169.254' },
      { host: '0177.0.0.1', desc: 'Octal for 127.0.0.1' },
      { host: '127.1', desc: 'Shortened dot-decimal for 127.0.0.1' },
      { host: '%31%32%37.%30.%30.%31', desc: 'URL-encoded 127.0.0.1' },
      { host: '::ffff:127.0.0.1', desc: 'IPv4-mapped IPv6 for 127.0.0.1' },
      { host: '0:0:0:0:0:ffff:7f00:1', desc: 'IPv4-mapped hex IPv6 for 127.0.0.1' },
    ];

    for (const item of alternativeFormats) {
      const normalized = parseAndNormalizeHostname(item.host);
      const res = isPrivateOrBlockedIp(normalized);
      assert.equal(res.blocked, true, `Expected ${item.desc} (${item.host}) to be blocked.`);
      assert.throws(() => validateUrlSafety(`http://${item.host}/`), /SSRF security check failed|Blocked domain|Malformed URL/);
    }
  });

  test('DNS Rebinding Socket Hook Interception', async () => {
    // Verify that secureLookupHook intercepts localhost resolution
    await new Promise<void>((resolve, reject) => {
      secureLookupHook('localhost', { all: true }, (err, records) => {
        if (err && err.code === 'ERR_SSRF_BLOCKED') {
          resolve();
        } else {
          reject(new Error(`Expected secureLookupHook to block localhost with ERR_SSRF_BLOCKED, got ${err?.message || JSON.stringify(records)}`));
        }
      });
    });
  });
});

test('Credential-bearing URLs fail without disclosing values and exact origins stay distinct',()=>{
 for(const url of ['https://example.com/?access_token=fixture-secret','https://example.com/?sessionId=fixture-secret','https://name:fixture-secret@example.com/']){
  assert.throws(()=>validateUrlSafety(url),(error:unknown)=>error instanceof Error&&!error.message.includes('fixture-secret'));
 }
 assert.equal(isSameOrigin('https://www.example.com/p','https://example.com'),false);
 assert.equal(isSameOrigin('http://example.com/p','https://example.com'),false);
 assert.equal(isSameOrigin('https://example.com:443/p','https://example.com'),true);
});
