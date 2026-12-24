// Isolated orchestration fixture: real crawler and Actor entrypoint, mocked transport/storage/payments.
import { EventEmitter } from 'node:events';
import { mock } from 'node:test';
import dns from 'node:dns/promises';
import https from 'node:https';
import tls from 'node:tls';
import http from 'node:http';
import { gzipSync, brotliCompressSync } from 'node:zlib';
import { readFileSync, writeFileSync } from 'node:fs';
import { Actor, log } from 'apify';
import { Configuration } from '@crawlee/basic';
import { MemoryStorage } from '@crawlee/memory-storage';
import type { ActorInput, BaselineStore, PageAuditRecord } from '../../src/types.js';

const config = Configuration.getGlobalConfig();
config.set('storageClient', new MemoryStorage({ persistStorage: false, localDataDirectory: process.env.SEO_DEBUG_STORAGE_DIR }));
config.set('purgeOnStart', false);
log.setLevel(log.LEVELS.OFF);
// All non-demo synthetic fixture targets have explicit fixture authorization.
let input: ActorInput = {
  startUrl: 'https://example.com/', confirmAuthorizedUse: true, crawlMode: 'url_list',
  priorityUrls: ['https://example.com/?page=1', 'https://example.com/?page=2'],
  maxPages: 3, maxCrawlDepth: 0, maxInternalLinks: 0, includePerformance: false,
  compareWithPreviousRun: true, baselineKey: 'budget-fixture',
  generateHtmlReport: false, generatePdfReport: false, generateCsvReport: false,
};
const scenario = process.env.SEO_DEBUG_SCENARIO;
const sandboxScenario=Boolean(scenario?.startsWith('sandbox-'));
if(sandboxScenario){
  const schema=JSON.parse(readFileSync('.actor/INPUT_SCHEMA.json','utf8')) as {properties:Record<string,Record<string,unknown>>};
  const props=Object.entries(schema.properties);
  const prefill=Object.fromEntries(props.filter(([,v])=>Object.hasOwn(v,'prefill')).map(([k,v])=>[k,v.prefill]));
  const defaults=Object.fromEntries(props.filter(([,v])=>Object.hasOwn(v,'default')).map(([k,v])=>[k,v.default]));
  input=(scenario==='sandbox-filled-defaults'?{...defaults,...prefill}:prefill) as unknown as ActorInput;
  if(scenario==='sandbox-changed-target')input.startUrl='https://books.toscrape.com/?unexpected=1';
  if(scenario==='sandbox-unknown-input')(input as unknown as Record<string,unknown>).proxyConfiguration={useApifyProxy:true};
  if(scenario==='sandbox-broader-default')delete input.maxInternalLinks;
}

const exactTwenty = scenario === 'strict-twenty' || scenario === 'strict-twenty-budget';
if(exactTwenty){
  input.startUrl='https://example.com/audit-00?utm_source=fixture&b=2&a=1';
  input.crawlMode='exact_url_list';
  input.priorityUrls=Array.from({length:19},(_,index)=>'https://example.com/audit-'+String(index+1).padStart(2,'0'));
  input.maxPages=20;
  input.maxInternalLinks=200;
  input.checkExternalLinks=true;
  input.maxExternalLinks=200;
  input.crawlSitemap=true;
  input.includePerformance=true;
  input.generateHtmlReport=true;
}
const strictSingle=scenario==='strict-one-complete'||scenario==='strict-zero-allowance'||scenario==='strict-sdk-aggregate';
const strictRefused=['strict-refused','strict-refused-oversize','strict-refused-invalid-body','strict-refused-407'].includes(scenario??'');
if(strictSingle||strictRefused){
  input.crawlMode='exact_url_list';
  input.priorityUrls=strictRefused?['https://example.com/second','https://example.com/third']:[];
  input.maxPages=10;
  input.generateHtmlReport=true;
  input.crawlSitemap=true;
  input.includePerformance=true;
}
const linkScenarios = ['link-failure', 'blocked-link', 'policy-link', 'invalid-link', 'redirect-link'];
const htmlScenarios = ['document-base', 'invalid-canonical', 'mixed-base'];
const responseScenarios = ['charset-header', 'charset-meta', 'stacked-content', 'mime-parameter'];
const sitemapScenarios = ['sitemap-gzip', 'sitemap-complete', 'sitemap-partial', 'sitemap-malformed'];
if (sitemapScenarios.includes(scenario ?? '')) {
  input.priorityUrls = [];
  input.crawlMode = 'website';
  input.crawlSitemap = true;
  input.generateHtmlReport = true;
}
if (linkScenarios.includes(scenario ?? '') || htmlScenarios.includes(scenario ?? '') || responseScenarios.includes(scenario ?? '')) {
  input.priorityUrls = [];
  input.maxPages = 1;
  input.maxInternalLinks = 1;
  input.failOnSeverity = 'error';
  input.generateHtmlReport = true;
}
if (scenario === 'mime-parameter') input.includePerformance = true;
if (scenario === 'cross-tenant') {
  input.startUrl = 'https://agency-one.github.io/';
  input.confirmAuthorizedUse = true;
  input.priorityUrls = ['https://agency-two.github.io/'];
}
if (process.env.SEO_DEBUG_REPORT_PATH) {
  input.generatePdfReport = true;
  input.agencyName = 'Agency QA preview';
  input.clientName = 'Unverified link report - controlled test fixture';
}
if (scenario === 'trailing-seeds') input.priorityUrls = ['https://example.com/catalog', 'https://example.com/catalog/'];
if (scenario === 'trailing-links') {
  input.priorityUrls = [];
  input.crawlMode = 'website';
  input.maxCrawlDepth = 1;
}
if (scenario === 'page-redirect' || scenario === 'storage-failure') input.generateHtmlReport = true;
let remaining = scenario === 'trimmed' ? 2 : scenario==='strict-twenty-budget'?3:(scenario==='strict-one-complete'||scenario==='strict-sdk-aggregate')?1:scenario==='strict-zero-allowance'?0:input.maxPages ?? 3;
if(scenario==='sandbox-zero-budget')remaining=0;
const rows: PageAuditRecord[] = [], failures: string[] = [];
const output = new Map<string, unknown>();
let baseline: BaselineStore | undefined = process.env.SEO_DEBUG_BASELINE
  ? JSON.parse(process.env.SEO_DEBUG_BASELINE) as BaselineStore : undefined;
let baselineReads=0,baselineWrites=0;
const baselineStore = {
  getValue: async () => {
    baselineReads++;
    if(scenario==='baseline-read-failed')throw new Error('Synthetic baseline read failure');
    if(scenario==='baseline-malformed')return {domain:'example.com',issues:[]};
    if(scenario==='baseline-changed'&&baselineReads>1)return {...baseline!,updatedAt:'2026-12-24T00:00:00.000Z'};
    return baseline;
  },
  setValue: async (_key: string, value: BaselineStore) => { baselineWrites++;baseline = value; },
};
mock.method(Actor, 'init', async () => {});
mock.method(Actor, 'exit', async () => {});
mock.method(Actor, 'fail', async (message: string) => { failures.push(message); });
mock.method(Actor, 'getInput', async () => input);
mock.method(Actor, 'getChargingManager', () => ({
  getPricingInfo: () => ({ isPayPerEvent: true, perEventPrices: { 'page-audited': 0.005 } }),
  calculateMaxEventChargeCountWithinLimit: () => remaining,
  getChargedEventCount: (name: string) => name==='page-audited'?rows.length:name==='apify-actor-start'?1:0,
}));
let pushAttempts = 0;
mock.method(Actor, 'pushData', async (record: PageAuditRecord) => {
  pushAttempts++;
  if (scenario === 'storage-all-failed') throw new Error('Dataset API unavailable.');
  if (scenario === 'storage-cost-limit' && pushAttempts === 2) throw new Error('Maximum total charge exceeded.');
  if (scenario === 'storage-failure' && pushAttempts === 1) throw new Error('API rate limit exceeded.');
  if (remaining < 1) throw new Error('Fixture budget exceeded.');
  rows.push(record);
  remaining--;
  return { chargedCount: scenario==='strict-sdk-aggregate'||sandboxScenario?2:1, eventChargeLimitReached: remaining === 0, chargeableWithinLimit: { 'page-audited': remaining } };
});
mock.method(Actor, 'openDataset', async () => ({ id: 'fixture-dataset' }));
mock.method(Actor, 'openKeyValueStore', async (name?: string) => name ? baselineStore : {
  setValue: async (key: string, value: unknown) => { output.set(key, value); },
  getPublicUrl: (key: string) => `https://fixture.invalid/${key}`,
});
mock.method(Actor, 'setValue', async (key: string, value: unknown) => { output.set(key, value); });
const dnsLookups:string[]=[];
mock.method(dns, 'lookup', async (hostname:string) => {
  dnsLookups.push(hostname);
  return scenario==='dns-stall'?await new Promise(()=>{}):[{address:'93.184.216.34',family:4}];
});
const requests: string[] = [];
mock.method(https, 'get', (url: URL) => { requests.push(url.href); throw new Error('No real optional network requests are permitted in this fixture.'); });
mock.method(http, 'request', () => { throw new Error('Unexpected HTTP request in isolated fixture.'); });
mock.method(https, 'request', (url: URL, options: { method?: string }, callback: (response: EventEmitter) => void) => {
  requests.push(url.href);
  if(sandboxScenario&&(url.origin!=='https://books.toscrape.com'||!['/','/robots.txt'].includes(url.pathname)||url.search)){
    throw new Error('Unexpected sandbox source request in isolated fixture');
  }
  const request = new EventEmitter();
  Object.assign(request, {
    setTimeout() { return request; }, destroy() {},
    end() {
      queueMicrotask(() => {
        // Separate bounded-file fixtures from page responses: the real Actor still
        // performs discovery, permission checks, crawling, charging and reporting.
        const serve = (statusCode: number, body: Buffer, headers: http.IncomingHttpHeaders = {}) => {
          const response = Object.assign(new EventEmitter(), { statusCode, headers, destroy() {} });
          callback(response);
          response.emit('data', body);
          response.emit('end');
        };
        if(scenario==='sandbox-robots-denied'&&url.pathname==='/robots.txt'){
          serve(403,Buffer.from('Denied'),{'content-length':'999999999','content-encoding':'gzip'});return;
        }
        if(scenario==='sandbox-refused'&&url.pathname==='/'){
          serve(403,Buffer.from('Denied'),{'content-length':'999999999','content-encoding':'gzip'});return;
        }
        if(exactTwenty){
          if(url.pathname==='/robots.txt'){
            serve(200,Buffer.from('User-agent: *\nDisallow: /audit-05\nSitemap: https://example.com/sitemap.xml'),{'content-type':'text/plain'});
            return;
          }
          if(url.pathname==='/sitemap.xml'){
            const extras=Array.from({length:100},(_,idx)=>'<url><loc>https://example.com/extra-'+idx+'</loc></url>').join('');
            serve(200,Buffer.from('<urlset>'+extras+'</urlset>'),{'content-type':'application/xml'});
            return;
          }
          if(url.pathname==='/audit-04'){serve(404,Buffer.from('Not found'),{'content-type':'text/html'});return;}
          if(url.pathname==='/audit-06'){serve(302,Buffer.from(''),{'location':'/off-list','content-type':'text/html'});return;}
          if(url.pathname==='/audit-19'){serve(403,Buffer.from('Denied'),{'content-type':'text/plain'});return;}
          const canonical=url.pathname==='/audit-01'?'https://example.com/wrong-canonical':url.href.replace(/&/g,'&amp;');
          const body=url.pathname==='/audit-03'?'<div id="app"></div><script src="/outside-script"></script>'
            : (url.pathname==='/audit-02'?'<p>Static fixture has no heading or table.</p>':'<h1>Fixture heading</h1><table><tr><td>Verified static cell</td></tr></table>')
              +'<a href="/unplanned">Unplanned</a><a href="https://foreign.invalid/path">Foreign</a><a href="https://u:secret@example.com/x">Unsafe credentials</a>';
          serve(200,Buffer.from('<html lang="en"><head><title>Fixture selected page</title><link rel="canonical" href="'+canonical+'"></head><body>'+body+'</body></html>'),{'content-type':'text/html'});
          return;
        }
        if(strictRefused&&url.pathname==='/'){
          const status=scenario==='strict-refused-407'?407:403;
          serve(status,Buffer.from('invalid compressed response'),scenario==='strict-refused-oversize'?{'content-length':'999999999'}:{'content-encoding':'gzip'});
          return;
        }
        if(['robots-invalid-agent','robots-invalid-group'].includes(scenario??'')&&url.pathname==='/robots.txt'){
          serve(200,Buffer.from(scenario==='robots-invalid-agent'?'User-agent:\nDisallow: /':'Sitemap: https://example.com/sitemap.xml\nDisallow: /'),{'content-type':'text/plain'});return;
        }
        if(scenario==='sitemap-refused'&&url.pathname==='/robots.txt'){
          serve(200,Buffer.from('User-agent: *\nAllow: /\nSitemap: https://example.com/another.xml'),{'content-type':'text/plain'});return;
        }
        if(scenario==='sitemap-refused'&&url.pathname==='/sitemap.xml'){
          serve(403,Buffer.from('Denied'),{'content-length':'999999999','content-encoding':'gzip'});return;
        }
        if (scenario === 'robots-compressed' && url.pathname === '/robots.txt') {
          serve(200, brotliCompressSync(gzipSync(Buffer.from('User-agent: *\nDisallow: /'))),
            { 'content-type': 'text/plain', 'content-encoding': 'gzip, br' });
          return;
        }
        if (sitemapScenarios.includes(scenario ?? '') && url.pathname === '/sitemap.xml') {
          serve(200, Buffer.from('<sitemapindex><sitemap><loc>https://example.com/one.xml.gz</loc></sitemap><sitemap><loc>https://example.com/two.xml</loc></sitemap></sitemapindex>'));
          return;
        }
        if (sitemapScenarios.includes(scenario ?? '') && url.pathname === '/one.xml.gz') {
          const xml = '<urlset><url><loc>https://example.com/from-sitemap</loc></url></urlset>';
          serve(200, scenario === 'sitemap-gzip' ? gzipSync(Buffer.from(xml)) : Buffer.from(xml));
          return;
        }
        if (sitemapScenarios.includes(scenario ?? '') && url.pathname === '/two.xml') {
          const xml = '<urlset><url><loc>https://example.com/second-sitemap-page</loc></url></urlset>';
          serve(scenario === 'sitemap-partial' ? 503 : 200,
            Buffer.from(scenario === 'sitemap-malformed' ? xml.replace('</urlset>', '</broken>') : xml));
          return;
        }
        if (scenario === 'link-failure' && options.method === 'HEAD' && url.pathname === '/target') {
          request.emit('error', Object.assign(new Error('Connection timed out'), { code: 'ETIMEDOUT' }));
          return;
        }
        const missing = ['/robots.txt', '/sitemap.xml'].includes(url.pathname);
        const status = strictRefused && url.pathname==='/' ? 403 : ['robots-redirect', 'robots-resolved'].includes(scenario ?? '') && url.pathname === '/robots.txt' ? 302
          : scenario === 'page-resolved' && !missing && url.pathname === '/' ? 302
          : scenario === 'page-redirect' && !missing ? 302
          : scenario === 'blocked-link' && url.pathname === '/target' ? 403
          : scenario === 'redirect-link' && url.pathname === '/target' ? 302 : missing ? 404 : 200;
        const location = scenario === 'robots-resolved' && url.pathname === '/robots.txt' ? '/rules.txt'
          : scenario === 'page-resolved' && status === 302 ? `/landing${url.search}` : undefined;
        const contentType = !missing && scenario === 'mime-parameter' ? 'application/json; profile="text/html"'
          : !missing && scenario === 'charset-header' ? 'text/html; charset="windows-1252"'
          : scenario === 'non-html' && !missing ? 'application/json' : 'text/html';
        const response = Object.assign(new EventEmitter(), {
          statusCode: status, headers: { 'content-type': contentType,
            ...(scenario === 'stacked-content' && !missing ? { 'content-encoding': 'gzip, br' } : {}),
            ...(location ? { location } : {}) }, destroy() {},
        });
        callback(response);
        const links = scenario === 'trailing-links' && url.pathname === '/'
          ? '<a href="/catalog">Catalog</a><a href="/catalog/">Catalog slash</a>'
          : ['link-failure', 'blocked-link', 'redirect-link'].includes(scenario ?? '') ? '<a href="/target">Target</a>'
          : scenario === 'policy-link' ? '<a href="http://127.0.0.1/admin">Restricted target</a>'
          : scenario === 'invalid-link' ? '<a href="http://[broken">Malformed target</a>' : '';
        const metadata = scenario === 'document-base'
          ? '<base href="https://example.com/catalog/"><link rel="alternate CANONICAL" href="product"><meta name="DESCRIPTION" content="A descriptive fixture summary with sufficient length for the audit."><meta name="VIEWPORT" content="width=device-width">'
          : scenario === 'invalid-canonical' ? '<link rel="canonical" href="http://[broken"><meta name="viewport" content="width=device-width">'
          : scenario === 'mixed-base' ? '<base href="http://cdn.example.com/assets/"><link rel="canonical" href="https://example.com/"><meta name="viewport" content="width=device-width">'
          : '<meta name="viewport" content="width=device-width">';
        const resources = scenario === 'mixed-base' ? '<script src="bundle.js"></script><link rel="alternate STYLESHEET" href="theme.css">' : '';
        let body = Buffer.from(scenario === 'robots-resolved' && url.pathname === '/rules.txt' ? 'User-agent: *\nAllow: /'
          : missing ? '' : scenario === 'non-html' ? '{"fixture":true}'
          : scenario === 'mime-parameter' ? '{"fixture":"JSON response"}'
          : `<html lang="en"><head><title>Fixture audit page</title>${metadata}${resources}</head><body><h1>Fixture</h1>${links}</body></html>`);
        if (!missing && ['charset-header', 'charset-meta'].includes(scenario ?? '')) {
          const charset = scenario === 'charset-meta' ? 'windows-1252' : 'utf-8';
          body = Buffer.from(`<html lang="en"><head><meta charset="${charset}"><title>Caf\xe9 agency</title><meta name="description" content="Descriptive caf\xe9 agency information for customers and search engines."><meta name="viewport" content="width=device-width"></head><body><h1>Caf\xe9 agency</h1></body></html>`, 'latin1');
        }
        if (scenario === 'stacked-content' && !missing) body = brotliCompressSync(gzipSync(body));
        response.emit('data', body);
        response.emit('end');
      });
    },
  });
  return request;
});
mock.method(tls, 'connect', () => {
  const socket = Object.assign(new EventEmitter(), {
    authorized: true, setTimeout: () => socket, end() {}, destroy() {},
    getPeerCertificate: () => ({ valid_from: 'Jan 1 00:00:00 2020 GMT', valid_to: 'Jan 1 00:00:00 2030 GMT', issuer: { O: 'Fixture' } }),
  });
  queueMicrotask(() => socket.emit('secureConnect'));
  return socket;
});

await import('../../src/main.js');
if (process.env.SEO_DEBUG_REPORT_PATH && output.get('report.pdf')) {
  writeFileSync(process.env.SEO_DEBUG_REPORT_PATH, output.get('report.pdf') as Buffer);
}
process.stdout.write(`SEO_DEBUG_RESULT=${JSON.stringify({ rows, summary: output.get('OUTPUT'), coverageReceipt:output.get('CRAWL_COVERAGE'),baseline, baselineWrites, failures, requests,dnsLookups,pushAttempts, html: output.get('report.html') })}\n`);
