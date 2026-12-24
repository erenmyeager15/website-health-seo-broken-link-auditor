/**
 * The owner of Books to Scrape expressly provides it as a developer sandbox
 * (https://toscrape.com/). The no-checkbox path is intentionally limited
 * to this literal HTTPS root and the complete bounded quick-start contract.
 * It does not grant authority for any other URL or audit scope.
 */
export const SANDBOX_DEMO_INPUT = Object.freeze({
  startUrl: 'https://books.toscrape.com/',
  confirmAuthorizedUse: false,
  crawlMode: 'exact_url_list',
  priorityUrls: Object.freeze([]),
  maxPages: 1,
  maxCrawlDepth: 0,
  maxLinksPerPage: 25,
  maxInternalLinks: 0,
  checkExternalLinks: false,
  maxExternalLinks: 0,
  crawlSitemap: false,
  includePerformance: false,
  maxPerformancePages: 1,
  compareWithPreviousRun: false,
  generateHtmlReport: true,
  generatePdfReport: false,
  generateCsvReport: true,
  failOnSeverity: 'none',
});

/** The generic input schema/entrypoint defaults, not demo defaults. Missing
 * fields may match the demo only if their actual generic default is identical;
 * missing fields with broader defaults (for example maxPages) reject it.
 */
export const AUDIT_INPUT_DEFAULTS: Partial<Record<keyof typeof SANDBOX_DEMO_INPUT,unknown>> = Object.freeze({
  confirmAuthorizedUse:false,crawlMode:'website',priorityUrls:Object.freeze([]),
  maxPages:25,maxCrawlDepth:3,maxLinksPerPage:100,maxInternalLinks:200,
  checkExternalLinks:false,maxExternalLinks:250,crawlSitemap:false,
  includePerformance:false,maxPerformancePages:1,compareWithPreviousRun:true,
  generateHtmlReport:true,generatePdfReport:false,generateCsvReport:true,failOnSeverity:'none',
});

export function isExactSandboxDemoInput(value:unknown):boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const input=value as Record<string,unknown>;
  const allowed=Object.keys(SANDBOX_DEMO_INPUT);
  if(Object.keys(input).some(k=>!allowed.includes(k))) return false;
  return allowed.every(rawKey=>{
    const key=rawKey as keyof typeof SANDBOX_DEMO_INPUT;
    const expected=SANDBOX_DEMO_INPUT[key];
    const actual=Object.hasOwn(input,key)?input[key]:AUDIT_INPUT_DEFAULTS[key];
    if(Array.isArray(expected))return Array.isArray(actual)&&actual.length===0;
    return actual===expected;
  });
}
