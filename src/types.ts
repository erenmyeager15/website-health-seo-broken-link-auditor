export interface ActorInput {
  startUrl: string;
  confirmAuthorizedUse: boolean;
  maxPages?: number;
  maxCrawlDepth?: number;
  maxLinksPerPage?: number;
  checkExternalLinks?: boolean;
  maxExternalLinks?: number;
  maxInternalLinks?: number;
  includePerformance?: boolean;
  pageSpeedApiKey?: string;
  maxPerformancePages?: number;
  compareWithPreviousRun?: boolean;
  baselineKey?: string;
  generateHtmlReport?: boolean;
  generatePdfReport?: boolean;
  generateCsvReport?: boolean;
  failOnSeverity?: 'none' | 'error' | 'critical';
  crawlMode?: 'website' | 'url_list' | 'exact_url_list';
  priorityUrls?: string[];
  crawlSitemap?: boolean;
  agencyName?: string;
  clientName?: string;
  brandColor?: string;
}

export type IssueSeverity = 'info' | 'warning' | 'error' | 'critical';

export interface AuditIssue {
  ruleId: string;
  severity: IssueSeverity;
  category: string;
  message: string;
  evidence: string;
  recommendation: string;
  fingerprint: string;
}

export interface BrokenLinkItem {
  url: string;
  statusCode?: number;
  errorMessage?: string;
  isExternal: boolean;
  anchorText?: string;
  blockedReason?: string;
  findingType?: 'broken' | 'invalid' | 'blocked' | 'unverified';
}

export interface PageAuditRecord {
  recordType: 'page_audit';
  url: string;
  normalizedUrl: string;
  statusCode: number;
  contentType: string;
  redirectChain: string[];
  title: string | null;
  metaDescription: string | null;
  canonicalUrl: string | null;
  canonicalError?: string;
  auditScope?: 'html' | 'status_only';
  indexability: {
    isIndexable: boolean;
    robotsMeta: string[];
    xRobotsTag: string[];
    robotsTxtAllowed: boolean;
    reason?: string;
  };
  headings: {
    h1Count: number;
    h1Texts: string[];
    h2Count: number;
    h3Count: number;
  };
  linkSummary: {
    internalLinksCount: number;
    externalLinksCount: number;
    brokenLinksCount: number;
    blockedLinksCount: number;
    unverifiedLinksCount?: number;
  };
  brokenLinks: BrokenLinkItem[];
  imageSummary: {
    totalImages: number;
    missingAltCount: number;
  };
  sitemapContext: {
    inSitemap: boolean;
    sitemapUrl?: string;
    /** A false inSitemap value is inconclusive when discovery is incomplete. */
    discoveryComplete?: boolean;
  };
  performanceSummary: {
    measured: boolean;
    labData?: {
      performanceScore: number;
      firstContentfulPaintMs?: number;
      largestContentfulPaintMs?: number;
      cumulativeLayoutShift?: number;
      totalBlockingTimeMs?: number;
    };
    fieldData?: {
      available: boolean;
      lcpMs?: number;
      fidMs?: number;
      inpMs?: number;
      cls?: number;
    };
    error?: string;
    skipped?: boolean;
    skipReason?: string;
  };
  tlsSummary: {
    checked: boolean;
    valid?: boolean;
    issuer?: string;
    validFrom?: string;
    validTo?: string;
    daysRemaining?: number;
    error?: string;
    errorCode?: string;
  };
  securityHeaders: {
    strictTransportSecurity: string | null;
    contentSecurityPolicy: string | null;
    xContentTypeOptions: string | null;
    xFrameOptions: string | null;
    referrerPolicy: string | null;
    permissionsPolicy: string | null;
  };
  issues: AuditIssue[];
  score: number;
  auditedAt: string;
  businessContext?: {
    priorityPage: boolean;
    pageType: 'conversion' | 'product' | 'service' | 'content' | 'general';
    discoverySource: 'start' | 'priority' | 'sitemap' | 'link';
  };
}

export interface BaselineIssue {
  ruleId: string;
  severity: IssueSeverity;
  url: string;
  fingerprint: string;
  evidenceHash?: string;
}

export interface BaselineStore {
  domain: string;
  updatedAt: string;
  issues: Record<string, BaselineIssue>;
  summary: {
    pagesAudited: number;
    score: number;
  };
  coverageSignature?: string;
}

export interface FixQueueItem {
  rank: number;
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  ruleId: string;
  severity: IssueSeverity;
  owner: 'Developer' | 'SEO specialist' | 'Content editor';
  affectedPages: number;
  priorityPages: number;
  urls: string[];
  recommendation: string;
  rationale: string;
}

export interface ReportOptions {
  agencyName?: string;
  clientName?: string;
  brandColor?: string;
  coverage?: {
    crawlMode: 'website' | 'url_list' | 'exact_url_list';
    pageLimit: number;
    sitemapUrlsDiscovered: number;
    sitemapDiscoveryComplete?: boolean;
    failedSitemaps?: number;
    sitemapLimitReached?: boolean;
    skippedPages: number;
    failedPages: number;
    failedPageWrites?: number;
    unresolvedRedirectPages?: number;
    budgetLimited: boolean;
    uncheckedLinks: number;
    linkCheckTimeLimitReached: boolean;
    unverifiedTlsPages?: number;
    unverifiedLinks?: number;
    htmlPagesAudited?: number;
    externalLinksEnabled: boolean;
    baselineReason: string;
    priorityUrlsRequested: number;
    priorityUrlsAudited: number;
    plannedUrls?: number;
    discoveredUrls?: number;
    fetchedUrls?: number;
    confirmedSavedUrls?: number;
    confirmedChargedEvents?: number;
    auditStatus?: 'complete'|'partial'|'empty';
    sitemapDiscoverySkipped?: boolean;
  };
}

export interface AuditSummary {
  pagesAudited: number;
  linksChecked: number;
  brokenLinks: number;
  blockedLinks: number;
  errors: number;
  warnings: number;
  score: number;
  newIssues: number;
  resolvedIssues: number;
  unchangedIssues: number;
  materiallyChangedIssues: number;
  baselineCompared: boolean;
  baselineSaved?: boolean;
  ciPassed: boolean;
  agentSummary: string;
  branding?: { agencyName: string; clientName: string; brandColor: string };
  coverage?: ReportOptions['coverage'];
  fixQueue?: FixQueueItem[];
  reports: {
    jsonSummaryUrl: string;
    htmlReportUrl: string;
    pdfReportUrl?: string;
    csvReportUrl?: string;
    fixQueueJsonUrl?: string;
    fixQueueCsvUrl?: string;
    datasetId?: string;
  };
}

export interface AuditContext {
  input: Required<ActorInput>;
  startUrlNormalized: string;
  registrableDomain: string;
  sitemapUrls: Set<string>;
  sitemapFetched: boolean;
  sitemapUrl?: string;
  seenNormalizedUrls: Set<string>;
  externalLinksChecked: Map<string, { statusCode?: number; errorMessage?: string; blocked: boolean }>;
  externalCheckQueue: Set<string>;
  pagesAuditedCount: number;
  performancePagesAudited: number;
  spendingLimitReached: boolean;
  baseline?: BaselineStore;
  allIssues: Array<{ issue: AuditIssue; url: string }>;
  pageRecords: PageAuditRecord[];
  linksCheckedCount: number;
  brokenLinksCount: number;
  blockedLinksCount: number;
}
