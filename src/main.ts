import { Actor, log } from 'apify';
import { BasicCrawler } from '@crawlee/basic';
import { load } from 'cheerio';
import { URL } from 'node:url';
import type { AuditIssue, ActorInput, BrokenLinkItem, PageAuditRecord } from './types.js';
import { validateAuthorization, validateUrlSafety, isSameScope } from './security/url-validator.js';
import {
  createSecureAgents,
  resolveAndValidateHost,
  secureCheckUrlStatus,
  secureFetchPage,
} from './security/dns-guard.js';
import { normalizeUrl, isCrawlTrap } from './crawler/url-normalizer.js';
import { selectAdditionalLinkTargets } from './crawler/link-targets.js';
import { fetchRobotsTxt, fetchSitemapGraph, isAllowedByRobotsTxt } from './crawler/robots-sitemap.js';
import { createIssueFingerprint, evaluateLinkRules, evaluatePageRules } from './audit/rules-engine.js';
import { enrichCollectedPages } from './audit/enrichment.js';
import { loadBaseline, saveBaseline, compareWithBaseline, createCoverageSignature, isBaselineComparable, hasVerifiedTlsCoverage } from './baseline/regression-tracker.js';
import { atomicPushAndChargePage, getPageAuditAllowance } from './billing/charging.js';
import { saveReportsAndSummary } from './reports/reporter.js';
import { countMissingAlt, hasNoindexDirective, inferPageType, readRobotsMeta, getDocumentBaseUrl, readCanonicalLink, readMetaContent, isHtmlContentType, loadPageHtml } from './audit/page-context.js';
import { getLinkFindingType } from './audit/link-context.js';
import { withDeadline } from './network/deadline.js';

interface PageLinks {
  internal: string[];
  external: string[];
  malformed: BrokenLinkItem[];
  anchors?: Map<string, string>;
}

interface LinkStatus {
  statusCode?: number;
  errorMessage?: string;
  blocked: boolean;
  finalUrl?: string;
  blockedReason?: string;
}

const BLOCKED_STATUSES = new Set([401, 403, 429, 451]);

await Actor.init();

try {
  const rawInput = await Actor.getInput<ActorInput>() ?? {
    startUrl: 'https://example.com',
    confirmAuthorizedUse: false,
  };

  if (!rawInput.startUrl) throw new Error('startUrl parameter is required.');
  validateAuthorization(rawInput.startUrl, rawInput.confirmAuthorizedUse === true);
  const { url: startUrlObject, registrableDomain } = validateUrlSafety(rawInput.startUrl);
  const startUrlNormalized = normalizeUrl(startUrlObject.href);

  const requestedMaxPages = clamp(rawInput.maxPages ?? 25, 1, 250);
  const maxCrawlDepth = clamp(rawInput.maxCrawlDepth ?? 3, 0, 10);
  const maxLinksPerPage = clamp(rawInput.maxLinksPerPage ?? 100, 1, 500);
  const checkExternalLinks = rawInput.checkExternalLinks ?? false;
  const maxExternalLinks = clamp(rawInput.maxExternalLinks ?? 250, 0, 2_000);
  const maxInternalLinks = clamp(rawInput.maxInternalLinks ?? 200, 0, 2_000);
  const includePerformance = rawInput.includePerformance ?? false;
  const maxPerformancePages = clamp(rawInput.maxPerformancePages ?? 1, 1, 5);
  const compareWithPreviousRun = rawInput.compareWithPreviousRun ?? true;
  const generateHtmlReport = rawInput.generateHtmlReport ?? true;
  const generatePdfReport = rawInput.generatePdfReport ?? false;
  const generateCsvReport = rawInput.generateCsvReport ?? true;
  const failOnSeverity = rawInput.failOnSeverity ?? 'none';
  const crawlMode = rawInput.crawlMode ?? 'website';
  if (!['website', 'url_list'].includes(crawlMode)) throw new Error('crawlMode must be website or url_list.');
  if (!['none', 'error', 'critical'].includes(failOnSeverity)) throw new Error('Invalid failOnSeverity.');
  const crawlSitemap = (rawInput.crawlSitemap ?? false) && crawlMode === 'website';
  const priorityUrls = [...new Set((rawInput.priorityUrls ?? []).map((url) => {
    validateUrlSafety(url);
    if (!isSameScope(url, registrableDomain)) throw new Error('Every priority URL must be inside the authorized startUrl domain.');
    if (isCrawlTrap(url).isTrap) throw new Error(`Priority URL is a crawl trap: ${url}`);
    return normalizeUrl(url);
  }))];
  if (priorityUrls.length > 50) throw new Error('At most 50 priority URLs are allowed.');
  const paidPageAllowance = getPageAuditAllowance(requestedMaxPages);
  if (paidPageAllowance < 1) {
    throw new Error('The run maximum cost cannot cover one page-audited event. Increase the run budget and try again.');
  }
  const maxPages = Math.min(requestedMaxPages, paidPageAllowance);

  log.info(`Starting authorized website audit for ${startUrlNormalized}`, {
    registrableDomain,
    maxPages,
    maxCrawlDepth,
    maxLinksPerPage,
    checkExternalLinks,
    includePerformance,
  });

  await withDeadline(async () => resolveAndValidateHost(startUrlObject.hostname), 15_000, 'Initial DNS validation');

  const robotsCache = new Map<string, ReturnType<typeof fetchRobotsTxt>>();
  const getRobotsForUrl = (urlStr: string) => {
    const origin = new URL(urlStr).origin;
    let promise = robotsCache.get(origin);
    if (!promise) {
      promise = fetchRobotsTxt(urlStr);
      robotsCache.set(origin, promise);
    }
    return promise;
  };
  const isRequestAllowed = async (url: string) => isAllowedByRobotsTxt(url, await getRobotsForUrl(url));

  const startRobots = await getRobotsForUrl(startUrlNormalized);
  const sitemapUrls = new Set<string>();
  let discoveredSitemapUrl: string | undefined;
  const defaultSitemapUrl = `${startUrlObject.protocol}//${startUrlObject.host}/sitemap.xml`;
  const sitemapCandidates = [...new Set([defaultSitemapUrl, ...startRobots.sitemapUrls])]
    .filter((url) => isSameScope(url, registrableDomain));
  let sitemapLimitReached = sitemapCandidates.length > 5;
  let sitemapDiscoveryComplete = !sitemapLimitReached
    && startRobots.sitemapUrls.every((url) => isSameScope(url, registrableDomain));
  let failedSitemaps = 0;

  for (const sitemapCandidate of sitemapCandidates.slice(0, 5)) {
    const discovered = await fetchSitemapGraph(sitemapCandidate, {
      authorizedRegistrableDomain: registrableDomain,
      maxUrls: Math.min(maxPages * 20, 5_000),
      maxSitemaps: 10,
      maxTotalBytes: 10 * 1024 * 1024,
      isRequestAllowed,
      allowMissingRoot: sitemapCandidate === defaultSitemapUrl && !startRobots.sitemapUrls.includes(sitemapCandidate),
    });
    for (const url of discovered.urls) sitemapUrls.add(normalizeUrl(url));
    if (discovered.urls.size > 0 && !discoveredSitemapUrl) discoveredSitemapUrl = sitemapCandidate;
    sitemapDiscoveryComplete &&= discovered.complete;
    failedSitemaps += discovered.failedSitemaps;
    sitemapLimitReached ||= discovered.limitReached;
  }
  log.info(`Loaded ${sitemapUrls.size} in-scope sitemap URL(s).`);

  const loadedBaseline = compareWithPreviousRun
    ? await loadBaseline(registrableDomain, rawInput.baselineKey)
    : undefined;

  const secureAgents = createSecureAgents();
  const seeds = [startUrlNormalized, ...priorityUrls.filter((url) => url !== startUrlNormalized)];
  if (crawlSitemap) seeds.push(...[...sitemapUrls].filter((url) => !seeds.includes(url) && !isCrawlTrap(url).isTrap));
  const seedUrls = seeds.slice(0, maxPages);
  const seenRequestedUrls = new Set<string>(seedUrls);
  const seenFinalUrls = new Set<string>();
  const pageRecords: PageAuditRecord[] = [];
  const pageLinks = new Map<string, PageLinks>();
  const linkStatuses = new Map<string, LinkStatus>();
  const externalCandidates = new Set<string>();
  let crawlHadFailures = false;
  let skippedPages = 0;
  let failedPages = 0;

  try {
    const crawler = new BasicCrawler({
      maxConcurrency: 2,
      minConcurrency: 1,
      sameDomainDelaySecs: 1,
      maxRequestRetries: 1,
      retryOnBlocked: false,
      useSessionPool: false,
      requestHandlerTimeoutSecs: 45,
      maxRequestsPerCrawl: maxPages,
      requestHandler: async ({ request }) => {
        const requestedUrl = request.url;
        const requestedNormalized = normalizeUrl(requestedUrl);
        const depth = Number(request.userData.depth ?? 0);
        const trap = isCrawlTrap(requestedUrl);
        if (trap.isTrap) {
          skippedPages++;
          log.info(`Skipped crawl trap (${trap.reason}): ${requestedUrl}`);
          return;
        }

        const robotsData = await getRobotsForUrl(requestedUrl);
        if (!isAllowedByRobotsTxt(requestedUrl, robotsData)) {
          skippedPages++;
          linkStatuses.set(requestedNormalized, { blocked: true, blockedReason: 'robots_txt' });
          log.info(`Skipped URL disallowed by robots.txt: ${requestedUrl}`);
          return;
        }

        const response = await secureFetchPage(requestedUrl, {
          allowedRegistrableDomain: registrableDomain,
          agents: secureAgents,
          maxBytes: 5 * 1024 * 1024,
          maxRedirects: 5,
          timeoutMs: 20_000,
          isRequestAllowed,
        });
        const finalNormalized = normalizeUrl(response.finalUrl);
        const observedStatus: LinkStatus = {
          statusCode: response.statusCode,
          blocked: BLOCKED_STATUSES.has(response.statusCode),
          finalUrl: response.finalUrl,
        };
        // Preserve redirect aliases even when their destination was already audited.
        linkStatuses.set(requestedNormalized, observedStatus);
        linkStatuses.set(finalNormalized, observedStatus);
        if (seenFinalUrls.has(finalNormalized)) return;
        if (pageRecords.length >= maxPages) return;
        if (observedStatus.blocked) {
          skippedPages++;
          return;
        }

        const finalRobots = await getRobotsForUrl(response.finalUrl);
        if (!isAllowedByRobotsTxt(response.finalUrl, finalRobots)) {
          skippedPages++;
          log.info(`Skipped redirect target disallowed by robots.txt: ${response.finalUrl}`);
          return;
        }
        if (seenFinalUrls.has(finalNormalized)) return;

        if (pageRecords.length >= maxPages) return;
        const contentType = headerValue(response.headers['content-type']) || 'application/octet-stream';
        const isHtml = isHtmlContentType(contentType);
        const $ = isHtml ? loadPageHtml(response.bodyBytes, contentType) : load('');
        const title = isHtml ? $('title').first().text().trim() || null : null;
        const metaDescription = isHtml ? readMetaContent($, 'description') : null;
        const canonical = isHtml ? readCanonicalLink($, response.finalUrl) : { url: null };
        const robotsMeta = isHtml ? readRobotsMeta($) : [];
        const xRobotsTag = toHeaderArray(response.headers['x-robots-tag']).map((value) => value.toLowerCase().trim());
        const robotsTxtAllowed = isAllowedByRobotsTxt(response.finalUrl, finalRobots);
        const isNoindex = hasNoindexDirective(robotsMeta, xRobotsTag);

        const h1Texts = isHtml ? $('h1').map((_, element) => $(element).text().trim()).get() : [];
        const totalImages = isHtml ? $('img').length : 0;
        const missingAltCount = isHtml ? countMissingAlt($) : 0;

        const links: PageLinks = { internal: [], external: [], malformed: [], anchors: new Map() };
        const baseUrl = getDocumentBaseUrl($, response.finalUrl);
        const perPageSeen = new Set<string>();
        if (isHtml) {
          $('a[href]').each((_, element) => {
            if (perPageSeen.size + links.malformed.length >= maxLinksPerPage) return;
            const rawHref = $(element).attr('href')?.trim();
            if (!rawHref || /^(#|mailto:|tel:|javascript:|data:)/i.test(rawHref)) return;

            try {
              const absolute = new URL(rawHref, baseUrl).href;
              validateUrlSafety(absolute);
              const normalized = normalizeUrl(absolute);
              if (perPageSeen.has(normalized)) return;
              perPageSeen.add(normalized);
              links.anchors!.set(normalized, $(element).text().trim().replace(/\s+/g, ' ').slice(0, 160));

              if (isSameScope(normalized, registrableDomain)) {
                links.internal.push(normalized);
              } else {
                links.external.push(normalized);
                if (checkExternalLinks && externalCandidates.size < maxExternalLinks) externalCandidates.add(normalized);
              }
            } catch (error) {
              const invalidUrl = error !== null && typeof error === 'object' && 'code' in error && error.code === 'ERR_INVALID_URL';
              links.malformed.push({
                url: rawHref,
                errorMessage: `Malformed or unsafe link target: ${(error as Error).message}`,
                isExternal: false,
                findingType: invalidUrl ? 'invalid' : 'blocked',
                ...(invalidUrl ? {} : { blockedReason: 'url_safety' }),
                anchorText: $(element).text().trim().slice(0, 160),
              });
            }
          });
        }

        const record: PageAuditRecord = {
          recordType: 'page_audit',
          url: response.finalUrl,
          normalizedUrl: finalNormalized,
          statusCode: response.statusCode,
          contentType,
          redirectChain: response.redirectChain,
          title,
          metaDescription,
          canonicalUrl: canonical.url,
          canonicalError: canonical.error,
          auditScope: response.statusCode === 200 && isHtml ? 'html' : 'status_only',
          indexability: {
            isIndexable: response.statusCode === 200 && !isNoindex && robotsTxtAllowed,
            robotsMeta,
            xRobotsTag,
            robotsTxtAllowed,
            reason: !robotsTxtAllowed ? 'Disallowed by robots.txt' : isNoindex ? 'Marked noindex' : undefined,
          },
          headings: {
            h1Count: h1Texts.length,
            h1Texts,
            h2Count: isHtml ? $('h2').length : 0,
            h3Count: isHtml ? $('h3').length : 0,
          },
          linkSummary: {
            internalLinksCount: links.internal.length,
            externalLinksCount: links.external.length,
            brokenLinksCount: links.malformed.length,
            blockedLinksCount: 0,
            unverifiedLinksCount: 0,
          },
          brokenLinks: [...links.malformed],
          imageSummary: { totalImages, missingAltCount },
          sitemapContext: {
            inSitemap: sitemapUrls.has(finalNormalized),
            sitemapUrl: discoveredSitemapUrl,
            discoveryComplete: sitemapDiscoveryComplete,
          },
          performanceSummary: { measured: false },
          tlsSummary: { checked: false },
          securityHeaders: {
            strictTransportSecurity: headerValue(response.headers['strict-transport-security']),
            contentSecurityPolicy: headerValue(response.headers['content-security-policy']),
            xContentTypeOptions: headerValue(response.headers['x-content-type-options']),
            xFrameOptions: headerValue(response.headers['x-frame-options']),
            referrerPolicy: headerValue(response.headers['referrer-policy']),
            permissionsPolicy: headerValue(response.headers['permissions-policy']),
          },
          issues: [],
          score: 100,
          auditedAt: new Date().toISOString(),
          businessContext: {
            priorityPage: priorityUrls.includes(requestedNormalized) || priorityUrls.includes(finalNormalized)
              || ['conversion', 'product', 'service'].includes(inferPageType(response.finalUrl)),
            pageType: inferPageType(response.finalUrl),
            discoverySource: request.userData.discoverySource ?? 'link',
          },
        };

        record.issues = evaluatePageRules(record, $);
        pageRecords.push(record);
        seenFinalUrls.add(finalNormalized);
        pageLinks.set(finalNormalized, links);

        if (crawlMode === 'website' && depth < maxCrawlDepth) {
          const toEnqueue = links.internal
            .filter((url) => !seenRequestedUrls.has(url) && !isCrawlTrap(url).isTrap)
            .slice(0, Math.max(0, maxPages - seenRequestedUrls.size));
          if (toEnqueue.length > 0) {
            for (const url of toEnqueue) seenRequestedUrls.add(url);
            try {
              await crawler.addRequests(toEnqueue.map((url) => ({ url, uniqueKey: url, userData: { depth: depth + 1 } })));
            } catch (error) {
              crawlHadFailures = true;
              for (const url of toEnqueue) seenRequestedUrls.delete(url);
              throw error;
            }
          }
        }

        log.info(`Fetched page [${pageRecords.length}/${maxPages}]: ${response.finalUrl}`);
      },
      failedRequestHandler: async ({ request }, error) => {
        crawlHadFailures = true;
        failedPages++;
        if (error.message.includes('ROBOTS_DISALLOWED')) {
          linkStatuses.set(normalizeUrl(request.url), { blocked: true, blockedReason: 'robots_txt' });
        }
        log.warning(`Failed to audit '${request.url}': ${error.message}`);
      },
    });

    await crawler.run(seedUrls.map((url) => ({ url, uniqueKey: url, userData: {
      depth: 0, discoverySource: url === startUrlNormalized ? 'start' : priorityUrls.includes(url) ? 'priority' : 'sitemap',
    } })));

    if (pageRecords.length === 0) {
      throw new Error('Zero useful pages were audited. Check the URL, authorization, robots.txt policy, and run log.');
    }
    await enrichCollectedPages(pageRecords, { includePerformance, maxPerformancePages, pageSpeedApiKey: rawInput.pageSpeedApiKey });

    const allInternalLinks = selectAdditionalLinkTargets(
      [...pageLinks.values()].flatMap((links) => links.internal), linkStatuses, maxInternalLinks,
    );
    const allExternalLinks = checkExternalLinks ? [...externalCandidates].slice(0, maxExternalLinks) : [];
    const linksToCheck = [...allInternalLinks, ...allExternalLinks]
      .filter((url) => !linkStatuses.has(url));

    const scheduleByHost = createHostPacedScheduler();
    const linkCheckDeadline = Date.now() + Math.min(180_000, Math.max(10_000, pageRecords.length * 10_000));
    let linkCheckTimeLimitReached = false;
    await mapWithConcurrency(linksToCheck, 4, async (url) => {
      if (Date.now() >= linkCheckDeadline) { linkCheckTimeLimitReached = true; return; }
      const internal = isSameScope(url, registrableDomain);
      const result = await scheduleByHost(url, internal ? 1_000 : 250, async () => {
        if (Date.now() >= linkCheckDeadline) { linkCheckTimeLimitReached = true; return undefined; }
        return await secureCheckUrlStatus(url, 'HEAD', {
          maxRedirects: 5,
          allowedRegistrableDomain: internal ? registrableDomain : undefined,
          agents: secureAgents,
          isRequestAllowed,
        });
      });
      if (!result) return;
      linkStatuses.set(url, {
        statusCode: result.statusCode || undefined,
        errorMessage: result.errorMessage,
        blocked: BLOCKED_STATUSES.has(result.statusCode) || Boolean(result.blockedReason),
        blockedReason: result.blockedReason,
        finalUrl: result.finalUrl,
      });
    });

    for (const record of pageRecords) {
      const links = pageLinks.get(record.normalizedUrl) ?? { internal: [], external: [], malformed: [] };
      for (const [isExternal, targets] of [[false, links.internal], [true, links.external]] as const) {
        for (const target of targets) {
          const status = linkStatuses.get(target);
          if (!status) continue;
          if (status.blocked || isBrokenStatus(status)) {
            const finding: BrokenLinkItem = {
              url: target,
              statusCode: status.statusCode,
              errorMessage: status.errorMessage,
              isExternal,
              blockedReason: status.blockedReason,
              anchorText: links.anchors?.get(target),
            };
            finding.findingType = getLinkFindingType(finding);
            record.brokenLinks.push(finding);
          }
        }
      }
      record.linkSummary.brokenLinksCount = record.brokenLinks.filter((link) => ['broken', 'invalid'].includes(getLinkFindingType(link))).length;
      record.linkSummary.blockedLinksCount = record.brokenLinks.filter((link) => getLinkFindingType(link) === 'blocked').length;
      record.linkSummary.unverifiedLinksCount = record.brokenLinks.filter((link) => getLinkFindingType(link) === 'unverified').length;
      record.issues.push(...evaluateLinkRules(record));
    }

    addDuplicateMetadataIssues(pageRecords);

    for (const record of pageRecords) record.score = calculatePageScore(record.issues);

    const storedRecords: PageAuditRecord[] = [];
    let spendingLimitReached = false;
    let failedPageWrites = 0;
    for (const record of pageRecords) {
      const result = await atomicPushAndChargePage(record);
      if (result.success) storedRecords.push(record);
      else if (!result.limitReached) failedPageWrites++;
      if (result.limitReached) {
        spendingLimitReached = true;
        break;
      }
    }
    if (storedRecords.length === 0) throw new Error(spendingLimitReached
      ? 'No page audit records could be stored within the run budget.'
      : 'No page audit writes could be confirmed. Check the dataset, storage API, and run log.');

    const allIssuesWithUrls = storedRecords.flatMap((record) => record.issues.map((issue) => ({ issue, url: record.url })));
    const totalErrors = allIssuesWithUrls.filter(({ issue }) => issue.severity === 'critical' || issue.severity === 'error').length;
    const totalWarnings = allIssuesWithUrls.filter(({ issue }) => issue.severity === 'warning').length;
    const averageScore = storedRecords.reduce((sum, record) => sum + record.score, 0) / storedRecords.length;
    const coverageInput = { ...rawInput, startUrl: startUrlNormalized, priorityUrls, maxPages, maxCrawlDepth,
      maxLinksPerPage, maxExternalLinks, maxInternalLinks, maxPerformancePages, crawlMode, crawlSitemap };
    const inspectedLinks = storedRecords.flatMap((record) => {
      const links = pageLinks.get(record.normalizedUrl);
      return [...(links?.internal ?? []), ...(links?.external ?? [])].filter((url) => linkStatuses.has(url));
    });
    const coverageSignature = createCoverageSignature(storedRecords.map((record) => record.normalizedUrl), coverageInput, inspectedLinks,
      storedRecords.map((record) => ({ url: record.normalizedUrl, htmlAudited: record.auditScope === 'html' })));
    const unverifiedTlsPages = storedRecords.filter((record) => record.url.startsWith('https://') && record.tlsSummary.valid === undefined).length;
    const unverifiedLinks = new Set(storedRecords.flatMap((record) => record.brokenLinks
      .filter((link) => getLinkFindingType(link) === 'unverified').map((link) => link.url))).size;
    const storedBlockedTargets = new Set(storedRecords.flatMap((record) => record.brokenLinks
      .filter((link) => getLinkFindingType(link) === 'blocked').map((link) => link.url)));
    const unresolvedRedirectPages = storedRecords.filter((record) => record.statusCode >= 300 && record.statusCode < 400).length;
    const budgetLimited = maxPages < requestedMaxPages
      || (spendingLimitReached && storedRecords.length < pageRecords.length);
    const completeCrawl = !crawlHadFailures && skippedPages === 0 && failedPageWrites === 0
      && unresolvedRedirectPages === 0 && !budgetLimited && sitemapDiscoveryComplete
      && !linkCheckTimeLimitReached && unverifiedLinks === 0 && storedBlockedTargets.size === 0 && hasVerifiedTlsCoverage(storedRecords)
      && maxPages === requestedMaxPages && storedRecords.length === pageRecords.length;
    const comparableBaseline = completeCrawl && isBaselineComparable(loadedBaseline, registrableDomain, coverageSignature)
      ? loadedBaseline
      : undefined;
    const baselineCompared = Boolean(comparableBaseline);
    const regression = baselineCompared
      ? compareWithBaseline(allIssuesWithUrls, comparableBaseline)
      : { newIssues: 0, resolvedIssues: 0, unchangedIssues: 0, materiallyChangedIssues: 0 };
    const ciPassed = !allIssuesWithUrls.some(({ issue }) => {
      if (failOnSeverity === 'critical') return issue.severity === 'critical';
      if (failOnSeverity === 'error') return issue.severity === 'critical' || issue.severity === 'error';
      return false;
    });
    const storedPageLinks = storedRecords.map((record) => pageLinks.get(record.normalizedUrl))
      .filter((links): links is PageLinks => Boolean(links));
    const allDiscoveredLinks = new Set(storedPageLinks.flatMap((links) => [...links.internal, ...links.external]));
    const storedCheckedTargets = new Set([...allDiscoveredLinks].filter((url) => linkStatuses.has(url)));
    const storedBrokenTargets = new Set(storedRecords.flatMap((record) => record.brokenLinks
      .filter((link) => ['broken', 'invalid'].includes(getLinkFindingType(link))).map((link) => link.url)));
    const uncheckedLinks = [...allDiscoveredLinks].filter((url) => !linkStatuses.has(url)).length;
    const incompleteReasons = [
      !sitemapDiscoveryComplete ? 'Sitemap discovery is incomplete; missing membership is unverified.' : '',
      failedPageWrites > 0 ? `Could not confirm saving ${failedPageWrites} page record(s).` : '',
      unresolvedRedirectPages > 0 ? `${unresolvedRedirectPages} page redirect destination(s) could not be verified.` : '',
      unverifiedLinks > 0 || storedBlockedTargets.size > 0 ? 'Link availability is incomplete.' : '',
    ].filter(Boolean);
    const baselineReason = !completeCrawl
      ? `${incompleteReasons.join(' ') || 'Partial crawl.'} ${compareWithPreviousRun ? 'Prior baseline preserved.' : 'Comparison disabled.'}`
      : !compareWithPreviousRun ? 'Comparison disabled.'
      : !loadedBaseline ? 'No previous baseline; this run is eligible to establish one.'
      : !baselineCompared ? 'Audited URLs, page check coverage, checked links, or audit settings changed; this run is eligible for a fresh baseline.' : 'Same audited URLs, page check coverage, checked links, and audit settings.';

    const summary = await saveReportsAndSummary(
      storedRecords.length,
      storedCheckedTargets.size,
      storedBrokenTargets.size,
      storedBlockedTargets.size,
      totalErrors,
      totalWarnings,
      averageScore,
      regression,
      baselineCompared,
      ciPassed,
      storedRecords,
      allIssuesWithUrls,
      generateHtmlReport,
      generatePdfReport,
      generateCsvReport,
      { agencyName: rawInput.agencyName, clientName: rawInput.clientName, brandColor: rawInput.brandColor,
        coverage: { crawlMode, pageLimit: maxPages, sitemapUrlsDiscovered: sitemapUrls.size,
          sitemapDiscoveryComplete, failedSitemaps, sitemapLimitReached,
          skippedPages, failedPages, failedPageWrites, unresolvedRedirectPages, budgetLimited,
          uncheckedLinks, linkCheckTimeLimitReached, unverifiedTlsPages, unverifiedLinks,
          htmlPagesAudited: storedRecords.filter((record) => record.auditScope === 'html').length,
          externalLinksEnabled: checkExternalLinks, baselineReason,
          priorityUrlsRequested: priorityUrls.length,
          priorityUrlsAudited: priorityUrls.filter((url) => storedRecords.some((record) => record.normalizedUrl === url
            || normalizeUrl(linkStatuses.get(url)?.finalUrl ?? '') === record.normalizedUrl)).length } },
    );

    const baselineEligible = compareWithPreviousRun && completeCrawl;
    if (baselineEligible) {
      const baselineSaved = await saveBaseline(
        registrableDomain,
        allIssuesWithUrls,
        storedRecords.length,
        averageScore,
        rawInput.baselineKey,
        coverageSignature,
      );
      summary.baselineSaved = baselineSaved;
      if (!baselineSaved) {
        summary.agentSummary += ' Baseline save failed; comparison state was not advanced.';
        if (summary.coverage) summary.coverage.baselineReason += ' Baseline save failed; comparison state was not advanced.';
      }
      await Actor.setValue('OUTPUT', summary);
    } else if (compareWithPreviousRun) {
      log.warning('The prior baseline was preserved because this audit was partial or hit a run limit.');
    }

    log.info('Audit finished.', {
      pagesAudited: summary.pagesAudited,
      score: summary.score,
      ciPassed: summary.ciPassed,
      reports: summary.reports,
    });

    if (!ciPassed) {
      await Actor.fail(`Audit completed, but the '${failOnSeverity}' severity threshold was breached.`);
    }
  } finally {
    secureAgents.httpAgent.destroy();
    secureAgents.httpsAgent.destroy();
  }
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  log.error(`Actor failed: ${message}`);
  await Actor.fail(message);
} finally {
  await Actor.exit();
}

function clamp(value: number, minimum: number, maximum: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new Error('Audit limits must be finite numbers.');
  return Math.min(Math.max(Math.trunc(value), minimum), maximum);
}

function headerValue(value: string | string[] | undefined): string | null {
  if (Array.isArray(value)) return value.join('; ');
  return typeof value === 'string' ? value : null;
}

function toHeaderArray(value: string | string[] | undefined): string[] {
  if (Array.isArray(value)) return value;
  return typeof value === 'string' ? [value] : [];
}

function isBrokenStatus(status: LinkStatus): boolean {
  return Boolean(status.errorMessage)
    || status.statusCode === undefined
    || status.statusCode === 0
    || status.statusCode >= 300;
}

async function mapWithConcurrency<T>(
  values: T[],
  concurrency: number,
  worker: (value: T) => Promise<void>,
): Promise<void> {
  let nextIndex = 0;
  const workers = Array.from({ length: Math.min(concurrency, values.length) }, async () => {
    while (nextIndex < values.length) {
      const index = nextIndex++;
      await worker(values[index]);
    }
  });
  await Promise.all(workers);
}

function createHostPacedScheduler() {
  const chains = new Map<string, Promise<void>>();
  const lastStartedAt = new Map<string, number>();

  return async function schedule<T>(url: string, delayMs: number, task: () => Promise<T>): Promise<T> {
    const host = new URL(url).hostname;
    const prior = chains.get(host) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => { release = resolve; });
    chains.set(host, prior.catch(() => undefined).then(() => current));
    await prior.catch(() => undefined);

    const elapsed = Date.now() - (lastStartedAt.get(host) ?? 0);
    if (elapsed < delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs - elapsed));
    lastStartedAt.set(host, Date.now());
    try {
      return await task();
    } finally {
      release();
    }
  };
}

function addDuplicateMetadataIssues(records: PageAuditRecord[]): void {
  addDuplicateIssues(records, 'title', 'DUPLICATE_TITLE', 'Duplicate HTML title');
  addDuplicateIssues(records, 'metaDescription', 'DUPLICATE_META_DESCRIPTION', 'Duplicate meta description');
}

function addDuplicateIssues(
  records: PageAuditRecord[],
  field: 'title' | 'metaDescription',
  ruleId: string,
  label: string,
): void {
  const groups = new Map<string, PageAuditRecord[]>();
  for (const record of records) {
    if (!record.indexability.isIndexable || record.statusCode !== 200) continue;
    const value = record[field]?.trim().toLowerCase();
    if (!value) continue;
    const group = groups.get(value) ?? [];
    group.push(record);
    groups.set(value, group);
  }

  for (const group of groups.values()) {
    if (group.length < 2) continue;
    for (const record of group) {
      const value = record[field] ?? '';
      record.issues.push({
        ruleId,
        severity: 'warning',
        category: 'SEO',
        message: `${label} is shared by ${group.length} audited pages.`,
        evidence: `${field}: ${value}`,
        recommendation: `Give each indexable page a unique, descriptive ${field === 'title' ? 'title' : 'meta description'}.`,
        fingerprint: createIssueFingerprint(ruleId, record.url, value.toLowerCase()),
      });
    }
  }
}

function calculatePageScore(issues: AuditIssue[]): number {
  const penalty = issues.reduce((total, issue) => {
    if (issue.severity === 'critical') return total + 25;
    if (issue.severity === 'error') return total + 15;
    if (issue.severity === 'warning') return total + 5;
    return total;
  }, 0);
  return Math.max(0, Number((100 - penalty).toFixed(1)));
}
