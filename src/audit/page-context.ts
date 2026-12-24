import { load, loadBuffer, type CheerioAPI } from 'cheerio';
import { MIMEType } from 'node:util';
import { validateUrlSafety } from '../security/url-validator.js';
import type { PageAuditRecord } from '../types.js';

const VALUE_DIRECTIVES = new Set(['max-snippet', 'max-image-preview', 'max-video-preview', 'unavailable_after']);

function parseContentType(value: string): MIMEType | undefined {
  try { return new MIMEType(value); }
  catch { return undefined; }
}

/** Match the MIME essence, never values embedded in parameters or subtype suffixes. */
export function isHtmlContentType(value: string): boolean {
  const essence = parseContentType(value)?.essence;
  return essence === 'text/html' || essence === 'application/xhtml+xml';
}

/** Preserve the original bytes so BOM, HTTP charset and HTML declarations can be honored. */
export function loadPageHtml(bytes: Buffer, contentType: string): CheerioAPI {
  if (!isHtmlContentType(contentType)) return load('');
  return loadBuffer(bytes, { encoding: {
    transportLayerEncodingLabel: parseContentType(contentType)?.params.get('charset') ?? undefined,
    // Retain the Actor's UTF-8 fallback for documents with no encoding declaration.
    defaultEncoding: 'utf-8',
  } });
}

export function hasRelToken(value: string | undefined, token: string): boolean {
  return (value ?? '').toLowerCase().split(/\s+/).includes(token.toLowerCase());
}

export function readMetaContent($: CheerioAPI, name: string): string | null {
  const element = $('meta[name]').toArray().find((node) => ($(node).attr('name') ?? '').toLowerCase() === name.toLowerCase());
  return element ? $(element).attr('content')?.trim() || null : null;
}

/** The first base href applies; invalid and data/javascript bases use the document URL. */
export function getDocumentBaseUrl($: CheerioAPI, pageUrl: string): string {
  const raw = $('base[href]').first().attr('href');
  if (raw === undefined) return pageUrl;
  try {
    const base = new URL(raw, pageUrl);
    if(['data:','javascript:'].includes(base.protocol))return pageUrl;
    // Unsafe or opaque bases cannot establish relative targets. Use a neutral
    // opaque base rather than exposing credentials or inventing a page URL.
    try{return validateUrlSafety(base.href).url.href;}catch{return 'about:invalid';}
  } catch { return pageUrl; }
}

export function readCanonicalLink($: CheerioAPI, pageUrl: string): { url: string | null; error?: string } {
  const element = $('link[rel]').toArray().find((node) => hasRelToken($(node).attr('rel'), 'canonical'));
  const raw = element ? $(element).attr('href')?.trim() : undefined;
  if (!raw) return { url: null };
  try {
    const absolute = new URL(raw,getDocumentBaseUrl($,pageUrl)).href;
    return {url:validateUrlSafety(absolute).url.href};
  } catch { return {url:null,error:'Canonical href could not be resolved safely.'}; }
}

function deniesIndexing(value: string): boolean {
  // Consume a parameter with its directive. In "max-image-preview: none",
  // none is a preview value, whereas standalone none means noindex/nofollow.
  const tokens = value.toLowerCase().matchAll(/([a-z][a-z0-9_-]*)(?:\s*:\s*([^,\s]+))?/g);
  for (const [, name, parameter] of tokens) {
    if (parameter === undefined && (name === 'noindex' || name === 'none')) return true;
  }
  return false;
}

/** Google's page indexability directives are tokens, not substring matches. */
export function hasNoindexDirective(metaValues: string[], headerValues: string[]): boolean {
  if (metaValues.some(deniesIndexing)) return true;
  for (const header of headerValues) {
    let agent = '';
    for (const part of header.toLowerCase().split(',')) {
      const scoped = part.trim().match(/^([a-z][a-z0-9_-]*)\s*:\s*(.*)$/);
      let value = part.trim();
      if (scoped && !VALUE_DIRECTIVES.has(scoped[1])) {
        agent = scoped[1];
        value = scoped[2];
      }
      if ((!agent || agent === 'googlebot') && deniesIndexing(value)) return true;
    }
  }
  return false;
}

export function readRobotsMeta($: CheerioAPI): string[] {
  return $('meta[name]').toArray()
    .filter((element) => ['robots', 'googlebot'].includes(($(element).attr('name') ?? '').toLowerCase()))
    .map((element) => ($(element).attr('content') ?? '').toLowerCase().trim())
    .filter(Boolean);
}

export function countMissingAlt($: CheerioAPI): number {
  // Empty alt is a valid decorative-image declaration. Absence is different.
  return $('img').toArray().filter((element) => $(element).attr('alt') === undefined).length;
}

export function inferPageType(url: string): NonNullable<PageAuditRecord['businessContext']>['pageType'] {
  const path = new URL(url).pathname.toLowerCase();
  if (/(?:^|\/)(?:pricing|contact|book|booking|checkout|cart|quote|demo|signup|sign-up|free-trial)(?:\/|$)/.test(path)) return 'conversion';
  if (/(?:^|\/)(?:products?|collections?|shop)(?:\/|$)/.test(path)) return 'product';
  if (/(?:^|\/)(?:services?|solutions?|locations?)(?:\/|$)/.test(path)) return 'service';
  if (/(?:^|\/)(?:blog|news|articles?|guides?|resources?)(?:\/|$)/.test(path)) return 'content';
  return 'general';
}
