export interface HtmlTagMatch {
  tag: 'script' | 'link';
  /** Raw src/href attribute value as written (caller bounds and redacts). */
  url: string;
  /** Character offset of the opening '<' of the tag. */
  offset: number;
}

export interface CspDetection {
  hasMetaCsp: boolean;
  /** Raw CSP meta content attribute when present (caller bounds/redacts). */
  content: string | null;
  hasUnsafeInline: boolean;
  /** A bare '*' source expression is present. */
  hasWildcard: boolean;
  /** Character offset of the CSP meta tag opening '<' when present. */
  offset: number | null;
}

const ATTRIBUTE_REGEX =
  /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/**
 * Regex-based HTML/JSX tag attribute parser. Attribute names are lowercased and
 * the first occurrence wins; boolean attributes map to null. Not a full HTML
 * parser (documented limitation).
 */
export function parseTagAttributes(attributeText: string): Map<string, string | null> {
  const attributes = new Map<string, string | null>();
  const regex = new RegExp(ATTRIBUTE_REGEX.source, ATTRIBUTE_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = regex.exec(attributeText)) !== null) {
    if (found[0].length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const rawName = found[1];
    if (rawName === undefined) continue;
    const name = rawName.toLowerCase();
    if (attributes.has(name)) continue;
    const value = found[2] ?? found[3] ?? found[4] ?? null;
    attributes.set(name, value);
  }
  return attributes;
}

function isExternalUrl(value: string): boolean {
  const trimmed = value.trim();
  return /^https?:\/\//i.test(trimmed) || trimmed.startsWith('//');
}

/**
 * Find external <script src> and <link rel="stylesheet" href> tags (http(s)://
 * or protocol-relative URLs) that lack a non-empty integrity attribute.
 * Inline scripts, relative URLs, data: URLs and tags with integrity are skipped.
 */
export function detectSriMissingIntegrity(content: string): HtmlTagMatch[] {
  const matches: HtmlTagMatch[] = [];
  const tagRegex = /<(script|link)\b([^>]*)>/gi;
  let found: RegExpExecArray | null;
  while ((found = tagRegex.exec(content)) !== null) {
    const rawTag = found[1];
    if (rawTag === undefined) continue;
    const tag = rawTag.toLowerCase() as 'script' | 'link';
    const attributes = parseTagAttributes(found[2] ?? '');
    let rawUrl: string | null | undefined;
    if (tag === 'script') {
      rawUrl = attributes.get('src');
    } else {
      const rel = (attributes.get('rel') ?? '').toLowerCase().split(/\s+/);
      if (!rel.includes('stylesheet')) continue;
      rawUrl = attributes.get('href');
    }
    if (rawUrl === undefined || rawUrl === null) continue;
    if (!isExternalUrl(rawUrl)) continue;
    const integrity = attributes.get('integrity');
    if (integrity !== undefined && integrity !== null && integrity.trim().length > 0) continue;
    matches.push({ tag, url: rawUrl.trim(), offset: found.index });
  }
  return matches;
}

function hasBareWildcardSource(content: string): boolean {
  const tokens = content.split(/[\s;]+/);
  return tokens.some((token) => token === '*');
}

/**
 * Inspect a HTML/JSX document for a Content-Security-Policy meta tag. The first
 * matching <meta http-equiv="Content-Security-Policy" content="..."> wins;
 * httpEquiv (JSX camelCase) is also recognized.
 */
export function detectCspMeta(content: string): CspDetection {
  const metaRegex = /<meta\b([^>]*)>/gi;
  let found: RegExpExecArray | null;
  while ((found = metaRegex.exec(content)) !== null) {
    const attributes = parseTagAttributes(found[1] ?? '');
    const equiv = attributes.get('http-equiv') ?? attributes.get('httpequiv');
    if (equiv === undefined || equiv === null) continue;
    if (equiv.trim().toLowerCase() !== 'content-security-policy') continue;
    const cspContent = attributes.get('content') ?? '';
    return {
      hasMetaCsp: true,
      content: cspContent,
      hasUnsafeInline: /'unsafe-inline'/i.test(cspContent),
      hasWildcard: hasBareWildcardSource(cspContent),
      offset: found.index,
    };
  }
  return {
    hasMetaCsp: false,
    content: null,
    hasUnsafeInline: false,
    hasWildcard: false,
    offset: null,
  };
}
