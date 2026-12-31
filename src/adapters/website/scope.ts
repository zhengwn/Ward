import { WardError } from '../../core/errors.js';

/** Normalize a hostname for case-insensitive scope matching. */
function normalizeHost(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * True when `hostname` matches an entry in the scope allow-list. Entries are
 * exact hostnames or wildcard suffixes of the form "*.example.com", which match
 * subdomains only (never the apex `example.com` and never `badexample.com`).
 */
export function hostInScope(hostname: string, scope: readonly string[]): boolean {
  const host = normalizeHost(hostname);
  if (host.length === 0) return false;
  for (const rawEntry of scope) {
    const entry = normalizeHost(rawEntry);
    if (entry.length === 0) continue;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(2);
      if (suffix.length === 0) continue;
      if (host.length > suffix.length && host.endsWith('.' + suffix)) return true;
    } else if (host === entry) {
      return true;
    }
  }
  return false;
}

/** Throw TARGET_REJECTED unless the host is covered by the declared scope. */
export function assertHostInScope(hostname: string, scope: readonly string[]): void {
  if (hostInScope(hostname, scope)) return;
  const allowed = scope.join(', ');
  throw new WardError({
    code: 'TARGET_REJECTED',
    message: `Target host "${hostname}" is outside the declared scope`,
    hint: `Allowed hosts: ${allowed || '(none)'}. The scope argument is the authorization allow-list; add "${hostname}" only if you are authorized to test it.`,
    details: { host: hostname, scope: [...scope] },
  });
}
