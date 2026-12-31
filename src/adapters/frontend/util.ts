export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Basename of a forward-slash relative path. */
export function baseNameOf(relativePath: string): string {
  const index = relativePath.lastIndexOf('/');
  return index === -1 ? relativePath : relativePath.slice(index + 1);
}

/** Lowercase extension including the leading dot ('' when none). */
export function extensionOf(relativePath: string): string {
  const base = baseNameOf(relativePath).toLowerCase();
  const index = base.lastIndexOf('.');
  return index > 0 ? base.slice(index) : '';
}

export function isSourceMapPath(relativePath: string): boolean {
  return extensionOf(relativePath) === '.map';
}

const HTML_LIKE_EXTENSIONS = new Set(['.html', '.htm', '.jsx', '.tsx']);
const SCRIPT_OR_STYLE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.tsx',
  '.css',
  '.vue',
  '.svelte',
]);

export function isHtmlLikePath(relativePath: string): boolean {
  return HTML_LIKE_EXTENSIONS.has(extensionOf(relativePath));
}

export function isScriptOrStylePath(relativePath: string): boolean {
  return SCRIPT_OR_STYLE_EXTENSIONS.has(extensionOf(relativePath));
}
