import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const tempDirs: string[] = [];

/** Create a temp directory tracked for cleanup by cleanupTempDirs(). */
export function createTempDir(prefix = 'ward-frontend-test-'): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

/** Remove every temp directory created through createTempDir(). */
export function cleanupTempDirs(): void {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
}

/** Write a map of relative path -> string/Buffer into a fixture root. */
export function writeFixtureTree(root: string, files: Record<string, string | Buffer>): void {
  for (const [relativePath, content] of Object.entries(files)) {
    const absolutePath = path.join(root, relativePath);
    mkdirSync(path.dirname(absolutePath), { recursive: true });
    writeFileSync(absolutePath, content);
  }
}

/** Create a symbolic link at linkPath pointing at target. */
export function createSymlink(target: string, linkPath: string): void {
  mkdirSync(path.dirname(linkPath), { recursive: true });
  symlinkSync(target, linkPath);
}

/** Raw secret values embedded in the vulnerable fixture; must never appear in output. */
export const RAW_SECRETS = {
  aws: 'AKIAWARDFIXTURE12345',
  google: 'AIzaWardFixtureGoogleKey0123456789abcde',
  stripe: 'sk_live_wardFixtureStripeKey123',
  github: 'ghp_wardFixtureGithubToken123456',
  slack: 'xoxb-ward-fixture-slack-token-123',
  jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ3YXJkLWZpeHR1cmUifQ.wardFixtureSignature12345',
  generic: 'wardFixtureGenericSecret12345',
  privateKeyBody: 'MIIEowIBAAKCAQEAwardFixturePrivateKeyBody1234567890abcdef',
  privateKeyEnd: '-----END RSA PRIVATE KEY-----',
  mapSource: 'mapSourceSecretValue987654321',
  envPassword: 'envSuperSecretValue12345',
  envApiKey: 'envApiKeyValue67890',
  envJwtSecret: 'envJwtSecretValue24680',
  malformedPackage: 'packageMalformedSecret12345',
  malformedMap: 'mapMalformedSecret12345',
} as const;

/** Every raw fixture secret (excluding the private-key BEGIN header, which masking keeps). */
export const ALL_RAW_SECRETS: readonly string[] = [
  RAW_SECRETS.aws,
  RAW_SECRETS.google,
  RAW_SECRETS.stripe,
  RAW_SECRETS.github,
  RAW_SECRETS.slack,
  RAW_SECRETS.jwt,
  RAW_SECRETS.generic,
  RAW_SECRETS.privateKeyBody,
  RAW_SECRETS.privateKeyEnd,
  RAW_SECRETS.mapSource,
  RAW_SECRETS.envPassword,
  RAW_SECRETS.envApiKey,
  RAW_SECRETS.envJwtSecret,
  RAW_SECRETS.malformedPackage,
  RAW_SECRETS.malformedMap,
];

/** Vulnerable web-frontend fixture triggering every frontend fact category. */
export function vulnerableFrontendFiles(): Record<string, string> {
  const appMap = JSON.stringify({
    version: 3,
    file: 'app.js',
    sources: ['src/config.ts', 'src/empty.ts'],
    sourcesContent: ['export const password = "' + RAW_SECRETS.mapSource + '";\n', null],
    names: [],
    mappings: 'AAAA',
  });
  const orphanMap = JSON.stringify({
    version: 3,
    sources: ['src/orphan.ts'],
    sourcesContent: ['export const ok = 1;\n'],
    names: [],
    mappings: 'AAAA',
  });
  const packageJson = JSON.stringify(
    {
      name: 'ward-vulnerable-frontend',
      version: '1.0.0',
      dependencies: {
        react: '18.2.0',
        'left-pad': '*',
        'remote-lib': 'https://example.invalid/remote-lib.tgz',
      },
      devDependencies: {
        vite: 'latest',
        eslint: '^9.0.0',
      },
      peerDependencies: {
        'react-dom': '>=18',
      },
      optionalDependencies: {
        fsevents: '2.3.3',
      },
    },
    null,
    2,
  );
  return {
    '.env': [
      '# production env fixture',
      'DB_PASSWORD=' + RAW_SECRETS.envPassword,
      'API_KEY=' + RAW_SECRETS.envApiKey,
      'export JWT_SECRET=' + RAW_SECRETS.envJwtSecret,
      'EMPTY_LINE=',
      '',
    ].join('\n'),
    '.env.example': ['API_KEY=your_api_key_here', 'DB_PASSWORD=changeme', ''].join('\n'),
    'dist/app.js': "(function () { console.log('bundle'); })();\n//# sourceMappingURL=app.js.map\n",
    'dist/app.js.map': appMap + '\n',
    'index.html': [
      '<!doctype html>',
      '<html>',
      '  <head>',
      '    <title>Vulnerable fixture</title>',
      `    <meta http-equiv="Content-Security-Policy" content="default-src * 'unsafe-inline'; script-src *">`,
      '    <script src="https://cdn.example.invalid/lib.js"></script>',
      '    <link rel="stylesheet" href="https://cdn.example.invalid/app.css">',
      '    <script src="https://cdn.example.invalid/sri.js" integrity="sha384-abc123" crossorigin="anonymous"></script>',
      '  </head>',
      '  <body>',
      '    <a href="https://example.invalid" target="_blank">external</a>',
      '    <a href="https://example.invalid" target="_blank" rel="noopener noreferrer">safe</a>',
      '  </body>',
      '</html>',
      '',
    ].join('\n'),
    'package.json': packageJson + '\n',
    'public/orphan.js.map': orphanMap + '\n',
    'src/Legacy.jsx': [
      'export function Legacy() {',
      '  return (',
      '    <div>',
      '      <script src="https://cdn.example.invalid/legacy.js" />',
      '      <a href="https://example.invalid" target="_blank">legacy</a>',
      '    </div>',
      '  );',
      '}',
      '',
    ].join('\n'),
    'src/debug.js': [
      "const isDev = process.env.NODE_ENV === 'development';",
      'const config = {',
      '  debug: true,',
      '  dev: true,',
      "  mode: 'development',",
      '};',
      '',
    ].join('\n'),
    'src/safe.js': [
      'export const safeAdd = (a, b) => a + b;',
      "export const safeMode = 'production';",
      '',
    ].join('\n'),
    'src/secrets.js': [
      '// hardcoded credentials fixture',
      "const awsKey = '" + RAW_SECRETS.aws + "';",
      'const googleKey = "' + RAW_SECRETS.google + '";',
      'const stripeKey = "' + RAW_SECRETS.stripe + '";',
      'const githubToken = "' + RAW_SECRETS.github + '";',
      'const slackToken = "' + RAW_SECRETS.slack + '";',
      'const jwtToken = "' + RAW_SECRETS.jwt + '";',
      'const apiKey = "' + RAW_SECRETS.generic + '";',
      'const privateKey = `-----BEGIN RSA PRIVATE KEY-----',
      RAW_SECRETS.privateKeyBody,
      '-----END RSA PRIVATE KEY-----`;',
      '',
    ].join('\n'),
    'src/utils.js': [
      'export function risky(userInput) {',
      '  eval(userInput);',
      "  document.querySelector('#out').innerHTML = userInput;",
      "  window.parent.postMessage({ ok: true }, '*');",
      "  localStorage.setItem('authToken', userInput);",
      '}',
      '',
    ].join('\n'),
  };
}

/** Clean web-frontend fixture that avoids every frontend rule trigger. */
export function cleanFrontendFiles(): Record<string, string> {
  const packageJson = JSON.stringify(
    {
      name: 'ward-clean-frontend',
      version: '1.0.0',
      dependencies: {
        react: '18.2.0',
        'react-dom': '18.2.0',
      },
      devDependencies: {
        typescript: '5.6.2',
        vite: '5.4.0',
      },
    },
    null,
    2,
  );
  return {
    '.env.example': ['API_KEY=your_api_key_here', 'NODE_ENV=production', ''].join('\n'),
    'index.html': [
      '<!doctype html>',
      '<html>',
      '  <head>',
      '    <title>Clean fixture</title>',
      `    <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'">`,
      '    <script src="https://cdn.example.invalid/safe.js" integrity="sha384-cleanfixturehash" crossorigin="anonymous"></script>',
      '    <link rel="stylesheet" href="https://cdn.example.invalid/safe.css" integrity="sha384-cleanfixturecss">',
      '  </head>',
      '  <body>',
      '    <a href="https://example.invalid" target="_blank" rel="noopener noreferrer">safe</a>',
      '  </body>',
      '</html>',
      '',
    ].join('\n'),
    'package.json': packageJson + '\n',
    'src/main.js': [
      "const config = { mode: 'production', debug: false, dev: false };",
      'export function render(value) {',
      "  document.querySelector('#out').textContent = String(value);",
      '  return value;',
      '}',
      'export { config };',
      '',
    ].join('\n'),
    'src/safe.js': [
      'export function evaluate(expression) {',
      '  return expression.trim();',
      '}',
      '',
    ].join('\n'),
  };
}
