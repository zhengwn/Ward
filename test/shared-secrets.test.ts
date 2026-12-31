import { describe, expect, it } from 'vitest';
import {
  SECRET_PATTERNS,
  findSecretsInText,
  maskSecret,
  redactSecretsInJsonValue,
  redactSecretsInText,
  redactUrlCredentials,
} from '../src/adapters/shared/secrets.js';

const AWS_KEY = 'AKIAFAKEFIXTURE12345';
const AWS_SESSION_KEY = 'ASIAFAKE000000000000';
const GOOGLE_KEY = 'AIzaFAKEFIXTURE0123456789abcdefghijklmn';
const STRIPE_KEY = 'sk_live_FAKE0123456789abcdef';
const STRIPE_RESTRICTED_KEY = 'rk_live_FAKE0123456789abcdef';
const GITHUB_TOKEN = 'ghp_FAKEFIXTURE0123456789abcdefgh';
const GITHUB_PAT = 'github_pat_FAKEFIXTURE0123456789abcdef';
const SLACK_TOKEN = 'xoxb-1234567890-1234567890-FAKEfixture';
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureFAKEsignature123456';
const PEM_BODY_LINE = 'MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefakefake';
const PEM_BLOCK =
  '-----BEGIN RSA PRIVATE KEY-----' + '\n' + PEM_BODY_LINE + '\n' + '-----END RSA PRIVATE KEY-----';
const GENERIC_VALUE = 'FAKEVALUE_1234567890';

describe('SECRET_PATTERNS', () => {
  it('lists the curated patterns in deterministic order', () => {
    expect(SECRET_PATTERNS.map((pattern) => pattern.id)).toEqual([
      'private-key',
      'aws-access-key',
      'google-api-key',
      'stripe-live-key',
      'github-token',
      'slack-token',
      'jwt',
      'generic-assignment',
    ]);
  });
});

describe('maskSecret', () => {
  it('keeps first 4 and last 2 characters for values of length >= 10', () => {
    expect(maskSecret(GENERIC_VALUE)).toBe('FAKE…90');
    expect(maskSecret('0123456789')).toBe('0123…89');
    expect(maskSecret(GENERIC_VALUE)).not.toBe(GENERIC_VALUE);
  });

  it('returns <redacted> for short or blank values and never the raw value', () => {
    expect(maskSecret('short')).toBe('<redacted>');
    expect(maskSecret('012345678')).toBe('<redacted>');
    expect(maskSecret('')).toBe('<redacted>');
    expect(maskSecret('          ')).toBe('<redacted>');
    expect(maskSecret('short')).not.toBe('short');
  });
});

describe('findSecretsInText per-pattern detection', () => {
  it('detects a private key block and masks the whole block', () => {
    const text = 'const k = 1;\n' + PEM_BLOCK + '\nconst done = true;';

    const matches = findSecretsInText(text);

    expect(matches).toEqual([
      {
        patternId: 'private-key',
        category: 'private-key',
        label: 'Private key block',
        offset: text.indexOf('-----BEGIN RSA PRIVATE KEY-----'),
        length: PEM_BLOCK.length,
        maskedValue: '-----BEGIN RSA PRIVATE KEY----- <redacted>',
      },
    ]);
  });

  it('detects an AWS access key id', () => {
    const text = 'const key = "' + AWS_KEY + '";';

    const matches = findSecretsInText(text);

    expect(matches).toEqual([
      {
        patternId: 'aws-access-key',
        category: 'cloud-key',
        label: 'AWS access key id',
        offset: text.indexOf(AWS_KEY),
        length: AWS_KEY.length,
        maskedValue: 'AKIA…45',
      },
    ]);
  });

  it('detects an ASIA session access key id', () => {
    const matches = findSecretsInText('key=' + AWS_SESSION_KEY);
    expect(matches.map((match) => match.patternId)).toEqual(['aws-access-key']);
    expect(matches[0]?.maskedValue).toBe('ASIA…00');
  });

  it('detects a Google API key', () => {
    const text = 'const g = "' + GOOGLE_KEY + '";';

    const matches = findSecretsInText(text);

    expect(matches).toEqual([
      {
        patternId: 'google-api-key',
        category: 'cloud-key',
        label: 'Google API key',
        offset: text.indexOf(GOOGLE_KEY),
        length: GOOGLE_KEY.length,
        maskedValue: 'AIza…mn',
      },
    ]);
  });

  it('detects Stripe live secret and restricted keys', () => {
    const text = 'a=' + STRIPE_KEY + ' b=' + STRIPE_RESTRICTED_KEY;

    const matches = findSecretsInText(text);

    expect(matches.map((match) => match.patternId)).toEqual(['stripe-live-key', 'stripe-live-key']);
    expect(matches.map((match) => match.category)).toEqual(['cloud-key', 'cloud-key']);
    expect(matches[0]?.label).toBe('Stripe live secret key');
    expect(matches[0]?.offset).toBe(text.indexOf(STRIPE_KEY));
    expect(matches[0]?.length).toBe(STRIPE_KEY.length);
    expect(matches[0]?.maskedValue).toBe('sk_l…ef');
  });

  it('detects GitHub tokens and fine-grained PATs', () => {
    const text = 'a=' + GITHUB_TOKEN + ' b=' + GITHUB_PAT;

    const matches = findSecretsInText(text);

    expect(matches.map((match) => match.patternId)).toEqual(['github-token', 'github-token']);
    expect(matches[0]?.category).toBe('token');
    expect(matches[0]?.label).toBe('GitHub token');
    expect(matches[0]?.length).toBe(GITHUB_TOKEN.length);
    expect(matches[0]?.maskedValue).toBe('ghp_…gh');
    expect(matches[1]?.offset).toBe(text.indexOf(GITHUB_PAT));
    expect(matches[1]?.maskedValue).toBe('gith…ef');
  });

  it('detects a Slack token', () => {
    const text = 'token ' + SLACK_TOKEN;

    const matches = findSecretsInText(text);

    expect(matches).toEqual([
      {
        patternId: 'slack-token',
        category: 'token',
        label: 'Slack token',
        offset: text.indexOf(SLACK_TOKEN),
        length: SLACK_TOKEN.length,
        maskedValue: 'xoxb…re',
      },
    ]);
  });

  it('detects a JWT', () => {
    const text = 'bearer ' + JWT;

    const matches = findSecretsInText(text);

    expect(matches).toEqual([
      {
        patternId: 'jwt',
        category: 'token',
        label: 'JSON Web Token (JWT)',
        offset: text.indexOf(JWT),
        length: JWT.length,
        maskedValue: 'eyJh…56',
      },
    ]);
  });
});

describe('generic assignment detection', () => {
  it('matches quoted values of known keys with length >= 12', () => {
    const text =
      'const cfg = { api_key: "' +
      GENERIC_VALUE +
      '", password: "short", "client_secret": "' +
      'SECOND_FAKE_SECRET_9876' +
      '" };';

    const matches = findSecretsInText(text);

    expect(matches).toHaveLength(2);
    expect(matches[0]).toMatchObject({
      patternId: 'generic-assignment',
      category: 'generic',
      label: 'Generic secret assignment',
      offset: text.indexOf('api_key'),
      length: text.indexOf('", password') - text.indexOf('api_key') + 1,
      maskedValue: 'FAKE…90',
      keyName: 'api_key',
    });
    expect(matches[1]).toMatchObject({
      patternId: 'generic-assignment',
      keyName: 'client_secret',
      maskedValue: 'SECO…76',
    });
  });

  it('supports single-quoted, double-quoted and template literals without interpolation', () => {
    const singleText = "const cfg = { password: '" + GENERIC_VALUE + "' };";
    const doubleText = 'const cfg = { authToken: "' + GENERIC_VALUE + '" };';
    const templateText = 'const cfg = { privateKey: `' + GENERIC_VALUE + '` };';

    expect(findSecretsInText(singleText)[0]).toMatchObject({ keyName: 'password' });
    expect(findSecretsInText(doubleText)[0]).toMatchObject({ keyName: 'authToken' });
    expect(findSecretsInText(templateText)[0]).toMatchObject({ keyName: 'privateKey' });
  });

  it('does not match template literals containing interpolation', () => {
    const text = 'const cfg = { api_key: `prefix${process.env.KEY}FAKEVALUE123456` };';
    expect(findSecretsInText(text)).toEqual([]);
  });

  it('does not match values shorter than 12 characters', () => {
    expect(findSecretsInText('api_key: "ABCDEFGHIJK"')).toEqual([]);
    expect(findSecretsInText('api_key: "ABCDEFGHIJKL"')).toHaveLength(1);
  });

  it('skips obvious placeholder values', () => {
    const placeholders = [
      'changeme123456',
      'your_api_key_here',
      'EXAMPLEVALUE1234',
      '<redacted-value>',
      'process.env.API_KEY',
      'placeholder12345',
      'undefined1234567890',
      'nullnullnullnull',
      'xxxxxxxxxxxx',
      '************',
      'your-secret-123',
    ];
    for (const value of placeholders) {
      const text = 'api_key: "' + value + '"';
      expect(findSecretsInText(text), value).toEqual([]);
    }
  });

  it('does not match unquoted or unlisted keys', () => {
    expect(findSecretsInText('api_key: ' + GENERIC_VALUE)).toEqual([]);
    expect(findSecretsInText('my_password: "' + GENERIC_VALUE + '"')).toEqual([]);
    expect(findSecretsInText('session_token: "' + GENERIC_VALUE + '"')).toEqual([]);
  });

  it('matches token, jwt, auth and credential assignments', () => {
    for (const key of ['token', 'jwt', 'auth', 'credential']) {
      const text = key + ': "' + GENERIC_VALUE + '"';
      const matches = findSecretsInText(text);
      expect(matches, key).toHaveLength(1);
      expect(matches[0]).toMatchObject({
        patternId: 'generic-assignment',
        keyName: key,
        maskedValue: 'FAKE…90',
      });
      expect(redactSecretsInText(text)).not.toContain(GENERIC_VALUE);
    }
  });
});

describe('findSecretsInText ordering and overlap handling', () => {
  it('keeps the higher-priority pattern when spans overlap', () => {
    const text = 'apiKey = "' + AWS_KEY + '";';

    const matches = findSecretsInText(text);

    expect(matches).toHaveLength(1);
    expect(matches[0]?.patternId).toBe('aws-access-key');
    expect(redactSecretsInText(text)).toBe('apiKey = "AKIA…45";');
    expect(redactSecretsInText(text)).not.toContain(AWS_KEY);
  });

  it('prefers jwt over a generic assignment value', () => {
    const text = 'secret: "' + JWT + '";';

    const matches = findSecretsInText(text);

    expect(matches).toHaveLength(1);
    expect(matches[0]?.patternId).toBe('jwt');
    expect(redactSecretsInText(text)).toBe('secret: "eyJh…56";');
  });

  it('sorts multiple matches by offset and reports every key name', () => {
    const text =
      'first ' + AWS_KEY + ' then ' + GITHUB_TOKEN + ' and api_key: "' + GENERIC_VALUE + '" end';

    const matches = findSecretsInText(text);

    expect(matches.map((match) => match.patternId)).toEqual([
      'aws-access-key',
      'github-token',
      'generic-assignment',
    ]);
    expect(matches.map((match) => match.offset)).toEqual(
      [...matches.map((match) => match.offset)].sort((a, b) => a - b),
    );
    expect(matches[2]?.keyName).toBe('api_key');
  });

  it('is stateless across repeated calls', () => {
    const text = AWS_KEY + ' ' + JWT + ' api_key: "' + GENERIC_VALUE + '"';

    const first = findSecretsInText(text);
    const second = findSecretsInText(text);
    expect(second).toEqual(first);

    const firstRedacted = redactSecretsInText(text);
    const secondRedacted = redactSecretsInText(text);
    expect(secondRedacted).toBe(firstRedacted);
    expect(findSecretsInText('')).toEqual([]);
  });
});

describe('redactSecretsInText', () => {
  it('scrubs the PEM body and END line of a private key block', () => {
    const text = 'before\n' + PEM_BLOCK + '\nafter';

    const redacted = redactSecretsInText(text);

    expect(redacted).toBe('before\n-----BEGIN RSA PRIVATE KEY----- <redacted>\nafter');
    expect(redacted).not.toContain(PEM_BODY_LINE);
    expect(redacted).not.toContain('-----END');
  });

  it('scrubs an unterminated private key body', () => {
    const body = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=';
    const text = '-----BEGIN PRIVATE KEY-----\n' + body + '\n';

    const redacted = redactSecretsInText(text);

    expect(redacted).toBe('-----BEGIN PRIVATE KEY----- <redacted>');
    expect(redacted).not.toContain(body);
  });

  it('preserves the key name and quoting for generic assignments', () => {
    const text = 'const cfg = { api_key: "' + GENERIC_VALUE + '", password: "short" };';

    const redacted = redactSecretsInText(text);

    expect(redacted).toBe('const cfg = { api_key: "FAKE…90", password: "short" };');
  });

  it('leaves non-secret text unchanged', () => {
    const text = 'const x = 42;\n// nothing sensitive here\n';
    expect(findSecretsInText(text)).toEqual([]);
    expect(redactSecretsInText(text)).toBe(text);
  });

  it('removes every raw fixture secret from redacted output and matches', () => {
    const fixtures: Array<{ raw: string; text: string }> = [
      { raw: AWS_KEY, text: 'aws=' + AWS_KEY + ';' },
      { raw: AWS_SESSION_KEY, text: 'session=' + AWS_SESSION_KEY + ';' },
      { raw: GOOGLE_KEY, text: 'google=' + GOOGLE_KEY + ';' },
      { raw: STRIPE_KEY, text: 'stripe=' + STRIPE_KEY + ';' },
      { raw: STRIPE_RESTRICTED_KEY, text: 'rk=' + STRIPE_RESTRICTED_KEY + ';' },
      { raw: GITHUB_TOKEN, text: 'gh=' + GITHUB_TOKEN + ';' },
      { raw: GITHUB_PAT, text: 'pat=' + GITHUB_PAT + ';' },
      { raw: SLACK_TOKEN, text: 'slack=' + SLACK_TOKEN + ';' },
      { raw: JWT, text: 'jwt=' + JWT + ';' },
      { raw: GENERIC_VALUE, text: 'api_key: "' + GENERIC_VALUE + '";' },
      { raw: PEM_BODY_LINE, text: 'key:\n' + PEM_BLOCK + '\n' },
    ];

    for (const fixture of fixtures) {
      const matches = findSecretsInText(fixture.text);
      expect(matches.length, fixture.raw).toBeGreaterThan(0);
      const serialized = JSON.stringify(matches);
      expect(serialized).not.toContain(fixture.raw);
      const redacted = redactSecretsInText(fixture.text);
      expect(redacted).not.toContain(fixture.raw);
    }
  });
});

describe('browser storage assignments', () => {
  it('masks literal values stored under sensitive keys', () => {
    const tokenValue = 'rawtokenvalue1234567890';
    const text = 'localStorage.setItem("token", "' + tokenValue + '");';

    const matches = findSecretsInText(text);
    expect(matches).toHaveLength(1);
    expect(matches[0]).toMatchObject({
      patternId: 'generic-assignment',
      keyName: 'token',
      maskedValue: 'rawt…90',
    });
    expect(JSON.stringify(matches)).not.toContain(tokenValue);

    const redacted = redactSecretsInText(text);
    expect(redacted).toBe('localStorage.setItem("token", "rawt…90");');
    expect(redacted).not.toContain(tokenValue);
    expect(redactSecretsInText(redacted)).toBe(redacted);
  });

  it('handles sessionStorage, single quotes and template literals', () => {
    const value = 'tokenValue123456789';
    expect(redactSecretsInText("sessionStorage.setItem('apiKey', '" + value + "');")).toBe(
      "sessionStorage.setItem('apiKey', 'toke…89');",
    );
    expect(redactSecretsInText('localStorage.setItem("access_token", `' + value + '`)')).toContain(
      'toke…89',
    );
  });

  it('ignores non-sensitive keys, dynamic values and placeholders', () => {
    expect(findSecretsInText('localStorage.setItem("uiTheme", "someLongUiValue123")')).toEqual([]);
    expect(findSecretsInText("localStorage.setItem('authToken', userInput)")).toEqual([]);
    expect(findSecretsInText('localStorage.setItem("token", "changeme123456789")')).toEqual([]);
  });
});

describe('redactUrlCredentials', () => {
  it('strips userinfo from URLs', () => {
    const text = 'const url = "https://user:UrlPassw0rdSecret99@registry.example.invalid/pkg.tgz";';
    const redacted = redactUrlCredentials(text);
    expect(redacted).toBe('const url = "https://registry.example.invalid/pkg.tgz";');
    expect(redacted).not.toContain('UrlPassw0rdSecret99');
    expect(redacted).not.toContain('user');
  });

  it('redacts sensitive query parameters case-insensitively', () => {
    const text =
      'https://a.example.invalid/p?access_token=QueryTok1234567890abcd&page=2&API_KEY=Key1234567890abcd&monkey=keep&Sign=yes';
    const redacted = redactUrlCredentials(text);
    expect(redacted).toContain('access_token=<redacted>');
    expect(redacted).toContain('API_KEY=<redacted>');
    expect(redacted).toContain('page=2');
    expect(redacted).toContain('monkey=keep');
    expect(redacted).not.toContain('QueryTok1234567890abcd');
    expect(redacted).not.toContain('Key1234567890abcd');
  });

  it('handles multiple URLs and unparseable URLs in one text without throwing', () => {
    const text = [
      'first https://u1:p1@one.example.invalid/a?token=tok1&x=1',
      'second https://u2:p2@two.example.invalid/b?password=secret2',
      'bad https://u3:p3@:badport/c?signature=sig3',
      'bare https://u4:p4@',
    ].join(' then ');
    const redacted = redactUrlCredentials(text);
    for (const raw of ['u1:p1', 'p1@', 'tok1', 'u2:p2', 'secret2', 'u3:p3', 'sig3', 'u4:p4']) {
      expect(redacted, raw).not.toContain(raw);
    }
    expect(redacted).toContain('https://one.example.invalid/a?token=<redacted>&x=1');
    expect(redacted).toContain('https://two.example.invalid/b?password=<redacted>');
    expect(redactUrlCredentials(redacted)).toBe(redacted);
  });

  it('is applied by redactSecretsInText and deep JSON redaction', () => {
    const payload = {
      url: 'https://deploy:FeedPass1234567890@updates.example.invalid/feed?api_key=QueryApiKey1234567890',
      nested: ['https://example.invalid/help?access_token=QueryTok1234567890abcd'],
    };
    const redacted = redactSecretsInJsonValue(payload);
    const serialized = JSON.stringify(redacted);
    expect(serialized).not.toContain('FeedPass1234567890');
    expect(serialized).not.toContain('QueryApiKey1234567890');
    expect(serialized).not.toContain('QueryTok1234567890abcd');
    expect(redacted.url).toBe('https://updates.example.invalid/feed?api_key=<redacted>');
    expect(redacted.nested[0]).toBe('https://example.invalid/help?access_token=<redacted>');
  });
});

describe('long private key blocks', () => {
  it('scrubs an oversized single-line PEM body and END marker completely', () => {
    const body = 'Q'.repeat(10000);
    const text = 'const k = "-----BEGIN PRIVATE KEY-----' + body + '-----END PRIVATE KEY-----";';

    const redacted = redactSecretsInText(text);
    expect(redacted).toBe('const k = "-----BEGIN PRIVATE KEY----- <redacted>";');
    expect(redacted).not.toContain('QQQQQQ');
    expect(redacted).not.toContain('-----END');
    expect(redactSecretsInText(redacted)).toBe(redacted);

    const matches = findSecretsInText(text);
    expect(matches).toHaveLength(1);
    expect(matches[0]?.patternId).toBe('private-key');
    expect(matches[0]?.length).toBe(
      text.indexOf('-----END PRIVATE KEY-----') +
        '-----END PRIVATE KEY-----'.length -
        text.indexOf('-----BEGIN PRIVATE KEY-----'),
    );
    expect(JSON.stringify(matches)).not.toContain('QQQQQQ');
  });

  it('scrubs an unterminated oversized PEM body without leaving base64 fragments', () => {
    const body = 'A'.repeat(12000);
    const text = 'const k = "-----BEGIN RSA PRIVATE KEY-----' + body + '";';
    const redacted = redactSecretsInText(text);
    expect(redacted).toBe('const k = "-----BEGIN RSA PRIVATE KEY----- <redacted>";');
    expect(redacted).not.toContain('AAAAAAAAAA');
  });
});
