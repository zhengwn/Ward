import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import { serverConfigAdapter } from '../src/adapters/server-config/index.js';
import {
  analyzeFile as analyzeNginx,
  format as nginxFormat,
} from '../src/adapters/server-config/nginx.js';
import {
  analyzeFile as analyzeSshd,
  format as sshdFormat,
} from '../src/adapters/server-config/sshd.js';
import {
  analyzeFile as analyzeTls,
  format as tlsFormat,
} from '../src/adapters/server-config/tls.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
} from '../src/adapters/server-config/types.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, RunRequest, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import { TEST_TLS_CERT_PEM, TEST_TLS_KEY_PEM } from './fixtures/tls.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const RAW_URL_PASSWORD = 'S3cr3tPassw0rd!';
const RAW_GITHUB_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345';
const RAW_AWS_KEY = 'AKIAZ7Q2W8N4R6T1Y3UP';
const INCLUDED_PEM_BODY_SNIPPET =
  'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDGv4Khg1M3SK5f';
const OTHER_KEY_BODY_SNIPPET = 'MIIEogIBAAKCAQEAm2PbSwgG/JWVGh4bpVGEGFf7bSZoYU270HqTAJpD/20Eeg76';
const RSA1024_KEY_BODY_SNIPPET = 'MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBANES9wOLMkrHOGrJ';
const EC224_KEY_BODY_SNIPPET = 'MGgCAQEEHF/2+goQvv9Rr9/RZiK4xfvggQfGvogJJ73PtnSgBwYFK4EEACGhPAM6';

function makeInput(
  relativePath: string,
  content: string,
  now: string = FIXED_NOW,
): FormatAnalysisInput {
  return { relativePath, content, now };
}

function dataOf(finding: ServerConfigFinding): JsonObject {
  return finding.data as JsonObject;
}

function expectLocationEvidence(
  finding: ServerConfigFinding,
  source: string,
  line: number,
  column: number,
): void {
  expect(finding.evidence.length).toBeGreaterThan(0);
  const evidence = finding.evidence[0];
  expect(evidence).toBeDefined();
  expect(evidence?.kind).toBe('location');
  expect(evidence?.source).toBe(source);
  expect(evidence?.location).toEqual({ line, column });
  expect(typeof evidence?.snippet).toBe('string');
  expect((evidence?.snippet ?? '').length).toBeLessThanOrEqual(200);
  expect(typeof evidence?.note).toBe('string');
  expect((evidence?.note ?? '').length).toBeGreaterThan(0);
  expect((evidence?.note ?? '').length).toBeLessThanOrEqual(200);
}

function findingsForCheck(
  analysis: ServerConfigFileAnalysis,
  check: string,
): ServerConfigFinding[] {
  return analysis.findings.filter((finding) => dataOf(finding)['check'] === check);
}

const NGINX_VULNERABLE = [
  'http {',
  '  server {',
  '    listen 443 ssl;',
  '    ssl_certificate /etc/ssl/a.crt;',
  '    ssl_protocols SSLv3 TLSv1.1 TLSv1.2;',
  '    ssl_ciphers HIGH:RC4-SHA:!aNULL:!MD5:3DES-CBC;',
  '    add_header Access-Control-Allow-Origin "*";',
  '    add_header X-Content-Type-Options nosniff;',
  '    add_header X-Frame-Options DENY;',
  '    add_header Referrer-Policy no-referrer;',
  '    add_header Content-Security-Policy "default-src \'self\'";',
  '    autoindex on;',
  '    location /static {',
  '      alias /var/www/static/;',
  '    }',
  '    location /api {',
  '      proxy_pass http://admin:' + RAW_URL_PASSWORD + '@backend:8080;',
  '    }',
  '  }',
  '  server {',
  '    listen 443 ssl;',
  '    ssl_certificate /etc/ssl/b.crt;',
  '    location / { return 200; }',
  '  }',
  '  server_tokens on;',
  '}',
].join('\n');

const NGINX_HARDENED = [
  'http {',
  '  server_tokens off;',
  '  server {',
  '    listen 443 ssl;',
  '    ssl_protocols TLSv1.2 TLSv1.3;',
  '    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;',
  '    add_header X-Content-Type-Options nosniff;',
  '    add_header X-Frame-Options DENY;',
  '    add_header Referrer-Policy no-referrer;',
  '    add_header Content-Security-Policy "default-src \'self\'";',
  '    add_header Strict-Transport-Security "max-age=63072000" always;',
  '    add_header Access-Control-Allow-Origin "https://app.example";',
  '    autoindex off;',
  '    location /static/ {',
  '      alias /var/www/static/;',
  '    }',
  '    location /api/ {',
  '      proxy_pass https://backend:8443/;',
  '    }',
  '  }',
  '}',
].join('\n');

const SSHD_VULNERABLE = [
  '# sshd_config vulnerable fixture',
  'PermitRootLogin yes',
  '  PermitEmptyPasswords=yes',
  'PasswordAuthentication "yes"',
  'MaxAuthTries 6',
  'X11Forwarding yes',
  'AllowTcpForwarding all',
  'PermitUserEnvironment yes',
  'KexAlgorithms +diffie-hellman-group1-sha1,gss-gex-sha1-xyz,curve25519-sha256',
  'Ciphers aes256-ctr,AES128-CBC,aes128-cbc,-3des-cbc,blowfish-cbc',
  'MACs HMAC-SHA1,hmac-md5,hmac-sha2-256,hmac-sha1',
  'Match User deploy',
  '  PermitRootLogin prohibit-password',
].join('\n');

const SSHD_HARDENED = [
  '# hardened sshd_config',
  'PermitRootLogin no',
  'PermitEmptyPasswords no',
  'PasswordAuthentication no',
  'MaxAuthTries 4',
  'X11Forwarding no',
  'AllowTcpForwarding no',
  'PermitUserEnvironment no',
  'KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org',
  'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr',
  'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com',
].join('\n');

const registry = createRegistry({ adapters: [...builtinAdapters, serverConfigAdapter] });
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-server-config-parsers-a-'));
  tempDirs.push(dir);
  return dir;
}

function writeFixtureFile(root: string, relativePath: string, content: string): string {
  const filePath = path.join(root, relativePath);
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, content);
  return filePath;
}

function runWith(request: RunRequest): Promise<ToolRunResult> {
  return runTool(request, { registry, now: () => FIXED_NOW, version: WARD_VERSION });
}

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runWith({ target, tool: 'server_config_audit', kind: 'server-config', args });
}

function withoutDuration(result: ToolRunResult): ToolRunResult {
  return { ...result, meta: { ...result.meta, durationMs: 0 } };
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Test-only PEM fixtures generated offline with openssl (not secrets).
const EXPIRED_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICtzCCAZ+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMV2Fy
ZCBUZXN0IENBMB4XDTIwMDEwMTAwMDAwMFoXDTIxMDEwMTAwMDAwMFowFzEVMBMG
A1UEAwwMZXhwaXJlZC50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAw5IQbFl3BCh68GL9sZdgZ+PaoZ1P9YyaIQqH5pmxkSMu1z9iZAH14k4TDyMg
2p3PKXc9B8NVD9uHOxQIVKbv/tyq2pAP5PDtcJEUWbTGsn5v5sfCvSWn3kUxx3MP
vTVCUAkNED3dQnwfaGNHYTOoHJg5w02WXZix2DbcD1U6ZWu+hNPsaz7suC+/8car
jPPpQtO8Ycw6GSmf50vkZVW+hDHumeP3V10t9LIDWId1x6vjjTzMKt8E0xt/+1hF
sPDZOwUc1sxXtV9m3aRm3yQYc7Wa1Xo+F8bY7BCZPJWpF0FBwcHqF7HS+uT2iCqE
bo2pjy3dfXfElMqiy1JRhYFhMQIDAQABow0wCzAJBgNVHRMEAjAAMA0GCSqGSIb3
DQEBCwUAA4IBAQBRGxRYvMEN2fG684XiRcfzc/qhl1IaLaSjt00TSftQFIpd/FPR
7Is0EoTdW/Osw3C//uZ+Uki3QoQpnXFCUeh/zp5Ee9uNdohOU76/4MRx43ICEKdq
qGGwlZ4JMwbsL++5EBKXnS8tUyqa9VzFprS+IFgD90Wo5EXlvy2F1KA443nJofms
b5RJx7/7J447Cs0bAMqCXLbR/DI4ir+wg110pViZ/iyCr8IqKcFwg+SV6OP9Mkm0
wy0NULQQbNI5QzKrq4FHMTHZOP26+evLtEcZs2TltyEUrP2p/w3xG21VnsTiaA/7
KutQ2qmZnJik6xbavs0jBiAYmI/rA0nr83x6
-----END CERTIFICATE-----
`;

const FUTURE_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICtjCCAZ6gAwIBAgICEAEwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMV2Fy
ZCBUZXN0IENBMB4XDTM1MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowFjEUMBIG
A1UEAwwLZnV0dXJlLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIB
AQDSrVgPSEM2MygfqVmwvDGQebG4oxoHRa3Q4kxlkQSTm+CG73W3OsPQaJgFh6Xa
zXSPBR1/lGluLhnsJwPl0+9VXtB/A8jm8XpMmsJIIS0diK2v8EEFgtqjWTz7sS02
n7EkXMCsZp8T7Gg/hJabN3aM+MMQe/edYzRYREFRjXyGDqv5jV6CkUOI4jOLdjo8
xAaqeSR4L03ttMZPIiXTuPXUZh8+hReFL5KgPPQW3jdDDiMJp9hiUoUfsoXBSEuA
NWmhTs8M4BPbeS+NnAxS5Q7A+X9aDvugU5amPAKAs//+5HHutAFgsgzt4GEjxHho
hfLkJVyRFXbD+EtrUnqHIP+fAgMBAAGjDTALMAkGA1UdEwQCMAAwDQYJKoZIhvcN
AQELBQADggEBAIonvdaOpbdRv5t180At92nm76b6dw/grfgOBOzGIz0Ib+voQmd8
+8Dp7En2FadYXLNPmWDxDCbYvQNSht0cwSQKYoylwcT831JAD4iDEM9EF0bOhjPn
IKrZe/D+7pF7rv9+iW5SLEvdDSPk+yUag7Hom3HDPVQ7ZH+XlNde2XrJI9AGjRqX
/Gb8spGDTbU50iAQmi4ULQlrK0B8iNl2BLWT+1H08sT25OHLbh2xGJttqJAEHaOG
Vu9oSp23m63cXGxNnqHdGxt6zxdHOHuYOc7EjqQSXhsaT8HoR8Ro2QSNBjGfOGKJ
taLP0PjiM6fDxtSop4+IAM4gBmuWkaKgVas=
-----END CERTIFICATE-----
`;

const SHA1_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICpDCCAYwCCQDd3kfuCVmS2jANBgkqhkiG9w0BAQUFADAUMRIwEAYDVQQDDAlz
aGExLnRlc3QwHhcNMjYxMjMxMDY0MjQwWhcNMzYxMjI4MDY0MjQwWjAUMRIwEAYD
VQQDDAlzaGExLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDA
KMgHbodsULgJ7dwOYRnRbDJASqXaG1LfsWuVU0pbxhrgO9ayIFVaQ33xnTWkZTJk
aeNVDTyTq/WnWP0DOwPoKg0cyS7PJAaryALfe3MQdxOYHjgpbU3wO9/DjIbYwL5J
ru28+2HGbKH8fDyAU60CRDsgB1hTrzw0AT5ZwpE4uHO3Rt63yoT7T8fF3adsy556
M4Q315jJu7BAc6iNPk18bptATWBkKcsvhFkeEyQ0DcHt6RWakskYsS+lnKoEVrGT
1IfhCSEIcMid5CnAfq3u+UNd1fZJCNJJvKHHu1UZHJIXk6lXF+9McmYmXGmN5htN
vcYfnG4+xLN6NuTVqUYbAgMBAAEwDQYJKoZIhvcNAQEFBQADggEBAIX5405CEtbL
s9dLlrtuOip/leZqnxKWe8tTk3g4qzvReqHHd7q2rn5z4sO3xDDT9WJ+p3YZX9wm
XDo1nXOUn+WxRYfDofX+tUCP+sa4VMyQrm4t0G1cEStrFIUnpxcfiLC9IDOSfAn+
CsPvdM8IXHMODw4l7QHnYWFi2qHqolNGufH45c9h48SbTSHTp01MC10zB4P2z+51
/iStMT8Z1QP8IShKdzvzrNfvLar0Toahh6o7Ou1V1QXX+yRjaLjFMiCmdiY4N3uJ
FNeExwnDRWRyMS7OJRVdCmnjg460UdF7l9prWpGjj0CGhk2oIxpXXdbS1u1cXSgO
j3GLWPUU2Sg=
-----END CERTIFICATE-----
`;

const MD5_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICojCCAYoCCQCS/WHLqISrjDANBgkqhkiG9w0BAQQFADATMREwDwYDVQQDDAht
ZDUudGVzdDAeFw0yNjEyMzEwNjQyNDBaFw0zNjEyMjgwNjQyNDBaMBMxETAPBgNV
BAMMCG1kNS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzdS+
m4UfYDEsKkxpRKqMDhi3gl57Epe55qZnWfNJpKXCcTuK8cj7Y2kSO8E6zWBQZJUd
2Qfu4QpxHN8GJGXh2JnD4vctR3Drg06y0PjEkxrkUobbwRkQNtlBftSbpS4Po3HQ
rrq4JP320josAm9nWGtK7N0FTi6+m9eoNr4Xld0b+Co6wFdZpDBpG2jBAPzSx4RB
z/5XZmzU2wY7WHzvfhzk5q0e7IDFCW4nV1l3263qEc3Q0bD6I9u8FXY6EfT2UHrZ
CFsLkIe5tZ/eLtssPPJP7mLx3P9JA6JqYKaNifd9iyf5g/dyQqtNZpL4nIlehmUm
p45Ct45kSJE3fl6gKwIDAQABMA0GCSqGSIb3DQEBBAUAA4IBAQCfhyukhNCVKpKB
+Hn3yhXriEXCa+zTpSOPvYZJX/u2hjRdsSFk/+NHAprUSl0FM0wP3UnkQeZxtOo/
b3yupZBIRabb6x4Ka+17pQALGl5h7E+AINij5BWINSXhEiTInz38n/i4jRlc0rkW
g6B5Cz+hk4L+/jD1zwaRyMH2wSfMIzW+Wtl0lLJ/RO2DUE2k9AdmrOs8HQjeeSk7
z7A6mcwLk3kzlcBSKjGjvcWls0BpwJ1JHEl9swlfbtBD3Vr6GG521dPrvn4pBnrP
CJkO6fUS8kKfb2OAkqtBtS79dXpwcN+ShSpjxkSbRdWApgpDeKXxt19J6H/nJTwp
H8fZV5sr
-----END CERTIFICATE-----
`;

const RSA1024_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBpTCCAQ4CCQDrh9E6fwZQZzANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxy
c2ExMDI0LnRlc3QwHhcNMjYxMjMxMDY0MjQwWhcNMzYxMjI4MDY0MjQwWjAXMRUw
EwYDVQQDDAxyc2ExMDI0LnRlc3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGB
ANES9wOLMkrHOGrJ1xlGxFmO83weZ6pkPY1zozUZ2KZYV6ayhufbjXk6KyLBTfh/
Zkg9IkG1okxgU6MRzkiw1oA3y0WuItpE+Vqhx6UJNZtL0kHlPLDOhcpPjQFGy9am
agzXdYAkwmkesuA0dDXhFue3DsyNLzdtetRbFIvnGfyZAgMBAAEwDQYJKoZIhvcN
AQELBQADgYEAHRRXuykZDJV9gwCzfzpRAU9zXxUrlSIkJF9UYsf/VxLy2LA8sXCs
NnChvA1LJSpamCoPX1qGjSjRcz/WbkTWuNRZkADKa705/KbjitGdldu07XR/FGW7
lBbyKXPKfxZiX8znNfuLBc+FqQnYxqAqD2iYiR20dxM+miLHou73xQ4=
-----END CERTIFICATE-----
`;

const RSA1024_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBANES9wOLMkrHOGrJ
1xlGxFmO83weZ6pkPY1zozUZ2KZYV6ayhufbjXk6KyLBTfh/Zkg9IkG1okxgU6MR
zkiw1oA3y0WuItpE+Vqhx6UJNZtL0kHlPLDOhcpPjQFGy9amagzXdYAkwmkesuA0
dDXhFue3DsyNLzdtetRbFIvnGfyZAgMBAAECgYEAiRWxRu6O9D75+/MKCXXAKqSz
e4+IE04UmdnXimq/BhropdFq6T2o3nLIc8phcG1ASF9lRcZtezyxujtjkX/5s/r+
S5CM/5/6ZpUe4WZ3UwMbcUcbgDj/518ustJr7Own3DfXFmtmyG62lNEQvzrgonh6
owjr6vm7kryKIY05EAECQQDn6bJob9QVAgLNFOaBu5/8PuqjL/lKBvWCkMyVKvU0
DEupwbmVFTdhZTVdH9c1h+kbBY5P/dAV15uIu7YWTYqZAkEA5soCkLsSW9M/ygmY
e4V7l1xc2UzXbEiLU4dx1D446I1yu1umkQcWjWq4DRAbYFuXVFrQ8fxXPcROoaUr
DzlCAQJAaDEymoFDg3y3zXPKbBbjtex+dnqjQYMG4nYztADs0UmE5OvIeRZjHzrd
Us1vXvmE3UMNwRqDVozbr/7FvBdyYQJAbfki4c6Sv/jY87BA3dNMgmK7x7xLBslG
wuXOwwFnYsFMQ6U3qPIEuBx7WZYsRW0/ni2sVTMWa1No2LP44cc6AQJAbliQskjv
F8EltiSQuR85h5IIZGIjyvk3S0u1fwdkLtqtG56BMYjpOvX7r1no85/2TNuWXn6M
Lm5ZU2sHROixxA==
-----END PRIVATE KEY-----
`;

const EC224_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBBjCBtQIJAMSXl3hG2NhVMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCmVjMjI0
LnRlc3QwHhcNMjYxMjMxMDY0MjQwWhcNMzYxMjI4MDY0MjQwWjAVMRMwEQYDVQQD
DAplYzIyNC50ZXN0ME4wEAYHKoZIzj0CAQYFK4EEACEDOgAEk6ka2UzGTK35rChr
bVtkaQCZsRWGaSful64Hx7xvWgMnlBUEhP068kvXJ3YFqTs8MXwUqcXIF9cwCgYI
KoZIzj0EAwIDQAAwPQIdAJRHwnCHs19Dsf8qUtPy0vIS0J0UQyQ3/BG3VwYCHFGt
Xb2ZAJKoERJ9YHVlTHlbde/YtUhJa6vdqdk=
-----END CERTIFICATE-----
`;

const EC224_KEY_PEM = `-----BEGIN EC PRIVATE KEY-----
MGgCAQEEHF/2+goQvv9Rr9/RZiK4xfvggQfGvogJJ73PtnSgBwYFK4EEACGhPAM6
AASTqRrZTMZMrfmsKGttW2RpAJmxFYZpJ+6XrgfHvG9aAyeUFQSE/TryS9cndgWp
OzwxfBSpxcgX1w==
-----END EC PRIVATE KEY-----
`;

const OTHER_KEY_PEM = `-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEAm2PbSwgG/JWVGh4bpVGEGFf7bSZoYU270HqTAJpD/20Eeg76
DrwGbLbuoDe9RRY899BKHS+m/aGt0SJkZCXFCX90mRfITng9cjmDXMGjwy4HzJRL
Gz5oxKdU5Vkny4Z1tVPTdNuxxxkn3q9OjsiUs2kTx7CKreu9Ks4bYzwIz1Uc6fiS
Mpj/ZikdafXGBaTND+sFvtBdb6halDniZ3DjboVk81sI8FHMSbrAYRSvONPDJbqJ
YPczAG3mKKqTOSlSDTaHThAXHjzmkanPDYjYie4sJt582RnHQLc4uNDNnMenCKuO
dHQw5qIhZt5lIbZrMAgEtFIos/AZs0wnYMjtZQIDAQABAoIBAAsQLvrGlYjCNZ1o
a1t31EnPac05oNDcsfSD5ZdzZEf5QQpXqqIF7QcsdwzdKxKSJMEYCU7Op7sDGdb7
9d3TepXUhz6nHNHJacaKJboi5z/sNQ3xuO81oEvwBfFWSakJ57ODRljZk2yzc808
+gDccwna/1eGUDlVwWAc0IJeMdpg/olbrjjgPvRucX0l+VQ3xmYiXNyEns1pqkJY
IYGZozlO1hKvJemmqxJoMG2IL+xulO72D6SJ592v09AWvSNv9ZuxU+kFNKEkdQ3y
u1VT7rYJ8PIdMDYhkRUG/n2oC8knqPVVYZQLiHovllCaqK0n9mVGlThd5KfWiPxX
GFaS1jkCgYEAyJI3zRxu3qThKhLBvq4NdPSjF4KGtn+PK9Avp9DbWVAPuOMECGJc
H3PzYWLrQGZRWurlr+Tsg2L6H4IeyqKh2dKd0gwx/fUVDIq/1viToK0LqYWFlv8/
XzCNtSCGHjPT7SdqZTnRvgswkU+xqRPs6h0sHqwJIYdtSQArEiT2138CgYEAxlU3
oWTQtRKfvSgMf+zDa/kA4XVgLxxnVBLN/szWdFcvzt/hxx8109cGv8o50AJS7cvX
AtHgFqyAiDgEh2YT+fLkOVpix/EGJ11IfGm1rrOzRbojjR3l3JBSlFkOzaEqCUUX
FZ5th7in2gm7+L6jA3mDNaTrJx66u3lMD1ORTRsCgYA2/vDSCwPThL5AvRfm4u7J
rPKzVZT+oYduag1HJJugp7VH6ueGLQI5lZ+cinUbGXMhTNtiGZFIjXEsBo/O3D0o
7vlbSQDEM9lrsPfdSBeirRBPkU8KEj8cKMIScjKUQX3Qv0gLLYl3ZLYSghmi1NXX
c9xPJLj0OqAarjMhLIWKnQKBgECnPv9J0g91BsWu7IQ3Nm1YOsVEchppc/WgO664
L6C1W0xhB0TWE8H+8qBK2BXK7CXAsVKmABrkGPJO8IsC57gvSd64bEMpewwSCLMl
8qgExIgSacxy1p/UHFdnwL+frghfkWrmvmXj+DPHwJMR8ioLzo4KOO4DwnOi0vyc
DV3JAoGAb1Alr03G9v8o2eF/IK2wse5nL+0hxzF/2xN/Py6pyIItqhPGjz1YAXOG
jTVcmR2iIbqT37f9HFE8jHyfGhJei5rnJn9g+zcXG4u7eMiW8dv5jNdrttM4DY/R
EDEBBrFVZKV0vtiyZ36y3v2OomMv6cklb5UMxbDu6C0U6bVhxHo=
-----END RSA PRIVATE KEY-----
`;

const ENCRYPTED_KEY_PEM = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQIXlGFXKsi0hoCAggA
MB0GCWCGSAFlAwQBKgQQF3IlIlxWacimKLroP4SmNgSCBNAWJgiiuPC1UfGibYCq
19HZfVDFZEYSXX1bTOxUyCPVU7ptuwsEhL5VkvAVs9JAicFzxM636sr2Maf1vXaA
Dc0c45mwyrHA9MCYX1o6PFtXOV3LfUE58mi0wZRjG3XDVCSjwURnxRCrLvjNRZMv
HvDff6zW3d2+m6OkXtBopqU9K1zId3RGzciagNqRJHJBbYisOcVad2ZhSxXEwAjY
oVHQP1gX/PGpBailVRAVCBbBUkTolMvnoOSNarf/5bljdSZGCPswUD0bATeuyA8n
HF8XDabuxdKAe/B3Mg3doRbw6094cA9fr2en6dcuIlCdeP5oB6kW3U1peNAlLM/C
O3RnB6kDfb8gh1CkrYTTfEcV/MpLWUuaXSi0dqknIJ+Le9namoogJxeLOTjmzrCY
AiXdJvlWuCIU3O5f70Mm+M/jxd6S+E7xQWmmgRULfxOQ5obLeZbz9ga092PbfRFL
ZbBBfScMK8XzyWeBswOnB4uJF4JrkjarHpk2N8ss4wE3ftSEDEGSIUtIxvPnwav6
Xt92k6LPhsQLMsGcMjqYlN5z7mS8zQ7mZ4/UXsuzYMZ2iq5R39OmOWBmVur3OkSg
24SIAe/Wa/Qa/t5dPt+/Bt7vcbas+2mei2BI9+5XJmX9W3q11k8SGFeBlYmjrjVf
7QPpsZRcJABUYOjzuQeucK4zFr6yWxJC/O/td+BvszvYiHLqNv8VNtkFl625zRpj
7wiv1Z5rYwvBoB2CpthB0c39imfcmr/In/E0s6bQEe061iRZdPpL40jYDaTlldRi
jMaq26gDvc2pS+FKt0H3QwsHwQjDYNNpkacOcBrc6020sZdRZFRYt603SPwA9ueC
F+J2hNNpZlITovY0Pp3mslW/ZR9IvpzGNcft7oapSu5dx5vkMWfpUO7MR7hV8s++
TJLoRT/QwlUtkSSTMlS3INXZC1YyjkBUVITY0f0anAK1pvIZ8IpJY8JXoNGRnFr0
M5D4EtNe+F2OGvTB3sHZJKte//DiWxbgQqzcHrBg1bj/xaaAN4fC5yI0H2Ckzy01
VC0enAAYEwwoHTPy26T1N5hyQQ69br6YYSG+cf8jl2KK2Ti2kVPHv4W4ACEvF5G1
iD7Yivi+sptj6T+YDEWGn4p1yK/8DDB0ivyRQEwQJ23Da+gGZDVzlkK0WGapbJA9
HkZi0ocumfX6rpzqX8yTOuan04z+B6QPmQhL1hUVGAprXG0T8pHJfZefzeW5mzEC
eHfpurb6FwLhb+bzQa6vE9pVwEzojJ3YOL0SmeB8mH8oemoPyzc47Kfsu4B6CDcW
fPxdZqRcUlBMxw4zXC7+QnV2Zsx1dqoSBC9071IPK/SZq1YLRNTzWc9Jn9rCC+Xn
Bx1lDVuE1Z1t0WfeNpu1+KHGyQvRp2ZDmRkRqfmPicX1EAPuvU4SAJqZlg6tyq6Y
dUB/GqlwVqmo68nQYjNW6c4UJPEy/HvTWLSTeL5UxJGnBWui3gRf7vpUDEdwBSEN
FnPuRO2EPVfDDoeEEtvnTCZb6V5UjwtLVRO8wcvis9Ueuuj6qEL3HjXki7a4yG/P
E+Am/w+onCm3SvisE9+BWUKJqEBCcoDBHa4VJcnPduFPg/4SRx2L9xqk7Fo3frAD
Vkwc7lQ5TVA+gPzXTGS696Uy1g==
-----END ENCRYPTED PRIVATE KEY-----
`;

const MALFORMED_CERT_PEM = `-----BEGIN CERTIFICATE-----
not-base64-data
-----END CERTIFICATE-----
`;

describe('nginx server-config parser', () => {
  it('exports the nginx format and reports all checks with exact payload and evidence', () => {
    expect(nginxFormat).toBe('nginx');
    const analysis = analyzeNginx(makeInput('nginx.conf', NGINX_VULNERABLE));
    expect(analysis.parseErrors).toBe(0);
    const expected = [
      {
        line: 2,
        column: 1,
        check: 'missing-security-headers',
        value: null,
        missing: ['strict-transport-security'],
      },
      {
        line: 5,
        column: 5,
        check: 'weak-ssl-protocols',
        value: 'sslv3, tlsv1.1',
      },
      {
        line: 6,
        column: 5,
        check: 'weak-ssl-ciphers',
        value: 'rc4-sha, 3des-cbc',
      },
      {
        line: 7,
        column: 5,
        check: 'cors-wildcard',
        value: '*',
      },
      {
        line: 12,
        column: 5,
        check: 'autoindex-enabled',
        value: 'on',
      },
      {
        line: 14,
        column: 7,
        check: 'alias-traversal-risk',
        value: 'location /static alias /var/www/static/',
      },
      {
        line: 17,
        column: 7,
        check: 'proxy-pass-http',
        value: 'http://backend:8080',
      },
      {
        line: 20,
        column: 1,
        check: 'ssl-protocols-missing',
        value: null,
      },
      {
        line: 20,
        column: 1,
        check: 'missing-security-headers',
        value: null,
        missing: [
          'content-security-policy',
          'referrer-policy',
          'strict-transport-security',
          'x-content-type-options',
          'x-frame-options',
        ],
      },
      {
        line: 25,
        column: 3,
        check: 'server-tokens-enabled',
        value: 'on',
      },
    ];
    expect(analysis.findings).toHaveLength(expected.length);
    for (let index = 0; index < expected.length; index += 1) {
      const finding = analysis.findings[index];
      const entry = expected[index];
      expect(finding, String(index)).toBeDefined();
      expect(entry).toBeDefined();
      if (finding === undefined || entry === undefined) continue;
      expect(finding.factKind).toBe(FACT_KINDS.SERVER_CONFIG_NGINX);
      expect(finding.title.length).toBeGreaterThan(0);
      const data: JsonObject = {
        file: 'nginx.conf',
        line: entry.line,
        column: entry.column,
        check: entry.check,
        value: entry.value,
      };
      if (entry.missing !== undefined) data['missing'] = entry.missing;
      expect(dataOf(finding)).toEqual(data);
      expectLocationEvidence(finding, 'nginx.conf', entry.line, entry.column);
      expect(finding.tags).toContain('nginx');
      expect(finding.tags).toContain(entry.check);
    }
    expect(analysis.limitations).toContain(
      'nginx add_header inheritance rules and context overrides are not resolved; headers are matched statically per server block.',
    );
    expect(analysis.limitations.some((item) => item.includes('include'))).toBe(false);
    expect(JSON.stringify(analysis)).not.toContain(RAW_URL_PASSWORD);
    const proxy = findingsForCheck(analysis, 'proxy-pass-http')[0];
    expect(proxy?.evidence[0]?.snippet).not.toContain(RAW_URL_PASSWORD);
    expect(proxy?.evidence[0]?.snippet?.length).toBeLessThanOrEqual(200);
  });

  it('reports zero findings for a hardened nginx configuration', () => {
    const analysis = analyzeNginx(makeInput('nginx.conf', NGINX_HARDENED));
    expect(analysis.findings).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toContain(
      'nginx add_header inheritance rules and context overrides are not resolved; headers are matched statically per server block.',
    );
  });

  it('inherits http-level ssl_protocols and requires HSTS only on TLS server blocks', () => {
    const inherited = [
      'http {',
      '  ssl_protocols TLSv1.2 TLSv1.3;',
      '  server {',
      '    listen 443 ssl;',
      '    add_header X-Content-Type-Options nosniff;',
      '    add_header X-Frame-Options DENY;',
      '    add_header Referrer-Policy no-referrer;',
      '    add_header Content-Security-Policy "default-src \'self\'";',
      '    add_header Strict-Transport-Security "max-age=31536000";',
      '  }',
      '}',
    ].join('\n');
    const inheritedAnalysis = analyzeNginx(makeInput('nginx.conf', inherited));
    expect(findingsForCheck(inheritedAnalysis, 'ssl-protocols-missing')).toEqual([]);
    expect(inheritedAnalysis.findings).toEqual([]);

    const nonTls = [
      'http {',
      '  server {',
      '    listen 80;',
      '    add_header X-Content-Type-Options nosniff;',
      '    add_header X-Frame-Options DENY;',
      '    add_header Referrer-Policy no-referrer;',
      '    add_header Content-Security-Policy "default-src \'self\'";',
      '  }',
      '}',
    ].join('\n');
    const nonTlsAnalysis = analyzeNginx(makeInput('nginx.conf', nonTls));
    expect(nonTlsAnalysis.findings).toEqual([]);

    const ipv6Tls = ['http {', '  server {', '    listen [::]:443;', '  }', '}'].join('\n');
    const ipv6Analysis = analyzeNginx(makeInput('nginx.conf', ipv6Tls));
    const missingProtocols = findingsForCheck(ipv6Analysis, 'ssl-protocols-missing');
    expect(missingProtocols).toHaveLength(1);
    expect(dataOf(missingProtocols[0]!)).toEqual({
      file: 'nginx.conf',
      line: 2,
      column: 1,
      check: 'ssl-protocols-missing',
      value: null,
    });
    expect(dataOf(missingProtocols[0]!)['missing']).toBeUndefined();
  });

  it('flags weak protocols and ciphers with aliases and ignores negation tokens', () => {
    const config = [
      'http {',
      '  ssl_protocols TLSv1.0 SSLv2 TLSv1.3;',
      '  ssl_ciphers HIGH:!aNULL:!MD5:EXPORT:DES-CBC3-SHA:NULL-MD5:AES256-GCM-SHA384;',
      '  server {',
      '    listen 443 ssl;',
      '    add_header X-Content-Type-Options nosniff;',
      '    add_header X-Frame-Options DENY;',
      '    add_header Referrer-Policy no-referrer;',
      '    add_header Content-Security-Policy "default-src \'self\'";',
      '    add_header Strict-Transport-Security "max-age=31536000";',
      '  }',
      '}',
    ].join('\n');
    const analysis = analyzeNginx(makeInput('nginx.conf', config));
    const protocols = findingsForCheck(analysis, 'weak-ssl-protocols');
    expect(protocols).toHaveLength(1);
    expect(dataOf(protocols[0]!)).toEqual({
      file: 'nginx.conf',
      line: 2,
      column: 3,
      check: 'weak-ssl-protocols',
      value: 'tlsv1.0, sslv2',
    });
    const ciphers = findingsForCheck(analysis, 'weak-ssl-ciphers');
    expect(ciphers).toHaveLength(1);
    expect(dataOf(ciphers[0]!)).toEqual({
      file: 'nginx.conf',
      line: 3,
      column: 3,
      check: 'weak-ssl-ciphers',
      value: 'export, des-cbc3-sha, null-md5',
    });
  });

  it('flags alias path traversal for dot segments and trailing-slash mismatches', () => {
    const traversal = ['location /assets/ {', '  alias /var/../secret/;', '}'].join('\n');
    const traversalAnalysis = analyzeNginx(makeInput('nginx.conf', traversal));
    expect(traversalAnalysis.findings).toHaveLength(1);
    expect(dataOf(traversalAnalysis.findings[0]!)).toEqual({
      file: 'nginx.conf',
      line: 2,
      column: 3,
      check: 'alias-traversal-risk',
      value: 'location /assets/ alias /var/../secret/',
    });
    const safe = ['location /assets/ {', '  alias /var/www/assets/;', '}'].join('\n');
    expect(analyzeNginx(makeInput('nginx.conf', safe)).findings).toEqual([]);
    const mismatch = ['location /assets {', '  alias /var/www/assets/;', '}'].join('\n');
    const mismatchAnalysis = analyzeNginx(makeInput('nginx.conf', mismatch));
    expect(findingsForCheck(mismatchAnalysis, 'alias-traversal-risk')).toHaveLength(1);
  });

  it('records the include directive limitation once and never throws on malformed input', () => {
    const includes = [
      'http {',
      '  include conf.d/*.conf;',
      '  include sites-enabled/*;',
      '  # server { } unclosed comment braces',
      '}',
    ].join('\n');
    const includeAnalysis = analyzeNginx(makeInput('nginx.conf', includes));
    expect(includeAnalysis.findings).toEqual([]);
    expect(includeAnalysis.limitations).toEqual([
      'nginx include directives are not followed; only files physically present in the target were analyzed.',
    ]);

    const malformed = [
      '}}}',
      'server {',
      '  listen 443 ssl;',
      '  add_header X-Frame-Options "DENY; }";',
      '  # comment ; { }',
      '  location / {',
      '    alias /var/www/;',
    ].join('\n');
    expect(() => analyzeNginx(makeInput('nginx.conf', malformed))).not.toThrow();
    const malformedAnalysis = analyzeNginx(makeInput('nginx.conf', malformed));
    expect(malformedAnalysis.parseErrors).toBe(0);
    expect(Array.isArray(malformedAnalysis.findings)).toBe(true);
    expect(analyzeNginx(makeInput('nginx.conf', '')).findings).toEqual([]);
    expect(analyzeNginx(makeInput('nginx.conf', '   # only a comment')).findings).toEqual([]);
  });

  it('redacts secret-like values in data, evidence and labels', () => {
    const config = [
      'server {',
      '  listen 80;',
      '  location /api/ {',
      '    proxy_pass http://admin:' + RAW_URL_PASSWORD + '@backend.internal:8080;',
      '  }',
      '}',
    ].join('\n');
    const secretPath = 'sites/' + RAW_GITHUB_TOKEN + '/nginx.conf';
    const analysis = analyzeNginx(makeInput(secretPath, config));
    const proxy = findingsForCheck(analysis, 'proxy-pass-http')[0];
    expect(proxy).toBeDefined();
    const serialized = JSON.stringify(analysis);
    expect(serialized).not.toContain(RAW_URL_PASSWORD);
    expect(serialized).not.toContain(RAW_GITHUB_TOKEN);
    if (proxy !== undefined) {
      expect(dataOf(proxy)['value']).toBe('http://backend.internal:8080');
      expect(dataOf(proxy)['file']).not.toContain(RAW_GITHUB_TOKEN);
      expect(proxy.evidence[0]?.source).not.toContain(RAW_GITHUB_TOKEN);
      expect(proxy.evidence[0]?.snippet).not.toContain(RAW_URL_PASSWORD);
    }
  });

  it('is deterministic across repeated nginx analysis', () => {
    const first = analyzeNginx(makeInput('nginx.conf', NGINX_VULNERABLE));
    const second = analyzeNginx(makeInput('nginx.conf', NGINX_VULNERABLE));
    expect(second).toEqual(first);
    expect(JSON.stringify(second)).toBe(JSON.stringify(first));
  });
});

describe('sshd server-config parser', () => {
  it('exports the sshd format and reports every check with exact payload and evidence', () => {
    expect(sshdFormat).toBe('sshd');
    const analysis = analyzeSshd(makeInput('sshd_config', SSHD_VULNERABLE));
    expect(analysis.parseErrors).toBe(0);
    const expected: Array<Record<string, unknown>> = [
      {
        line: 2,
        column: 1,
        check: 'permit-root-login',
        directive: 'permitrootlogin',
        value: 'yes',
      },
      {
        line: 3,
        column: 3,
        check: 'permit-empty-passwords',
        directive: 'permitemptypasswords',
        value: 'yes',
      },
      {
        line: 4,
        column: 1,
        check: 'password-authentication',
        directive: 'passwordauthentication',
        value: 'yes',
      },
      { line: 5, column: 1, check: 'max-auth-tries-high', directive: 'maxauthtries', value: '6' },
      { line: 6, column: 1, check: 'x11-forwarding', directive: 'x11forwarding', value: 'yes' },
      {
        line: 7,
        column: 1,
        check: 'allow-tcp-forwarding',
        directive: 'allowtcpforwarding',
        value: 'all',
      },
      {
        line: 8,
        column: 1,
        check: 'permit-user-environment',
        directive: 'permituserenvironment',
        value: 'yes',
      },
      {
        line: 9,
        column: 1,
        check: 'weak-kex',
        directive: 'kexalgorithms',
        value: '+diffie-hellman-group1-sha1,gss-gex-sha1-xyz,curve25519-sha256',
        matched: ['diffie-hellman-group1-sha1', 'gss-gex-sha1-xyz'],
      },
      {
        line: 10,
        column: 1,
        check: 'weak-ciphers',
        directive: 'ciphers',
        value: 'aes256-ctr,AES128-CBC,aes128-cbc,-3des-cbc,blowfish-cbc',
        matched: ['aes128-cbc', 'blowfish-cbc'],
      },
      {
        line: 11,
        column: 1,
        check: 'weak-macs',
        directive: 'macs',
        value: 'HMAC-SHA1,hmac-md5,hmac-sha2-256,hmac-sha1',
        matched: ['hmac-md5', 'hmac-sha1'],
      },
    ];
    expect(analysis.findings).toHaveLength(expected.length);
    for (let index = 0; index < expected.length; index += 1) {
      const finding = analysis.findings[index];
      const entry = expected[index];
      expect(finding, String(index)).toBeDefined();
      expect(entry).toBeDefined();
      if (finding === undefined || entry === undefined) continue;
      expect(finding.factKind).toBe(FACT_KINDS.SERVER_CONFIG_SSHD);
      expect(finding.title.length).toBeGreaterThan(0);
      const data: JsonObject = {
        file: 'sshd_config',
        line: entry['line'] as number,
        column: entry['column'] as number,
        check: entry['check'] as string,
        directive: entry['directive'] as string,
        value: entry['value'] as string,
      };
      if (Array.isArray(entry['matched'])) data['matched'] = entry['matched'] as string[];
      expect(dataOf(finding)).toEqual(data);
      expectLocationEvidence(
        finding,
        'sshd_config',
        entry['line'] as number,
        entry['column'] as number,
      );
      expect(finding.tags).toContain('sshd');
      expect(finding.tags).toContain(entry['check'] as string);
    }
    expect(analysis.limitations).toEqual([
      'sshd_config Match blocks and Include directives are not resolved; directives are evaluated as written.',
    ]);
  });

  it('reports zero findings for a hardened sshd_config and ignores invalid numeric values', () => {
    const analysis = analyzeSshd(makeInput('sshd_config', SSHD_HARDENED));
    expect(analysis.findings).toEqual([]);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.parseErrors).toBe(0);

    const ignored = [
      'PermitRootLogin prohibit-password',
      'AllowTcpForwarding local',
      'MaxAuthTries 4',
      'MaxAuthTries 5',
      'MaxAuthTries abc',
      'PasswordAuthentication no',
    ].join('\n');
    const ignoredAnalysis = analyzeSshd(makeInput('sshd_config', ignored));
    expect(ignoredAnalysis.findings).toHaveLength(1);
    expect(dataOf(ignoredAnalysis.findings[0]!)).toEqual({
      file: 'sshd_config',
      line: 4,
      column: 1,
      check: 'max-auth-tries-high',
      directive: 'maxauthtries',
      value: '5',
    });
  });

  it('matches weak kex prefixes and strips +/^ prefixes while ignoring - removals', () => {
    const config = [
      'KexAlgorithms ^diffie-hellman-group14-sha1,GSS-GROUP1-SHA1-TEST,gss-group14-sha1-test,-diffie-hellman-group-exchange-sha1',
      'Include /etc/ssh/sshd_config.d/*.conf',
    ].join('\n');
    const analysis = analyzeSshd(makeInput('sshd_config', config));
    expect(analysis.findings).toHaveLength(1);
    expect(dataOf(analysis.findings[0]!)).toEqual({
      file: 'sshd_config',
      line: 1,
      column: 1,
      check: 'weak-kex',
      directive: 'kexalgorithms',
      value:
        '^diffie-hellman-group14-sha1,GSS-GROUP1-SHA1-TEST,gss-group14-sha1-test,-diffie-hellman-group-exchange-sha1',
      matched: ['diffie-hellman-group14-sha1', 'gss-group1-sha1-test', 'gss-group14-sha1-test'],
    });
    expect(analysis.limitations).toEqual([
      'sshd_config Match blocks and Include directives are not resolved; directives are evaluated as written.',
    ]);
  });

  it('handles malformed lines without throwing', () => {
    const malformed = [
      '# comment',
      '???',
      'PermitRootLogin',
      'PermitRootLogin=',
      'PasswordAuthentication',
      'MaxAuthTries -1',
      ' = value',
      'PermitRootLogin yes',
    ].join('\n');
    expect(() => analyzeSshd(makeInput('sshd_config', malformed))).not.toThrow();
    const analysis = analyzeSshd(makeInput('sshd_config', malformed));
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.findings).toHaveLength(1);
    expect(dataOf(analysis.findings[0]!)).toEqual({
      file: 'sshd_config',
      line: 8,
      column: 1,
      check: 'permit-root-login',
      directive: 'permitrootlogin',
      value: 'yes',
    });
    expect(analyzeSshd(makeInput('sshd_config', '')).findings).toEqual([]);
  });

  it('redacts planted secrets in weak directive values and snippets', () => {
    const config = ['Ciphers aes128-cbc,' + RAW_GITHUB_TOKEN, 'MACs hmac-sha1,' + RAW_AWS_KEY].join(
      '\n',
    );
    const analysis = analyzeSshd(makeInput('sshd_config', config));
    expect(analysis.findings).toHaveLength(2);
    const serialized = JSON.stringify(analysis);
    expect(serialized).not.toContain(RAW_GITHUB_TOKEN);
    expect(serialized).not.toContain(RAW_AWS_KEY);
    const ciphers = findingsForCheck(analysis, 'weak-ciphers')[0];
    expect(ciphers).toBeDefined();
    expect(dataOf(ciphers!)['value']).not.toContain(RAW_GITHUB_TOKEN);
    expect(dataOf(ciphers!)['matched']).toEqual(['aes128-cbc']);
    expect(ciphers?.evidence[0]?.snippet).not.toContain(RAW_GITHUB_TOKEN);
    const macs = findingsForCheck(analysis, 'weak-macs')[0];
    expect(macs?.evidence[0]?.snippet).not.toContain(RAW_AWS_KEY);
  });

  it('is deterministic across repeated sshd analysis', () => {
    const first = analyzeSshd(makeInput('sshd_config', SSHD_VULNERABLE));
    const second = analyzeSshd(makeInput('sshd_config', SSHD_VULNERABLE));
    expect(second).toEqual(first);
  });
});

describe('tls server-config parser', () => {
  it('exports the tls format and reports zero findings for a matching valid pair', () => {
    expect(tlsFormat).toBe('tls');
    const content = TEST_TLS_CERT_PEM + '\n' + TEST_TLS_KEY_PEM;
    const analysis = analyzeTls(makeInput('pair.pem', content));
    expect(analysis.findings).toEqual([]);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
    const crlf = content.replace(/\n/g, '\r\n');
    const crlfAnalysis = analyzeTls(makeInput('pair.pem', crlf));
    expect(crlfAnalysis.findings).toEqual([]);
    expect(crlfAnalysis.parseErrors).toBe(0);
  });

  it('flags expired certificates with certificate fields and bounded evidence', () => {
    const analysis = analyzeTls(makeInput('expired.crt', EXPIRED_CERT_PEM));
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.findings).toHaveLength(1);
    const finding = analysis.findings[0]!;
    expect(finding.factKind).toBe(FACT_KINDS.SERVER_CONFIG_TLS);
    expect(dataOf(finding)).toEqual({
      file: 'expired.crt',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'certificate-expired',
      subject: 'CN=expired.test',
      issuer: 'CN=Ward Test CA',
      validFrom: '2020-01-01T00:00:00.000Z',
      validTo: '2021-01-01T00:00:00.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'validTo=2021-01-01T00:00:00.000Z now=' + FIXED_NOW,
    });
    expectLocationEvidence(finding, 'expired.crt', 1, 1);
    expect(finding.evidence[0]?.snippet).toBe('-----BEGIN CERTIFICATE-----');
    expect(JSON.stringify(analysis)).not.toContain(
      'MIICtzCCAZ+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMV2Fy',
    );
  });

  it('flags not-yet-valid certificates against the analysis timestamp', () => {
    const analysis = analyzeTls(makeInput('future.crt', FUTURE_CERT_PEM));
    expect(analysis.findings).toHaveLength(1);
    expect(dataOf(analysis.findings[0]!)).toEqual({
      file: 'future.crt',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'certificate-not-yet-valid',
      subject: 'CN=future.test',
      issuer: 'CN=Ward Test CA',
      validFrom: '2035-01-01T00:00:00.000Z',
      validTo: '2036-01-01T00:00:00.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'validFrom=2035-01-01T00:00:00.000Z now=' + FIXED_NOW,
    });
    expect(analysis.parseErrors).toBe(0);
  });

  it('flags SHA-1 and MD5 signed certificates', () => {
    const sha1 = analyzeTls(makeInput('sha1.crt', SHA1_CERT_PEM));
    expect(sha1.findings).toHaveLength(1);
    expect(dataOf(sha1.findings[0]!)).toEqual({
      file: 'sha1.crt',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'weak-signature-algorithm',
      subject: 'CN=sha1.test',
      issuer: 'CN=sha1.test',
      validFrom: '2026-12-31T06:42:40.000Z',
      validTo: '2036-12-28T06:42:40.000Z',
      signatureAlgorithm: 'sha1WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'sha1WithRSAEncryption',
    });
    const md5 = analyzeTls(makeInput('md5.crt', MD5_CERT_PEM));
    expect(md5.findings).toHaveLength(1);
    expect(dataOf(md5.findings[0]!)).toEqual({
      file: 'md5.crt',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'weak-signature-algorithm',
      subject: 'CN=md5.test',
      issuer: 'CN=md5.test',
      validFrom: '2026-12-31T06:42:40.000Z',
      validTo: '2036-12-28T06:42:40.000Z',
      signatureAlgorithm: 'md5WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'md5WithRSAEncryption',
    });
  });

  it('flags weak RSA and EC public keys with mapped curve descriptors', () => {
    const rsa = analyzeTls(makeInput('rsa1024.crt', RSA1024_CERT_PEM));
    expect(rsa.findings).toHaveLength(1);
    expect(dataOf(rsa.findings[0]!)).toEqual({
      file: 'rsa1024.crt',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'weak-public-key',
      subject: 'CN=rsa1024.test',
      issuer: 'CN=rsa1024.test',
      validFrom: '2026-12-31T06:42:40.000Z',
      validTo: '2036-12-28T06:42:40.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 1024,
      value: 'RSA 1024-bit key',
    });
    const ec = analyzeTls(makeInput('ec224.crt', EC224_CERT_PEM));
    expect(ec.findings).toHaveLength(1);
    expect(dataOf(ec.findings[0]!)).toEqual({
      file: 'ec224.crt',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'weak-public-key',
      subject: 'CN=ec224.test',
      issuer: 'CN=ec224.test',
      validFrom: '2026-12-31T06:42:40.000Z',
      validTo: '2036-12-28T06:42:40.000Z',
      signatureAlgorithm: 'ecdsa-with-SHA256',
      publicKeyType: 'ec',
      publicKeyBits: 224,
      value: 'EC P-224 (224 bits)',
    });
  });

  it('flags certificate/key mismatch and never leaks private key bodies', () => {
    const content = TEST_TLS_CERT_PEM + '\n' + OTHER_KEY_PEM;
    const analysis = analyzeTls(makeInput('pair.pem', content));
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.findings).toHaveLength(1);
    const finding = analysis.findings[0]!;
    expect(dataOf(finding)).toEqual({
      file: 'pair.pem',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'certificate-key-mismatch',
      subject: 'CN=localhost',
      issuer: 'CN=localhost',
      validFrom: '2026-12-31T03:14:09.000Z',
      validTo: '2046-12-26T03:14:09.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'certificate #1 matches no private key',
    });
    expectLocationEvidence(finding, 'pair.pem', 1, 1);
    expect(finding.evidence[0]?.snippet).toBe('-----BEGIN CERTIFICATE-----');
    const serialized = JSON.stringify(analysis);
    expect(serialized).not.toContain(OTHER_KEY_BODY_SNIPPET);
    expect(serialized).not.toContain('MIIEogIBAAKCAQEAm2PbSwgG');
  });

  it('flags standalone weak private keys when no certificate block is present', () => {
    const rsa = analyzeTls(makeInput('weak.key', RSA1024_KEY_PEM));
    expect(rsa.parseErrors).toBe(0);
    expect(rsa.limitations).toEqual([]);
    expect(rsa.findings).toHaveLength(1);
    const rsaFinding = rsa.findings[0]!;
    expect(dataOf(rsaFinding)).toEqual({
      file: 'weak.key',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'weak-public-key',
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      signatureAlgorithm: null,
      publicKeyType: 'rsa',
      publicKeyBits: 1024,
      value: 'RSA 1024-bit private key',
    });
    expect(rsaFinding.evidence[0]?.snippet?.startsWith('-----BEGIN PRIVATE KEY-----')).toBe(true);
    expect((rsaFinding.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);
    expect(JSON.stringify(rsa)).not.toContain(RSA1024_KEY_BODY_SNIPPET);

    const ec = analyzeTls(makeInput('weak-ec.key', EC224_KEY_PEM));
    expect(ec.findings).toHaveLength(1);
    expect(dataOf(ec.findings[0]!)).toEqual({
      file: 'weak-ec.key',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'weak-public-key',
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      signatureAlgorithm: null,
      publicKeyType: 'ec',
      publicKeyBits: 224,
      value: 'EC P-224 (224 bits) private key',
    });
    expect(ec.findings[0]?.evidence[0]?.snippet?.startsWith('-----BEGIN EC PRIVATE KEY-----')).toBe(
      true,
    );
    expect(JSON.stringify(ec)).not.toContain(EC224_KEY_BODY_SNIPPET);

    const strong = analyzeTls(makeInput('strong.key', TEST_TLS_KEY_PEM));
    expect(strong.findings).toEqual([]);
    expect(strong.limitations).toEqual([]);
    expect(strong.parseErrors).toBe(0);
  });

  it('reports encrypted private keys as a limitation without inspecting them', () => {
    const onlyKey = analyzeTls(makeInput('enc.key', ENCRYPTED_KEY_PEM));
    expect(onlyKey.findings).toEqual([]);
    expect(onlyKey.parseErrors).toBe(0);
    expect(onlyKey.limitations).toEqual([
      'Encrypted private key block in enc.key at line 1 was not inspected.',
    ]);
    expect(JSON.stringify(onlyKey)).not.toContain('MIIFHzBJBgkqhkiG9w0BBQ0wPDAb');

    const certAndKey = analyzeTls(makeInput('pair.pem', TEST_TLS_CERT_PEM + ENCRYPTED_KEY_PEM));
    expect(certAndKey.findings).toEqual([]);
    expect(certAndKey.parseErrors).toBe(0);
    expect(certAndKey.limitations).toEqual([
      'Encrypted private key block in pair.pem at line ' +
        String(TEST_TLS_CERT_PEM.split('\n').length) +
        ' was not inspected.',
    ]);
  });

  it('reports malformed certificates, malformed keys and files with zero PEM blocks', () => {
    const badCert = analyzeTls(makeInput('bad.crt', MALFORMED_CERT_PEM));
    expect(badCert.findings).toEqual([]);
    expect(badCert.parseErrors).toBe(1);
    expect(badCert.limitations).toHaveLength(1);
    expect(
      badCert.limitations[0]?.startsWith('Could not parse certificate in bad.crt at line 1: '),
    ).toBe(true);
    expect((badCert.limitations[0] ?? '').length).toBeLessThanOrEqual(250);

    const malformedKey =
      '-----BEGIN PRIVATE KEY-----\nnot-base64-data\n-----END PRIVATE KEY-----\n';
    const badKey = analyzeTls(makeInput('bad.key', malformedKey));
    expect(badKey.findings).toEqual([]);
    expect(badKey.parseErrors).toBe(1);
    expect(badKey.limitations).toHaveLength(1);
    expect(
      badKey.limitations[0]?.startsWith('Could not parse private key in bad.key at line 1: '),
    ).toBe(true);

    const empty = analyzeTls(makeInput('empty.pem', '# no pem blocks here\nfoo = bar\n'));
    expect(empty.findings).toEqual([]);
    expect(empty.parseErrors).toBe(1);
    expect(empty.limitations).toEqual([
      'No PEM certificate or private key blocks found in empty.pem.',
    ]);

    const unterminated = analyzeTls(
      makeInput('cut.pem', '-----BEGIN CERTIFICATE-----\nMIIBfakebody\n'),
    );
    expect(unterminated.findings).toEqual([]);
    expect(unterminated.parseErrors).toBe(1);
    expect(unterminated.limitations).toEqual([
      'No PEM certificate or private key blocks found in cut.pem.',
    ]);
  });

  it('reports a mismatch-skipped limitation for other certificate/key block counts', () => {
    const twoCerts = TEST_TLS_CERT_PEM + RSA1024_CERT_PEM + TEST_TLS_KEY_PEM;
    const analysis = analyzeTls(makeInput('multi.pem', twoCerts));
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.findings).toHaveLength(1);
    const expectedLine = TEST_TLS_CERT_PEM.split('\n').length;
    expect(dataOf(analysis.findings[0]!)).toEqual({
      file: 'multi.pem',
      line: expectedLine,
      column: 1,
      blockIndex: 1,
      check: 'weak-public-key',
      subject: 'CN=rsa1024.test',
      issuer: 'CN=rsa1024.test',
      validFrom: '2026-12-31T06:42:40.000Z',
      validTo: '2036-12-28T06:42:40.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 1024,
      value: 'RSA 1024-bit key',
    });
    expect(analysis.limitations).toEqual([
      'Certificate/private-key mismatch check skipped in multi.pem: file contains 2 certificate(s) and 1 private key(s).',
    ]);

    const twoKeys = TEST_TLS_CERT_PEM + TEST_TLS_KEY_PEM + RSA1024_KEY_PEM;
    const twoKeysAnalysis = analyzeTls(makeInput('multi-keys.pem', twoKeys));
    expect(twoKeysAnalysis.findings).toEqual([]);
    expect(twoKeysAnalysis.limitations).toEqual([
      'Certificate/private-key mismatch check skipped in multi-keys.pem: file contains 1 certificate(s) and 2 private key(s).',
    ]);
  });

  it('indexes PEM blocks across mixed block types and orders findings deterministically', () => {
    const content = OTHER_KEY_PEM + EXPIRED_CERT_PEM;
    const analysis = analyzeTls(makeInput('mixed.pem', content));
    const certStartLine = OTHER_KEY_PEM.split('\n').length;
    expect(analysis.findings).toHaveLength(2);
    expect(dataOf(analysis.findings[0]!)).toEqual({
      file: 'mixed.pem',
      line: certStartLine,
      column: 1,
      blockIndex: 1,
      check: 'certificate-expired',
      subject: 'CN=expired.test',
      issuer: 'CN=Ward Test CA',
      validFrom: '2020-01-01T00:00:00.000Z',
      validTo: '2021-01-01T00:00:00.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'validTo=2021-01-01T00:00:00.000Z now=' + FIXED_NOW,
    });
    expect(dataOf(analysis.findings[1]!)).toEqual({
      file: 'mixed.pem',
      line: certStartLine,
      column: 1,
      blockIndex: 1,
      check: 'certificate-key-mismatch',
      subject: 'CN=expired.test',
      issuer: 'CN=Ward Test CA',
      validFrom: '2020-01-01T00:00:00.000Z',
      validTo: '2021-01-01T00:00:00.000Z',
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      value: 'certificate #1 matches no private key',
    });
    expect(analysis.limitations).toEqual([]);
    const repeated = analyzeTls(makeInput('mixed.pem', content));
    expect(repeated).toEqual(analysis);
  });

  it('skips validity checks with a limitation when the analysis timestamp is invalid', () => {
    const analysis = analyzeTls(makeInput('expired.crt', EXPIRED_CERT_PEM, 'not-a-timestamp'));
    expect(analysis.findings).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toContain(
      'Analysis timestamp could not be parsed; certificate validity was not evaluated in expired.crt.',
    );
  });
});

describe('server_config_audit integrated runTool coverage', () => {
  it('collects nginx, sshd and tls observations from a directory with rules none', async () => {
    const root = makeTempDir();
    writeFixtureFile(root, 'nginx.conf', NGINX_VULNERABLE);
    writeFixtureFile(root, 'sshd_config', SSHD_VULNERABLE);
    writeFixtureFile(root, 'pair.pem', TEST_TLS_CERT_PEM + '\n' + OTHER_KEY_PEM);
    const result = await runAudit(root);
    validateToolRunResult(result);
    expect(deserializeResult(serializeResult(result))).toEqual(result);

    const data = result.data as JsonObject;
    expect(data['targetKind']).toBe('server-config');
    expect(data['filesScanned']).toBe(3);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBe(
      Buffer.byteLength(NGINX_VULNERABLE, 'utf8') +
        Buffer.byteLength(SSHD_VULNERABLE, 'utf8') +
        Buffer.byteLength(TEST_TLS_CERT_PEM + '\n' + OTHER_KEY_PEM, 'utf8'),
    );
    expect(data['truncated']).toBe(false);
    expect(data['parseErrors']).toBe(0);
    expect(data['filesByFormat']).toEqual({
      nginx: 1,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 1,
    });
    expect(data['observations']).toEqual({
      nginx: 10,
      sshd: 10,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 1,
    });
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);

    expect(result.findings).toHaveLength(21);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    const ids = result.findings.map((finding) => finding.id);
    expect(ids).toContain('server_config_audit:obs:nginx-1');
    expect(ids).toContain('server_config_audit:obs:nginx-10');
    expect(ids).toContain('server_config_audit:obs:sshd-1');
    expect(ids).toContain('server_config_audit:obs:sshd-10');
    expect(ids).toContain('server_config_audit:obs:tls-1');
    const first = result.findings[0]!;
    expect(first.kind).toBe(FACT_KINDS.SERVER_CONFIG_NGINX);
    expect((first.evidence[0]?.location?.line ?? 0) >= 1).toBe(true);
    expect((first.evidence[0]?.location?.column ?? 0) >= 1).toBe(true);
    expect((first.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);

    const modelTls = result.findings.find((finding) => finding.id.endsWith(':tls-1'));
    expect(modelTls?.kind).toBe(FACT_KINDS.SERVER_CONFIG_TLS);
    expect(modelTls?.evidence[0]?.source).toBe('pair.pem');
    expect(modelTls?.evidence[0]?.snippet).toBe('-----BEGIN CERTIFICATE-----');

    const serialized = serializeResult(result);
    expect(serialized).not.toContain(RAW_URL_PASSWORD);
    expect(serialized).not.toContain(RAW_GITHUB_TOKEN);
    expect(serialized).not.toContain(RAW_AWS_KEY);
    expect(serialized).not.toContain(INCLUDED_PEM_BODY_SNIPPET);
    expect(serialized).not.toContain(OTHER_KEY_BODY_SNIPPET);
    expect(serialized).not.toContain(RSA1024_KEY_BODY_SNIPPET);
    expect(serialized).not.toContain(EC224_KEY_BODY_SNIPPET);

    const repeated = await runAudit(root);
    expect(withoutDuration(repeated)).toEqual(withoutDuration(result));
  });

  it('returns zero findings for a clean directory with rules none', async () => {
    const root = makeTempDir();
    writeFixtureFile(root, 'conf/nginx.conf', NGINX_HARDENED);
    writeFixtureFile(root, 'sshd_config', SSHD_HARDENED);
    writeFixtureFile(root, 'certs/pair.pem', TEST_TLS_CERT_PEM + '\n' + TEST_TLS_KEY_PEM);
    const result = await runAudit(root);
    validateToolRunResult(result);
    expect(result.findings).toEqual([]);
    const data = result.data as JsonObject;
    expect(data['filesScanned']).toBe(3);
    expect(data['parseErrors']).toBe(0);
    expect(data['filesByFormat']).toEqual({
      nginx: 1,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 1,
    });
    expect(data['observations']).toEqual({
      nginx: 0,
      sshd: 0,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
  });

  it('audits single files with basename labels and redacted output', async () => {
    const root = makeTempDir();
    const nginxPath = writeFixtureFile(root, 'nginx.conf', NGINX_VULNERABLE);
    const nginxResult = await runAudit(nginxPath);
    validateToolRunResult(nginxResult);
    expect(nginxResult.findings).toHaveLength(10);
    expect(nginxResult.findings[0]?.id).toBe('server_config_audit:obs:nginx-1');
    expect(nginxResult.findings[0]?.evidence[0]?.source).toBe('nginx.conf');
    expect(serializeResult(nginxResult)).not.toContain(RAW_URL_PASSWORD);
    const nginxData = nginxResult.data as JsonObject;
    expect(nginxData['filesScanned']).toBe(1);
    expect(nginxData['bytesRead']).toBe(Buffer.byteLength(NGINX_VULNERABLE, 'utf8'));

    const sshdPath = writeFixtureFile(root, 'sshd_config', SSHD_VULNERABLE);
    const sshdResult = await runAudit(sshdPath);
    validateToolRunResult(sshdResult);
    expect(sshdResult.findings).toHaveLength(10);
    expect(sshdResult.findings[0]?.id).toBe('server_config_audit:obs:sshd-1');
    expect(sshdResult.findings[0]?.evidence[0]?.source).toBe('sshd_config');

    const tlsPath = writeFixtureFile(root, 'pair.pem', TEST_TLS_CERT_PEM + '\n' + OTHER_KEY_PEM);
    const tlsResult = await runAudit(tlsPath);
    validateToolRunResult(tlsResult);
    expect(tlsResult.findings).toHaveLength(1);
    expect(tlsResult.findings[0]?.id).toBe('server_config_audit:obs:tls-1');
    expect(tlsResult.findings[0]?.kind).toBe(FACT_KINDS.SERVER_CONFIG_TLS);
    expect(tlsResult.findings[0]?.evidence[0]?.source).toBe('pair.pem');
    expect(serializeResult(tlsResult)).not.toContain(OTHER_KEY_BODY_SNIPPET);
  });
});
