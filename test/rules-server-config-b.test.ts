import { describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import type { FindingDraft, JsonObject, Severity } from '../src/core/types.js';
import {
  FACT_KINDS,
  evaluateRules,
  type EvaluateRulesOutput,
  type FactKind,
  type Rule,
  type RuleFact,
  type ServerComposeFactData,
  type ServerDockerfileFactData,
  type ServerKubernetesFactData,
  type ServerTlsFactData,
} from '../src/rules/index.js';
import { composeRules } from '../src/rules/packs/server-config/compose.js';
import { dockerfileRules } from '../src/rules/packs/server-config/dockerfile.js';
import { serverConfigRulePack } from '../src/rules/packs/server-config/index.js';
import { kubernetesRules } from '../src/rules/packs/server-config/kubernetes.js';
import { tlsRules } from '../src/rules/packs/server-config/tls.js';

const FIXED_TIME = '2026-06-15T12:00:00.000Z';
const TOOL_NAME = 'server_config_audit';
const PACK = { id: 'server-config', version: '1.0.0' } as const;

const DOCKERFILE_RULE_IDS = [
  'server-config.dockerfile.non-root-user',
  'server-config.dockerfile.privileged',
  'server-config.dockerfile.latest-tag',
  'server-config.dockerfile.add-remote-url',
  'server-config.dockerfile.curl-pipe-shell',
  'server-config.dockerfile.plaintext-secret',
  'server-config.dockerfile.docker-sock',
];

const COMPOSE_RULE_IDS = [
  'server-config.compose.privileged',
  'server-config.compose.root-user',
  'server-config.compose.docker-sock',
  'server-config.compose.dangerous-capability',
  'server-config.compose.host-network',
  'server-config.compose.plaintext-secret',
  'server-config.compose.latest-image',
  'server-config.compose.missing-healthcheck',
];

const KUBERNETES_RULE_IDS = [
  'server-config.k8s.privileged',
  'server-config.k8s.allow-privilege-escalation',
  'server-config.k8s.run-as-root',
  'server-config.k8s.missing-run-as-non-root',
  'server-config.k8s.hostpath-mount',
  'server-config.k8s.host-namespace',
  'server-config.k8s.rbac-wildcard',
  'server-config.k8s.ingress-missing-tls',
  'server-config.k8s.secret-plaintext',
  'server-config.k8s.secret-missing-encryption-annotation',
];

const TLS_RULE_IDS = [
  'server-config.tls.certificate-expired',
  'server-config.tls.certificate-not-yet-valid',
  'server-config.tls.weak-signature-algorithm',
  'server-config.tls.weak-public-key',
  'server-config.tls.certificate-key-mismatch',
];

function dockerfileFact(
  overrides: Partial<ServerDockerfileFactData> = {},
): ServerDockerfileFactData {
  return {
    file: 'Dockerfile',
    line: 9,
    column: 1,
    check: 'root-user',
    instruction: 'user',
    stage: 'final',
    value: 'root',
    ...overrides,
  };
}

function composeFact(overrides: Partial<ServerComposeFactData> = {}): ServerComposeFactData {
  return {
    file: 'docker-compose.yml',
    line: 8,
    column: 5,
    service: 'web',
    check: 'privileged',
    value: 'true',
    ...overrides,
  };
}

function kubernetesFact(
  overrides: Partial<ServerKubernetesFactData> = {},
): ServerKubernetesFactData {
  return {
    file: 'k8s/deployment.yaml',
    line: 22,
    column: 9,
    documentIndex: 0,
    kind: 'Deployment',
    name: 'web',
    check: 'privileged',
    value: 'true',
    ...overrides,
  };
}

function tlsFact(overrides: Partial<ServerTlsFactData> = {}): ServerTlsFactData {
  return {
    file: 'certs/server.pem',
    line: 1,
    column: 1,
    blockIndex: 0,
    check: 'certificate-expired',
    subject: 'CN=example.com',
    issuer: 'CN=Example CA',
    validFrom: '2024-01-01T00:00:00.000Z',
    validTo: '2025-01-01T00:00:00.000Z',
    signatureAlgorithm: 'sha256WithRSAEncryption',
    publicKeyType: 'rsa',
    publicKeyBits: 2048,
    value: 'validTo=2025-01-01T00:00:00.000Z now=2026-06-15T12:00:00.000Z',
    ...overrides,
  };
}

type FactPayload =
  ServerDockerfileFactData | ServerComposeFactData | ServerKubernetesFactData | ServerTlsFactData;

interface RuleFixture {
  observationId: string;
  fact: FactPayload;
  nonMatch: { kind: FactKind; data: FactPayload };
}

const RULE_FIXTURES: RuleFixture[] = [
  {
    observationId: 'server_config_audit:obs:dockerfile-1',
    fact: dockerfileFact({ line: 9, check: 'root-user', instruction: 'user', value: 'root' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ check: 'privileged', instruction: 'run', value: '--privileged' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:dockerfile-2',
    fact: dockerfileFact({
      line: 5,
      check: 'privileged',
      instruction: 'run',
      stage: 'final',
      value: '--privileged',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ line: 9, check: 'root-user', instruction: 'user', value: 'root' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:dockerfile-3',
    fact: dockerfileFact({
      line: 1,
      check: 'latest-tag',
      instruction: 'from',
      stage: 'build',
      value: 'node:latest',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ check: 'privileged', instruction: 'run', value: '--privileged' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:dockerfile-4',
    fact: dockerfileFact({
      line: 3,
      check: 'add-remote-url',
      instruction: 'add',
      stage: 'builder',
      value: 'https://example.com/app.tar.gz',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ check: 'privileged', instruction: 'run', value: '--privileged' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:dockerfile-5',
    fact: dockerfileFact({
      line: 7,
      check: 'curl-pipe-shell',
      instruction: 'run',
      stage: 'final',
      value: 'curl -fsSL https://example.com/install.sh | sh',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ check: 'privileged', instruction: 'run', value: '--privileged' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:dockerfile-6',
    fact: dockerfileFact({
      line: 11,
      check: 'plaintext-secret',
      instruction: 'env',
      stage: 'final',
      value: null,
      keyName: 'DB_PASSWORD',
      maskedValue: 'db_p…rd',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ check: 'privileged', instruction: 'run', value: '--privileged' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:dockerfile-7',
    fact: dockerfileFact({
      line: 13,
      check: 'docker-sock',
      instruction: 'volume',
      stage: 'final',
      value: 'docker.sock',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
      data: dockerfileFact({ check: 'privileged', instruction: 'run', value: '--privileged' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-1',
    fact: composeFact({ line: 8, check: 'privileged', value: 'true' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'root-user', value: 'root' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-2',
    fact: composeFact({ line: 9, check: 'root-user', value: 'root' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-3',
    fact: composeFact({ line: 12, check: 'docker-sock', value: '/var/run/docker.sock' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-4',
    fact: composeFact({ line: 14, check: 'dangerous-capability', value: 'NET_ADMIN, SYS_ADMIN' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-5',
    fact: composeFact({ line: 16, check: 'host-network', value: 'host' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-6',
    fact: composeFact({
      line: 18,
      check: 'plaintext-secret',
      value: null,
      keyName: 'API_TOKEN',
      maskedValue: 'api_…en',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-7',
    fact: composeFact({ line: 3, check: 'latest-image', value: 'nginx:latest' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:compose-8',
    fact: composeFact({ line: 20, check: 'missing-healthcheck', value: 'missing' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
      data: composeFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-1',
    fact: kubernetesFact({ line: 22, check: 'privileged', value: 'true' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'host-namespace', value: 'hostNetwork' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-2',
    fact: kubernetesFact({ line: 25, check: 'allow-privilege-escalation', value: 'true' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-3',
    fact: kubernetesFact({ line: 27, check: 'run-as-root', value: '0' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-4',
    fact: kubernetesFact({ line: 29, check: 'missing-run-as-non-root', value: 'container web' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-5',
    fact: kubernetesFact({
      file: 'k8s/pod.yaml',
      line: 14,
      column: 7,
      kind: 'Pod',
      name: 'agent',
      check: 'hostpath-mount',
      value: '/var/run/docker.sock',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-6',
    fact: kubernetesFact({
      file: 'k8s/pod.yaml',
      line: 12,
      kind: 'Pod',
      name: 'agent',
      check: 'host-namespace',
      value: 'hostNetwork',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-7',
    fact: kubernetesFact({
      file: 'k8s/rbac.yaml',
      line: 10,
      column: 7,
      documentIndex: 1,
      kind: 'ClusterRole',
      name: 'reader',
      check: 'rbac-wildcard',
      value: 'wildcards: apiGroups, resources, verbs',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'host-namespace', value: 'hostNetwork' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-8',
    fact: kubernetesFact({
      file: 'k8s/ingress.yaml',
      line: 18,
      column: 5,
      documentIndex: 0,
      kind: 'Ingress',
      name: 'web-ingress',
      check: 'ingress-missing-tls',
      value: 'missing',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-9',
    fact: kubernetesFact({
      line: 31,
      check: 'secret-plaintext',
      value: 'env DB_PASSWORD',
      keyName: 'DB_PASSWORD',
      maskedValue: 'db_p…rd',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:kubernetes-10',
    fact: kubernetesFact({
      file: 'k8s/secret.yaml',
      line: 6,
      column: 3,
      kind: 'Secret',
      name: 'db-creds',
      check: 'secret-missing-encryption-annotation',
      value: 'missing encryption/sealed-secret annotation',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
      data: kubernetesFact({ check: 'privileged', value: 'true' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:tls-1',
    fact: tlsFact({ check: 'certificate-expired' }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_TLS,
      data: tlsFact({ check: 'weak-signature-algorithm', value: 'sha256WithRSAEncryption' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:tls-2',
    fact: tlsFact({
      line: 5,
      check: 'certificate-not-yet-valid',
      validFrom: '2027-01-01T00:00:00.000Z',
      validTo: '2028-01-01T00:00:00.000Z',
      value: 'validFrom=2027-01-01T00:00:00.000Z now=2026-06-15T12:00:00.000Z',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_TLS,
      data: tlsFact({ check: 'certificate-expired' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:tls-3',
    fact: tlsFact({
      line: 9,
      check: 'weak-signature-algorithm',
      signatureAlgorithm: 'sha1WithRSAEncryption',
      value: 'sha1WithRSAEncryption',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_TLS,
      data: tlsFact({ check: 'certificate-expired' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:tls-4',
    fact: tlsFact({
      line: 12,
      blockIndex: 1,
      check: 'weak-public-key',
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      signatureAlgorithm: null,
      publicKeyType: 'rsa',
      publicKeyBits: 1024,
      value: 'RSA 1024-bit private key',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_TLS,
      data: tlsFact({ check: 'certificate-expired' }),
    },
  },
  {
    observationId: 'server_config_audit:obs:tls-5',
    fact: tlsFact({
      line: 3,
      blockIndex: 0,
      check: 'certificate-key-mismatch',
      value: 'certificate #1 matches no private key',
    }),
    nonMatch: {
      kind: FACT_KINDS.SERVER_CONFIG_TLS,
      data: tlsFact({ check: 'certificate-expired' }),
    },
  },
];

interface CatalogRow {
  id: string;
  appliesTo: FactKind;
  checks: string[];
  severity: Severity;
  cwe: string[];
  confidence: number;
  status: 'verified' | 'unverified';
}

const CATALOG: CatalogRow[] = [
  {
    id: 'server-config.dockerfile.non-root-user',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['root-user', 'missing-user'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.85,
    status: 'verified',
  },
  {
    id: 'server-config.dockerfile.privileged',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['privileged'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.dockerfile.latest-tag',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['latest-tag'],
    severity: 'low',
    cwe: ['CWE-1395'],
    confidence: 0.85,
    status: 'verified',
  },
  {
    id: 'server-config.dockerfile.add-remote-url',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['add-remote-url'],
    severity: 'medium',
    cwe: ['CWE-494'],
    confidence: 0.85,
    status: 'verified',
  },
  {
    id: 'server-config.dockerfile.curl-pipe-shell',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['curl-pipe-shell'],
    severity: 'high',
    cwe: ['CWE-494'],
    confidence: 0.85,
    status: 'verified',
  },
  {
    id: 'server-config.dockerfile.plaintext-secret',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['plaintext-secret'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.7,
    status: 'unverified',
  },
  {
    id: 'server-config.dockerfile.docker-sock',
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    checks: ['docker-sock'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.compose.privileged',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['privileged'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.compose.root-user',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['root-user'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.compose.docker-sock',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['docker-sock'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.compose.dangerous-capability',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['dangerous-capability'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.compose.host-network',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['host-network'],
    severity: 'medium',
    cwe: ['CWE-668'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.compose.plaintext-secret',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['plaintext-secret'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.7,
    status: 'unverified',
  },
  {
    id: 'server-config.compose.latest-image',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['latest-image'],
    severity: 'low',
    cwe: ['CWE-1395'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.compose.missing-healthcheck',
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    checks: ['missing-healthcheck'],
    severity: 'low',
    cwe: ['CWE-693'],
    confidence: 0.75,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.privileged',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['privileged'],
    severity: 'critical',
    cwe: ['CWE-250'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.allow-privilege-escalation',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['allow-privilege-escalation'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.run-as-root',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['run-as-root'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.missing-run-as-non-root',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['missing-run-as-non-root'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.85,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.hostpath-mount',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['hostpath-mount'],
    severity: 'high',
    cwe: ['CWE-668'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.host-namespace',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['host-namespace'],
    severity: 'high',
    cwe: ['CWE-668'],
    confidence: 0.9,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.rbac-wildcard',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['rbac-wildcard'],
    severity: 'high',
    cwe: ['CWE-269'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.ingress-missing-tls',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['ingress-missing-tls'],
    severity: 'medium',
    cwe: ['CWE-319'],
    confidence: 0.85,
    status: 'verified',
  },
  {
    id: 'server-config.k8s.secret-plaintext',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['secret-plaintext'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.75,
    status: 'unverified',
  },
  {
    id: 'server-config.k8s.secret-missing-encryption-annotation',
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    checks: ['secret-missing-encryption-annotation'],
    severity: 'medium',
    cwe: ['CWE-311'],
    confidence: 0.75,
    status: 'unverified',
  },
  {
    id: 'server-config.tls.certificate-expired',
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    checks: ['certificate-expired'],
    severity: 'medium',
    cwe: ['CWE-295'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.tls.certificate-not-yet-valid',
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    checks: ['certificate-not-yet-valid'],
    severity: 'medium',
    cwe: ['CWE-295'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.tls.weak-signature-algorithm',
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    checks: ['weak-signature-algorithm'],
    severity: 'high',
    cwe: ['CWE-327'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.tls.weak-public-key',
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    checks: ['weak-public-key'],
    severity: 'high',
    cwe: ['CWE-326'],
    confidence: 0.95,
    status: 'verified',
  },
  {
    id: 'server-config.tls.certificate-key-mismatch',
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    checks: ['certificate-key-mismatch'],
    severity: 'high',
    cwe: ['CWE-295'],
    confidence: 0.95,
    status: 'verified',
  },
];

const EXPECTED_RULE_IDS = CATALOG.map((row) => row.id);

function toJson(value: unknown): JsonObject {
  return JSON.parse(JSON.stringify(value)) as JsonObject;
}

function normalizedData(appliesTo: FactKind, fact: FactPayload): JsonObject {
  if (appliesTo === FACT_KINDS.SERVER_CONFIG_TLS) return toJson(fact);
  const record = fact as unknown as { keyName?: string | null; maskedValue?: string | null };
  return toJson({
    ...(fact as unknown as Record<string, unknown>),
    keyName: record.keyName ?? null,
    maskedValue: record.maskedValue ?? null,
  });
}

interface RuleCase extends CatalogRow {
  observationId: string;
  fact: FactPayload;
  expectedData: JsonObject;
  nonMatch: { kind: FactKind; data: FactPayload };
}

const RULE_CASES: RuleCase[] = CATALOG.map((row, index) => {
  const fixture = RULE_FIXTURES[index];
  if (fixture === undefined) throw new Error('Missing fixture for ' + row.id);
  return {
    ...row,
    observationId: fixture.observationId,
    fact: fixture.fact,
    expectedData: normalizedData(row.appliesTo, fixture.fact),
    nonMatch: fixture.nonMatch,
  };
});

function allRules(): Rule[] {
  return [...dockerfileRules, ...composeRules, ...kubernetesRules, ...tlsRules];
}

function findRule(ruleId: string): Rule {
  const rule = allRules().find((candidate) => candidate.id === ruleId);
  if (rule === undefined) throw new Error('Missing rule ' + ruleId);
  return rule;
}

function makeObservation(observationId: string, kind: FactKind, source: string): FindingDraft {
  return {
    id: observationId,
    kind,
    title: 'Server config observation',
    data: { file: source },
    limitations: ['Test observation limitation.'],
    evidence: [
      {
        kind: 'location',
        source,
        location: { line: 1, column: 1 },
        snippet: 'placeholder = "observable"',
        note: 'Server config observation produced by the test fixture.',
        extra: { check: 'test-location' },
      },
    ],
  };
}

function observationFor(testCase: RuleCase): FindingDraft {
  return makeObservation(
    testCase.observationId,
    testCase.appliesTo,
    (testCase.fact as { file: string }).file,
  );
}

function ruleFact(kind: FactKind, observationId: string, data: unknown): RuleFact {
  return { kind, observationId, data: toJson(data === undefined ? {} : data) };
}

function run(
  facts: RuleFact[],
  observations: FindingDraft[],
  options: { selection?: string | string[]; timestamp?: string } = {},
): EvaluateRulesOutput {
  return evaluateRules({
    toolName: TOOL_NAME,
    facts,
    observations,
    timestamp: options.timestamp ?? FIXED_TIME,
    packs: [serverConfigRulePack],
    ...(options.selection === undefined ? {} : { selection: options.selection }),
  });
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

function combinedInput(): { facts: RuleFact[]; observations: FindingDraft[] } {
  return {
    facts: RULE_CASES.map((testCase) =>
      ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
    ),
    observations: RULE_CASES.map((testCase) => observationFor(testCase)),
  };
}

const REMEDIATION_HINTS: Record<string, string[]> = {
  'server-config.dockerfile.non-root-user': ['user 10001'],
  'server-config.dockerfile.privileged': ['--privileged'],
  'server-config.dockerfile.latest-tag': ['pin', 'tag', 'digest'],
  'server-config.dockerfile.add-remote-url': ['copy', 'add', 'checksum or signature'],
  'server-config.dockerfile.curl-pipe-shell': ['curl | sh', 'checksum or signature'],
  'server-config.dockerfile.plaintext-secret': ['build secrets', 'instead of env', 'buildkit'],
  'server-config.dockerfile.docker-sock': ['do not mount `docker.sock`'],
  'server-config.compose.privileged': ['`privileged: false`'],
  'server-config.compose.root-user': ['`user: "10001:10001"`'],
  'server-config.compose.docker-sock': ['do not mount `docker.sock`'],
  'server-config.compose.dangerous-capability': ['`cap_drop: [all]`'],
  'server-config.compose.host-network': ['non-host', 'ports:'],
  'server-config.compose.plaintext-secret': ['`env_file`', '`secrets`'],
  'server-config.compose.latest-image': ['pin', 'tag', 'digest'],
  'server-config.compose.missing-healthcheck': ['add a `healthcheck`'],
  'server-config.k8s.privileged': [
    '`securitycontext: { privileged: false, allowprivilegeescalation: false, runasnonroot: true, runasuser: 10001 }`',
  ],
  'server-config.k8s.allow-privilege-escalation': [
    'allowprivilegeescalation: false',
    'runasnonroot: true',
  ],
  'server-config.k8s.run-as-root': ['non-root'],
  'server-config.k8s.missing-run-as-non-root': ['runasnonroot: true', 'non-root'],
  'server-config.k8s.hostpath-mount': ['avoid `hostpath`'],
  'server-config.k8s.host-namespace': ['disable `hostnetwork`/`hostpid`/`hostipc`'],
  'server-config.k8s.rbac-wildcard': ['least-privilege rbac', 'verbs', 'resources'],
  'server-config.k8s.ingress-missing-tls': ['`spec.tls`', '`secretname`'],
  'server-config.k8s.secret-plaintext': [
    'avoid `stringdata`/env literal secrets',
    'external secret store / sealed secrets',
  ],
  'server-config.k8s.secret-missing-encryption-annotation': [
    'recognized encryption/sealed-secret annotation',
    'sealedsecrets.bitnami.com/managed',
  ],
  'server-config.tls.certificate-expired': ['renew the certificate'],
  'server-config.tls.certificate-not-yet-valid': ['issue a valid certificate'],
  'server-config.tls.weak-signature-algorithm': ['sha-256+ signatures'],
  'server-config.tls.weak-public-key': ['rsa >= 2048', 'ec >= 256', 'p-256'],
  'server-config.tls.certificate-key-mismatch': ['matching certificate and private key'],
};

function malformedDockerfileFacts(): unknown[] {
  const valid = dockerfileFact();
  return [
    null,
    [],
    {},
    {
      file: 'Dockerfile',
      line: 9,
      column: 1,
      check: 'root-user',
      instruction: 'user',
      value: 'root',
    },
    {
      file: 'Dockerfile',
      line: 9,
      column: 1,
      check: 'root-user',
      instruction: 'user',
      stage: 'final',
    },
    { ...valid, file: 42 },
    { ...valid, line: '9' },
    { ...valid, column: null },
    { ...valid, check: 42 },
    { ...valid, instruction: 5 },
    { ...valid, stage: 7 },
    { ...valid, value: 7 },
    { ...valid, keyName: 7 },
    { ...valid, maskedValue: ['x'] },
  ];
}

function malformedComposeFacts(): unknown[] {
  const valid = composeFact();
  return [
    null,
    [],
    {},
    { file: 'docker-compose.yml', line: 8, column: 5, check: 'privileged', value: 'true' },
    { file: 'docker-compose.yml', line: 8, column: 5, service: 'web', check: 'privileged' },
    { ...valid, file: 42 },
    { ...valid, line: '8' },
    { ...valid, column: null },
    { ...valid, service: 5 },
    { ...valid, check: 42 },
    { ...valid, value: 5 },
    { ...valid, keyName: 7 },
    { ...valid, maskedValue: {} },
  ];
}

function malformedKubernetesFacts(): unknown[] {
  const valid = kubernetesFact();
  return [
    null,
    [],
    {},
    { file: 'k8s/deployment.yaml', line: 22, column: 9, documentIndex: 0, check: 'privileged' },
    { ...valid, file: 42 },
    { ...valid, line: '22' },
    { ...valid, column: null },
    { ...valid, documentIndex: '0' },
    { ...valid, kind: 42 },
    { ...valid, name: 7 },
    { ...valid, check: 42 },
    { ...valid, value: 5 },
    { ...valid, keyName: 7 },
    { ...valid, maskedValue: ['x'] },
  ];
}

function malformedTlsFacts(): unknown[] {
  const valid = tlsFact();
  return [
    null,
    [],
    {},
    {
      file: 'certs/server.pem',
      line: 1,
      column: 1,
      blockIndex: 0,
      check: 'certificate-expired',
    },
    { ...valid, file: 42 },
    { ...valid, line: '1' },
    { ...valid, column: null },
    { ...valid, blockIndex: '0' },
    { ...valid, check: 42 },
    { ...valid, subject: 5 },
    { ...valid, issuer: 5 },
    { ...valid, validFrom: 5 },
    { ...valid, validTo: 5 },
    { ...valid, signatureAlgorithm: 5 },
    { ...valid, publicKeyType: 5 },
    { ...valid, publicKeyBits: '2048' },
    { ...valid, value: 5 },
  ];
}

describe('server-config rules 24-53 (dockerfile, compose, kubernetes, tls)', () => {
  describe('module ordering and metadata invariants', () => {
    it('declares exactly 30 unique rules in the specified module order', () => {
      expect(dockerfileRules.map((rule) => rule.id)).toEqual(DOCKERFILE_RULE_IDS);
      expect(composeRules.map((rule) => rule.id)).toEqual(COMPOSE_RULE_IDS);
      expect(kubernetesRules.map((rule) => rule.id)).toEqual(KUBERNETES_RULE_IDS);
      expect(tlsRules.map((rule) => rule.id)).toEqual(TLS_RULE_IDS);
      expect(EXPECTED_RULE_IDS).toEqual([
        ...DOCKERFILE_RULE_IDS,
        ...COMPOSE_RULE_IDS,
        ...KUBERNETES_RULE_IDS,
        ...TLS_RULE_IDS,
      ]);
      expect(CATALOG).toHaveLength(30);
      expect(RULE_CASES.map((testCase) => testCase.id)).toEqual(EXPECTED_RULE_IDS);
      expect(RULE_FIXTURES).toHaveLength(30);
      const ids = allRules().map((rule) => rule.id);
      expect(ids).toHaveLength(30);
      expect(new Set(ids).size).toBe(30);
      const packIds = serverConfigRulePack.rules
        .map((rule) => rule.id)
        .filter((ruleId) => EXPECTED_RULE_IDS.includes(ruleId));
      expect(packIds).toEqual(EXPECTED_RULE_IDS);
    });

    it('every rule is a complete, well-formed Rule matching the catalog table', () => {
      const factKinds: string[] = Object.values(FACT_KINDS);
      const severities: string[] = ['info', 'low', 'medium', 'high', 'critical'];
      for (const row of CATALOG) {
        const rule = findRule(row.id);
        expect(rule.id).toMatch(/^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+$/);
        expect(isNonEmptyString(rule.title)).toBe(true);
        expect(isNonEmptyString(rule.description)).toBe(true);
        expect(isNonEmptyString(rule.kind)).toBe(true);
        expect(rule.kind).toBe(rule.id);
        expect(severities).toContain(rule.severity);
        expect(Array.isArray(rule.cwe)).toBe(true);
        expect(rule.cwe.length).toBeGreaterThan(0);
        for (const cwe of rule.cwe) {
          expect(cwe).toMatch(/^CWE-[1-9][0-9]*$/);
        }
        expect(new Set(rule.cwe).size).toBe(rule.cwe.length);
        expect(Array.isArray(rule.tags)).toBe(true);
        expect(rule.tags?.length ?? 0).toBeGreaterThan(0);
        for (const tag of rule.tags ?? []) {
          expect(isNonEmptyString(tag)).toBe(true);
        }
        expect(new Set(rule.tags ?? []).size).toBe(rule.tags?.length);
        expect(typeof rule.confidence).toBe('number');
        expect(Number.isFinite(rule.confidence)).toBe(true);
        expect(rule.confidence).toBeGreaterThanOrEqual(0);
        expect(rule.confidence).toBeLessThanOrEqual(1);
        expect(factKinds).toContain(rule.appliesTo);
        expect(typeof rule.evaluate).toBe('function');
        expect(isNonEmptyString(rule.remediation.summary)).toBe(true);
        expect(Array.isArray(rule.remediation.steps)).toBe(true);
        expect(rule.remediation.steps?.length ?? 0).toBeGreaterThan(0);
        for (const step of rule.remediation.steps ?? []) {
          expect(isNonEmptyString(step)).toBe(true);
        }
        expect(Array.isArray(rule.remediation.links)).toBe(true);
        expect(rule.remediation.links?.length ?? 0).toBeGreaterThan(0);
        for (const link of rule.remediation.links ?? []) {
          expect(isNonEmptyString(link)).toBe(true);
          expect(link).toMatch(/^https:\/\//);
          expect(new URL(link).protocol).toBe('https:');
        }
        expect(new Set(rule.remediation.links ?? []).size).toBe(rule.remediation.links?.length);
        expect(
          rule.verification.status === 'verified' || rule.verification.status === 'unverified',
        ).toBe(true);
        expect(isNonEmptyString(rule.verification.method)).toBe(true);
        expect(Array.isArray(rule.limitations)).toBe(true);
        expect(rule.limitations.length).toBeGreaterThanOrEqual(2);
        for (const limitation of rule.limitations) {
          expect(isNonEmptyString(limitation)).toBe(true);
        }
        expect(new Set(rule.limitations).size).toBe(rule.limitations.length);
        expect(rule.appliesTo).toBe(row.appliesTo);
        expect(rule.severity).toBe(row.severity);
        expect(rule.cwe).toEqual(row.cwe);
        expect(rule.confidence).toBe(row.confidence);
        expect(rule.verification.status).toBe(row.status);
      }
    });

    it('uses the documented fact kinds and k8s rule id prefix', () => {
      for (const rule of dockerfileRules) {
        expect(rule.appliesTo).toBe('server-config.dockerfile');
        expect(rule.id.startsWith('server-config.dockerfile.')).toBe(true);
      }
      for (const rule of composeRules) {
        expect(rule.appliesTo).toBe('server-config.compose');
        expect(rule.id.startsWith('server-config.compose.')).toBe(true);
      }
      for (const rule of kubernetesRules) {
        expect(rule.appliesTo).toBe('server-config.kubernetes');
        expect(rule.id.startsWith('server-config.k8s.')).toBe(true);
      }
      for (const rule of tlsRules) {
        expect(rule.appliesTo).toBe('server-config.tls');
        expect(rule.id.startsWith('server-config.tls.')).toBe(true);
      }
      expect(serverConfigRulePack.id).toBe(PACK.id);
      expect(serverConfigRulePack.version).toBe(PACK.version);
    });

    it('contains the plan remediation hints in each rule steps', () => {
      expect(Object.keys(REMEDIATION_HINTS).sort()).toEqual([...EXPECTED_RULE_IDS].sort());
      for (const ruleId of EXPECTED_RULE_IDS) {
        const rule = findRule(ruleId);
        const stepsText = (rule.remediation.steps ?? []).join('\n').toLowerCase();
        const hints = REMEDIATION_HINTS[ruleId] ?? [];
        expect(hints.length).toBeGreaterThan(0);
        for (const hint of hints) {
          expect(stepsText).toContain(hint.toLowerCase());
        }
      }
    });

    it('fixtures use a matching check and a non-matching check for each rule', () => {
      for (const testCase of RULE_CASES) {
        const factCheck = (testCase.fact as { check: string }).check;
        const nonMatchCheck = (testCase.nonMatch.data as { check: string }).check;
        expect(testCase.checks).toContain(factCheck);
        expect(testCase.checks).not.toContain(nonMatchCheck);
        expect(testCase.nonMatch.kind).toBe(testCase.appliesTo);
        expect(testCase.expectedData).toBeTruthy();
        expect(testCase.observationId.startsWith(`${TOOL_NAME}:obs:`)).toBe(true);
      }
    });
  });

  describe('rule evaluation through evaluateRules', () => {
    for (const testCase of RULE_CASES) {
      it(`${testCase.id}: matching fact produces the expected conclusion`, () => {
        const observation = observationFor(testCase);
        const fact = ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact);
        const output = run([fact], [observation], { selection: testCase.id });
        const rule = findRule(testCase.id);

        expect(output.rulesEvaluated).toBe(1);
        expect(output.rulesMatched).toBe(1);
        expect(output.rulePacks).toEqual([PACK]);
        expect(output.conclusions).toHaveLength(1);

        const conclusion = output.conclusions[0]!;
        expect(conclusion.id).toBe(`${TOOL_NAME}:rule:${testCase.id}`);
        expect(conclusion.findingType).toBe('conclusion');
        expect(conclusion.kind).toBe(testCase.id);
        expect(conclusion.title).toBe(rule.title);
        expect(conclusion.summary).toBe(rule.description);
        expect(conclusion.severity).toBe(testCase.severity);
        expect(conclusion.cwe).toEqual(testCase.cwe);
        expect(conclusion.confidence).toBe(testCase.confidence);
        expect(conclusion.verification).toEqual(rule.verification);
        expect(conclusion.verification.status).toBe(testCase.status);
        expect(conclusion.remediation).toEqual(rule.remediation);
        expect(conclusion.rule).toEqual({ id: testCase.id, pack: PACK.id, version: PACK.version });
        expect(conclusion.references).toEqual([testCase.observationId]);
        expect(conclusion.limitations).toEqual(rule.limitations);
        expect(conclusion.evidence).toEqual(observation.evidence);
        expect(conclusion.evidence).not.toBe(observation.evidence);
        expect(conclusion.evidence[0]).not.toBe(observation.evidence[0]);
        expect(conclusion.evidence[0]!.kind).toBe('location');
        expect(conclusion.data).toEqual(testCase.expectedData);
      });

      it(`${testCase.id}: non-matching fact returns no conclusion`, () => {
        const observation = observationFor(testCase);
        const fact = ruleFact(
          testCase.nonMatch.kind,
          testCase.observationId,
          testCase.nonMatch.data,
        );
        const output = run([fact], [observation], { selection: testCase.id });

        expect(output.rulesEvaluated).toBe(1);
        expect(output.rulesMatched).toBe(0);
        expect(output.conclusions).toEqual([]);
      });
    }
  });

  describe('rule 24 non-root-user covers both checks', () => {
    const rule = findRule('server-config.dockerfile.non-root-user');

    it('matches the root-user check and normalizes the payload', () => {
      const fact = dockerfileFact({
        line: 9,
        check: 'root-user',
        instruction: 'user',
        stage: 'final',
        value: '0',
      });
      const observation = makeObservation(
        'server_config_audit:obs:dockerfile-root-user',
        FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
        'Dockerfile',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_DOCKERFILE, observation.id, fact)],
        [observation],
        { selection: rule.id },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.kind).toBe(rule.id);
      expect(output.conclusions[0]!.data).toEqual(
        normalizedData(FACT_KINDS.SERVER_CONFIG_DOCKERFILE, fact),
      );
    });

    it('matches the missing-user check with a null stage and default-root value', () => {
      const fact = dockerfileFact({
        line: 1,
        check: 'missing-user',
        instruction: 'from',
        stage: null,
        value: 'no USER directive (defaults to root)',
      });
      const observation = makeObservation(
        'server_config_audit:obs:dockerfile-missing-user',
        FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
        'Dockerfile',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_DOCKERFILE, observation.id, fact)],
        [observation],
        { selection: rule.id },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.data).toEqual(
        normalizedData(FACT_KINDS.SERVER_CONFIG_DOCKERFILE, fact),
      );
      expect(output.conclusions[0]!.data).toMatchObject({
        check: 'missing-user',
        instruction: 'from',
        stage: null,
        value: 'no USER directive (defaults to root)',
        keyName: null,
        maskedValue: null,
      });
    });

    it('produces one numbered conclusion per matching fact in order', () => {
      const rootFact = ruleFact(
        FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
        'server_config_audit:obs:dockerfile-root',
        dockerfileFact({ check: 'root-user', value: 'root' }),
      );
      const missingFact = ruleFact(
        FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
        'server_config_audit:obs:dockerfile-missing',
        dockerfileFact({
          line: 1,
          check: 'missing-user',
          instruction: 'from',
          stage: null,
          value: 'no USER directive (defaults to root)',
        }),
      );
      const observations = [
        makeObservation(
          'server_config_audit:obs:dockerfile-root',
          FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
          'Dockerfile',
        ),
        makeObservation(
          'server_config_audit:obs:dockerfile-missing',
          FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
          'Dockerfile',
        ),
      ];
      const output = run([rootFact, missingFact], observations, { selection: rule.id });
      expect(output.rulesMatched).toBe(2);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        `${TOOL_NAME}:rule:${rule.id}`,
        `${TOOL_NAME}:rule:${rule.id}:2`,
      ]);
      expect(output.conclusions.map((conclusion) => conclusion.references?.[0])).toEqual([
        'server_config_audit:obs:dockerfile-root',
        'server_config_audit:obs:dockerfile-missing',
      ]);
      expect(output.conclusions[0]!.data.check).toBe('root-user');
      expect(output.conclusions[1]!.data.check).toBe('missing-user');
    });
  });

  describe('tls field handling', () => {
    it('preserves all certificate fields in conclusion data', () => {
      const fact = tlsFact({
        file: 'certs/api.pem',
        line: 20,
        column: 1,
        blockIndex: 2,
        check: 'certificate-expired',
        subject: 'CN=api.example.com',
        issuer: 'CN=Example Intermediate CA',
        validFrom: '2024-02-01T00:00:00.000Z',
        validTo: '2025-02-01T00:00:00.000Z',
        signatureAlgorithm: 'sha256WithRSAEncryption',
        publicKeyType: 'rsa',
        publicKeyBits: 4096,
        value: 'validTo=2025-02-01T00:00:00.000Z now=2026-06-15T12:00:00.000Z',
      });
      const observation = makeObservation(
        'server_config_audit:obs:tls-fields',
        FACT_KINDS.SERVER_CONFIG_TLS,
        'certs/api.pem',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_TLS, observation.id, fact)],
        [observation],
        { selection: 'server-config.tls.certificate-expired' },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.data).toEqual(toJson(fact));
      expect(output.conclusions[0]!.data).toMatchObject({
        file: 'certs/api.pem',
        line: 20,
        column: 1,
        blockIndex: 2,
        check: 'certificate-expired',
        subject: 'CN=api.example.com',
        issuer: 'CN=Example Intermediate CA',
        validFrom: '2024-02-01T00:00:00.000Z',
        validTo: '2025-02-01T00:00:00.000Z',
        signatureAlgorithm: 'sha256WithRSAEncryption',
        publicKeyType: 'rsa',
        publicKeyBits: 4096,
        value: 'validTo=2025-02-01T00:00:00.000Z now=2026-06-15T12:00:00.000Z',
      });
    });

    it('keeps null certificate fields for a standalone private key fact', () => {
      const fact = tlsFact({
        line: 12,
        blockIndex: 1,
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
      const observation = makeObservation(
        'server_config_audit:obs:tls-standalone',
        FACT_KINDS.SERVER_CONFIG_TLS,
        'certs/server.pem',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_TLS, observation.id, fact)],
        [observation],
        { selection: 'server-config.tls.weak-public-key' },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.data).toEqual(toJson(fact));
      expect(output.conclusions[0]!.data).toMatchObject({
        blockIndex: 1,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        signatureAlgorithm: null,
        publicKeyType: 'rsa',
        publicKeyBits: 1024,
        value: 'RSA 1024-bit private key',
      });
    });

    it('preserves EC public key type and bits', () => {
      const fact = tlsFact({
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
      const observation = makeObservation(
        'server_config_audit:obs:tls-ec',
        FACT_KINDS.SERVER_CONFIG_TLS,
        'certs/server.pem',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_TLS, observation.id, fact)],
        [observation],
        { selection: 'server-config.tls.weak-public-key' },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.data).toEqual(toJson(fact));
      expect(output.conclusions[0]!.data).toMatchObject({
        publicKeyType: 'ec',
        publicKeyBits: 224,
      });
    });

    it('rejects wrong TLS field types and unexpected values', () => {
      const rule = findRule('server-config.tls.weak-public-key');
      const base = tlsFact({ check: 'weak-public-key' });
      const badPayloads: unknown[] = [
        { ...base, publicKeyBits: '1024' },
        { ...base, publicKeyBits: undefined },
        { ...base, publicKeyType: 42 },
        { ...base, subject: 42 },
        { ...base, issuer: ['CN=x'] },
        { ...base, validFrom: true },
        { ...base, validTo: {} },
        { ...base, signatureAlgorithm: 7 },
        { ...base, blockIndex: '0' },
        { ...base, value: 5 },
        { ...base, check: 'certificate-expired' },
      ];
      for (const data of badPayloads) {
        const fact = {
          kind: FACT_KINDS.SERVER_CONFIG_TLS,
          observationId: 'obs:tls',
          data,
        } as unknown as RuleFact;
        expect(rule.evaluate(fact, { timestamp: FIXED_TIME })).toBeNull();
      }
    });

    it('mirrors certificate-key-mismatch data with certificate fields', () => {
      const fact = tlsFact({
        blockIndex: 0,
        check: 'certificate-key-mismatch',
        value: 'certificate #1 matches no private key',
      });
      const observation = makeObservation(
        'server_config_audit:obs:tls-mismatch',
        FACT_KINDS.SERVER_CONFIG_TLS,
        'certs/server.pem',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_TLS, observation.id, fact)],
        [observation],
        { selection: 'server-config.tls.certificate-key-mismatch' },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.data).toEqual(toJson(fact));
      expect(output.conclusions[0]!.data).toMatchObject({
        blockIndex: 0,
        subject: 'CN=example.com',
        issuer: 'CN=Example CA',
        signatureAlgorithm: 'sha256WithRSAEncryption',
        publicKeyType: 'rsa',
        publicKeyBits: 2048,
        value: 'certificate #1 matches no private key',
      });
    });
  });

  describe('malformed payload and unexpected value guards', () => {
    it('returns null for malformed payloads and wrong field types', () => {
      const malformedByKind: Record<string, unknown[]> = {
        [FACT_KINDS.SERVER_CONFIG_DOCKERFILE]: malformedDockerfileFacts(),
        [FACT_KINDS.SERVER_CONFIG_COMPOSE]: malformedComposeFacts(),
        [FACT_KINDS.SERVER_CONFIG_KUBERNETES]: malformedKubernetesFacts(),
        [FACT_KINDS.SERVER_CONFIG_TLS]: malformedTlsFacts(),
      };
      for (const rule of allRules()) {
        const payloads = malformedByKind[rule.appliesTo] ?? [];
        expect(payloads.length).toBeGreaterThan(0);
        for (const data of payloads) {
          const fact = {
            kind: rule.appliesTo,
            observationId: 'server_config_audit:obs:malformed',
            data,
          } as unknown as RuleFact;
          expect(rule.evaluate(fact, { timestamp: FIXED_TIME })).toBeNull();
        }
      }
    });

    it('returns null for each rule on an unknown check value', () => {
      const validByKind: Record<string, JsonObject> = {
        [FACT_KINDS.SERVER_CONFIG_DOCKERFILE]: toJson(dockerfileFact()),
        [FACT_KINDS.SERVER_CONFIG_COMPOSE]: toJson(composeFact()),
        [FACT_KINDS.SERVER_CONFIG_KUBERNETES]: toJson(kubernetesFact()),
        [FACT_KINDS.SERVER_CONFIG_TLS]: toJson(tlsFact()),
      };
      for (const rule of allRules()) {
        const fixture = validByKind[rule.appliesTo]!;
        for (const check of ['unknown-check', 'WRONG-CHECK', '', null, 42]) {
          const fact = ruleFact(rule.appliesTo, 'server_config_audit:obs:unexpected', {
            ...fixture,
            check,
          });
          expect(rule.evaluate(fact, { timestamp: FIXED_TIME })).toBeNull();
        }
      }
    });

    it('returns null when the fact kind differs from the rule appliesTo', () => {
      const rule = findRule('server-config.dockerfile.privileged');
      const payload = dockerfileFact({
        check: 'privileged',
        instruction: 'run',
        value: '--privileged',
      });
      const fact = ruleFact(FACT_KINDS.SERVER_CONFIG_COMPOSE, 'obs:wrong-kind', payload);
      expect(rule.evaluate(fact, { timestamp: FIXED_TIME })).toBeNull();
      const observation = makeObservation(
        'server_config_audit:obs:wrong-kind',
        FACT_KINDS.SERVER_CONFIG_COMPOSE,
        'docker-compose.yml',
      );
      const output = run([fact], [observation], { selection: rule.id });
      expect(output.rulesMatched).toBe(0);
      expect(output.conclusions).toEqual([]);
    });

    it('evaluates fully malformed facts through the engine without throwing or matching', () => {
      const malformedByKind: Array<{ kind: FactKind; payloads: unknown[] }> = [
        { kind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE, payloads: malformedDockerfileFacts() },
        { kind: FACT_KINDS.SERVER_CONFIG_COMPOSE, payloads: malformedComposeFacts() },
        { kind: FACT_KINDS.SERVER_CONFIG_KUBERNETES, payloads: malformedKubernetesFacts() },
        { kind: FACT_KINDS.SERVER_CONFIG_TLS, payloads: malformedTlsFacts() },
      ];
      const facts: RuleFact[] = [];
      const observations: FindingDraft[] = [];
      let counter = 0;
      for (const entry of malformedByKind) {
        for (const payload of entry.payloads) {
          counter += 1;
          const id = `server_config_audit:obs:malformed-${counter}`;
          facts.push(ruleFact(entry.kind, id, payload));
          observations.push(makeObservation(id, entry.kind, 'config'));
        }
      }
      const output = run(facts, observations, { selection: EXPECTED_RULE_IDS });
      expect(output.conclusions).toEqual([]);
      expect(output.rulesMatched).toBe(0);
      expect(output.rulesEvaluated).toBe(30);
    });
  });

  describe('combined evaluation, selection and determinism', () => {
    it('evaluates every rule against its matching fact in declaration order', () => {
      const { facts, observations } = combinedInput();
      const output = run(facts, observations, { selection: EXPECTED_RULE_IDS });
      expect(output.rulesEvaluated).toBe(30);
      expect(output.rulesMatched).toBe(30);
      expect(output.rulePacks).toEqual([PACK]);
      expect(output.conclusions).toHaveLength(30);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual(
        EXPECTED_RULE_IDS.map((ruleId) => `${TOOL_NAME}:rule:${ruleId}`),
      );
      expect(output.conclusions.map((conclusion) => conclusion.kind)).toEqual(EXPECTED_RULE_IDS);
      expect(output.conclusions.map((conclusion) => conclusion.references?.[0])).toEqual(
        RULE_CASES.map((testCase) => testCase.observationId),
      );
      expect(output.conclusions.map((conclusion) => conclusion.data)).toEqual(
        RULE_CASES.map((testCase) => testCase.expectedData),
      );
      for (const conclusion of output.conclusions) {
        expect(conclusion.rule?.pack).toBe(PACK.id);
        expect(conclusion.rule?.version).toBe(PACK.version);
      }
    });

    it('selects the whole server-config pack explicitly for combined facts', () => {
      const { facts, observations } = combinedInput();
      const output = run(facts, observations, { selection: 'server-config' });
      expect(output.rulesMatched).toBe(30);
      expect(output.rulePacks).toEqual([PACK]);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual(
        EXPECTED_RULE_IDS,
      );
    });

    it('produces deterministic output for repeated evaluation', () => {
      const { facts, observations } = combinedInput();
      const first = run(facts, observations, { selection: EXPECTED_RULE_IDS });
      const second = run(facts, observations, { selection: EXPECTED_RULE_IDS });
      expect(JSON.stringify(second)).toBe(JSON.stringify(first));
      expect(second).toEqual(first);
    });

    it('returns conclusions in pack declaration order regardless of selection order', () => {
      const { facts, observations } = combinedInput();
      const output = run(facts, observations, {
        selection: ['server-config.tls.weak-public-key', 'server-config.dockerfile.privileged'],
      });
      expect(output.rulesEvaluated).toBe(2);
      expect(output.rulesMatched).toBe(2);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'server-config.dockerfile.privileged',
        'server-config.tls.weak-public-key',
      ]);
    });

    it("returns no conclusions and evaluates nothing for selection 'none'", () => {
      const { facts, observations } = combinedInput();
      const output = run(facts, observations, { selection: 'none' });
      expect(output).toEqual({
        conclusions: [],
        rulePacks: [],
        rulesEvaluated: 0,
        rulesMatched: 0,
      });
    });

    it('rejects an unknown rule id with INVALID_ARGUMENT from the engine', () => {
      let caught: unknown;
      try {
        run([], [], { selection: 'server-config.unknown-rule' });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WardError);
      expect((caught as WardError).code).toBe('INVALID_ARGUMENT');
    });
  });

  describe('secret masking and payload hygiene', () => {
    const RAW_LOOKALIKES = [
      'ghp_1234567890abcdef1234567890abcdef1234',
      'AKIAIOSFODNN7EXAMPLE',
      'SuperSecretPasswordValue!',
      '-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC',
    ];

    it('preserves only masked values in plaintext-secret conclusion data', () => {
      const secretCases = RULE_CASES.filter(
        (testCase) =>
          testCase.id === 'server-config.dockerfile.plaintext-secret' ||
          testCase.id === 'server-config.compose.plaintext-secret' ||
          testCase.id === 'server-config.k8s.secret-plaintext',
      );
      expect(secretCases).toHaveLength(3);
      for (const testCase of secretCases) {
        const observation = observationFor(testCase);
        const fact = ruleFact(testCase.appliesTo, testCase.observationId, {
          ...(testCase.fact as unknown as Record<string, unknown>),
          rawSecret: RAW_LOOKALIKES[2],
        });
        const output = run([fact], [observation], { selection: testCase.id });
        expect(output.rulesMatched).toBe(1);
        const conclusion = output.conclusions[0]!;
        expect(conclusion.data).toEqual(testCase.expectedData);
        expect(conclusion.data.keyName).toBe((testCase.fact as { keyName?: string }).keyName);
        expect(conclusion.data.maskedValue).toBe(
          (testCase.fact as { maskedValue?: string }).maskedValue,
        );
        expect(Object.keys(conclusion.data)).not.toContain('rawSecret');
        const serialized = JSON.stringify(output);
        expect(serialized).toContain((testCase.fact as { maskedValue?: string }).maskedValue ?? '');
        for (const raw of RAW_LOOKALIKES) {
          expect(serialized).not.toContain(raw);
        }
      }
    });

    it('never echoes extra payload fields or private key material into conclusions', () => {
      for (const testCase of RULE_CASES) {
        const observation = observationFor(testCase);
        const seeded = {
          ...(testCase.fact as unknown as Record<string, unknown>),
          rawSecret: RAW_LOOKALIKES[0],
          privateKey: RAW_LOOKALIKES[3],
        };
        const fact = ruleFact(testCase.appliesTo, testCase.observationId, seeded);
        const output = run([fact], [observation], { selection: testCase.id });
        expect(output.rulesMatched).toBe(1);
        const conclusion = output.conclusions[0]!;
        expect(conclusion.data).toEqual(testCase.expectedData);
        expect(Object.keys(conclusion.data)).not.toContain('rawSecret');
        expect(Object.keys(conclusion.data)).not.toContain('privateKey');
        const serialized = JSON.stringify(conclusion);
        expect(serialized).not.toContain(RAW_LOOKALIKES[0]!);
        expect(serialized).not.toContain('BEGIN PRIVATE KEY');
      }
    });
  });

  describe('kubernetes-specific behaviour', () => {
    it('mirrors RBAC wildcard fields under the server-config.k8s rule id', () => {
      const testCase = RULE_CASES.find(
        (candidate) => candidate.id === 'server-config.k8s.rbac-wildcard',
      )!;
      const observation = observationFor(testCase);
      const output = run(
        [ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact)],
        [observation],
        { selection: testCase.id },
      );
      expect(output.rulesMatched).toBe(1);
      expect(output.conclusions[0]!.rule?.id).toBe('server-config.k8s.rbac-wildcard');
      expect(output.conclusions[0]!.data).toEqual(testCase.expectedData);
      expect(output.conclusions[0]!.data).toMatchObject({
        documentIndex: 1,
        kind: 'ClusterRole',
        name: 'reader',
        value: 'wildcards: apiGroups, resources, verbs',
      });
    });

    it('accepts a Secret stringData fact with key names only and null secret fields', () => {
      const fact = kubernetesFact({
        file: 'k8s/secret.yaml',
        line: 7,
        column: 3,
        kind: 'Secret',
        name: 'api-creds',
        check: 'secret-plaintext',
        value: 'stringData keys: API_TOKEN, DB_PASSWORD',
      });
      const observation = makeObservation(
        'server_config_audit:obs:kubernetes-secret-stringdata',
        FACT_KINDS.SERVER_CONFIG_KUBERNETES,
        'k8s/secret.yaml',
      );
      const output = run(
        [ruleFact(FACT_KINDS.SERVER_CONFIG_KUBERNETES, observation.id, fact)],
        [observation],
        { selection: 'server-config.k8s.secret-plaintext' },
      );
      expect(output.conclusions).toHaveLength(1);
      expect(output.conclusions[0]!.data).toEqual(
        normalizedData(FACT_KINDS.SERVER_CONFIG_KUBERNETES, fact),
      );
      expect(output.conclusions[0]!.data).toMatchObject({
        kind: 'Secret',
        name: 'api-creds',
        value: 'stringData keys: API_TOKEN, DB_PASSWORD',
        keyName: null,
        maskedValue: null,
      });
    });

    it('preserves host namespace values and container labels', () => {
      const cases = [
        kubernetesFact({ check: 'host-namespace', value: 'hostPID' }),
        kubernetesFact({ check: 'missing-run-as-non-root', value: 'container #1' }),
      ];
      const ruleIds = [
        'server-config.k8s.host-namespace',
        'server-config.k8s.missing-run-as-non-root',
      ];
      for (const [index, fact] of cases.entries()) {
        const ruleId = ruleIds[index]!;
        const observation = makeObservation(
          `server_config_audit:obs:kubernetes-extra-${index}`,
          FACT_KINDS.SERVER_CONFIG_KUBERNETES,
          fact.file,
        );
        const output = run(
          [ruleFact(FACT_KINDS.SERVER_CONFIG_KUBERNETES, observation.id, fact)],
          [observation],
          { selection: ruleId },
        );
        expect(output.conclusions).toHaveLength(1);
        expect(output.conclusions[0]!.data).toEqual(
          normalizedData(FACT_KINDS.SERVER_CONFIG_KUBERNETES, fact),
        );
        expect(output.conclusions[0]!.data.value).toBe(fact.value);
      }
    });
  });
});
