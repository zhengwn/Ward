import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerKubernetesFactData } from '../../facts.js';
import type { Rule, RuleMatch } from '../../types.js';
import { fieldBag, isRecord, numberOrNull, optionalString, stringOrNull } from './shared.js';

/**
 * Runtime guards and normalized payload views for server-config.kubernetes
 * facts. Rules are pure and must return null instead of throwing when a fact
 * payload is malformed or has the wrong field types.
 */

interface KubernetesView {
  file: string;
  line: number;
  column: number;
  documentIndex: number;
  kind: string;
  name: string | null;
  check: string;
  value: string | null;
  keyName: string | null | undefined;
  maskedValue: string | null | undefined;
}

function parseKubernetesFact(fact: { kind: string; data: JsonObject }): KubernetesView | null {
  if (fact.kind !== FACT_KINDS.SERVER_CONFIG_KUBERNETES) return null;
  if (!isRecord(fact.data)) return null;
  const raw = fieldBag<ServerKubernetesFactData>(fact.data);
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const documentIndex = numberOrNull(raw['documentIndex']);
  const kind = stringOrNull(raw['kind']);
  const check = stringOrNull(raw['check']);
  if (
    file === null ||
    line === null ||
    column === null ||
    documentIndex === null ||
    kind === null ||
    check === null
  ) {
    return null;
  }
  const nameRaw = raw['name'];
  if (nameRaw !== null && typeof nameRaw !== 'string') return null;
  const valueRaw = raw['value'];
  if (valueRaw !== null && typeof valueRaw !== 'string') return null;
  const keyName = optionalString(raw as Record<string, unknown>, 'keyName');
  if (!keyName.ok) return null;
  const maskedValue = optionalString(raw as Record<string, unknown>, 'maskedValue');
  if (!maskedValue.ok) return null;
  return {
    file,
    line,
    column,
    documentIndex,
    kind,
    name: nameRaw,
    check,
    value: valueRaw,
    keyName: keyName.value,
    maskedValue: maskedValue.value,
  };
}

function kubernetesMatch(data: KubernetesView): RuleMatch {
  const result: JsonObject = {
    file: data.file,
    line: data.line,
    column: data.column,
    documentIndex: data.documentIndex,
    kind: data.kind,
    name: data.name,
    check: data.check,
    value: data.value,
  };
  if (data.keyName !== undefined) result['keyName'] = data.keyName;
  if (data.maskedValue !== undefined) result['maskedValue'] = data.maskedValue;
  return { data: result };
}

function evaluateKubernetesCheck(
  fact: { kind: string; data: JsonObject },
  check: string,
): RuleMatch | null {
  const data = parseKubernetesFact(fact);
  if (data === null) return null;
  if (data.check !== check) return null;
  return kubernetesMatch(data);
}

/** Deterministic Kubernetes manifest rules (catalog rows 39-48). */
export const kubernetesRules: Rule[] = [
  {
    id: 'server-config.k8s.privileged',
    title: 'Kubernetes workload or container runs privileged',
    description:
      'A pod or container securityContext sets privileged: true, granting all Linux capabilities and host device access. A privileged container can escape container isolation and compromise the node.',
    kind: 'server-config.k8s.privileged',
    severity: 'critical',
    cwe: ['CWE-250'],
    tags: ['server-config', 'kubernetes', 'privileged'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'privileged');
    },
    remediation: {
      summary: 'Set privileged: false and run containers with a restricted securityContext.',
      steps: [
        'Set the container securityContext to `securityContext: { privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true, runAsUser: 10001 }`.',
        'Remove `privileged: true` from the pod or container spec and add only the specific capabilities required under `capabilities.add`.',
        'Enforce the restricted Pod Security Standards on the namespace so privileged pods are rejected.',
        'Use a dedicated device plugin or CSI driver instead of privileged containers for host device access.',
      ],
      links: [
        'https://kubernetes.io/docs/tasks/configure-pod-container/security-context/',
        'https://kubernetes.io/docs/concepts/security/pod-security-standards/',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected pod and container securityContext mappings in the manifest for privileged: true.',
    },
    limitations: [
      'Static manifest inspection only: admission controllers, policy engines and defaulting applied by the cluster are not resolved.',
      'Whether a pod actually schedules onto a node that enforces Pod Security Standards is not verified.',
      'Effective securityContext after inheritance from pod to container is evaluated from the manifest as written.',
    ],
  },
  {
    id: 'server-config.k8s.allow-privilege-escalation',
    title: 'Kubernetes container allows privilege escalation',
    description:
      'A pod or container securityContext sets allowPrivilegeEscalation: true, allowing processes to gain more privileges than their parent (for example through setuid binaries or capabilities).',
    kind: 'server-config.k8s.allow-privilege-escalation',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'kubernetes', 'security-context'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'allow-privilege-escalation');
    },
    remediation: {
      summary: 'Disable privilege escalation in the container securityContext.',
      steps: [
        'Set `allowPrivilegeEscalation: false` in the container securityContext (and keep it false at pod level).',
        'Combine it with `runAsNonRoot: true`, `capabilities: { drop: [ALL] }` and `seccompProfile: { type: RuntimeDefault }`.',
        'Enforce the restricted Pod Security Standards on the namespace so escalating containers are rejected.',
        'Audit images for setuid/setgid binaries that depend on privilege escalation.',
      ],
      links: [
        'https://kubernetes.io/docs/tasks/configure-pod-container/security-context/',
        'https://kubernetes.io/docs/concepts/security/pod-security-standards/',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected pod and container securityContext mappings in the manifest for allowPrivilegeEscalation: true.',
    },
    limitations: [
      'Static manifest inspection only: cluster admission policies and defaulting are not resolved.',
      'The rule reports an explicit true value; an omitted setting is governed by runtime defaults and separate policy checks.',
      'setuid binaries inside container images are not inspected.',
    ],
  },
  {
    id: 'server-config.k8s.run-as-root',
    title: 'Kubernetes workload or container runs as uid 0 (root)',
    description:
      'A pod or container securityContext sets runAsUser: 0, so the process runs as root inside the container and has broader access to the container filesystem and kernel interfaces.',
    kind: 'server-config.k8s.run-as-root',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'kubernetes', 'user'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'run-as-root');
    },
    remediation: {
      summary: 'Run the workload as a non-root uid instead of 0.',
      steps: [
        'Set `runAsNonRoot: true` and a non-root `runAsUser` (for example `runAsUser: 10001`) in the pod and container securityContext.',
        'Remove `runAsUser: 0` overrides from both pod and container specs.',
        'Ensure the image works with a non-root uid and that mounted volumes are writable by that uid.',
        'Enforce the restricted Pod Security Standards on the namespace to block root workloads.',
      ],
      links: [
        'https://kubernetes.io/docs/tasks/configure-pod-container/security-context/',
        'https://kubernetes.io/docs/concepts/security/pod-security-standards/',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected pod and container securityContext mappings for runAsUser set to 0, and reported each occurrence.',
    },
    limitations: [
      'Static manifest inspection only: admission policies and image USER defaults are not resolved.',
      'A container overriding a pod-level root user with a non-root uid is evaluated at each occurrence and may require manual review.',
      'Runtime user overrides applied outside the manifest are not visible.',
    ],
  },
  {
    id: 'server-config.k8s.missing-run-as-non-root',
    title: 'Kubernetes container does not enforce runAsNonRoot',
    description:
      'A container has no effective runAsNonRoot: true setting in its container or pod securityContext, so the image default user applies and may be root.',
    kind: 'server-config.k8s.missing-run-as-non-root',
    severity: 'medium',
    cwe: ['CWE-250'],
    tags: ['server-config', 'kubernetes', 'user'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'missing-run-as-non-root');
    },
    remediation: {
      summary: 'Require containers to run as non-root with runAsNonRoot and a non-root uid.',
      steps: [
        'Set `runAsNonRoot: true` in the container securityContext, or at pod level while leaving container overrides unset.',
        'Set an explicit non-root `runAsUser` such as `runAsUser: 10001` and ensure the image does not require root to start.',
        'Add `securityContext: { privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true, runAsUser: 10001 }` to every container including init and ephemeral containers.',
        'Enforce the restricted Pod Security Standards on the namespace so pods without runAsNonRoot are rejected.',
      ],
      links: [
        'https://kubernetes.io/docs/tasks/configure-pod-container/security-context/',
        'https://kubernetes.io/docs/concepts/security/pod-security-standards/',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Computed the effective runAsNonRoot setting from container and pod securityContext entries and reported containers without an effective true value.',
    },
    limitations: [
      'Static manifest inspection only: the container image USER instruction and cluster admission defaults are not resolved.',
      'A container whose image already runs as non-root is still reported when runAsNonRoot is not enforced in the manifest.',
      'Ephemeral containers created at runtime are not present in the manifest and not evaluated.',
    ],
  },
  {
    id: 'server-config.k8s.hostpath-mount',
    title: 'Kubernetes pod mounts a hostPath volume',
    description:
      'A pod spec defines a hostPath volume, exposing a directory or file from the node filesystem. A compromised pod can read or modify host data and escalate to node compromise.',
    kind: 'server-config.k8s.hostpath-mount',
    severity: 'high',
    cwe: ['CWE-668'],
    tags: ['server-config', 'kubernetes', 'volume'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'hostpath-mount');
    },
    remediation: {
      summary: 'Remove the hostPath volume and use a Kubernetes-managed storage volume instead.',
      steps: [
        'Avoid `hostPath`: remove the `hostPath` volume and use a PersistentVolumeClaim, ConfigMap, Secret, emptyDir or projected volume instead.',
        'Never mount sensitive host paths such as `/`, `/etc`, `/var/run/docker.sock` or `/var/lib/kubelet`; avoid writable hostPath mounts unless strictly required.',
        'If node-local storage is genuinely needed, use a CSI-backed local volume with restricted paths and `readOnly: true`.',
        'Enforce Pod Security Standards (baseline and restricted) to restrict hostPath usage.',
      ],
      links: [
        'https://kubernetes.io/docs/concepts/storage/volumes/#hostpath',
        'https://kubernetes.io/docs/concepts/security/pod-security-standards/',
        'https://cwe.mitre.org/data/definitions/668.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected pod volume definitions for a hostPath mapping and reported the host path value.',
    },
    limitations: [
      'Static manifest inspection only: admission policies and StorageClass/volume driver behavior are not resolved.',
      'The rule reports hostPath presence without evaluating the full risk of the mounted path or its readOnly setting.',
      'Volumes injected by admission controllers or operators are not present in the manifest and not evaluated.',
    ],
  },
  {
    id: 'server-config.k8s.host-namespace',
    title: 'Kubernetes pod shares a host namespace',
    description:
      'A pod spec sets hostNetwork, hostPID or hostIPC to true, sharing the node namespace and allowing the pod to see or affect host processes, network interfaces or IPC resources.',
    kind: 'server-config.k8s.host-namespace',
    severity: 'high',
    cwe: ['CWE-668'],
    tags: ['server-config', 'kubernetes', 'namespace'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'host-namespace');
    },
    remediation: {
      summary: 'Disable host namespace sharing on the pod spec.',
      steps: [
        'Disable `hostNetwork`/`hostPID`/`hostIPC` by setting them to false (or removing them, since they default to false).',
        'Expose services through Kubernetes Service, Ingress or NetworkPolicy resources instead of host ports.',
        'If host-level networking or process access is unavoidable, isolate the pod on dedicated tainted nodes with a least-privilege service account and document the justification.',
        'Enforce Pod Security Standards (baseline) to block host namespaces.',
      ],
      links: [
        'https://kubernetes.io/docs/concepts/security/pod-security-standards/',
        'https://kubernetes.io/docs/concepts/services-networking/network-policies/',
        'https://cwe.mitre.org/data/definitions/668.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected pod specs for hostNetwork, hostPID and hostIPC set to true and reported each host namespace key.',
    },
    limitations: [
      'Static manifest inspection only: admission policies and node-level network configuration are not resolved.',
      'The rule reports each host namespace flag separately as written in the manifest.',
      'Service mesh or CNI sandboxing applied at runtime is not considered.',
    ],
  },
  {
    id: 'server-config.k8s.rbac-wildcard',
    title: 'RBAC role grants wildcard permissions',
    description:
      'A Role or ClusterRole rule uses a wildcard `*` in apiGroups, resources, verbs or nonResourceURLs. Wildcard rules typically grant far more access than intended and are a common path to cluster-admin equivalent privileges.',
    kind: 'server-config.k8s.rbac-wildcard',
    severity: 'high',
    cwe: ['CWE-269'],
    tags: ['server-config', 'kubernetes', 'rbac'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'rbac-wildcard');
    },
    remediation: {
      summary: 'Replace wildcard RBAC rules with explicit least-privilege verbs and resources.',
      steps: [
        'Replace wildcard `*` entries with least-privilege RBAC explicit `verbs` and `resources` (for example `apiGroups: [""]`, `resources: ["pods"]`, `verbs: ["get", "list"]`).',
        'Separate read and write permissions into distinct Roles and bind them only to service accounts that need them.',
        'Prefer namespaced Role/RoleBinding over ClusterRole/ClusterRoleBinding where cluster-wide access is unnecessary.',
        'Review existing ClusterRoleBindings to cluster-admin and remove unnecessary bindings.',
      ],
      links: [
        'https://kubernetes.io/docs/reference/access-authn-authz/rbac/',
        'https://kubernetes.io/docs/concepts/security/rbac-good-practices/',
        'https://cwe.mitre.org/data/definitions/269.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected Role and ClusterRole rule entries for a `*` scalar in apiGroups, resources, verbs or nonResourceURLs and reported the matched fields.',
    },
    limitations: [
      'Static manifest inspection only: aggregation rules, RoleBindings and effective permission resolution across the cluster are not evaluated.',
      'Wildcard entries in custom resources or CRD-specific fields outside the checked arrays are not reported.',
      'A wildcard in a test or disabled role still matches; whether the role is bound is a separate review step.',
    ],
  },
  {
    id: 'server-config.k8s.ingress-missing-tls',
    title: 'Kubernetes Ingress does not configure TLS',
    description:
      'An Ingress manifest has no `spec.tls` section (or it is empty), so traffic routed by this Ingress may be served over plain HTTP.',
    kind: 'server-config.k8s.ingress-missing-tls',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['server-config', 'kubernetes', 'ingress', 'tls'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'ingress-missing-tls');
    },
    remediation: {
      summary:
        'Configure TLS on the Ingress with a certificate Secret and redirect HTTP traffic to HTTPS.',
      steps: [
        'Add `spec.tls` with a `secretName` holding the certificate and key, for example a `spec.tls` entry with `hosts: ["app.example.com"]` and `secretName: app-tls`.',
        'Ensure the referenced TLS Secret exists in the same namespace and is loaded by the ingress controller.',
        'Redirect HTTP traffic to HTTPS (for example with an ingress annotation or a dedicated redirect Ingress).',
        'Use cert-manager or your certificate management process to issue and renew the certificate.',
      ],
      links: [
        'https://kubernetes.io/docs/concepts/services-networking/ingress/#tls',
        'https://cert-manager.io/docs/',
        'https://cwe.mitre.org/data/definitions/319.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected the Ingress manifest for a non-empty spec.tls list and reported a missing or empty TLS section.',
    },
    limitations: [
      'Static manifest inspection only: ingress controller default certificates and annotation-based TLS configuration are not evaluated.',
      'The referenced TLS Secret contents and certificate validity are not inspected by this rule.',
      'Whether HTTP is actually redirected to HTTPS depends on controller configuration outside the manifest.',
    ],
  },
  {
    id: 'server-config.k8s.secret-plaintext',
    title: 'Secret value is stored as a literal in a Kubernetes manifest',
    description:
      'A Kubernetes Secret uses stringData with literal values or a container env entry contains a literal secret-like value. Plain manifest secrets and committed env values are visible to anyone with repository access.',
    kind: 'server-config.k8s.secret-plaintext',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['server-config', 'kubernetes', 'secret'],
    confidence: 0.75,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'secret-plaintext');
    },
    remediation: {
      summary:
        'Remove literal secrets from the manifest, rotate them, and deliver secrets from an external secret store or sealed secrets.',
      steps: [
        'Avoid `stringData`/env literal secrets: remove literal secret values from `stringData` and env `value` fields, and rotate any credential that was committed.',
        'Use an external secret store (for example External Secrets Operator or Vault) or sealed secrets (for example Sealed Secrets) as part of the external secret store / sealed secrets workflow.',
        'Reference existing Kubernetes Secrets via `envFrom` or `valueFrom.secretKeyRef` instead of inline literal values, and keep Secret manifests out of version control.',
        'Add secret scanning to CI to catch committed Secret manifests and literal env values.',
      ],
      links: [
        'https://kubernetes.io/docs/concepts/security/secrets-good-practices/',
        'https://kubernetes.io/docs/concepts/configuration/secret/',
        'https://external-secrets.io/',
        'https://sealed-secrets.netlify.app/',
        'https://cwe.mitre.org/data/definitions/798.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Reported Secret stringData key names (never values) and matched sensitive env names with literal values; only key names and masked values are recorded and secrets are never validated.',
    },
    limitations: [
      'Heuristic detection: test data, examples and public configuration values can be reported, and secret values are masked and never validated.',
      'Static manifest inspection only: Base64-encoded `data` values without stringData, Secret contents created outside the manifest, and mounted secret volumes are not decoded or evaluated by this rule.',
      'Whether etcd or the cluster encrypts Secrets at rest is not visible from the manifest.',
    ],
  },
  {
    id: 'server-config.k8s.secret-missing-encryption-annotation',
    title: 'Kubernetes Secret lacks an encryption or sealed-secret annotation',
    description:
      'A Kubernetes Secret manifest has no recognized encryption, sealed-secret or external-secret annotation. Without such a marker the file may contain plain values that are unencrypted in the repository.',
    kind: 'server-config.k8s.secret-missing-encryption-annotation',
    severity: 'medium',
    cwe: ['CWE-311'],
    tags: ['server-config', 'kubernetes', 'secret', 'encryption'],
    confidence: 0.75,
    appliesTo: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    evaluate(fact) {
      return evaluateKubernetesCheck(fact, 'secret-missing-encryption-annotation');
    },
    remediation: {
      summary:
        'Encrypt or externally manage secret material and add a recognized encryption/sealed-secret annotation to the manifest.',
      steps: [
        'Do not commit plain `stringData`/`data` Secret manifests; generate them from a secret manager or encrypt them with Sealed Secrets or SOPS.',
        'Add a recognized encryption/sealed-secret annotation so the manifest records its encryption or provenance, for example `sealedsecrets.bitnami.com/managed: "true"` or `encryption.ward/enabled: "true"` depending on your tooling.',
        'Prefer External Secrets Operator or Vault Agent injection annotations (`external-secrets.io/managed: "true"`, `vault.hashicorp.com/agent-inject: "true"`) instead of storing secret material in Git.',
        'Enable Kubernetes encryption at rest for Secrets in etcd and restrict Secret read access with RBAC.',
      ],
      links: [
        'https://kubernetes.io/docs/concepts/security/encryption-at-rest/',
        'https://sealed-secrets.netlify.app/',
        'https://external-secrets.io/',
        'https://cwe.mitre.org/data/definitions/311.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Checked Secret manifest metadata.annotations keys against a fixed allow-list of encryption, sealed-secret and external-secret annotations and reported a missing marker.',
    },
    limitations: [
      'Heuristic annotation check: an annotation is only a marker, so its presence does not prove the secret material is actually encrypted or externally managed.',
      'Static manifest inspection only: etcd encryption at rest and cluster-level secret stores are not verified.',
      'Custom annotations outside the fixed allow-list are not recognized and are reported as missing.',
    ],
  },
];
