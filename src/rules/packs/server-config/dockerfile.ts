import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerDockerfileFactData } from '../../facts.js';
import type { Rule, RuleMatch } from '../../types.js';
import { fieldBag, isRecord, numberOrNull, optionalString, stringOrNull } from './shared.js';

/**
 * Runtime guards and normalized payload views for server-config.dockerfile
 * facts. Rules are pure and must return null instead of throwing when a fact
 * payload is malformed or has the wrong field types.
 */

interface DockerfileView {
  file: string;
  line: number;
  column: number;
  check: string;
  instruction: string;
  stage: string | null;
  value: string | null;
  keyName: string | null | undefined;
  maskedValue: string | null | undefined;
}

function parseDockerfileFact(fact: { kind: string; data: JsonObject }): DockerfileView | null {
  if (fact.kind !== FACT_KINDS.SERVER_CONFIG_DOCKERFILE) return null;
  if (!isRecord(fact.data)) return null;
  const raw = fieldBag<ServerDockerfileFactData>(fact.data);
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const check = stringOrNull(raw['check']);
  const instruction = stringOrNull(raw['instruction']);
  if (file === null || line === null || column === null || check === null || instruction === null) {
    return null;
  }
  const stageRaw = raw['stage'];
  if (stageRaw !== null && typeof stageRaw !== 'string') return null;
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
    check,
    instruction,
    stage: stageRaw,
    value: valueRaw,
    keyName: keyName.value,
    maskedValue: maskedValue.value,
  };
}

function dockerfileMatch(data: DockerfileView): RuleMatch {
  const result: JsonObject = {
    file: data.file,
    line: data.line,
    column: data.column,
    check: data.check,
    instruction: data.instruction,
    stage: data.stage,
    value: data.value,
  };
  if (data.keyName !== undefined) result['keyName'] = data.keyName;
  if (data.maskedValue !== undefined) result['maskedValue'] = data.maskedValue;
  return { data: result };
}

function evaluateDockerfileChecks(
  fact: { kind: string; data: JsonObject },
  checks: readonly string[],
): RuleMatch | null {
  const data = parseDockerfileFact(fact);
  if (data === null) return null;
  if (!checks.includes(data.check)) return null;
  return dockerfileMatch(data);
}

/** Deterministic Dockerfile rules (catalog rows 24-30). */
export const dockerfileRules: Rule[] = [
  {
    id: 'server-config.dockerfile.non-root-user',
    title: 'Dockerfile final stage runs as root or omits USER',
    description:
      'The final stage of the Dockerfile either sets USER to root (or uid 0) or has no USER directive at all, so the container process runs as root by default. A root process inside the container can more easily escalate to the host and bypass runtime restrictions.',
    kind: 'server-config.dockerfile.non-root-user',
    severity: 'medium',
    cwe: ['CWE-250'],
    tags: ['server-config', 'dockerfile', 'user'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['root-user', 'missing-user']);
    },
    remediation: {
      summary:
        'Create a dedicated non-root user in the final stage and switch to it with a numeric USER directive.',
      steps: [
        'Create a dedicated unprivileged account in the final stage (for example `RUN useradd --system --uid 10001 --create-home appuser`) and switch to it with `USER 10001`.',
        'Set `USER 10001` (or `USER appuser`) before the final CMD/ENTRYPOINT so the container process does not run as root.',
        'Give that user ownership of the files and directories the process needs (for example `COPY --chown=10001:10001 . /app`).',
        'When the base image already ships a non-root user, set `USER 10001` (or that user) in the final stage explicitly so the default root user is not used.',
      ],
      links: [
        'https://docs.docker.com/build/building/best-practices/#user',
        'https://docs.docker.com/reference/dockerfile/#user',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected the final FROM stage of the Dockerfile for USER directives and reported an explicit root/0 user or a missing USER directive.',
    },
    limitations: [
      'Static Dockerfile inspection only: the effective runtime user can be overridden by `docker run --user` or orchestrator securityContext, which is not resolved.',
      'Base image contents are not inspected, so whether the named user exists or has limited privileges is not verified.',
      'Earlier build stages are not evaluated for this rule; only the final stage determines the runtime user.',
    ],
  },
  {
    id: 'server-config.dockerfile.privileged',
    title: 'Dockerfile instruction requests privileged mode',
    description:
      'A Dockerfile instruction contains `--privileged`, which grants the container all Linux capabilities and access to host devices. Privileged containers weaken isolation and can lead to host compromise.',
    kind: 'server-config.dockerfile.privileged',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'dockerfile', 'privileged'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['privileged']);
    },
    remediation: {
      summary:
        'Remove `--privileged` from Dockerfile instructions and grant only the specific capabilities or devices the container needs.',
      steps: [
        'Remove `--privileged` from the instruction and avoid `--privileged` in every RUN/ENTRYPOINT/CMD command.',
        'Grant only the required Linux capabilities with `--cap-add=<capability>` (or compose `cap_add`) instead of full privilege.',
        'Map only the specific host devices the workload needs (for example `--device /dev/...`) rather than running privileged.',
        'Prefer rootless container runtimes or user namespaces when the workload appears to need broad access.',
      ],
      links: [
        'https://docs.docker.com/reference/cli/docker/container/run/#runtime-privilege-and-linux-capabilities',
        'https://docs.docker.com/engine/security/',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Scanned Dockerfile instruction arguments for a `--privileged` flag and reported the instruction line.',
    },
    limitations: [
      'Static text inspection only: whether the flagged command executes at build time or runtime is not evaluated.',
      'Flags supplied outside the Dockerfile (docker run or orchestrator configuration) are not visible to this rule.',
      'Because the check is text-based within instruction arguments, a `--privileged` literal inside a quoted command is also reported.',
    ],
  },
  {
    id: 'server-config.dockerfile.latest-tag',
    title: 'Base image is not pinned to an immutable tag or digest',
    description:
      'A FROM instruction references an image without a tag, with the `latest` tag, or without a digest. Unpinned base images make builds non-reproducible and can silently pull changed or compromised content.',
    kind: 'server-config.dockerfile.latest-tag',
    severity: 'low',
    cwe: ['CWE-1395'],
    tags: ['server-config', 'dockerfile', 'supply-chain'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['latest-tag']);
    },
    remediation: {
      summary:
        'Pin every FROM image to an explicit version tag and, where possible, a digest so builds are reproducible and reviewed.',
      steps: [
        'Pin the base image to an explicit version tag instead of an untagged name or `latest` (for example `FROM node:20.11.1-alpine3.19 AS build`).',
        'For stronger assurance, pin the base image tag together with a digest (for example `FROM node:20.11.1-alpine3.19@sha256:<digest>`) and update it deliberately.',
        'Use a dependency update process (Renovate, Dependabot or a scheduled review) to keep pinned tags and digests current.',
        'Pin the final stage base image as well, not only the build stages.',
      ],
      links: [
        'https://docs.docker.com/build/building/best-practices/#pin-base-image-versions',
        'https://docs.docker.com/reference/dockerfile/#from',
        'https://cwe.mitre.org/data/definitions/1395.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Checked each FROM image reference for a missing tag, a `latest` tag, or a missing digest while skipping scratch and earlier stage aliases.',
    },
    limitations: [
      'Static inspection of FROM lines only: whether the tag is actually mutable on the registry is not verified.',
      'Registry or mirror policies that rewrite tags are not considered.',
      'FROM references whose tag is interpolated from a build variable are skipped and not reported by this rule.',
    ],
  },
  {
    id: 'server-config.dockerfile.add-remote-url',
    title: 'Dockerfile ADD downloads content from a remote URL',
    description:
      'An ADD instruction references a remote HTTP, HTTPS, git or SSH URL. Remote ADD fetches content at build time without integrity or signature verification, so the build can ingest tampered content.',
    kind: 'server-config.dockerfile.add-remote-url',
    severity: 'medium',
    cwe: ['CWE-494'],
    tags: ['server-config', 'dockerfile', 'supply-chain'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['add-remote-url']);
    },
    remediation: {
      summary:
        'Use COPY instead of a remote ADD and fetch artifacts in an explicit, verified build step.',
      steps: [
        'Replace the remote `ADD` with `COPY` for local build-context files, and do not use remote `ADD` to download archives.',
        'Download the artifact in an explicit build step (for example `RUN curl -fsSLo app.tar.gz <pinned-url>`) and verify a checksum or signature before extracting it.',
        'Use a multi-stage build so the verified artifact is copied into the final stage with `COPY --from=builder`.',
        'Pin the download URL to a specific version and record the expected digest in version control.',
      ],
      links: [
        'https://docs.docker.com/reference/dockerfile/#add',
        'https://docs.docker.com/build/building/best-practices/',
        'https://cwe.mitre.org/data/definitions/494.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected ADD instruction arguments for a remote URL scheme (http, https, git, ssh or git@) and reported the instruction line.',
    },
    limitations: [
      'Static inspection only: the remote resource is never fetched or inspected, so whether the URL is reachable or malicious is not verified.',
      'Checksum or signature verification performed later in the Dockerfile is not correlated with the ADD instruction.',
      'Remote URLs assembled from build arguments or variables may not be resolved by the analyzer.',
    ],
  },
  {
    id: 'server-config.dockerfile.curl-pipe-shell',
    title: 'Dockerfile pipes a downloaded script directly into a shell',
    description:
      'A RUN instruction downloads content with curl or wget and pipes it straight into sh or bash. Without integrity verification this executes whatever the remote server returns at build time.',
    kind: 'server-config.dockerfile.curl-pipe-shell',
    severity: 'high',
    cwe: ['CWE-494'],
    tags: ['server-config', 'dockerfile', 'supply-chain'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['curl-pipe-shell']);
    },
    remediation: {
      summary:
        'Download and verify the installer instead of piping it directly from curl or wget into a shell.',
      steps: [
        'Replace `curl | sh` with a download step that verifies a pinned checksum or signature before executing anything.',
        'Download the installer to a file and validate its SHA-256 digest (for example `curl -fsSLo install.sh <url> && echo "<sha256>  install.sh" | sha256sum -c -`), then run it.',
        'Prefer installing dependencies from pinned distribution packages or verified release artifacts over remote install scripts.',
        'Pin the downloaded artifact version and keep the expected digest in version control so a changed script fails the build.',
      ],
      links: [
        'https://docs.docker.com/build/building/best-practices/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Supply_Chain_Security_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/494.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Matched RUN arguments that download with curl or wget and pipe the response into sh or bash.',
    },
    limitations: [
      'Static pattern matching on RUN arguments only: the downloaded script is never fetched or executed by Ward.',
      'Obfuscated downloads (base64, variable indirection or unusual shell constructs) may not match the pattern.',
      'Whether the downloaded artifact is verified elsewhere in the same RUN is not correlated with the pipe.',
    ],
  },
  {
    id: 'server-config.dockerfile.plaintext-secret',
    title: 'Secret value is hardcoded in the Dockerfile',
    description:
      'A Dockerfile ENV, ARG or command line contains a literal value for a secret-like key (password, token, API key or private key). Dockerfile instructions and image history retain such values, so they must be treated as exposed.',
    kind: 'server-config.dockerfile.plaintext-secret',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['server-config', 'dockerfile', 'secret'],
    confidence: 0.7,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['plaintext-secret']);
    },
    remediation: {
      summary:
        'Remove the literal secret from the Dockerfile, rotate it, and use build secrets or runtime secret injection instead of ENV values.',
      steps: [
        'Remove the literal secret from `ENV`/`ARG` and rotate it immediately if it was ever a real credential.',
        'Use build secrets instead of ENV values: inject secrets at build time with BuildKit build secrets (for example `RUN --mount=type=secret,id=mysecret ...`) rather than `ENV` or `ARG` literals.',
        'Pass runtime secrets through environment variables sourced from a secret manager or orchestrator secret store, not baked into the image.',
        'Add secret scanning to CI and a `.dockerignore` covering secret-bearing files so credential values do not enter the build context.',
      ],
      links: [
        'https://docs.docker.com/build/building/secrets/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/798.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Matched sensitive keys with non-placeholder literal values and curated secret patterns in Dockerfile instructions; only the key name and masked value are recorded and the secret is never validated.',
    },
    limitations: [
      'Heuristic detection: test values, examples and public configuration values assigned to secret-like keys can be reported, and the value is masked and never validated.',
      'Static file text only: values supplied through build arguments at build time or runtime secrets are not visible in the Dockerfile.',
      'Secrets split across continuation lines or constructed at runtime may not match the detector.',
    ],
  },
  {
    id: 'server-config.dockerfile.docker-sock',
    title: 'Dockerfile references the Docker socket',
    description:
      'A Dockerfile instruction references docker.sock, the Docker daemon socket. Access to it is equivalent to root on the host and lets a container control or escape the container runtime.',
    kind: 'server-config.dockerfile.docker-sock',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'dockerfile', 'docker-socket'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
    evaluate(fact) {
      return evaluateDockerfileChecks(fact, ['docker-sock']);
    },
    remediation: {
      summary:
        'Remove the docker.sock reference from the Dockerfile and do not mount the Docker socket into build or runtime containers.',
      steps: [
        'Do not mount `docker.sock` into build or runtime containers; remove the `docker.sock` reference from the Dockerfile.',
        'For builds that need to build images, use a rootless isolated builder (for example rootless BuildKit or a dedicated build service) instead of the host Docker socket.',
        'For workloads that need container API access, expose a narrowly scoped API proxy or a dedicated service account instead of the Docker daemon socket.',
        'Audit compose files and orchestrator manifests for `/var/run/docker.sock` volume mounts as a separate change.',
      ],
      links: [
        'https://docs.docker.com/engine/security/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Scanned Dockerfile instruction arguments for a `docker.sock` reference and reported the instruction line.',
    },
    limitations: [
      'Static text inspection only: whether the Dockerfile is actually built or run with socket access is not verified.',
      'Sockets mounted at runtime through compose, orchestrator volumes or `docker run -v` outside the Dockerfile are not covered by this rule.',
      'Alternative container runtime sockets referenced under different names are not matched.',
    ],
  },
];
