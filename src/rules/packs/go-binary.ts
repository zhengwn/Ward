import type { JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../facts.js';
import type { GoBinaryBuildInfoFactData, GoBinaryModuleFactData } from '../facts.js';
import type { Rule, RuleMatch, RulePack } from '../types.js';

/**
 * Runtime shape guards for go-binary.* fact payloads. Rules are pure and must
 * return null instead of throwing when a fact payload is malformed or missing
 * fields.
 */

type FieldBag<T> = Partial<Record<keyof T, unknown>>;

function fieldBag<T>(data: JsonObject): FieldBag<T> {
  return data as unknown as FieldBag<T>;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

interface BuildInfoView {
  container: string;
  toolchain: string;
  modinfoPresent: boolean;
  hasTrimpath: boolean;
  vcsRevisionPresent: boolean;
  vcsModified: boolean | null;
}

function parseBuildInfoFact(data: JsonObject): BuildInfoView | null {
  const raw = fieldBag<GoBinaryBuildInfoFactData>(data);
  const container = stringOrNull(raw['container']);
  const toolchain = stringOrNull(raw['toolchain']);
  const modinfoPresent = booleanOrNull(raw['modinfoPresent']);
  const hasTrimpath = booleanOrNull(raw['hasTrimpath']);
  const vcsRevisionPresent = booleanOrNull(raw['vcsRevisionPresent']);
  const vcsModifiedRaw = raw['vcsModified'];
  if (container === null || container.length === 0) return null;
  if (toolchain === null || toolchain.length === 0) return null;
  if (modinfoPresent === null || hasTrimpath === null || vcsRevisionPresent === null) return null;
  if (!(vcsModifiedRaw === null || typeof vcsModifiedRaw === 'boolean')) return null;
  return {
    container,
    toolchain,
    modinfoPresent,
    hasTrimpath,
    vcsRevisionPresent,
    vcsModified: vcsModifiedRaw,
  };
}

interface ModuleView {
  role: string;
  path: string;
  version: string;
  sum: string | null;
  replaced: boolean;
  replacesPath: string | null;
  replacesVersion: string | null;
  localPath: boolean;
  truncated: boolean;
}

function parseModuleFact(data: JsonObject): ModuleView | null {
  const raw = fieldBag<GoBinaryModuleFactData>(data);
  const role = stringOrNull(raw['role']);
  const path = stringOrNull(raw['path']);
  const version = stringOrNull(raw['version']);
  const sumRaw = raw['sum'];
  const replaced = booleanOrNull(raw['replaced']);
  const replacesPathRaw = raw['replacesPath'];
  const replacesVersionRaw = raw['replacesVersion'];
  const localPath = booleanOrNull(raw['localPath']);
  const truncated = booleanOrNull(raw['truncated']);
  if (role === null || (role !== 'main' && role !== 'dependency' && role !== 'replace')) {
    return null;
  }
  if (path === null || version === null) return null;
  if (!(sumRaw === null || typeof sumRaw === 'string')) return null;
  if (replaced === null) return null;
  if (!(replacesPathRaw === null || typeof replacesPathRaw === 'string')) return null;
  if (!(replacesVersionRaw === null || typeof replacesVersionRaw === 'string')) return null;
  if (localPath === null || truncated === null) return null;
  return {
    role,
    path,
    version,
    sum: sumRaw,
    replaced,
    replacesPath: replacesPathRaw,
    replacesVersion: replacesVersionRaw,
    localPath,
    truncated,
  };
}

/** Mirrors the matched fact payload so conclusion data deep-equals observation data. */
function mirrorData(fact: { data: JsonObject }): RuleMatch {
  return { data: fact.data };
}

/** Minimum supported Go toolchain minor version for the current baseline (Go 1.22). */
export const GO_BINARY_MIN_TOOLCHAIN_MAJOR = 1;
export const GO_BINARY_MIN_TOOLCHAIN_MINOR = 22;

interface ToolchainVersion {
  major: number;
  minor: number;
}

function parseToolchainVersion(toolchain: string): ToolchainVersion | null {
  // Standard release/devel suffix forms such as go1.22.1, go1.21rc1,
  // go1.22.0-devel. `devel ...` (unknown future toolchain) and gccgo/tinygo
  // strings are not comparable and return null. Never matches prefixes.
  const match = /^go(\d+)\.(\d+)(?:[.\-+A-Za-z0-9]*)$/.exec(toolchain.trim());
  if (match === null) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor)) return null;
  return { major, minor };
}

function isToolchainOlderThanBaseline(version: ToolchainVersion): boolean {
  if (version.major < GO_BINARY_MIN_TOOLCHAIN_MAJOR) return true;
  if (version.major > GO_BINARY_MIN_TOOLCHAIN_MAJOR) return false;
  return version.minor < GO_BINARY_MIN_TOOLCHAIN_MINOR;
}

const GO_BINARY_RULES: Rule[] = [
  {
    id: 'go-binary.toolchain.old',
    title: 'Go binary was built with a toolchain older than Go 1.22',
    description:
      'The Go toolchain version recorded in the inline buildinfo is older than the current pack baseline (Go 1.22). Older toolchains miss standard-library security fixes, compiler hardening and platform support; this is a heuristic maintenance signal, not a vulnerability match.',
    kind: 'go-binary.toolchain.old',
    severity: 'low',
    cwe: ['CWE-1395'],
    tags: ['go-binary', 'build', 'supply-chain'],
    confidence: 0.6,
    appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
    evaluate(fact) {
      const view = parseBuildInfoFact(fact.data);
      if (view === null) return null;
      const version = parseToolchainVersion(view.toolchain);
      if (version === null) return null;
      if (!isToolchainOlderThanBaseline(version)) return null;
      return mirrorData(fact);
    },
    remediation: {
      summary:
        'Rebuild and release the binary with a supported Go toolchain at or above the pack baseline (Go 1.22), then re-run go_binary_audit on the rebuilt artifact.',
      steps: [
        'Upgrade the build image/toolchain to Go 1.22 or later (prefer the latest supported stable release) and rebuild the binary.',
        'Review Go security releases published after the recorded toolchain version and confirm fixes relevant to the application are included.',
        'Pin the toolchain version in CI (for example via go.mod toolchain directive and build image tags) so releases use a maintained toolchain.',
        'Re-run Ward go_binary_audit on the rebuilt binary and confirm the recorded toolchain no longer triggers this rule.',
      ],
      links: [
        'https://go.dev/doc/devel/release',
        'https://go.dev/doc/toolchain',
        'https://cwe.mitre.org/data/definitions/1395.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Parsed the inline Go buildinfo toolchain version and compared its major/minor version against the pack baseline (< Go 1.22); the baseline is a heuristic maintenance threshold and is not compared against a CVE database.',
    },
    limitations: [
      'Heuristic toolchain age check only: no CVE/vulnerability matching is performed and no claim is made that a specific vulnerability is present or exploitable.',
      'The baseline (< Go 1.22) is fixed in the go-binary pack version; backports, vendor toolchains, devel builds (for example "devel go1.23-...") and non-standard versions such as gccgo/tinygo are not classified by this rule.',
      'The recorded toolchain string can be altered by custom toolchains, linkers or binary patching; verify the build provenance before relying on the version.',
    ],
  },
  {
    id: 'go-binary.build.missing-trimpath',
    title: 'Go binary was built without -trimpath',
    description:
      'The recorded build settings do not contain -trimpath=true. Without -trimpath, absolute source paths from the build machine may be embedded in the binary and builds are less reproducible.',
    kind: 'go-binary.build.missing-trimpath',
    severity: 'low',
    cwe: ['CWE-200'],
    tags: ['go-binary', 'build', 'reproducibility'],
    confidence: 0.6,
    appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
    evaluate(fact) {
      const view = parseBuildInfoFact(fact.data);
      if (view === null) return null;
      // Without modinfo/build settings the absence of -trimpath is unknown,
      // not evidence that it was omitted.
      if (!view.modinfoPresent) return null;
      if (view.hasTrimpath) return null;
      return mirrorData(fact);
    },
    remediation: {
      summary:
        'Build release binaries with `go build -trimpath` (or `-gcflags=all=-trimpath=...`) so build-machine source paths are not embedded in the binary.',
      steps: [
        'Add `-trimpath` to the release build command or `GOFLAGS` in CI.',
        'Confirm the recorded build settings in the rebuilt binary include `-trimpath=true` using go_binary_audit.',
        'Keep build workspaces and source paths free of usernames, internal hosts or sensitive directory names as defense in depth.',
      ],
      links: [
        'https://pkg.go.dev/cmd/go#hdr-Compile_packages_and_dependencies',
        'https://go.dev/doc/build-with-trimpath',
        'https://cwe.mitre.org/data/definitions/200.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Checked the parsed go-binary.buildinfo fact for modinfoPresent=true and a -trimpath=true build setting; heuristic build-configuration signal, not proof that sensitive paths are present.',
    },
    limitations: [
      'Heuristic build-setting check only: no embedded path strings are searched and the binary is not proven to contain sensitive paths.',
      'Requires modinfo build settings in the inline buildinfo; when modinfo is absent or truncated the rule returns no match rather than guessing.',
      'Custom build systems, wrappers or linkers can omit or alter recorded settings; verify the actual release pipeline.',
    ],
  },
  {
    id: 'go-binary.vcs.modified',
    title: 'Go binary was built from a modified VCS working tree',
    description:
      'The recorded build setting vcs.modified is true, meaning the binary was built with local VCS changes not represented by the recorded revision. The binary cannot be reproduced from the recorded commit alone.',
    kind: 'go-binary.vcs.modified',
    severity: 'low',
    cwe: ['CWE-1357'],
    tags: ['go-binary', 'provenance', 'vcs'],
    confidence: 0.7,
    appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
    evaluate(fact) {
      const view = parseBuildInfoFact(fact.data);
      if (view === null) return null;
      if (view.vcsModified !== true) return null;
      return mirrorData(fact);
    },
    remediation: {
      summary:
        'Rebuild release artifacts from a clean, committed VCS revision so the recorded revision matches the shipped binary, and record the exact commit used.',
      steps: [
        'Commit or discard local changes and rebuild the binary from a clean checkout/tagged commit.',
        'Verify vcs.modified is false in the rebuilt binary with go_binary_audit.',
        'Review the build workflow to ensure release jobs fail or flag dirty working trees.',
      ],
      links: [
        'https://pkg.go.dev/cmd/go#hdr-Build_and_test_caching',
        'https://go.dev/ref/mod#vcs',
        'https://cwe.mitre.org/data/definitions/1357.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Read the recorded vcs.modified build setting from the inline Go buildinfo and matched the literal value true; depends on Go VCS stamping being enabled at build time.',
    },
    limitations: [
      'Depends on Go VCS stamping being enabled when the binary was built; if stamping was disabled or metadata was altered the setting may be absent or inaccurate.',
      'A modified working tree can be intentional for local or test builds; this rule flags provenance reproducibility risk, not malicious tampering.',
    ],
  },
  {
    id: 'go-binary.vcs.missing',
    title: 'Go binary has no recorded VCS revision',
    description:
      'The recorded build settings do not include a non-empty vcs.revision, for example because the binary was built with -buildvcs=false, from a source archive outside version control or with VCS stamping unavailable.',
    kind: 'go-binary.vcs.missing',
    severity: 'low',
    cwe: ['CWE-1357'],
    tags: ['go-binary', 'provenance', 'vcs'],
    confidence: 0.6,
    appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
    evaluate(fact) {
      const view = parseBuildInfoFact(fact.data);
      if (view === null) return null;
      // Without modinfo/build settings the absence of vcs.revision reflects
      // unavailable metadata, not a recorded build without VCS stamping.
      if (!view.modinfoPresent) return null;
      if (view.vcsRevisionPresent) return null;
      return mirrorData(fact);
    },
    remediation: {
      summary:
        'Build release binaries with VCS stamping enabled in a git checkout so vcs.revision and vcs.time bind the artifact to a specific commit; avoid -buildvcs=false for releases.',
      steps: [
        'Build release artifacts from a committed git checkout with VCS stamping enabled (do not pass -buildvcs=false).',
        'Ensure the build environment has git available and the repository metadata is present during compilation.',
        'Record the commit id/SBOM alongside the artifact and verify vcs.revision is present with go_binary_audit.',
      ],
      links: [
        'https://pkg.go.dev/cmd/go#hdr-Build_and_test_caching',
        'https://go.dev/ref/mod#vcs',
        'https://cwe.mitre.org/data/definitions/1357.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Checked the parsed go-binary.buildinfo fact for modinfoPresent=true and vcsRevisionPresent=false; heuristic provenance check over recorded build settings.',
    },
    limitations: [
      'Absent VCS metadata can be legitimate for source-archive, reproducible-hermetic or vendor builds; this rule is a provenance hint, not evidence of tampering.',
      'Does not distinguish -buildvcs=false from a non-VCS build directory, missing git binary or stripped metadata.',
      'When modinfo is absent entirely the rule returns no match because build settings are unavailable (the tool records that limitation on the observation).',
    ],
  },
  {
    id: 'go-binary.replace.local-path',
    title: 'Go module replace targets a local filesystem path',
    description:
      'A dependency module in the recorded module list is replaced (`=>`) with a local filesystem path rather than a versioned module. The binary may not be reproducible from module proxies and the local path may expose build-machine layout.',
    kind: 'go-binary.replace.local-path',
    severity: 'medium',
    cwe: ['CWE-1357'],
    tags: ['go-binary', 'supply-chain', 'replace'],
    confidence: 0.65,
    appliesTo: FACT_KINDS.GO_BINARY_MODULE,
    evaluate(fact) {
      const view = parseModuleFact(fact.data);
      if (view === null) return null;
      if (view.role !== 'replace' || !view.localPath) return null;
      return mirrorData(fact);
    },
    remediation: {
      summary:
        'Replace local-path `replace` directives with versioned remote modules (or a reproducible internal module proxy) for release builds, and review whether local paths leak build-host layout.',
      steps: [
        'Remove local-path `replace` directives from release builds or move the development override to a non-release build configuration.',
        'Publish/tag the replacement module and reference it by module path and version (optionally via a private module proxy) so the binary is reproducible.',
        'Rebuild the binary and confirm go_binary_audit reports only remote replace targets or none.',
      ],
      links: [
        'https://go.dev/ref/mod#go-mod-file-replace',
        'https://go.dev/ref/mod',
        'https://cwe.mitre.org/data/definitions/1357.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Parsed module `=>` replace records from the inline Go modinfo and matched targets that are absolute or explicitly relative filesystem paths (localPath=true); conclusion data mirrors the redacted module observation.',
    },
    limitations: [
      'Heuristic supply-chain provenance signal: local replace directives are common for local development or vendored modules and may be intentional.',
      'The replaced local path value is masked with the shared maskSecret form and bounded in output; the rule uses the recorded localPath flag and never reads the referenced path.',
      'Only local paths recorded in modinfo are detected; replacement changes made outside modinfo or after patching are not visible.',
    ],
  },
];

/** Deterministic Go binary build metadata and provenance rule pack. */
export const goBinaryRulePack: RulePack = {
  id: 'go-binary',
  version: '1.0.0',
  title: 'Go binary build metadata baseline',
  description:
    'Heuristic provenance and build-hardening rules over static inline Go buildinfo observations from go_binary_audit: old toolchain baseline (< Go 1.22), missing -trimpath, modified VCS working tree, missing VCS revision and local-path module replacements. No CVE matching or exploitability claims.',
  rules: GO_BINARY_RULES,
};
