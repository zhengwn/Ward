import type { Evidence, FindingDraft, JsonObject, JsonValue } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type {
  FrontendDebugConfigFactData,
  FrontendDependencyFactData,
  FrontendEnvFileFactData,
  FrontendPatternFactData,
  FrontendSecretFactData,
  FrontendSourceMapFactData,
  FrontendSriFactData,
  HtmlCspMetaFactData,
} from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import {
  redactSecretsInJsonValue,
  redactSecretsInText,
  scanSecretsInText,
} from '../shared/secrets.js';
import { boundText, lineColumnAt } from '../shared/text.js';
import { detectDebugIndicators, isEnvFileName, parseEnvKeys } from './env.js';
import { detectCspMeta, detectSriMissingIntegrity } from './html.js';
import { parsePackageJson } from './package-json.js';
import { detectUnsafePatterns } from './patterns.js';
import { MAX_SNIPPET_LENGTH, maskedSnippetAt } from './snippet.js';
import {
  boundMappingUrl,
  findSourceMappingDirectives,
  parseSourceMap,
  resolveSourceMapPath,
} from './source-map.js';
import type { SourceMapParseResult, SourceMappingDirective } from './source-map.js';
import {
  baseNameOf,
  compareStrings,
  isHtmlLikePath,
  isScriptOrStylePath,
  isSourceMapPath,
} from './util.js';

/** Tool names that drive collection. */
export type FrontendCollectionTool = 'frontend_audit' | 'frontend_secret_scan';

/** Minimal scanned text file input accepted by the collector. */
export interface ScannedTextFile {
  /** Path relative to the target root (forward slashes) or the bundle basename. */
  relativePath: string;
  content: string;
}

export interface FrontendObservationCounts {
  secrets: number;
  sourceMaps: number;
  envFiles: number;
  debugConfigs: number;
  dependencies: number;
  patterns: number;
  sri: number;
  csp: number;
}

export interface FrontendCollection {
  /** Observation finding drafts with deterministic ids (no meta). */
  observations: FindingDraft[];
  /** Typed facts for the rule engine; each fact.observationId matches an observation. */
  facts: RuleFact[];
  counts: FrontendObservationCounts;
  /** Run limitations discovered while collecting (parse errors, map failures, secret caps). */
  limitations: string[];
  /** True when secret findings hit the per-run cap or adjacent PEM headers were merged. */
  truncated: boolean;
}

interface DependencyEntry {
  data: FrontendDependencyFactData;
  snippet: string;
}

interface SourceMapObservationInput {
  fileRel: string;
  line: number;
  column: number;
  mappingUrl: string | null;
  mapRel: string | null;
  parse: SourceMapParseResult | null;
  directiveSnippet: string | null;
  bare: boolean;
}

const MAX_MAP_LABEL_LENGTH = 300;
/** Maximum secret observation findings emitted per frontend tool run. */
export const MAX_FRONTEND_SECRET_FINDINGS = 1000;
const MAX_MAP_PARSE_ERROR_LENGTH = 200;
const MAX_SRI_URL_LENGTH = 256;
const MAX_CSP_CONTENT_LENGTH = 512;
const MAX_DEPENDENCY_NAME_LENGTH = 200;
const MAX_DEPENDENCY_RANGE_LENGTH = 120;

function emptyCounts(): FrontendObservationCounts {
  return {
    secrets: 0,
    sourceMaps: 0,
    envFiles: 0,
    debugConfigs: 0,
    dependencies: 0,
    patterns: 0,
    sri: 0,
    csp: 0,
  };
}

/**
 * Collect frontend observations and typed facts from scanned text files.
 * Deterministic: files are sorted by relative path; observation ids are
 * numbered per category in discovery order. Pure and synchronous (no I/O).
 */
export function collectFrontendArtifacts(
  inputFiles: readonly ScannedTextFile[],
  toolName: FrontendCollectionTool,
): FrontendCollection {
  const files = [...inputFiles].sort((a, b) => compareStrings(a.relativePath, b.relativePath));
  const fullAudit = toolName === 'frontend_audit';
  const prefix = toolName === 'frontend_secret_scan' ? 'frontend_secret_scan' : 'frontend_audit';
  const observations: FindingDraft[] = [];
  const facts: RuleFact[] = [];
  const limitations: string[] = [];
  const counts = emptyCounts();
  let secretN = 0;
  let sourceMapN = 0;
  let envN = 0;
  let debugN = 0;
  let patternN = 0;
  let sriN = 0;
  let cspN = 0;
  let secretScanTruncated = false;
  let mergedPrivateKeyHeaders = 0;
  let secretCapReported = false;

  const byPath = new Map<string, ScannedTextFile>();
  for (const file of files) byPath.set(file.relativePath, file);

  const mapCache = new Map<string, SourceMapParseResult>();
  const mapErrorReported = new Set<string>();
  const getMap = (relPath: string, content: string): SourceMapParseResult => {
    const cached = mapCache.get(relPath);
    if (cached !== undefined) return cached;
    const parsed = parseSourceMap(content);
    mapCache.set(relPath, parsed);
    if (parsed.error !== null && !mapErrorReported.has(relPath)) {
      mapErrorReported.add(relPath);
      limitations.push(
        'Source map "' +
          relPath +
          '" could not be parsed: ' +
          parsed.error +
          '; its sourcesContent was not inspected.',
      );
    }
    return parsed;
  };

  const scanSecrets = (label: string, content: string): void => {
    const remaining = MAX_FRONTEND_SECRET_FINDINGS - counts.secrets;
    if (remaining <= 0) {
      secretScanTruncated = true;
      if (!secretCapReported) {
        secretCapReported = true;
        limitations.push(
          'Secret findings are capped at ' +
            String(MAX_FRONTEND_SECRET_FINDINGS) +
            ' per run; remaining secret matches were not emitted (output is marked truncated).',
        );
      }
      return;
    }
    const scan = scanSecretsInText(content, {
      maxMatches: remaining,
      extendedAssignments: true,
    });
    if (scan.mergedPrivateKeyHeaders > 0) {
      mergedPrivateKeyHeaders += scan.mergedPrivateKeyHeaders;
      secretScanTruncated = true;
    }
    if (scan.capped) {
      secretScanTruncated = true;
      if (!secretCapReported) {
        secretCapReported = true;
        limitations.push(
          'Secret findings are capped at ' +
            String(MAX_FRONTEND_SECRET_FINDINGS) +
            ' per run; remaining secret matches were not emitted (output is marked truncated).',
        );
      }
    }
    for (const match of scan.matches) {
      secretN += 1;
      counts.secrets += 1;
      const observationId = prefix + ':obs:secret-' + secretN;
      const position = lineColumnAt(content, match.offset);
      const snippet = maskedSnippetAt(content, match.offset, MAX_SNIPPET_LENGTH);
      const secretData = {
        patternId: match.patternId,
        category: match.category,
        label: match.label,
        file: label,
        line: position.line,
        column: position.column,
        maskedValue: match.maskedValue,
        ...(match.keyName !== undefined ? { keyName: match.keyName } : {}),
      } satisfies FrontendSecretFactData;
      const observation: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: 'frontend.secret',
        title: match.label + ' detected in ' + label,
        summary:
          'Static pattern "' +
          match.patternId +
          '" matched a masked value (' +
          match.maskedValue +
          '); the secret was not validated or used.',
        data: secretData,
        evidence: [
          {
            kind: 'location',
            source: label,
            location: { line: position.line, column: position.column },
            snippet,
            note:
              match.label +
              ' matched by static secret detector; the value is masked and was not validated.',
            extra: { patternId: match.patternId },
          },
        ],
      };
      observations.push(observation);
      facts.push({
        kind: FACT_KINDS.FRONTEND_SECRET,
        observationId,
        data: secretData,
      });
    }
  };

  const scanMapSecrets = (mapRel: string, mapContent: string): void => {
    const parsed = getMap(mapRel, mapContent);
    if (parsed.error !== null) return;
    for (const entry of parsed.contents) {
      const label = boundText(
        redactSecretsInText(mapRel + ' \u2192 ' + entry.sourceLabel, {
          extendedAssignments: true,
        }),
        MAX_MAP_LABEL_LENGTH,
      );
      scanSecrets(label, entry.content);
    }
  };

  const emitSourceMap = (input: SourceMapObservationInput): void => {
    sourceMapN += 1;
    counts.sourceMaps += 1;
    const observationId = prefix + ':obs:sourcemap-' + sourceMapN;
    const mapIsPresent = input.mapRel !== null;
    const parseError =
      input.parse !== null && input.parse.error !== null
        ? boundText(input.parse.error, MAX_MAP_PARSE_ERROR_LENGTH)
        : null;
    const sourceMapData = {
      file: input.fileRel,
      line: input.line,
      column: input.column,
      mappingUrl: input.mappingUrl,
      mapFile: input.mapRel,
      mapIsPresent,
      mapHasSourcesContent:
        input.parse !== null && input.parse.ok ? input.parse.hasSourcesContent : false,
      mapSourcesCount: input.parse !== null && input.parse.ok ? input.parse.sourcesCount : 0,
      mapParseError: parseError,
    } satisfies FrontendSourceMapFactData;

    let note: string;
    let title: string;
    if (input.bare) {
      title = 'Source map file "' + input.fileRel + '" present in target';
      note =
        'Source map file found in the scanned tree without a referencing sourceMappingURL comment; map body is not recorded.';
    } else if (mapIsPresent) {
      title = 'Source map "' + String(input.mapRel) + '" referenced from "' + input.fileRel + '"';
      note = 'sourceMappingURL directive references "' + String(input.mapRel) + '".';
    } else {
      title =
        'sourceMappingURL directive in "' + input.fileRel + '" (referenced map not in target)';
      note =
        'sourceMappingURL directive found; the referenced map file is not part of the scanned target.';
    }

    const evidence: Evidence = {
      kind: 'location',
      source: input.fileRel,
      location: { line: input.line, column: input.column },
      ...(input.bare ? {} : { snippet: input.directiveSnippet ?? '' }),
      note,
      extra: {
        mappingUrl: sourceMapData.mappingUrl,
        mapFile: sourceMapData.mapFile,
        mapIsPresent: sourceMapData.mapIsPresent,
      },
    };
    const observation: FindingDraft = {
      id: observationId,
      findingType: 'observation',
      kind: 'frontend.source-map',
      title,
      data: sourceMapData,
      evidence: [evidence],
    };
    observations.push(observation);
    facts.push({
      kind: FACT_KINDS.FRONTEND_SOURCE_MAP,
      observationId,
      data: sourceMapData,
    });
  };

  // First pass (full audit only): locate sourceMappingURL directives so bare
  // .map files referenced by a script/style are not reported twice.
  const directivesByFile = new Map<string, SourceMappingDirective[]>();
  const referencedMaps = new Set<string>();
  if (fullAudit) {
    for (const file of files) {
      const rel = file.relativePath;
      if (isSourceMapPath(rel) || !isScriptOrStylePath(rel)) continue;
      const directives = findSourceMappingDirectives(file.content);
      if (directives.length === 0) continue;
      directivesByFile.set(rel, directives);
      for (const directive of directives) {
        const candidate = resolveSourceMapPath(rel, directive.url);
        if (candidate !== null && isSourceMapPath(candidate) && byPath.has(candidate)) {
          referencedMaps.add(candidate);
        }
      }
    }
  }

  const dependencyEntries: DependencyEntry[] = [];
  const dependencyFiles = new Set<string>();

  for (const file of files) {
    const rel = file.relativePath;

    if (isSourceMapPath(rel)) {
      scanMapSecrets(rel, file.content);
      continue;
    }

    if (fullAudit) {
      const directives = directivesByFile.get(rel) ?? [];
      for (const directive of directives) {
        const candidate = resolveSourceMapPath(rel, directive.url);
        const presentMapRel =
          candidate !== null && isSourceMapPath(candidate) && byPath.has(candidate)
            ? candidate
            : null;
        let parsed: SourceMapParseResult | null = null;
        if (presentMapRel !== null) {
          const mapFile = byPath.get(presentMapRel);
          if (mapFile !== undefined) parsed = getMap(presentMapRel, mapFile.content);
        }
        const position = lineColumnAt(file.content, directive.offset);
        emitSourceMap({
          fileRel: rel,
          line: position.line,
          column: position.column,
          mappingUrl: boundMappingUrl(directive.url),
          mapRel: presentMapRel,
          parse: parsed,
          directiveSnippet: maskedSnippetAt(file.content, directive.offset, MAX_SNIPPET_LENGTH),
          bare: false,
        });
      }
    }

    scanSecrets(rel, file.content);

    if (!fullAudit) continue;

    if (isEnvFileName(rel)) {
      envN += 1;
      counts.envFiles += 1;
      const envKeySummary = parseEnvKeys(file.content);
      const envData = {
        file: rel,
        keyNames: envKeySummary.keyNames,
        keyCount: envKeySummary.keyCount,
      } satisfies FrontendEnvFileFactData;
      const snippet = boundText(
        envKeySummary.keyNames.length > 0
          ? 'keys: ' + envKeySummary.keyNames.join(', ')
          : 'no KEY=value assignments found',
        MAX_SNIPPET_LENGTH,
      );
      const observationId = prefix + ':obs:env-' + envN;
      const observation: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: 'frontend.env-file',
        title:
          'Environment file "' + rel + '" contains ' + envKeySummary.keyCount + ' assignment(s)',
        data: envData,
        evidence: [
          {
            kind: 'location',
            source: rel,
            location: { line: 1, column: 1 },
            snippet,
            note: 'Environment file assignment key names only; values are never recorded.',
            extra: { keyCount: envKeySummary.keyCount },
          },
        ],
      };
      observations.push(observation);
      facts.push({
        kind: FACT_KINDS.FRONTEND_ENV_FILE,
        observationId,
        data: envData,
      });
    }

    for (const indicatorMatch of detectDebugIndicators(file.content)) {
      debugN += 1;
      counts.debugConfigs += 1;
      const position = lineColumnAt(file.content, indicatorMatch.offset);
      const snippet = maskedSnippetAt(file.content, indicatorMatch.offset, MAX_SNIPPET_LENGTH);
      const debugData = {
        file: rel,
        line: position.line,
        column: position.column,
        indicator: indicatorMatch.indicator,
        snippet,
      } satisfies FrontendDebugConfigFactData;
      const observationId = prefix + ':obs:debug-' + debugN;
      const observation: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: 'frontend.debug-config',
        title: 'Debug configuration indicator "' + indicatorMatch.indicator + '" in "' + rel + '"',
        data: debugData,
        evidence: [
          {
            kind: 'location',
            source: rel,
            location: { line: position.line, column: position.column },
            snippet,
            note:
              'Debug configuration indicator "' +
              indicatorMatch.indicator +
              '" matched by static text heuristic.',
            extra: { indicator: indicatorMatch.indicator },
          },
        ],
      };
      observations.push(observation);
      facts.push({
        kind: FACT_KINDS.FRONTEND_DEBUG_CONFIG,
        observationId,
        data: debugData,
      });
    }

    if (baseNameOf(rel).toLowerCase() === 'package.json') {
      const parsedPackage = parsePackageJson(file.content);
      if (!parsedPackage.ok) {
        limitations.push(
          'package.json "' +
            rel +
            '" could not be parsed: ' +
            parsedPackage.error +
            '; dependencies were not inspected.',
        );
      } else {
        for (const entry of parsedPackage.entries) {
          const position = lineColumnAt(file.content, entry.offset);
          const name = boundText(
            redactSecretsInText(entry.name, { extendedAssignments: true }),
            MAX_DEPENDENCY_NAME_LENGTH,
          );
          const versionRange = boundText(
            redactSecretsInText(entry.versionRange, { extendedAssignments: true }),
            MAX_DEPENDENCY_RANGE_LENGTH,
          );
          const dependencyData = {
            file: rel,
            line: position.line,
            column: position.column,
            name,
            versionRange,
            scope: entry.scope,
          } satisfies FrontendDependencyFactData;
          dependencyEntries.push({
            data: dependencyData,
            snippet: maskedSnippetAt(file.content, entry.offset, MAX_SNIPPET_LENGTH),
          });
          dependencyFiles.add(rel);
          counts.dependencies += 1;
        }
      }
    }

    for (const patternMatch of detectUnsafePatterns(file.content)) {
      patternN += 1;
      counts.patterns += 1;
      const position = lineColumnAt(file.content, patternMatch.offset);
      const snippet = maskedSnippetAt(file.content, patternMatch.offset, MAX_SNIPPET_LENGTH);
      const patternData = {
        patternId: patternMatch.patternId,
        file: rel,
        line: position.line,
        column: position.column,
        snippet,
      } satisfies FrontendPatternFactData;
      const observationId = prefix + ':obs:pattern-' + patternN;
      const observation: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: 'frontend.pattern',
        title: 'Unsafe pattern "' + patternMatch.patternId + '" in "' + rel + '"',
        data: patternData,
        evidence: [
          {
            kind: 'location',
            source: rel,
            location: { line: position.line, column: position.column },
            snippet,
            note:
              'Static pattern check "' +
              patternMatch.patternId +
              '" matched; review the context manually.',
            extra: { patternId: patternMatch.patternId },
          },
        ],
      };
      observations.push(observation);
      facts.push({
        kind: FACT_KINDS.FRONTEND_PATTERN,
        observationId,
        data: patternData,
      });
    }

    if (isHtmlLikePath(rel)) {
      for (const sriMatch of detectSriMissingIntegrity(file.content)) {
        sriN += 1;
        counts.sri += 1;
        const position = lineColumnAt(file.content, sriMatch.offset);
        const snippet = maskedSnippetAt(file.content, sriMatch.offset, MAX_SNIPPET_LENGTH);
        const url = boundText(
          redactSecretsInText(sriMatch.url, { extendedAssignments: true }),
          MAX_SRI_URL_LENGTH,
        );
        const sriData = {
          file: rel,
          line: position.line,
          column: position.column,
          tag: sriMatch.tag,
          url,
        } satisfies FrontendSriFactData;
        const observationId = prefix + ':obs:sri-' + sriN;
        const observation: FindingDraft = {
          id: observationId,
          findingType: 'observation',
          kind: 'frontend.sri',
          title: 'External <' + sriMatch.tag + '> without integrity in "' + rel + '"',
          data: sriData,
          evidence: [
            {
              kind: 'location',
              source: rel,
              location: { line: position.line, column: position.column },
              snippet,
              note:
                'External ' +
                sriMatch.tag +
                ' URL "' +
                url +
                '" has no integrity attribute; static regex tag check.',
              extra: { tag: sriMatch.tag, url },
            },
          ],
        };
        observations.push(observation);
        facts.push({
          kind: FACT_KINDS.FRONTEND_SRI,
          observationId,
          data: sriData,
        });
      }

      cspN += 1;
      counts.csp += 1;
      const csp = detectCspMeta(file.content);
      const cspPosition =
        csp.offset !== null ? lineColumnAt(file.content, csp.offset) : { line: 1, column: 1 };
      const cspContent = csp.hasMetaCsp
        ? boundText(
            redactSecretsInText(csp.content ?? '', { extendedAssignments: true }),
            MAX_CSP_CONTENT_LENGTH,
          )
        : null;
      const cspData = {
        file: rel,
        line: cspPosition.line,
        column: cspPosition.column,
        hasMetaCsp: csp.hasMetaCsp,
        content: cspContent,
        hasUnsafeInline: csp.hasUnsafeInline,
        hasWildcard: csp.hasWildcard,
      } satisfies HtmlCspMetaFactData;
      const observationId = prefix + ':obs:csp-' + cspN;
      let cspEvidence: Evidence;
      if (csp.hasMetaCsp) {
        cspEvidence = {
          kind: 'location',
          source: rel,
          location: cspPosition,
          snippet: maskedSnippetAt(file.content, csp.offset ?? 0, MAX_SNIPPET_LENGTH),
          note: 'Content-Security-Policy meta tag found; content is bounded and static-parsed for weak directives.',
          extra: {
            hasMetaCsp: true,
            hasUnsafeInline: csp.hasUnsafeInline,
            hasWildcard: csp.hasWildcard,
          },
        };
      } else {
        const firstLineSnippet = maskedSnippetAt(file.content, 0, MAX_SNIPPET_LENGTH);
        cspEvidence = {
          kind: 'location',
          source: rel,
          location: { line: 1, column: 1 },
          ...(firstLineSnippet.length > 0 ? { snippet: firstLineSnippet } : {}),
          note: 'No <meta http-equiv="Content-Security-Policy"> tag found in this HTML-like file.',
          extra: { hasMetaCsp: false },
        };
      }
      const cspObservation: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: 'frontend.html-csp',
        title: csp.hasMetaCsp
          ? 'Content-Security-Policy meta tag observed in "' + rel + '"'
          : 'No Content-Security-Policy meta tag in "' + rel + '"',
        data: cspData,
        evidence: [cspEvidence],
      };
      observations.push(cspObservation);
      facts.push({
        kind: FACT_KINDS.FRONTEND_HTML_CSP,
        observationId,
        data: cspData,
      });
    }
  }

  if (fullAudit) {
    for (const file of files) {
      const rel = file.relativePath;
      if (!isSourceMapPath(rel)) continue;
      if (referencedMaps.has(rel)) continue;
      const parsed = getMap(rel, file.content);
      emitSourceMap({
        fileRel: rel,
        line: 1,
        column: 1,
        mappingUrl: null,
        mapRel: rel,
        parse: parsed,
        directiveSnippet: null,
        bare: true,
      });
    }

    if (dependencyEntries.length > 0) {
      const observationId = prefix + ':obs:dependencies';
      const dependencyData: JsonObject = {
        files: Array.from(dependencyFiles).sort(compareStrings),
        dependencyCount: dependencyEntries.length,
        dependencies: dependencyEntries.map((entry) => entry.data as unknown as JsonValue),
      };
      const dependencyEvidence: Evidence[] = dependencyEntries.map((entry) => ({
        kind: 'json',
        source: entry.data.file,
        location: { line: entry.data.line, column: entry.data.column },
        snippet: entry.snippet,
        note:
          'Declared ' +
          entry.data.scope +
          ' dependency "' +
          entry.data.name +
          '" with range "' +
          entry.data.versionRange +
          '".',
        extra: {
          keyPath: entry.data.scope + '.' + entry.data.name,
          name: entry.data.name,
          versionRange: entry.data.versionRange,
          scope: entry.data.scope,
        },
      }));
      const dependencyObservation: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: 'frontend.dependency',
        title:
          dependencyEntries.length +
          ' declared package.json dependency entr' +
          (dependencyEntries.length === 1 ? 'y' : 'ies'),
        data: dependencyData,
        evidence: dependencyEvidence,
      };
      observations.push(dependencyObservation);
      for (const entry of dependencyEntries) {
        facts.push({
          kind: FACT_KINDS.FRONTEND_DEPENDENCY,
          observationId,
          data: entry.data as unknown as JsonObject,
        });
      }
    }
  }

  if (mergedPrivateKeyHeaders > 0) {
    limitations.push(
      'Merged ' +
        String(mergedPrivateKeyHeaders) +
        ' adjacent unterminated private-key header(s) into a single finding during secret scanning; repeated unclosed PEM headers are reported once and output is marked truncated.',
    );
  }

  const redactionOptions = {
    extendedAssignments: true,
    preserveKeys: ['id', 'observationId', 'references'],
  } as const;
  return {
    observations: redactSecretsInJsonValue(observations, redactionOptions),
    facts: redactSecretsInJsonValue(facts, redactionOptions),
    counts,
    limitations: redactSecretsInJsonValue(limitations, redactionOptions),
    truncated: secretScanTruncated,
  };
}
