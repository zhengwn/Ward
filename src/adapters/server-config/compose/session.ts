import { redactAndBoundText, redactLabel } from '../common.js';
import { parseEnvFile } from '../env-file.js';
import type { EnvFileParseResult } from '../env-file.js';
import {
  MAX_COMPOSE_EXTENDS_DEPTH,
  MAX_COMPOSE_REFERENCED_FILE_BYTES,
  MAX_COMPOSE_REFERENCED_FILES,
  MAX_COMPOSE_REFERENCED_TOTAL_BYTES,
} from '../references.js';
import type {
  ReferenceReadFailure,
  ReferenceReadSuccess,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigReferenceLoader,
} from '../types.js';
import { analyzeService } from './checks.js';
import type { EnvironmentContext, EnvFileSpec, ResolvedEnvFile } from './environment.js';
import { makeComposeFinding } from './evidence.js';
import type { EmitFinding } from './evidence.js';
import { extractServiceModel, mergeServiceModels, readExtendsSpec } from './model.js';
import type { ServiceModel } from './model.js';
import { YamlBudgetError, analysisFailure } from '../yaml/ast.js';
import type { MapEntry } from '../yaml/ast.js';
import { convertServiceMap, parseSource } from './yaml.js';
import type { SourceInfo, SourceText } from './yaml.js';

function describeReferenceFailure(failure: ReferenceReadFailure, fromSource: SourceText): string {
  const safeLabel =
    failure.label.trim().length > 0 ? redactAndBoundText(failure.label, 120) : '(empty)';
  const fromLabel = fromSource.fileLabel;
  const prefix = 'Compose reference "' + safeLabel + '" in ' + fromLabel;
  switch (failure.reason) {
    case 'unsupported_path':
      return (
        prefix +
        ' was skipped: only static relative file paths inside the target root are resolved.'
      );
    case 'absolute_path':
      return prefix + ' was skipped: absolute paths are not allowed.';
    case 'outside_root':
      return (
        prefix +
        ' was skipped: the path resolves outside the target root (including symbolic links).'
      );
    case 'missing':
      return prefix + ' was skipped: file not found (or broken symbolic link).';
    case 'not_file':
      return prefix + ' was skipped: not a regular file.';
    case 'unreadable':
      return prefix + ' was skipped: file could not be read.';
    case 'binary':
      return prefix + ' was skipped: binary file (NUL byte in the first 8192 bytes).';
    case 'too_large':
      return (
        prefix +
        ' was skipped: larger than MAX_COMPOSE_REFERENCED_FILE_BYTES=' +
        String(MAX_COMPOSE_REFERENCED_FILE_BYTES) +
        ' bytes.'
      );
    case 'file_cap':
      return (
        'Referenced-file limit (' +
        String(MAX_COMPOSE_REFERENCED_FILES) +
        ') reached; remaining compose references were skipped.'
      );
    case 'byte_cap':
      return (
        'Referenced-file byte limit (' +
        String(MAX_COMPOSE_REFERENCED_TOTAL_BYTES) +
        ') reached; remaining compose references were skipped.'
      );
  }
}

// Keep reference caches, diagnostics and traversal state scoped to one input file.
export class ComposeSession implements EnvironmentContext {
  private readonly limitations = new Set<string>();
  private parseErrors = 0;
  private truncated = false;
  private noLoaderReported = false;
  private readonly sourceCache = new Map<string, SourceInfo | null>();
  private readonly rawModelCache = new Map<string, ServiceModel | null>();
  private readonly badSources = new Set<string>();
  private readonly envFileCache = new Map<string, EnvFileParseResult>();

  constructor(
    private readonly mainSource: SourceInfo,
    private readonly loader: ServerConfigReferenceLoader | undefined,
  ) {
    this.sourceCache.set(mainSource.relativePath, mainSource);
  }

  addLimitation(text: string): void {
    if (text.trim().length === 0) return;
    this.limitations.add(redactAndBoundText(text, 300));
  }

  private addTruncatedLimitation(text: string): void {
    this.truncated = true;
    this.addLimitation(text);
  }

  private readReference(
    source: SourceText,
    path: string,
    required = true,
  ): ReferenceReadSuccess | null {
    if (this.loader === undefined) {
      if (this.noLoaderReported) return null;
      this.noLoaderReported = true;
      this.addLimitation(
        'Compose env_file/extends references could not be resolved because no target-root reference loader was provided; those references were skipped.',
      );
      return null;
    }
    const result = this.loader.read(source.relativePath, path);
    if (result.ok) return result;
    // Optional env_file entries suppress only a missing file.
    if (!required && result.reason === 'missing') return null;
    if (result.truncated) this.truncated = true;
    this.addLimitation(describeReferenceFailure(result, source));
    return null;
  }

  private sourceKey(source: SourceInfo, serviceName: string): string {
    return source.relativePath + '\u0000' + serviceName;
  }

  private findServiceEntry(source: SourceInfo, name: string): MapEntry | undefined {
    return source.serviceEntries.find((entry) => entry.key === name);
  }

  private getRawModel(source: SourceInfo, serviceName: string): ServiceModel | null {
    const key = this.sourceKey(source, serviceName);
    if (this.rawModelCache.has(key)) return this.rawModelCache.get(key) ?? null;
    const entry = this.findServiceEntry(source, serviceName);
    if (entry === undefined) {
      this.rawModelCache.set(key, null);
      return null;
    }
    let model: ServiceModel | null = null;
    try {
      const service = convertServiceMap(source, entry);
      if (service !== null) {
        model = extractServiceModel(service.map, serviceName, service.keyOrigin);
      }
    } catch (error) {
      // A referenced document can fail independently of the main document.
      if (!(error instanceof YamlBudgetError) || source === this.mainSource) throw error;
      if (!this.badSources.has(source.relativePath)) {
        this.badSources.add(source.relativePath);
        this.parseErrors += 1;
        this.addLimitation(analysisFailure(source.fileLabel, error));
      }
    }
    this.rawModelCache.set(key, model);
    return model;
  }

  private loadReferencedSource(relativePath: string, content: string): SourceInfo | null {
    const normalized = relativePath.replace(/\\/g, '/');
    if (this.sourceCache.has(normalized)) return this.sourceCache.get(normalized) ?? null;
    const result = parseSource(normalized, content, 'reference');
    if (!result.ok) {
      this.parseErrors += 1;
      this.addLimitation(result.limitation);
    }
    const source = result.ok ? result.source : null;
    this.sourceCache.set(normalized, source);
    return source;
  }

  private resolveService(
    source: SourceInfo,
    serviceName: string,
    stack: readonly string[],
    depth: number,
  ): ServiceModel | null {
    const key = this.sourceKey(source, serviceName);
    if (stack.includes(key)) {
      this.addLimitation(
        'Compose service extends cycle detected at "' +
          redactAndBoundText(serviceName, 120) +
          '" in ' +
          source.fileLabel +
          '; inheritance was not resolved.',
      );
      return null;
    }
    if (depth > MAX_COMPOSE_EXTENDS_DEPTH) {
      this.addTruncatedLimitation(
        'Compose extends depth limit (' +
          String(MAX_COMPOSE_EXTENDS_DEPTH) +
          ') exceeded at "' +
          redactAndBoundText(serviceName, 120) +
          '" in ' +
          source.fileLabel +
          '; deeper inheritance was skipped.',
      );
      return null;
    }
    const rawModel = this.getRawModel(source, serviceName);
    if (rawModel === null) return null;
    const extendsEntry = rawModel.fields.get('extends');
    if (extendsEntry === undefined) return rawModel;
    const spec = readExtendsSpec(extendsEntry);
    if (spec === null) {
      this.addLimitation(
        'Invalid extends entry in service "' +
          redactAndBoundText(serviceName, 120) +
          '" in ' +
          source.fileLabel +
          '; inheritance was skipped.',
      );
      return rawModel;
    }

    let baseSource = source;
    if (spec.file !== null) {
      const file = this.readReference(source, spec.file);
      if (file === null) return rawModel;
      const loaded = this.loadReferencedSource(file.relativePath, file.content);
      if (loaded === null) return rawModel;
      baseSource = loaded;
    }
    if (this.findServiceEntry(baseSource, spec.service) === undefined) {
      this.addLimitation(
        'Extended service "' +
          redactAndBoundText(spec.service, 120) +
          '" was not found in ' +
          baseSource.fileLabel +
          '; inheritance was skipped.',
      );
      return rawModel;
    }
    const baseModel = this.resolveService(baseSource, spec.service, [...stack, key], depth + 1);
    return baseModel === null ? rawModel : mergeServiceModels(baseModel, rawModel);
  }

  readEnvFile(spec: EnvFileSpec): ResolvedEnvFile | null {
    const result = this.readReference(spec.origin.source, spec.path, spec.required);
    if (result === null) return null;
    let parsed = this.envFileCache.get(result.relativePath);
    if (parsed === undefined) {
      parsed = parseEnvFile(result.content);
      this.envFileCache.set(result.relativePath, parsed);
      // Report parser limitations once per cached file, even when services share it.
      for (const limitation of parsed.limitations) {
        this.addLimitation('In .env file ' + redactLabel(result.relativePath) + ': ' + limitation);
      }
    }
    return {
      source: {
        relativePath: result.relativePath,
        fileLabel: redactLabel(result.relativePath),
        content: result.content,
      },
      variables: parsed.variables,
    };
  }

  analyze(): ServerConfigFileAnalysis {
    const findings: ServerConfigFinding[] = [];
    const emit: EmitFinding = (params) => findings.push(makeComposeFinding(params));
    // Resolve and analyze one service at a time. References share the loader's read budget.
    for (const serviceEntry of this.mainSource.serviceEntries) {
      if (serviceEntry.key.trim().length === 0) continue;
      const model = this.resolveService(this.mainSource, serviceEntry.key, [], 0);
      if (model === null) continue;
      analyzeService(model, this, emit);
    }
    const analysis: ServerConfigFileAnalysis = {
      findings,
      limitations: [...this.limitations],
      parseErrors: this.parseErrors,
    };
    if (this.truncated) analysis.truncated = true;
    return analysis;
  }
}
