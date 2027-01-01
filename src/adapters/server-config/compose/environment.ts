import { maskSecret } from '../../shared/secrets.js';
import { lineTextAt } from '../../shared/text.js';
import { isPlaceholderValue, isSensitiveKey, redactAndBoundText } from '../common.js';
import type { EnvVariable } from '../env-file.js';
import { safeSecretSnippet } from '../yaml/snippets.js';
import type { EmitFinding } from './evidence.js';
import type { ServiceModel } from './model.js';
import { findNormEntry, normRawScalar, normStringScalar } from './yaml.js';
import type { NodeOrigin, NormMap, NormMapEntry, NormScalar, SourceText } from './yaml.js';

export interface EnvFileSpec {
  path: string;
  required: boolean;
  origin: NodeOrigin;
}

interface ParsedEnvFileEntry {
  specs: EnvFileSpec[];
  limitations: string[];
}

function parseEnvFileEntry(entry: NormMapEntry, serviceName: string): ParsedEnvFileEntry {
  const specs: EnvFileSpec[] = [];
  const limitations: string[] = [];
  const serviceLabel = redactAndBoundText(serviceName, 120);
  const sourceLabel = entry.keyOrigin.source.fileLabel;
  const invalid = (reason: string): void => {
    limitations.push(
      'Invalid env_file entry in service "' +
        serviceLabel +
        '" in ' +
        sourceLabel +
        ': ' +
        reason +
        '; the entry was skipped.',
    );
  };
  const addScalar = (value: NormScalar, origin: NodeOrigin): void => {
    if (typeof value.value !== 'string') {
      invalid('expected a relative path string');
      return;
    }
    const spec = value.value.trim();
    if (spec.length === 0) {
      invalid('path is empty');
      return;
    }
    specs.push({ path: spec, required: true, origin });
  };
  const addMap = (map: NormMap): void => {
    const pathEntry = findNormEntry(map.entries, 'path');
    const pathValue = normStringScalar(pathEntry?.value)?.trim() ?? '';
    if (pathEntry === undefined || pathValue.length === 0) {
      invalid('object form requires a non-empty string path');
      return;
    }
    let required = true;
    const requiredEntry = findNormEntry(map.entries, 'required');
    if (requiredEntry !== undefined) {
      const raw = normRawScalar(requiredEntry.value);
      if (typeof raw !== 'boolean') {
        invalid('object form required must be a boolean');
        return;
      }
      required = raw;
    }
    const formatEntry = findNormEntry(map.entries, 'format');
    if (formatEntry !== undefined) {
      const format = normStringScalar(formatEntry.value)?.trim().toLowerCase() ?? '';
      if (format !== 'dotenv') {
        invalid('only the dotenv env_file format is supported');
        return;
      }
    }
    specs.push({ path: pathValue, required, origin: map.origin });
  };

  const value = entry.value;
  if (value.kind === 'scalar') {
    addScalar(value, entry.keyOrigin);
  } else if (value.kind === 'map') {
    addMap(value);
  } else if (value.kind === 'seq') {
    for (const item of value.items) {
      if (item.value.kind === 'scalar') addScalar(item.value, item.origin);
      else if (item.value.kind === 'map') addMap(item.value);
      else invalid('expected a path string or object with path');
    }
  } else {
    invalid('expected a path string, list or object with path');
  }
  return { specs, limitations };
}

export interface ResolvedEnvFile {
  source: SourceText;
  variables: readonly EnvVariable[];
}

export interface EnvironmentContext {
  readEnvFile(spec: EnvFileSpec): ResolvedEnvFile | null;
  addLimitation(text: string): void;
}

function analyzeEnvFile(
  file: ResolvedEnvFile,
  serviceName: string,
  seen: Set<string>,
  emit: EmitFinding,
): void {
  const { source: envSource, variables } = file;
  for (const variable of variables) {
    if (!isSensitiveKey(variable.key)) continue;
    if (variable.rawValue.trim().length === 0) continue;
    if (isPlaceholderValue(variable.rawValue)) continue;
    const dedupeKey = envSource.relativePath + '\u0000' + variable.key;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    const maskedValue = maskSecret(variable.rawValue);
    const keyName = redactAndBoundText(variable.key, 200);
    const lineText = lineTextAt(envSource.content, variable.line);
    const snippet =
      variable.rawValue.length > 0 && lineText.includes(variable.rawValue)
        ? lineText.split(variable.rawValue).join(maskedValue)
        : variable.key + '=' + maskedValue;
    const origin: NodeOrigin = {
      source: envSource,
      node: null,
      position: { line: variable.line, column: variable.column },
    };
    emit({
      origin,
      service: serviceName,
      check: 'plaintext-secret',
      value: null,
      title: 'Docker Compose service "' + serviceName + '" stores a plaintext secret in env_file',
      summary:
        'Resolved env_file ' +
        envSource.fileLabel +
        ' contains a literal sensitive value (masked).',
      note: 'Compose env_file plaintext secret check',
      keyName,
      maskedValue,
      snippet,
    });
  }
}

export function analyzeEnvironment(
  model: ServiceModel,
  serviceName: string,
  context: EnvironmentContext,
  emit: EmitFinding,
): void {
  for (const envEntry of model.envEntries) {
    if (!isSensitiveKey(envEntry.key)) continue;
    if (envEntry.rawValue === null || envEntry.rawValue.trim().length === 0) continue;
    if (isPlaceholderValue(envEntry.rawValue)) continue;
    const maskedValue = maskSecret(envEntry.rawValue);
    const keyName = redactAndBoundText(envEntry.key, 200);
    const position = envEntry.keyOrigin.position;
    const snippet = safeSecretSnippet(
      envEntry.keyOrigin.source.content,
      position.line,
      envEntry.valueNode,
      envEntry.rawValue,
      maskedValue,
    );
    emit({
      origin: envEntry.keyOrigin,
      service: serviceName,
      check: 'plaintext-secret',
      value: null,
      title:
        'Docker Compose service "' + serviceName + '" stores a plaintext secret in environment',
      summary: 'Service environment contains a literal sensitive value (masked).',
      note: 'Compose plaintext secret check',
      keyName,
      maskedValue,
      snippet,
    });
  }
  const envFileEntry = model.fields.get('env_file');
  if (envFileEntry !== undefined) {
    const parsed = parseEnvFileEntry(envFileEntry, model.serviceName);
    for (const limitation of parsed.limitations) context.addLimitation(limitation);
    const seen = new Set<string>();
    for (const spec of parsed.specs) {
      const file = context.readEnvFile(spec);
      if (file !== null) analyzeEnvFile(file, serviceName, seen, emit);
    }
  }
}
