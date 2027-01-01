import { isScalar } from 'yaml';
import type { ParsedNode } from 'yaml';
import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../../rules/facts.js';
import type { ServerComposeCheck } from '../../../rules/facts.js';
import { lineTextAt } from '../../shared/text.js';
import { makeLocationEvidence } from '../common.js';
import type { ServerConfigFinding } from '../types.js';
import type { NodeOrigin } from './yaml.js';

function lineBounds(content: string, line: number): { start: number; end: number } | null {
  let currentLine = 1;
  let start = 0;
  for (let index = 0; index < content.length && currentLine < line; index += 1) {
    if (content.charCodeAt(index) === 10) {
      currentLine += 1;
      start = index + 1;
    }
  }
  if (currentLine !== line) return null;
  let end = content.indexOf('\n', start);
  if (end === -1) end = content.length;
  if (end > start && content.charCodeAt(end - 1) === 13) end -= 1;
  return { start, end };
}

function scalarRange(node: ParsedNode | null): [number, number] | null {
  if (node === null || !isScalar(node)) return null;
  const range: unknown = node.range;
  if (!Array.isArray(range)) return null;
  const start = range[0];
  const end = range[1];
  if (typeof start !== 'number' || typeof end !== 'number') return null;
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  if (start < 0 || end < start) return null;
  return [start, end];
}

export function safeSecretSnippet(
  content: string,
  line: number,
  node: ParsedNode | null,
  rawValue: string,
  maskedValue: string,
): string {
  const lineText = lineTextAt(content, line);
  if (rawValue.length > 0 && lineText.includes(rawValue)) {
    return lineText.split(rawValue).join(maskedValue);
  }
  const range = scalarRange(node);
  if (range !== null) {
    const bounds = lineBounds(content, line);
    if (bounds !== null && range[0] >= bounds.start && range[0] <= bounds.end) {
      const suffix = range[1] <= bounds.end ? content.slice(range[1], bounds.end) : '';
      return content.slice(bounds.start, range[0]) + maskedValue + suffix;
    }
  }
  // Never fall back to raw line text when the line may contain any fragment
  // of the secret (multi-line or unaligned scalar values).
  if (lineContainsSecretMaterial(lineText, rawValue)) return maskedValue;
  return lineText;
}

function lineContainsSecretMaterial(lineText: string, rawValue: string): boolean {
  if (rawValue.length === 0) return false;
  if (lineText.includes(rawValue)) return true;
  for (const token of rawValue.split(/\s+/)) {
    if (token.length > 0 && lineText.includes(token)) return true;
  }
  return false;
}

interface ComposeFindingParams {
  origin: NodeOrigin;
  service: string;
  check: ServerComposeCheck;
  value: string | null;
  keyName?: string;
  maskedValue?: string;
  title: string;
  summary: string;
  note: string;
  snippet?: string;
}

export type EmitFinding = (params: ComposeFindingParams) => void;

export function makeComposeFinding(params: ComposeFindingParams): ServerConfigFinding {
  const file = params.origin.source.fileLabel;
  const data: JsonObject = {
    file,
    line: params.origin.position.line,
    column: params.origin.position.column,
    service: params.service,
    check: params.check,
    value: params.value,
  };
  if (params.keyName !== undefined) data['keyName'] = params.keyName;
  if (params.maskedValue !== undefined) data['maskedValue'] = params.maskedValue;
  const evidence = makeLocationEvidence(
    params.origin.source.relativePath,
    params.origin.source.content,
    params.origin.position,
    params.note,
    params.snippet !== undefined ? { snippet: params.snippet } : {},
  );
  return {
    factKind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    title: params.title,
    summary: params.summary,
    data,
    evidence: [evidence],
    tags: ['config', 'compose'],
  };
}
