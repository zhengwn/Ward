import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../../rules/facts.js';
import type { ServerComposeCheck } from '../../../rules/facts.js';
import { makeLocationEvidence } from '../common.js';
import type { ServerConfigFinding } from '../types.js';
import type { NodeOrigin } from './yaml.js';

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
