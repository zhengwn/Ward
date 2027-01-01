import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../../rules/facts.js';
import type { ServerKubernetesCheck } from '../../../rules/facts.js';
import { makeLocationEvidence } from '../common.js';
import type { FormatAnalysisInput, ServerConfigFinding } from '../types.js';
import type { Position } from '../yaml/ast.js';

export interface DocumentBase {
  file: string;
  documentIndex: number;
  kind: string;
  name: string | null;
}

interface KubernetesFindingParams {
  position: Position;
  check: ServerKubernetesCheck;
  value: string | null;
  keyName?: string;
  maskedValue?: string;
  title: string;
  summary: string;
  note: string;
  snippet?: string;
}

export type Emitter = (params: KubernetesFindingParams) => void;

function makeKubernetesFinding(
  input: FormatAnalysisInput,
  base: DocumentBase,
  params: KubernetesFindingParams,
): ServerConfigFinding {
  const data: JsonObject = {
    file: base.file,
    line: params.position.line,
    column: params.position.column,
    documentIndex: base.documentIndex,
    kind: base.kind,
    name: base.name,
    check: params.check,
    value: params.value,
  };
  if (params.keyName !== undefined) data['keyName'] = params.keyName;
  if (params.maskedValue !== undefined) data['maskedValue'] = params.maskedValue;
  const evidence = makeLocationEvidence(
    input.relativePath,
    input.content,
    params.position,
    params.note,
    params.snippet !== undefined ? { snippet: params.snippet } : {},
  );
  return {
    factKind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    title: params.title,
    summary: params.summary,
    data,
    evidence: [evidence],
    tags: ['config', 'kubernetes'],
  };
}

export function makeEmitter(
  input: FormatAnalysisInput,
  base: DocumentBase,
  findings: ServerConfigFinding[],
): Emitter {
  return (params) => {
    findings.push(makeKubernetesFinding(input, base, params));
  };
}
