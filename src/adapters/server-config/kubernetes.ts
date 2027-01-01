import { LineCounter } from 'yaml';
import { redactAndBoundText, redactLabel } from './common.js';
import { analyzeDocuments } from './kubernetes/resources.js';
import type { FormatAnalysisInput, ServerConfigFileAnalysis, ServerConfigFormat } from './types.js';
import { analysisFailure, errorMessage, firstYamlError, parseYamlDocuments } from './yaml/ast.js';
import type { YamlDocument } from './yaml/ast.js';

export const format: ServerConfigFormat = 'kubernetes';

function parseFailure(
  label: string,
  message: string,
  formatLabel: 'YAML' | 'JSON' = 'YAML',
): ServerConfigFileAnalysis {
  const collapsed = message.replace(/\s+/g, ' ').trim();
  const safeMessage = redactAndBoundText(
    collapsed.length > 0 ? collapsed : 'Invalid ' + formatLabel,
    200,
  );
  return {
    findings: [],
    limitations: ['Failed to parse ' + formatLabel + ' in ' + label + ': ' + safeMessage],
    parseErrors: 1,
  };
}

function isJsonPath(relativePath: string): boolean {
  return relativePath.replace(/\\/g, '/').toLowerCase().endsWith('.json');
}

function validateJsonText(content: string): string | null {
  const withoutBom = content.startsWith('\uFEFF') ? content.slice(1) : content;
  try {
    JSON.parse(withoutBom);
    return null;
  } catch (error) {
    return errorMessage(error);
  }
}

export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const label = redactLabel(input.relativePath);
  const jsonFile = isJsonPath(input.relativePath);
  if (jsonFile) {
    const jsonError = validateJsonText(input.content);
    if (jsonError !== null) return parseFailure(label, jsonError, 'JSON');
  }
  const lineCounter = new LineCounter();
  let docList: YamlDocument[];
  try {
    docList = parseYamlDocuments(input.content, lineCounter);
  } catch (error) {
    return parseFailure(label, errorMessage(error), jsonFile ? 'JSON' : 'YAML');
  }
  const yamlError = firstYamlError(docList);
  if (yamlError !== null) return parseFailure(label, yamlError, jsonFile ? 'JSON' : 'YAML');

  try {
    return analyzeDocuments(input, label, docList, lineCounter);
  } catch (error) {
    // Discard partial output if traversal fails in any document.
    return { findings: [], limitations: [analysisFailure(label, error)], parseErrors: 1 };
  }
}
