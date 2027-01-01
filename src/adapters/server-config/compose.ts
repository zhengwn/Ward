import { ComposeSession } from './compose/session.js';
import { parseSource } from './compose/yaml.js';
import { analysisFailure } from './yaml/ast.js';
import type { FormatAnalysisInput, ServerConfigFileAnalysis, ServerConfigFormat } from './types.js';

export const format: ServerConfigFormat = 'compose';

export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const parsed = parseSource(input.relativePath, input.content, 'main');
  if (!parsed.ok) {
    return { findings: [], limitations: [parsed.limitation], parseErrors: 1 };
  }

  const { source } = parsed;
  if (source.serviceEntries.length === 0) {
    return {
      findings: [],
      limitations: ['No services mapping found in ' + source.fileLabel + '.'],
      parseErrors: 0,
    };
  }
  try {
    return new ComposeSession(source, input.referenceLoader).analyze();
  } catch (error) {
    // A main-document traversal failure invalidates the entire file, including prior observations.
    return {
      findings: [],
      limitations: [analysisFailure(source.fileLabel, error)],
      parseErrors: 1,
    };
  }
}
