import type { ServerConfigFileAnalysis, ServerConfigFormat, FormatAnalysisInput } from './types.js';

export const format: ServerConfigFormat = 'dockerfile';

export function analyzeFile(_input: FormatAnalysisInput): ServerConfigFileAnalysis {
  return { findings: [], limitations: [], parseErrors: 0 };
}
