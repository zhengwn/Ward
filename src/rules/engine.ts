import { WardError, isWardError } from '../core/errors.js';
import type { Evidence, FindingDraft, JsonObject, Remediation } from '../core/types.js';
import { getBuiltinRulePacks } from './builtin.js';
import type { EvaluateRulesInput, EvaluateRulesOutput, Rule, RulePack } from './types.js';

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** JSON-safe deep clone for facts, evidence and remediation payloads. */
function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function dedupeStrings(values: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    if (!seen.has(value)) {
      seen.add(value);
      result.push(value);
    }
  }
  return result;
}

/**
 * Evaluate rule packs against collected facts and return rule-backed
 * conclusion drafts. Pure and deterministic: no I/O, no network, no clock.
 */
export function evaluateRules(input: EvaluateRulesInput): EvaluateRulesOutput {
  const packs = input.packs ?? getBuiltinRulePacks();

  if (input.selection === 'none') {
    return { conclusions: [], rulePacks: [], rulesEvaluated: 0, rulesMatched: 0 };
  }

  const packById = new Map<string, RulePack>();
  const ruleLocations = new Map<string, Array<{ pack: RulePack; rule: Rule }>>();
  for (const pack of packs) {
    packById.set(pack.id, pack);
    for (const rule of pack.rules) {
      const locations = ruleLocations.get(rule.id);
      if (locations === undefined) {
        ruleLocations.set(rule.id, [{ pack, rule }]);
      } else {
        locations.push({ pack, rule });
      }
    }
  }
  const duplicates = Array.from(ruleLocations.entries())
    .filter(([, locations]) => locations.length > 1)
    .map(([ruleId, locations]) => ({
      ruleId,
      packs: locations.map((location) => location.pack.id),
    }));
  if (duplicates.length > 0) {
    const first = duplicates[0]!;
    throw new WardError({
      code: 'INTERNAL_ERROR',
      message: `Duplicate rule id "${first.ruleId}" across rule packs`,
      hint: `Rule ids must be globally unique; "${first.ruleId}" is declared by packs: ${first.packs.join(', ')}.`,
      details: {
        ruleId: first.ruleId,
        packs: first.packs,
      },
    });
  }

  const selection = input.selection;
  const selectAll = selection === undefined || selection === 'default';
  const selectedRuleIds = new Set<string>();
  if (!selectAll) {
    const entries = typeof selection === 'string' ? [selection] : (selection ?? []);
    const availablePacks = packs.map((pack) => pack.id);
    const availableRules = Array.from(ruleLocations.keys());
    const unknown: string[] = [];
    for (const entry of entries) {
      const pack = packById.get(entry);
      if (pack !== undefined) {
        for (const rule of pack.rules) selectedRuleIds.add(rule.id);
        continue;
      }
      if (ruleLocations.has(entry)) {
        selectedRuleIds.add(entry);
        continue;
      }
      if (!unknown.includes(entry)) unknown.push(entry);
    }
    if (unknown.length > 0) {
      const packSummaries = packs.map(
        (pack) =>
          `${pack.id} (${String(pack.rules.length)} rule${pack.rules.length === 1 ? '' : 's'})`,
      );
      throw new WardError({
        code: 'INVALID_ARGUMENT',
        message: `Unknown rule pack or rule ${unknown.map((id) => '"' + id + '"').join(', ')}`,
        hint: `Available rule packs: ${packSummaries.join(', ') || '(none)'}. Pass "default", "none", a pack id, a rule id or an array of pack/rule ids; full rule ids are listed in details.availableRules (inspect them with "ward tools").`,
        details: {
          selection,
          availablePacks,
          availableRules,
        },
      });
    }
  }

  const selectedPacks: Array<{ pack: RulePack; rules: Rule[] }> = [];
  for (const pack of packs) {
    const rules = selectAll
      ? [...pack.rules]
      : pack.rules.filter((rule) => selectedRuleIds.has(rule.id));
    if (rules.length > 0) selectedPacks.push({ pack, rules });
  }

  const observationsById = new Map<string, FindingDraft>();
  for (const observation of input.observations) {
    if (typeof observation.id === 'string' && observation.id.length > 0) {
      observationsById.set(observation.id, observation);
    }
  }

  const conclusions: FindingDraft[] = [];
  const occurrenceByRule = new Map<string, number>();
  let rulesEvaluated = 0;

  for (const { pack, rules } of selectedPacks) {
    for (const rule of rules) {
      rulesEvaluated += 1;
      for (const fact of input.facts) {
        if (fact.kind !== rule.appliesTo) continue;
        let match;
        try {
          match = rule.evaluate(fact, { timestamp: input.timestamp });
        } catch (error) {
          if (isWardError(error)) throw error;
          const message = errorMessage(error);
          throw new WardError({
            code: 'TOOL_EXECUTION_FAILED',
            message: `Rule "${rule.id}" failed while evaluating fact "${fact.kind}": ${message}`,
            hint: `Fix rule "${rule.id}" in pack "${pack.id}" so evaluate() does not throw for fact kind "${fact.kind}".`,
            details: { ruleId: rule.id, packId: pack.id, factKind: fact.kind, cause: message },
            cause: error,
          });
        }
        if (match === null || match === undefined) continue;

        const occurrence = (occurrenceByRule.get(rule.id) ?? 0) + 1;
        occurrenceByRule.set(rule.id, occurrence);
        const id =
          occurrence === 1
            ? `${input.toolName}:rule:${rule.id}`
            : `${input.toolName}:rule:${rule.id}:${occurrence}`;

        // A rule may summarize evidence, but it still needs a backing observation.
        const observation = observationsById.get(fact.observationId);
        if (
          observation === undefined ||
          (observation.findingType !== undefined && observation.findingType !== 'observation') ||
          !Array.isArray(observation.evidence) ||
          observation.evidence.length === 0
        ) {
          throw new WardError({
            code: 'RESULT_INVALID',
            message: `Rule "${rule.id}" requires a backing observation with evidence for id "${fact.observationId}"`,
            hint: 'Rule conclusions must reference an observation finding with evidence in the same result. Check the adapter fact observationId.',
            details: { ruleId: rule.id, observationId: fact.observationId },
          });
        }
        if (
          match.evidence !== undefined &&
          (!Array.isArray(match.evidence) || match.evidence.length === 0)
        ) {
          throw new WardError({
            code: 'RESULT_INVALID',
            message: `Rule "${rule.id}" returned empty evidence for fact "${fact.kind}"`,
            hint: 'Rule conclusions must carry at least one evidence entry; omit match.evidence to copy the observation evidence or provide a non-empty array.',
            details: { ruleId: rule.id, observationId: fact.observationId },
          });
        }
        const evidence: Evidence[] = cloneJson(match.evidence ?? observation.evidence);

        const limitations = dedupeStrings([...rule.limitations, ...(match.limitations ?? [])]);
        const confidence = match.confidence ?? rule.confidence;
        const tags = rule.tags !== undefined && rule.tags.length > 0 ? [...rule.tags] : undefined;
        const data: JsonObject = match.data !== undefined ? cloneJson(match.data) : {};
        const remediation: Remediation = cloneJson(rule.remediation);

        const conclusion: FindingDraft = {
          id,
          findingType: 'conclusion',
          kind: rule.kind,
          title: match.title ?? rule.title,
          summary: match.summary ?? rule.description,
          data,
          evidence,
          confidence,
          cwe: [...rule.cwe],
          verification: cloneJson(rule.verification),
          references: [fact.observationId],
          severity: rule.severity,
          remediation,
          rule: { id: rule.id, pack: pack.id, version: pack.version },
        };
        if (tags !== undefined) conclusion.tags = tags;
        if (limitations.length > 0) conclusion.limitations = limitations;
        conclusions.push(conclusion);
      }
    }
  }

  return {
    conclusions,
    rulePacks: selectedPacks.map(({ pack }) => ({ id: pack.id, version: pack.version })),
    rulesEvaluated,
    rulesMatched: conclusions.length,
  };
}
