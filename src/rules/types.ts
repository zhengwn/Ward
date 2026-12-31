import type {
  Evidence,
  FindingDraft,
  JsonObject,
  Remediation,
  Severity,
  Verification,
} from '../core/types.js';

/** A normalized fact collected by an adapter, evaluated by rules. */
export interface RuleFact {
  /** Fact type, e.g. "http.response"; matches rule.appliesTo. */
  kind: string;
  /** Id of the observation finding in the same result backing this fact. */
  observationId: string;
  /** Normalized fact payload (shape documented in facts.ts). */
  data: JsonObject;
}

/** Per-evaluation context shared by every rule call in one run. */
export interface RuleContext {
  /** ISO-8601 UTC timestamp shared with the result meta (injected by adapter). */
  timestamp: string;
}

/** What a rule returns when a fact matches; null means no match. */
export interface RuleMatch {
  title?: string;
  summary?: string;
  data?: JsonObject;
  /** Override evidence; default is a deep copy of the referenced observation's evidence. */
  evidence?: Evidence[];
  /** Extra finding limitations appended to rule.limitations. */
  limitations?: string[];
  /** Override base confidence (0..1). */
  confidence?: number;
}

/** A single deterministic rule evaluated against one fact kind. */
export interface Rule {
  /** Stable rule id, e.g. "web.headers.missing-hsts". */
  id: string;
  title: string;
  description: string;
  /** Finding kind for generated conclusions, e.g. "web.header.missing". */
  kind: string;
  severity: Severity;
  cwe: string[];
  tags?: string[];
  /** Base confidence 0..1. */
  confidence: number;
  /** Fact kind this rule evaluates (e.g. "http.response", "http.cookie", "http.probe", "tls.handshake", "tls.protocol-probe"). */
  appliesTo: string;
  evaluate(fact: RuleFact, context: RuleContext): RuleMatch | null;
  remediation: Remediation;
  /** Required verification state for generated conclusions (rules normally use verified for deterministic facts, unverified for heuristics). */
  verification: Verification;
  /** Non-empty rule-specific limitations. */
  limitations: string[];
}

/** A versioned group of rules selected and evaluated together. */
export interface RulePack {
  id: string;
  version: string;
  title: string;
  description: string;
  rules: Rule[];
}

/** Input accepted by evaluateRules(). */
export interface EvaluateRulesInput {
  /** Tool name prefix for deterministic conclusion ids, e.g. "website_audit". */
  toolName: string;
  facts: RuleFact[];
  /** Observation finding drafts in the same result (must include ids; used to copy evidence/verify references). */
  observations: FindingDraft[];
  timestamp: string;
  /** undefined/"default" = all packs; "none" = no rules; string = pack id or rule id; string[] = pack/rule ids. */
  selection?: string | string[];
  /** Packs to select from; defaults to builtin packs. */
  packs?: RulePack[];
}

/** Result of one rule evaluation pass. */
export interface EvaluateRulesOutput {
  conclusions: FindingDraft[];
  rulePacks: Array<{ id: string; version: string }>;
  rulesEvaluated: number;
  rulesMatched: number;
}
