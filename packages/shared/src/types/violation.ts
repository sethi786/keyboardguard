import type { Severity } from "./policy.js";

/** A single compliance violation detected by the policy engine */
export interface Violation {
  rule_id: string;
  severity: Severity;
  category: string;
  /** Short matched fragment (max 40 chars) for display — never full sentence */
  matched_fragment: string;
  suggestion?: string;
}

/** The result of evaluating a text snippet against a policy */
export interface EvalResult {
  violations: Violation[];
  /** True if any Block-severity violation was found */
  should_block: boolean;
  /** True if any violation (Warn or Block) was found */
  has_warnings: boolean;
}
