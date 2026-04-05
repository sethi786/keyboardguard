export type Severity = "log" | "warn" | "block";
export type RuleType = "wordlist" | "regex" | "ml-category";
export type RuleCategory =
  | "profanity"
  | "hate-speech"
  | "harassment"
  | "pii"
  | "custom";

export interface Rule {
  id: string;
  rule_type: RuleType;
  severity: Severity;
  /** Word list items, regex strings, or ML category names */
  patterns: string[];
  category: RuleCategory;
  /** Inclusive alternative suggestion shown when this rule fires */
  suggestion?: string;
  /** Role names exempt from this rule */
  exempt_roles: string[];
}

/** A signed, versioned policy bundle pushed to clients by the backend */
export interface Policy {
  id: string;
  org_id: string;
  version: number;
  /** Ed25519 signature (base64) over the canonical policy payload JSON */
  signature: string;
  rules: Rule[];
  updated_at: string;
}

/** The signable subset of Policy (excludes the signature field itself) */
export type PolicyPayload = Omit<Policy, "signature">;

/** Policy creation/update request from admin */
export interface PolicyUpsertRequest {
  org_id: string;
  rules: Omit<Rule, "id">[];
}
