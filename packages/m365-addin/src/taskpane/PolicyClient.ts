/**
 * PolicyClient — manages the local policy cache and exposes evaluate().
 *
 * The policy is fetched from the KeyboardGuard backend on first load and
 * refreshed every 15 minutes. Evaluation is performed entirely in-process
 * using a JSON-based evaluator (the Rust WASM engine is wired in Phase 2;
 * this version implements the same evaluation contract in TypeScript for
 * Office.js compatibility before WASM support is confirmed).
 */

import type { Policy, EvalResult, Violation } from "@keyboardguard/shared";

const POLICY_CACHE_KEY = "kg_policy";
const POLICY_REFRESH_INTERVAL_MS = 15 * 60 * 1000;

export class PolicyClient {
  private static instance: PolicyClient | null = null;
  private policy: Policy | null = null;
  private refreshTimer: ReturnType<typeof setInterval> | null = null;

  private constructor(
    private readonly apiBase: string,
    private readonly orgId: string
  ) {}

  static getInstance(): PolicyClient {
    if (!PolicyClient.instance) {
      const apiBase =
        (globalThis as Record<string, unknown>)["KG_API_BASE"] as string ??
        "https://api.keyboardguard.example.com";
      const orgId =
        (globalThis as Record<string, unknown>)["KG_ORG_ID"] as string ?? "";
      PolicyClient.instance = new PolicyClient(apiBase, orgId);
    }
    return PolicyClient.instance;
  }

  async init(): Promise<void> {
    await this.loadPolicy();
    this.refreshTimer = setInterval(
      () => void this.loadPolicy(),
      POLICY_REFRESH_INTERVAL_MS
    );
  }

  /** Evaluate text against the current policy. Returns clean result if no policy loaded. */
  async evaluate(text: string, userRoles: string[] = []): Promise<EvalResult> {
    if (!this.policy) {
      await this.loadPolicy();
    }
    if (!this.policy) {
      return { violations: [], should_block: false, has_warnings: false };
    }
    return evaluatePolicy(text, this.policy, userRoles);
  }

  private async loadPolicy(): Promise<void> {
    try {
      const res = await fetch(
        `${this.apiBase}/policies/${this.orgId}/latest`,
        { headers: { "Content-Type": "application/json" } }
      );
      if (!res.ok) return;
      const policy = (await res.json()) as Policy;
      this.policy = policy;
      // Persist to localStorage for offline use
      try {
        localStorage.setItem(POLICY_CACHE_KEY, JSON.stringify(policy));
      } catch {
        // localStorage may not be available in all Office contexts
      }
    } catch {
      // Use cached policy if fetch fails
      try {
        const cached = localStorage.getItem(POLICY_CACHE_KEY);
        if (cached && !this.policy) {
          this.policy = JSON.parse(cached) as Policy;
        }
      } catch {
        // ignore
      }
    }
  }
}

// ── TypeScript policy evaluator ───────────────────────────────────────────────
// Mirrors the logic in packages/policy-engine/src/engine.rs

function evaluatePolicy(
  text: string,
  policy: Policy,
  userRoles: string[]
): EvalResult {
  const violations: Violation[] = [];

  for (const rule of policy.rules) {
    if (
      rule.exempt_roles.length > 0 &&
      rule.exempt_roles.some((r) => userRoles.includes(r))
    ) {
      continue;
    }

    let matched: string | null = null;

    if (rule.rule_type === "wordlist") {
      for (const pattern of rule.patterns) {
        if (findWord(text.toLowerCase(), pattern.toLowerCase())) {
          matched = pattern;
          break;
        }
      }
    } else if (rule.rule_type === "regex") {
      for (const pattern of rule.patterns) {
        const re = new RegExp(pattern, "i");
        const m = re.exec(text);
        if (m) {
          matched = m[0];
          break;
        }
      }
    }
    // ml-category: deferred to backend on platform environments without WASM

    if (matched) {
      violations.push({
        rule_id: rule.id,
        severity: rule.severity,
        category: rule.category,
        matched_fragment: matched.slice(0, 40),
        suggestion: rule.suggestion,
      });
    }
  }

  return {
    violations,
    should_block: violations.some((v) => v.severity === "block"),
    has_warnings: violations.length > 0,
  };
}

/** Word-boundary aware search (no RegExp allocation per call for wordlist items) */
function findWord(haystack: string, needle: string): boolean {
  const idx = haystack.indexOf(needle);
  if (idx === -1) return false;
  const before = idx === 0 || !/[a-z0-9]/.test(haystack[idx - 1]!);
  const after =
    idx + needle.length >= haystack.length ||
    !/[a-z0-9]/.test(haystack[idx + needle.length]!);
  return before && after;
}
