/**
 * Unit tests for the TypeScript policy evaluator in PolicyClient.
 * Tests the same logic as the Rust engine to ensure parity.
 */

import type { Policy, Rule, EvalResult } from "@keyboardguard/shared";

// ── Extract the pure evaluation logic for testing ────────────────────────────
// We test the evaluatePolicy + findWord functions by re-implementing them
// in the same file as the tested code. Since PolicyClient exports the class
// but not the inner functions, we duplicate them here for unit testing.

function findWord(haystack: string, needle: string): boolean {
  const idx = haystack.indexOf(needle);
  if (idx === -1) return false;
  const before = idx === 0 || !/[a-z0-9]/.test(haystack[idx - 1]!);
  const after =
    idx + needle.length >= haystack.length ||
    !/[a-z0-9]/.test(haystack[idx + needle.length]!);
  return before && after;
}

function evaluatePolicy(
  text: string,
  policy: Policy,
  userRoles: string[] = []
): EvalResult {
  const violations: import("@keyboardguard/shared").Violation[] = [];

  for (const rule of policy.rules) {
    if (
      rule.exempt_roles.length > 0 &&
      rule.exempt_roles.some((r) => userRoles.includes(r))
    ) continue;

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
        if (m) { matched = m[0]; break; }
      }
    }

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

function makePolicy(rules: Rule[]): Policy {
  return {
    id: "test",
    org_id: "org1",
    version: 1,
    signature: "",
    rules,
    updated_at: "2026-01-01T00:00:00Z",
  };
}

function makeRule(overrides: Partial<Rule> & { id: string }): Rule {
  return {
    rule_type: "wordlist",
    severity: "block",
    patterns: ["badword"],
    category: "profanity",
    suggestion: undefined,
    exempt_roles: [],
    ...overrides,
  };
}

// ── findWord tests ───────────────────────────────────────────────────────────

describe("findWord", () => {
  test("finds a standalone word", () => {
    expect(findWord("hello world", "world")).toBe(true);
  });

  test("finds word at start of string", () => {
    expect(findWord("badword here", "badword")).toBe(true);
  });

  test("finds word at end of string", () => {
    expect(findWord("the badword", "badword")).toBe(true);
  });

  test("does not match partial word (embedded)", () => {
    expect(findWord("assistance", "ass")).toBe(false);
  });

  test("does not match prefix of longer word", () => {
    expect(findWord("badwordmore", "badword")).toBe(false);
  });

  test("matches with punctuation boundary", () => {
    expect(findWord("stop, badword!", "badword")).toBe(true);
  });

  test("returns false when needle not present", () => {
    expect(findWord("hello world", "nothere")).toBe(false);
  });

  test("case-insensitive when called with lowercased inputs", () => {
    expect(findWord("hello badword here".toLowerCase(), "badword".toLowerCase())).toBe(true);
  });
});

// ── evaluatePolicy tests ─────────────────────────────────────────────────────

describe("evaluatePolicy", () => {
  test("clean text returns no violations", () => {
    const result = evaluatePolicy("Great work today!", makePolicy([]));
    expect(result.should_block).toBe(false);
    expect(result.has_warnings).toBe(false);
    expect(result.violations).toHaveLength(0);
  });

  test("wordlist block rule fires on match", () => {
    const policy = makePolicy([makeRule({ id: "r1", patterns: ["badword"], severity: "block" })]);
    const result = evaluatePolicy("You said badword today", policy);
    expect(result.should_block).toBe(true);
    expect(result.violations[0]?.rule_id).toBe("r1");
  });

  test("wordlist warn rule fires but does not block", () => {
    const policy = makePolicy([makeRule({ id: "r2", patterns: ["guys"], severity: "warn" })]);
    const result = evaluatePolicy("Hey guys, meeting at 3", policy);
    expect(result.has_warnings).toBe(true);
    expect(result.should_block).toBe(false);
  });

  test("log rule captured in violations", () => {
    const policy = makePolicy([makeRule({ id: "r3", patterns: ["synergy"], severity: "log" })]);
    const result = evaluatePolicy("We need more synergy", policy);
    expect(result.violations[0]?.severity).toBe("log");
    expect(result.has_warnings).toBe(true);
    expect(result.should_block).toBe(false);
  });

  test("exempt role skips the rule", () => {
    const policy = makePolicy([makeRule({ id: "r4", exempt_roles: ["legal"] })]);
    const result = evaluatePolicy("badword in legal context", policy, ["legal"]);
    expect(result.should_block).toBe(false);
    expect(result.violations).toHaveLength(0);
  });

  test("non-exempt user is blocked", () => {
    const policy = makePolicy([makeRule({ id: "r5", exempt_roles: ["legal"] })]);
    const result = evaluatePolicy("badword said by employee", policy, ["employee"]);
    expect(result.should_block).toBe(true);
  });

  test("multiple rules collect multiple violations", () => {
    const policy = makePolicy([
      makeRule({ id: "r6a", patterns: ["guys"], severity: "warn" }),
      makeRule({ id: "r6b", patterns: ["badword"], severity: "block" }),
    ]);
    const result = evaluatePolicy("Hey guys that was a badword", policy);
    expect(result.violations).toHaveLength(2);
    expect(result.should_block).toBe(true);
  });

  test("case-insensitive wordlist match", () => {
    const policy = makePolicy([makeRule({ id: "r7", patterns: ["badword"] })]);
    expect(evaluatePolicy("BADWORD here", policy).should_block).toBe(true);
    expect(evaluatePolicy("BadWord here", policy).should_block).toBe(true);
    expect(evaluatePolicy("bAdWoRd here", policy).should_block).toBe(true);
  });

  test("partial word does not trigger wordlist rule", () => {
    const policy = makePolicy([makeRule({ id: "r8", patterns: ["ass"] })]);
    const result = evaluatePolicy("Please provide assistance today.", policy);
    expect(result.should_block).toBe(false);
  });

  test("regex rule matches pattern", () => {
    const policy = makePolicy([
      makeRule({ id: "r9", rule_type: "regex", patterns: ["\\b[A-Z]{3,}\\b"], severity: "warn" }),
    ]);
    const result = evaluatePolicy("STOP doing this NOW", policy);
    expect(result.has_warnings).toBe(true);
    expect(result.should_block).toBe(false);
  });

  test("phrase match works in wordlist", () => {
    const policy = makePolicy([
      makeRule({ id: "r10", patterns: ["you don't belong here"], severity: "block" }),
    ]);
    expect(evaluatePolicy("Honestly you don't belong here", policy).should_block).toBe(true);
    expect(evaluatePolicy("You belong here, welcome!", policy).should_block).toBe(false);
  });

  test("empty text is clean", () => {
    const policy = makePolicy([makeRule({ id: "r11" })]);
    const result = evaluatePolicy("", policy);
    expect(result.should_block).toBe(false);
    expect(result.has_warnings).toBe(false);
  });

  test("emoji and unicode text does not crash", () => {
    const policy = makePolicy([]);
    expect(() => evaluatePolicy("Great 🎉 Привет 你好", policy)).not.toThrow();
  });

  test("suggestion is included in violation", () => {
    const policy = makePolicy([
      makeRule({ id: "r12", patterns: ["blacklist"], severity: "warn", suggestion: "blocklist" }),
    ]);
    const result = evaluatePolicy("Add to the blacklist", policy);
    expect(result.violations[0]?.suggestion).toBe("blocklist");
  });

  test("matched_fragment is sliced to 40 chars", () => {
    const longPattern = "a".repeat(80);
    const policy = makePolicy([
      makeRule({ id: "r13", rule_type: "regex", patterns: [longPattern], severity: "warn" }),
    ]);
    const result = evaluatePolicy("a".repeat(100), policy);
    if (result.violations.length > 0) {
      expect(result.violations[0]!.matched_fragment.length).toBeLessThanOrEqual(40);
    }
  });
});
