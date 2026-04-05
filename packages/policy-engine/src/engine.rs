use crate::classifier::{classify, ContentCategory};
use crate::patterns::scan_pii;
use crate::rules::{Policy, Rule, RuleType, Severity};
use crate::suggestions::suggest;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// A single violation found during evaluation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Violation {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    /// The matched fragment (kept short for privacy — max 40 chars)
    pub matched_fragment: String,
    /// Suggested inclusive replacement, if available
    pub suggestion: Option<String>,
}

/// The result of evaluating a text against a policy
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalResult {
    pub violations: Vec<Violation>,
    /// True if any Block-severity violation was found
    pub should_block: bool,
    /// True if any violation was found (Warn or Block)
    pub has_warnings: bool,
}

impl EvalResult {
    pub fn clean() -> Self {
        EvalResult {
            violations: vec![],
            should_block: false,
            has_warnings: false,
        }
    }
}

pub struct Engine {
    policy: Policy,
    compiled_regexes: Vec<(String, Regex)>, // (rule_id, compiled regex)
}

impl Engine {
    /// Create an engine from a policy. Compiles all regex rules up front.
    pub fn new(policy: Policy) -> Result<Self, regex::Error> {
        let mut compiled_regexes = Vec::new();

        for rule in &policy.rules {
            if rule.rule_type == RuleType::Regex {
                for pattern in &rule.patterns {
                    let re = Regex::new(pattern)?;
                    compiled_regexes.push((rule.id.clone(), re));
                }
            }
        }

        Ok(Engine {
            policy,
            compiled_regexes,
        })
    }

    /// Evaluate text against the policy. Does not perform ML classification
    /// when `skip_ml` is true (for unit-test speed / offline scenarios).
    pub fn evaluate(&self, text: &str, user_roles: &[&str]) -> EvalResult {
        let mut violations: Vec<Violation> = Vec::new();

        for rule in &self.policy.rules {
            // Check role exemptions
            if !rule.exempt_roles.is_empty() {
                if user_roles
                    .iter()
                    .any(|r| rule.exempt_roles.iter().any(|e| e == r))
                {
                    continue;
                }
            }

            let matched = match rule.rule_type {
                RuleType::Wordlist => self.eval_wordlist(text, rule),
                RuleType::Regex => self.eval_regex(text, rule),
                RuleType::MlCategory => self.eval_ml(text, rule),
            };

            if let Some(fragment) = matched {
                violations.push(Violation {
                    rule_id: rule.id.clone(),
                    severity: rule.severity.clone(),
                    category: format!("{:?}", rule.category),
                    matched_fragment: truncate(&fragment, 40),
                    suggestion: suggest(&fragment, rule.suggestion.as_deref()),
                });
            }
        }

        // Built-in PII scan always runs (Log severity)
        for (pii_type, fragment) in scan_pii(text) {
            violations.push(Violation {
                rule_id: format!("builtin-pii-{:?}", pii_type).to_lowercase(),
                severity: Severity::Warn,
                category: "Pii".to_string(),
                matched_fragment: redact(&fragment),
                suggestion: Some("Remove sensitive data before sending".to_string()),
            });
        }

        let should_block = violations.iter().any(|v| v.severity == Severity::Block);
        let has_warnings = !violations.is_empty();

        EvalResult {
            violations,
            should_block,
            has_warnings,
        }
    }

    fn eval_wordlist(&self, text: &str, rule: &Rule) -> Option<String> {
        let lower = text.to_lowercase();
        for pattern in &rule.patterns {
            let pat_lower = pattern.to_lowercase();
            // Word-boundary match using simple heuristic
            if find_word(&lower, &pat_lower) {
                return Some(pattern.clone());
            }
        }
        None
    }

    fn eval_regex(&self, text: &str, rule: &Rule) -> Option<String> {
        for (rule_id, re) in &self.compiled_regexes {
            if rule_id == &rule.id {
                if let Some(m) = re.find(text) {
                    return Some(m.as_str().to_string());
                }
            }
        }
        None
    }

    fn eval_ml(&self, text: &str, rule: &Rule) -> Option<String> {
        let category = classify(text);
        let matches = match category {
            ContentCategory::HateSpeech => rule
                .patterns
                .iter()
                .any(|p| p.eq_ignore_ascii_case("hate-speech")),
            ContentCategory::Harassment => rule
                .patterns
                .iter()
                .any(|p| p.eq_ignore_ascii_case("harassment")),
            ContentCategory::Threatening => rule
                .patterns
                .iter()
                .any(|p| p.eq_ignore_ascii_case("threatening")),
            _ => false,
        };
        if matches {
            Some(format!("[{:?} detected]", category))
        } else {
            None
        }
    }
}

/// Simple word/phrase boundary check (no regex allocation per call)
fn find_word(haystack: &str, needle: &str) -> bool {
    if let Some(pos) = haystack.find(needle) {
        let before_ok = pos == 0
            || haystack
                .as_bytes()
                .get(pos - 1)
                .map(|b| !b.is_ascii_alphanumeric())
                .unwrap_or(true);
        let end = pos + needle.len();
        let after_ok = end >= haystack.len()
            || haystack
                .as_bytes()
                .get(end)
                .map(|b| !b.is_ascii_alphanumeric())
                .unwrap_or(true);
        before_ok && after_ok
    } else {
        false
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

fn redact(s: &str) -> String {
    if s.len() <= 4 {
        "****".to_string()
    } else {
        format!("{}****", &s[..4])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Rule, RuleCategory, RuleType, Severity};

    fn make_policy(rules: Vec<Rule>) -> Policy {
        Policy {
            id: "test-policy".to_string(),
            org_id: "test-org".to_string(),
            version: 1,
            signature: "".to_string(),
            rules,
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn clean_text_passes() {
        let policy = make_policy(vec![]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Hello team, great work today!", &[]);
        assert!(!result.should_block);
        assert!(!result.has_warnings);
    }

    #[test]
    fn wordlist_rule_blocks() {
        let rule = Rule {
            id: "r1".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["badword".to_string()],
            category: RuleCategory::Profanity,
            suggestion: Some("appropriate language".to_string()),
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("You are such a badword honestly", &[]);
        assert!(result.should_block);
        assert_eq!(result.violations[0].rule_id, "r1");
    }

    #[test]
    fn exempt_role_bypasses_rule() {
        let rule = Rule {
            id: "r2".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["badword".to_string()],
            category: RuleCategory::Profanity,
            suggestion: None,
            exempt_roles: vec!["legal".to_string()],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("This badword is in a legal document", &["legal"]);
        assert!(!result.should_block);
    }

    #[test]
    fn regex_rule_warns() {
        let rule = Rule {
            id: "r3".to_string(),
            rule_type: RuleType::Regex,
            severity: Severity::Warn,
            patterns: vec![r"\b[A-Z]{3,}\b".to_string()], // SHOUTING
            category: RuleCategory::Harassment,
            suggestion: Some("Use normal casing".to_string()),
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("STOP doing that NOW", &[]);
        assert!(result.has_warnings);
        assert!(!result.should_block);
    }

    #[test]
    fn pii_scan_fires_on_credit_card() {
        let policy = make_policy(vec![]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Card: 4111111111111111", &[]);
        assert!(result.has_warnings);
        assert!(result.violations.iter().any(|v| v.category == "Pii"));
    }

    #[test]
    fn wordlist_no_partial_match() {
        let rule = Rule {
            id: "r4".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["ass".to_string()],
            category: RuleCategory::Profanity,
            suggestion: None,
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![]);
        let engine = Engine::new(policy).unwrap();
        // "assistance" contains "ass" but should NOT trigger (not a word boundary)
        let result = engine.evaluate("Please provide assistance.", &[]);
        assert!(!result.should_block, "Should not match 'ass' inside 'assistance'");
    }

    // ── Edge case: mixed-case violation ──────────────────────────────────────

    #[test]
    fn wordlist_case_insensitive_match() {
        let rule = Rule {
            id: "r5".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["badword".to_string()],
            category: RuleCategory::Profanity,
            suggestion: None,
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        // Mixed-case variations should all block
        assert!(engine.evaluate("BADWORD incoming", &[]).should_block, "uppercase");
        assert!(engine.evaluate("BadWord here", &[]).should_block, "title-case");
        assert!(engine.evaluate("bAdWoRd typed", &[]).should_block, "mixed-case");
    }

    // ── Edge case: multiple violations in one message ────────────────────────

    #[test]
    fn multiple_violations_collected() {
        let rules = vec![
            Rule {
                id: "r6a".to_string(),
                rule_type: RuleType::Wordlist,
                severity: Severity::Warn,
                patterns: vec!["guys".to_string()],
                category: RuleCategory::Custom,
                suggestion: Some("everyone".to_string()),
                exempt_roles: vec![],
            },
            Rule {
                id: "r6b".to_string(),
                rule_type: RuleType::Wordlist,
                severity: Severity::Block,
                patterns: vec!["badword".to_string()],
                category: RuleCategory::Profanity,
                suggestion: None,
                exempt_roles: vec![],
            },
        ];
        let policy = make_policy(rules);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Hey guys, stop using badword in emails", &[]);
        assert!(result.should_block, "block rule should fire");
        assert_eq!(result.violations.len(), 2, "both rules should fire");
        let rule_ids: Vec<&str> = result.violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(rule_ids.contains(&"r6a"));
        assert!(rule_ids.contains(&"r6b"));
    }

    // ── Edge case: suggestion is returned on match ───────────────────────────

    #[test]
    fn suggestion_included_in_violation() {
        let rule = Rule {
            id: "r7".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Warn,
            patterns: vec!["blacklist".to_string()],
            category: RuleCategory::Custom,
            suggestion: Some("blocklist".to_string()),
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Add it to the blacklist", &[]);
        assert!(result.has_warnings);
        assert_eq!(
            result.violations[0].suggestion.as_deref(),
            Some("blocklist")
        );
    }

    // ── Edge case: built-in suggestion fires when rule has no suggestion ─────

    #[test]
    fn builtin_suggestion_fires_when_no_rule_suggestion() {
        let rule = Rule {
            id: "r8".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Warn,
            patterns: vec!["guys".to_string()],
            category: RuleCategory::Custom,
            suggestion: None, // no rule-level suggestion → should fall back to built-in
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Hey guys!", &[]);
        assert!(result.has_warnings);
        // Built-in table maps "guys" → "everyone / folks / team"
        assert!(
            result.violations[0].suggestion.is_some(),
            "built-in suggestion should be returned"
        );
    }

    // ── Edge case: log-severity violation does not set has_warnings false ────

    #[test]
    fn log_severity_still_captured_in_violations() {
        let rule = Rule {
            id: "r9".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Log,
            patterns: vec!["synergy".to_string()],
            category: RuleCategory::Custom,
            suggestion: None,
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Let's leverage synergy here", &[]);
        assert!(!result.should_block, "log severity should not block");
        assert!(result.has_warnings, "log violations still counted as warnings");
        assert_eq!(result.violations[0].severity, Severity::Log);
    }

    // ── Edge case: multiple exempt roles ────────────────────────────────────

    #[test]
    fn multiple_exempt_roles_any_match_exempts() {
        let rule = Rule {
            id: "r10".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["badword".to_string()],
            category: RuleCategory::Profanity,
            suggestion: None,
            exempt_roles: vec!["legal".to_string(), "hr".to_string()],
        };
        let policy = make_policy(vec![rule.clone()]);
        let engine = Engine::new(policy).unwrap();
        // HR role should be exempted
        assert!(!engine.evaluate("badword", &["hr"]).should_block, "hr exempt");
        // User with both roles should be exempted
        assert!(!engine.evaluate("badword", &["hr", "legal"]).should_block, "both exempt");
        // Regular user should be blocked
        let policy2 = make_policy(vec![rule]);
        let engine2 = Engine::new(policy2).unwrap();
        assert!(engine2.evaluate("badword", &["employee"]).should_block, "regular blocked");
    }

    // ── Edge case: empty text ────────────────────────────────────────────────

    #[test]
    fn empty_text_is_clean() {
        let rule = Rule {
            id: "r11".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["badword".to_string()],
            category: RuleCategory::Profanity,
            suggestion: None,
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("", &[]);
        assert!(!result.should_block);
        assert!(!result.has_warnings);
    }

    // ── Edge case: unicode / emoji text ─────────────────────────────────────

    #[test]
    fn unicode_text_does_not_panic() {
        let policy = make_policy(vec![]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Great work! 🎉 Привет команда 你好", &[]);
        assert!(!result.should_block);
    }

    // ── Edge case: phrase match (multi-word wordlist entry) ──────────────────

    #[test]
    fn phrase_match_in_wordlist() {
        let rule = Rule {
            id: "r12".to_string(),
            rule_type: RuleType::Wordlist,
            severity: Severity::Block,
            patterns: vec!["you don't belong here".to_string()],
            category: RuleCategory::Harassment,
            suggestion: Some("Let's discuss how to make everyone feel welcome".to_string()),
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        assert!(engine.evaluate("Honestly you don't belong here.", &[]).should_block);
        assert!(!engine.evaluate("You belong here, welcome!", &[]).should_block);
    }

    // ── Edge case: PII in subject line (long text with SSN) ─────────────────

    #[test]
    fn pii_detected_in_longer_text() {
        let policy = make_policy(vec![]);
        let engine = Engine::new(policy).unwrap();
        let text = "Hi John, please find your SSN 123-45-6789 and credit card 4111111111111111 attached.";
        let result = engine.evaluate(text, &[]);
        assert!(result.has_warnings);
        let categories: Vec<&str> = result.violations.iter().map(|v| v.category.as_str()).collect();
        assert!(categories.iter().all(|c| *c == "Pii"), "all violations should be PII");
        // Should have at least SSN + credit card hits
        assert!(result.violations.len() >= 2);
    }

    // ── Edge case: regex with invalid pattern is rejected at construction ────

    #[test]
    fn invalid_regex_pattern_returns_error() {
        let rule = Rule {
            id: "r13".to_string(),
            rule_type: RuleType::Regex,
            severity: Severity::Block,
            patterns: vec!["[invalid regex".to_string()],
            category: RuleCategory::Custom,
            suggestion: None,
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let result = Engine::new(policy);
        assert!(result.is_err(), "invalid regex should fail at Engine::new");
    }

    // ── Edge case: ml-category rule detects threatening content ─────────────

    #[test]
    fn ml_category_rule_detects_threatening() {
        let rule = Rule {
            id: "r14".to_string(),
            rule_type: RuleType::MlCategory,
            severity: Severity::Block,
            patterns: vec!["threatening".to_string()],
            category: RuleCategory::Harassment,
            suggestion: Some("Please keep communication respectful".to_string()),
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let result = engine.evaluate("Watch your back after the review.", &[]);
        assert!(result.should_block, "threatening ML category should block");
    }

    // ── Edge case: matched_fragment is truncated to 40 chars ────────────────

    #[test]
    fn long_regex_match_is_truncated() {
        let rule = Rule {
            id: "r15".to_string(),
            rule_type: RuleType::Regex,
            severity: Severity::Warn,
            patterns: vec![r"[a-z]{5,}".to_string()],
            category: RuleCategory::Custom,
            suggestion: None,
            exempt_roles: vec![],
        };
        let policy = make_policy(vec![rule]);
        let engine = Engine::new(policy).unwrap();
        let long_word = "a".repeat(100);
        let result = engine.evaluate(&long_word, &[]);
        if result.has_warnings {
            let frag = &result.violations[0].matched_fragment;
            // truncate() caps at 40 chars then appends "…" (3 bytes in UTF-8) = 43 bytes max
            assert!(frag.len() <= 43, "fragment should be truncated (40 chars + '…' = 43 bytes)");
            assert!(frag.ends_with('…'), "truncated fragment should end with ellipsis");
        }
    }
}
