use std::collections::HashMap;
use once_cell::sync::Lazy;

/// Built-in inclusive alternative suggestions for common harmful terms.
/// Org-level rules can override or extend these via `Rule::suggestion`.
static BUILT_IN_SUGGESTIONS: Lazy<HashMap<&'static str, &'static str>> = Lazy::new(|| {
    let mut m = HashMap::new();

    // Ableist language alternatives
    m.insert("crazy", "unexpected / surprising / intense");
    m.insert("insane", "extraordinary / unbelievable");
    m.insert("lame", "disappointing / unhelpful");
    m.insert("dumb", "confusing / unclear");
    m.insert("blind spot", "oversight / gap in understanding");
    m.insert("deaf to", "unresponsive to / dismissive of");

    // Gendered language alternatives
    m.insert("guys", "everyone / folks / team");
    m.insert("manpower", "workforce / staffing / capacity");
    m.insert("man hours", "person-hours / work hours");
    m.insert("chairman", "chair / chairperson");
    m.insert("mankind", "humankind / people");
    m.insert("blacklist", "blocklist / denylist");
    m.insert("whitelist", "allowlist / safelist");
    m.insert("master", "primary / main / leader");
    m.insert("slave", "replica / secondary / worker");
    m.insert("native", "built-in / default / standard");

    // Aggressive/hostile language
    m.insert("kill", "stop / end / terminate");
    m.insert("execute", "run / perform / carry out");
    m.insert("attack", "address / tackle / approach");
    m.insert("nuke", "remove / delete / reset");
    m.insert("hack", "implement / solve / work around");

    m
});

/// Returns a suggestion for a flagged term, if one exists.
/// Checks the rule-specific suggestion first, then the built-in table.
pub fn suggest(term: &str, rule_suggestion: Option<&str>) -> Option<String> {
    if let Some(s) = rule_suggestion {
        return Some(s.to_string());
    }
    let lower = term.to_lowercase();
    BUILT_IN_SUGGESTIONS
        .get(lower.as_str())
        .map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_suggestion_for_guys() {
        let s = suggest("guys", None);
        assert_eq!(s, Some("everyone / folks / team".to_string()));
    }

    #[test]
    fn rule_suggestion_overrides_built_in() {
        let s = suggest("guys", Some("team members"));
        assert_eq!(s, Some("team members".to_string()));
    }

    #[test]
    fn case_insensitive_lookup() {
        let s = suggest("CRAZY", None);
        assert!(s.is_some());
    }

    #[test]
    fn no_suggestion_for_unknown_term() {
        let s = suggest("algorithm", None);
        assert!(s.is_none());
    }
}
