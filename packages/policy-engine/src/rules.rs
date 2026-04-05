use serde::{Deserialize, Serialize};

/// Severity of a policy rule violation
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Log silently — user not notified, admin sees it
    Log,
    /// Warn — show user a tooltip/suggestion but allow submission
    Warn,
    /// Block — prevent submission until content is changed
    Block,
}

/// The type of matching strategy for a rule
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleType {
    /// Exact word/phrase match (case-insensitive, word boundaries)
    Wordlist,
    /// Regular expression match
    Regex,
    /// ML-based category classification
    MlCategory,
}

/// Category of content a rule targets
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleCategory {
    Profanity,
    HateSpeech,
    Harassment,
    Pii,
    Custom,
}

/// A single compliance rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub rule_type: RuleType,
    pub severity: Severity,
    /// For Wordlist: list of words/phrases. For Regex: single pattern string. For MlCategory: category name.
    pub patterns: Vec<String>,
    pub category: RuleCategory,
    /// Inclusive alternative suggestion to show when this rule fires
    pub suggestion: Option<String>,
    /// Role names exempt from this rule (org-specific)
    pub exempt_roles: Vec<String>,
}

/// A signed, versioned policy bundle for an org
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub org_id: String,
    pub version: u64,
    /// Ed25519 signature (base64) over the canonical JSON of the policy payload
    pub signature: String,
    pub rules: Vec<Rule>,
    pub updated_at: String,
}

/// Payload that is signed (excludes the signature field itself)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyPayload {
    pub id: String,
    pub org_id: String,
    pub version: u64,
    pub rules: Vec<Rule>,
    pub updated_at: String,
}

impl Policy {
    /// Returns the signable payload as canonical JSON bytes
    pub fn signable_bytes(&self) -> serde_json::Result<Vec<u8>> {
        let payload = PolicyPayload {
            id: self.id.clone(),
            org_id: self.org_id.clone(),
            version: self.version,
            rules: self.rules.clone(),
            updated_at: self.updated_at.clone(),
        };
        serde_json::to_vec(&payload)
    }
}
