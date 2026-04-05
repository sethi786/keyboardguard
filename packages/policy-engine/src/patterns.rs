use once_cell::sync::Lazy;
use regex::Regex;

/// Built-in PII/sensitive data patterns applied on top of org rules
pub struct PiiPatterns {
    pub credit_card: Regex,
    pub ssn: Regex,
    pub email: Regex,
    pub phone_us: Regex,
    pub api_key: Regex,
    pub password_field: Regex,
}

pub static PII_PATTERNS: Lazy<PiiPatterns> = Lazy::new(|| PiiPatterns {
    // Luhn-format credit card (major card networks)
    credit_card: Regex::new(
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"
    ).unwrap(),

    // US Social Security Number (simplified pattern without lookaheads)
    ssn: Regex::new(
        r"\b\d{3}[- ]?\d{2}[- ]?\d{4}\b"
    ).unwrap(),

    // Generic email
    email: Regex::new(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    ).unwrap(),

    // US phone number
    phone_us: Regex::new(
        r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
    ).unwrap(),

    // Common API key patterns (hex/base64 strings of typical key lengths)
    api_key: Regex::new(
        r"\b(?:sk|pk|api|key|secret|token)[-_]?[A-Za-z0-9]{20,}\b"
    ).unwrap(),

    // Literal password in plaintext context
    password_field: Regex::new(
        r"(?i)\bpassword\s*[:=]\s*\S+"
    ).unwrap(),
});

#[derive(Debug, PartialEq)]
pub enum PiiMatch {
    CreditCard,
    Ssn,
    Email,
    PhoneUs,
    ApiKey,
    PasswordField,
}

/// Returns all PII matches found in the text
pub fn scan_pii(text: &str) -> Vec<(PiiMatch, String)> {
    let mut results = Vec::new();

    for m in PII_PATTERNS.credit_card.find_iter(text) {
        results.push((PiiMatch::CreditCard, m.as_str().to_string()));
    }
    for m in PII_PATTERNS.ssn.find_iter(text) {
        results.push((PiiMatch::Ssn, m.as_str().to_string()));
    }
    for m in PII_PATTERNS.api_key.find_iter(text) {
        results.push((PiiMatch::ApiKey, m.as_str().to_string()));
    }
    for m in PII_PATTERNS.password_field.find_iter(text) {
        results.push((PiiMatch::PasswordField, m.as_str().to_string()));
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_credit_card() {
        let text = "my card is 4111111111111111 thanks";
        let hits = scan_pii(text);
        assert!(hits.iter().any(|(k, _)| *k == PiiMatch::CreditCard));
    }

    #[test]
    fn detects_ssn() {
        let text = "SSN: 123-45-6789";
        assert!(PII_PATTERNS.ssn.is_match(text));
    }

    #[test]
    fn detects_api_key() {
        let text = "sk-abcdefghij1234567890abcdefghij";
        let hits = scan_pii(text);
        assert!(hits.iter().any(|(k, _)| *k == PiiMatch::ApiKey));
    }

    #[test]
    fn no_false_positive_normal_text() {
        let text = "Hello, please review the attached document.";
        let hits = scan_pii(text);
        assert!(hits.is_empty());
    }
}
