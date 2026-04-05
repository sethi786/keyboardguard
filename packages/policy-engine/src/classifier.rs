/// Lightweight on-device classifier for hate speech / harassment categories.
///
/// In Phase 1 this uses a curated keyword/phrase list approach for zero-dependency
/// on-device classification. Phase 2 will replace the inner `classify_ml` path
/// with a quantized ONNX model compiled to WASM for higher recall.

use once_cell::sync::Lazy;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq)]
pub enum ContentCategory {
    Clean,
    Profanity,
    HateSpeech,
    Harassment,
    Threatening,
}

/// Minimal curated signal sets — NOT exhaustive.
/// These act as fast-path triggers before any ML model is consulted.
/// Real deployment should augment these with org-specific lists.
static HATE_SPEECH_SIGNALS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        // Slurs and derogatory group-targeting terms are intentionally omitted
        // from this open-source file. Orgs supply their own lists via policy rules.
        // Only structural indicators are listed here:
        "go back to your country",
        "not your kind",
        "you people",
    ]
    .iter()
    .copied()
    .collect()
});

static HARASSMENT_SIGNALS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "i will find you",
        "you should be fired",
        "worthless employee",
        "nobody wants you here",
        "you don't belong here",
    ]
    .iter()
    .copied()
    .collect()
});

static THREATENING_SIGNALS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "i will hurt you",
        "watch your back",
        "you'll regret this",
        "i know where you live",
    ]
    .iter()
    .copied()
    .collect()
});

/// Classify the content category of a text snippet.
/// Returns the highest-severity category found.
pub fn classify(text: &str) -> ContentCategory {
    let lower = text.to_lowercase();

    for signal in THREATENING_SIGNALS.iter() {
        if lower.contains(signal) {
            return ContentCategory::Threatening;
        }
    }
    for signal in HATE_SPEECH_SIGNALS.iter() {
        if lower.contains(signal) {
            return ContentCategory::HateSpeech;
        }
    }
    for signal in HARASSMENT_SIGNALS.iter() {
        if lower.contains(signal) {
            return ContentCategory::Harassment;
        }
    }

    ContentCategory::Clean
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_text_is_clean() {
        assert_eq!(classify("Great work on the Q3 report!"), ContentCategory::Clean);
    }

    #[test]
    fn detects_threatening_signal() {
        assert_eq!(classify("Watch your back after the meeting."), ContentCategory::Threatening);
    }

    #[test]
    fn detects_harassment_signal() {
        assert_eq!(classify("Nobody wants you here on this team."), ContentCategory::Harassment);
    }

    #[test]
    fn case_insensitive() {
        assert_eq!(classify("WATCH YOUR BACK"), ContentCategory::Threatening);
    }
}
