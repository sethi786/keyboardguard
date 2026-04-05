/// Policy signature verification using Ed25519.
///
/// The backend signs the policy payload with an org-specific Ed25519 private key.
/// Clients receive the public key via a trust-on-first-use ceremony during org onboarding,
/// then verify every policy update before applying it.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use crate::rules::Policy;

#[derive(Debug)]
pub enum VerifyError {
    InvalidPublicKey(String),
    InvalidSignature(String),
    SignatureCheckFailed,
    SerializationError(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::InvalidPublicKey(e) => write!(f, "Invalid public key: {}", e),
            VerifyError::InvalidSignature(e) => write!(f, "Invalid signature encoding: {}", e),
            VerifyError::SignatureCheckFailed => write!(f, "Policy signature verification failed"),
            VerifyError::SerializationError(e) => write!(f, "Serialization error: {}", e),
        }
    }
}

/// Verify that the policy's signature is valid for the given Ed25519 public key (base64-encoded).
pub fn verify_policy(policy: &Policy, public_key_b64: &str) -> Result<(), VerifyError> {
    // Decode public key
    let pk_bytes = B64.decode(public_key_b64)
        .map_err(|e| VerifyError::InvalidPublicKey(e.to_string()))?;
    let pk_array: [u8; 32] = pk_bytes.try_into()
        .map_err(|_| VerifyError::InvalidPublicKey("expected 32 bytes".to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_array)
        .map_err(|e| VerifyError::InvalidPublicKey(e.to_string()))?;

    // Decode signature
    let sig_bytes = B64.decode(&policy.signature)
        .map_err(|e| VerifyError::InvalidSignature(e.to_string()))?;
    let sig_array: [u8; 64] = sig_bytes.try_into()
        .map_err(|_| VerifyError::InvalidSignature("expected 64 bytes".to_string()))?;
    let signature = Signature::from_bytes(&sig_array);

    // Get the signed payload
    let payload_bytes = policy.signable_bytes()
        .map_err(|e| VerifyError::SerializationError(e.to_string()))?;

    // Verify
    verifying_key.verify(&payload_bytes, &signature)
        .map_err(|_| VerifyError::SignatureCheckFailed)
}

