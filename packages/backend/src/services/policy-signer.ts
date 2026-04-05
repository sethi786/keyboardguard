/**
 * Policy signing and verification using Ed25519 via @noble/ed25519.
 * The backend signs policies before delivering them to clients.
 * Clients verify the signature using the org's public key.
 */

import * as ed from "@noble/ed25519";
import type { Policy, PolicyPayload } from "@keyboardguard/shared";

/** Produce canonical JSON bytes for signing (excludes the signature field) */
function payloadBytes(policy: Policy): Uint8Array {
  const payload: PolicyPayload = {
    id: policy.id,
    org_id: policy.org_id,
    version: policy.version,
    rules: policy.rules,
    updated_at: policy.updated_at,
  };
  return new TextEncoder().encode(JSON.stringify(payload));
}

/**
 * Sign a policy payload with the org's Ed25519 private key.
 * @param policy  Policy object (signature field will be overwritten)
 * @param privateKeyHex  32-byte Ed25519 private key as hex string
 * @returns Policy with the signature field populated
 */
export async function signPolicy(
  policy: Policy,
  privateKeyHex: string
): Promise<Policy> {
  const privKey = hexToBytes(privateKeyHex);
  const msgBytes = payloadBytes(policy);
  const sigBytes = await ed.signAsync(msgBytes, privKey);
  return {
    ...policy,
    signature: bytesToBase64(sigBytes),
  };
}

/**
 * Verify a policy's signature against the org's Ed25519 public key.
 * @param policy  Policy to verify
 * @param publicKeyBase64  32-byte Ed25519 public key as base64 string
 * @returns true if valid, false if tampered or invalid
 */
export async function verifyPolicy(
  policy: Policy,
  publicKeyBase64: string
): Promise<boolean> {
  try {
    const pubKey = base64ToBytes(publicKeyBase64);
    const sigBytes = base64ToBytes(policy.signature);
    const msgBytes = payloadBytes(policy);
    return await ed.verifyAsync(sigBytes, msgBytes, pubKey);
  } catch {
    return false;
  }
}

/** Generate a new Ed25519 key pair for an org */
export async function generateKeyPair(): Promise<{
  privateKeyHex: string;
  publicKeyBase64: string;
}> {
  const privKey = ed.utils.randomPrivateKey();
  const pubKey = await ed.getPublicKeyAsync(privKey);
  return {
    privateKeyHex: bytesToHex(privKey),
    publicKeyBase64: bytesToBase64(pubKey),
  };
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function base64ToBytes(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, "base64"));
}
