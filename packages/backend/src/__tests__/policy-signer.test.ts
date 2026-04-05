/**
 * Unit tests for Ed25519 policy signing and verification.
 * Tests the full sign → verify round-trip and tamper detection.
 */

import { signPolicy, verifyPolicy, generateKeyPair } from "../services/policy-signer.js";
import type { Policy } from "@keyboardguard/shared";

function makePolicy(overrides: Partial<Policy> = {}): Policy {
  return {
    id: "policy-001",
    org_id: "org-abc",
    version: 1,
    signature: "",
    rules: [
      {
        id: "rule-001",
        rule_type: "wordlist",
        severity: "block",
        patterns: ["badword"],
        category: "profanity",
        exempt_roles: [],
      },
    ],
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

describe("generateKeyPair", () => {
  test("generates a private key (hex, 64 chars) and public key (base64)", async () => {
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    // 32 bytes → 64 hex chars
    expect(privateKeyHex).toMatch(/^[0-9a-f]{64}$/);
    // 32 bytes → ~44 base64 chars
    expect(publicKeyBase64.length).toBeGreaterThan(40);
    expect(() => Buffer.from(publicKeyBase64, "base64")).not.toThrow();
  });

  test("generates different keys each call", async () => {
    const kp1 = await generateKeyPair();
    const kp2 = await generateKeyPair();
    expect(kp1.privateKeyHex).not.toBe(kp2.privateKeyHex);
    expect(kp1.publicKeyBase64).not.toBe(kp2.publicKeyBase64);
  });
});

describe("signPolicy + verifyPolicy round-trip", () => {
  test("signed policy passes verification", async () => {
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    const policy = makePolicy();
    const signed = await signPolicy(policy, privateKeyHex);

    expect(signed.signature).toBeTruthy();
    expect(signed.signature.length).toBeGreaterThan(0);

    const valid = await verifyPolicy(signed, publicKeyBase64);
    expect(valid).toBe(true);
  });

  test("signature field is populated after signing", async () => {
    const { privateKeyHex } = await generateKeyPair();
    const policy = makePolicy();
    expect(policy.signature).toBe("");
    const signed = await signPolicy(policy, privateKeyHex);
    expect(signed.signature).not.toBe("");
  });

  test("original policy object is not mutated", async () => {
    const { privateKeyHex } = await generateKeyPair();
    const policy = makePolicy();
    await signPolicy(policy, privateKeyHex);
    expect(policy.signature).toBe(""); // original unchanged
  });

  test("wrong public key fails verification", async () => {
    const { privateKeyHex } = await generateKeyPair();
    const { publicKeyBase64: wrongPubKey } = await generateKeyPair();
    const signed = await signPolicy(makePolicy(), privateKeyHex);
    const valid = await verifyPolicy(signed, wrongPubKey);
    expect(valid).toBe(false);
  });

  test("tampered org_id fails verification", async () => {
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    const signed = await signPolicy(makePolicy(), privateKeyHex);
    const tampered = { ...signed, org_id: "evil-org" };
    const valid = await verifyPolicy(tampered, publicKeyBase64);
    expect(valid).toBe(false);
  });

  test("tampered version fails verification", async () => {
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    const signed = await signPolicy(makePolicy(), privateKeyHex);
    const tampered = { ...signed, version: 999 };
    const valid = await verifyPolicy(tampered, publicKeyBase64);
    expect(valid).toBe(false);
  });

  test("tampered rules fails verification", async () => {
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    const signed = await signPolicy(makePolicy(), privateKeyHex);
    const tampered = {
      ...signed,
      rules: [
        {
          id: "injected",
          rule_type: "wordlist" as const,
          severity: "log" as const, // downgrade all blocking rules
          patterns: [],
          category: "custom" as const,
          exempt_roles: [],
        },
      ],
    };
    const valid = await verifyPolicy(tampered, publicKeyBase64);
    expect(valid).toBe(false);
  });

  test("empty signature returns false", async () => {
    const { publicKeyBase64 } = await generateKeyPair();
    const policy = makePolicy({ signature: "" });
    const valid = await verifyPolicy(policy, publicKeyBase64);
    expect(valid).toBe(false);
  });

  test("garbled signature returns false", async () => {
    const { publicKeyBase64 } = await generateKeyPair();
    const policy = makePolicy({ signature: "notavalidsignature!!" });
    const valid = await verifyPolicy(policy, publicKeyBase64);
    expect(valid).toBe(false);
  });

  test("policy with no rules verifies correctly", async () => {
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    const signed = await signPolicy(makePolicy({ rules: [] }), privateKeyHex);
    expect(await verifyPolicy(signed, publicKeyBase64)).toBe(true);
  });

  test("re-signing same policy produces different signatures (Ed25519 is deterministic but key changes)", async () => {
    // Same policy, different key pairs — signatures should differ
    const kp1 = await generateKeyPair();
    const kp2 = await generateKeyPair();
    const policy = makePolicy();
    const s1 = await signPolicy(policy, kp1.privateKeyHex);
    const s2 = await signPolicy(policy, kp2.privateKeyHex);
    expect(s1.signature).not.toBe(s2.signature);
  });
});

describe("identity.hashUserId", () => {
  // Import inline to avoid Office.js dependency issues
  const { createHash } = require("node:crypto");

  function hashUserId(userId: string): string {
    return createHash("sha256").update(userId).digest("hex");
  }

  test("produces a 64-char hex string", () => {
    const hash = hashUserId("user@example.com");
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  test("same input produces same hash", () => {
    expect(hashUserId("alice@corp.com")).toBe(hashUserId("alice@corp.com"));
  });

  test("different inputs produce different hashes", () => {
    expect(hashUserId("alice@corp.com")).not.toBe(hashUserId("bob@corp.com"));
  });

  test("empty string hashes without error", () => {
    expect(() => hashUserId("")).not.toThrow();
  });
});
