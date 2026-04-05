/**
 * Identity service — validates Azure AD and Google Workspace SSO tokens.
 * In production, use proper OIDC library. This module defines the interface.
 */

import type { TokenClaims } from "@keyboardguard/shared";
import { createHash } from "node:crypto";

export interface SsoProfile {
  email: string;
  displayName: string;
  provider: "azure" | "google";
  tenantOrCustomerId: string;
}

/**
 * Hash a user ID for storage in audit logs.
 * Uses SHA-256 so audit records cannot be trivially de-anonymized.
 */
export function hashUserId(userId: string): string {
  return createHash("sha256").update(userId).digest("hex");
}

/**
 * Extract org_id from a tenant/customer ID mapping.
 * In production this queries the DB; here we define the contract.
 */
export type OrgLookupFn = (
  provider: "azure" | "google",
  tenantOrCustomerId: string
) => Promise<string | null>;

/** Verify a JWT token and extract claims (delegates to Fastify JWT plugin) */
export function extractClaims(decoded: Record<string, unknown>): TokenClaims {
  return {
    sub: String(decoded["sub"] ?? ""),
    org_id: String(decoded["org_id"] ?? ""),
    roles: Array.isArray(decoded["roles"])
      ? (decoded["roles"] as string[])
      : [],
    is_admin: Boolean(decoded["is_admin"]),
    iat: Number(decoded["iat"] ?? 0),
    exp: Number(decoded["exp"] ?? 0),
  };
}
