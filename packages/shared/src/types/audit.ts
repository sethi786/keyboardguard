import type { Severity } from "./policy.js";

/**
 * An audit log entry sent from the client to the backend.
 * Contains NO text — only metadata about the violation event.
 * Raw keystrokes and typed content are never transmitted.
 */
export interface AuditEvent {
  /** SHA-256 hash of the user's ID — never the raw user ID in transit */
  hashed_user_id: string;
  org_id: string;
  policy_id: string;
  policy_version: number;
  rule_id: string;
  severity: Severity;
  /** ISO 8601 timestamp from the client */
  occurred_at: string;
  /** Platform where the violation was detected */
  platform: AuditPlatform;
  /** Application within the platform */
  application: string;
}

export type AuditPlatform =
  | "m365-outlook"
  | "m365-teams"
  | "m365-word"
  | "m365-sharepoint"
  | "gws-gmail"
  | "gws-docs"
  | "gws-chat"
  | "browser-extension"
  | "mobile";

/** Summary record stored in the DB (server adds server_received_at) */
export interface AuditRecord extends AuditEvent {
  id: string;
  server_received_at: string;
}

/** Query parameters for audit log retrieval */
export interface AuditQueryParams {
  org_id: string;
  from?: string;
  to?: string;
  severity?: Severity;
  platform?: AuditPlatform;
  rule_id?: string;
  limit?: number;
  offset?: number;
}
