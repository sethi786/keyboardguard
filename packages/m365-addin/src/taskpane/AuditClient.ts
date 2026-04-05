/**
 * AuditClient — buffers violation events locally and flushes to the backend.
 *
 * Privacy guarantee: violation events contain ONLY metadata (rule_id, severity,
 * platform, hashed_user_id). The matched_fragment and typed text are NEVER sent.
 */

import type { AuditEvent, AuditPlatform, Violation } from "@keyboardguard/shared";
import { createHash } from "./hash.js";

const BUFFER_KEY = "kg_audit_buffer";
const FLUSH_INTERVAL_MS = 30_000;
const MAX_BUFFER_SIZE = 200;

export class AuditClient {
  private static instance: AuditClient | null = null;
  private buffer: AuditEvent[] = [];
  private flushTimer: ReturnType<typeof setInterval> | null = null;

  private constructor(
    private readonly apiBase: string,
    private readonly orgId: string,
    private readonly policyId: string,
    private readonly policyVersion: number,
    private readonly hashedUserId: string
  ) {}

  static getInstance(): AuditClient {
    if (!AuditClient.instance) {
      const g = globalThis as Record<string, unknown>;
      AuditClient.instance = new AuditClient(
        (g["KG_API_BASE"] as string) ?? "https://api.keyboardguard.example.com",
        (g["KG_ORG_ID"] as string) ?? "",
        (g["KG_POLICY_ID"] as string) ?? "",
        Number(g["KG_POLICY_VERSION"] ?? 1),
        (g["KG_HASHED_USER_ID"] as string) ?? ""
      );
      AuditClient.instance.startFlushing();
    }
    return AuditClient.instance;
  }

  /** Log violations from an eval result. Never sends actual text. */
  async logViolations(
    violations: Violation[],
    platform: AuditPlatform,
    application: string
  ): Promise<void> {
    const now = new Date().toISOString();
    for (const v of violations) {
      this.buffer.push({
        hashed_user_id: this.hashedUserId,
        org_id: this.orgId,
        policy_id: this.policyId,
        policy_version: this.policyVersion,
        rule_id: v.rule_id,
        severity: v.severity,
        occurred_at: now,
        platform,
        application,
      });
    }

    // Trim buffer if too large (oldest events dropped)
    if (this.buffer.length > MAX_BUFFER_SIZE) {
      this.buffer = this.buffer.slice(-MAX_BUFFER_SIZE);
    }

    // Persist to localStorage for durability across page refreshes
    try {
      localStorage.setItem(BUFFER_KEY, JSON.stringify(this.buffer));
    } catch {
      // ignore
    }
  }

  private startFlushing(): void {
    this.flushTimer = setInterval(() => void this.flush(), FLUSH_INTERVAL_MS);
  }

  private async flush(): Promise<void> {
    if (this.buffer.length === 0) return;

    const toSend = [...this.buffer];
    try {
      const res = await fetch(`${this.apiBase}/audit/events`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ events: toSend }),
      });
      if (res.ok) {
        this.buffer = this.buffer.slice(toSend.length);
        try {
          localStorage.removeItem(BUFFER_KEY);
        } catch {
          // ignore
        }
      }
    } catch {
      // Network failure — events stay buffered for next flush
    }
  }
}
