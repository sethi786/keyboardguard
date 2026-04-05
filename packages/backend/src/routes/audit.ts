import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { v4 as uuidv4 } from "uuid";
import { getPool } from "../db/client.js";

const AuditEventSchema = z.object({
  hashed_user_id: z.string().length(64), // SHA-256 hex
  org_id: z.string().uuid(),
  policy_id: z.string().uuid(),
  policy_version: z.number().int().positive(),
  rule_id: z.string().min(1),
  severity: z.enum(["log", "warn", "block"]),
  occurred_at: z.string().datetime(),
  platform: z.enum([
    "m365-outlook",
    "m365-teams",
    "m365-word",
    "m365-sharepoint",
    "gws-gmail",
    "gws-docs",
    "gws-chat",
    "browser-extension",
    "mobile",
  ]),
  application: z.string().min(1),
});

const BatchAuditSchema = z.object({
  events: z.array(AuditEventSchema).min(1).max(100),
});

export async function auditRoutes(app: FastifyInstance): Promise<void> {
  /**
   * POST /audit/events
   * Batch ingest of audit events from clients.
   * Clients buffer events locally and flush periodically.
   * No plaintext content is ever accepted — only violation metadata.
   */
  app.post<{ Body: unknown }>("/audit/events", async (request, reply) => {
    const parsed = BatchAuditSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: parsed.error.format() });
    }

    const pool = getPool();
    const now = new Date().toISOString();

    // Bulk insert
    const values: unknown[] = [];
    const placeholders: string[] = [];
    let idx = 1;

    for (const event of parsed.data.events) {
      placeholders.push(
        `($${idx++}, $${idx++}, $${idx++}, $${idx++}, $${idx++}, $${idx++}, $${idx++}, $${idx++}, $${idx++}, $${idx++})`
      );
      values.push(
        uuidv4(),
        event.hashed_user_id,
        event.org_id,
        event.policy_id,
        event.policy_version,
        event.rule_id,
        event.severity,
        event.occurred_at,
        event.platform,
        event.application
      );
    }

    await pool.query(
      `INSERT INTO audit_events
        (id, hashed_user_id, org_id, policy_id, policy_version, rule_id,
         severity, occurred_at, platform, application)
       VALUES ${placeholders.join(", ")}`,
      values
    );

    return reply.status(202).send({ ingested: parsed.data.events.length });
  });

  /**
   * GET /audit/events
   * Query audit events for an org. Requires admin JWT.
   */
  app.get<{
    Querystring: {
      org_id: string;
      from?: string;
      to?: string;
      severity?: string;
      platform?: string;
      rule_id?: string;
      limit?: string;
      offset?: string;
    };
  }>("/audit/events", async (request, reply) => {
    const {
      org_id,
      from,
      to,
      severity,
      platform,
      rule_id,
      limit = "50",
      offset = "0",
    } = request.query;

    if (!org_id) {
      return reply.status(400).send({ error: "org_id is required" });
    }

    const conditions: string[] = ["org_id = $1"];
    const params: unknown[] = [org_id];
    let idx = 2;

    if (from) {
      conditions.push(`occurred_at >= $${idx++}`);
      params.push(from);
    }
    if (to) {
      conditions.push(`occurred_at <= $${idx++}`);
      params.push(to);
    }
    if (severity) {
      conditions.push(`severity = $${idx++}`);
      params.push(severity);
    }
    if (platform) {
      conditions.push(`platform = $${idx++}`);
      params.push(platform);
    }
    if (rule_id) {
      conditions.push(`rule_id = $${idx++}`);
      params.push(rule_id);
    }

    params.push(Math.min(Number(limit), 500));
    params.push(Math.max(Number(offset), 0));

    const pool = getPool();
    const result = await pool.query(
      `SELECT id, hashed_user_id, org_id, policy_id, policy_version,
              rule_id, severity, occurred_at, server_received_at, platform, application
       FROM audit_events
       WHERE ${conditions.join(" AND ")}
       ORDER BY occurred_at DESC
       LIMIT $${idx++} OFFSET $${idx}`,
      params
    );

    // Count total for pagination
    const countResult = await pool.query(
      `SELECT COUNT(*) as total FROM audit_events WHERE ${conditions.slice(0, -2).join(" AND ")}` ||
        "SELECT COUNT(*) as total FROM audit_events WHERE org_id = $1",
      [org_id]
    );

    return reply.send({
      events: result.rows,
      total: Number(countResult.rows[0]?.total ?? 0),
      limit: Number(limit),
      offset: Number(offset),
    });
  });
}
