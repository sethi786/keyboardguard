import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { v4 as uuidv4 } from "uuid";
import { getPool } from "../db/client.js";
import { generateKeyPair } from "../services/policy-signer.js";

const OrgCreateSchema = z.object({
  name: z.string().min(1),
  domain: z.string().min(3),
  azure_tenant_id: z.string().optional(),
  google_customer_id: z.string().optional(),
});

export async function adminRoutes(app: FastifyInstance): Promise<void> {
  /**
   * POST /admin/orgs
   * Onboard a new organization. Generates a fresh Ed25519 key pair.
   * The private key is returned ONCE and must be stored securely by the caller.
   */
  app.post<{ Body: unknown }>("/admin/orgs", async (request, reply) => {
    const parsed = OrgCreateSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: parsed.error.format() });
    }

    const { name, domain, azure_tenant_id, google_customer_id } = parsed.data;
    const { privateKeyHex, publicKeyBase64 } = await generateKeyPair();
    const id = uuidv4();
    const pool = getPool();

    await pool.query(
      `INSERT INTO organizations
         (id, name, domain, azure_tenant_id, google_customer_id, policy_public_key)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, name, domain, azure_tenant_id ?? null, google_customer_id ?? null, publicKeyBase64]
    );

    // Return private key ONCE — caller must store it securely (e.g. in KMS)
    return reply.status(201).send({
      org: { id, name, domain, policy_public_key: publicKeyBase64 },
      private_key_hex: privateKeyHex,
      warning:
        "Store private_key_hex in your KMS immediately. It will not be shown again.",
    });
  });

  /**
   * GET /admin/orgs/:org_id
   * Get org details.
   */
  app.get<{ Params: { org_id: string } }>(
    "/admin/orgs/:org_id",
    async (request, reply) => {
      const pool = getPool();
      const result = await pool.query(
        "SELECT id, name, domain, azure_tenant_id, google_customer_id, policy_public_key, created_at FROM organizations WHERE id = $1",
        [request.params.org_id]
      );
      if (result.rows.length === 0) {
        return reply.status(404).send({ error: "Not found" });
      }
      return reply.send(result.rows[0]);
    }
  );

  /**
   * GET /admin/analytics/:org_id/summary
   * Violation summary for the admin dashboard.
   */
  app.get<{ Params: { org_id: string }; Querystring: { days?: string } }>(
    "/admin/analytics/:org_id/summary",
    async (request, reply) => {
      const { org_id } = request.params;
      const days = Math.min(Number(request.query.days ?? "30"), 90);
      const pool = getPool();

      const [bySeverity, byPlatform, byRule, trend] = await Promise.all([
        pool.query(
          `SELECT severity, COUNT(*) as count
           FROM audit_events
           WHERE org_id = $1 AND occurred_at > now() - ($2 || ' days')::interval
           GROUP BY severity`,
          [org_id, days]
        ),
        pool.query(
          `SELECT platform, COUNT(*) as count
           FROM audit_events
           WHERE org_id = $1 AND occurred_at > now() - ($2 || ' days')::interval
           GROUP BY platform
           ORDER BY count DESC`,
          [org_id, days]
        ),
        pool.query(
          `SELECT rule_id, COUNT(*) as count
           FROM audit_events
           WHERE org_id = $1 AND occurred_at > now() - ($2 || ' days')::interval
           GROUP BY rule_id
           ORDER BY count DESC
           LIMIT 10`,
          [org_id, days]
        ),
        pool.query(
          `SELECT date_trunc('day', occurred_at) as day, severity, COUNT(*) as count
           FROM audit_events
           WHERE org_id = $1 AND occurred_at > now() - ($2 || ' days')::interval
           GROUP BY day, severity
           ORDER BY day`,
          [org_id, days]
        ),
      ]);

      return reply.send({
        period_days: days,
        by_severity: bySeverity.rows,
        by_platform: byPlatform.rows,
        top_rules: byRule.rows,
        daily_trend: trend.rows,
      });
    }
  );
}
