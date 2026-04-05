import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { v4 as uuidv4 } from "uuid";
import { getPool } from "../db/client.js";
import { signPolicy } from "../services/policy-signer.js";
import type { Policy, Rule } from "@keyboardguard/shared";

const RuleSchema = z.object({
  rule_type: z.enum(["wordlist", "regex", "ml-category"]),
  severity: z.enum(["log", "warn", "block"]),
  patterns: z.array(z.string()).min(1),
  category: z.enum(["profanity", "hate-speech", "harassment", "pii", "custom"]),
  suggestion: z.string().optional(),
  exempt_roles: z.array(z.string()).default([]),
});

const UpsertPolicySchema = z.object({
  rules: z.array(RuleSchema),
});

export async function policiesRoutes(app: FastifyInstance): Promise<void> {
  /**
   * GET /policies/:org_id/latest
   * Returns the latest signed policy for an org.
   * Used by clients on startup and during periodic refresh.
   */
  app.get<{ Params: { org_id: string } }>(
    "/policies/:org_id/latest",
    async (request, reply) => {
      const { org_id } = request.params;
      const pool = getPool();

      const result = await pool.query(
        `SELECT id, org_id, version, payload, signature, updated_at
         FROM policies
         WHERE org_id = $1
         ORDER BY version DESC
         LIMIT 1`,
        [org_id]
      );

      if (result.rows.length === 0) {
        return reply.status(404).send({ error: "No policy found for org" });
      }

      const row = result.rows[0];
      const policy: Policy = {
        id: row.id,
        org_id: row.org_id,
        version: Number(row.version),
        rules: row.payload.rules,
        signature: row.signature,
        updated_at: row.updated_at.toISOString(),
      };

      return reply.send(policy);
    }
  );

  /**
   * POST /policies/:org_id
   * Create or update the policy for an org.
   * Requires admin JWT. Signs the policy with the org's private key.
   */
  app.post<{ Params: { org_id: string }; Body: unknown }>(
    "/policies/:org_id",
    async (request, reply) => {
      const { org_id } = request.params;
      const parsed = UpsertPolicySchema.safeParse(request.body);

      if (!parsed.success) {
        return reply.status(400).send({ error: parsed.error.format() });
      }

      const pool = getPool();

      // Fetch the org's signing key
      const orgResult = await pool.query(
        "SELECT id, policy_public_key FROM organizations WHERE id = $1",
        [org_id]
      );
      if (orgResult.rows.length === 0) {
        return reply.status(404).send({ error: "Organization not found" });
      }

      // Get the private key from env (keyed by org_id) — in production use HSM/KMS
      const privateKey = process.env[`ORG_PRIVATE_KEY_${org_id.replace(/-/g, "_")}`];
      if (!privateKey) {
        return reply
          .status(500)
          .send({ error: "Signing key not configured for org" });
      }

      // Get current version
      const versionResult = await pool.query(
        "SELECT COALESCE(MAX(version), 0) as max_version FROM policies WHERE org_id = $1",
        [org_id]
      );
      const nextVersion = Number(versionResult.rows[0].max_version) + 1;

      const rules: Rule[] = parsed.data.rules.map((r) => ({
        ...r,
        id: uuidv4(),
      }));

      const now = new Date().toISOString();
      const policyId = uuidv4();

      const unsignedPolicy: Policy = {
        id: policyId,
        org_id,
        version: nextVersion,
        signature: "",
        rules,
        updated_at: now,
      };

      const signedPolicy = await signPolicy(unsignedPolicy, privateKey);

      await pool.query(
        `INSERT INTO policies (id, org_id, version, payload, signature, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          signedPolicy.id,
          org_id,
          nextVersion,
          JSON.stringify({ rules }),
          signedPolicy.signature,
          now,
        ]
      );

      return reply.status(201).send(signedPolicy);
    }
  );
}
