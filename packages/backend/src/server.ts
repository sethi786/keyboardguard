import Fastify from "fastify";
import cors from "@fastify/cors";
import rateLimit from "@fastify/rate-limit";
import { policiesRoutes } from "./routes/policies.js";
import { auditRoutes } from "./routes/audit.js";
import { adminRoutes } from "./routes/admin.js";

const app = Fastify({
  logger: {
    level: process.env["LOG_LEVEL"] ?? "info",
  },
});

// ── Plugins ──────────────────────────────────────────────────────────────────

await app.register(cors, {
  origin: process.env["ALLOWED_ORIGINS"]?.split(",") ?? false,
  methods: ["GET", "POST", "PUT", "DELETE"],
});

await app.register(rateLimit, {
  max: 200,
  timeWindow: "1 minute",
});

// ── Routes ───────────────────────────────────────────────────────────────────

await app.register(policiesRoutes);
await app.register(auditRoutes);
await app.register(adminRoutes);

// ── Health ───────────────────────────────────────────────────────────────────

app.get("/health", async () => ({ status: "ok", ts: new Date().toISOString() }));

// ── Start ────────────────────────────────────────────────────────────────────

const port = Number(process.env["PORT"] ?? 3000);
const host = process.env["HOST"] ?? "0.0.0.0";

try {
  await app.listen({ port, host });
  app.log.info(`KeyboardGuard backend listening on ${host}:${port}`);
} catch (err) {
  app.log.error(err);
  process.exit(1);
}
