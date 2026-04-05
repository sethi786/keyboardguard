-- KeyboardGuard database schema
-- Run with: psql $DATABASE_URL -f schema.sql

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ─── Organizations ───────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS organizations (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name                TEXT NOT NULL,
  domain              TEXT NOT NULL UNIQUE,
  azure_tenant_id     TEXT,
  google_customer_id  TEXT,
  policy_public_key   TEXT NOT NULL,   -- Ed25519 public key, base64
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─── Users ───────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS org_members (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email         TEXT NOT NULL,
  display_name  TEXT NOT NULL,
  roles         TEXT[] NOT NULL DEFAULT '{}',
  department    TEXT,
  is_admin      BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, email)
);

CREATE INDEX IF NOT EXISTS idx_org_members_org_id ON org_members(org_id);

-- ─── Policies ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS policies (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  version     BIGINT NOT NULL DEFAULT 1,
  payload     JSONB NOT NULL,           -- full policy JSON (rules, etc.)
  signature   TEXT NOT NULL,            -- Ed25519 signature, base64
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, version)
);

CREATE INDEX IF NOT EXISTS idx_policies_org_id ON policies(org_id);

-- ─── Audit Log ───────────────────────────────────────────────────────────────
-- Contains NO plaintext — only violation metadata.

CREATE TABLE IF NOT EXISTS audit_events (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  hashed_user_id      TEXT NOT NULL,    -- SHA-256 of user ID, never raw ID
  org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  policy_id           UUID NOT NULL,
  policy_version      BIGINT NOT NULL,
  rule_id             TEXT NOT NULL,
  severity            TEXT NOT NULL CHECK (severity IN ('log', 'warn', 'block')),
  occurred_at         TIMESTAMPTZ NOT NULL,
  server_received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  platform            TEXT NOT NULL,
  application         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_org_id    ON audit_events(org_id);
CREATE INDEX IF NOT EXISTS idx_audit_occurred  ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_severity  ON audit_events(severity);
CREATE INDEX IF NOT EXISTS idx_audit_rule_id   ON audit_events(rule_id);
