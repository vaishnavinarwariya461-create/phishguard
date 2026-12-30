-- PhishGuard PostgreSQL / Supabase Compatible Schema
-- Matches Phase 3 & Phase 4 requirements for Users and URL_Analysis tables

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS "Users" (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS "URL_Analysis" (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES "Users"(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  normalized_url TEXT NOT NULL,
  hostname TEXT NOT NULL,
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Medium', 'High', 'Critical')),
  findings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  recommendations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pg_url_analysis_user_created
  ON "URL_Analysis" (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS "Sessions" (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES "Users"(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Optional Supabase Row-Level Security (RLS) policies when using Supabase Auth
ALTER TABLE "Users" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "URL_Analysis" ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can read own profile"
  ON "Users" FOR SELECT
  USING (auth.uid() = id);

CREATE POLICY "Users can read own scan history"
  ON "URL_Analysis" FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can insert own scan results"
  ON "URL_Analysis" FOR INSERT
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users can delete own scan results"
  ON "URL_Analysis" FOR DELETE
  USING (auth.uid() = user_id);
