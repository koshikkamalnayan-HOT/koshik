-- ============================================================================
-- Koshik — Defensive Security Auditor & Auto-Fix Platform
-- Supabase PostgreSQL Schema with Strict Row-Level Security (RLS)
-- ============================================================================
-- All user-scoped tables enable AND force RLS (`FORCE ROW LEVEL SECURITY`)
-- so table owners and SECURITY DEFINER contexts cannot accidentally bypass
-- tenant boundaries. Never trust mutable `user_metadata` in policies.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. verified_domains (Part 2: Domain Ownership Verification Gate)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.verified_domains (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL,
  domain TEXT NOT NULL,
  method TEXT NOT NULL CHECK (method IN ('dns-txt', 'html-meta', 'well-known')),
  token TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'verified', 'failed', 'expired')),
  verified_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT verified_domains_user_domain_unique UNIQUE (user_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_verified_domains_user_id
  ON public.verified_domains (user_id);

-- ----------------------------------------------------------------------------
-- 2. connected_repos (Part 2: Authorized GitHub & Local Workspaces)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.connected_repos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('github', 'local')),
  repo_full_name_or_path TEXT NOT NULL,
  default_branch TEXT NOT NULL DEFAULT 'main',
  permission_level TEXT NOT NULL CHECK (permission_level IN ('admin', 'push', 'local-owner')),
  verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT connected_repos_user_provider_target_unique
    UNIQUE (user_id, provider, repo_full_name_or_path)
);

CREATE INDEX IF NOT EXISTS idx_connected_repos_user_id
  ON public.connected_repos (user_id);

-- ----------------------------------------------------------------------------
-- 3. scan_runs (Parts 3 & 4: Passive URL & Static Code Audit Runs)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.scan_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL,
  target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'repo')),
  target_id UUID NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  score INTEGER CHECK (score IS NULL OR (score >= 0 AND score <= 100)),
  summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_user_id
  ON public.scan_runs (user_id);

-- ----------------------------------------------------------------------------
-- 4. scan_findings (Part 4 & 5: Normalized & Triaged Security Findings)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.scan_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_run_id UUID NOT NULL REFERENCES public.scan_runs (id) ON DELETE CASCADE,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  owasp_category TEXT,
  rule_id TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line_start INTEGER NOT NULL CHECK (line_start >= 1),
  title TEXT NOT NULL,
  evidence_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL CHECK (
    status IN (
      'open',
      'in_progress',
      'resolved',
      'false_positive',
      'candidate',
      'confirmed',
      'disputed',
      'refuted'
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_run_id
  ON public.scan_findings (scan_run_id);

-- ----------------------------------------------------------------------------
-- 5. patch_proposals (Part 6: Approval-Gated PR Remediation Proposals)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.patch_proposals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  finding_id UUID NOT NULL REFERENCES public.scan_findings (id) ON DELETE CASCADE,
  diff_text TEXT NOT NULL,
  approved_by_user BOOLEAN NOT NULL DEFAULT FALSE,
  pr_url TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending_approval', 'approved', 'rejected', 'pr_opened')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_patch_proposals_finding_id
  ON public.patch_proposals (finding_id);

-- ============================================================================
-- Strict Row-Level Security (RLS) + Privilege Hardening
-- ============================================================================

REVOKE ALL ON TABLE
  public.verified_domains,
  public.connected_repos,
  public.scan_runs,
  public.scan_findings,
  public.patch_proposals
FROM PUBLIC, anon;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.verified_domains,
  public.connected_repos,
  public.scan_runs,
  public.scan_findings,
  public.patch_proposals
TO authenticated;

ALTER TABLE public.verified_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.verified_domains FORCE ROW LEVEL SECURITY;

ALTER TABLE public.connected_repos ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.connected_repos FORCE ROW LEVEL SECURITY;

ALTER TABLE public.scan_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE public.scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_findings FORCE ROW LEVEL SECURITY;

ALTER TABLE public.patch_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.patch_proposals FORCE ROW LEVEL SECURITY;

-- verified_domains policies
CREATE POLICY verified_domains_select_own ON public.verified_domains
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY verified_domains_insert_own ON public.verified_domains
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY verified_domains_update_own ON public.verified_domains
  FOR UPDATE TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY verified_domains_delete_own ON public.verified_domains
  FOR DELETE TO authenticated
  USING (auth.uid() = user_id);

-- connected_repos policies
CREATE POLICY connected_repos_select_own ON public.connected_repos
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY connected_repos_insert_own ON public.connected_repos
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY connected_repos_update_own ON public.connected_repos
  FOR UPDATE TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY connected_repos_delete_own ON public.connected_repos
  FOR DELETE TO authenticated
  USING (auth.uid() = user_id);

-- scan_runs policies
CREATE POLICY scan_runs_select_own ON public.scan_runs
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY scan_runs_insert_own ON public.scan_runs
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY scan_runs_update_own ON public.scan_runs
  FOR UPDATE TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY scan_runs_delete_own ON public.scan_runs
  FOR DELETE TO authenticated
  USING (auth.uid() = user_id);

-- scan_findings policies (scoped via parent scan_runs.user_id)
CREATE POLICY scan_findings_select_own ON public.scan_findings
  FOR SELECT TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.scan_runs sr
      WHERE sr.id = scan_findings.scan_run_id
        AND sr.user_id = auth.uid()
    )
  );

CREATE POLICY scan_findings_insert_own ON public.scan_findings
  FOR INSERT TO authenticated
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM public.scan_runs sr
      WHERE sr.id = scan_findings.scan_run_id
        AND sr.user_id = auth.uid()
    )
  );

CREATE POLICY scan_findings_update_own ON public.scan_findings
  FOR UPDATE TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.scan_runs sr
      WHERE sr.id = scan_findings.scan_run_id
        AND sr.user_id = auth.uid()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM public.scan_runs sr
      WHERE sr.id = scan_findings.scan_run_id
        AND sr.user_id = auth.uid()
    )
  );

CREATE POLICY scan_findings_delete_own ON public.scan_findings
  FOR DELETE TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.scan_runs sr
      WHERE sr.id = scan_findings.scan_run_id
        AND sr.user_id = auth.uid()
    )
  );

-- patch_proposals policies (scoped via finding -> parent scan_runs.user_id)
CREATE POLICY patch_proposals_select_own ON public.patch_proposals
  FOR SELECT TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.scan_findings sf
      JOIN public.scan_runs sr ON sr.id = sf.scan_run_id
      WHERE sf.id = patch_proposals.finding_id
        AND sr.user_id = auth.uid()
    )
  );

CREATE POLICY patch_proposals_insert_own ON public.patch_proposals
  FOR INSERT TO authenticated
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM public.scan_findings sf
      JOIN public.scan_runs sr ON sr.id = sf.scan_run_id
      WHERE sf.id = patch_proposals.finding_id
        AND sr.user_id = auth.uid()
    )
  );

CREATE POLICY patch_proposals_update_own ON public.patch_proposals
  FOR UPDATE TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.scan_findings sf
      JOIN public.scan_runs sr ON sr.id = sf.scan_run_id
      WHERE sf.id = patch_proposals.finding_id
        AND sr.user_id = auth.uid()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM public.scan_findings sf
      JOIN public.scan_runs sr ON sr.id = sf.scan_run_id
      WHERE sf.id = patch_proposals.finding_id
        AND sr.user_id = auth.uid()
    )
  );

CREATE POLICY patch_proposals_delete_own ON public.patch_proposals
  FOR DELETE TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.scan_findings sf
      JOIN public.scan_runs sr ON sr.id = sf.scan_run_id
      WHERE sf.id = patch_proposals.finding_id
        AND sr.user_id = auth.uid()
    )
  );
