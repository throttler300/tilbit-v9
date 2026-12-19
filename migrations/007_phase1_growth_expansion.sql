-- Phase 1 Spec-Compliant Growth & Expansion Hooks (Additive Tier 2/3 Tables Only)
-- Zero changes to locked Draft 31 Tier 1 core tables (001-003 remain 100% untouched).
-- Strict TILE_ONLY / opaque-UUID privacy: zero user PII stored in demand signals or slice links.

CREATE TABLE coverage_demand_bounties (
  tile_morton_id TEXT NOT NULL CHECK (char_length(tile_morton_id) BETWEEN 6 AND 23),
  requested_layer TEXT NOT NULL,
  demand_count BIGINT NOT NULL DEFAULT 1 CHECK (demand_count >= 1),
  last_requested_at_us BIGINT NOT NULL,
  PRIMARY KEY (tile_morton_id, requested_layer)
);
CREATE INDEX idx_coverage_demand_rank
  ON coverage_demand_bounties(demand_count DESC, last_requested_at_us DESC);

CREATE TABLE viral_slice_links (
  slice_uri TEXT PRIMARY KEY CHECK (slice_uri LIKE 'tilbit://slice/%'),
  grant_id UUID NOT NULL UNIQUE REFERENCES grants(grant_id) ON DELETE CASCADE,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
  created_at_us BIGINT NOT NULL
);
CREATE INDEX idx_viral_slice_dataset ON viral_slice_links(dataset_id);
