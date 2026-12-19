-- Phase 1 Lean Launch Protocol (Additive Tier 2 Tables Only)
-- Zero changes to locked Draft 31 Tier 1 core tables (001-003 remain 100% untouched).
-- Adds:
--   1. Two-Tier vis=pub Layer Catalog & Lazy-Hydration Cache (USGS 3DEP LiDAR -> ECEF Parquet)
--   2. Give-to-Get Credits Ledger
--   3. One-Toggle Exhaust PII-Stripped Publication Audit
--   4. Contributor Royalties Metering Ledger

CREATE TABLE pub_layer_catalog (
  layer_id TEXT PRIMARY KEY,
  tier TEXT NOT NULL CHECK (tier IN ('TIER_A_PRELOADED', 'TIER_B_LAZY_HYDRATED')),
  title TEXT NOT NULL,
  source_authority TEXT NOT NULL,
  data_class CHAR(1) NOT NULL CHECK (data_class IN ('A', 'B')),
  advisory_only BOOLEAN NOT NULL DEFAULT FALSE,
  preloaded_record_count BIGINT NOT NULL DEFAULT 0 CHECK (preloaded_record_count >= 0),
  storage_bytes BIGINT NOT NULL DEFAULT 0 CHECK (storage_bytes >= 0),
  created_at_us BIGINT NOT NULL,
  updated_at_us BIGINT NOT NULL
);

CREATE TABLE pub_tile_hydration_cache (
  layer_id TEXT NOT NULL REFERENCES pub_layer_catalog(layer_id) ON DELETE CASCADE,
  tile_id TEXT NOT NULL,
  morton_prefix TEXT NOT NULL,
  source_uri TEXT NOT NULL,
  source_sha256 BYTEA NOT NULL CHECK (octet_length(source_sha256) = 32),
  parquet_object_key TEXT NOT NULL UNIQUE,
  parquet_sha256 BYTEA NOT NULL CHECK (octet_length(parquet_sha256) = 32),
  point_count INTEGER NOT NULL CHECK (point_count > 0),
  compressed_bytes INTEGER NOT NULL CHECK (compressed_bytes > 0),
  bbox_w DOUBLE PRECISION NOT NULL,
  bbox_s DOUBLE PRECISION NOT NULL,
  bbox_e DOUBLE PRECISION NOT NULL,
  bbox_n DOUBLE PRECISION NOT NULL,
  hydrated_at_us BIGINT NOT NULL,
  last_hit_at_us BIGINT NOT NULL,
  hit_count BIGINT NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
  PRIMARY KEY (layer_id, tile_id)
);
CREATE INDEX idx_pub_tile_hydration_morton ON pub_tile_hydration_cache(morton_prefix);

CREATE TABLE give_to_get_credits (
  account_id UUID PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
  free_pub_queries_used BIGINT NOT NULL DEFAULT 0 CHECK (free_pub_queries_used >= 0),
  free_pub_query_cap BIGINT NOT NULL DEFAULT 50000 CHECK (free_pub_query_cap >= 0),
  verified_uploads_count BIGINT NOT NULL DEFAULT 0 CHECK (verified_uploads_count >= 0),
  earned_enc_storage_bytes BIGINT NOT NULL DEFAULT 0 CHECK (earned_enc_storage_bytes >= 0),
  rate_limit_tier TEXT NOT NULL DEFAULT 'FREE_SANDBOX'
    CHECK (rate_limit_tier IN ('FREE_SANDBOX', 'CONTRIBUTOR_PLUS', 'VERIFIED_PRO')),
  rate_limit_qpm INTEGER NOT NULL DEFAULT 60 CHECK (rate_limit_qpm > 0),
  updated_at_us BIGINT NOT NULL
);

CREATE TABLE exhaust_publication_audit (
  audit_id UUID PRIMARY KEY,
  source_dataset_id UUID NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
  source_account_id UUID NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
  published_record_id UUID NOT NULL UNIQUE,
  target_layer_id TEXT NOT NULL REFERENCES pub_layer_catalog(layer_id),
  data_class CHAR(1) NOT NULL CHECK (data_class = 'A'),
  advisory_only BOOLEAN NOT NULL,
  stripped_fields_count INTEGER NOT NULL CHECK (stripped_fields_count >= 0),
  pii_scan_passed BOOLEAN NOT NULL CHECK (pii_scan_passed = TRUE),
  provenance_pubkey_id TEXT NOT NULL,
  morton_key TEXT NOT NULL,
  published_at_us BIGINT NOT NULL
);
CREATE INDEX idx_exhaust_audit_dataset ON exhaust_publication_audit(source_dataset_id, published_at_us);

CREATE TABLE contributor_royalty_ledger (
  royalty_id UUID PRIMARY KEY,
  contributor_account_id UUID NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
  payer_account_id UUID NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
  tile_id TEXT NOT NULL,
  layer_id TEXT NOT NULL REFERENCES pub_layer_catalog(layer_id),
  precision_tier TEXT NOT NULL CHECK (precision_tier IN (
    'FRESH_LIDAR',
    'UNDERGROUND_UTILITY',
    'RTK_SURVEY'
  )),
  paid_query_micro_usd BIGINT NOT NULL CHECK (paid_query_micro_usd > 0),
  royalty_bps INTEGER NOT NULL CHECK (royalty_bps BETWEEN 1 AND 10000),
  contributor_share_micro_usd BIGINT NOT NULL CHECK (contributor_share_micro_usd >= 0),
  query_ref_id TEXT NOT NULL UNIQUE,
  created_at_us BIGINT NOT NULL
);
CREATE INDEX idx_royalty_contributor ON contributor_royalty_ledger(contributor_account_id, created_at_us);
CREATE INDEX idx_royalty_tile ON contributor_royalty_ledger(layer_id, tile_id);
