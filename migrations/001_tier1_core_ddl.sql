-- Verbatim from /workspace/Tilbit_v9_Build_Spec_Draft31_LOCKED.md (§3 Core Kernel Schema)
-- Spec SHA-256: 33bfd0a1dc6030badcd3a612c5bfac348cd09c310645092e8b0bcf414730dc52
CREATE EXTENSION IF NOT EXISTS postgis;

CREATE TABLE accounts (
  account_id UUID PRIMARY KEY,
  tier TEXT NOT NULL CHECK (tier IN ('free','pro','enterprise')),
  daily_upload_bytes_cap BIGINT NOT NULL,
  daily_upload_bytes_used BIGINT NOT NULL DEFAULT 0,
  daily_files_cap INTEGER NOT NULL DEFAULT 5000,
  daily_files_used INTEGER NOT NULL DEFAULT 0,
  daily_datasets_used INTEGER NOT NULL DEFAULT 0 CHECK (daily_datasets_used >= 0),
  daily_events_used INTEGER NOT NULL DEFAULT 0 CHECK (daily_events_used >= 0),
  quota_day_utc DATE NOT NULL,
  created_at_us BIGINT NOT NULL
);

CREATE TABLE api_keys (
  key_id TEXT PRIMARY KEY,
  account_id UUID NOT NULL REFERENCES accounts(account_id),
  key_hmac_sha256 BYTEA NOT NULL,
  pepper_version SMALLINT NOT NULL,
  scopes TEXT[] NOT NULL,
  revoked_at_us BIGINT,
  created_at_us BIGINT NOT NULL
);
CREATE INDEX idx_api_keys_active ON api_keys(account_id) WHERE revoked_at_us IS NULL;

CREATE TABLE producer_pubkeys (
  pubkey_id UUID PRIMARY KEY,
  account_id UUID NOT NULL REFERENCES accounts(account_id),
  ed25519_pub_raw BYTEA NOT NULL CHECK (octet_length(ed25519_pub_raw) = 32),
  revoked_at_us BIGINT,
  created_at_us BIGINT NOT NULL
);
CREATE INDEX idx_prod_pubkeys_active ON producer_pubkeys(account_id) WHERE revoked_at_us IS NULL;

CREATE TABLE signing_keys (
  signing_kid TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('file_receipt','anchor_root','worm_control','catalog_root')),
  kms_key_arn TEXT NOT NULL,
  spki_der_b64 TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at_us BIGINT NOT NULL
);

CREATE TABLE datasets (
  dataset_id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES accounts(account_id),
  data_class CHAR(1) NOT NULL CHECK (data_class IN ('A','B')),
  visibility TEXT NOT NULL CHECK (visibility IN ('public','private','granted')),
  privacy_tier TEXT NOT NULL CHECK (privacy_tier IN ('NONE','COARSE_INDEX','TILE_ONLY')),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE','ERASING','ERASED')) DEFAULT 'ACTIVE',
  physical_cleanup_state TEXT NOT NULL CHECK (physical_cleanup_state IN ('NONE','PENDING','COMPLETE')) DEFAULT 'NONE',
  dek_write_fence_gen BIGINT NOT NULL DEFAULT 1 CHECK (dek_write_fence_gen >= 1),
  created_at_us BIGINT NOT NULL,
  UNIQUE (dataset_id, owner_id, data_class, visibility, privacy_tier),
  CHECK ((visibility = 'public' AND privacy_tier = 'NONE') OR (visibility IN ('private','granted') AND privacy_tier IN ('COARSE_INDEX','TILE_ONLY')))
);
CREATE OR REPLACE FUNCTION enforce_dataset_immutable_cols() RETURNS TRIGGER AS $$
BEGIN
  IF NEW.owner_id <> OLD.owner_id OR NEW.visibility <> OLD.visibility OR NEW.privacy_tier <> OLD.privacy_tier OR NEW.data_class <> OLD.data_class THEN
    RAISE EXCEPTION 'datasets.owner_id, visibility, privacy_tier, and data_class are immutable';
  END IF;
  IF NEW.dek_write_fence_gen < OLD.dek_write_fence_gen THEN
    RAISE EXCEPTION 'datasets.dek_write_fence_gen is monotonically non-decreasing (never decreases)';
  END IF;
  IF NEW.status = 'ERASING' AND OLD.status = 'ACTIVE' AND NEW.dek_write_fence_gen <= OLD.dek_write_fence_gen THEN
    RAISE EXCEPTION 'ACTIVE -> ERASING must strictly increment datasets.dek_write_fence_gen';
  END IF;
  IF (OLD.status = 'ERASED' AND NEW.status <> 'ERASED') OR (OLD.status = 'ERASING' AND NEW.status = 'ACTIVE') OR (OLD.status = 'ACTIVE' AND NEW.status = 'ERASED') THEN
    RAISE EXCEPTION 'datasets.status transition ACTIVE -> ERASING -> ERASED is strictly monotonic (no direct ACTIVE -> ERASED)';
  END IF;
  IF (OLD.physical_cleanup_state = 'COMPLETE' AND NEW.physical_cleanup_state <> 'COMPLETE') OR (OLD.physical_cleanup_state = 'PENDING' AND NEW.physical_cleanup_state = 'NONE') OR (NEW.status = 'ACTIVE' AND NEW.physical_cleanup_state <> 'NONE') THEN
    RAISE EXCEPTION 'datasets.physical_cleanup_state transition NONE -> PENDING -> COMPLETE is strictly monotonic';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_datasets_immutable BEFORE UPDATE ON datasets FOR EACH ROW EXECUTE FUNCTION enforce_dataset_immutable_cols();

CREATE TABLE parquet_files (
  file_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  owner_id UUID NOT NULL REFERENCES accounts(account_id),
  upload_id UUID,
  attempt_id UUID NOT NULL,
  created_by_compaction_id UUID,
  is_original_ingest BOOLEAN NOT NULL,
  data_class CHAR(1) NOT NULL CHECK (data_class IN ('A','B')),
  visibility TEXT NOT NULL CHECK (visibility IN ('public','private','granted')),
  privacy_tier TEXT NOT NULL CHECK (privacy_tier IN ('NONE','COARSE_INDEX','TILE_ONLY')),
  dim TEXT NOT NULL CHECK (dim IN ('2d','3d')),
  primary_tile TEXT NOT NULL,
  ym TEXT NOT NULL,
  r2_parquet_key TEXT NOT NULL UNIQUE,
  r2_merkle_key TEXT NOT NULL UNIQUE,
  dek_id UUID,
  dek_purpose TEXT GENERATED ALWAYS AS (CASE WHEN dek_id IS NOT NULL THEN 'parquet_file' END) STORED,
  file_nonce_prefix_b64 TEXT,
  row_count INTEGER NOT NULL CHECK (row_count >= 1),
  byte_size BIGINT NOT NULL CHECK (byte_size >= 1),
  file_sha256 TEXT NOT NULL,
  file_merkle_root TEXT NOT NULL,
  file_receipt_sig_b64 TEXT NOT NULL,
  signing_kid TEXT NOT NULL REFERENCES signing_keys(signing_kid),
  lon_min DOUBLE PRECISION, lon_max DOUBLE PRECISION,
  lat_min DOUBLE PRECISION, lat_max DOUBLE PRECISION,
  state TEXT NOT NULL CHECK (state IN ('COMMITTED','COMPACTED_REPLACED','MISSING_DR','MISSING_KEY','PURGED')),
  replaced_at_us BIGINT,
  replaced_by_compaction_id UUID,
  anchor_date DATE,
  ingest_anchor_seq BIGINT,
  commit_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
  receipted_xid xid8,
  worm_receipt_written BOOLEAN NOT NULL DEFAULT FALSE,
  s3_dr_mirrored BOOLEAN NOT NULL DEFAULT FALSE,
  created_at_us BIGINT NOT NULL,
  UNIQUE (file_id, dataset_id),
  UNIQUE (file_id, dataset_id, is_original_ingest),
  FOREIGN KEY (dataset_id, owner_id, data_class, visibility, privacy_tier) REFERENCES datasets(dataset_id, owner_id, data_class, visibility, privacy_tier),
  CHECK (is_original_ingest = (created_by_compaction_id IS NULL)),
  CHECK ((visibility = 'public' AND dek_id IS NULL AND file_nonce_prefix_b64 IS NULL)
      OR (visibility IN ('private','granted') AND dek_id IS NOT NULL AND file_nonce_prefix_b64 IS NOT NULL)),
  CHECK ((privacy_tier <> 'TILE_ONLY') OR (lon_min IS NULL AND lon_max IS NULL AND lat_min IS NULL AND lat_max IS NULL)),
  CHECK (file_sha256 ~ '^[0-9a-f]{64}$' AND file_merkle_root ~ '^[0-9a-f]{64}$'),
  CHECK (file_nonce_prefix_b64 IS NULL OR length(file_nonce_prefix_b64) BETWEEN 12 AND 24)
);
CREATE INDEX idx_pf_ds_state ON parquet_files(dataset_id, state);
CREATE INDEX idx_pf_compact_gc ON parquet_files(state, is_original_ingest, replaced_at_us) WHERE state = 'COMPACTED_REPLACED';
CREATE INDEX idx_pf_compact_cand ON parquet_files(dataset_id, dim, primary_tile, ym, created_at_us) WHERE state = 'COMMITTED';
CREATE INDEX idx_pf_receipt_pending ON parquet_files(created_at_us) WHERE state = 'COMMITTED' AND worm_receipt_written = FALSE;

CREATE TABLE grants (
  grant_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  grantee_account_id UUID NOT NULL REFERENCES accounts(account_id),
  allowed_classes TEXT[] NOT NULL CHECK (cardinality(allowed_classes) >= 1 AND allowed_classes <@ ARRAY['A','B']),
  allowed_visibilities TEXT[] NOT NULL DEFAULT ARRAY['granted'] CHECK (allowed_visibilities = ARRAY['granted']),
  bbox_w DOUBLE PRECISION NOT NULL, bbox_s DOUBLE PRECISION NOT NULL,
  bbox_e DOUBLE PRECISION NOT NULL, bbox_n DOUBLE PRECISION NOT NULL,
  z_min_m DOUBLE PRECISION, z_max_m DOUBLE PRECISION,
  expires_at_us BIGINT,
  revoked_at_us BIGINT,
  created_at_us BIGINT NOT NULL,
  CHECK (bbox_s <> 'NaN'::float8 AND bbox_n <> 'NaN'::float8 AND bbox_w <> 'NaN'::float8 AND bbox_e <> 'NaN'::float8 AND bbox_s >= -90 AND bbox_n <= 90 AND bbox_s <= bbox_n AND bbox_w >= -180 AND bbox_w <= 180 AND bbox_e >= -180 AND bbox_e <= 180 AND bbox_w <> bbox_e),
  CHECK ((z_min_m IS NULL OR (z_min_m <> 'NaN'::float8 AND z_min_m > '-Infinity'::float8 AND z_min_m < 'Infinity'::float8)) AND (z_max_m IS NULL OR (z_max_m <> 'NaN'::float8 AND z_max_m > '-Infinity'::float8 AND z_max_m < 'Infinity'::float8)) AND (z_min_m IS NULL OR z_max_m IS NULL OR z_min_m <= z_max_m))
);
CREATE INDEX idx_grants_active ON grants(grantee_account_id, dataset_id) WHERE revoked_at_us IS NULL;
CREATE INDEX idx_grants_ds ON grants(dataset_id);
CREATE OR REPLACE FUNCTION enforce_grant_dataset_visibility() RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND (NEW.dataset_id <> OLD.dataset_id OR NEW.grantee_account_id <> OLD.grantee_account_id) THEN
    RAISE EXCEPTION 'grants.dataset_id and grantee_account_id are immutable';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.revoked_at_us IS NOT NULL AND NEW.revoked_at_us IS NULL THEN
    RAISE EXCEPTION 'grants.revoked_at_us cannot be cleared once revoked';
  END IF;
  IF TG_OP = 'INSERT' THEN
    PERFORM 1 FROM datasets WHERE dataset_id = NEW.dataset_id AND visibility = 'granted' AND status = 'ACTIVE' FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'grants require an ACTIVE dataset with visibility = granted';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_grants_vis BEFORE INSERT OR UPDATE ON grants FOR EACH ROW EXECUTE FUNCTION enforce_grant_dataset_visibility();

CREATE TABLE dek_registry (
  dek_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  file_id UUID,
  purpose TEXT NOT NULL CHECK (purpose IN ('parquet_file','annotation_archive','receipt_archive')),
  data_class CHAR(1) NOT NULL CHECK (data_class IN ('A','B')),
  write_fence_gen BIGINT NOT NULL,
  r2_key_path TEXT NOT NULL UNIQUE,
  s3_dr_key_path TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK (state IN ('ACTIVE','ROTATED','ARCHIVED','EXPIRED','ERASED')),
  encryption_count BIGINT NOT NULL DEFAULT 0 CHECK (encryption_count >= 0 AND encryption_count <= 1073741824),
  created_at_us BIGINT NOT NULL,
  UNIQUE (dek_id, dataset_id, file_id, purpose, data_class),
  FOREIGN KEY (file_id, dataset_id) REFERENCES parquet_files(file_id, dataset_id) DEFERRABLE INITIALLY DEFERRED,
  CHECK ((purpose = 'parquet_file' AND file_id IS NOT NULL)
      OR (purpose IN ('annotation_archive','receipt_archive') AND file_id IS NULL))
);
-- parquet_file DEK + parquet_files rows insert in the same TX (deferrable); annotation_archive/receipt_archive rows have file_id IS NULL so PG skips the composite FK on pre-step inserts.
ALTER TABLE parquet_files ADD CONSTRAINT fk_pf_dek FOREIGN KEY (dek_id, dataset_id, file_id, dek_purpose, data_class) REFERENCES dek_registry(dek_id, dataset_id, file_id, purpose, data_class) DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX idx_dek_ds_state ON dek_registry(dataset_id, state);
CREATE OR REPLACE FUNCTION enforce_dek_dataset_encrypted() RETURNS TRIGGER AS $$
BEGIN
  -- visibility is immutable (trg_datasets_immutable); FOR KEY SHARE never blocks /erase Step 0 FOR NO KEY UPDATE
  PERFORM 1 FROM datasets WHERE dataset_id = NEW.dataset_id AND visibility IN ('private','granted') FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'dek_registry rows require a private or granted dataset (public datasets have zero DEKs)';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_dek_dataset_encrypted BEFORE INSERT OR UPDATE ON dek_registry FOR EACH ROW EXECUTE FUNCTION enforce_dek_dataset_encrypted();
CREATE UNIQUE INDEX idx_dek_one_active_file ON dek_registry(file_id) WHERE purpose = 'parquet_file' AND state = 'ACTIVE';
CREATE UNIQUE INDEX idx_dek_one_active_ds_purpose ON dek_registry(dataset_id, purpose, write_fence_gen) WHERE purpose IN ('annotation_archive','receipt_archive') AND state = 'ACTIVE';

CREATE TABLE event_log (
  event_id UUID PRIMARY KEY,
  anchor_seq BIGINT UNIQUE,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  event_type TEXT NOT NULL CHECK (event_type IN ('FILE_INGESTED','FILE_COMPACTED','RECORD_SUPERSEDED','RECORD_DISPUTED','RECORD_CORROBORATED','GRANT_REVOKED','DATASET_ERASED')),
  subject_file_id UUID,
  subject_record_id UUID,
  actor_account_id UUID REFERENCES accounts(account_id),
  idempotency_key TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  commit_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
  anchor_date DATE,
  worm_receipt_written BOOLEAN NOT NULL DEFAULT FALSE,
  created_at_us BIGINT NOT NULL,
  UNIQUE (dataset_id, idempotency_key),
  UNIQUE (event_id, dataset_id),
  FOREIGN KEY (subject_file_id, dataset_id) REFERENCES parquet_files(file_id, dataset_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX idx_ev_unanchored ON event_log(commit_xid, created_at_us, event_id) WHERE anchor_seq IS NULL;
CREATE INDEX idx_ev_ds ON event_log(dataset_id);
CREATE INDEX idx_ev_receipt_pending ON event_log(created_at_us) WHERE event_type IN ('RECORD_SUPERSEDED','RECORD_DISPUTED','RECORD_CORROBORATED') AND worm_receipt_written = FALSE;

CREATE TABLE merkle_roots (
  anchor_date DATE PRIMARY KEY,
  state TEXT NOT NULL CHECK (state IN ('PENDING','ANCHORED','ANCHORED_EMPTY')),
  leaf_count INTEGER NOT NULL CHECK (leaf_count >= 0),
  min_anchor_seq BIGINT,
  max_anchor_seq BIGINT,
  anchor_seq_list_sha256 TEXT NOT NULL,
  merkle_root TEXT,
  root_sig_b64 TEXT,
  signing_kid TEXT REFERENCES signing_keys(signing_kid),
  s3_worm_manifest_key TEXT,
  rekor_log_id_b64 TEXT,
  s3_worm_rekor_bundle_key TEXT,
  tsa_token_b64 TEXT,
  rekor_state TEXT NOT NULL DEFAULT 'NONE' CHECK (rekor_state IN ('NONE','SUBMITTING','SUBMITTED')),
  tsa_state TEXT NOT NULL DEFAULT 'NONE' CHECK (tsa_state IN ('NONE','SUBMITTED')),
  anchor_lease_owner TEXT,
  anchor_lease_expires_at_us BIGINT,
  last_known_tree_size BIGINT NOT NULL DEFAULT 0 CHECK (last_known_tree_size >= 0),
  created_at_us BIGINT NOT NULL,
  CHECK ((leaf_count = 0 AND min_anchor_seq IS NULL AND max_anchor_seq IS NULL) OR (leaf_count >= 1 AND min_anchor_seq IS NOT NULL AND max_anchor_seq IS NOT NULL AND max_anchor_seq - min_anchor_seq + 1 = leaf_count)),
  CHECK (
    (state = 'PENDING')
    OR (state = 'ANCHORED' AND leaf_count >= 1 AND merkle_root IS NOT NULL AND root_sig_b64 IS NOT NULL AND signing_kid IS NOT NULL AND s3_worm_manifest_key IS NOT NULL AND rekor_state = 'SUBMITTED' AND rekor_log_id_b64 IS NOT NULL AND s3_worm_rekor_bundle_key IS NOT NULL AND tsa_state = 'SUBMITTED' AND tsa_token_b64 IS NOT NULL)
    OR (state = 'ANCHORED_EMPTY' AND leaf_count = 0 AND merkle_root IS NULL AND root_sig_b64 IS NOT NULL AND signing_kid IS NOT NULL AND s3_worm_manifest_key IS NOT NULL AND rekor_state = 'SUBMITTED' AND rekor_log_id_b64 IS NOT NULL AND s3_worm_rekor_bundle_key IS NOT NULL AND tsa_state = 'SUBMITTED' AND tsa_token_b64 IS NOT NULL)
  )
);

CREATE TABLE record_locator (
  record_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  client_record_id TEXT CHECK (client_record_id IS NULL OR length(client_record_id) BETWEEN 1 AND 128),
  file_id UUID NOT NULL,
  row_index INTEGER NOT NULL CHECK (row_index >= 0),
  original_file_id UUID NOT NULL,
  orig_flag BOOLEAN GENERATED ALWAYS AS (TRUE) STORED,
  original_leaf_index INTEGER NOT NULL CHECK (original_leaf_index >= 0),
  original_payload_sha256 TEXT NOT NULL CHECK (original_payload_sha256 ~ '^([0-9a-f]{64}|erased:[0-9a-f-]{36})$'),
  record_commitment TEXT NOT NULL CHECK (record_commitment ~ '^([0-9a-f]{64}|erased:[0-9a-f-]{36})$'),
  updated_at_us BIGINT NOT NULL,
  UNIQUE (file_id, row_index),
  UNIQUE (original_file_id, original_leaf_index),
  FOREIGN KEY (file_id, dataset_id) REFERENCES parquet_files(file_id, dataset_id),
  UNIQUE (record_id, dataset_id),
  FOREIGN KEY (original_file_id, dataset_id, orig_flag) REFERENCES parquet_files(file_id, dataset_id, is_original_ingest)
);
CREATE INDEX idx_rl_file ON record_locator(file_id);
CREATE INDEX idx_rl_ds ON record_locator(dataset_id);
CREATE UNIQUE INDEX idx_rl_ds_client_rec ON record_locator(dataset_id, client_record_id) WHERE client_record_id IS NOT NULL;
CREATE OR REPLACE FUNCTION enforce_rl_row_index_bounds() RETURNS TRIGGER AS $$
DECLARE
  v_rc INTEGER;
  v_orc INTEGER;
BEGIN
  SELECT row_count INTO v_rc FROM parquet_files WHERE file_id = NEW.file_id AND dataset_id = NEW.dataset_id FOR SHARE;
  IF v_rc IS NULL OR NEW.row_index >= v_rc THEN
    RAISE EXCEPTION 'record_locator.row_index (%) must be < parquet_files.row_count (%)', NEW.row_index, v_rc;
  END IF;
  SELECT row_count INTO v_orc FROM parquet_files WHERE file_id = NEW.original_file_id AND dataset_id = NEW.dataset_id AND is_original_ingest = TRUE FOR SHARE;
  IF v_orc IS NULL OR NEW.original_leaf_index >= v_orc THEN
    RAISE EXCEPTION 'record_locator.original_leaf_index (%) must be < original parquet_files.row_count (%)', NEW.original_leaf_index, v_orc;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_rl_row_index_bounds BEFORE INSERT OR UPDATE ON record_locator FOR EACH ROW EXECUTE FUNCTION enforce_rl_row_index_bounds();
