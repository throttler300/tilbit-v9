-- Verbatim from /workspace/Tilbit_v9_Build_Spec_Draft31_LOCKED.md (§4 Operational Tables)
-- Spec SHA-256: 33bfd0a1dc6030badcd3a612c5bfac348cd09c310645092e8b0bcf414730dc52
CREATE SCHEMA IF NOT EXISTS metering;

CREATE TABLE schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at_us BIGINT NOT NULL
);

-- Operational per-dataset mutable policy counters decoupled from the immutable/erasure-fenced datasets row (eliminates lock-upgrade deadlocks on revoke/events and decouples Tier 3 quota ceilings from Part A DDL).
CREATE TABLE dataset_counters (
  dataset_id UUID PRIMARY KEY REFERENCES datasets(dataset_id),
  revocation_epoch BIGINT NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
  lifetime_grants_count INTEGER NOT NULL DEFAULT 0 CHECK (lifetime_grants_count >= 0),
  daily_events_used INTEGER NOT NULL DEFAULT 0 CHECK (daily_events_used >= 0),
  events_quota_day_utc DATE NOT NULL DEFAULT (timezone('UTC', now()))::date
);

-- Outward-snapped 0.5-deg cells (geo_cell_deg = 0.5, matching primary_tile resolution so a 10x10-deg polygon is <= 441 cells ((10/0.5 + 1)^2 accounting for boundary straddling), never 10^6, and TILE_ONLY leaks zero sub-tile location!): lon_cell = floor(lon/0.5)*0.5, lat_cell = floor(lat/0.5)*0.5 (COARSE_INDEX snaps bbox_w/s via floor and bbox_e/n via ceil, clamped to [-180,180]/[-90,90] — zero false-negative pruning!)
ALTER TABLE event_log ADD CONSTRAINT fk_ev_subject_record FOREIGN KEY (subject_record_id, dataset_id) REFERENCES record_locator(record_id, dataset_id) DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE parquet_file_tiles (
  geo_cell_deg TEXT NOT NULL CHECK (geo_cell_deg ~ '^T([0-6][0-9]{2}|7[01][0-9])_([0-2][0-9]{2}|3[0-5][0-9])$'),
  file_id UUID NOT NULL,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  PRIMARY KEY (geo_cell_deg, file_id),
  FOREIGN KEY (file_id, dataset_id) REFERENCES parquet_files(file_id, dataset_id) ON DELETE CASCADE
);
CREATE INDEX idx_pft_ds_cell ON parquet_file_tiles(dataset_id, geo_cell_deg);

CREATE TABLE upload_jobs (
  upload_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  owner_id UUID NOT NULL REFERENCES accounts(account_id),
  idempotency_key TEXT NOT NULL,
  staging_attempt_id UUID NOT NULL,
  processing_attempt_id UUID,
  data_class CHAR(1) NOT NULL CHECK (data_class IN ('A','B')),
  visibility TEXT NOT NULL CHECK (visibility IN ('public','private','granted')),
  privacy_tier TEXT NOT NULL CHECK (privacy_tier IN ('NONE','COARSE_INDEX','TILE_ONLY')),
  reserved_quota_bytes BIGINT NOT NULL CHECK (reserved_quota_bytes >= 0),
  quota_day_utc DATE NOT NULL,
  quota_refunded BOOLEAN NOT NULL DEFAULT FALSE,
  staging_r2_key TEXT,
  staging_etag TEXT,
  content_sha256 TEXT,
  enqueued_at_us BIGINT,
  state TEXT NOT NULL CHECK (state IN ('INIT','UPLOADED','PROCESSING','COMMITTED','FAILED','EXPIRED','CANCELLED')),
  lease_expires_at_us BIGINT,
  created_at_us BIGINT NOT NULL,
  updated_at_us BIGINT NOT NULL,
  UNIQUE (dataset_id, idempotency_key),
  UNIQUE (upload_id, dataset_id),
  FOREIGN KEY (dataset_id, owner_id, data_class, visibility, privacy_tier) REFERENCES datasets(dataset_id, owner_id, data_class, visibility, privacy_tier)
);
CREATE INDEX idx_uj_dispatch ON upload_jobs(created_at_us) WHERE state = 'UPLOADED' AND enqueued_at_us IS NULL;
CREATE INDEX idx_uj_state_upd ON upload_jobs(state, updated_at_us);

CREATE TABLE compaction_jobs (
  compaction_lock_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  old_file_ids UUID[] NOT NULL,
  new_file_ids UUID[],
  state TEXT NOT NULL CHECK (state IN ('RUNNING','COMMITTED','ABORTED','FAILED')),
  receipt_complete_xid xid8,
  lease_expires_at_us BIGINT NOT NULL,
  created_at_us BIGINT NOT NULL,
  updated_at_us BIGINT NOT NULL
);
CREATE UNIQUE INDEX idx_one_running_compaction ON compaction_jobs(dataset_id) WHERE state = 'RUNNING';

CREATE TABLE staging_dek_registry (
  upload_id UUID NOT NULL,
  staging_attempt_id UUID NOT NULL,
  dek_id UUID NOT NULL UNIQUE,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  write_fence_gen BIGINT NOT NULL,
  r2_key_path TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK (state IN ('PENDING','ACTIVE','FAILED','PURGED','ERASED')),
  created_at_us BIGINT NOT NULL,
  PRIMARY KEY (upload_id, staging_attempt_id),
  FOREIGN KEY (upload_id, dataset_id) REFERENCES upload_jobs(upload_id, dataset_id)
);
CREATE INDEX idx_sdek_state_cr ON staging_dek_registry(state, created_at_us);

CREATE TABLE event_annotations (
  event_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  annotation_sha256 TEXT NOT NULL,
  dek_id UUID REFERENCES dek_registry(dek_id),
  encrypted_envelope BYTEA CHECK (encrypted_envelope IS NULL OR octet_length(encrypted_envelope) <= 70000),
  plaintext_json TEXT CHECK (plaintext_json IS NULL OR octet_length(plaintext_json) <= 70000),
  s3_dr_mirror_key TEXT NOT NULL,
  archived_r2_key TEXT,
  s3_dr_archived BOOLEAN NOT NULL DEFAULT FALSE,
  created_at_us BIGINT NOT NULL,
  CHECK ((encrypted_envelope IS NOT NULL OR plaintext_json IS NOT NULL) OR (archived_r2_key IS NOT NULL AND s3_dr_archived = TRUE)),
  CHECK (NOT (encrypted_envelope IS NOT NULL AND plaintext_json IS NOT NULL)),
  CHECK (NOT s3_dr_archived OR archived_r2_key IS NOT NULL),
  FOREIGN KEY (event_id, dataset_id) REFERENCES event_log(event_id, dataset_id)
);
CREATE INDEX idx_ea_ds_cr ON event_annotations(dataset_id, created_at_us);
CREATE OR REPLACE FUNCTION enforce_event_annotation_visibility() RETURNS TRIGGER AS $$
DECLARE
  v_vis TEXT;
BEGIN
  -- visibility is immutable (trg_datasets_immutable); FOR KEY SHARE never blocks /erase Step 0 FOR NO KEY UPDATE
  SELECT visibility INTO v_vis FROM datasets WHERE dataset_id = NEW.dataset_id FOR KEY SHARE;
  IF v_vis = 'public' THEN
    IF NEW.dek_id IS NOT NULL OR NEW.encrypted_envelope IS NOT NULL OR (NEW.plaintext_json IS NULL AND NEW.s3_dr_archived = FALSE) THEN
      RAISE EXCEPTION 'public dataset event_annotations must have dek_id IS NULL, encrypted_envelope IS NULL, and plaintext_json (or s3_dr_archived=TRUE)';
    END IF;
  ELSIF v_vis IN ('private','granted') THEN
    IF NEW.dek_id IS NULL OR NEW.plaintext_json IS NOT NULL OR (NEW.encrypted_envelope IS NULL AND NEW.s3_dr_archived = FALSE) THEN
      RAISE EXCEPTION 'encrypted dataset event_annotations must have dek_id NOT NULL, plaintext_json IS NULL, and encrypted_envelope (or s3_dr_archived=TRUE)';
    END IF;
  ELSE
    RAISE EXCEPTION 'event_annotations dataset_id not found';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_ea_vis_match BEFORE INSERT OR UPDATE ON event_annotations FOR EACH ROW EXECUTE FUNCTION enforce_event_annotation_visibility();

CREATE TABLE record_status (
  record_id UUID PRIMARY KEY,
  dataset_id UUID NOT NULL REFERENCES datasets(dataset_id),
  superseded_by UUID,
  max_in_depth SMALLINT NOT NULL DEFAULT 0 CHECK (max_in_depth BETWEEN 0 AND 32),
  dispute_count INTEGER NOT NULL DEFAULT 0,
  corroborate_count INTEGER NOT NULL DEFAULT 0,
  updated_at_us BIGINT NOT NULL,
  CHECK (superseded_by IS NULL OR superseded_by <> record_id),
  FOREIGN KEY (record_id, dataset_id) REFERENCES record_locator(record_id, dataset_id),
  FOREIGN KEY (superseded_by, dataset_id) REFERENCES record_locator(record_id, dataset_id)
);
CREATE INDEX idx_rs_ds ON record_status(dataset_id);

CREATE TABLE record_event_dedup (
  record_id UUID NOT NULL,
  dataset_id UUID NOT NULL,
  actor_account_id UUID NOT NULL REFERENCES accounts(account_id),
  event_type TEXT NOT NULL CHECK (event_type IN ('RECORD_DISPUTED','RECORD_CORROBORATED')),
  created_at_us BIGINT NOT NULL,
  PRIMARY KEY (record_id, actor_account_id, event_type),
  FOREIGN KEY (record_id, dataset_id) REFERENCES record_locator(record_id, dataset_id) ON DELETE CASCADE
);
CREATE INDEX idx_red_ds ON record_event_dedup(dataset_id);

CREATE TABLE catalog_root_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  snapshot_seq BIGINT NOT NULL DEFAULT 0 CHECK (snapshot_seq >= 0),
  updated_at_us BIGINT NOT NULL
);

CREATE TABLE metering.usage_meter (
  meter_id BIGINT GENERATED ALWAYS AS IDENTITY,
  account_id UUID NOT NULL REFERENCES public.accounts(account_id),
  dataset_id UUID NOT NULL REFERENCES public.datasets(dataset_id),
  grant_id UUID REFERENCES public.grants(grant_id) ON DELETE SET NULL,
  op_type TEXT NOT NULL CHECK (op_type IN ('INGEST_BYTES','QUERY_BYTES','QUERY_ROWS')),
  units BIGINT NOT NULL CHECK (units >= 0),
  rows_returned BIGINT NOT NULL DEFAULT 0,
  day_utc DATE NOT NULL,
  created_at_us BIGINT NOT NULL,
  PRIMARY KEY (day_utc, meter_id)
) PARTITION BY RANGE (day_utc);
CREATE TABLE metering.usage_meter_default PARTITION OF metering.usage_meter DEFAULT;
CREATE INDEX idx_meter_day_ds ON metering.usage_meter(day_utc, dataset_id, grant_id);
CREATE INDEX idx_meter_acct_day ON metering.usage_meter(account_id, day_utc);

CREATE TABLE metering.metering_dedup (
  dedup_key TEXT PRIMARY KEY,
  request_hash TEXT NOT NULL,
  query_id UUID NOT NULL,
  status TEXT NOT NULL DEFAULT 'BILLED' CHECK (status IN ('BILLED','ALREADY_BILLED')),
  row_count BIGINT NOT NULL DEFAULT 0 CHECK (row_count >= 0),
  next_cursor TEXT,
  created_at_us BIGINT NOT NULL
);
CREATE INDEX idx_metering_dedup_created ON metering.metering_dedup(created_at_us);
