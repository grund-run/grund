-- Which associated data a row's backup credentials are sealed under: 1 binds
-- the app that created the volume, 2 only the organisation and volume, so a
-- volume claimed by another app keeps opening them. Existing rows are 1.
-- Expand/contract: servers from this migration on read both and still write
-- 1; only a later release, once no server that reads just 1 may run or be
-- rolled back to, writes 2 and reseals the rest.
ALTER TABLE grund_volume_backup_configs
    ADD COLUMN credential_seal SMALLINT NOT NULL DEFAULT 1 CHECK (credential_seal IN (1, 2));
