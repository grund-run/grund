-- 0059_volume_resources.sql: volumes as organisation resources (grund-docs
-- design/volumes.md). volume_name is unique among an organisation's live
-- volumes; a startup adoption names every existing volume through its
-- stream, so it is NULL only until then. app_id stays the current or last
-- consumer (backups, cleanup and agent tombstones key on it); claim_state
-- says whether that consumer still claims the volume.
ALTER TABLE grund_volumes ADD COLUMN volume_name TEXT COLLATE "C"
    CHECK (volume_name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');
ALTER TABLE grund_volumes ADD COLUMN reclaim TEXT NOT NULL DEFAULT 'retain'
    CHECK (reclaim IN ('retain', 'delete'));
ALTER TABLE grund_volumes ADD COLUMN claim_state TEXT NOT NULL DEFAULT 'claimed'
    CHECK (claim_state IN ('claimed', 'released', 'available'));
ALTER TABLE grund_volumes ADD COLUMN stack_id UUID;
ALTER TABLE grund_volumes ADD COLUMN service TEXT;
CREATE UNIQUE INDEX grund_volumes_org_live_name_idx ON grund_volumes (organisation_id, volume_name)
    WHERE status <> 'deleted' AND volume_name IS NOT NULL;
CREATE INDEX grund_volumes_unnamed_idx ON grund_volumes (organisation_id, volume_id)
    WHERE volume_name IS NULL AND status <> 'deleted';
