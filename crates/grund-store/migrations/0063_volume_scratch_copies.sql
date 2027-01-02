-- 0063_volume_scratch_copies.sql: scratch copies (grund-docs
-- design/volume-scratch-copies.md). grund_volume_copies projects each
-- copy's `Leased` events: what it is a copy of, the one stack that may
-- claim it, and when it expires. Whether a lease is live is read from the
-- copy's own row in grund_volumes, so deleting the copy ends it.
-- grund_volume_copy_audit records who restored, renewed or discarded a
-- copy and when grund expired it; actor is NULL for grund itself.
CREATE TABLE grund_volume_copies (
    volume_id        UUID        PRIMARY KEY,
    organisation_id  UUID        NOT NULL,
    source_volume_id UUID        NOT NULL,
    snapshot_id      TEXT        NOT NULL,
    stack_name       TEXT COLLATE "C" NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    leased_by        UUID        NOT NULL,
    leased_at        TIMESTAMPTZ NOT NULL,
    stream_version   BIGINT      NOT NULL
);
CREATE INDEX grund_volume_copies_expiry_idx ON grund_volume_copies (expires_at);
CREATE INDEX grund_volume_copies_stack_idx ON grund_volume_copies (organisation_id, stack_name);

CREATE TABLE grund_volume_copy_audit (
    organisation_id  UUID        NOT NULL,
    audit_id         UUID        NOT NULL,
    actor            UUID,
    action           TEXT        NOT NULL CHECK (action IN ('restore', 'renew', 'discard', 'expire')),
    volume_id        UUID        NOT NULL,
    copy_name        TEXT COLLATE "C" NOT NULL,
    source_volume_id UUID        NOT NULL,
    source_name      TEXT COLLATE "C" NOT NULL,
    snapshot_id      TEXT        NOT NULL,
    stack_name       TEXT COLLATE "C" NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    occurred_at      TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organisation_id, audit_id)
);
