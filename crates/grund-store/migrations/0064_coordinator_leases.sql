-- 0064_coordinator_leases.sql: one stack coordinator per organisation
-- (grund-docs design/stack-coordinator-ownership.md). A replica coordinates
-- an organisation's stacks only while it holds that organisation's lease:
-- `holder` is the replica's random id for its process lifetime, and the
-- lease is free once `leased_until` has passed. A turn that acts holds the
-- row FOR SHARE while it re-checks the lease, so a takeover waits for it.
CREATE TABLE grund_coordinator_leases (
    organisation_id UUID        PRIMARY KEY,
    holder          UUID        NOT NULL,
    leased_until    TIMESTAMPTZ NOT NULL
);
