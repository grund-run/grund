-- An organisation's secrets (grund-docs design/org-secrets.md). A secret has
-- an immutable id, so its name can change without re-encrypting; stacks
-- reference it by name. Each version is envelope-encrypted: a random
-- 256-bit data key (DEK) seals the value with AES-256-GCM, associated data
-- `org_id|secret_id|version`, and is stored only wrapped by the server's
-- key-encryption key (KEK), derived from the instance secret key and never
-- in the database. kek_id fingerprints the KEK a row is wrapped with, so a
-- row under another key fails closed and a future rotation can find the
-- rows to rewrap. A new value is a new version; versions
-- are never overwritten, and unpinned older ones may be pruned.
CREATE TABLE grund_organisation_secrets (
    secret_id       UUID        PRIMARY KEY,
    organisation_id UUID        NOT NULL REFERENCES grund_organisations(organisation_id),
    name            TEXT COLLATE "C" NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    created_by      UUID        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organisation_id, name)
);

CREATE TABLE grund_organisation_secret_versions (
    secret_id   UUID        NOT NULL REFERENCES grund_organisation_secrets(secret_id) ON DELETE CASCADE,
    version     INTEGER     NOT NULL CHECK (version > 0),
    kek_id      TEXT        NOT NULL CHECK (kek_id ~ '^[a-z0-9-]{1,32}$'),
    wrapped_dek BYTEA       NOT NULL CHECK (octet_length(wrapped_dek) <= 128),
    ciphertext  BYTEA       NOT NULL CHECK (octet_length(ciphertext) <= 65600),
    created_by  UUID        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (secret_id, version)
);
CREATE INDEX grund_organisation_secret_versions_kek_idx
    ON grund_organisation_secret_versions (kek_id);

-- Who set, renamed, deleted, pruned or referenced which secret, and when.
-- Never a value.
CREATE TABLE grund_organisation_secret_audit (
    organisation_id UUID        NOT NULL REFERENCES grund_organisations(organisation_id),
    audit_id        UUID        NOT NULL,
    actor           UUID        NOT NULL,
    action          TEXT        NOT NULL CHECK (action IN ('set', 'rename', 'delete', 'prune', 'reference')),
    secret_id       UUID        NOT NULL,
    name            TEXT COLLATE "C" NOT NULL,
    version         INTEGER     CHECK (version > 0),
    detail          TEXT        NOT NULL DEFAULT '' CHECK (octet_length(detail) <= 200),
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organisation_id, audit_id)
);
