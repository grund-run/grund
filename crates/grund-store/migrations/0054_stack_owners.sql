-- 0054_stack_owners.sql: declarative stack ownership (grund-docs
-- design/declarative-stacks.md §4). The first Forest release of a stack
-- records its owner (forest organisation, project, destination); releases
-- from another owner are refused. Hand-made stacks have no row until their
-- first release carrying an owner adopts them. The latest release and commit
-- are shown on the dashboard and in the CLI.
CREATE TABLE grund_stack_owners (
    organisation_id UUID NOT NULL,
    stack_id UUID NOT NULL,
    forest_organisation TEXT NOT NULL CHECK (length(forest_organisation) BETWEEN 1 AND 128),
    project TEXT NOT NULL CHECK (length(project) BETWEEN 1 AND 128),
    destination TEXT NOT NULL CHECK (length(destination) BETWEEN 1 AND 100),
    release_name TEXT NOT NULL DEFAULT '' CHECK (length(release_name) <= 128),
    commit_sha TEXT NOT NULL DEFAULT '' CHECK (length(commit_sha) <= 128),
    adopted BOOLEAN NOT NULL DEFAULT false,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    released_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organisation_id, stack_id),
    FOREIGN KEY (organisation_id, stack_id)
        REFERENCES grund_stacks (organisation_id, stack_id) ON DELETE CASCADE
);
